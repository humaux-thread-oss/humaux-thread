//! `gateway::cached_embedding` — `CachedEmbeddingPort`: the §51 query-embedding cache in front of the ADR-0012
//!   `RetrievalEmbeddingPort`.
//! Depends-on: crates=[async-trait, humaux-application, humaux-cache, humaux-domain, sha2];
//!   services=[]; env=[]; modules=[application::recall_read, application::retrieval_embedding_port, cache::bounded, cache::key, domain::error,
//!   domain::vocab]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [the key namespace comes from the trusted `AuthorizationScope` only: tenant + user (M12 D3); a call the
//!   inner client would refuse (no user, or a workspace outside the scope's allowed set) goes straight to the inner
//!   port and is never served from or written to the cache; only an `Embedded` whose stamp equals the configured generation stamp is
//!   cached, everything else passes through uncached (M12 D4, G-M12-7); an inner `Err`, `Skipped` or `Unavailable` is
//!   returned unchanged and never cached (§51.3); sizes and TTL come from the config registry (§78.1)]
//! Spec: Baseline §51; §67.2; §78.1; ADR-0012; ADR-0076
//!
//! §51 / ADR-0076: a cached vector carries no authorization verdict, so `recall.search` still gates every request.

use std::sync::Arc;

use async_trait::async_trait;
use humaux_application::recall_read::GenerationStamp;
use humaux_application::retrieval_embedding_port::{
    RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
};
use humaux_cache::bounded::CacheObserver;
use humaux_cache::{BoundedCache, CacheConfig, EmbeddingQueryKey};
use humaux_domain::error::ErrorCode;
use humaux_domain::vocab::CacheName;
use sha2::{Digest, Sha256};

pub struct CachedEmbeddingPort {
    inner: Arc<dyn RetrievalEmbeddingPort>,
    cache: BoundedCache<EmbeddingQueryKey, Arc<[f32]>>,
    stamp: GenerationStamp,
    generation_fingerprint: [u8; 32],
}

impl CachedEmbeddingPort {
    pub fn new(
        inner: Arc<dyn RetrievalEmbeddingPort>,
        stamp: GenerationStamp,
        config: CacheConfig,
        observer: CacheObserver,
    ) -> Self {
        Self {
            inner,
            cache: BoundedCache::new(CacheName::EmbedQuery, config, observer),
            generation_fingerprint: stamp.fingerprint(),
            stamp,
        }
    }
}

#[async_trait]
impl RetrievalEmbeddingPort for CachedEmbeddingPort {
    async fn embed_query(
        &self,
        input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        let scope = input.authorization;
        // ADR-0012 §2: delegate uncached when the inner port would refuse the scope.
        let user = match scope.user_id() {
            Some(user) if scope.allowed_workspace_ids().contains(&input.workspace_id) => user,
            _ => return self.inner.embed_query(input).await,
        };
        // §20.0 / ADR-0076: hash the exact bytes because the worker embeds them without normalization.
        let input_sha256: [u8; 32] = Sha256::digest(input.query.as_bytes()).into();
        let key = EmbeddingQueryKey::for_user(
            scope.tenant_id(),
            user,
            self.generation_fingerprint,
            input.dimension,
            input_sha256,
        );
        let (inner, stamp) = (self.inner.as_ref(), &self.stamp);
        let got = self
            .cache
            .get_or_try_compute(key, async move {
                match inner.embed_query(input).await {
                    Ok(RetrievalEmbeddingOutcome::Embedded {
                        vector,
                        provider_id,
                        model_id,
                        model_revision,
                        dimension,
                    }) if stamp.matches(
                        &provider_id,
                        &model_id,
                        &model_revision,
                        dimension,
                        vector.len(),
                    ) =>
                    {
                        Ok(Arc::<[f32]>::from(vector))
                    }
                    other => Err(other),
                }
            })
            .await;
        match got {
            Ok(vector) => Ok(RetrievalEmbeddingOutcome::Embedded {
                vector: vector.to_vec(),
                provider_id: self.stamp.provider_id.clone(),
                model_id: self.stamp.model_id.clone(),
                model_revision: self.stamp.model_revision.clone(),
                dimension: self.stamp.dimension,
            }),
            Err(passthrough) => passthrough,
        }
    }
}
