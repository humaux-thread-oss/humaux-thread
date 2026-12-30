//! `gateway::cached_embedding` — `CachedEmbeddingPort`: the §51 query-embedding cache in front of the ADR-0012
//!   `RetrievalEmbeddingPort`.
//! Depends-on: crates=[async-trait, humaux-application, humaux-cache, humaux-domain, sha2];
//!   services=[]; env=[]; modules=[application::recall_read, application::retrieval_embedding_port, cache::bounded, cache::key, domain::error,
//!   domain::vocab]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [the key namespace comes from the trusted `AuthorizationScope` only: tenant + user (M12 D3); a call the
//!   inner client would refuse (no user, or a workspace outside the scope's allowed set) goes straight to the inner
//!   port and is never served from or written to the cache; a requested `dimension` that disagrees with the configured
//!   generation stamp fails closed with `InvalidInput` and never calls the inner port; only an `Embedded` whose stamp
//!   equals the configured generation stamp is cached, everything else passes through uncached (M12 D4, G-M12-7); an
//!   inner `Err`, `Skipped` or `Unavailable` is returned unchanged and never cached (§51.3); sizes and TTL come from
//!   the config registry (§78.1)]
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
        // ADR-0140 / M12 D4: a requested dimension that disagrees with this port's generation stamp
        // is a contract error. Fail closed before the inner port so a wrong-generation vector cannot
        // be served.
        if input.dimension != self.stamp.dimension {
            return Err(ErrorCode::InvalidInput);
        }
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
                    ) && vector.iter().all(|value| value.is_finite()) =>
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

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, UserId, WorkspaceId};

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            std::thread::yield_now();
        }
    }

    const REV_A: &str = "0123456789abcdef0123456789abcdef01234567";
    const REV_B: &str = "fedcba9876543210fedcba9876543210fedcba98";

    const NOOP_OBSERVER: CacheObserver = CacheObserver {
        request: |_, _| {},
        eviction: |_, _| {},
        bytes: |_, _| {},
        singleflight_waiters: |_, _| {},
    };

    fn cache_config() -> CacheConfig {
        CacheConfig {
            capacity_bytes: 1 << 20,
            per_tenant_bytes: 1 << 20,
            ttl: Duration::from_secs(600),
            enabled: true,
        }
    }

    fn v4_1024d_stamp() -> GenerationStamp {
        GenerationStamp {
            embedding_version: "text-embedding-v4@2026-08".to_owned(),
            provider_id: "dashscope".to_owned(),
            model_id: "text-embedding-v4".to_owned(),
            model_revision: "2026-08".to_owned(),
            dimension: 1024,
        }
    }

    fn a8m_384d_stamp(revision: &str) -> GenerationStamp {
        GenerationStamp {
            embedding_version: format!("bekko-embedding-v1-a8m@{revision}"),
            provider_id: "local_onnx".to_owned(),
            model_id: "hotchpotch/bekko-embedding-v1-a8m".to_owned(),
            model_revision: revision.to_owned(),
            dimension: 384,
        }
    }

    struct StubEmbeddingPort {
        outcome: RetrievalEmbeddingOutcome,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl RetrievalEmbeddingPort for StubEmbeddingPort {
        async fn embed_query(
            &self,
            _input: RetrievalEmbeddingInput<'_>,
        ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.outcome.clone())
        }
    }

    fn test_scope(tenant: TenantId, user: UserId, workspace: WorkspaceId) -> AuthorizationScope {
        AuthorizationScope::new(
            tenant,
            PrincipalId::new(),
            Some(user),
            BoundedSet::new([workspace]).expect("bounded workspace set"),
        )
    }

    async fn call_embed_result(
        port: &CachedEmbeddingPort,
        scope: &AuthorizationScope,
        workspace_id: WorkspaceId,
        dimension: u32,
        query: &str,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        let request_id = TenantId::new().0;
        port.embed_query(RetrievalEmbeddingInput {
            authorization: scope,
            workspace_id,
            request_id,
            logical_call_id: request_id,
            attempt_no: 1,
            profile_fingerprint: "sha256:profile",
            dimension,
            query,
            deadline_unix_ms: i64::MAX,
        })
        .await
    }

    async fn call_embed(
        port: &CachedEmbeddingPort,
        scope: &AuthorizationScope,
        workspace_id: WorkspaceId,
        dimension: u32,
        query: &str,
    ) -> RetrievalEmbeddingOutcome {
        call_embed_result(port, scope, workspace_id, dimension, query)
            .await
            .expect("typed outcome")
    }

    fn stub_for_stamp(
        stamp: &GenerationStamp,
        fill: f32,
    ) -> (Arc<StubEmbeddingPort>, CachedEmbeddingPort) {
        let stub = Arc::new(StubEmbeddingPort {
            outcome: RetrievalEmbeddingOutcome::Embedded {
                vector: vec![fill; stamp.dimension as usize],
                provider_id: stamp.provider_id.clone(),
                model_id: stamp.model_id.clone(),
                model_revision: stamp.model_revision.clone(),
                dimension: stamp.dimension,
            },
            calls: AtomicUsize::new(0),
        });
        let port =
            CachedEmbeddingPort::new(stub.clone(), stamp.clone(), cache_config(), NOOP_OBSERVER);
        (stub, port)
    }

    /// ADR-0140 / M11-EMB4: `EmbeddingQueryKey` and `CachedEmbeddingPort` isolate 1024d DashScope
    /// from 384d local `bekko-embedding-v1-a8m` and isolate two 40-hex commit revisions (`REV_A`
    /// vs `REV_B`) for the identical tenant, user, and query bytes.
    #[test]
    fn cache_keys_and_ports_isolate_1024d_cloud_from_384d_local_and_commit_revisions() {
        block_on(async {
            let tenant = TenantId::new();
            let user = UserId::new();
            let workspace = WorkspaceId::new();
            let scope = test_scope(tenant, user, workspace);
            let query = "ADR-0140 local-first 384d shadow migration query";
            let input_sha256: [u8; 32] = Sha256::digest(query.as_bytes()).into();

            let stamp_v4 = v4_1024d_stamp();
            let stamp_a = a8m_384d_stamp(REV_A);
            let stamp_b = a8m_384d_stamp(REV_B);
            assert_ne!(stamp_v4.fingerprint(), stamp_a.fingerprint());
            assert_ne!(stamp_a.fingerprint(), stamp_b.fingerprint());

            let key_for = |s: &GenerationStamp| {
                EmbeddingQueryKey::for_user(
                    tenant,
                    user,
                    s.fingerprint(),
                    s.dimension,
                    input_sha256,
                )
            };
            let (key_v4, key_a, key_b) = (key_for(&stamp_v4), key_for(&stamp_a), key_for(&stamp_b));
            assert_ne!(key_v4, key_a);
            assert_ne!(key_a, key_b);

            // Single shared BoundedCache proves zero collision across all three generations.
            let shared: BoundedCache<EmbeddingQueryKey, Arc<[f32]>> =
                BoundedCache::new(CacheName::EmbedQuery, cache_config(), NOOP_OBSERVER);
            let computes = AtomicUsize::new(0);
            let entries = [
                (key_v4, 1.0_f32, 1024_usize),
                (key_a, 2.0_f32, 384_usize),
                (key_b, 3.0_f32, 384_usize),
            ];
            for (key, fill, dim) in &entries {
                let v = shared
                    .get_or_try_compute::<Infallible, _>(key.clone(), async {
                        computes.fetch_add(1, Ordering::SeqCst);
                        Ok(Arc::<[f32]>::from(vec![*fill; *dim]))
                    })
                    .await
                    .expect("infallible");
                assert_eq!((v.len(), v[0]), (*dim, *fill));
            }
            assert_eq!(computes.load(Ordering::SeqCst), 3);
            for (key, fill, dim) in &entries {
                let v = shared
                    .get_or_try_compute::<Infallible, _>(key.clone(), async {
                        computes.fetch_add(1, Ordering::SeqCst);
                        Ok(Arc::<[f32]>::from(vec![99.0_f32; *dim]))
                    })
                    .await
                    .expect("infallible");
                assert_eq!((v.len(), v[0]), (*dim, *fill));
            }
            assert_eq!(computes.load(Ordering::SeqCst), 3);

            // Two ports serving the same user & query bytes cache independently without collision.
            let (stub_v4, port_v4) = stub_for_stamp(&stamp_v4, 0.1);
            let (stub_a8m, port_a8m) = stub_for_stamp(&stamp_a, 0.2);
            let r_v4_1 = call_embed(&port_v4, &scope, workspace, 1024, query).await;
            let r_v4_2 = call_embed(&port_v4, &scope, workspace, 1024, query).await;
            let r_a8m_1 = call_embed(&port_a8m, &scope, workspace, 384, query).await;
            let r_a8m_2 = call_embed(&port_a8m, &scope, workspace, 384, query).await;
            assert_eq!(stub_v4.calls.load(Ordering::SeqCst), 1);
            assert_eq!(stub_a8m.calls.load(Ordering::SeqCst), 1);
            assert_eq!(r_v4_1, r_v4_2);
            assert_eq!(r_a8m_1, r_a8m_2);
            assert_ne!(r_v4_1, r_a8m_1);
        });
    }

    fn mismatch_cases(
        configured: &GenerationStamp,
    ) -> Vec<(&'static str, RetrievalEmbeddingOutcome)> {
        let mut nan_vec = vec![0.25_f32; 384];
        nan_vec[7] = f32::NAN;
        let embedded = |provider: &str, model: &str, rev: &str, dim: u32, vec: Vec<f32>| {
            RetrievalEmbeddingOutcome::Embedded {
                vector: vec,
                provider_id: provider.to_owned(),
                model_id: model.to_owned(),
                model_revision: rev.to_owned(),
                dimension: dim,
            }
        };
        let model = &configured.model_id;
        vec![
            (
                "stale 1024d cloud vector",
                embedded(
                    "dashscope",
                    "text-embedding-v4",
                    "2026-08",
                    1024,
                    vec![0.5; 1024],
                ),
            ),
            (
                "wrong provider",
                embedded("dashscope", model, REV_A, 384, vec![0.25; 384]),
            ),
            (
                "wrong model",
                embedded(
                    "local_onnx",
                    "hindsight-ai/hs-embed-1",
                    REV_A,
                    384,
                    vec![0.25; 384],
                ),
            ),
            (
                "wrong 40-hex commit revision",
                embedded("local_onnx", model, REV_B, 384, vec![0.25; 384]),
            ),
            (
                "wrong declared dimension",
                embedded("local_onnx", model, REV_A, 1024, vec![0.25; 384]),
            ),
            (
                "wrong vector length (1024 instead of 384)",
                embedded("local_onnx", model, REV_A, 384, vec![0.25; 1024]),
            ),
            (
                "wrong vector length (383 instead of 384)",
                embedded("local_onnx", model, REV_A, 384, vec![0.25; 383]),
            ),
            (
                "non-finite 384d vector",
                embedded("local_onnx", model, REV_A, 384, nan_vec),
            ),
        ]
    }

    /// ADR-0140 / M11-EMB4 red proof: if the inner port returns a vector whose provider, model,
    /// revision, declared dimension, actual length, or finiteness disagrees with the configured
    /// 384d `GenerationStamp`, `CachedEmbeddingPort` NEVER caches it and NEVER mislabels its stamp.
    /// A caller that requests `input.dimension != stamp.dimension` fails closed with
    /// `InvalidInput` and never reaches the inner port.
    #[test]
    fn mismatched_stamp_or_dimension_never_caches_and_never_mislabels() {
        block_on(async {
            let tenant = TenantId::new();
            let user = UserId::new();
            let workspace = WorkspaceId::new();
            let scope = test_scope(tenant, user, workspace);
            let configured = a8m_384d_stamp(REV_A);
            let query = "identical query bytes for mismatch check";

            // Positive control: exact match is cached (1 inner call for 2 queries).
            let matching = RetrievalEmbeddingOutcome::Embedded {
                vector: vec![0.25_f32; 384],
                provider_id: configured.provider_id.clone(),
                model_id: configured.model_id.clone(),
                model_revision: configured.model_revision.clone(),
                dimension: 384,
            };
            let ok_stub = Arc::new(StubEmbeddingPort {
                outcome: matching.clone(),
                calls: AtomicUsize::new(0),
            });
            let ok_port = CachedEmbeddingPort::new(
                ok_stub.clone(),
                configured.clone(),
                cache_config(),
                NOOP_OBSERVER,
            );
            assert_eq!(
                call_embed(&ok_port, &scope, workspace, 384, query).await,
                matching
            );
            assert_eq!(
                call_embed(&ok_port, &scope, workspace, 384, query).await,
                matching
            );
            assert_eq!(ok_stub.calls.load(Ordering::SeqCst), 1);

            for (label, bad_outcome) in mismatch_cases(&configured) {
                let stub = Arc::new(StubEmbeddingPort {
                    outcome: bad_outcome.clone(),
                    calls: AtomicUsize::new(0),
                });
                let port = CachedEmbeddingPort::new(
                    stub.clone(),
                    configured.clone(),
                    cache_config(),
                    NOOP_OBSERVER,
                );
                let first = call_embed(&port, &scope, workspace, 384, query).await;
                let second = call_embed(&port, &scope, workspace, 384, query).await;
                assert_eq!(
                    stub.calls.load(Ordering::SeqCst),
                    2,
                    "{label}: mismatched outcome must never be cached"
                );
                if label != "non-finite 384d vector" {
                    assert_eq!(first, bad_outcome, "{label}: stamp must not be mislabeled");
                    assert_eq!(second, bad_outcome, "{label}: stamp must not be mislabeled");
                }
            }

            // Red case: caller requests input.dimension=1024 on a 384d CachedEmbeddingPort. Fail
            // closed before the inner port, even if inner would have returned a matching 384d vector.
            let bypass_stub = Arc::new(StubEmbeddingPort {
                outcome: matching.clone(),
                calls: AtomicUsize::new(0),
            });
            let bypass_port = CachedEmbeddingPort::new(
                bypass_stub.clone(),
                configured,
                cache_config(),
                NOOP_OBSERVER,
            );
            assert_eq!(
                call_embed_result(&bypass_port, &scope, workspace, 1024, query).await,
                Err(ErrorCode::InvalidInput)
            );
            assert_eq!(
                call_embed_result(&bypass_port, &scope, workspace, 1024, query).await,
                Err(ErrorCode::InvalidInput)
            );
            assert_eq!(bypass_stub.calls.load(Ordering::SeqCst), 0);
        });
    }
}
