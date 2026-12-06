//! `application::retrieval_embedding_port` — ADR-0012's sole cross-process boundary type the Gateway depends on for
//!   query embedding.
//! Depends-on: crates=[async-trait, humaux-domain, uuid]; services=[]; env=[]; modules=[domain::error,
//!   domain::identity, domain::ids]
//! Called-by: [application::recall_read, gateway::bootstrap, gateway::cached_embedding, gateway::recall, gateway::retrieval_embedding_client, tests]
//! Invariants: []
//! Spec: ADR-0012; §4.2; §2
//!
//! §4.2 reserves the provider credential and retrieval DB pool for the worker.

use async_trait::async_trait;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::WorkspaceId;
use uuid::Uuid;

/// Trusted identity is required to register an idempotency anchor before dialing the worker (ADR-0012 §2).
#[derive(Debug, Clone, Copy)]
pub struct RetrievalEmbeddingInput<'a> {
    pub authorization: &'a AuthorizationScope,
    pub workspace_id: WorkspaceId,
    pub request_id: Uuid,
    pub logical_call_id: Uuid,
    pub attempt_no: i32,
    /// Opaque provenance for the call registration (§55.1).
    pub profile_fingerprint: &'a str,
    pub dimension: u32,
    /// The worker receives raw text and seals it against the claimed registration (ADR-0012 §2).
    pub query: &'a str,
    pub deadline_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RetrievalEmbeddingOutcome {
    /// ADR-0012 §2 permits only a vector and non-secret model stamp fields on success.
    Embedded {
        vector: Vec<f32>,
        provider_id: String,
        model_id: String,
        model_revision: String,
        dimension: u32,
    },
    /// A wire `SKIPPED` outcome is ineligible for sparse fallback (ADR-0140 D-G).
    Skipped,
    /// An unavailable result without trusted proof of a current query seal (ADR-0140 D-G).
    Unavailable { reason: String },
    /// ADR-0140 D-G: a provider failure verified against this call's fresh registration.
    ProviderUnavailable { failure: TrustedProviderFailure },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProviderFailure {
    Transient,
    RateLimited,
}

impl TrustedProviderFailure {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Transient => ErrorCode::ProviderTransient.as_str(),
            Self::RateLimited => ErrorCode::ProviderRateLimited.as_str(),
        }
    }
}

/// RPC failures become outcomes once registration succeeds (ADR-0012 §2 and §52).
pub type RetrievalEmbeddingPortError = ErrorCode;

#[async_trait]
pub trait RetrievalEmbeddingPort: Send + Sync {
    async fn embed_query(
        &self,
        input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode>;
}
