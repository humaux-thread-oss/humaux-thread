//! `retrieval-provider::contract` — T7.1: §19 "Retrieval Provider Descriptor" / "Provider Credential 边界" / "Provider
//!   Plane 测试 · Contract Tests".
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-domain, humaux-local-secret-scan, uuid]; services=[];
//!   env=[]; modules=[domain::egress, domain::error, domain::ids]
//! Called-by: [retrieval-provider::adapters, retrieval-provider::failover, retrieval-provider::health, retrieval-provider::router, retrieval-worker::local_embed, retrieval-worker::main, tests]
//! Invariants: []
//! Spec: §19; §17.6; §1.2.3; §41.4
//!
//! Routing covers managed dense embedding and rerank (§19) because Qdrant BM25 stays inside the Data Cell (§17.6).

use std::num::NonZeroU32;

use humaux_domain::egress::ProcessorId;
use humaux_domain::error::ErrorCode;
use humaux_domain::ids::TenantId;

pub use humaux_adapters::retrieval_query_reservation::RetrievalQueryCallContext;
/// Scanner attestation still requires egress authorization and disclosure accounting before dispatch (§1.2.3 / §41.4, ADR-0056).
pub use humaux_local_secret_scan::{SealedRetrievalCard, SealedRetrievalQuery};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProviderId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegionId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PricingProfileId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModelId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CalibrationProfileId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetrievalCapabilities {
    pub dense_embedding: bool,
    pub rerank: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddingModelDescriptor {
    pub model_id: ModelId,
    pub model_revision: String,
    // embedding 维度由 Provider 配置声明，避免代码默认值掩盖维度迁移（§19 / §78.1）
    /// Requests use a supported dimension because a dimension change requires a Projection Migration (§19).
    pub dimension_options: Vec<u32>,
    pub max_input_tokens: u32,
    /// ADR-0068 D-F: split larger batches into separately reserved, accounted and disclosed provider requests.
    pub max_batch_items: NonZeroU32,
    pub batch_supported: bool,
    pub dense_supported: bool,
    pub sparse_supported: bool,
}

/// §19 binds relevance thresholds to provider and calibration because score semantics can vary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RerankScoreSemantics {
    /// Calibrated probability in `[0, 1]`.
    Probability,
    /// For uncalibrated logits, only relative ordering is meaningful.
    RawLogit,
    /// Score has been provider-normalized into `[0, 1]` without being a calibrated probability.
    Normalized01,
}

impl RerankScoreSemantics {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probability => "PROBABILITY",
            Self::RawLogit => "RAW_LOGIT",
            Self::Normalized01 => "NORMALIZED_0_1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RerankModelDescriptor {
    pub model_id: ModelId,
    pub model_revision: String,
    pub max_documents: u32,
    pub max_input_tokens: u32,
    pub score_semantics: RerankScoreSemantics,
    pub calibration_profile: CalibrationProfileId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetrievalProviderDescriptor {
    pub provider_id: ProviderId,
    pub region: RegionId,
    pub capabilities: RetrievalCapabilities,
    pub embedding_models: Vec<EmbeddingModelDescriptor>,
    pub rerank_models: Vec<RerankModelDescriptor>,
    pub rpm_limit: Option<u64>,
    pub tpm_limit: Option<u64>,
    pub pricing_profile_id: PricingProfileId,
    /// §19's provider credential data policy is the §7 processor identity.
    pub data_policy_id: ProcessorId,
}

/// Vectors follow input order even if the provider emits them in another order (§19 Contract Tests).
#[derive(Debug, Clone, PartialEq)]
pub struct EmbeddingBatch {
    pub dimension: u32,
    pub vectors: Vec<Vec<f32>>,
    /// §19.1 ledger input tokens use provider usage when available and a character estimate otherwise.
    pub input_tokens: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RerankedItem {
    pub candidate_index: usize,
    pub score: f64,
}

/// Items are sorted descending by score across providers (§19 ordering contract).
#[derive(Debug, Clone, PartialEq)]
pub struct RerankBatch {
    pub items: Vec<RerankedItem>,
}

/// §19's zero-item rule requires callers to return an empty batch without a provider round trip.
/// The preflight estimates tokens in Unicode scalars so multibyte UTF-8 text is counted by character (§19.1).
pub fn validate_embedding_batch(
    model: &EmbeddingModelDescriptor,
    dimension: u32,
    texts: &[&str],
) -> Result<(), ErrorCode> {
    if !model.dimension_options.contains(&dimension) {
        return Err(ErrorCode::InvalidInput);
    }
    if texts.is_empty() {
        return Ok(());
    }
    if !model.batch_supported && texts.len() > 1 {
        return Err(ErrorCode::InvalidInput);
    }
    if texts
        .iter()
        .any(|t| t.chars().count() as u64 > u64::from(model.max_input_tokens))
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

/// §19 bills query tokens once per candidate and requires empty batches to short-circuit before dispatch.
pub fn validate_rerank_batch(
    model: &RerankModelDescriptor,
    query: &str,
    candidates: &[&str],
) -> Result<(), ErrorCode> {
    if candidates.is_empty() {
        return Ok(());
    }
    if candidates.len() as u64 > u64::from(model.max_documents) {
        return Err(ErrorCode::InvalidInput);
    }
    let query_tokens = query.chars().count() as u64;
    let document_count = candidates.len() as u64;
    let document_tokens: u64 = candidates.iter().map(|c| c.chars().count() as u64).sum();
    let request_tokens = query_tokens
        .saturating_mul(document_count)
        .saturating_add(document_tokens);
    if request_tokens > u64::from(model.max_input_tokens) {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

/// Query embeddings require trusted call identity, while card writes follow the tenant-scoped projection path (§1.2.3 / §41.4).
#[async_trait::async_trait]
pub trait EmbeddingProvider: Send + Sync {
    fn model(&self) -> &EmbeddingModelDescriptor;

    async fn embed_queries(
        &self,
        context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ErrorCode>;

    /// Query embedding that keeps a proven provider timeout distinct from other failures.
    /// Default maps every error through [`Self::embed_queries`].
    async fn embed_queries_timed(
        &self,
        context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, humaux_domain::egress::ExternalCallError> {
        self.embed_queries(context, dimension, queries)
            .await
            .map_err(humaux_domain::egress::ExternalCallError::Failed)
    }

    async fn embed_cards(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
    ) -> Result<EmbeddingBatch, ErrorCode>;

    /// §7.4 disclosure sources must be the actual memory IDs in card order, including when ADR-0068 D-F splits the request.
    async fn embed_cards_for_memories(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
        memory_ids: &[uuid::Uuid],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let _ = memory_ids;
        self.embed_cards(tenant_id, dimension, cards).await
    }
}

/// Narrow object-safe local inference port. The worker owns `ort`; this crate stays free of that dependency.
pub trait LocalEmbeddingEngine: Send + Sync {
    fn embed_texts(&self, texts: &[&str], dimension: u32) -> Result<Vec<Vec<f32>>, ErrorCode>;
}

#[async_trait::async_trait]
pub trait RerankProvider: Send + Sync {
    fn model(&self) -> &RerankModelDescriptor;

    /// §19 binds relevance thresholds to the provider, model, revision and calibration profile.
    async fn rerank(
        &self,
        tenant_id: TenantId,
        query: &SealedRetrievalQuery,
        candidates: &[SealedRetrievalCard],
    ) -> Result<RerankBatch, ErrorCode>;
}
