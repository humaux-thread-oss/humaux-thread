//! `retrieval-provider::adapters` — T7.1: §19 "dashscope" and "custom" adapter slots (spec's own
//!   `retrieval-provider/` tree, line ~3483) plus the Contract Tests' test double.
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-infra-egress, humaux-local-secret-scan,
//!   humaux-projection, humaux-retrieval, humaux-testkit, postgres, serde, serde_json, tokio, tracing, uuid];
//!   services=[PostgreSQL(any) r=[ops.data_disclosure_sources, ops.data_disclosures, ops.model_call_ledger,
//!   ops.retrieval_embedding_rpc_calls, ops.retrieval_provider_budget_allocations, ops.retrieval_provider_budget_reservations,
//!   private.retrieval_query_sources] w=[control.egress_policies, control.memberships, control.private_reasoning_domains,
//!   control.retrieval_provider_admission_limits, control.retrieval_provider_routes, control.tenants, control.users, control.workspaces,
//!   ops.retrieval_provider_budget_allocations, ops.retrieval_provider_budget_reservations, private.events,
//!   private.evidence_objects, private.memory_evidence, private.memory_records, private.retrieval_query_sources], PostgreSQL(owner),
//!   PostgreSQL(role_gateway), PostgreSQL(role_retrieval_worker), DashScope];
//!   env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_RETRIEVAL_WORKER_PG_DSN, HUMAUX_TEST_GITLEAKS_BIN, HUMAUX_TEST_GITLEAKS_SHA256,
//!   HUMAUX_TEST_GITLEAKS_VERSION, HUMAUX_TEST_PG_DSN]; modules=[adapters::disclosure, adapters::model_call_ledger,
//!   adapters::egress_policy, adapters::postgres, adapters::provider_budget, adapters::retrieval_query_reservation, application::query_embedding_execution, contracts::retrieval_config, domain::dataclass,
//!   domain::egress, domain::error, domain::identity, domain::ids, domain::ledger, infra-egress::http, retrieval-provider::admission,
//!   retrieval-provider::contract, retrieval-provider::failover, retrieval-provider::health, retrieval-provider::metrics, retrieval-provider::router]
//! Called-by: [retrieval-worker::main, tests]
//! Invariants: [the only module naming DashScope wire shapes (§19 gate); every call reserves budget/ledger first and
//!   a refused reservation is CostBudgetExceeded with no dispatch; provider failures map to
//!   ProviderTransient/Permanent]
//! Spec: §19; §7
//!
//! §19 Architecture Gate: "Only retrieval-provider/adapters may import provider client" — this
//! file (and the crate it lives in) is the one place in the workspace that names DashScope's
//! wire shapes. `crates/adapters/src/dashscope.rs` is a stale T0.x placeholder predating this
//! crate's Phase 7 skeleton (`0deb953` "p7-prep") — flagged separately (see this task's final
//! report), not touched here (`crates/adapters` is not this task's file).
//!
//! ## Credential wiring
//!
//! [`DashscopeEmbeddingProvider::new`] builds its [`HttpExternalCall`] with a
//! `humaux_infra_egress::http::EnvCredentialSource` reading `DASHSCOPE_API_KEY` — that type's
//! own doc: a dev/OSS-default implementation, not the production credential path (a real
//! deployment's `RetrievalCredentialSource` belongs behind OpenBao, §7/"Key Hierarchy"). The
//! transport injects `Authorization: Bearer <key>` + `Content-Type: application/json` on every
//! call (`crates/infra-egress/src/http.rs` module doc, "Credential injection") — this adapter
//! never sees or formats the plaintext key itself.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use humaux_adapters::disclosure::{self, DeletionCapability, DisclosureOutcome, DisclosureSource};
use humaux_adapters::model_call_ledger;
use humaux_adapters::postgres::RetrievalWorkerDbPool;
use humaux_adapters::provider_budget::{self, ProviderBudgetAdmission, ProviderBudgetRequest};
use humaux_adapters::retrieval_query_reservation;
use humaux_application::query_embedding_execution::{
    BoundQueryFailure, ClaimedRegistration, EmbeddedQuery, WorkerQueryEmbeddingProvider,
};
use humaux_contracts::retrieval_config::DASHSCOPE_EMBEDDING_MODELS;
use humaux_domain::dataclass::DataClass;
use humaux_domain::egress::{
    self, AuthorizedEgressPayload, ExternalCall, ExternalCallError, PrivateDataPurpose, ProcessorId,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::{TenantId, WorkspaceId};
use humaux_domain::ledger::ModelCallPurpose;
use humaux_infra_egress::http::{EnvCredentialSource, HttpEgressConfig, HttpExternalCall};
use serde::{Deserialize, Serialize};

use crate::admission;
use crate::contract::{
    EmbeddingBatch, EmbeddingModelDescriptor, EmbeddingProvider, LocalEmbeddingEngine, ProviderId,
    RegionId, RerankBatch, RerankModelDescriptor, RerankProvider, RerankedItem,
    RetrievalQueryCallContext, SealedRetrievalCard, SealedRetrievalQuery, validate_embedding_batch,
    validate_rerank_batch,
};
use crate::failover::{EmbeddingAdmission, EmbeddingCircuit};
use crate::health::{HealthKey, HealthState, ProviderCallOutcome};
use crate::metrics;
use crate::router::{self, RouteCandidate, RoutePurpose, RouteQuery};

#[async_trait::async_trait]
impl WorkerQueryEmbeddingProvider<SealedRetrievalQuery> for dyn EmbeddingProvider {
    type Binding<'a> = RetrievalQueryCallContext<'a>;

    fn bind_query<'a>(
        &self,
        authorization: &'a AuthorizationScope,
        registration: &ClaimedRegistration,
    ) -> Option<Self::Binding<'a>> {
        RetrievalQueryCallContext::new(
            authorization,
            WorkspaceId(registration.workspace_id),
            registration.request_id,
            registration.logical_call_id,
            registration.attempt_no,
        )
        .ok()
        .map(|binding| binding.with_deadline(registration.expires_at))
    }

    async fn embed_bound_query(
        &self,
        binding: &Self::Binding<'_>,
        dimension: u32,
        sealed_query: &SealedRetrievalQuery,
    ) -> Result<Option<EmbeddedQuery>, ErrorCode> {
        let batch = self
            .embed_queries(binding, dimension, std::slice::from_ref(sealed_query))
            .await?;
        Ok(batch
            .vectors
            .into_iter()
            .next()
            .map(|vector| EmbeddedQuery {
                vector,
                model_id: self.model().model_id.0.clone(),
                model_revision: self.model().model_revision.clone(),
                dimension: batch.dimension,
            }))
    }

    async fn embed_bound_query_timed(
        &self,
        binding: &Self::Binding<'_>,
        dimension: u32,
        sealed_query: &SealedRetrievalQuery,
    ) -> Result<Option<EmbeddedQuery>, BoundQueryFailure> {
        let batch = self
            .embed_queries_timed(binding, dimension, std::slice::from_ref(sealed_query))
            .await
            .map_err(|error| match error {
                ExternalCallError::TimedOut => BoundQueryFailure::TimedOut,
                ExternalCallError::Failed(code) => BoundQueryFailure::Failed(code),
            })?;
        Ok(batch
            .vectors
            .into_iter()
            .next()
            .map(|vector| EmbeddedQuery {
                vector,
                model_id: self.model().model_id.0.clone(),
                model_revision: self.model().model_revision.clone(),
                dimension: batch.dimension,
            }))
    }
}

#[async_trait::async_trait]
impl WorkerQueryEmbeddingProvider<SealedRetrievalQuery> for TestDoubleProvider {
    type Binding<'a> = RetrievalQueryCallContext<'a>;

    fn bind_query<'a>(
        &self,
        authorization: &'a AuthorizationScope,
        registration: &ClaimedRegistration,
    ) -> Option<Self::Binding<'a>> {
        (self as &dyn EmbeddingProvider).bind_query(authorization, registration)
    }

    async fn embed_bound_query(
        &self,
        binding: &Self::Binding<'_>,
        dimension: u32,
        sealed_query: &SealedRetrievalQuery,
    ) -> Result<Option<EmbeddedQuery>, ErrorCode> {
        (self as &dyn EmbeddingProvider)
            .embed_bound_query(binding, dimension, sealed_query)
            .await
    }
}

// ============================================================================
// Test double — backs every Contract Test in `tests/contract_tests.rs`.
// ============================================================================

/// §19 "Provider Plane 测试 · Contract Tests" test double: a deterministic, network-free
/// `EmbeddingProvider` + `RerankProvider` pair. Vectors/scores are a pure function of the
/// sealed text's own content — same input always produces the same output, so a Contract Test
/// can assert on shape (dimension, ordering, count) without pinning a specific provider's
/// actual numbers.
pub struct TestDoubleProvider {
    embedding_model: EmbeddingModelDescriptor,
    rerank_model: RerankModelDescriptor,
    /// §19 "provider error mapping" Contract Test seam: `force_next_error` makes the *next*
    /// call fail with a caller-chosen `ErrorCode` instead of running its normal deterministic
    /// logic, proving the trait's `Result<_, ErrorCode>` plumbing carries the code through
    /// unaltered. Cleared by that one call (`take_forced_error`), not sticky.
    forced_error: Mutex<Option<ErrorCode>>,
}

impl TestDoubleProvider {
    pub fn new(
        embedding_model: EmbeddingModelDescriptor,
        rerank_model: RerankModelDescriptor,
    ) -> Self {
        Self {
            embedding_model,
            rerank_model,
            forced_error: Mutex::new(None),
        }
    }

    /// Makes the next `embed_queries`/`embed_cards`/`rerank` call return `code` instead of its
    /// normal result — see struct doc.
    pub fn force_next_error(&self, code: ErrorCode) {
        *self
            .forced_error
            .lock()
            .expect("forced_error mutex poisoned") = Some(code);
    }

    fn take_forced_error(&self) -> Option<ErrorCode> {
        self.forced_error
            .lock()
            .expect("forced_error mutex poisoned")
            .take()
    }

    /// Deterministic pseudo-embedding: spreads each UTF-8 byte's magnitude across `dimension`
    /// slots by position modulo `dimension`, so equal text always yields an equal vector and
    /// different text (almost always) yields a different one, without needing a real model.
    fn deterministic_vector(text: &str, dimension: u32) -> Vec<f32> {
        let dimension = dimension.max(1) as usize;
        let mut vector = vec![0f32; dimension];
        for (i, b) in text.bytes().enumerate() {
            vector[i % dimension] += f32::from(b) / 255.0;
        }
        vector
    }

    fn embed_texts(&self, dimension: u32, texts: &[&str]) -> Result<EmbeddingBatch, ErrorCode> {
        if let Some(err) = self.take_forced_error() {
            return Err(err);
        }
        // Dimension must be checked even for an empty batch (§19 "Incompatible Model Change") —
        // `validate_embedding_batch` itself does that ahead of its own empty short-circuit, so
        // it must run before, not after, this function's own empty-batch return.
        validate_embedding_batch(&self.embedding_model, dimension, texts)?;
        if texts.is_empty() {
            return Ok(EmbeddingBatch {
                dimension,
                vectors: Vec::new(),
                input_tokens: 0,
            });
        }
        let input_tokens = texts.iter().map(|t| t.chars().count() as u64).sum();
        let vectors = texts
            .iter()
            .map(|t| Self::deterministic_vector(t, dimension))
            .collect();
        Ok(EmbeddingBatch {
            dimension,
            vectors,
            input_tokens,
        })
    }
}

#[async_trait::async_trait]
impl EmbeddingProvider for TestDoubleProvider {
    fn model(&self) -> &EmbeddingModelDescriptor {
        &self.embedding_model
    }

    async fn embed_queries(
        &self,
        _context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = queries.iter().map(SealedRetrievalQuery::as_str).collect();
        self.embed_texts(dimension, &texts)
    }

    async fn embed_cards(
        &self,
        _tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = cards.iter().map(SealedRetrievalCard::as_str).collect();
        self.embed_texts(dimension, &texts)
    }
}

/// Deterministic relevance proxy: shared-character count between `query` and `candidate` (not
/// a real similarity metric — just something that varies predictably with overlap so a
/// Contract Test can construct a candidate set with a known descending order).
fn overlap_score(query: &str, candidate: &str) -> f64 {
    let query_chars: std::collections::HashSet<char> = query.chars().collect();
    candidate
        .chars()
        .filter(|c| query_chars.contains(c))
        .count() as f64
}

#[async_trait::async_trait]
impl RerankProvider for TestDoubleProvider {
    fn model(&self) -> &RerankModelDescriptor {
        &self.rerank_model
    }

    async fn rerank(
        &self,
        _tenant_id: TenantId,
        query: &SealedRetrievalQuery,
        candidates: &[SealedRetrievalCard],
    ) -> Result<RerankBatch, ErrorCode> {
        if let Some(err) = self.take_forced_error() {
            return Err(err);
        }
        if candidates.is_empty() {
            return Ok(RerankBatch { items: Vec::new() });
        }
        let candidate_strs: Vec<&str> =
            candidates.iter().map(SealedRetrievalCard::as_str).collect();
        validate_rerank_batch(&self.rerank_model, query.as_str(), &candidate_strs)?;

        let mut items: Vec<RerankedItem> = candidate_strs
            .iter()
            .enumerate()
            .map(|(candidate_index, candidate)| RerankedItem {
                candidate_index,
                score: overlap_score(query.as_str(), candidate),
            })
            .collect();
        // §19 "rerank ordering" Contract Test: descending by score. A stable sort keeps ties in
        // their original candidate order rather than an arbitrary one.
        items.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(RerankBatch { items })
    }
}

// ============================================================================
// DashScope embedding adapter — the one real `EmbeddingProvider` in this crate.
// ============================================================================

const DASHSCOPE_EMBEDDINGS_ENDPOINT: &str =
    "https://dashscope.aliyuncs.com/compatible-mode/v1/embeddings";

/// The env var `EnvCredentialSource` reads for this adapter's `Authorization` header — named
/// here rather than inlined at the one construction call site below so the identifier a
/// deployer must set (and the identifier `dashscope_live_smoke` checks for) are visibly the
/// same string, not two literals that could drift.
const DASHSCOPE_API_KEY_ENV_VAR: &str = "DASHSCOPE_API_KEY";

/// [`DashscopeEmbeddingProvider::embed`]'s `EgressPermit` TTL — named and documented here
/// rather than inlined at the `egress::authorize` call site (§78.1 "禁止硬编码...TTL"). Coupled
/// to §53 INV-3's 60s stale-reservation sweep window: a permit (and the disclosure/ledger rows
/// it authorizes) that is still unfinalized 60s after `authorize` is exactly what that sweep
/// looks for, so this TTL must stay well under 60s — 30s leaves headroom for the sweep's own
/// polling interval without ever legitimately needing the full window.
const EGRESS_PERMIT_TTL: Duration = Duration::from_secs(30);

fn remaining(deadline: SystemTime) -> Result<Duration, ErrorCode> {
    deadline
        .duration_since(SystemTime::now())
        .ok()
        .filter(|duration| !duration.is_zero())
        .ok_or(ErrorCode::CostBudgetExceeded)
}

/// §19.2's own error-classification rules, as a pure function over a raw HTTP status: "429：有界
/// 退避；401：根据 provider/key domain 进入 invalid/waiting_key；5xx：transient retry".
///
/// This used to be a second, hand-rolled copy of the same rule `admission::
/// classify_provider_status` already implements, and the two disagreed (401 unconditionally
/// `WaitingKey` here vs. `Unauthorized` for `ProviderKeyDomain::PlatformManaged` there — the
/// only credential domain that exists today, §19 "Provider Credential 边界"; no
/// `CUSTOMER_RETRIEVAL_BYOK` trust domain exists yet). Now a thin delegate to that one
/// function, so there is a single source of truth for the mapping — this function has exactly
/// one call site (below) to update once `CUSTOMER_RETRIEVAL_BYOK` lands.
///
/// Kept as `u16 -> ErrorCode` (not `-> Option<ErrorCode>`, unlike `classify_provider_status`)
/// because `tests/contract_tests.rs` already compiles against this exact signature and that
/// file is outside this fix's file ownership. A 2xx status has no meaningful `ErrorCode` —
/// `classify_provider_status` returns `None` for it; since this function cannot return `None`
/// it surfaces `Internal` instead — loud and obviously wrong, rather than the old code's
/// `ProviderPermanent`, which looked like a plausible real classification and would have
/// silently misclassified a successful call as permanently failed. Not reachable from a real
/// 2xx today: `HttpExternalCall`'s own `status_classifier` slot only ever runs after that
/// crate's own `response.status().is_success()` check has already failed, so this function
/// never actually sees a genuine 2xx from a live call.
///
/// This is now [`DashscopeEmbeddingProvider::new`]'s one production call site
/// (`HttpExternalCall::new`'s `status_classifier` argument) — before that wiring existed, this
/// function was reachable only from its own `#[cfg(test)]` unit tests below, and a live 401
/// landed on the wire as the same `ProviderPermanent` a real 500 would have produced.
pub fn map_dashscope_status(status: u16) -> ErrorCode {
    admission::classify_provider_status(status, admission::ProviderKeyDomain::PlatformManaged)
        .unwrap_or(ErrorCode::Internal)
}

/// DashScope's OpenAI-compatible-mode `/v1/embeddings` request shape (§19: production model is
/// `text-embedding-v4`, `dimensions` selects one of its Matryoshka options).
#[derive(Serialize)]
struct DashscopeEmbeddingRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    dimensions: u32,
    encoding_format: &'static str,
}

#[derive(Deserialize)]
struct DashscopeEmbeddingItem {
    embedding: Vec<f32>,
    index: usize,
}

#[derive(Deserialize, Default)]
struct DashscopeUsage {
    #[serde(default)]
    total_tokens: u64,
}

#[derive(Deserialize)]
struct DashscopeEmbeddingResponse {
    data: Vec<DashscopeEmbeddingItem>,
    #[serde(default)]
    usage: DashscopeUsage,
}

#[derive(Deserialize)]
struct DashscopeEmbeddingResponseVersion {
    #[serde(default = "embedding_response_version")]
    schema_version: u16,
}

// Unversioned DashScope responses use the v1 shape. Explicit versions must match it.
const fn embedding_response_version() -> u16 {
    1
}
/// §19 "dashscope" adapter slot: the real `EmbeddingProvider` backed by Alibaba Cloud
/// DashScope's compatible-mode embeddings endpoint, via `infra-egress`'s `HttpExternalCall`
/// (module doc: never a self-built client, §83.4/ADR-0003).
///
/// Rerank is deliberately **not** implemented here in T7.1: §17.6 fixes the standard rerank
/// path to Qdrant's built-in BM25 sparse lane, and this task ships no live DashScope rerank key
/// (task brief's own credential note) — `TestDoubleProvider` is the only `RerankProvider` this
/// crate wires today. A `DashscopeRerankProvider` is a later task's deliverable once a real key
/// exists to smoke-test against (digest task list item 6/`RerankScoreSemantics` calibration
/// work), following this same `HttpExternalCall` shape.
///
/// One instance == one `DisclosureSource` (`source` field): every disclosed row this instance
/// writes attributes to the same evidence/memory/rollup/release object.
/// // ponytail: real callers embedding a batch of `SealedRetrievalCard`s that come from more
/// // than one memory need one instance per source (or per-call source threading) — deferred
/// // until a later task's real caller shows whether that granularity is ever actually needed;
/// // `EmbeddingProvider`'s trait signature (contract.rs) deliberately carries no
/// // `DisclosureSource` parameter so ledger attribution stays this adapter's own concern, not
/// // every implementation's.
/// Maps this adapter's free-form `region: String` constructor arg onto `metrics::Region`'s
/// closed v1 bootstrap set (that enum's own R5 low-cardinality doc) for the
/// `retrieval_provider_*{region}` labels §41.2 requires.
/// // ponytail: an unrecognized region falls back to the first bootstrap region rather than
/// // widening `metrics::Region` to an open string — widen the enum (and this map) together
/// // when a real deployment onboards a fifth region.
fn metrics_region(region: &str) -> metrics::Region {
    match region {
        "cn-hangzhou" => metrics::Region::CnHangzhou,
        "cn-shanghai" => metrics::Region::CnShanghai,
        "cn-beijing" => metrics::Region::CnBeijing,
        "ap-southeast-1" => metrics::Region::ApSoutheast1,
        _ => metrics::Region::CnHangzhou,
    }
}

/// §19's in-process policy/health admission input. The authoritative four-tier sliding-window
/// TPM/RPM budget is enforced separately by `provider_budget::reserve_provider_budget` after
/// the model-call ledger reservation and before disclosure provenance. The in-process budget
/// ceilings are non-binding and the plan is permissive.
fn unconstrained_admission_state() -> (admission::AdmissionBudgets, admission::PlanEntitlement) {
    let unlimited_tier = admission::TierBudget {
        tpm_limit: u64::MAX,
        current_tpm: 0,
        rpm_limit: u64::MAX,
        current_rpm: 0,
    };
    let budgets = admission::AdmissionBudgets {
        global: unlimited_tier,
        region: unlimited_tier,
        tenant: unlimited_tier,
        purpose: unlimited_tier,
    };
    let plan = admission::PlanEntitlement {
        purpose_allowed: true,
        monthly_quota: admission::TokenBudget {
            max_tokens: u64::MAX,
            used_tokens: 0,
        },
        fair_weight: 1,
        max_burst_tokens: u64::MAX,
    };
    (budgets, plan)
}

/// §19 Provider Plane Architecture Gate check 6/7: "Every call participates in provider
/// admission control" — runs the real [`admission::decide`] and maps its five-state output
/// onto the caller-facing [`ErrorCode`]. See [`unconstrained_admission_state`]'s doc for the
/// boundary between this policy/health decision and the authoritative persistent budget.
fn admission_gate(estimated_input_tokens: u64, health: HealthState) -> Result<(), ErrorCode> {
    let (budgets, plan) = unconstrained_admission_state();
    let request = admission::AdmissionRequest {
        estimated_input_tokens,
        tenant_priority: admission::TenantPriority::Normal,
        plan_entitlement: plan,
        provider_health: health.into(),
        deadline: None,
    };
    match admission::decide(&request, &budgets) {
        admission::AdmissionDecision::Accept => Ok(()),
        admission::AdmissionDecision::RejectPolicy => Err(ErrorCode::Forbidden),
        admission::AdmissionDecision::RejectQuota => Err(ErrorCode::QuotaExhausted),
        // No queueing mechanism exists in this synchronous adapter — `Queue` and `Shed` both
        // surface as an immediate backpressure signal for the caller to retry.
        admission::AdmissionDecision::Queue | admission::AdmissionDecision::Shed => {
            Err(ErrorCode::RateLimited)
        }
    }
}

/// Parses and validates one DashScope `/v1/embeddings` response body against §19 Failure
/// Tests' "provider returns fewer docs" / "duplicate document result" / "malformed response"
/// bullets — none of the three may produce an `Ok`: `data.len()` must equal `texts_len`, every
/// `index` must land in `0..texts_len` exactly once (a clean permutation, not just a length
/// match), and every `embedding.len()` must equal `dimension`. `dimension` on the returned
/// batch is therefore always the caller's own verified argument, never an unchecked echo.
///
/// §19.1 `ModelCallLedger.input_tokens` doc: provider-reported when available (`usage` present
/// Provider id the route table (`control.retrieval_provider_routes.embedding_provider_id`,
/// migration 0088) and worker configuration use for this adapter. §78.2: one spelling, here.
pub const DASHSCOPE_PROVIDER_ID: &str = "dashscope";

/// Local ONNX embedding provider id. EMB-3 selects it from worker configuration.
pub const LOCAL_ONNX_PROVIDER_ID: &str = "local_onnx";

/// Local ONNX embedding model ids accepted by [`validate_embedding_provider_model`].
pub const LOCAL_ONNX_EMBEDDING_MODELS: &[&str] = &[
    "hotchpotch/bekko-embedding-v1-a8m",
    "hindsight-ai/hs-embed-1",
];

/// The registered bootstrap adapter/model pair (Baseline §19, migration 0095), plus the local ONNX slot.
pub fn validate_embedding_provider_model(provider: &str, model: &str) -> Result<(), ErrorCode> {
    let dashscope =
        provider == DASHSCOPE_PROVIDER_ID && DASHSCOPE_EMBEDDING_MODELS.contains(&model);
    let local = provider == LOCAL_ONNX_PROVIDER_ID && LOCAL_ONNX_EMBEDDING_MODELS.contains(&model);
    if dashscope || local {
        Ok(())
    } else {
        Err(ErrorCode::InvalidInput)
    }
}

fn validate_local_vectors(
    dimension: u32,
    expected: usize,
    vectors: &[Vec<f32>],
) -> Result<(), ErrorCode> {
    if vectors.len() != expected {
        return Err(ErrorCode::ProviderPermanent);
    }
    let width = dimension as usize;
    for vector in vectors {
        if vector.len() != width || vector.iter().any(|value| !value.is_finite()) {
            return Err(ErrorCode::ProviderPermanent);
        }
        if vector.iter().all(|value| *value == 0.0) {
            return Err(ErrorCode::ProviderPermanent);
        }
    }
    Ok(())
}

/// Zero-egress local embedding adapter. Construction does not open a network or DashScope path.
#[allow(dead_code, reason = "EMB-1: wired in EMB-3")]
pub fn local_onnx_embedding_provider(
    model: EmbeddingModelDescriptor,
    engine: Arc<dyn LocalEmbeddingEngine>,
) -> Result<Arc<dyn EmbeddingProvider>, ErrorCode> {
    validate_embedding_provider_model(LOCAL_ONNX_PROVIDER_ID, &model.model_id.0)?;
    if !model
        .dimension_options
        .iter()
        .any(|dimension| *dimension > 0)
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(Arc::new(LocalOnnxEmbeddingProvider { model, engine }))
}

/// [`EmbeddingProvider`] backed by a local [`LocalEmbeddingEngine`]. No HTTP, ledger, or disclosure call.
pub struct LocalOnnxEmbeddingProvider {
    model: EmbeddingModelDescriptor,
    engine: Arc<dyn LocalEmbeddingEngine>,
}

impl LocalOnnxEmbeddingProvider {
    async fn embed_local(
        &self,
        dimension: u32,
        texts: &[&str],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        validate_embedding_batch(&self.model, dimension, texts)?;
        if texts.is_empty() {
            return Ok(EmbeddingBatch {
                dimension,
                vectors: Vec::new(),
                input_tokens: 0,
            });
        }
        if texts.iter().any(|text| text.is_empty()) {
            return Err(ErrorCode::InvalidInput);
        }
        let engine = Arc::clone(&self.engine);
        let owned: Vec<String> = texts.iter().map(|text| (*text).to_owned()).collect();
        let vectors = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
            engine.embed_texts(&refs, dimension)
        })
        .await
        .map_err(|_| ErrorCode::Internal)??;
        validate_local_vectors(dimension, texts.len(), &vectors)?;
        let input_tokens = texts.iter().map(|text| text.chars().count() as u64).sum();
        Ok(EmbeddingBatch {
            dimension,
            vectors,
            input_tokens,
        })
    }
}

#[async_trait::async_trait]
impl EmbeddingProvider for LocalOnnxEmbeddingProvider {
    fn model(&self) -> &EmbeddingModelDescriptor {
        &self.model
    }

    async fn embed_queries(
        &self,
        _context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = queries.iter().map(SealedRetrievalQuery::as_str).collect();
        self.embed_local(dimension, &texts).await
    }

    async fn embed_cards(
        &self,
        _tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = cards.iter().map(SealedRetrievalCard::as_str).collect();
        self.embed_local(dimension, &texts).await
    }
}

/// §19 Provider Plane Architecture Gate 3/7 ("Only retrieval-provider/adapters may import
/// provider client"): binaries select an embedding provider by id (config / route table,
/// §78.1) and receive a trait object; the concrete client type never leaves this module.
/// Unknown ids are `InvalidInput` — there is no default provider (§78.1).
pub fn embedding_provider_for(
    provider_id: &str,
    pool: RetrievalWorkerDbPool,
    processor: ProcessorId,
    model: EmbeddingModelDescriptor,
    region: impl Into<String>,
    source: DisclosureSource,
) -> Result<Arc<dyn EmbeddingProvider>, ErrorCode> {
    validate_embedding_provider_model(provider_id, &model.model_id.0)?;
    if provider_id != DASHSCOPE_PROVIDER_ID {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(Arc::new(DashscopeEmbeddingProvider::new(
        pool, processor, model, region, source,
    )?))
}

pub type WorkerEmbeddingProviderFactory = fn(
    &str,
    RetrievalWorkerDbPool,
    ProcessorId,
    EmbeddingModelDescriptor,
    String,
) -> Result<Arc<dyn EmbeddingProvider>, ErrorCode>;

/// The legacy no-memory-ID batch path alone uses the placeholder disclosed source (§7.4).
pub const WORKER_EMBEDDING_PROVIDER: WorkerEmbeddingProviderFactory = embedding_provider_for_worker;

fn embedding_provider_for_worker(
    provider_id: &str,
    pool: RetrievalWorkerDbPool,
    processor: ProcessorId,
    model: EmbeddingModelDescriptor,
    region: String,
) -> Result<Arc<dyn EmbeddingProvider>, ErrorCode> {
    embedding_provider_for(
        provider_id,
        pool,
        processor,
        model,
        region,
        DisclosureSource::Memory(uuid::Uuid::nil()),
    )
}

/// and non-zero), `estimated_input_tokens` (this crate's own char-count estimate) otherwise —
/// a response that omits `usage` must not silently record a real, billed call as zero tokens.
fn parse_embedding_response(
    response_bytes: &[u8],
    texts_len: usize,
    dimension: u32,
    estimated_input_tokens: u64,
) -> Result<EmbeddingBatch, ErrorCode> {
    let version: DashscopeEmbeddingResponseVersion =
        serde_json::from_slice(response_bytes).map_err(|_| ErrorCode::ProviderPermanent)?;
    if version.schema_version != embedding_response_version() {
        return Err(ErrorCode::ProviderPermanent);
    }
    let parsed: DashscopeEmbeddingResponse =
        serde_json::from_slice(response_bytes).map_err(|_| ErrorCode::ProviderPermanent)?;
    if parsed.data.len() != texts_len {
        return Err(ErrorCode::ProviderPermanent);
    }
    let mut slots: Vec<Option<Vec<f32>>> = vec![None; texts_len];
    for item in parsed.data {
        if item.embedding.len() != dimension as usize {
            return Err(ErrorCode::ProviderPermanent);
        }
        match slots.get_mut(item.index) {
            Some(slot @ None) => *slot = Some(item.embedding),
            // Out-of-range index, or this index already filled (duplicate) — either way
            // `data` is not a clean permutation of `0..texts_len`.
            _ => return Err(ErrorCode::ProviderPermanent),
        }
    }
    let vectors: Vec<Vec<f32>> = slots
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(ErrorCode::ProviderPermanent)?;
    let input_tokens = if parsed.usage.total_tokens > 0 {
        parsed.usage.total_tokens
    } else {
        estimated_input_tokens
    };
    Ok(EmbeddingBatch {
        dimension,
        vectors,
        input_tokens,
    })
}

pub struct DashscopeEmbeddingProvider {
    circuit: EmbeddingCircuit,
    admission_turns: admission::EmbeddingAdmissionTurns,
    #[cfg(test)]
    budget_wait_started: tokio::sync::Notify,
    transport: Arc<dyn ExternalCall>,
    pool: RetrievalWorkerDbPool,
    processor: ProcessorId,
    model: EmbeddingModelDescriptor,
    region: String,
    source: DisclosureSource,
}

enum EmbeddingDispatchPayload<'a> {
    Query(retrieval_query_reservation::SerializedRetrievalQueryBatch<'a>),
    Card(AuthorizedEgressPayload),
}

impl EmbeddingDispatchPayload<'_> {
    fn payload(&self) -> &AuthorizedEgressPayload {
        match self {
            Self::Query(wire) => wire.payload(),
            Self::Card(payload) => payload,
        }
    }

    fn into_payload(self) -> AuthorizedEgressPayload {
        match self {
            Self::Query(wire) => wire.into_payload(),
            Self::Card(payload) => payload,
        }
    }
}

struct EmbeddingBudgetInput<'a> {
    tenant_id: TenantId,
    dimension: u32,
    data_class: DataClass,
    payload: &'a AuthorizedEgressPayload,
    context: Option<&'a RetrievalQueryCallContext<'a>>,
    tokens: u64,
}

struct PreparedEmbeddingDispatch<'a> {
    admission: EmbeddingAdmission<'a>,
    payload: AuthorizedEgressPayload,
    permit: egress::EgressPermit,
    disclosure_id: uuid::Uuid,
    model_call_id: uuid::Uuid,
    provider_budget_reservation_id: uuid::Uuid,
}

impl DashscopeEmbeddingProvider {
    /// `pool` must be a [`RetrievalWorkerDbPool`] connection (§6.2.1 `role_retrieval_worker`) —
    /// the only role §6.2.2 grants `ops.data_disclosures`/`ops.data_disclosure_sources` writes
    /// to for `RETRIEVAL_EMBEDDING`/`RETRIEVAL_RERANK` purposes.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidInput`] for an unregistered model. [`ErrorCode::Internal`] if the
    /// underlying `HttpExternalCall` fails to build (TLS-backend
    /// init failure only, per that type's own doc — a process-startup-time condition, not a
    /// per-call one). Collapsed to `ErrorCode` rather than propagating `reqwest::Error` so this
    /// crate does not need a direct `humaux-infra-network`/`reqwest` dependency just to name
    /// that error type (module doc: this crate reaches HTTP only through `infra-egress`).
    pub fn new(
        pool: RetrievalWorkerDbPool,
        processor: ProcessorId,
        model: EmbeddingModelDescriptor,
        region: impl Into<String>,
        source: DisclosureSource,
    ) -> Result<Self, ErrorCode> {
        validate_embedding_provider_model(DASHSCOPE_PROVIDER_ID, &model.model_id.0)?;
        let transport = HttpExternalCall::new(
            DASHSCOPE_EMBEDDINGS_ENDPOINT,
            processor,
            HttpEgressConfig::default(),
            Arc::new(EnvCredentialSource::new(DASHSCOPE_API_KEY_ENV_VAR)),
            // §19.2 blocker fix: wires this adapter's own status classification in — before
            // this, `HttpExternalCall::call` collapsed every non-2xx into one
            // `ProviderPermanent` and `map_dashscope_status` had zero live callers.
            map_dashscope_status,
        )
        .map_err(|_| ErrorCode::Internal)?;
        Ok(Self::with_transport(
            Arc::new(transport),
            pool,
            processor,
            model,
            region,
            source,
        ))
    }

    fn with_transport(
        transport: Arc<dyn ExternalCall>,
        pool: RetrievalWorkerDbPool,
        processor: ProcessorId,
        model: EmbeddingModelDescriptor,
        region: impl Into<String>,
        source: DisclosureSource,
    ) -> Self {
        let region = region.into();
        Self {
            circuit: EmbeddingCircuit::new(HealthKey {
                provider_id: ProviderId(DASHSCOPE_PROVIDER_ID.to_owned()),
                model_id: model.model_id.clone(),
                region_id: RegionId(region.clone()),
            }),
            admission_turns: admission::EmbeddingAdmissionTurns::new(),
            #[cfg(test)]
            budget_wait_started: tokio::sync::Notify::new(),
            transport,
            pool,
            processor,
            model,
            region,
            source,
        }
    }

    async fn route_query(
        &self,
        tenant_id: TenantId,
        dimension: u32,
    ) -> Result<router::ResolvedRoute, ErrorCode> {
        let rows =
            retrieval_query_reservation::embedding_routes(&self.pool, tenant_id, &self.region)
                .await
                .map_err(|_| ErrorCode::DependencyUnavailable)?;
        let candidates = rows
            .into_iter()
            .map(|row| RouteCandidate {
                route_id: row.route_id,
                tenant_id: row.tenant_id.map(TenantId),
                region: row.region,
                purpose: RoutePurpose::Embedding,
                embedding_provider_id: Some(row.provider),
                embedding_model_id: Some(row.model),
                embedding_dimension: u32::try_from(row.dimension).ok(),
                rerank_provider_id: None,
                rerank_model_id: None,
                priority: row.priority,
                enabled: row.enabled,
                effective_from: row.effective_from,
                effective_to: row.effective_to,
            })
            .collect();
        let query = RouteQuery {
            tenant_id,
            region: Some(self.region.clone()),
            purpose: RoutePurpose::Embedding,
            as_of: SystemTime::now(),
        };
        router::resolve_configured_embedding(
            candidates,
            &query,
            DASHSCOPE_PROVIDER_ID,
            &self.model.model_id.0,
            dimension,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)
    }

    fn admit_embedding_call(
        &self,
        estimated_input_tokens: u64,
    ) -> Result<EmbeddingAdmission<'_>, ErrorCode> {
        let admitted = self.circuit.admit().inspect_err(|_| {
            metrics::record_provider_call(
                metrics::Provider::DashScope,
                admission::RetrievalPurpose::Embedding,
                metrics_region(&self.region),
                metrics::CIRCUIT_OPEN_RESULT_LABEL,
                0,
                0,
                metrics::Currency::Cny,
                0.0,
            );
        })?;
        admission_gate(estimated_input_tokens, admitted.health)?;
        Ok(admitted)
    }

    async fn try_embedding_budget<'a>(
        &'a self,
        input: &EmbeddingBudgetInput<'_>,
        model_call_id: &mut Option<uuid::Uuid>,
    ) -> Result<
        (
            EmbeddingAdmission<'a>,
            egress::EgressPermit,
            ProviderBudgetAdmission,
            uuid::Uuid,
        ),
        ErrorCode,
    > {
        let EmbeddingBudgetInput {
            tenant_id,
            dimension,
            data_class,
            ..
        } = *input;
        let deadline = input.context.and_then(RetrievalQueryCallContext::deadline);
        let turn = if let Some(deadline) = deadline {
            Some(
                self.admission_turns
                    .acquire(tenant_id, input.tokens, remaining(deadline)?)
                    .await?,
            )
        } else {
            None
        };
        humaux_adapters::egress_policy::authorize_retrieval(&self.pool, tenant_id).await?;
        let route = if deadline.is_some() {
            Some(self.route_query(tenant_id, dimension).await?)
        } else {
            None
        };
        let provider = route
            .as_ref()
            .map_or(DASHSCOPE_PROVIDER_ID, |route| route.provider_id.as_str());
        let model = route
            .as_ref()
            .map_or(self.model.model_id.0.as_str(), |route| {
                route.model_id.as_str()
            });
        let ttl = deadline
            .map(remaining)
            .transpose()?
            .map_or(EGRESS_PERMIT_TTL, |remaining| {
                remaining.min(EGRESS_PERMIT_TTL)
            });
        let permit = egress::authorize(
            tenant_id,
            self.processor,
            PrivateDataPurpose::RetrievalEmbedding,
            data_class,
            input.payload,
            ttl,
        )?;
        let admission = self.admit_embedding_call(input.tokens)?;
        let id = match *model_call_id {
            Some(id) => id,
            None => {
                let reservation = model_call_ledger::reserve_call(
                    &self.pool,
                    &model_call_ledger::ReserveCall {
                        request_id: input.context.map(RetrievalQueryCallContext::request_id),
                        tenant_id: tenant_id.0,
                        workspace_id: input.context.map(|context| context.workspace_id().0),
                        purpose: Some(ModelCallPurpose::Embedding),
                        provider: provider.to_owned(),
                        model: Some(model.to_owned()),
                        model_revision: Some(self.model.model_revision.clone()),
                        estimated_cost: None,
                    },
                )
                .await
                .map_err(|_| ErrorCode::Internal)?;
                *model_call_id = Some(reservation.model_call_id);
                reservation.model_call_id
            }
        };
        if let Some(deadline) = deadline {
            remaining(deadline)?;
        }
        let budget = provider_budget::admit_provider_budget(
            &self.pool,
            &ProviderBudgetRequest {
                tenant_id,
                model_call_id: id,
                provider_id: provider,
                model_id: model,
                region: &self.region,
                purpose: PrivateDataPurpose::RetrievalEmbedding,
                estimated_tokens: input.tokens,
                ttl: EGRESS_PERMIT_TTL,
            },
        )
        .await?;
        drop(turn);
        if let Some(route) = &route {
            tracing::debug!(route_id = %route.route_id, tenant_id = %tenant_id.0, "retrieval embedding route selected");
        }
        Ok((admission, permit, budget, id))
    }

    async fn wait_for_embedding_budget<'a>(
        &'a self,
        input: &EmbeddingBudgetInput<'_>,
    ) -> Result<
        (
            EmbeddingAdmission<'a>,
            egress::EgressPermit,
            uuid::Uuid,
            uuid::Uuid,
        ),
        ErrorCode,
    > {
        let deadline = input.context.and_then(RetrievalQueryCallContext::deadline);
        let mut model_call_id = None;
        loop {
            let attempt = self.try_embedding_budget(input, &mut model_call_id).await;
            let error = match attempt {
                Ok((admission, permit, ProviderBudgetAdmission::Reserved(budget), id)) => {
                    return Ok((admission, permit, budget.reservation_id, id));
                }
                Ok((_, _, ProviderBudgetAdmission::Wait(delay), id)) => {
                    if let Some(time_left) = deadline.and_then(|deadline| remaining(deadline).ok())
                    {
                        let started = Instant::now();
                        #[cfg(test)]
                        self.budget_wait_started.notify_one();
                        tokio::time::sleep(delay.min(time_left)).await;
                        tracing::debug!(tenant_id = %input.tenant_id.0, model_call_id = %id,
                            wait_ms = started.elapsed().as_millis(), "retrieval embedding budget wait ended");
                        continue;
                    }
                    ErrorCode::CostBudgetExceeded
                }
                Err(error) => error,
            };
            if let Some(id) = model_call_id {
                self.finalize_ledger_only(input.tenant_id, id, Duration::ZERO, error)
                    .await?;
            }
            return Err(error);
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the §7.4 card sources ride the same prepare path as the query call (one provider pipeline, no second egress)"
    )]
    async fn prepare_embedding_dispatch(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        data_class: DataClass,
        query_call: Option<(&RetrievalQueryCallContext<'_>, &[SealedRetrievalQuery])>,
        texts: &[&str],
        estimated_input_tokens: u64,
        card_sources: &[DisclosureSource],
    ) -> Result<PreparedEmbeddingDispatch<'_>, ErrorCode> {
        let dispatch_payload = match query_call {
            Some((_, queries)) => EmbeddingDispatchPayload::Query(
                retrieval_query_reservation::SerializedRetrievalQueryBatch::new(
                    &self.model.model_id.0,
                    dimension,
                    queries,
                )
                .map_err(|_| ErrorCode::InvalidInput)?,
            ),
            None => {
                let body = DashscopeEmbeddingRequest {
                    model: &self.model.model_id.0,
                    input: texts,
                    dimensions: dimension,
                    encoding_format: "float",
                };
                let bytes = serde_json::to_vec(&body).map_err(|_| ErrorCode::Internal)?;
                EmbeddingDispatchPayload::Card(AuthorizedEgressPayload::new(bytes))
            }
        };
        let context = query_call.map(|(context, _)| context);
        let deadline = context.and_then(RetrievalQueryCallContext::deadline);
        let (admission, permit, provider_budget_reservation_id, model_call_id) = self
            .wait_for_embedding_budget(&EmbeddingBudgetInput {
                tenant_id,
                dimension,
                data_class,
                payload: dispatch_payload.payload(),
                context,
                tokens: estimated_input_tokens,
            })
            .await?;
        if let Err(error) = deadline.map(remaining).transpose() {
            self.finalize_budgeted_ledger_only(
                tenant_id,
                model_call_id,
                provider_budget_reservation_id,
                Duration::ZERO,
                error,
            )
            .await?;
            return Err(error);
        }
        let disclosure = match (&dispatch_payload, query_call) {
            (EmbeddingDispatchPayload::Query(wire), Some((context, _))) => {
                retrieval_query_reservation::reserve_retrieval_query_batch(
                    &self.pool,
                    context,
                    wire,
                    &permit,
                    &self.region,
                )
                .await
                .map(|value| value.disclosure_id)
            }
            (EmbeddingDispatchPayload::Card(payload), None) => disclosure::reserve_retrieval(
                &self.pool,
                &permit,
                &self.region,
                payload,
                None,
                if card_sources.is_empty() {
                    std::slice::from_ref(&self.source)
                } else {
                    card_sources
                },
            )
            .await
            .map_err(retrieval_query_reservation::RetrievalQuerySourceError::Disclosure),
            _ => unreachable!("query call and dispatch payload are constructed together"),
        };
        let disclosure_id = match disclosure {
            Ok(disclosure_id) => disclosure_id,
            Err(_) => {
                self.finalize_budgeted_ledger_only(
                    tenant_id,
                    model_call_id,
                    provider_budget_reservation_id,
                    Duration::ZERO,
                    ErrorCode::Internal,
                )
                .await?;
                return Err(ErrorCode::Internal);
            }
        };
        Ok(PreparedEmbeddingDispatch {
            admission,
            payload: dispatch_payload.into_payload(),
            permit,
            disclosure_id,
            model_call_id,
            provider_budget_reservation_id,
        })
    }

    /// The full §7.3/§7.4/§19 sequence for one real call: pre-flight validate → policy/health
    /// admission → mint `EgressPermit` → reserve the `ModelCallLedger` row → reserve the
    /// authoritative persistent provider budget → reserve disclosure provenance → mark the
    /// budget dispatched → `HttpExternalCall::call` → finalize disclosure → parse+validate the
    /// response → record §41.2 metrics → finalize the model-call ledger → settle the budget.
    ///
    /// Empty `texts` short-circuits before any of that — no permit, no ledger row, no network
    /// call (`validate_embedding_batch`'s own doc: a zero-item batch is never worth a round
    /// trip, and §7.4's ledger has nothing truthful to record for a call that never happened).
    /// Dimension is still checked first even for an empty batch (§19 "Incompatible Model
    /// Change") — `validate_embedding_batch` itself orders it that way.
    async fn embed(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        data_class: DataClass,
        query_call: Option<(&RetrievalQueryCallContext<'_>, &[SealedRetrievalQuery])>,
        texts: &[&str],
        card_sources: &[DisclosureSource],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        self.embed_outcome(
            tenant_id,
            dimension,
            data_class,
            query_call,
            texts,
            card_sources,
        )
        .await
        .map_err(ExternalCallError::error_code)
    }

    async fn embed_outcome(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        data_class: DataClass,
        query_call: Option<(&RetrievalQueryCallContext<'_>, &[SealedRetrievalQuery])>,
        texts: &[&str],
        card_sources: &[DisclosureSource],
    ) -> Result<EmbeddingBatch, ExternalCallError> {
        validate_embedding_batch(&self.model, dimension, texts)
            .map_err(ExternalCallError::Failed)?;
        // ADR-0068 D-F: one request never carries more inputs than the provider accepts; card
        // calls are split by `embed_card_batches`, so only an oversized query batch reaches this.
        if texts.len() > self.model.max_batch_items.get() as usize {
            return Err(ExternalCallError::Failed(ErrorCode::InvalidInput));
        }
        if texts.is_empty() {
            return Ok(EmbeddingBatch {
                dimension,
                vectors: Vec::new(),
                input_tokens: 0,
            });
        }

        // §19.1 `ModelCallLedger.input_tokens` doc: provider-reported when available, this
        // crate's own char-count estimate otherwise. Doubles as the admission request's
        // `estimated_input_tokens` (§19 Admission Controller field 1) and as the fallback
        // token count for every exit branch below that never gets a provider-reported number.
        let estimated_input_tokens: u64 = texts.iter().map(|t| t.chars().count() as u64).sum();

        let region_label = metrics_region(&self.region);
        let dispatch = self
            .prepare_embedding_dispatch(
                tenant_id,
                dimension,
                data_class,
                query_call,
                texts,
                estimated_input_tokens,
                card_sources,
            )
            .await
            .map_err(ExternalCallError::Failed)?;

        let (response_bytes, latency) = self
            .call_and_finalize_disclosure(
                tenant_id,
                &dispatch.permit,
                &dispatch.payload,
                dispatch.disclosure_id,
                dispatch.model_call_id,
                dispatch.provider_budget_reservation_id,
                region_label,
                estimated_input_tokens,
                &dispatch.admission,
            )
            .await?;

        // §19 Failure Tests: "provider returns fewer docs" / "duplicate document result" /
        // "malformed response" must all be rejected, not silently accepted with zero-filled
        // gaps — see `parse_embedding_response`'s own doc.
        let batch_result = parse_embedding_response(
            &response_bytes,
            texts.len(),
            dimension,
            estimated_input_tokens,
        );
        dispatch.admission.observe(
            if batch_result.is_ok() {
                ProviderCallOutcome::Success
            } else {
                ProviderCallOutcome::MalformedResponse
            }
            .health_state(),
        );

        // §41.2 result-label altitude: a malformed/short/duplicate provider *content* problem
        // is still "ok" here — the transport call itself succeeded (2xx); see
        // `health::ProviderCallOutcome::metric_result_label`'s doc for the identical bucketing.
        let (metric_tokens, ledger_outcome, ledger_error_class) = match &batch_result {
            Ok(batch) => (
                batch.input_tokens,
                model_call_ledger::ModelCallOutcome::Succeeded,
                None,
            ),
            Err(err) => (
                estimated_input_tokens,
                model_call_ledger::ModelCallOutcome::Failed,
                Some(format!("{err:?}")),
            ),
        };
        self.record_call_outcome(
            tenant_id,
            dispatch.model_call_id,
            dispatch.provider_budget_reservation_id,
            region_label,
            "ok",
            metric_tokens,
            latency,
            ledger_outcome,
            ledger_error_class,
        )
        .await
        .map_err(ExternalCallError::Failed)?;

        batch_result.map_err(ExternalCallError::Failed)
    }

    async fn mark_embedding_dispatched(
        &self,
        tenant_id: TenantId,
        reservation_id: uuid::Uuid,
        permit: &egress::EgressPermit,
    ) -> Result<(), ErrorCode> {
        if permit.is_expired(Instant::now()) {
            return Err(ErrorCode::CostBudgetExceeded);
        }
        provider_budget::mark_provider_budget_dispatched(&self.pool, tenant_id, reservation_id)
            .await?;
        Ok(())
    }

    /// §41.2 transport-status bucket for a guarded call that never returned a body.
    fn transport_failure_label(error: ExternalCallError) -> (&'static str, ProviderCallOutcome) {
        match error {
            ExternalCallError::TimedOut
            | ExternalCallError::Failed(ErrorCode::ProviderTransient) => {
                ("timeout", ProviderCallOutcome::Timeout)
            }
            ExternalCallError::Failed(ErrorCode::ProviderRateLimited) => {
                ("http_429", ProviderCallOutcome::Http429)
            }
            ExternalCallError::Failed(ErrorCode::WaitingKey | ErrorCode::Unauthorized) => {
                ("http_401", ProviderCallOutcome::Http401)
            }
            ExternalCallError::Failed(ErrorCode::ProviderPermanent) => {
                ("http_5xx", ProviderCallOutcome::MalformedResponse)
            }
            other => {
                debug_assert!(
                    false,
                    "unexpected transport ErrorCode reaching the §41.2 result-label \
                     match: {other:?} — add an explicit arm rather than folding it \
                     into a guess"
                );
                ("http_5xx", ProviderCallOutcome::MalformedResponse)
            }
        }
    }

    /// `HttpExternalCall::call_timed` plus its two immediate, always-run obligations: finalize the
    /// disclosure row (§53 INV-3, best-effort, same as before) and — on a transport-level
    /// failure only — record the §41.2 metrics / §19.1 ledger tail via
    /// [`Self::record_call_outcome`] before propagating the error (a transport failure has no
    /// response body left to parse, so [`Self::embed`] cannot run its own success-path
    /// recording on this branch). Returns the response body and measured latency on success,
    /// for [`Self::embed`] to parse/validate and record itself.
    #[allow(clippy::too_many_arguments)]
    async fn call_and_finalize_disclosure(
        &self,
        tenant_id: TenantId,
        permit: &egress::EgressPermit,
        payload: &AuthorizedEgressPayload,
        disclosure_id: uuid::Uuid,
        model_call_id: uuid::Uuid,
        provider_budget_reservation_id: uuid::Uuid,
        region_label: metrics::Region,
        estimated_input_tokens: u64,
        admitted: &EmbeddingAdmission<'_>,
    ) -> Result<(Vec<u8>, Duration), ExternalCallError> {
        if let Err(err) = self
            .mark_embedding_dispatched(tenant_id, provider_budget_reservation_id, permit)
            .await
        {
            let _ = disclosure::finalize_retrieval(
                &self.pool,
                tenant_id.0,
                disclosure_id,
                DisclosureOutcome::Failed,
                DeletionCapability::Unknown,
            )
            .await;
            self.finalize_budgeted_ledger_only(
                tenant_id,
                model_call_id,
                provider_budget_reservation_id,
                Duration::ZERO,
                err,
            )
            .await
            .map_err(ExternalCallError::Failed)?;
            return Err(ExternalCallError::Failed(err));
        }
        let started_at = Instant::now();
        let call_result = if permit.is_expired(started_at) {
            Err(ExternalCallError::Failed(ErrorCode::CostBudgetExceeded))
        } else {
            // dep: DashScope — guarded embedding transport call.
            self.transport.call_timed(permit, payload).await
        };
        let latency = started_at.elapsed();

        let outcome = match &call_result {
            Ok(_) => DisclosureOutcome::Success,
            Err(ExternalCallError::Failed(ErrorCode::Forbidden)) => DisclosureOutcome::Denied,
            Err(_) => DisclosureOutcome::Failed,
        };
        // Best-effort: a finalize failure must not mask the call's own result (§53 INV-3's
        // stale-reservation sweep is the backstop for a ledger row this can't close).
        let _ = disclosure::finalize_retrieval(
            &self.pool,
            tenant_id.0,
            disclosure_id,
            outcome,
            DeletionCapability::Unknown,
        )
        .await;

        match call_result {
            Ok(bytes) => Ok((bytes, latency)),
            Err(ExternalCallError::Failed(
                err @ (ErrorCode::Internal | ErrorCode::Forbidden | ErrorCode::CostBudgetExceeded),
            )) => {
                // These local failures precede provider network I/O. The
                // persistent budget was deliberately marked dispatched before invoking the
                // transport and therefore settles conservatively as consumed even when the
                // transport rejects locally. Metrics still omit these from §41.2's frozen set,
                // while the already-reserved model-call ledger is closed for §53 INV-3.
                self.finalize_budgeted_ledger_only(
                    tenant_id,
                    model_call_id,
                    provider_budget_reservation_id,
                    latency,
                    err,
                )
                .await
                .map_err(ExternalCallError::Failed)?;
                Err(ExternalCallError::Failed(err))
            }
            Err(error) => {
                let err = error.error_code();
                // Transport-level failure: the call never reached "2xx with a body", so the
                // §41.2 result label is the transport-status bucket, not "ok" (contrast the
                // content-only failures `embed` itself handles, which health.rs's own doc
                // buckets as "ok"). `Internal`/`Forbidden` are handled in the arm above and
                // never reach this match.
                let (result_label, outcome) = Self::transport_failure_label(error);
                admitted.observe(outcome.health_state());
                // §19.1 `ModelCallLedger.input_tokens`: "provider-reported when available,
                // this crate's own char-count estimate otherwise" — a rate-limit/401/5xx/
                // timeout response carries no provider-reported `usage` at all (there is no
                // parsed body), so the estimate is what §19.1 calls for here, not `0`. `0`
                // stays reserved for [`Self::finalize_ledger_only`]'s Internal/Forbidden
                // branch, where the request was never attempted at all.
                self.record_call_outcome(
                    tenant_id,
                    model_call_id,
                    provider_budget_reservation_id,
                    region_label,
                    result_label,
                    estimated_input_tokens,
                    latency,
                    model_call_ledger::ModelCallOutcome::Failed,
                    Some(format!("{err:?}")),
                )
                .await
                .map_err(ExternalCallError::Failed)?;
                Err(error)
            }
        }
    }

    /// §53 INV-3's ledger-close obligation for a call that never reached the provider at all
    /// (`Internal`/`Forbidden` — see the caller's own doc). Deliberately does not call
    /// [`metrics::record_provider_call`]: §41.2's `retrieval_provider_requests_total.result`
    /// set is frozen at six provider-call outcomes, and neither of these is one.
    async fn finalize_ledger_only(
        &self,
        tenant_id: TenantId,
        model_call_id: uuid::Uuid,
        latency: Duration,
        err: ErrorCode,
    ) -> Result<(), ErrorCode> {
        let latency_ms = i32::try_from(latency.as_millis()).unwrap_or(i32::MAX);
        model_call_ledger::finalize_call(
            &self.pool,
            tenant_id.0,
            model_call_id,
            model_call_ledger::ModelCallOutcome::Failed,
            &model_call_ledger::FinalizeCall {
                input_tokens: Some(0),
                latency_ms: Some(latency_ms),
                error_class: Some(format!("{err:?}")),
                ..Default::default()
            },
        )
        .await
        .map_err(|_| ErrorCode::Internal)?;
        Ok(())
    }

    /// Closes a budgeted pre-send/local failure in one database transaction. The ledger may
    /// already be terminal on a dispatch-mark conflict; settlement remains idempotent and uses
    /// the durable dispatch fact rather than the caller's interpretation of the failure.
    async fn finalize_budgeted_ledger_only(
        &self,
        tenant_id: TenantId,
        model_call_id: uuid::Uuid,
        provider_budget_reservation_id: uuid::Uuid,
        latency: Duration,
        err: ErrorCode,
    ) -> Result<(), ErrorCode> {
        let latency_ms = i32::try_from(latency.as_millis()).unwrap_or(i32::MAX);
        provider_budget::finalize_and_settle_provider_budget(
            &self.pool,
            tenant_id,
            provider_budget_reservation_id,
            model_call_id,
            model_call_ledger::ModelCallOutcome::Failed,
            &model_call_ledger::FinalizeCall {
                input_tokens: Some(0),
                latency_ms: Some(latency_ms),
                error_class: Some(format!("{err:?}")),
                ..Default::default()
            },
        )
        .await?;
        Ok(())
    }

    /// §41.2 metrics + §19.1 `ModelCallLedger.finalize()` for one completed call — the shared
    /// tail both [`Self::embed`] exit branches (transport failure, and transport success
    /// regardless of whether the response then parsed/validated) run.
    #[allow(clippy::too_many_arguments)]
    async fn record_call_outcome(
        &self,
        tenant_id: TenantId,
        model_call_id: uuid::Uuid,
        provider_budget_reservation_id: uuid::Uuid,
        region_label: metrics::Region,
        result_label: &'static str,
        tokens: u64,
        latency: Duration,
        outcome: model_call_ledger::ModelCallOutcome,
        error_class: Option<String>,
    ) -> Result<(), ErrorCode> {
        metrics::record_provider_call(
            metrics::Provider::DashScope,
            admission::RetrievalPurpose::Embedding,
            region_label,
            result_label,
            tokens,
            0,
            metrics::Currency::Cny,
            latency.as_secs_f64(),
        );
        let latency_ms = i32::try_from(latency.as_millis()).unwrap_or(i32::MAX);
        provider_budget::finalize_and_settle_provider_budget(
            &self.pool,
            tenant_id,
            provider_budget_reservation_id,
            model_call_id,
            outcome,
            &model_call_ledger::FinalizeCall {
                input_tokens: Some(tokens as i64),
                latency_ms: Some(latency_ms),
                error_class,
                ..Default::default()
            },
        )
        .await?;
        Ok(())
    }

    /// ADR-0068 D-F: one real request per consecutive slice of at most `max_batch_items` cards,
    /// each through [`Self::embed`] — so each slice is its own budget reservation, ledger row and
    /// disclosure, whose sources are that slice's memories (`memory_ids`, aligned with `cards`) or,
    /// without them, this instance's one batch-level source. Every slice is validated before the
    /// first request, so an invalid tail is refused before anything is billed.
    ///
    /// Any failed slice fails the whole call and returns no vectors. Earlier slices stay billed and
    /// their vectors are dropped: the projection worker persists nothing before it holds a vector
    /// for every card, so its ticket retries whole.
    // ponytail: a retry re-embeds the slices that already succeeded; reusing them needs per-slot persistence,
    // ADR-0068 slice 40d-1b.
    async fn embed_card_batches(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
        memory_ids: Option<&[uuid::Uuid]>,
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = cards.iter().map(SealedRetrievalCard::as_str).collect();
        let cap = self.model.max_batch_items.get() as usize;
        // Dimension first, even for no cards (§19 "Incompatible Model Change"); then every slice.
        validate_embedding_batch(&self.model, dimension, &[])?;
        for chunk in texts.chunks(cap) {
            validate_embedding_batch(&self.model, dimension, chunk)?;
        }
        let mut vectors = Vec::with_capacity(cards.len());
        let mut input_tokens = 0_u64;
        for (slice, chunk) in cards.chunks(cap).enumerate() {
            let range = slice * cap..slice * cap + chunk.len();
            let per_card: Vec<DisclosureSource>;
            let sources: &[DisclosureSource] = match memory_ids {
                Some(ids) => {
                    per_card = ids[range.clone()]
                        .iter()
                        .copied()
                        .map(DisclosureSource::Memory)
                        .collect();
                    &per_card
                }
                None => std::slice::from_ref(&self.source),
            };
            let data_class = chunk
                .iter()
                .map(SealedRetrievalCard::data_class)
                .max()
                .unwrap_or(DataClass::SecretMaterial);
            let batch = self
                .embed(
                    tenant_id,
                    dimension,
                    data_class,
                    None,
                    &texts[range],
                    sources,
                )
                .await?;
            input_tokens = input_tokens.saturating_add(batch.input_tokens);
            vectors.extend(batch.vectors);
        }
        Ok(EmbeddingBatch {
            dimension,
            vectors,
            input_tokens,
        })
    }
}

#[async_trait::async_trait]
impl EmbeddingProvider for DashscopeEmbeddingProvider {
    fn model(&self) -> &EmbeddingModelDescriptor {
        &self.model
    }

    async fn embed_queries(
        &self,
        context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        let texts: Vec<&str> = queries.iter().map(SealedRetrievalQuery::as_str).collect();
        let data_class = queries
            .iter()
            .map(SealedRetrievalQuery::data_class)
            .max()
            .unwrap_or(DataClass::SecretMaterial);
        self.embed(
            context.authorization().tenant_id(),
            dimension,
            data_class,
            Some((context, queries)),
            &texts,
            &[],
        )
        .await
    }

    async fn embed_queries_timed(
        &self,
        context: &RetrievalQueryCallContext<'_>,
        dimension: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ExternalCallError> {
        let texts: Vec<&str> = queries.iter().map(SealedRetrievalQuery::as_str).collect();
        let data_class = queries
            .iter()
            .map(SealedRetrievalQuery::data_class)
            .max()
            .unwrap_or(DataClass::SecretMaterial);
        self.embed_outcome(
            context.authorization().tenant_id(),
            dimension,
            data_class,
            Some((context, queries)),
            &texts,
            &[],
        )
        .await
    }

    async fn embed_cards(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        self.embed_card_batches(tenant_id, dimension, cards, None)
            .await
    }

    async fn embed_cards_for_memories(
        &self,
        tenant_id: TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
        memory_ids: &[uuid::Uuid],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        if memory_ids.len() != cards.len() || memory_ids.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        self.embed_card_batches(tenant_id, dimension, cards, Some(memory_ids))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{BTreeMap, BTreeSet};
    use std::num::NonZeroU32;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use humaux_adapters::postgres::RuntimeDbPool;
    use humaux_adapters::retrieval_embedding_rpc::{
        GatewayRetrievalEmbeddingRegistrations, RegisterCall,
    };
    use humaux_application::query_embedding_execution::{
        ClaimOutcome, QueryEmbeddingCalls, StoredOutcome,
    };
    use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
    use humaux_domain::ids::{UserId, WorkspaceId};
    use humaux_local_secret_scan::{LocalSecretScanner, LocalSecretScannerConfig};
    use humaux_projection::card::{
        CardBudget, CardBuildOutcome, CardInput, EgressDisposition, build_card,
    };
    use humaux_retrieval::request::{RetrievalIntent, build_request};
    use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
    use postgres::{Client, NoTls};

    struct DeterministicEmbeddingTransport {
        calls: AtomicUsize,
        payloads: Mutex<Vec<Vec<u8>>>,
        forced_error: Mutex<Option<ErrorCode>>,
        pre_send_probe: Mutex<Option<(String, uuid::Uuid, uuid::Uuid)>>,
        observed_sources_before_send: AtomicUsize,
        /// Answer every call with `data` in reverse input order (indices stay true).
        reverse_data: AtomicBool,
        schema_version: Mutex<Option<u16>>,
        /// 1-based call number whose second item claims index 0 (a duplicate); 0 = never.
        duplicate_index_on_call: AtomicUsize,
    }

    /// The vector this transport returns for `text`: a pure function of the input bytes, so a
    /// vector delivered to the wrong card is detectable.
    fn text_vector(text: &str, dimension: usize) -> Vec<f32> {
        vec![text.bytes().map(f32::from).sum(); dimension]
    }

    impl DeterministicEmbeddingTransport {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                payloads: Mutex::new(Vec::new()),
                forced_error: Mutex::new(None),
                pre_send_probe: Mutex::new(None),
                observed_sources_before_send: AtomicUsize::new(0),
                reverse_data: AtomicBool::new(false),
                schema_version: Mutex::new(None),
                duplicate_index_on_call: AtomicUsize::new(0),
            }
        }

        fn arm_pre_send_probe(
            &self,
            owner_dsn: String,
            tenant_id: uuid::Uuid,
            logical_call_id: uuid::Uuid,
        ) {
            *self.pre_send_probe.lock().expect("probe mutex") =
                Some((owner_dsn, tenant_id, logical_call_id));
        }

        fn force_next_error(&self, error: ErrorCode) {
            *self.forced_error.lock().expect("forced error mutex") = Some(error);
        }
    }

    #[async_trait::async_trait]
    impl ExternalCall for DeterministicEmbeddingTransport {
        async fn call(
            &self,
            permit: &egress::EgressPermit,
            payload: &AuthorizedEgressPayload,
        ) -> Result<Vec<u8>, ErrorCode> {
            if permit.payload_sha256() != payload.sha256()
                || permit.purpose() != PrivateDataPurpose::RetrievalEmbedding
            {
                return Err(ErrorCode::Forbidden);
            }
            let value: serde_json::Value =
                serde_json::from_slice(payload.bytes()).map_err(|_| ErrorCode::Internal)?;
            let inputs: Vec<String> = value["input"]
                .as_array()
                .ok_or(ErrorCode::Internal)?
                .iter()
                .map(|input| input.as_str().unwrap_or_default().to_owned())
                .collect();
            let input_len = inputs.len();
            let dimension = value["dimensions"].as_u64().ok_or(ErrorCode::Internal)? as usize;
            let pre_send_probe = { self.pre_send_probe.lock().expect("probe mutex").take() };
            if let Some((dsn, tenant_id, logical_call_id)) = pre_send_probe {
                let count = tokio::task::spawn_blocking(move || {
                    let mut client =
                        // dep: PostgreSQL(owner) — connects with the fixture's owner DSN (`HUMAUX_TEST_PG_DSN`).
                        Client::connect(&dsn, NoTls).map_err(|_| ErrorCode::Internal)?;
                    Ok::<i64, ErrorCode>(
                        client
                            .query_one(
                                "SELECT count(*) FROM private.retrieval_query_sources q \
                                 JOIN ops.data_disclosure_sources s ON s.query_source_id=q.query_source_id \
                                 WHERE q.tenant_id=$1 AND q.logical_call_id=$2",
                                &[&tenant_id, &logical_call_id],
                            )
                            .map_err(|_| ErrorCode::Internal)?
                            .get(0),
                    )
                })
                .await
                .map_err(|_| ErrorCode::Internal)??;
                self.observed_sources_before_send
                    .store(count as usize, Ordering::SeqCst);
            }
            let call_no = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.payloads
                .lock()
                .expect("payload mutex")
                .push(payload.bytes().to_vec());
            if let Some(error) = self.forced_error.lock().expect("forced error mutex").take() {
                return Err(error);
            }
            let mut data: Vec<serde_json::Value> = inputs
                .iter()
                .enumerate()
                .map(|(index, input)| {
                    serde_json::json!({
                        "embedding": text_vector(input, dimension),
                        "index": index
                    })
                })
                .collect();
            if self.duplicate_index_on_call.load(Ordering::SeqCst) == call_no && input_len > 1 {
                data[1]["index"] = serde_json::json!(0);
            }
            if self.reverse_data.load(Ordering::SeqCst) {
                data.reverse();
            }
            let mut response = serde_json::json!({
                "data": data,
                "usage": {"total_tokens": input_len}
            });
            if let Some(version) = *self.schema_version.lock().expect("schema version mutex") {
                response["schema_version"] = serde_json::json!(version);
            }
            serde_json::to_vec(&response).map_err(|_| ErrorCode::Internal)
        }
    }

    struct QueryProviderHandle {
        rt: tokio::runtime::Runtime,
        pool: Option<RetrievalWorkerDbPool>,
        admin: Client,
        tenant_id: uuid::Uuid,
        user_id: uuid::Uuid,
        workspace_id: uuid::Uuid,
        evidence_id: uuid::Uuid,
        owner_dsn: String,
    }

    /// §79.2: seeds one throwaway tenant on the isolated database CI provides
    /// (`HUMAUX_TEST_PG_DSN` owner, `HUMAUX_RETRIEVAL_WORKER_PG_DSN` role); no machine-local
    /// target is pinned, so a standard environment runs it instead of skipping.
    struct QueryProviderFixture;

    fn seed_query_provider_budget_limits(
        admin: &mut Client,
        tenant_id: uuid::Uuid,
    ) -> Result<(), DbFixtureSkipReason> {
        for (row_tenant, region, purpose) in [
            (None, None, None),
            (None, Some("cn-hangzhou"), None),
            (Some(tenant_id), None, None),
            (Some(tenant_id), None, Some("RETRIEVAL_EMBEDDING")),
        ] {
            admin
                // dep: PostgreSQL(owner) — seeds control.retrieval_provider_admission_limits so the query provider fixture never rate-limits itself.
                .execute(
                    "INSERT INTO control.retrieval_provider_admission_limits \
                       (tenant_id,provider_id,region,purpose,tpm_limit,rpm_limit,effective_from) \
                     VALUES($1,'dashscope',$2,$3,1000000000,1000000000, \
                            clock_timestamp()-interval '1 second') \
                     ON CONFLICT (provider_id,region,tenant_id,purpose) \
                       WHERE effective_to IS NULL \
                     DO UPDATE SET tpm_limit=EXCLUDED.tpm_limit,rpm_limit=EXCLUDED.rpm_limit",
                    &[&row_tenant, &region, &purpose],
                )
                .map_err(|error| {
                    DbFixtureSkipReason::IsolationSetupFailed(format!(
                        "query provider budget limit seed failed: {error}"
                    ))
                })?;
        }
        Ok(())
    }

    fn seed_query_provider_tenant(admin: &mut Client) -> Result<uuid::Uuid, DbFixtureSkipReason> {
        let tenant_id = admin
            .query_one(
                "INSERT INTO control.tenants(name) VALUES('query provider SUT fixture') \
                 RETURNING tenant_id",
                &[],
            )
            .map_err(|error| DbFixtureSkipReason::IsolationSetupFailed(error.to_string()))?
            .get(0);
        seed_query_provider_budget_limits(admin, tenant_id)?;
        Ok(tenant_id)
    }

    impl DbIntegrationFixture for QueryProviderFixture {
        type Handle = QueryProviderHandle;

        fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
            let owner_dsn = std::env::var("HUMAUX_TEST_PG_DSN")
                .map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
            let retrieval_dsn = std::env::var("HUMAUX_RETRIEVAL_WORKER_PG_DSN").map_err(|_| {
                DbFixtureSkipReason::IsolationSetupFailed(
                    "HUMAUX_RETRIEVAL_WORKER_PG_DSN (role_retrieval_worker LOGIN DSN) is not set"
                        .into(),
                )
            })?;
            let mut handle = seeded_provider_handle(owner_dsn, retrieval_dsn)?;
            // These tests write `ops.data_disclosures`; a shared hold lets
            // `disclosure_ledger::guard_trigger_rejects_truncate` take its exclusive TRUNCATE
            // lock only while none of them runs (`DISCLOSURE_LEDGER_ADVISORY_LOCK` doc).
            handle
                .admin
                // dep: PostgreSQL(owner) — session-level shared advisory lock, released when the handle's connection closes.
                .execute(
                    "SELECT pg_advisory_lock_shared($1)",
                    &[&humaux_testkit::DISCLOSURE_LEDGER_ADVISORY_LOCK],
                )
                .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
            Ok(handle)
        }
    }

    /// Seeds one throwaway tenant (with its user, workspace, membership, reasoning domain,
    /// Evidence and admission limits) and opens the role-scoped pool.
    fn seeded_provider_handle(
        owner_dsn: String,
        retrieval_dsn: String,
    ) -> Result<QueryProviderHandle, DbFixtureSkipReason> {
        // dep: PostgreSQL(owner) — admin connection used to seed the query-provider integration fixture.
        let mut admin = Client::connect(&owner_dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let ready: bool = admin
            .query_one(
                "SELECT to_regclass('private.retrieval_query_sources') IS NOT NULL \
                   AND EXISTS (SELECT 1 FROM information_schema.columns \
                     WHERE table_schema='private' AND table_name='retrieval_query_sources' \
                       AND column_name='query_ordinal')",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !ready {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "migration 0118 is not applied".into(),
            ));
        }
        // dep: PostgreSQL(role_retrieval_worker) — connects to verify the worker role identity guard before the fixture proceeds.
        let role_ok: bool = Client::connect(&retrieval_dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?
            .query_one(
                "SELECT session_user='role_retrieval_worker' AND current_user='role_retrieval_worker' \
                   AND NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user)",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !role_ok {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "retrieval worker role identity mismatch".into(),
            ));
        }
        let tenant_id = seed_query_provider_tenant(&mut admin)?;
        admin
            .execute(
                "INSERT INTO control.egress_policies (tenant_id, private_retrieval_external_allowed) VALUES ($1, true)",
                &[&tenant_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let user_id = uuid::Uuid::now_v7();
        admin
            // dep: PostgreSQL(owner) — seeds control.users for the query-provider fixture.
            .execute(
                "INSERT INTO control.users(user_id,state) VALUES($1,'ACTIVE')",
                &[&user_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let workspace_id: uuid::Uuid = admin
            .query_one(
                "INSERT INTO control.workspaces(tenant_id,name) VALUES($1,'query provider workspace') RETURNING workspace_id",
                &[&tenant_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        admin
            // dep: PostgreSQL(owner) — seeds control.memberships for the query-provider fixture.
            .execute(
                "INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES($1,$2,'member','ACTIVE')",
                &[&tenant_id, &user_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let domain_id: uuid::Uuid = admin
            .query_one(
                "INSERT INTO control.private_reasoning_domains(tenant_id,name) VALUES($1,'query provider domain') RETURNING reasoning_domain_id",
                &[&tenant_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let evidence_id: uuid::Uuid = admin
            .query_one(
                "INSERT INTO private.evidence_objects \
                   (tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
                 VALUES($1,'EVENT',$2,'PRIVATE','AuthenticatedAgent','TENANT_SHARED',$3) RETURNING evidence_id",
                &[&tenant_id, &vec![11_u8; 32], &domain_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        admin
            // dep: PostgreSQL(owner) — seeds private.events for the query-provider fixture.
            .execute(
                "INSERT INTO private.events(event_id,event_kind,payload) VALUES($1,'TOOL_CALL','{}'::jsonb)",
                &[&evidence_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        // dep: PostgreSQL(role_retrieval_worker) — opens the role-scoped connection for `isolate`
        let pool = rt
            .block_on(RetrievalWorkerDbPool::connect(&retrieval_dsn))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        Ok(QueryProviderHandle {
            rt,
            pool: Some(pool),
            admin,
            tenant_id,
            user_id,
            workspace_id,
            evidence_id,
            owner_dsn,
        })
    }

    fn fixture_scanner() -> LocalSecretScanner {
        LocalSecretScanner::new(LocalSecretScannerConfig {
            executable: PathBuf::from(
                std::env::var("HUMAUX_TEST_GITLEAKS_BIN")
                    .expect("provider SUT fixture requires HUMAUX_TEST_GITLEAKS_BIN"),
            ),
            expected_version: std::env::var("HUMAUX_TEST_GITLEAKS_VERSION")
                .expect("provider SUT fixture requires HUMAUX_TEST_GITLEAKS_VERSION"),
            expected_executable_sha256: std::env::var("HUMAUX_TEST_GITLEAKS_SHA256")
                .expect("provider SUT fixture requires HUMAUX_TEST_GITLEAKS_SHA256"),
            timeout: Duration::from_secs(5),
            max_payload_bytes: 64 * 1024,
            finding_exit_code: 1,
        })
        .expect("pinned scanner fixture")
    }

    fn sealed_query_fixture(text: &str) -> SealedRetrievalQuery {
        let scanner = fixture_scanner();
        let profile =
            humaux_retrieval::request::resolve_registered_retrieval_profile(&BTreeMap::new())
                .expect("registered profile");
        let request = build_request(
            RetrievalIntent::new(text.to_owned(), vec![], BTreeSet::new(), BTreeSet::new())
                .expect("text intent"),
            &profile,
        )
        .expect("trusted request");
        scanner
            .seal_query(&request.trusted_query().expect("text query"))
            .expect("clean sealed query")
    }

    fn query_provider_and_authorization(
        handle: &mut QueryProviderHandle,
        transport: Arc<DeterministicEmbeddingTransport>,
    ) -> (DashscopeEmbeddingProvider, AuthorizationScope, WorkspaceId) {
        let provider = DashscopeEmbeddingProvider::with_transport(
            transport,
            handle.pool.take().expect("retrieval pool"),
            ProcessorId(uuid::Uuid::now_v7()),
            EmbeddingModelDescriptor {
                model_id: crate::contract::ModelId("text-embedding-v4".into()),
                model_revision: "fixture".into(),
                dimension_options: vec![2],
                max_input_tokens: 128,
                max_batch_items: NonZeroU32::new(3).expect("non-zero cap"),
                batch_supported: true,
                dense_supported: true,
                sparse_supported: false,
            },
            "cn-hangzhou",
            DisclosureSource::Evidence(handle.evidence_id),
        );
        let workspace_id = WorkspaceId(handle.workspace_id);
        let authorization = AuthorizationScope::new(
            TenantId(handle.tenant_id),
            PrincipalId(uuid::Uuid::now_v7()),
            Some(UserId(handle.user_id)),
            BoundedSet::new([workspace_id]).expect("bounded workspace"),
        );
        (provider, authorization, workspace_id)
    }

    fn assert_provider_budget_state(
        handle: &mut QueryProviderHandle,
        request_id: uuid::Uuid,
        expected_status: &str,
        expected_dispatched: bool,
    ) {
        let row = handle
            .admin
            .query_one(
                "SELECT b.status,b.dispatched_at IS NOT NULL,count(a.limit_id) \
                 FROM ops.model_call_ledger l \
                 JOIN ops.retrieval_provider_budget_reservations b \
                   ON b.tenant_id=l.tenant_id AND b.model_call_id=l.model_call_id \
                 JOIN ops.retrieval_provider_budget_allocations a \
                   ON a.tenant_id=b.tenant_id AND a.reservation_id=b.reservation_id \
                 WHERE l.tenant_id=$1 AND l.request_id=$2 \
                 GROUP BY b.status,b.dispatched_at",
                &[&handle.tenant_id, &request_id],
            )
            .expect("one provider budget reservation for request");
        assert_eq!(row.get::<_, String>(0), expected_status);
        assert_eq!(row.get::<_, bool>(1), expected_dispatched);
        assert_eq!(row.get::<_, i64>(2), 4);
    }

    fn trusted_query_context<'a>(
        authorization: &'a AuthorizationScope,
        workspace_id: WorkspaceId,
    ) -> (uuid::Uuid, uuid::Uuid, RetrievalQueryCallContext<'a>) {
        let request_id = uuid::Uuid::now_v7();
        let logical_call_id = uuid::Uuid::now_v7();
        let context = RetrievalQueryCallContext::new(
            authorization,
            workspace_id,
            request_id,
            logical_call_id,
            1,
        )
        .expect("trusted query call context");
        (request_id, logical_call_id, context)
    }

    fn claimed_query(
        authorization: &AuthorizationScope,
        workspace_id: WorkspaceId,
    ) -> ClaimedRegistration {
        ClaimedRegistration {
            tenant_id: authorization.tenant_id().0,
            principal_id: authorization.principal().0,
            user_id: authorization.user_id().expect("fixture user").0,
            workspace_id: workspace_id.0,
            request_id: uuid::Uuid::now_v7(),
            logical_call_id: uuid::Uuid::now_v7(),
            attempt_no: 2,
            profile_fingerprint: String::new(),
            expires_at: std::time::SystemTime::now() + Duration::from_secs(5),
        }
    }

    #[test]
    fn worker_query_port_persists_claim_identity() {
        run_db_fixture::<QueryProviderFixture, _>(
            "worker_query_port_persists_claim_identity",
            |mut handle| {
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, authorization, workspace_id) =
                    query_provider_and_authorization(&mut handle, transport.clone());
                let provider: &dyn EmbeddingProvider = &provider;
                let registration = claimed_query(&authorization, workspace_id);
                let binding = provider
                    .bind_query(&authorization, &registration)
                    .expect("bind the claimed identity");
                let query = sealed_query_fixture("claimed query identity");
                let embedded = handle
                    .rt
                    .block_on(provider.embed_bound_query(&binding, 2, &query));
                let rows = handle.admin.query(
                "SELECT principal_id,user_id,workspace_id,request_id,logical_call_id,attempt_no \
                 FROM private.retrieval_query_sources WHERE tenant_id=$1",
                &[&handle.tenant_id],
            ).expect("read the source for the claimed attempt");
                let observed: Vec<_> = rows
                    .iter()
                    .map(|row| {
                        (
                            row.get::<_, uuid::Uuid>(0),
                            row.get::<_, uuid::Uuid>(1),
                            row.get::<_, uuid::Uuid>(2),
                            row.get::<_, uuid::Uuid>(3),
                            row.get::<_, uuid::Uuid>(4),
                            row.get::<_, i32>(5),
                        )
                    })
                    .collect();
                assert_eq!(
                    observed,
                    [(
                        registration.principal_id,
                        registration.user_id,
                        registration.workspace_id,
                        registration.request_id,
                        registration.logical_call_id,
                        registration.attempt_no
                    )],
                    "the single source preserves the claimed identity and attempt"
                );
                assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
                assert!(matches!(embedded, Ok(Some(_))));
            },
        );
    }

    #[test]
    fn worker_query_port_denies_workspace_outside_the_scope_before_disclosure() {
        run_db_fixture::<QueryProviderFixture, _>(
            "worker_query_port_denies_workspace_outside_the_scope_before_disclosure",
            |mut handle| {
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, authorization, _) =
                    query_provider_and_authorization(&mut handle, transport.clone());
                let provider: &dyn EmbeddingProvider = &provider;
                let other: uuid::Uuid = handle.admin.query_one(
                "INSERT INTO control.workspaces(tenant_id,name) VALUES($1,'outside claim workspace scope') RETURNING workspace_id",
                &[&handle.tenant_id],
            ).expect("second workspace in the same tenant").get(0);
                let registration = claimed_query(&authorization, WorkspaceId(other));
                let binding = provider.bind_query(&authorization, &registration);
                let denied = binding.is_none();
                if let Some(binding) = binding {
                    let sealed = sealed_query_fixture("workspace scope probe");
                    let _ = handle
                        .rt
                        .block_on(provider.embed_bound_query(&binding, 2, &sealed));
                }
                let disclosures: i64 = handle
                    .admin
                    .query_one(
                        "SELECT count(*) FROM ops.data_disclosures WHERE tenant_id=$1",
                        &[&handle.tenant_id],
                    )
                    .expect("disclosures for scope probe")
                    .get(0);
                assert_eq!(
                    (denied, transport.calls.load(Ordering::SeqCst), disclosures),
                    (true, 0, 0),
                    "binding outside the authorized workspace must deny with zero transport and disclosures"
                );
            },
        );
    }

    fn assert_failed_ledger_without_budget(
        handle: &mut QueryProviderHandle,
        request_id: uuid::Uuid,
    ) {
        let row = handle
            .admin
            .query_one(
                "SELECT l.status,count(b.reservation_id) \
                 FROM ops.model_call_ledger l \
                 LEFT JOIN ops.retrieval_provider_budget_reservations b \
                   ON b.tenant_id=l.tenant_id AND b.model_call_id=l.model_call_id \
                 WHERE l.tenant_id=$1 AND l.request_id=$2 GROUP BY l.status",
                &[&handle.tenant_id, &request_id],
            )
            .expect("one failed ledger without budget reservation");
        assert_eq!(row.get::<_, String>(0), "FAILED");
        assert_eq!(row.get::<_, i64>(1), 0);
    }

    fn assert_committed_query_provenance(
        handle: &mut QueryProviderHandle,
        authorization: &AuthorizationScope,
        request_id: uuid::Uuid,
        logical_call_id: uuid::Uuid,
        queries: &[SealedRetrievalQuery],
        expected_wire: &[u8],
    ) {
        let rows = handle
            .admin
            .query(
                "SELECT q.query_ordinal,s.ordinal,q.profile_fingerprint,q.classifier_revision, \
                        q.query_sha256,q.query_bytes,q.wire_payload_sha256,q.wire_payload_bytes, \
                        d.payload_sha256,d.payload_bytes,q.principal_id,q.user_id,q.workspace_id, \
                        q.request_id,q.logical_call_id,q.attempt_no,s.source_kind \
                 FROM private.retrieval_query_sources q \
                 JOIN ops.data_disclosure_sources s ON s.query_source_id=q.query_source_id \
                 JOIN ops.data_disclosures d ON d.disclosure_id=s.disclosure_id \
                 WHERE q.tenant_id=$1 AND q.logical_call_id=$2 ORDER BY q.query_ordinal",
                &[&handle.tenant_id, &logical_call_id],
            )
            .expect("read committed pre-send provenance");
        assert_eq!(rows.len(), queries.len());
        let wire_sha = AuthorizedEgressPayload::new(expected_wire.to_vec()).sha256();
        for (ordinal, (row, query)) in rows.iter().zip(queries).enumerate() {
            assert_eq!(row.get::<_, i32>(0), ordinal as i32);
            assert_eq!(row.get::<_, i32>(1), ordinal as i32);
            assert_eq!(
                row.get::<_, String>(2),
                query.profile_fingerprint_identity().as_str()
            );
            assert_eq!(row.get::<_, String>(3), query.classifier_revision());
            assert_eq!(row.get::<_, Vec<u8>>(4), query.payload_sha256_bytes());
            assert_eq!(row.get::<_, i64>(5), query.payload_bytes() as i64);
            assert_eq!(row.get::<_, Vec<u8>>(6), wire_sha);
            assert_eq!(row.get::<_, i64>(7), expected_wire.len() as i64);
            assert_eq!(row.get::<_, Vec<u8>>(8), wire_sha);
            assert_eq!(row.get::<_, i64>(9), expected_wire.len() as i64);
            assert_eq!(row.get::<_, uuid::Uuid>(10), authorization.principal().0);
            assert_eq!(row.get::<_, uuid::Uuid>(11), handle.user_id);
            assert_eq!(row.get::<_, uuid::Uuid>(12), handle.workspace_id);
            assert_eq!(row.get::<_, uuid::Uuid>(13), request_id);
            assert_eq!(row.get::<_, uuid::Uuid>(14), logical_call_id);
            assert_eq!(row.get::<_, i32>(15), 1);
            assert_eq!(row.get::<_, String>(16), "RETRIEVAL_QUERY");
        }
    }

    fn query_provenance_counts(handle: &mut QueryProviderHandle) -> (i64, i64, i64) {
        let row = handle
            .admin
            .query_one(
                "SELECT \
                   (SELECT count(*) FROM private.retrieval_query_sources WHERE tenant_id=$1), \
                   (SELECT count(*) FROM ops.data_disclosures WHERE tenant_id=$1), \
                   (SELECT count(*) FROM ops.data_disclosure_sources WHERE tenant_id=$1)",
                &[&handle.tenant_id],
            )
            .expect("query provenance counts");
        (row.get(0), row.get(1), row.get(2))
    }

    fn assert_source_failure_is_presend_and_atomic(
        handle: &mut QueryProviderHandle,
        provider: &DashscopeEmbeddingProvider,
        transport: &DeterministicEmbeddingTransport,
        authorization: &AuthorizationScope,
        workspace_id: WorkspaceId,
        logical_call_id: uuid::Uuid,
        queries: &[SealedRetrievalQuery],
    ) {
        let conflicting_request_id = uuid::Uuid::now_v7();
        let conflicting_logical_call_id = uuid::Uuid::now_v7();
        let mut txn = handle
            .admin
            .transaction()
            .expect("begin second ordinal seed");
        txn.execute(
            "SELECT set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true), \
                    set_config('humaux.principal_id',$3,true)",
            &[
                &handle.tenant_id.to_string(),
                &handle.user_id.to_string(),
                &authorization.principal().0.to_string(),
            ],
        )
        .expect("authorize the test's second ordinal seed");
        assert_eq!(txn.execute(
            "INSERT INTO private.retrieval_query_sources \
               (tenant_id,principal_id,user_id,workspace_id,request_id,logical_call_id,attempt_no,query_ordinal, \
                profile_fingerprint,classifier_revision,data_class,purpose,query_sha256,query_bytes, \
                wire_payload_sha256,wire_payload_bytes,expires_at) \
             SELECT tenant_id,principal_id,user_id,workspace_id,request_id,$3,attempt_no,query_ordinal, \
                    profile_fingerprint,classifier_revision,data_class,purpose,query_sha256,query_bytes, \
                    wire_payload_sha256,wire_payload_bytes,expires_at \
             FROM private.retrieval_query_sources WHERE tenant_id=$1 AND logical_call_id=$2 AND query_ordinal=1",
            &[&handle.tenant_id, &logical_call_id, &conflicting_logical_call_id],
        ).expect("seed only ordinal one"), 1);
        txn.commit()
            .expect("commit the existing ordinal before the attempted batch");
        let before = query_provenance_counts(handle);
        let conflicting_context = RetrievalQueryCallContext::new(
            authorization,
            workspace_id,
            conflicting_request_id,
            conflicting_logical_call_id,
            1,
        )
        .expect("new attempt whose second ordinal already exists");
        let failure = handle
            .rt
            .block_on(provider.embed_queries(&conflicting_context, 2, queries));
        assert_eq!(failure.err(), Some(ErrorCode::Internal));
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            query_provenance_counts(handle),
            before,
            "failed source reservation leaves no source/disclosure residue"
        );
        assert_provider_budget_state(handle, conflicting_request_id, "RELEASED", false);
    }

    #[test]
    fn m05_tenant_opt_out_stops_disclosure_and_transport() {
        run_db_fixture::<QueryProviderFixture, _>("m05_tenant_opt_out", |mut handle| {
            handle.admin.execute(
                "UPDATE control.egress_policies SET private_retrieval_external_allowed = true WHERE tenant_id = $1",
                &[&handle.tenant_id],
            ).expect("seed tenant opt-in");
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let queries = [sealed_query_fixture("policy controlled retrieval query")];
            let (_, _, positive_context) = trusted_query_context(&authorization, workspace_id);
            let positive =
                handle
                    .rt
                    .block_on(provider.embed_queries(&positive_context, 2, &queries));
            let positive_calls = transport.calls.load(Ordering::SeqCst);
            let positive_disclosures: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM ops.data_disclosures WHERE tenant_id = $1",
                    &[&handle.tenant_id],
                )
                .expect("positive disclosure count")
                .get(0);
            assert!(
                positive.is_ok(),
                "opt-in positive control failed: {positive:?}"
            );
            assert_eq!(positive_calls, 1, "opt-in must reach ExternalCall");
            assert_eq!(positive_disclosures, 1, "opt-in must reserve disclosure");

            handle.admin.execute(
                "UPDATE control.egress_policies SET private_retrieval_external_allowed = false WHERE tenant_id = $1",
                &[&handle.tenant_id],
            ).expect("set tenant opt-out");
            let (_, _, negative_context) = trusted_query_context(&authorization, workspace_id);
            let negative =
                handle
                    .rt
                    .block_on(provider.embed_queries(&negative_context, 2, &queries));
            let negative_calls = transport.calls.load(Ordering::SeqCst) - positive_calls;
            let negative_disclosures: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM ops.data_disclosures WHERE tenant_id = $1",
                    &[&handle.tenant_id],
                )
                .expect("negative disclosure count")
                .get::<_, i64>(0)
                - positive_disclosures;
            assert!(
                negative.is_err() && negative_calls == 0 && negative_disclosures == 0,
                "opt-out must reject before ExternalCall and disclosure: result={negative:?}, ExternalCall delta={negative_calls}, disclosure delta={negative_disclosures}"
            );
        });
    }

    #[test]
    fn m05_missing_and_other_tenant_policy_deny_without_side_effects() {
        run_db_fixture::<QueryProviderFixture, _>("m05_isolation", |mut handle| {
            let other: uuid::Uuid = handle.admin.query_one(
                "INSERT INTO control.tenants(name) VALUES ('m05 opposite policy') RETURNING tenant_id", &[],
            ).expect("other tenant").get(0);
            handle.admin.execute(
                "INSERT INTO control.egress_policies (tenant_id, private_retrieval_external_allowed) VALUES ($1, true)", &[&other],
            ).expect("other tenant opt-in");
            handle.admin.execute(
                "UPDATE control.egress_policies SET private_retrieval_external_allowed = false WHERE tenant_id = $1", &[&handle.tenant_id],
            ).expect("current tenant opt-out");
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let queries = [sealed_query_fixture("tenant isolation query")];
            let (memory_ids, cards) = seeded_memory_cards(&mut handle, 1);
            for remove in [false, true] {
                if remove {
                    handle
                        .admin
                        .execute(
                            "DELETE FROM control.egress_policies WHERE tenant_id = $1",
                            &[&handle.tenant_id],
                        )
                        .expect("remove current tenant policy");
                }
                let (_, _, context) = trusted_query_context(&authorization, workspace_id);
                let result = handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries));
                let card_result = handle.rt.block_on(provider.embed_cards_for_memories(
                    TenantId(handle.tenant_id),
                    2,
                    &cards,
                    &memory_ids,
                ));
                let disclosures: i64 = handle
                    .admin
                    .query_one(
                        "SELECT count(*) FROM ops.data_disclosures WHERE tenant_id = $1",
                        &[&handle.tenant_id],
                    )
                    .expect("disclosure count")
                    .get(0);
                assert!(
                    matches!(result, Err(ErrorCode::Forbidden)),
                    "missing={remove} result={result:?}"
                );
                assert!(
                    matches!(card_result, Err(ErrorCode::Forbidden)),
                    "missing={remove} card_result={card_result:?}"
                );
                assert_eq!(
                    transport.calls.load(Ordering::SeqCst),
                    0,
                    "missing={remove}"
                );
                assert_eq!(disclosures, 0, "missing={remove}");
            }
        });
    }

    #[test]
    fn m05_policy_db_failure_denies_without_side_effects() {
        run_db_fixture::<QueryProviderFixture, _>("m05_policy_db_failure", |mut handle| {
            let dsn = std::env::var("HUMAUX_RETRIEVAL_WORKER_PG_DSN").expect("worker DSN");
            let mut settings =
                humaux_adapters::postgres::load_pool_settings(Some("1")).expect("pool settings");
            settings.statement_timeout = Duration::from_millis(300);
            handle.pool = Some(
                handle
                    .rt
                    .block_on(RetrievalWorkerDbPool::connect_with(&dsn, &settings))
                    .expect("worker pool"),
            );
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let queries = [sealed_query_fixture("database failure query")];
            let (_, _, context) = trusted_query_context(&authorization, workspace_id);
            let mut lock = handle.admin.transaction().expect("lock transaction");
            lock.batch_execute("LOCK TABLE control.egress_policies IN ACCESS EXCLUSIVE MODE")
                .expect("policy table lock");
            let result = handle
                .rt
                .block_on(provider.embed_queries(&context, 2, &queries));
            lock.rollback().expect("release policy lock");
            let disclosures: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM ops.data_disclosures WHERE tenant_id = $1",
                    &[&handle.tenant_id],
                )
                .expect("disclosure count")
                .get(0);
            assert!(
                matches!(result, Err(ErrorCode::DependencyUnavailable)),
                "result={result:?}"
            );
            assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
            assert_eq!(disclosures, 0);
        });
    }

    #[test]
    fn dashscope_query_sut_commits_exact_batch_provenance_before_transport() {
        run_db_fixture::<QueryProviderFixture, _>(
            "dashscope_query_provenance_sut",
            |mut handle| {
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, authorization, workspace_id) =
                    query_provider_and_authorization(&mut handle, transport.clone());
                let (request_id, logical_call_id, context) =
                    trusted_query_context(&authorization, workspace_id);
                transport.arm_pre_send_probe(
                    handle.owner_dsn.clone(),
                    handle.tenant_id,
                    logical_call_id,
                );
                let queries = [
                    sealed_query_fixture("first provider query"),
                    sealed_query_fixture("second provider query"),
                ];
                let expected_wire =
                    retrieval_query_reservation::SerializedRetrievalQueryBatch::new(
                        &provider.model.model_id.0,
                        2,
                        &queries,
                    )
                    .expect("deterministic wire serialization")
                    .payload()
                    .bytes()
                    .to_vec();

                let batch = handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries))
                    .expect("actual query SUT succeeds through deterministic transport");
                assert_eq!(batch.vectors.len(), queries.len());
                assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
                assert_provider_budget_state(&mut handle, request_id, "CONSUMED", true);
                assert_eq!(
                    transport
                        .observed_sources_before_send
                        .load(Ordering::SeqCst),
                    queries.len(),
                    "all query source relations must be committed before transport begins",
                );
                assert_eq!(
                    transport.payloads.lock().expect("payload mutex").as_slice(),
                    std::slice::from_ref(&expected_wire),
                );

                assert_committed_query_provenance(
                    &mut handle,
                    &authorization,
                    request_id,
                    logical_call_id,
                    &queries,
                    &expected_wire,
                );
                assert_source_failure_is_presend_and_atomic(
                    &mut handle,
                    &provider,
                    &transport,
                    &authorization,
                    workspace_id,
                    logical_call_id,
                    &queries,
                );
            },
        );
    }

    /// `n` live memories on the fixture's Evidence (a §7.4 `DisclosureSource::Memory` must name a
    /// real row) and one sealed card each; card `i` is titled `batch card {i}`, so every card
    /// text, and with it its [`text_vector`], is distinct while all have the same length.
    fn seeded_memory_cards(
        handle: &mut QueryProviderHandle,
        n: usize,
    ) -> (Vec<uuid::Uuid>, Vec<SealedRetrievalCard>) {
        let scanner = fixture_scanner();
        let mut memory_ids = Vec::with_capacity(n);
        let mut cards = Vec::with_capacity(n);
        for i in 0..n {
            let mut txn = handle.admin.transaction().expect("owner txn");
            let memory_id: uuid::Uuid = txn
                .query_one(
                    "INSERT INTO private.memory_records (tenant_id, memory_type, content, \
                       visibility_class, authority_class, confidence, status, asserted_at) \
                     VALUES ($1, 'NOTE', '{\"title\":\"batch card\"}', 'TENANT_SHARED', \
                       'PrivateKnowledge', 0.9, 'active', now()) RETURNING memory_id",
                    &[&handle.tenant_id],
                )
                .expect("seed memory")
                .get(0);
            // dep: PostgreSQL(owner) — links the fixture memory to the fixture Evidence (§8.6 deferred orphan check).
            txn.execute(
                "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, ordinal) \
                 VALUES ($1, $2, 'PRIMARY', 0)",
                &[&memory_id, &handle.evidence_id],
            )
            .expect("seed memory_evidence");
            txn.commit().expect("commit fixture memory");
            let title = format!("batch card {i}");
            let title_chars = title.chars().count();
            let CardBuildOutcome::Card(card) = build_card(
                CardInput {
                    memory_id: humaux_domain::authority::MemoryId::new(),
                    memory_type: humaux_domain::memory::MemoryType::Fact,
                    data_class: DataClass::Private,
                    egress_disposition: EgressDisposition::PolicyGated,
                    workspace_id: None,
                    topic: None,
                    effective_from: std::time::SystemTime::UNIX_EPOCH,
                    title,
                    key_claim: Some("fixture claim".to_owned()),
                    entities: vec![],
                    evidence_excerpt: Some("fixture evidence".to_owned()),
                },
                CardBudget {
                    max_chars: title_chars,
                },
            ) else {
                panic!("private fixture builds a card")
            };
            memory_ids.push(memory_id);
            cards.push(scanner.seal_card(&card).expect("clean pinned scan"));
        }
        (memory_ids, cards)
    }

    /// The `input` texts of one recorded request body.
    fn payload_inputs(bytes: &[u8]) -> Vec<String> {
        let value: serde_json::Value = serde_json::from_slice(bytes).expect("request JSON");
        value["input"]
            .as_array()
            .expect("input array")
            .iter()
            .map(|input| input.as_str().expect("text input").to_owned())
            .collect()
    }

    /// The three requests of 7 cards under a cap of 3: one SUCCEEDED ledger row each, one
    /// CONSUMED budget reservation each sized to that slice's chars, and one SUCCESS disclosure
    /// each whose sources are that slice's memories in order.
    fn assert_per_request_accounting(
        handle: &mut QueryProviderHandle,
        texts: &[String],
        memory_ids: &[uuid::Uuid],
    ) {
        let slice_chars = |r: std::ops::Range<usize>| -> i64 {
            texts[r].iter().map(|t| t.chars().count() as i64).sum()
        };
        let mut expected_tokens = [slice_chars(0..3), slice_chars(3..6), slice_chars(6..7)];
        expected_tokens.sort_unstable();
        let ledger: i64 = handle
            .admin
            .query_one(
                "SELECT count(*) FROM ops.model_call_ledger WHERE tenant_id=$1",
                &[&handle.tenant_id],
            )
            .expect("ledger count")
            .get(0);
        assert_eq!(ledger, 3, "one ledger row per request");
        let reservations = handle
            .admin
            .query(
                "SELECT l.status, b.status, b.requested_tokens \
                 FROM ops.model_call_ledger l \
                 JOIN ops.retrieval_provider_budget_reservations b \
                   ON b.tenant_id=l.tenant_id AND b.model_call_id=l.model_call_id \
                 WHERE l.tenant_id=$1 ORDER BY b.requested_tokens",
                &[&handle.tenant_id],
            )
            .expect("ledger reservations");
        let reservations: Vec<(String, String, i64)> = reservations
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        assert_eq!(
            reservations,
            expected_tokens
                .iter()
                .map(|tokens| ("SUCCEEDED".to_owned(), "CONSUMED".to_owned(), *tokens))
                .collect::<Vec<_>>(),
            "one reservation per request, sized to that request's chars"
        );

        let disclosures = handle
            .admin
            .query(
                "SELECT d.outcome, array_agg(s.memory_id ORDER BY s.ordinal) \
                 FROM ops.data_disclosures d \
                 JOIN ops.data_disclosure_sources s ON s.disclosure_id=d.disclosure_id \
                 WHERE d.tenant_id=$1 GROUP BY d.disclosure_id, d.outcome",
                &[&handle.tenant_id],
            )
            .expect("disclosures");
        let mut disclosures: Vec<(Option<String>, Vec<uuid::Uuid>)> = disclosures
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        disclosures.sort();
        let mut expected_sources = [
            (Some("SUCCESS".to_owned()), memory_ids[0..3].to_vec()),
            (Some("SUCCESS".to_owned()), memory_ids[3..6].to_vec()),
            (Some("SUCCESS".to_owned()), memory_ids[6..7].to_vec()),
        ];
        expected_sources.sort();
        assert_eq!(
            disclosures, expected_sources,
            "one disclosure per request, naming that request's memories"
        );
    }

    /// ADR-0068 D-F gate `embedding_batches_respect_provider_limit`: 7 cards under a cap of 3 are
    /// exactly three requests (3/3/1) in input order; each is its own SUCCEEDED ledger row, its
    /// own CONSUMED budget reservation sized to that slice's chars, and its own SUCCESS disclosure
    /// naming exactly that slice's memories in order. The transport answers every request in
    /// reverse order, so each card receiving the vector of its own text proves index mapping
    /// across the split. Faults: send one request of 7 (drop the split), or take every slice's
    /// sources from `memory_ids[0..]` ⇒ red.
    #[test]
    fn embedding_batches_respect_provider_limit() {
        run_db_fixture::<QueryProviderFixture, _>("dashscope_card_batches", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            transport.reverse_data.store(true, Ordering::SeqCst);
            let (provider, _, _) = query_provider_and_authorization(&mut handle, transport.clone());
            let (memory_ids, cards) = seeded_memory_cards(&mut handle, 7);
            let texts: Vec<String> = cards.iter().map(|c| c.as_str().to_owned()).collect();

            let batch = handle
                .rt
                .block_on(provider.embed_cards_for_memories(
                    TenantId(handle.tenant_id),
                    2,
                    &cards,
                    &memory_ids,
                ))
                .expect("three bounded requests succeed");

            let sent: Vec<Vec<String>> = transport
                .payloads
                .lock()
                .expect("payload mutex")
                .iter()
                .map(Vec::as_slice)
                .map(payload_inputs)
                .collect();
            assert_eq!(
                sent,
                [
                    texts[0..3].to_vec(),
                    texts[3..6].to_vec(),
                    texts[6..7].to_vec()
                ]
            );
            let expected: Vec<Vec<f32>> = texts.iter().map(|t| text_vector(t, 2)).collect();
            assert_eq!(batch.vectors, expected, "every card gets its own vector");

            assert_per_request_accounting(&mut handle, &texts, &memory_ids);
        });
    }

    /// ADR-0068 D-F response mapping: a later request whose response repeats an index fails the
    /// whole call with no vectors, and the remaining request is never sent; the request that
    /// already succeeded stays on the ledger. Faults: map a response by position instead of
    /// `index`, or continue past a failed slice ⇒ red.
    #[test]
    fn a_duplicate_index_in_a_later_batch_returns_no_vectors() {
        run_db_fixture::<QueryProviderFixture, _>("dashscope_card_batch_dup", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            transport.duplicate_index_on_call.store(2, Ordering::SeqCst);
            let (provider, _, _) = query_provider_and_authorization(&mut handle, transport.clone());
            let (memory_ids, cards) = seeded_memory_cards(&mut handle, 7);

            let result = handle.rt.block_on(provider.embed_cards_for_memories(
                TenantId(handle.tenant_id),
                2,
                &cards,
                &memory_ids,
            ));

            assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
            assert_eq!(
                transport.calls.load(Ordering::SeqCst),
                2,
                "the third request is never sent"
            );
            let statuses: Vec<String> = handle
                .admin
                .query(
                    "SELECT status FROM ops.model_call_ledger WHERE tenant_id=$1 ORDER BY status",
                    &[&handle.tenant_id],
                )
                .expect("ledger statuses")
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert_eq!(statuses, ["FAILED", "SUCCEEDED"]);
        });
    }

    #[test]
    fn persistent_budget_rejection_stops_before_transport_and_disclosure() {
        run_db_fixture::<QueryProviderFixture, _>("dashscope_budget_rejection", |mut handle| {
            handle
                .admin
                // dep: PostgreSQL(owner) — seeds control.retrieval_provider_admission_limits for the admission-limit contract test.
                .execute(
                    "UPDATE control.retrieval_provider_admission_limits SET tpm_limit=1 \
                     WHERE tenant_id=$1 AND provider_id='dashscope' \
                       AND region IS NULL AND purpose='RETRIEVAL_EMBEDDING'",
                    &[&handle.tenant_id],
                )
                .expect("narrow tenant purpose budget");
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let (request_id, _, context) = trusted_query_context(&authorization, workspace_id);
            let queries = [sealed_query_fixture("budget must stop this provider query")];
            let before = query_provenance_counts(&mut handle);

            assert_eq!(
                handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries)),
                Err(ErrorCode::CostBudgetExceeded)
            );
            assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
            assert_eq!(query_provenance_counts(&mut handle), before);
            assert_failed_ledger_without_budget(&mut handle, request_id);
        });
    }

    #[test]
    fn q07_worker_provider_meters_each_tenant_under_its_own_rpm_limit() {
        run_db_fixture::<QueryProviderFixture, _>(
            "q07_worker_provider_meters_each_tenant_under_its_own_rpm_limit",
            |mut a| {
                let mut b = QueryProviderFixture::isolate().expect("independent tenant fixture");
                assert_eq!(a.admin.execute(
                    "UPDATE control.retrieval_provider_admission_limits SET rpm_limit=1 \
                     WHERE tenant_id=ANY($1) AND provider_id='dashscope' AND purpose IS NULL AND region IS NULL",
                    &[&vec![a.tenant_id, b.tenant_id]],
                ).expect("equal tenant-only RPM limits"), 2);
                let routes = a.admin.query(
                    "INSERT INTO control.retrieval_provider_routes \
                      (tenant_id, purpose, embedding_provider_id, embedding_model_id, embedding_dimension) \
                     SELECT tenant, 'RETRIEVAL_EMBEDDING', 'dashscope', 'text-embedding-v4', 2 \
                     FROM unnest($1::uuid[]) tenant RETURNING tenant_id, route_id",
                    &[&vec![a.tenant_id, b.tenant_id]],
                ).expect("create both compatible tenant routes");
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, authorization_a, workspace_a) =
                    query_provider_and_authorization(&mut a, transport.clone());
                for row in routes {
                    let tenant = TenantId(row.get(0));
                    assert_eq!(
                        a.rt.block_on(provider.route_query(tenant, 2))
                            .expect("real worker route lookup")
                            .route_id,
                        row.get::<_, uuid::Uuid>(1)
                    );
                }
                let workspace_b = WorkspaceId(b.workspace_id);
                let authorization_b = AuthorizationScope::new(
                    TenantId(b.tenant_id),
                    PrincipalId(uuid::Uuid::now_v7()),
                    Some(UserId(b.user_id)),
                    BoundedSet::new([workspace_b]).expect("tenant B workspace"),
                );
                let provider: &dyn EmbeddingProvider = &provider;
                for (send_index, (handle, auth, workspace, label)) in [
                    (&mut a, &authorization_a, workspace_a, "synthetic tenant A"),
                    (&mut b, &authorization_b, workspace_b, "synthetic tenant B"),
                ]
                .into_iter()
                .enumerate()
                {
                    let query = sealed_query_fixture(label);
                    let mut accepted = claimed_query(auth, workspace);
                    accepted.attempt_no = 1;
                    let binding = provider
                        .bind_query(auth, &accepted)
                        .expect("valid worker binding");
                    let result = handle
                        .rt
                        .block_on(provider.embed_bound_query(&binding, 2, &query))
                        .expect("tenant has its own RPM remaining")
                        .expect("nonempty provider response");
                    assert_eq!(result.vector, text_vector(label, 2));
                    assert_eq!(transport.calls.load(Ordering::SeqCst), send_index + 1);
                    assert_provider_budget_state(handle, accepted.request_id, "CONSUMED", true);
                    let payloads = transport.payloads.lock().expect("payload mutex");
                    assert_committed_query_provenance(
                        handle,
                        auth,
                        accepted.request_id,
                        accepted.logical_call_id,
                        std::slice::from_ref(&query),
                        &payloads[send_index],
                    );
                    drop(payloads);
                    let ledger = handle.admin.query_one(
                        "SELECT status,input_tokens FROM ops.model_call_ledger WHERE tenant_id=$1 AND request_id=$2",
                        &[&handle.tenant_id, &accepted.request_id],
                    ).expect("metered provider attempt");
                    assert_eq!(
                        (ledger.get::<_, String>(0).as_str(), ledger.get::<_, i64>(1)),
                        ("SUCCEEDED", 1)
                    );

                    let denied = claimed_query(auth, workspace);
                    let binding = provider
                        .bind_query(auth, &denied)
                        .expect("authorized neighbor request");
                    let before = query_provenance_counts(handle);
                    assert_eq!(
                        handle
                            .rt
                            .block_on(provider.embed_bound_query(&binding, 2, &query))
                            .err(),
                        Some(ErrorCode::CostBudgetExceeded)
                    );
                    assert_eq!(transport.calls.load(Ordering::SeqCst), send_index + 1);
                    assert_eq!(query_provenance_counts(handle), before);
                    assert_failed_ledger_without_budget(handle, denied.request_id);
                }
            },
        );
    }

    fn seed_q07_minute_pressure(handle: &mut QueryProviderHandle, age: i64) {
        let pool = handle.pool.as_ref().expect("fixture worker pool");
        let ledger = handle
            .rt
            .block_on(model_call_ledger::reserve_call(
                pool,
                &model_call_ledger::ReserveCall {
                    request_id: None,
                    tenant_id: handle.tenant_id,
                    workspace_id: None,
                    purpose: Some(ModelCallPurpose::Embedding),
                    provider: DASHSCOPE_PROVIDER_ID.into(),
                    model: Some("text-embedding-v4".into()),
                    model_revision: Some("fixture".into()),
                    estimated_cost: None,
                },
            ))
            .expect("seed historical ledger identity");
        let mut txn = handle
            .admin
            .transaction()
            .expect("seed historical minute pressure");
        txn.execute(
            "UPDATE control.retrieval_provider_admission_limits SET rpm_limit=1 \
             WHERE tenant_id=$1 AND provider_id='dashscope' AND region IS NULL AND purpose IS NULL",
            &[&handle.tenant_id],
        )
        .expect("narrow only this tenant RPM");
        let reservation: uuid::Uuid = txn.query_one(
            "INSERT INTO ops.retrieval_provider_budget_reservations \
               (tenant_id,model_call_id,provider_id,model_id,region,purpose,requested_tokens,ttl_micros,reserved_at,expires_at,status) \
             VALUES($1,$2,'dashscope','text-embedding-v4','cn-hangzhou','embedding',1,60000000,\
                    clock_timestamp()-($3::bigint*interval '1 second'),clock_timestamp()+interval '1 minute','RESERVED') \
             RETURNING reservation_id",
            &[&handle.tenant_id, &ledger.model_call_id, &age],
        ).expect("seed historical reservation").get(0);
        assert_eq!(txn.execute(
            "INSERT INTO ops.retrieval_provider_budget_allocations \
               (tenant_id,reservation_id,limit_id,tier,limit_provider_id,limit_tenant_id,limit_region,limit_purpose,\
                limit_tpm_limit,limit_rpm_limit,tokens,requests,reserved_at) \
             SELECT $1,r.reservation_id,l.limit_id,CASE WHEN l.tenant_id IS NOT NULL AND l.purpose IS NOT NULL THEN 'PURPOSE'\
               WHEN l.tenant_id IS NOT NULL THEN 'TENANT' WHEN l.region IS NOT NULL THEN 'REGION' ELSE 'GLOBAL' END,\
               l.provider_id,l.tenant_id,l.region,l.purpose,l.tpm_limit,l.rpm_limit,1,1,r.reserved_at \
             FROM ops.retrieval_provider_budget_reservations r CROSS JOIN control.retrieval_provider_admission_limits l \
             WHERE r.tenant_id=$1 AND r.reservation_id=$2 AND l.provider_id='dashscope' AND l.effective_to IS NULL AND (\
                (l.tenant_id IS NULL AND l.purpose IS NULL AND (l.region IS NULL OR l.region='cn-hangzhou')) OR \
                (l.tenant_id=$1 AND l.region IS NULL AND (l.purpose IS NULL OR l.purpose='RETRIEVAL_EMBEDDING')))",
            &[&handle.tenant_id, &reservation],
        ).expect("seed canonical historical allocations"), 4);
        txn.commit().expect("commit isolated fixture");
    }

    #[test]
    fn q07_worker_waits_while_neighbor_dispatches_and_resumes_the_same_ledger() {
        run_db_fixture::<QueryProviderFixture, _>(
            "q07_worker_waits_while_neighbor_dispatches_and_resumes_the_same_ledger",
            |mut a| {
                let mut b = QueryProviderFixture::isolate().expect("independent tenant B");
                let slow_query = sealed_query_fixture("queued synthetic tenant");
                let neighbor_query = sealed_query_fixture("unblocked synthetic neighbor");
                seed_q07_minute_pressure(&mut a, 55);
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, auth_a, workspace_a) =
                    query_provider_and_authorization(&mut a, transport.clone());
                let (_, auth_b, workspace_b) =
                    query_provider_and_authorization(&mut b, transport.clone());
                let mut pending = claimed_query(&auth_a, workspace_a);
                pending.expires_at = SystemTime::now() + Duration::from_secs(20);
                let neighbor = claimed_query(&auth_b, workspace_b);
                let worker: &dyn EmbeddingProvider = &provider;
                let binding_a = worker.bind_query(&auth_a, &pending).expect("bind A");
                let binding_b = worker.bind_query(&auth_b, &neighbor).expect("bind B");
                let (resumed, unblocked) = a.rt.block_on(async {
                    tokio::join!(
                        worker.embed_bound_query(&binding_a, 2, &slow_query),
                        async {
                            tokio::time::timeout(
                                Duration::from_secs(4),
                                provider.budget_wait_started.notified(),
                            )
                            .await
                            .expect("A enters budget wait");
                            assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
                            worker
                                .embed_bound_query(&binding_b, 2, &neighbor_query)
                                .await
                        }
                    )
                });
                assert!(matches!(resumed, Ok(Some(_))));
                assert!(matches!(unblocked, Ok(Some(_))));
                let payloads = transport.payloads.lock().expect("ordered wire capture");
                assert_eq!(payloads.len(), 2);
                let expected_a = retrieval_query_reservation::SerializedRetrievalQueryBatch::new(
                    &provider.model.model_id.0,
                    2,
                    std::slice::from_ref(&slow_query),
                )
                .expect("A wire bytes");
                let expected_b = retrieval_query_reservation::SerializedRetrievalQueryBatch::new(
                    &provider.model.model_id.0,
                    2,
                    std::slice::from_ref(&neighbor_query),
                )
                .expect("B wire bytes");
                assert_eq!(payloads[0], expected_b.payload().bytes());
                assert_eq!(payloads[1], expected_a.payload().bytes());
                assert_provider_budget_state(&mut a, pending.request_id, "CONSUMED", true);
                assert_provider_budget_state(&mut b, neighbor.request_id, "CONSUMED", true);
                let rows = a
                    .admin
                    .query(
                        "SELECT tenant_id,status,input_tokens FROM ops.model_call_ledger \
                     WHERE (tenant_id=$1 AND request_id=$2) OR (tenant_id=$3 AND request_id=$4)",
                        &[
                            &a.tenant_id,
                            &pending.request_id,
                            &b.tenant_id,
                            &neighbor.request_id,
                        ],
                    )
                    .expect("read both resumed and unblocked call ledgers");
                let metered: BTreeSet<_> = rows
                    .iter()
                    .map(|row| {
                        (
                            row.get::<_, uuid::Uuid>(0),
                            row.get::<_, String>(1),
                            row.get::<_, i64>(2),
                        )
                    })
                    .collect();
                assert_eq!(rows.len(), 2);
                assert_eq!(
                    metered,
                    BTreeSet::from([
                        (a.tenant_id, "SUCCEEDED".into(), 1),
                        (b.tenant_id, "SUCCEEDED".into(), 1),
                    ])
                );
                assert_eq!(query_provenance_counts(&mut a), (1, 1, 1));
                assert_eq!(query_provenance_counts(&mut b), (1, 1, 1));
            },
        );
    }

    #[test]
    fn q07_worker_budget_wait_deadline_closes_without_transport() {
        run_db_fixture::<QueryProviderFixture, _>(
            "q07_worker_budget_wait_deadline_closes_without_transport",
            |mut handle| {
                seed_q07_minute_pressure(&mut handle, 0);
                let transport = Arc::new(DeterministicEmbeddingTransport::new());
                let (provider, auth, workspace) =
                    query_provider_and_authorization(&mut handle, transport.clone());
                let query = sealed_query_fixture("synthetic query expiring in the budget queue");
                let claim = claimed_query(&auth, workspace);
                let query_sha256 =
                    AuthorizedEgressPayload::new(query.as_str().as_bytes().to_vec()).sha256();
                let (call_id, registration) = handle.rt.block_on(async {
                    let dsn = std::env::var("HUMAUX_GATEWAY_PG_DSN")
                        .expect("disposable gateway role DSN");
                    // dep: PostgreSQL(role_gateway) — register the expiry through the gateway's role.
                    let gateway = RuntimeDbPool::connect(&dsn)
                        .await
                        .expect("connect actual gateway role");
                    let call_id = GatewayRetrievalEmbeddingRegistrations::new(&gateway)
                        .register(&RegisterCall {
                            call_id: uuid::Uuid::now_v7(),
                            tenant_id: claim.tenant_id,
                            principal_id: claim.principal_id,
                            user_id: claim.user_id,
                            workspace_id: claim.workspace_id,
                            request_id: claim.request_id,
                            logical_call_id: claim.logical_call_id,
                            attempt_no: claim.attempt_no,
                            profile_fingerprint: query
                                .profile_fingerprint_identity()
                                .as_str()
                                .into(),
                            query_sha256,
                            ttl: Duration::from_secs(2),
                        })
                        .await
                        .expect("register gateway deadline");
                    let ClaimOutcome::Claimed(registration) = provider
                        .pool
                        .claim(call_id, claim.tenant_id, query_sha256)
                        .await
                        .expect("claim under the worker login")
                    else {
                        panic!("fresh worker registration")
                    };
                    (call_id, registration)
                });
                let worker: &dyn EmbeddingProvider = &provider;
                let binding = worker
                    .bind_query(&auth, &registration)
                    .expect("valid waiting call");
                let result = handle
                    .rt
                    .block_on(worker.embed_bound_query(&binding, 2, &query));
                assert_eq!(result.err(), Some(ErrorCode::CostBudgetExceeded));
                handle
                    .rt
                    .block_on(async {
                        tokio::time::timeout(
                            Duration::from_millis(50),
                            provider.budget_wait_started.notified(),
                        )
                        .await
                    })
                    .expect("request actually took the waiting branch");
                assert!(SystemTime::now() >= registration.expires_at);
                assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
                assert_eq!(query_provenance_counts(&mut handle), (0, 0, 0));
                assert_failed_ledger_without_budget(&mut handle, registration.request_id);
                handle
                    .rt
                    .block_on(provider.pool.finish(
                        call_id,
                        claim.tenant_id,
                        StoredOutcome {
                            outcome: "UNAVAILABLE".into(),
                            response_vector: None,
                            response_provider_id: None,
                            response_model_id: None,
                            response_model_revision: None,
                            response_dimension: None,
                            response_failure_code: Some(
                                ErrorCode::CostBudgetExceeded.as_str().into(),
                            ),
                        },
                    ))
                    .expect("persist the terminal worker outcome");
                let stored = handle.admin.query_one(
                    "SELECT state,expires_at,response_failure_code FROM ops.retrieval_embedding_rpc_calls \
                     WHERE tenant_id=$1 AND call_id=$2", &[&claim.tenant_id, &call_id],
                ).expect("read the settled claim and original expiry");
                assert_eq!(stored.get::<_, String>(0), "COMPLETED");
                assert_eq!(stored.get::<_, SystemTime>(1), registration.expires_at);
                assert_eq!(
                    stored.get::<_, String>(2),
                    ErrorCode::CostBudgetExceeded.as_str()
                );
            },
        );
    }

    #[test]
    fn mark_failure_stops_before_transport_and_releases_budget() {
        run_db_fixture::<QueryProviderFixture, _>("dashscope_mark_failure", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let (request_id, _, context) = trusted_query_context(&authorization, workspace_id);
            let queries = [sealed_query_fixture("mark failure query")];
            let texts: Vec<&str> = queries.iter().map(SealedRetrievalQuery::as_str).collect();
            let estimated_tokens = texts.iter().map(|text| text.chars().count() as u64).sum();
            let dispatch = handle
                .rt
                .block_on(provider.prepare_embedding_dispatch(
                    TenantId(handle.tenant_id),
                    2,
                    queries[0].data_class(),
                    Some((&context, &queries)),
                    &texts,
                    estimated_tokens,
                    &[],
                ))
                .expect("prepare dispatch before forced ledger terminal state");
            handle
                .rt
                .block_on(model_call_ledger::finalize_call(
                    &provider.pool,
                    handle.tenant_id,
                    dispatch.model_call_id,
                    model_call_ledger::ModelCallOutcome::Failed,
                    &model_call_ledger::FinalizeCall::default(),
                ))
                .expect("force ledger terminal before dispatch mark");

            let result = handle.rt.block_on(provider.call_and_finalize_disclosure(
                TenantId(handle.tenant_id),
                &dispatch.permit,
                &dispatch.payload,
                dispatch.disclosure_id,
                dispatch.model_call_id,
                dispatch.provider_budget_reservation_id,
                metrics_region("cn-hangzhou"),
                estimated_tokens,
                &dispatch.admission,
            ));
            assert_eq!(result, Err(ExternalCallError::Failed(ErrorCode::Conflict)));
            assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
            assert_provider_budget_state(&mut handle, request_id, "RELEASED", false);
        });
    }

    #[test]
    fn q06_adapter_circuit_opens_probes_and_recovers() {
        run_db_fixture::<QueryProviderFixture, _>("q06_adapter_circuit", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let queries = [sealed_query_fixture("circuit fixture")];
            let call = |handle: &QueryProviderHandle| {
                let (_, _, context) = trusted_query_context(&authorization, workspace);
                handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries))
            };
            assert!(call(&handle).is_ok());

            transport.force_next_error(ErrorCode::ProviderTransient);
            assert_eq!(call(&handle), Err(ErrorCode::ProviderTransient));
            assert_eq!(call(&handle), Err(ErrorCode::ProviderTransient));
            assert_eq!(
                transport.calls.load(Ordering::SeqCst),
                2,
                "open circuit must not send"
            );
            let recorded: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM ops.model_call_ledger WHERE tenant_id=$1",
                    &[&handle.tenant_id],
                )
                .expect("read isolated model ledger")
                .get(0);
            assert_eq!(recorded, 2, "open circuit must not reserve a provider call");

            let set_egress = |handle: &mut QueryProviderHandle, allowed| {
                handle.admin.execute(
                    "UPDATE control.egress_policies SET private_retrieval_external_allowed=$2 WHERE tenant_id=$1",
                    &[&handle.tenant_id, &allowed],
                ).expect("set isolated tenant egress policy");
            };
            set_egress(&mut handle, false);
            assert_eq!(call(&handle), Err(ErrorCode::Forbidden));
            set_egress(&mut handle, true);

            provider.circuit.expire_backoff_for_test();
            let in_flight = provider.circuit.admit().expect("one half-open admission");
            assert_eq!(call(&handle), Err(ErrorCode::ProviderTransient));
            assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
            drop(in_flight);

            transport.force_next_error(ErrorCode::ProviderRateLimited);
            assert_eq!(call(&handle), Err(ErrorCode::ProviderRateLimited));
            let retry = provider.circuit.admit().expect("next probe");
            assert_eq!(
                provider.circuit.admit().err(),
                Some(ErrorCode::ProviderRateLimited)
            );
            drop(retry);
            let recovered = call(&handle).expect("valid probe must recover the circuit");
            assert_eq!(recovered.vectors, [text_vector("circuit fixture", 2)]);
            let admissions = (provider.circuit.admit().unwrap(), provider.circuit.admit());
            assert_eq!(admissions.0.health, HealthState::Healthy);
            assert!(
                admissions.1.is_ok(),
                "recovered circuit allows concurrent admissions"
            );
            assert!(call(&handle).is_ok());
            assert_eq!(transport.calls.load(Ordering::SeqCst), 5);
        });
    }

    #[test]
    fn q06_adapter_rejects_an_explicit_unknown_schema_version() {
        run_db_fixture::<QueryProviderFixture, _>("q06_adapter_schema", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            let (provider, authorization, workspace) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let queries = [sealed_query_fixture("schema fixture")];
            for (version, valid) in [(None, true), (Some(1), true), (Some(2), false)] {
                *transport.schema_version.lock().unwrap() = version;
                let (request_id, _, context) = trusted_query_context(&authorization, workspace);
                let result = handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries));
                if valid {
                    assert_eq!(result.unwrap().vectors, [text_vector("schema fixture", 2)]);
                } else {
                    assert_eq!(result, Err(ErrorCode::ProviderPermanent));
                    assert_provider_budget_state(&mut handle, request_id, "CONSUMED", true);
                }
            }
            assert_eq!(transport.calls.load(Ordering::SeqCst), 3);
        });
    }

    #[test]
    fn dispatched_transport_failure_consumes_budget() {
        run_db_fixture::<QueryProviderFixture, _>("dashscope_dispatched_failure", |mut handle| {
            let transport = Arc::new(DeterministicEmbeddingTransport::new());
            transport.force_next_error(ErrorCode::ProviderTransient);
            let (provider, authorization, workspace_id) =
                query_provider_and_authorization(&mut handle, transport.clone());
            let (request_id, _, context) = trusted_query_context(&authorization, workspace_id);
            let queries = [sealed_query_fixture("dispatched timeout consumes budget")];

            assert_eq!(
                handle
                    .rt
                    .block_on(provider.embed_queries(&context, 2, &queries)),
                Err(ErrorCode::ProviderTransient)
            );
            assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
            let rows = handle
                .admin
                .query(
                    "SELECT d.outcome,d.finalized_at IS NOT NULL \
                   FROM ops.data_disclosures d \
                   JOIN ops.data_disclosure_sources s ON s.disclosure_id=d.disclosure_id \
                   JOIN private.retrieval_query_sources q ON q.query_source_id=s.query_source_id \
                  WHERE q.tenant_id=$1 AND q.request_id=$2",
                    &[&handle.tenant_id, &request_id],
                )
                .expect("read the failed dispatch disclosure");
            let outcomes: Vec<_> = rows
                .iter()
                .map(|row| (row.get::<_, Option<String>>(0), row.get::<_, bool>(1)))
                .collect();
            assert_eq!(
                outcomes,
                [(Some("FAILED".to_owned()), true)],
                "dispatch failure must finalize exactly one linked disclosure"
            );
            assert_provider_budget_state(&mut handle, request_id, "CONSUMED", true);
        });
    }

    /// §19.2 "provider error mapping" — the real-HTTP-status half (see `map_dashscope_status`'s
    /// own doc for why it is not yet reachable from a live call). Pinned equal to
    /// `admission::classify_provider_status(_, ProviderKeyDomain::PlatformManaged)` (that
    /// function's own tests cover it directly) — this test exists to catch the two functions
    /// drifting apart again, not to re-derive the mapping.
    #[test]
    fn dashscope_status_mapping_matches_19_2() {
        // 401 under the only credential domain that exists today (§19 "Provider Credential
        // 边界": no `CUSTOMER_RETRIEVAL_BYOK` yet) is an ops misconfiguration, not something a
        // tenant is "waiting" on — `Unauthorized`, not `WaitingKey`.
        assert_eq!(map_dashscope_status(401), ErrorCode::Unauthorized);
        assert_eq!(map_dashscope_status(403), ErrorCode::ProviderPermanent);
        assert_eq!(map_dashscope_status(429), ErrorCode::ProviderRateLimited);
        assert_eq!(map_dashscope_status(500), ErrorCode::ProviderTransient);
        assert_eq!(map_dashscope_status(503), ErrorCode::ProviderTransient);
        assert_eq!(map_dashscope_status(599), ErrorCode::ProviderTransient);
        // Anything else (400 malformed request, 404, ...) is not retryable by this adapter —
        // §19 Failure Tests' "malformed response" bucket, collapsed to the same non-retryable
        // code as 403 rather than a fresh classification.
        assert_eq!(map_dashscope_status(400), ErrorCode::ProviderPermanent);
        assert_eq!(map_dashscope_status(404), ErrorCode::ProviderPermanent);
        // 2xx has no `ErrorCode` — this function cannot say `None` (unlike the function it
        // delegates to), so it surfaces `Internal` as a loud "this should never be called with
        // a success status" signal rather than a plausible-looking wrong classification.
        assert_eq!(map_dashscope_status(200), ErrorCode::Internal);
    }

    /// §19 "Incompatible Model Change": dimension is never a free per-request choice, even for
    /// an empty batch (see the fix at both `TestDoubleProvider::embed_texts`'s and
    /// `DashscopeEmbeddingProvider::embed`'s own call sites — this pins the shared
    /// `TestDoubleProvider` half, which is what every Contract Test in `tests/` runs against).
    #[test]
    fn empty_batch_still_rejects_a_dimension_outside_model_options() {
        let provider = TestDoubleProvider::new(
            EmbeddingModelDescriptor {
                model_id: crate::contract::ModelId("m".to_string()),
                model_revision: "r".to_string(),
                dimension_options: vec![256],
                max_input_tokens: 32,
                max_batch_items: NonZeroU32::new(10).expect("non-zero cap"),
                batch_supported: true,
                dense_supported: true,
                sparse_supported: false,
            },
            RerankModelDescriptor {
                model_id: crate::contract::ModelId("rm".to_string()),
                model_revision: "r".to_string(),
                max_documents: 4,
                max_input_tokens: 32,
                score_semantics: crate::contract::RerankScoreSemantics::RawLogit,
                calibration_profile: crate::contract::CalibrationProfileId("c".to_string()),
            },
        );
        let result = provider.embed_texts(999, &[]);
        assert_eq!(result.err(), Some(ErrorCode::InvalidInput));
    }

    /// §19 Provider Plane Architecture Gate check 6/7: `admission_gate` must actually run the
    /// real decision, not just always return `Ok` — the unconstrained placeholder budgets
    /// (`unconstrained_admission_state`'s doc) admit any request today, but this pins that the
    /// call happens and does not panic across the full `u64` range the estimate can take.
    #[test]
    fn admission_gate_admits_under_the_unconstrained_placeholder_budgets() {
        assert_eq!(admission_gate(0, HealthState::Healthy), Ok(()));
        assert_eq!(admission_gate(1_000_000, HealthState::Healthy), Ok(()));
        assert_eq!(admission_gate(u64::MAX, HealthState::Healthy), Ok(()));
    }

    fn response_json(data: &str, usage: Option<u64>) -> Vec<u8> {
        match usage {
            Some(t) => {
                format!(r#"{{"data":[{data}],"usage":{{"total_tokens":{t}}}}}"#).into_bytes()
            }
            None => format!(r#"{{"data":[{data}]}}"#).into_bytes(),
        }
    }

    /// §19 Failure Tests "provider returns fewer docs" / Provider Plane 测试 blocker fix: a
    /// response with fewer `data` items than `texts_len` must be rejected, not zero-filled.
    #[test]
    fn parse_embedding_response_rejects_fewer_docs_than_requested() {
        let bytes = response_json(r#"{"embedding":[1.0,2.0],"index":0}"#, Some(2));
        let result = parse_embedding_response(&bytes, 2, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// §19 Failure Tests "duplicate document result": two items claiming the same `index` must
    /// be rejected, not have the second silently overwrite the first.
    #[test]
    fn parse_embedding_response_rejects_a_duplicate_index() {
        let bytes = response_json(
            r#"{"embedding":[1.0,2.0],"index":0},{"embedding":[3.0,4.0],"index":0}"#,
            Some(4),
        );
        let result = parse_embedding_response(&bytes, 2, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// §80.1 注错红转绿: `texts_len = 1` makes the length guard (`data.len() != texts_len`)
    /// fire on its own for a 2-item duplicate — so this alone does not isolate the separate
    /// duplicate-slot guard (`Some(slot @ None) => ...`, else reject). Paired with the next
    /// test, the two together kill the reviewer's own repro (deleting *both* guards turns
    /// `data=[{index:0},{index:0}], texts_len=1` into `Ok([[3.0,4.0]])`); this one alone still
    /// pins that a duplicate is never silently accepted regardless of which single guard a
    /// future edit weakens.
    #[test]
    fn parse_embedding_response_rejects_a_duplicate_index_with_a_single_requested_text() {
        let bytes = response_json(
            r#"{"embedding":[1.0,2.0],"index":0},{"embedding":[3.0,4.0],"index":0}"#,
            Some(4),
        );
        let result = parse_embedding_response(&bytes, 1, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// §80.1 注错红转绿: `data.len() > texts_len` (3 items for 2 requested), pinning the
    /// explicit length guard rather than relying on the duplicate-slot guard's pigeonhole
    /// side-effect alone (see the previous test's own doc for why the two overlap).
    #[test]
    fn parse_embedding_response_rejects_more_docs_than_requested() {
        let bytes = response_json(
            r#"{"embedding":[1.0,2.0],"index":0},{"embedding":[3.0,4.0],"index":1},{"embedding":[5.0,6.0],"index":0}"#,
            Some(6),
        );
        let result = parse_embedding_response(&bytes, 2, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// An `index` outside `0..texts_len` is not a valid permutation either — same rejection.
    #[test]
    fn parse_embedding_response_rejects_an_out_of_range_index() {
        let bytes = response_json(
            r#"{"embedding":[1.0,2.0],"index":0},{"embedding":[3.0,4.0],"index":5}"#,
            Some(4),
        );
        let result = parse_embedding_response(&bytes, 2, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// §19 Failure Tests "malformed response": an item whose `embedding.len()` disagrees with
    /// the requested `dimension` must be rejected rather than returned as a shorter vector.
    #[test]
    fn parse_embedding_response_rejects_wrong_embedding_length() {
        let bytes = response_json(r#"{"embedding":[1.0],"index":0}"#, Some(1));
        let result = parse_embedding_response(&bytes, 1, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// Not valid JSON at all — still a "malformed response" rejection.
    #[test]
    fn parse_embedding_response_rejects_invalid_json() {
        let result = parse_embedding_response(b"not json", 1, 2, 10);
        assert_eq!(result.err(), Some(ErrorCode::ProviderPermanent));
    }

    /// A clean, correctly-shaped response is accepted, and `usage.total_tokens` (when present
    /// and non-zero) wins over the char-count estimate.
    #[test]
    fn parse_embedding_response_accepts_a_clean_response_and_prefers_reported_tokens() {
        let bytes = response_json(
            r#"{"embedding":[1.0,2.0],"index":1},{"embedding":[3.0,4.0],"index":0}"#,
            Some(7),
        );
        let batch = parse_embedding_response(&bytes, 2, 2, 10).expect("well-formed response");
        assert_eq!(batch.dimension, 2);
        assert_eq!(
            batch.vectors,
            vec![vec![3.0, 4.0], vec![1.0, 2.0]],
            "order-preserving"
        );
        assert_eq!(batch.input_tokens, 7, "provider-reported usage wins");
    }

    /// §19.1 `ModelCallLedger.input_tokens` fix: an omitted/zero `usage` must fall back to the
    /// char-count estimate, not silently record a real call as zero tokens.
    #[test]
    fn parse_embedding_response_falls_back_to_estimate_when_usage_is_absent() {
        let bytes = response_json(r#"{"embedding":[1.0,2.0],"index":0}"#, None);
        let batch = parse_embedding_response(&bytes, 1, 2, 42).expect("well-formed response");
        assert_eq!(batch.input_tokens, 42);
    }

    #[test]
    fn deterministic_vector_is_pure_and_dimension_stable() {
        let a = TestDoubleProvider::deterministic_vector("hello", 8);
        let b = TestDoubleProvider::deterministic_vector("hello", 8);
        assert_eq!(a, b, "same input must produce the same output");
        assert_eq!(a.len(), 8);

        let c = TestDoubleProvider::deterministic_vector("world", 8);
        assert_ne!(a, c, "different input should (almost always) differ");
    }

    #[test]
    fn deterministic_vector_never_divides_by_zero_dimension() {
        // `dimension.max(1)` guard (struct method's own doc) — a caller that somehow reaches
        // this with `dimension = 0` must not panic on `i % dimension`.
        let v = TestDoubleProvider::deterministic_vector("x", 0);
        assert_eq!(v.len(), 1);
    }

    struct StubLocalEngine {
        vectors: Vec<Vec<f32>>,
    }

    impl LocalEmbeddingEngine for StubLocalEngine {
        fn embed_texts(&self, texts: &[&str], dimension: u32) -> Result<Vec<Vec<f32>>, ErrorCode> {
            if texts.is_empty() || texts.iter().any(|text| text.is_empty()) {
                return Err(ErrorCode::InvalidInput);
            }
            let _ = dimension;
            Ok(self.vectors.clone())
        }
    }

    fn local_model(model_id: &str, dimension: u32) -> EmbeddingModelDescriptor {
        EmbeddingModelDescriptor {
            model_id: crate::contract::ModelId(model_id.to_owned()),
            model_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            dimension_options: vec![dimension],
            max_input_tokens: 8192,
            max_batch_items: NonZeroU32::new(8).expect("non-zero cap"),
            batch_supported: true,
            dense_supported: true,
            sparse_supported: false,
        }
    }

    fn local_query_context() -> (AuthorizationScope, WorkspaceId) {
        let workspace_id = WorkspaceId(uuid::Uuid::now_v7());
        let authorization = AuthorizationScope::new(
            TenantId(uuid::Uuid::now_v7()),
            PrincipalId(uuid::Uuid::now_v7()),
            Some(UserId(uuid::Uuid::now_v7())),
            BoundedSet::new([workspace_id]).expect("bounded workspace"),
        );
        (authorization, workspace_id)
    }

    fn sealed_card_fixture(title: &str) -> SealedRetrievalCard {
        let scanner = fixture_scanner();
        let CardBuildOutcome::Card(card) = build_card(
            CardInput {
                memory_id: humaux_domain::authority::MemoryId::new(),
                memory_type: humaux_domain::memory::MemoryType::Fact,
                data_class: DataClass::Private,
                egress_disposition: EgressDisposition::PolicyGated,
                workspace_id: None,
                topic: None,
                effective_from: std::time::SystemTime::UNIX_EPOCH,
                title: title.to_owned(),
                key_claim: Some("fixture claim".to_owned()),
                entities: vec![],
                evidence_excerpt: Some("fixture evidence".to_owned()),
            },
            CardBudget { max_chars: 600 },
        ) else {
            panic!("private fixture builds a card")
        };
        scanner.seal_card(&card).expect("clean pinned scan")
    }

    #[test]
    fn local_onnx_provider_model_validation_accepts_registered_ids_and_rejects_unknown() {
        validate_embedding_provider_model(LOCAL_ONNX_PROVIDER_ID, LOCAL_ONNX_EMBEDDING_MODELS[0])
            .expect("bekko is a registered local model");
        validate_embedding_provider_model(LOCAL_ONNX_PROVIDER_ID, LOCAL_ONNX_EMBEDDING_MODELS[1])
            .expect("hs-embed-1 is a registered local model");
        validate_embedding_provider_model(DASHSCOPE_PROVIDER_ID, "text-embedding-v4")
            .expect("existing dashscope pair stays accepted");
        assert_eq!(
            validate_embedding_provider_model(LOCAL_ONNX_PROVIDER_ID, "text-embedding-v4"),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            validate_embedding_provider_model(
                DASHSCOPE_PROVIDER_ID,
                LOCAL_ONNX_EMBEDDING_MODELS[0]
            ),
            Err(ErrorCode::InvalidInput)
        );
        let engine = Arc::new(StubLocalEngine {
            vectors: vec![vec![1.0, 0.0]],
        });
        assert_eq!(
            local_onnx_embedding_provider(local_model("unknown-local", 2), engine).err(),
            Some(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn local_onnx_provider_round_trips_query_and_card_without_egress() {
        let vector = vec![0.6, 0.8];
        let engine = Arc::new(StubLocalEngine {
            vectors: vec![vector.clone()],
        });
        let provider =
            local_onnx_embedding_provider(local_model(LOCAL_ONNX_EMBEDDING_MODELS[0], 2), engine)
                .expect("registered local provider");
        assert_eq!(provider.model().model_id.0, LOCAL_ONNX_EMBEDDING_MODELS[0]);
        assert_eq!(provider.model().dimension_options, vec![2]);

        let query = sealed_query_fixture("local query");
        let (authorization, workspace_id) = local_query_context();
        let context = RetrievalQueryCallContext::new(
            &authorization,
            workspace_id,
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            1,
        )
        .expect("trusted query call context");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        let query_batch = runtime
            .block_on(provider.embed_queries(&context, 2, std::slice::from_ref(&query)))
            .expect("query embedding");
        assert_eq!(query_batch.dimension, 2);
        assert_eq!(query_batch.vectors, vec![vector.clone()]);

        let card = sealed_card_fixture("local card");
        let card_batch = runtime
            .block_on(provider.embed_cards(
                TenantId(uuid::Uuid::now_v7()),
                2,
                std::slice::from_ref(&card),
            ))
            .expect("card embedding");
        assert_eq!(card_batch.vectors, vec![vector]);
    }

    #[test]
    fn local_onnx_provider_rejects_bad_engine_output() {
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        let card = sealed_card_fixture("local card");
        let tenant = TenantId(uuid::Uuid::now_v7());

        let wrong_dim = local_onnx_embedding_provider(
            local_model(LOCAL_ONNX_EMBEDDING_MODELS[0], 2),
            Arc::new(StubLocalEngine {
                vectors: vec![vec![1.0, 0.0, 0.0]],
            }),
        )
        .expect("provider");
        assert_eq!(
            runtime
                .block_on(wrong_dim.embed_cards(tenant, 2, std::slice::from_ref(&card)))
                .unwrap_err(),
            ErrorCode::ProviderPermanent
        );

        let wrong_count = local_onnx_embedding_provider(
            local_model(LOCAL_ONNX_EMBEDDING_MODELS[0], 2),
            Arc::new(StubLocalEngine {
                vectors: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            }),
        )
        .expect("provider");
        assert_eq!(
            runtime
                .block_on(wrong_count.embed_cards(tenant, 2, std::slice::from_ref(&card)))
                .unwrap_err(),
            ErrorCode::ProviderPermanent
        );

        let nan = local_onnx_embedding_provider(
            local_model(LOCAL_ONNX_EMBEDDING_MODELS[0], 2),
            Arc::new(StubLocalEngine {
                vectors: vec![vec![f32::NAN, 0.0]],
            }),
        )
        .expect("provider");
        assert_eq!(
            runtime
                .block_on(nan.embed_cards(tenant, 2, std::slice::from_ref(&card)))
                .unwrap_err(),
            ErrorCode::ProviderPermanent
        );
    }

    #[test]
    fn local_onnx_provider_rejects_empty_batch_text_and_dimension() {
        let engine = Arc::new(StubLocalEngine {
            vectors: vec![vec![1.0, 0.0]],
        });
        let provider =
            local_onnx_embedding_provider(local_model(LOCAL_ONNX_EMBEDDING_MODELS[0], 2), engine)
                .expect("registered local provider");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        let tenant = TenantId(uuid::Uuid::now_v7());
        assert_eq!(
            runtime
                .block_on(provider.embed_cards(tenant, 2, &[]))
                .expect("empty card batch short-circuits")
                .vectors,
            Vec::<Vec<f32>>::new()
        );
        let card = sealed_card_fixture("local card");
        assert_eq!(
            runtime
                .block_on(provider.embed_cards(tenant, 1024, std::slice::from_ref(&card)))
                .unwrap_err(),
            ErrorCode::InvalidInput
        );
        let query = sealed_query_fixture("local query");
        let (authorization, workspace_id) = local_query_context();
        let context = RetrievalQueryCallContext::new(
            &authorization,
            workspace_id,
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            1,
        )
        .expect("trusted query call context");
        assert_eq!(
            runtime
                .block_on(provider.embed_queries(&context, 2, &[]))
                .expect("empty query batch short-circuits")
                .vectors,
            Vec::<Vec<f32>>::new()
        );
        assert_eq!(
            runtime
                .block_on(provider.embed_queries(&context, 384, std::slice::from_ref(&query)))
                .unwrap_err(),
            ErrorCode::InvalidInput
        );
    }
}
