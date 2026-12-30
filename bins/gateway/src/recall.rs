//! `gateway::recall` — Native authenticated semantic recall HTTP/MCP adapter boundary (ADR-0130).
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-infra-cell, humaux-projection, humaux-protocol, humaux-retrieval, serde, serde_json, time, tokio, uuid]; services=[]; env=[]; modules=[adapters::graph_expansion_repo, application::affect, application::coordination, application::graph_expansion_port, application::recall_read, application::retrieval_embedding_port, application::retrieve, contracts::retrieval_config, domain::affect, domain::coordination, domain::error, domain::identity, domain::ids, domain::subject, gateway::bootstrap, gateway::context, gateway::guard, infra-cell::resource, infra-cell::transport, projection::stream, protocol::mcp, protocol::mcp_catalog, retrieval::envelope, retrieval::graph]
//! Called-by: [gateway::bootstrap, gateway::context, gateway::mcp_application, tests]
//! Invariants: [this module owns only HTTP/MCP input/output mapping, late mood rerank composition, and async runtime primitives; all semantic recall orchestration, RRF, degrade sequencing, and single-gate hydration flow through application::recall_read::search_recall]
//! Spec: Baseline §17.3; §17.6; §19.1; §23.3; §33; §48.1; §55.1; §78.1; ADR-0029; ADR-0031; ADR-0055; ADR-0056; ADR-0081; ADR-0083; ADR-0084; ADR-0130

use std::{
    collections::BTreeSet,
    future::poll_fn,
    sync::{Arc, OnceLock},
    task::Poll,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use humaux_adapters::graph_expansion_repo::{
    graph_shadow_sample_rate, observe_shadow_graph_expansion,
};
use humaux_application::affect::{AffectStore, affects_for_memories, observed, rerank_by_mood};
use humaux_application::coordination::LookupPublicationClaim;
use humaux_application::graph_expansion_port::GraphExpansionRequest;
use humaux_application::recall_read::{
    BoxFuture, ContextProjectionReadPort, CrossBusinessCandidates, CrossBusinessIndexRoute,
    CrossBusinessIndexSearch, CrossBusinessLookup, CrossBusinessReference,
    CrossBusinessReferenceReadPort, DenseLegFailure, LateMemoryRerankPort, MaterializedItem,
    RecallAsyncSupport, RecallDiagnostic, RecallProjectContext, RecallQueryLogJob,
    RecallQueryLogPort, RecallReadState, RecallRoutePort, RerankAnswer, RerankLane,
    SearchRecallConfig, SearchRecallInput, SearchRecallPorts, SparseLegFailure, StartupRecall,
    StartupReferenceTarget, UnservedLedger, VisibleIndexRead,
    rank_indexed_cross_business_references, resolve_startup_reference, search_recall,
    visible_index_count,
};
use humaux_application::retrieval_embedding_port::{
    RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
    TrustedProviderFailure,
};
use humaux_application::retrieve::{RetrievalIntent, prepare_request};
use humaux_contracts::retrieval_config::ExperienceLookupBudget;
use humaux_domain::{
    affect::{AffectFilter, MoodPoint},
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::{TaskId, TenantId, WorkspaceId},
    subject::SubjectId,
};
use humaux_infra_cell::{IntraCellHttpTransport, IntraCellResourceRegistry};
use humaux_projection::stream::StreamKey;
use humaux_protocol::{
    mcp::{ToolName, ToolOutput},
    mcp_catalog::CanonicalCatalog,
};
use humaux_retrieval::envelope::{
    PendingEnvelope, QueryEmbedOutcome, egress_denied_degradation,
    embed_provider_timeout_degradation,
};
use humaux_retrieval::graph::GraphExpansionBudget;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    bootstrap::ContextRecallReadWiring, context::ContextBootstrap, guard::AuthorizedRequest,
};

pub(crate) type ContextProjectionReader =
    dyn ContextProjectionReadPort<dyn IntraCellHttpTransport, IntraCellResourceRegistry>;

#[async_trait]
impl ContextProjectionReadPort<dyn IntraCellHttpTransport, IntraCellResourceRegistry>
    for ContextRecallReadWiring
{
    async fn family_read_state(
        &self,
        authorization: &AuthorizationScope,
        key: &StreamKey,
        unserved: UnservedLedger,
    ) -> Result<RecallReadState, ErrorCode> {
        self.route()
            .family_read_state(authorization, key, unserved)
            .await
    }

    async fn count_visible(
        &self,
        transport: &(dyn IntraCellHttpTransport + 'static),
        registry: &IntraCellResourceRegistry,
        read: VisibleIndexRead<'_>,
    ) -> Option<u64> {
        visible_index_count(&self.route(), &self.index(transport, registry), read).await
    }
}

/// Bootstrap-owned components for the one native private-memory dense lane.
///
/// Holds `port: Arc<dyn RetrievalEmbeddingPort>`, not a provider trait object — §4.2:
/// the gateway process must never hold a provider descriptor/credential; the real
/// implementation (`crate::retrieval_embedding_client::GatewayRetrievalEmbeddingClient`) RPCs
/// `humaux-retrieval-worker`, which alone calls the real provider.
pub struct SemanticRecallRuntime {
    port: Arc<dyn RetrievalEmbeddingPort>,
    qdrant: Arc<dyn IntraCellHttpTransport>,
    cell_registry: IntraCellResourceRegistry,
    embedding_version: String,
    dimension: u32,
    /// Bounds [`RetrievalEmbeddingInput::deadline_unix_ms`] — the gateway's own configured
    /// handler timeout (`bins/gateway/src/guard.rs::GuardSettings::handler_timeout`), not a
    /// literal (§78.1).
    handler_timeout: Duration,
    /// ADR-0081 D-A D5: the query-hash log's in-flight writes and their deadline, derived from the pool on first use.
    query_log_gate: OnceLock<(Arc<Semaphore>, Duration)>,
    /// ADR-0084 D-B: the local rerank lane (the worker client and the deployment model pin); `None` when no worker
    /// serves rerank, which a profile that turns the lane on does not allow (bootstrap refuses it).
    rerank: Option<RerankLane>,
    /// ADR-0084 D-B Policy / ADR-0083 U4: the one in-Cell text-processing decision per tenant, read once per request
    /// for both the sparse leg and the rerank branch. Production leaves the default, `bootstrap::default_text_processing_policy`;
    /// a test sets another through [`SemanticRecallRuntime::with_text_processing_policy`].
    text_processing_allowed: fn(TenantId) -> bool,
}

impl std::fmt::Debug for SemanticRecallRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SemanticRecallRuntime")
    }
}

pub struct SemanticRecallVersions {
    pub embedding_version: String,
    pub dimension: u32,
}

impl SemanticRecallRuntime {
    pub fn new(
        port: Arc<dyn RetrievalEmbeddingPort>,
        qdrant: Arc<dyn IntraCellHttpTransport>,
        cell_registry: IntraCellResourceRegistry,
        versions: SemanticRecallVersions,
        handler_timeout: Duration,
        rerank: Option<RerankLane>,
    ) -> Result<Self, ErrorCode> {
        let SemanticRecallVersions {
            embedding_version,
            dimension,
        } = versions;
        if embedding_version.trim().is_empty() || dimension == 0 || handler_timeout.is_zero() {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            port,
            qdrant,
            cell_registry,
            embedding_version,
            dimension,
            handler_timeout,
            query_log_gate: OnceLock::new(),
            rerank,
            text_processing_allowed: crate::bootstrap::default_text_processing_policy(),
        })
    }

    /// A runtime that reads `policy` instead of the default policy for every tenant.
    #[must_use]
    pub fn with_text_processing_policy(mut self, policy: fn(TenantId) -> bool) -> Self {
        self.text_processing_allowed = policy;
        self
    }

    /// At most a quarter of the pool (minimum one) writes log rows at once, so the log can never take the answer path's
    /// connections, and a write lives no longer than the pool's own acquire timeout.
    fn query_log_gate(&self, log_port: &dyn RecallQueryLogPort) -> &(Arc<Semaphore>, Duration) {
        self.query_log_gate.get_or_init(|| {
            let (max_connections, acquire_timeout) = log_port.query_log_limits();
            let permits = usize::try_from(max_connections / 4)
                .unwrap_or(usize::MAX)
                .max(1);
            (Arc::new(Semaphore::new(permits)), acquire_timeout)
        })
    }

    pub(crate) async fn visible_index_count(
        &self,
        reads: &ContextProjectionReader,
        request: VisibleIndexRead<'_>,
    ) -> Option<u64> {
        reads
            .count_visible(self.qdrant.as_ref(), &self.cell_registry, request)
            .await
    }
}

pub struct RecallSearchRequest {
    pub query: String,
    pub workspace_id: WorkspaceId,
    pub consistency_token: Option<String>,
    pub mode: Option<String>,
    pub completeness_request: Option<String>,
    pub limit: Option<u32>,
    pub subject_ids: Vec<SubjectId>,
    pub affect: Option<AffectFilter>,
    pub mood_congruence: Option<MoodPoint>,
}

struct GatewayMoodRerank<'a> {
    store: &'a dyn AffectStore,
    mood: Option<MoodPoint>,
}

#[async_trait]
impl LateMemoryRerankPort for GatewayMoodRerank<'_> {
    async fn rerank_memories(
        &self,
        authorization: &AuthorizationScope,
        items: &mut [MaterializedItem],
    ) -> Result<u32, ErrorCode> {
        let Some(mood) = self.mood else {
            return Ok(0);
        };
        let memory_ids: Vec<Uuid> = items
            .iter()
            .filter_map(|item| match item {
                MaterializedItem::Memory { memory_id, .. } => Some(*memory_id),
                _ => None,
            })
            .collect();
        let rows = affects_for_memories(self.store, authorization, &memory_ids).await?;
        let observed = observed(&rows, time::OffsetDateTime::now_utc());
        let order = rerank_by_mood(memory_ids, mood, &observed);
        let rank = |item: &MaterializedItem| match item {
            MaterializedItem::Memory { memory_id, .. } => order
                .iter()
                .position(|id| id == memory_id)
                .unwrap_or(usize::MAX),
            _ => usize::MAX,
        };
        items.sort_by_key(rank);
        u32::try_from(order.len()).map_err(|_| ErrorCode::Internal)
    }
}

struct GatewayRecallSupport {
    log_gate: Arc<Semaphore>,
    log_deadline: Duration,
}

#[async_trait]
impl RecallAsyncSupport for GatewayRecallSupport {
    async fn run_candidate_legs(
        &self,
        dense: BoxFuture<
            '_,
            Result<Vec<humaux_application::recall_read::RecallCandidate>, DenseLegFailure>,
        >,
        sparse: Option<(
            Duration,
            BoxFuture<
                '_,
                Result<Vec<humaux_application::recall_read::RecallCandidate>, &'static str>,
            >,
        )>,
    ) -> (
        Result<Vec<humaux_application::recall_read::RecallCandidate>, DenseLegFailure>,
        Option<(
            Result<Vec<humaux_application::recall_read::RecallCandidate>, SparseLegFailure>,
            Duration,
        )>,
    ) {
        let sparse_fut = async move {
            let (budget, call) = sparse?;
            let started = Instant::now();
            let outcome = match tokio::time::timeout(budget, call).await {
                Ok(Ok(candidates)) => Ok(candidates),
                Ok(Err(class)) => Err(SparseLegFailure::Class(class)),
                Err(_elapsed) => Err(SparseLegFailure::Timeout),
            };
            Some((outcome, started.elapsed()))
        };
        tokio::join!(dense, sparse_fut)
    }

    async fn timeout_rerank(
        &self,
        wait: Duration,
        call: BoxFuture<'_, RerankAnswer>,
    ) -> Option<RerankAnswer> {
        tokio::time::timeout(wait, call).await.ok()
    }

    async fn timeout_rerank_until(
        &self,
        wait: Duration,
        deadline: Instant,
        mut call: BoxFuture<'_, RerankAnswer>,
    ) -> Option<RerankAnswer> {
        let cutoff = Instant::now()
            .checked_add(wait)
            .map_or(deadline, |local| local.min(deadline));
        // Tokio polls the scorer before its timer (#297).
        let bounded_call = poll_fn(|cx| {
            if Instant::now() >= cutoff {
                Poll::Ready(None)
            } else {
                call.as_mut().poll(cx).map(Some)
            }
        });
        tokio::time::timeout_at(cutoff.into(), bounded_call)
            .await
            .ok()
            .flatten()
            .filter(|_| Instant::now() < cutoff)
    }

    fn spawn_query_log(
        &self,
        request_id: Uuid,
        log_port: Arc<dyn RecallQueryLogPort>,
        job: RecallQueryLogJob,
    ) {
        let Ok(permit) = Arc::clone(&self.log_gate).try_acquire_owned() else {
            report_query_log_failure(request_id, "dropped_backpressure");
            return;
        };
        let deadline = self.log_deadline;
        // ponytail: rows in flight at shutdown are lost; observability only
        tokio::spawn(async move {
            let _permit = permit;
            let RecallQueryLogJob {
                tenant_id,
                workspace_id,
                user_id,
                digest,
                counts,
            } = job;
            let logged = tokio::time::timeout(
                deadline,
                log_port.record_query(tenant_id, workspace_id, user_id, &digest, &counts),
            )
            .await;
            match logged {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => report_query_log_failure(request_id, &reason),
                Err(_elapsed) => report_query_log_failure(request_id, "timeout"),
            }
        });
    }

    fn record_diagnostic(&self, diagnostic: RecallDiagnostic<'_>) {
        match diagnostic {
            RecallDiagnostic::QueryLogFailed { request_id, reason } => {
                report_query_log_failure(request_id, reason);
            }
            RecallDiagnostic::StageClockOutOfSequence { laps } => {
                eprintln!("humaux-gateway: recall stage_clock_out_of_sequence laps={laps:?}");
            }
            RecallDiagnostic::PlacementMissing { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} placement_missing");
            }
            RecallDiagnostic::PlacementLookupFailed { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} placement_lookup_failed");
            }
            RecallDiagnostic::LimitNotProfileTopK {
                request_id,
                limit,
                profile_top_k,
            } => {
                eprintln!(
                    "humaux-gateway: recall request_id={request_id} limit_not_profile_top_k \
                     limit={limit} profile_top_k={profile_top_k}"
                );
            }
            RecallDiagnostic::ProjectionSelectorFailed { request_id } => {
                eprintln!(
                    "humaux-gateway: recall request_id={request_id} projection_selector_failed"
                );
            }
            RecallDiagnostic::StreamUninitialized { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} stream_uninitialized");
            }
            RecallDiagnostic::NoServingProjection { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} no_serving_projection");
            }
            RecallDiagnostic::QueryEmbeddingDimensionMismatch {
                request_id,
                reported,
                vector_len,
                expected,
            } => {
                eprintln!(
                    "humaux-gateway: recall request_id={request_id} query_embedding_dimension_mismatch \
                     reported={reported} vector_len={vector_len} expected={expected}"
                );
            }
            RecallDiagnostic::QueryEmbeddingSkipped { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} query_embedding_skipped");
            }
            RecallDiagnostic::QueryScanRejected { request_id } => {
                eprintln!("humaux-gateway: recall request_id={request_id} query_scan_rejected");
            }
            RecallDiagnostic::QueryEmbeddingUnavailable { request_id, reason } => {
                eprintln!(
                    "humaux-gateway: recall request_id={request_id} query_embedding_unavailable \
                     reason={reason}"
                );
            }
            other => record_execution_diagnostic(other),
        }
    }
}

fn record_execution_diagnostic(diagnostic: RecallDiagnostic<'_>) {
    match diagnostic {
        RecallDiagnostic::TombstoneReadFailed { request_id } => {
            eprintln!("humaux-gateway: recall request_id={request_id} tombstone_read_failed");
        }
        RecallDiagnostic::DenseQueryBuildFailed { request_id } => {
            eprintln!("humaux-gateway: recall request_id={request_id} dense_query_build_failed");
        }
        RecallDiagnostic::CardProfilePolicyReadFailed { request_id } => {
            eprintln!(
                "humaux-gateway: recall request_id={request_id} card_profile_policy_read_failed"
            );
        }
        RecallDiagnostic::QdrantQueryFailed { request_id } => {
            eprintln!("humaux-gateway: recall request_id={request_id} qdrant_query_failed");
        }
        RecallDiagnostic::SparseLegFailed { request_id, class } => {
            eprintln!(
                "humaux-gateway: recall request_id={request_id} sparse_leg_failed class={class}"
            );
        }
        RecallDiagnostic::ConsistencyTokenRefused { request_id, reason } => {
            eprintln!(
                "humaux-gateway: recall request_id={request_id} consistency_token_refused \
                 reason={reason}"
            );
        }
        RecallDiagnostic::MaterializeFailed { request_id, class } => {
            eprintln!(
                "humaux-gateway: recall request_id={request_id} materialize_failed class={class}"
            );
        }
        RecallDiagnostic::MoodRerankFailed { request_id } => {
            eprintln!("humaux-gateway: recall request_id={request_id} mood_rerank_failed");
        }
        RecallDiagnostic::VisibleIndexCountUnavailable { request_id } => {
            eprintln!(
                "humaux-gateway: recall request_id={request_id} visible_index_count_unavailable"
            );
        }
        RecallDiagnostic::RerankFailedNoDocuments {
            call_id,
            visible_len,
        } => {
            eprintln!(
                "humaux-gateway: recall request_id={call_id} rerank_failed class=no_documents visible={visible_len}"
            );
        }
        RecallDiagnostic::RerankFailedClass { call_id, class } => {
            eprintln!("humaux-gateway: recall request_id={call_id} rerank_failed class={class}");
        }
        _ => {}
    }
}

fn report_query_log_failure(request_id: Uuid, reason: &str) {
    eprintln!("humaux-gateway: recall request_id={request_id} query_log_failed reason={reason}");
}

impl From<RecallSearchRequest> for (RecallSearchRequest, Option<RecallProjectContext>) {
    fn from(input: RecallSearchRequest) -> Self {
        (input, None)
    }
}

pub async fn search(
    reads: ContextRecallReadWiring,
    runtime: Arc<SemanticRecallRuntime>,
    catalog: Arc<CanonicalCatalog>,
    authorization: AuthorizationScope,
    request_id: Uuid,
    bootstrap: ContextBootstrap,
    input: impl Into<(RecallSearchRequest, Option<RecallProjectContext>)>,
) -> Result<PendingEnvelope<ToolOutput>, ErrorCode> {
    let (input, project_context) = input.into();
    search_with_reference(
        reads,
        runtime,
        catalog,
        authorization,
        request_id,
        bootstrap,
        RecallReadRequest {
            input,
            project_context,
            startup: None,
            execution_deadline: None,
        },
    )
    .await
}

pub(crate) struct RecallReadRequest {
    pub(crate) input: RecallSearchRequest,
    pub(crate) project_context: Option<RecallProjectContext>,
    pub(crate) startup: Option<StartupRecall>,
    pub(crate) execution_deadline: Option<Instant>,
}

pub(crate) async fn search_with_reference(
    reads: ContextRecallReadWiring,
    runtime: Arc<SemanticRecallRuntime>,
    catalog: Arc<CanonicalCatalog>,
    authorization: AuthorizationScope,
    request_id: Uuid,
    bootstrap: ContextBootstrap,
    request: RecallReadRequest,
) -> Result<PendingEnvelope<ToolOutput>, ErrorCode> {
    let RecallReadRequest {
        input,
        project_context,
        startup,
        execution_deadline,
    } = request;
    let mut seed_memory_ids = Vec::new();
    if input.mode.as_deref().is_some_and(|mode| mode != "semantic")
        || input.completeness_request.as_deref() == Some("required")
    {
        return Err(ErrorCode::DependencyUnavailable);
    }
    let text_processing_allowed = (runtime.text_processing_allowed)(authorization.tenant_id());
    let (family, key) = bootstrap.request_stream(authorization.tenant_id(), input.workspace_id);
    let route_store = reads.route();
    let hydration = reads.hydration();
    let index_store = reads.index(runtime.qdrant.as_ref(), &runtime.cell_registry);
    let log_port = reads.query_log();
    let (log_gate, log_deadline) = runtime.query_log_gate(log_port.as_ref());
    let async_support = GatewayRecallSupport {
        log_gate: Arc::clone(log_gate),
        log_deadline: *log_deadline,
    };
    let affect = reads.affect();
    let late_rerank = GatewayMoodRerank {
        store: &affect,
        mood: input.mood_congruence,
    };
    let config = SearchRecallConfig {
        request_id,
        authorization: authorization.clone(),
        family,
        key,
        profile: &bootstrap.profile,
        binary_build: &bootstrap.binary_build,
        projection_lag: bootstrap.projection_lag,
        embedding_version: &runtime.embedding_version,
        embedding_dimension: runtime.dimension,
        handler_timeout: runtime.handler_timeout,
        execution_deadline,
        rerank: runtime.rerank.as_ref(),
        text_processing_allowed,
        startup,
    };
    let use_case_input = SearchRecallInput {
        query: input.query,
        workspace_id: input.workspace_id,
        consistency_token: input.consistency_token,
        mode: input.mode,
        completeness_request: input.completeness_request,
        limit: input.limit,
        subject_ids: input.subject_ids,
        affect: input.affect.as_ref().map(AffectFilter::read_view),
        project_context,
    };
    let outcome = search_recall(
        SearchRecallPorts {
            embedding: runtime.port.as_ref(),
            route: &route_store,
            index: &index_store,
            hydration: &hydration,
            query_log: log_port,
            late_rerank: &late_rerank,
            async_support: &async_support,
        },
        config,
        use_case_input,
        |value| {
            catalog.validate_output(ToolName::Recall, &value)?;
            seed_memory_ids = recall_shadow_seed_ids(&value);
            let text = serde_json::to_string(&value).map_err(|_| ErrorCode::Internal)?;
            Ok(ToolOutput {
                text,
                structured_content: value,
                is_error: false,
            })
        },
    )
    .await;
    observe_recall_graph_shadow(&reads, authorization, seed_memory_ids).await;
    outcome
}

const SHADOW_SEED_LIMIT: usize = 64;

fn recall_shadow_seed_ids(value: &Value) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for item in value["items"].as_array().into_iter().flatten() {
        if item["kind"] != "memory" {
            continue;
        }
        let Some(id) = item["memory_id"]
            .as_str()
            .and_then(|raw| Uuid::parse_str(raw).ok())
        else {
            continue;
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
        if ids.len() == SHADOW_SEED_LIMIT {
            break;
        }
    }
    ids
}

async fn observe_recall_graph_shadow(
    reads: &ContextRecallReadWiring,
    authorization: AuthorizationScope,
    seed_memory_ids: Vec<Uuid>,
) {
    let now = time::OffsetDateTime::now_utc();
    let shadow_request = GraphExpansionRequest {
        authorization,
        seed_memory_ids,
        valid_at: now,
        known_at: now,
        context_id: None,
        budget: GraphExpansionBudget::adr_defaults(),
    };
    let _ = observe_shadow_graph_expansion(
        reads.pool.as_ref(),
        &shadow_request,
        graph_shadow_sample_rate(),
    )
    .await;
}

#[derive(serde::Deserialize)]
pub(crate) struct StartupReference {
    pub project_id: Option<Uuid>,
    query: Option<String>,
    #[serde(default)]
    subject_ids: Vec<Uuid>,
    max_items: Option<usize>,
    max_bytes: Option<usize>,
    candidate_multiplier: Option<u32>,
}

impl StartupReference {
    pub(crate) fn zero_budget(&self) -> bool {
        self.max_items == Some(0) || self.max_bytes == Some(0)
    }
}

#[derive(serde::Deserialize)]
struct StartupBudgetPolicy {
    max_items: usize,
}

fn startup_budget_policy() -> &'static StartupBudgetPolicy {
    static POLICY: std::sync::LazyLock<StartupBudgetPolicy> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("../../../config/startup_reference.json"))
            .expect("ADR-0142 checked-in startup budget")
    });
    &POLICY
}

pub(crate) struct StartupReferenceSection {
    pub content: Option<Value>,
    pub clipped: bool,
}
const STARTUP_MAX_BYTES: usize = 1200;
const STARTUP_CANDIDATE_MULTIPLIER: u32 = 4;

pub(crate) struct StartupReferenceRequest {
    pub reference: StartupReference,
    pub task_id: Option<Uuid>,
    pub remaining_tokens: u32,
    pub expected_target: Option<StartupReferenceTarget>,
    pub host_transport: bool,
}

impl StartupReferenceRequest {
    fn limits(&self) -> (usize, usize, Option<usize>) {
        let max_items = startup_budget_policy().max_items;
        let item_limit = self.reference.max_items.unwrap_or(max_items).min(max_items);
        let mut byte_limit = self
            .reference
            .max_bytes
            .unwrap_or(STARTUP_MAX_BYTES)
            .min(STARTUP_MAX_BYTES);
        if self.expected_target.is_none() {
            byte_limit = byte_limit.min(self.remaining_tokens.saturating_mul(4) as usize);
        }
        let host_limit = self
            .host_transport
            .then_some(self.remaining_tokens as usize);
        (item_limit, byte_limit, host_limit)
    }
}

pub(crate) async fn startup_reference(
    reads: ContextRecallReadWiring,
    runtime: Option<Arc<SemanticRecallRuntime>>,
    catalog: Arc<CanonicalCatalog>,
    request: &AuthorizedRequest,
    bootstrap: ContextBootstrap,
    input: StartupReferenceRequest,
) -> Result<StartupReferenceSection, &'static str> {
    let (item_limit, byte_limit, host_limit) = input.limits();
    let StartupReferenceRequest {
        reference: requested,
        task_id,
        expected_target,
        ..
    } = input;
    let section = json!({"title": "参考", "items": []});
    let framing_bytes = json!({"reference": &section}).to_string().len();
    if item_limit == 0 || byte_limit <= framing_bytes {
        return Ok(StartupReferenceSection {
            content: None,
            clipped: true,
        });
    }
    if requested.project_id.is_none() && task_id.is_none() {
        return Err("reference_project_unresolved");
    }
    let workspace_id = request
        .workspace_id()
        .ok_or("reference_project_unresolved")?;
    let runtime = runtime.ok_or("reference_recall_unavailable")?;
    let project_context = RecallProjectContext {
        project_id: requested.project_id,
        task_id,
    };
    let recalled = tokio::time::timeout(runtime.handler_timeout, async {
        let subjects: Vec<_> = requested.subject_ids.into_iter().map(SubjectId).collect();
        let unresolved = if subjects.is_empty() {
            "reference_project_unresolved"
        } else {
            "reference_customer_unbound"
        };
        let (target, title) = resolve_startup_reference(
            &reads.hydration(),
            request.authorization(),
            workspace_id,
            project_context,
            &subjects,
        )
        .await
        .map_err(|_| "reference_project_unavailable")?
        .ok_or(unresolved)?;
        if expected_target.is_some_and(|expected| target != expected) {
            return Err("reference_binding_changed");
        }
        let query = requested
            .query
            .or(title)
            .filter(|query| !query.trim().is_empty() && query.len() <= 4096)
            .ok_or("reference_query_unavailable")?;
        let input = RecallSearchRequest {
            query,
            workspace_id,
            consistency_token: None,
            mode: Some("semantic".into()),
            completeness_request: None,
            limit: None,
            subject_ids: subjects,
            affect: None,
            mood_congruence: None,
        };
        search_with_reference(
            reads,
            runtime,
            catalog,
            request.authorization().clone(),
            request.request_id(),
            bootstrap,
            RecallReadRequest {
                input,
                project_context: None,
                execution_deadline: None,
                startup: Some(StartupRecall {
                    target,
                    candidate_multiplier: requested
                        .candidate_multiplier
                        .unwrap_or(STARTUP_CANDIDATE_MULTIPLIER)
                        .clamp(1, STARTUP_CANDIDATE_MULTIPLIER),
                }),
            },
        )
        .await
        .map(|pending| pending.finish(|_, _, _| ()).structured_content)
        .map_err(|_| "reference_recall_unavailable")
    })
    .await
    .map_err(|_| "reference_timeout")??;
    render_startup_items(
        recalled,
        section,
        framing_bytes,
        item_limit,
        byte_limit,
        host_limit,
    )
}

fn startup_frames_fit(title: &Value, items: &[Value], limit: usize) -> bool {
    static HOSTS: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("../../../config/startup_hosts.json"))
            .expect("ADR-0142 checked-in startup hosts")
    });
    let data = json!({"items": items, "title": title})
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let text = format!("\n<humaux-reference-data>\n{data}\n</humaux-reference-data>\n");
    let adapter_expansion = items.iter().map(adapter_float_expansion).sum();
    let limit = limit.saturating_sub(adapter_expansion);

    // ADR-0142 H3: use the same UTF-8 upper bound as the adapter for both frames.
    HOSTS
        .as_object()
        .expect("startup host map")
        .values()
        .filter(|host| host.get("output").is_some())
        .all(|host| {
            let output = &host["output"];
            let context = output["context"].as_str().expect("startup output context");
            let wire = if let Some(steps) = output["steps"].as_str() {
                json!({ steps: [{ context: text }] })
            } else {
                let container = output["container"]
                    .as_str()
                    .expect("startup output container");
                let event = output["event"].as_str().expect("startup output event");
                json!({ container: { event: host["events"]["start"], context: text } })
            };
            if wire.to_string().len() + 1 > limit {
                return false;
            }

            let witness = &host["witness"];
            let rendered = if witness["escape_angles"] == true {
                text.replace('<', "&lt;").replace('>', "&gt;")
            } else {
                text.clone()
            };
            let model_bytes = if let Some(prefix) = witness["prefix"].as_str() {
                let suffix = witness["suffix"].as_str().expect("startup frame suffix");
                prefix.len()
                    + rendered.len()
                    + suffix.len()
                    + witness["model_tail"].as_str().unwrap_or_default().len()
            } else if let Some(wrapper) = witness["wrapper"].as_str() {
                let padding = witness["padding"].as_str().unwrap_or_default();
                wrapper.len() * 2 + padding.len() * 2 + rendered.len() + 5
            } else {
                let parts = witness["parts"].as_str().expect("startup model parts");
                let mut message = json!({
                    "role": witness["role"].as_str().unwrap_or("developer"),
                    parts: [{"type": witness["text_type"], "text": rendered}],
                });
                if let Some(kind) = witness.get("message_type") {
                    message["type"] = kind.clone();
                }
                message.to_string().len()
            };
            model_bytes <= limit
        })
}

fn adapter_float_expansion(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(adapter_float_expansion).sum(),
        Value::Object(fields) => fields.values().map(adapter_float_expansion).sum(),
        // ADR-0142 H3: Python reserializes floats, up to 24 bytes for signed binary64.
        Value::Number(number) if number.is_f64() => {
            24_usize.saturating_sub(number.to_string().len())
        }
        _ => 0,
    }
}

fn render_startup_items(
    recalled: Value,
    mut section: Value,
    framing_bytes: usize,
    item_limit: usize,
    byte_limit: usize,
    host_limit: Option<usize>,
) -> Result<StartupReferenceSection, &'static str> {
    let mut bytes = framing_bytes;
    let mut budget_clipped = false;
    let title = section["title"].clone();
    let items = section["items"]
        .as_array_mut()
        .ok_or("reference_recall_unavailable")?;
    for record in recalled["items"].as_array().into_iter().flatten() {
        if record["kind"] != "memory" {
            continue;
        }
        let Some(content) = record.get("content") else {
            continue;
        };
        if items.len() == item_limit {
            budget_clipped = true;
            break;
        }
        let sources: Vec<_> = record["project_attribution"]["projects"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|source| match source["relation"].as_str() {
                Some("same" | "related") => {
                    Some(json!({"label": "同树·未核验", "title": source["title"]}))
                }
                Some("other") => {
                    Some(json!({"label": "其他项目·未核验", "title": source["title"]}))
                }
                None if source["label"] == "其他项目" => {
                    Some(json!({"label": "其他项目·未核验"}))
                }
                _ => None,
            })
            .collect();
        let sources = if sources.is_empty() {
            vec![json!({"label": "未归属·未核验"})]
        } else {
            sources
        };
        let item = json!({"content": content, "sources": sources});
        let next = bytes.saturating_add(item.to_string().len() + usize::from(!items.is_empty()));
        if next > byte_limit {
            budget_clipped = true;
            continue;
        }
        items.push(item);
        if host_limit.is_some_and(|limit| !startup_frames_fit(&title, items, limit)) {
            items.pop();
            budget_clipped = true;
            continue;
        }
        bytes = next;
    }
    let content = (!items.is_empty()).then_some(section);
    if content.is_none() && !budget_clipped {
        return Err("reference_no_hits");
    }
    Ok(StartupReferenceSection {
        content,
        clipped: budget_clipped,
    })
}

#[derive(serde::Deserialize)]
pub(crate) struct ExperienceLookupInput {
    pub workspace_id: Uuid,
    pub task_id: Uuid,
    query: String,
    consistency_token: Option<String>,
}

pub(crate) async fn experience_lookup(
    reads: &ContextRecallReadWiring,
    runtime: &SemanticRecallRuntime,
    bootstrap: &ContextBootstrap,
    request: &AuthorizedRequest,
    input: ExperienceLookupInput,
    budget: &ExperienceLookupBudget,
    charge_attempt: impl FnOnce() -> Result<(), ErrorCode>,
) -> Result<Option<(LookupPublicationClaim, Vec<CrossBusinessReference>)>, ErrorCode> {
    let workspace = WorkspaceId(input.workspace_id);
    let authorization = request.authorization();
    let lookup = CrossBusinessLookup {
        authorization,
        workspace,
        task_id: input.task_id,
        declared_subjects: &[],
    };
    let (family, key) = bootstrap.request_stream(authorization.tenant_id(), workspace);
    let routes = reads.route();
    let state = routes
        .family_read_state(authorization, &key, UnservedLedger::Skip)
        .await?;
    let route = CrossBusinessIndexRoute {
        family: &family,
        projection_version: state.serving.as_deref(),
        embedding_version: &runtime.embedding_version,
        consistency_token: input.consistency_token.as_deref(),
    };
    let postgres_reader = reads.experience_reader();
    let reader: &dyn CrossBusinessReferenceReadPort = &postgres_reader;
    let batch = reader.qualify_indexed_references(&lookup, &route).await?;
    charge_attempt()?;
    if route.projection_version.is_none() && route.consistency_token.is_none() {
        return Err(ErrorCode::DependencyUnavailable);
    }
    let Some(batch) = batch else {
        return Ok(None);
    };
    let publication = lookup_publication_claim(&batch.candidates)?;
    if batch.point_to_memory.is_empty() {
        let references = reader
            .read_ranked_indexed_references(&lookup, &route, &batch, &[])
            .await?;
        return Ok(Some((publication, references)));
    }
    let profile = &bootstrap.profile;
    let intent = RetrievalIntent::new(input.query, Vec::new(), BTreeSet::new(), BTreeSet::new())
        .map_err(|_| ErrorCode::InvalidInput)?;
    let retrieval = prepare_request(intent, profile).map_err(|_| ErrorCode::Internal)?;
    let query = retrieval.trusted_query().ok_or(ErrorCode::Internal)?;
    let placement = routes
        .private_memory_placement(authorization.tenant_id())
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
        .ok_or(ErrorCode::DependencyUnavailable)?;
    let version = route
        .projection_version
        .ok_or(ErrorCode::DependencyUnavailable)?;
    let text_processing_allowed = (runtime.text_processing_allowed)(authorization.tenant_id());
    if !profile.sparse_leg_enabled() || !text_processing_allowed {
        return Err(ErrorCode::DependencyUnavailable);
    }
    let (tombstoned_seqs, sparse_ready) = routes
        .tombstones_and_sparse_readiness(
            authorization,
            &family.with_version(version.to_owned()),
            Some((&placement, &runtime.embedding_version)),
        )
        .await?;
    if !sparse_ready {
        return Err(ErrorCode::DependencyUnavailable);
    }
    let embedding = embed_experience_lookup(
        runtime,
        request,
        input.workspace_id,
        retrieval.profile_fingerprint_identity().as_str(),
        query.text(),
    )
    .await?;
    let log_port = reads.query_log();
    let (log_gate, log_deadline) = runtime.query_log_gate(log_port.as_ref());
    let support = GatewayRecallSupport {
        log_gate: Arc::clone(log_gate),
        log_deadline: *log_deadline,
    };
    let references = rank_indexed_cross_business_references(
        reader,
        &reads.index(runtime.qdrant.as_ref(), &runtime.cell_registry),
        &support,
        &lookup,
        CrossBusinessIndexSearch {
            route,
            placement: &placement,
            profile,
            candidate_depth: budget.candidate_depth(),
            query,
            embedding,
            tombstoned_seqs,
            text_processing_allowed,
        },
        batch,
    )
    .await?;
    Ok(Some((publication, references)))
}

fn lookup_publication_claim(
    candidates: &CrossBusinessCandidates,
) -> Result<LookupPublicationClaim, ErrorCode> {
    let task = candidates.target.task.ok_or(ErrorCode::Internal)?;
    Ok(LookupPublicationClaim {
        task: TaskId(task.task_id),
        run: TaskRunId(candidates.task_lease.run_id),
        fence: FencingToken(candidates.task_lease.fencing_token),
        project: candidates.target.project_id,
        project_version: task.project_version,
        binding_version: task.binding_version,
    })
}

async fn embed_experience_lookup(
    runtime: &SemanticRecallRuntime,
    request: &AuthorizedRequest,
    input_workspace: Uuid,
    profile_fingerprint: &str,
    query: &str,
) -> Result<Vec<f32>, ErrorCode> {
    let authorization = request.authorization();
    let deadline_unix_ms = i64::try_from(
        (SystemTime::now() + runtime.handler_timeout)
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ErrorCode::Internal)?
            .as_millis(),
    )
    .map_err(|_| ErrorCode::Internal)?;
    match runtime
        .port
        .embed_query(RetrievalEmbeddingInput {
            authorization,
            workspace_id: WorkspaceId(input_workspace),
            request_id: request.request_id(),
            logical_call_id: request.request_id(),
            attempt_no: 1,
            profile_fingerprint,
            dimension: runtime.dimension,
            query,
            deadline_unix_ms,
        })
        .await?
    {
        RetrievalEmbeddingOutcome::Embedded {
            vector, dimension, ..
        } if dimension == runtime.dimension && vector.len() == dimension as usize => Ok(vector),
        RetrievalEmbeddingOutcome::Unavailable { reason } if reason == "SCAN_REJECTED" => {
            Err(ErrorCode::Forbidden)
        }
        RetrievalEmbeddingOutcome::Unavailable { reason } if reason == "FORBIDDEN" => {
            let denied = egress_denied_degradation(Err(ErrorCode::Forbidden));
            debug_assert_eq!(denied.len(), 1);
            Err(ErrorCode::DependencyUnavailable)
        }
        RetrievalEmbeddingOutcome::ProviderUnavailable {
            failure: TrustedProviderFailure::TimedOut,
        } => {
            let timed_out = embed_provider_timeout_degradation(QueryEmbedOutcome::ProviderTimedOut);
            debug_assert_eq!(timed_out.len(), 1);
            Err(ErrorCode::DependencyUnavailable)
        }
        _ => Err(ErrorCode::DependencyUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_application::recall_read::{
        ItemFreshness, MaterializationSnapshot, MaterializedBodies, ProcessingState,
        render_recall_items,
    };
    use humaux_retrieval::completeness::FreshnessClass;
    use humaux_retrieval::rerank::ModelIdentity;
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn startup_reference_distinguishes_full_clipping_from_no_hits() {
        let section = json!({"title": "参考", "items": []});
        let framing_bytes = json!({"reference": &section}).to_string().len();
        let max_items = startup_budget_policy().max_items;
        let returned = json!({"items": [{"kind":"memory", "content":"oversized"}]});
        let clipped = render_startup_items(
            returned,
            section.clone(),
            framing_bytes,
            max_items,
            framing_bytes + 1,
            None,
        )
        .expect("full clipping keeps its receipt");
        assert!(clipped.clipped);
        assert!(clipped.content.is_none());
        assert_eq!(
            render_startup_items(
                json!({"items": []}),
                section,
                framing_bytes,
                max_items,
                framing_bytes + 1,
                None,
            )
            .err(),
            Some("reference_no_hits")
        );
    }

    #[test]
    fn startup_host_budget_selects_whole_items_with_wrappers() {
        let section = json!({"title": "参考", "items": []});
        let framing_bytes = json!({"reference": &section}).to_string().len();
        let oversized =
            json!({"kind": "memory", "content": format!("{}{}", "\"".repeat(3), "x".repeat(37))});
        let fitting = json!({"kind": "memory", "content": "x".repeat(31)});
        let render = |items| {
            render_startup_items(
                json!({"items": items}),
                section.clone(),
                framing_bytes,
                3,
                STARTUP_MAX_BYTES,
                Some(300),
            )
            .unwrap()
        };
        let result = render(vec![oversized.clone(), fitting]);
        assert_eq!(
            result.content.unwrap()["items"][0]["content"],
            "x".repeat(31)
        );
        assert!(result.clipped);
        let result = render(vec![oversized]);
        assert!(result.clipped);
        assert!(result.content.is_none());
    }

    #[test]
    fn startup_host_budget_covers_adapter_float_serialization() {
        let items = [json!({
            "content": [1e-7, "x".repeat(24)],
            "sources": [{"label": "未归属·未核验"}],
        })];
        assert!(!startup_frames_fit(&json!("参考"), &items, 300));
    }

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn pin() -> ModelIdentity {
        ModelIdentity::new("org/model", "rev", "recipe", HASH, HASH).expect("a valid identity")
    }

    /// ADR-0111 D-C: unclassified Evidence prevents a fresh-only envelope claim.
    #[test]
    fn fresh_memory_with_temporary_evidence_has_unknown_summary() {
        let memory_id = Uuid::from_u128(1);
        let evidence_id = Uuid::from_u128(2);
        let unknown = ItemFreshness {
            class: FreshnessClass::Unknown,
            policy_id: None,
            policy_version: None,
            latest_evidence_at: None,
            state_age_seconds: None,
        };
        let mut fresh = unknown.clone();
        fresh.class = FreshnessClass::Fresh;
        fresh.policy_id = Some("evidence-per-type");
        fresh.policy_version = Some(1);
        let bodies = MaterializedBodies {
            snapshot: MaterializationSnapshot {
                context_snapshot_seq: 0,
                snapshot_token_sha256: String::new(),
            },
            items: vec![
                MaterializedItem::Memory {
                    memory_id,
                    content: json!({}),
                },
                MaterializedItem::TemporaryEvidence {
                    evidence_id,
                    stream_seq: 1,
                    processing_state: ProcessingState::Processing,
                    payload: json!({}),
                    linked_memory_ids: vec![],
                },
            ],
            freshness: HashMap::from([(memory_id, fresh), (evidence_id, unknown.clone())]),
        };
        assert_eq!(
            bodies.freshness_summary().class,
            FreshnessClass::Unknown,
            "ADR-0111 D-C: temporary Evidence must participate in the summary"
        );
        let rendered = render_recall_items(bodies.items, &bodies.freshness).expect("recall items");
        assert_eq!(rendered.len(), 2);
        CanonicalCatalog::load()
            .expect("catalog")
            .validate_output(ToolName::Recall, &json!({"items": rendered}))
            .expect("closed recall item schema");
        assert_eq!(
            rendered[1]["freshness"],
            serde_json::to_value(unknown).expect("annotation")
        );
    }

    #[tokio::test]
    async fn gateway_recall_support_times_out_stalled_rerank() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let answer = support
            .timeout_rerank(
                Duration::from_millis(20),
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    RerankAnswer::Scored {
                        scores: vec![1.0],
                        model: pin(),
                    }
                }),
            )
            .await;
        assert_eq!(answer, None);
    }

    #[tokio::test]
    async fn gateway_recall_support_returns_immediately_ready_scores_before_cutoff() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let cutoff = Instant::now() + Duration::from_secs(20);
        let answer = support
            .timeout_rerank_until(
                Duration::from_secs(10),
                cutoff,
                Box::pin(std::future::ready(RerankAnswer::Scored {
                    scores: vec![0.25, 0.75],
                    model: pin(),
                })),
            )
            .await;

        let Some(RerankAnswer::Scored { scores, .. }) = answer else {
            panic!("an immediately ready scorer must return scores before cutoff: {answer:?}");
        };
        assert_eq!(scores, vec![0.25, 0.75]);
    }

    #[tokio::test]
    async fn gateway_recall_support_does_not_poll_rerank_after_absolute_cutoff() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let cutoff = Instant::now();
        let sampled_at = cutoff - Duration::from_millis(50);
        let wait = cutoff.duration_since(sampled_at);
        let mut polled = false;
        let answer = support
            .timeout_rerank_until(
                wait,
                cutoff,
                Box::pin(async {
                    polled = true;
                    RerankAnswer::Scored {
                        scores: vec![1.0],
                        model: pin(),
                    }
                }),
            )
            .await;
        assert!(!polled, "scorer was polled after the absolute cutoff");
        assert_eq!(answer, None);
    }

    #[tokio::test]
    async fn gateway_recall_support_cancels_rerank_at_the_original_absolute_cutoff() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let timer_start = Instant::now();
        let cutoff = timer_start + Duration::from_millis(200);
        let sampled_at = timer_start - Duration::from_millis(800);
        let wait = cutoff.duration_since(sampled_at);
        let release_scores = cutoff + Duration::from_millis(400);
        assert!(release_scores < timer_start + wait);
        let (lifetime, mut cancelled) = tokio::sync::oneshot::channel();
        let mut first_poll = None;
        let call = Box::pin(async {
            first_poll = Some(Instant::now());
            tokio::time::sleep_until(release_scores.into()).await;
            let _ = lifetime.send(());
            RerankAnswer::Scored {
                scores: vec![1.0],
                model: pin(),
            }
        });
        let answer = support.timeout_rerank_until(wait, cutoff, call).await;
        let finished = Instant::now();
        let first_poll = first_poll.expect("positive budget must poll the scorer");
        assert!(first_poll < cutoff, "first poll missed the positive window");
        eprintln!(
            "rerank clock: sampled_wait={wait:?} budget_at_poll={:?} finished_after_cutoff={:?}",
            cutoff.duration_since(first_poll),
            finished.saturating_duration_since(cutoff)
        );
        assert_eq!(answer, None, "rebasing the wait admitted a late score");
        assert!(finished >= cutoff && finished < release_scores);
        assert_eq!(
            cancelled.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed),
            "the pending scorer must be dropped before releasing scores"
        );
    }

    #[tokio::test]
    async fn gateway_recall_support_does_not_repoll_a_scorer_past_the_local_cap() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let wait = Duration::from_millis(200);
        let started = Instant::now();
        let cutoff = started + Duration::from_secs(10);
        let mut first_poll = None;
        let mut polls = 0;
        let call = Box::pin(poll_fn(|_| {
            polls += 1;
            if polls == 1 {
                first_poll = Some(Instant::now());
                Poll::Pending
            } else {
                Poll::Ready(RerankAnswer::Scored {
                    scores: vec![1.0],
                    model: pin(),
                })
            }
        }));
        let mut bounded = Box::pin(support.timeout_rerank_until(wait, cutoff, call));
        poll_fn(|cx| {
            assert!(std::future::Future::poll(bounded.as_mut(), cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let after_local_cap = Instant::now() + wait;
        tokio::time::sleep_until(after_local_cap.into()).await;
        let repoll_at = Instant::now();
        assert!(repoll_at >= after_local_cap && repoll_at < cutoff);
        let answer = bounded.await;

        assert!(first_poll.expect("scorer must start with local budget") < started + wait);
        assert_eq!(polls, 1, "the local cap must block the second scorer poll");
        assert_eq!(answer, None);
    }

    #[tokio::test]
    async fn gateway_recall_support_discards_a_ready_score_crossing_cutoff_in_one_poll() {
        let support = GatewayRecallSupport {
            log_gate: Arc::new(Semaphore::new(1)),
            log_deadline: Duration::from_secs(1),
        };
        let cutoff = Instant::now() + Duration::from_millis(200);
        let mut returned_at = None;
        let call = Box::pin(async {
            assert!(Instant::now() < cutoff, "scorer must enter before cutoff");
            while Instant::now() < cutoff {
                std::thread::park_timeout(cutoff.saturating_duration_since(Instant::now()));
            }
            returned_at = Some(Instant::now());
            RerankAnswer::Scored {
                scores: vec![1.0],
                model: pin(),
            }
        });

        let answer = support
            .timeout_rerank_until(Duration::from_secs(10), cutoff, call)
            .await;

        assert!(returned_at.expect("scorer must return in the same poll") >= cutoff);
        assert_eq!(
            answer, None,
            "a score returned at or after cutoff was accepted"
        );
    }

    #[test]
    fn recall_shadow_seeds_keep_hydrated_memory_ids_in_order() {
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        let value = json!({
            "items": [
                {"kind": "memory", "memory_id": first.to_string()},
                {"kind": "temporary_evidence", "evidence_id": Uuid::from_u128(9).to_string()},
                {"kind": "memory", "memory_id": first.to_string()},
                {"kind": "memory", "memory_id": second.to_string()},
            ]
        });
        assert_eq!(recall_shadow_seed_ids(&value), vec![first, second]);
        let many: Vec<_> = (0..70)
            .map(|n| json!({"kind": "memory", "memory_id": Uuid::from_u128(n + 1).to_string()}))
            .collect();
        assert_eq!(recall_shadow_seed_ids(&json!({"items": many})).len(), 64);
    }
}
