//! `gateway::mcp_application` — Gateway implementation of the native MCP application port.
//! Depends-on: crates=[async-trait, axum, hex, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-protocol, humaux-retrieval, humaux-telemetry, humaux-testkit, postgres, serde, serde_json, sha2, time, tokio, uuid]; services=[PostgreSQL(role_gateway) r=[private.memory_records] w=[control.w2_test_request_intervals] x=[private.publish_continuity_facet, private.register_continuity_project], HTTP(gateway)]; env=[HUMAUX_CONTINUITY_DIRECT_PREAUTH_SAME_KEY, HUMAUX_CONTINUITY_W2_BARRIER_RUN_ID, HUMAUX_CONTINUITY_W2_BARRIER_SIDE]; modules=[application::bearer, application::confirm, application::continuity, application::coordination, application::distill, application::document_upload, application::lifecycle_execution, application::recall_read, application::remember, contracts::retrieval_config, domain::affect, domain::audit, domain::authority, domain::confirm, domain::context, domain::continuity, domain::coordination, domain::dataclass, domain::error, domain::evidence, domain::identity, domain::ids, domain::note, domain::source, domain::subject, gateway::acceptance, gateway::artifact, gateway::bootstrap, gateway::context, gateway::continuity, gateway::coordinate, gateway::guard, gateway::memory, gateway::recall, gateway::remember, protocol::mcp, protocol::mcp_catalog, retrieval::envelope, telemetry::metrics]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [no path mints and accepts in one call; the canonical catalog validates wire arguments before dispatch runs; a valid contract with no local implementation is denied by GatewayGuard, never silently no-op'd]
//! Spec: Baseline §33.10; §34.0.1; §78.1; ADR-0030; ADR-0031
//!
//! The canonical catalog validates wire arguments before this fixed dispatch
//! table runs.  Only routes with a complete local implementation appear here;
//! every other valid contract is admitted and denied by [`GatewayGuard`] rather
//! than becoming a successful no-op.

use std::{
    num::NonZeroU64,
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Extension, Json,
    extract::State,
    response::Response,
    routing::{MethodRouter, post},
};
use humaux_application::bearer::VerifiedAccess;
use humaux_application::confirm::ConfirmationNotePort;
use humaux_application::continuity::ContinuityEvidenceSource;
use humaux_application::continuity::ContinuityMemorySource;
use humaux_application::coordination::{
    LookupPublicationClaim, LookupPublicationPort, LookupUsage, RegisteredStartupSlot,
    StartupReadSlot, StartupReadSlotPort, StartupSlotEnd, TaskCoordinationPort, require_run_task,
};
use humaux_application::distill::ConfirmOutcome;
use humaux_application::distill::RejectOutcome;
use humaux_application::document_upload::DocumentUploadPort;
use humaux_application::lifecycle_execution::{
    ArchiveResult, LifecycleConfirmation, RestoreResult,
};
use humaux_application::recall_read::Lifecycle;
use humaux_application::recall_read::MemoryEnumerationParams;
use humaux_application::recall_read::MemoryGetTarget;
use humaux_application::recall_read::NoteEnumerationFilter;
use humaux_application::recall_read::{
    CrossBusinessReference, RecallProjectContext, StartupReferenceTarget, StartupTaskVersion,
    budget_experience_lookup, resolve_startup_reference,
};
use humaux_application::remember::{
    AtomicRememberRequest, BatchIssuerPort, BatchQuotaClaim, BatchQuotaPort, BatchStatusService,
    BeginBatchIssued, BeginBatchRequest, BeginBatchService, NoteIntake, NoteReplaceOutcome,
    PutBatchService, json_has_nul, parse_affects, parse_filter, parse_mood,
    parse_subject_declaration, put_note, remember as accept_remember, replace_note,
    resolve_batch_workspace,
};
use humaux_contracts::retrieval_config::ExperienceLookupBudget;
use humaux_domain::{
    affect::{AffectWriteOp, MoodHalfLife},
    audit::AuditEvent,
    authority::MemoryId,
    confirm::{ConfirmToken, DestructiveOp},
    context::BindingPurpose,
    continuity::{ContinuityFacetKind, ProjectId},
    coordination::{FencingToken, TaskRunId, TaskRunOutcome},
    dataclass::DataClass,
    error::ErrorCode,
    evidence::payload_sha256,
    identity::{AuthorizationScope, VisibilityClass},
    ids::{TaskId, WorkspaceId},
    note::{
        NoteBody, NoteKind, authorize_note, note_title, parse_requested_authority,
        replace_intent_sha256,
    },
    source::SourceIdentity,
    subject::{
        SubjectDeclaration, SubjectId, SubjectKey, SubjectKeyKind, SubjectKind, SubjectRole,
        SubjectWriteOp,
    },
};
use humaux_protocol::{
    mcp::{
        LaunchToolName, McpApplication, McpHttpConfig, McpHttpContext, McpOperation,
        McpToolArguments, ToolName, ToolOutput, host_startup_response,
    },
    mcp_catalog::{
        CanonicalCatalog, LaunchCatalog, LaunchOperationDescriptor, OperationDescriptor,
    },
};
use humaux_retrieval::envelope::PendingEnvelope;
use humaux_telemetry::metrics::record_final_classification;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

/// The closed argument set of the four binding ops (§36 + §25.4.A(7)/(9) + card 22c's `purpose`).
///
/// A named struct rather than a 4-tuple: the last two fields are both `Option` and both only
/// meaningful on `memory.bind`, and a positional swap between them would compile.
struct BindingWriteArguments {
    memory: MemoryId,
    task: Option<TaskId>,
    replaces_binding_id: Option<Uuid>,
    purpose: Option<BindingPurpose>,
}

use crate::{
    context::{self, ContextBootstrap},
    continuity,
    guard::{
        AtomicRememberOp, AuthorizedRequest, ConfirmGate, ConfirmedOutcome, ConfirmedWrite,
        GatewayGuard, PreMint, ReadPublication,
    },
    memory,
    recall::{self, RecallSearchRequest, SemanticRecallRuntime},
    remember::{
        self, PreparedEvidencePayload, PutClassification, RememberEventKind, RememberPolicy,
    },
};

/// The only real MCP business routes currently available from Gateway. Confirm-gated
/// destructive keys come from the closed `DestructiveOp` table (§78.2, ADR-0018), never a
/// second literal.
///
/// This list IS the delivery-point truth of the tool surface: the Baseline's
/// 「工具面交付实况」 table (§33 Canonical MCP Tool Details) is checked against it by
/// `xtask architecture-check`'s *tool surface truth* arm, in both directions, so a tool the
/// document calls wired but this array does not carry (or the reverse) is a red gate rather
/// than a silent drift.
///
/// Card 22 found it had already drifted: `memory.correct` / `memory.confirm` / `memory.reject`
/// have had working dispatch arms since ADR-0025/ADR-0026, while this array still said 15 —
/// nothing read it, so nothing noticed. The new gate also compares it against the `invoke`
/// dispatch below, which is what makes that class of drift impossible to repeat.
pub const SUPPORTED_OPERATION_KEYS: [&str; 36] = [
    "remember.put",
    "remember.put_batch",
    "remember.begin_batch",
    "remember.batch_status",
    "memory.note_put",
    "recall.search",
    "experience_lookup.lookup",
    "context.assemble",
    "memory.get",
    "artifact.get",
    "artifact.create_upload",
    "artifact.search",
    "memory.enumerate",
    "memory.grep",
    "continuity.get",
    "continuity.publish",
    DestructiveOp::MemorySupersede.operation_key(),
    DestructiveOp::MemoryPin.operation_key(),
    DestructiveOp::MemoryUnpin.operation_key(),
    DestructiveOp::MemoryBind.operation_key(),
    DestructiveOp::MemoryUnbind.operation_key(),
    DestructiveOp::MemoryRestore.operation_key(),
    DestructiveOp::MemoryArchive.operation_key(),
    DestructiveOp::MemoryUnarchive.operation_key(),
    DestructiveOp::MemoryCorrect.operation_key(),
    DestructiveOp::MemoryConfirm.operation_key(),
    DestructiveOp::MemoryReject.operation_key(),
    DestructiveOp::MemoryForget.operation_key(),
    SubjectWriteOp::Register.operation_key(),
    SubjectWriteOp::LinkKey.operation_key(),
    AffectWriteOp::Annotate.operation_key(),
    "coordinate.task_submit",
    "coordinate.task_claim",
    "coordinate.task_heartbeat",
    "coordinate.task_complete",
    "coordinate.task_fail",
];

/// Closed 26-operation ADR-0143 launch-candidate catalog wired through
/// [`GatewayMcpApplication::invoke_launch`]. Locked v2 [`SUPPORTED_OPERATION_KEYS`] stays 36 and
/// remains the default `/mcp` and `/mcp/legacy` exposure until K5.
pub const LAUNCH_SUPPORTED_OPERATION_KEYS: [&str; 26] = [
    "context.assemble",
    "continuity.get",
    "continuity_publish.publish",
    "remember.put",
    "remember.begin_batch",
    "remember.put_batch",
    "ingest_status.batch_status",
    "recall.search",
    "memory.get",
    "memory.enumerate",
    "memory.grep",
    "experience_lookup.lookup",
    "memory_manage.correct",
    "memory_manage.supersede",
    "memory_forget.forget",
    "artifact.status",
    "artifact.get",
    "artifact.search",
    "artifact_upload.create_upload",
    "coordinate.task_submit",
    "coordinate.task_claim",
    "coordinate.task_heartbeat",
    "coordinate.task_complete",
    "coordinate.task_fail",
    "coordinate.handoff",
    "coordinate.record_acceptance",
];

/// Single-mapping launch route table: every one of the 26 launch operations resolves once to
/// either its canonical v2 handler or one of the 3 launch-specific handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LaunchRoute {
    CarriedForward(ToolName, &'static str),
    ArtifactStatus,
    CoordinateHandoff,
    CoordinateRecordAcceptance,
}

struct ValidatedLaunch<'a> {
    catalog: &'static LaunchCatalog,
    descriptor: LaunchOperationDescriptor,
    action: String,
    raw_arguments: &'a str,
    decoded: Value,
}

fn launch_route(tool: LaunchToolName, action: &str) -> Result<LaunchRoute, ErrorCode> {
    match (tool, action) {
        (LaunchToolName::Context, "assemble") => Ok(LaunchRoute::CarriedForward(
            ToolName::Context,
            "context.assemble",
        )),
        (LaunchToolName::Continuity, "get") => Ok(LaunchRoute::CarriedForward(
            ToolName::Continuity,
            "continuity.get",
        )),
        (LaunchToolName::ContinuityPublish, "publish") => Ok(LaunchRoute::CarriedForward(
            ToolName::Continuity,
            "continuity.publish",
        )),
        (LaunchToolName::Remember, "put") => Ok(LaunchRoute::CarriedForward(
            ToolName::Remember,
            "remember.put",
        )),
        (LaunchToolName::Remember, "begin_batch") => Ok(LaunchRoute::CarriedForward(
            ToolName::Remember,
            "remember.begin_batch",
        )),
        (LaunchToolName::Remember, "put_batch") => Ok(LaunchRoute::CarriedForward(
            ToolName::Remember,
            "remember.put_batch",
        )),
        (LaunchToolName::IngestStatus, "batch_status") => Ok(LaunchRoute::CarriedForward(
            ToolName::Remember,
            "remember.batch_status",
        )),
        (LaunchToolName::Recall, "search") => Ok(LaunchRoute::CarriedForward(
            ToolName::Recall,
            "recall.search",
        )),
        (LaunchToolName::Memory, "get") => {
            Ok(LaunchRoute::CarriedForward(ToolName::Memory, "memory.get"))
        }
        (LaunchToolName::Memory, "enumerate") => Ok(LaunchRoute::CarriedForward(
            ToolName::Memory,
            "memory.enumerate",
        )),
        (LaunchToolName::Memory, "grep") => {
            Ok(LaunchRoute::CarriedForward(ToolName::Memory, "memory.grep"))
        }
        (LaunchToolName::ExperienceLookup, "lookup") => Ok(LaunchRoute::CarriedForward(
            ToolName::ExperienceLookup,
            "experience_lookup.lookup",
        )),
        (LaunchToolName::MemoryManage, "correct") => Ok(LaunchRoute::CarriedForward(
            ToolName::Memory,
            "memory.correct",
        )),
        (LaunchToolName::MemoryManage, "supersede") => Ok(LaunchRoute::CarriedForward(
            ToolName::Memory,
            "memory.supersede",
        )),
        (LaunchToolName::MemoryForget, "forget") => Ok(LaunchRoute::CarriedForward(
            ToolName::Memory,
            "memory.forget",
        )),
        (LaunchToolName::Artifact, "status") => Ok(LaunchRoute::ArtifactStatus),
        (LaunchToolName::Artifact, "get") => Ok(LaunchRoute::CarriedForward(
            ToolName::Artifact,
            "artifact.get",
        )),
        (LaunchToolName::Artifact, "search") => Ok(LaunchRoute::CarriedForward(
            ToolName::Artifact,
            "artifact.search",
        )),
        (LaunchToolName::ArtifactUpload, "create_upload") => Ok(LaunchRoute::CarriedForward(
            ToolName::Artifact,
            "artifact.create_upload",
        )),
        (LaunchToolName::Coordinate, "task_submit") => Ok(LaunchRoute::CarriedForward(
            ToolName::Coordinate,
            "coordinate.task_submit",
        )),
        (LaunchToolName::Coordinate, "task_claim") => Ok(LaunchRoute::CarriedForward(
            ToolName::Coordinate,
            "coordinate.task_claim",
        )),
        (LaunchToolName::Coordinate, "task_heartbeat") => Ok(LaunchRoute::CarriedForward(
            ToolName::Coordinate,
            "coordinate.task_heartbeat",
        )),
        (LaunchToolName::Coordinate, "task_complete") => Ok(LaunchRoute::CarriedForward(
            ToolName::Coordinate,
            "coordinate.task_complete",
        )),
        (LaunchToolName::Coordinate, "task_fail") => Ok(LaunchRoute::CarriedForward(
            ToolName::Coordinate,
            "coordinate.task_fail",
        )),
        (LaunchToolName::Coordinate, "handoff") => Ok(LaunchRoute::CoordinateHandoff),
        (LaunchToolName::Coordinate, "record_acceptance") => {
            Ok(LaunchRoute::CoordinateRecordAcceptance)
        }
        _ => Err(ErrorCode::InvalidInput),
    }
}

/// Bootstrap-owned, authenticated MCP dispatch.  It has no client-selected
/// tenant, user, stream, profile, or policy fields.
pub struct GatewayMcpApplication {
    catalog: Arc<CanonicalCatalog>,
    guard: Arc<GatewayGuard>,
    remember_store: crate::bootstrap::RememberStoreFactory,
    note_store: crate::bootstrap::NoteStoreFactory,
    confirmation_notes: Arc<dyn ConfirmationNotePort>,
    continuity: crate::bootstrap::ContinuityFactory,
    continuity_list_merge_attempts: Option<usize>,
    remember_policy: RememberPolicy,
    remember_event_kind: RememberEventKind,
    context_bootstrap: ContextBootstrap,
    context_recall_reads: crate::bootstrap::ContextRecallReadWiring,
    semantic_recall: Option<Arc<SemanticRecallRuntime>>,
    experience_lookup_budget: Option<ExperienceLookupBudget>,
    /// §33.10 rule 9 token lifetime (ADR-0018). `None` keeps every confirm-gated route
    /// failing closed through `reject_unsupported`.
    confirm_token_ttl: Option<Duration>,
    /// §78.1 memory.restore undo window (ADR-0020). `None` keeps memory.supersede and
    /// memory.restore failing closed (both write the lifecycle log).
    undo_window: Option<Duration>,
    /// §8.5.1 / ADR-0030 D-B frozen mood half-life policy
    /// (`HUMAUX_GATEWAY_MOOD_HALF_LIFE_SECONDS`, §78.1). `None` keeps `memory.annotate_affect`
    /// failing closed through `reject_unsupported` (a MOOD row needs the policy to stamp).
    mood_half_life: Option<MoodHalfLife>,
    /// `memory.enumerate`'s manifest lifetime and size cap (`HUMAUX_GATEWAY_ENUMERATION_TTL_SECONDS`,
    /// `HUMAUX_GATEWAY_ENUMERATION_MANIFEST_CAP`; §78.1, ADR-0062 D-K). `None` keeps `memory.enumerate` failing closed
    /// through `reject_unsupported`.
    enumeration: Option<(Duration, usize)>,
    task_coordination: Option<(Arc<dyn TaskCoordinationPort>, Duration)>,
    artifact_upload: Option<Arc<dyn DocumentUploadPort>>,
    /// Dedicated issuer capability. `None` keeps `remember.begin_batch` fail-closed.
    batch_issuer: Option<Arc<dyn humaux_application::remember::BatchIssuerPort>>,
    batch_status: Arc<dyn humaux_application::remember::BatchStatusReadPort>,
    batch_quota: Arc<dyn humaux_application::remember::BatchQuotaPort>,
    put_batch: Arc<dyn humaux_application::remember::PutBatchPort>,
    #[cfg(test)]
    trusted_continuity_scope: Option<humaux_domain::identity::AuthorizationScope>,
}

/// ADR-0142 H2: constructed from live server authority or supplied by the trusted in-process launcher.
#[derive(Clone)]
pub struct TrustedKickoff {
    pub authorization: AuthorizationScope,
    pub authorization_epoch: i64,
    pub workspace_id: WorkspaceId,
    pub project_id: Uuid,
    pub task: StartupTaskVersion,
    pub session_id: Uuid,
    pub sequence: NonZeroU64,
    pub context_generation: u64,
    pub expires_at: OffsetDateTime,
    pub supplemental_tokens: u32,
    pub supplemental_enabled: bool,
}

#[derive(Serialize)]
pub struct StartupRead {
    /// Exact wire-independent R3 package bytes for the adapter's delivery witness.
    pub reference_json: Option<String>,
    pub receipt: StartupReadReceipt,
    pub read_slot_sha256: Option<String>,
    pub reference_clipped: bool,
}

#[derive(Serialize)]
pub struct StartupReadReceipt {
    pub request_id: Uuid,
    pub scope_sha256: String,
    pub authorization_epoch: i64,
    pub project_version: i64,
    pub binding_version: i64,
    pub session_sha256: String,
    pub sequence: NonZeroU64,
    pub context_generation: u64,
    pub package_version: u32,
    pub package_sha256: Option<String>,
    pub supplemental_tokens: u32,
    pub outcome: StartupReadOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupReadOutcome {
    Included,
    NotRequested,
    NoBudget,
    Omitted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostStartupClaim {
    workspace_id: Uuid,
    session_id: Uuid,
    task_run_id: Uuid,
    fencing_token: i64,
}

impl HostStartupClaim {
    fn read_slot(&self, kickoff: &TrustedKickoff) -> StartupReadSlot {
        let mut slot = kickoff.read_slot();
        let inputs = [
            slot.kickoff_sha256.as_slice(),
            self.task_run_id.as_bytes(),
            &self.fencing_token.to_be_bytes(),
        ];
        slot.kickoff_sha256 = *payload_sha256(&inputs.concat()).as_bytes();
        slot
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HostStartupRegistration {
    task_id: Uuid,
    sequence: NonZeroU64,
    expires_at: String,
    supplemental_tokens: u32,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum HostStartupRequest {
    Begin {
        claim: HostStartupClaim,
        supplemental_tokens: u32,
    },
    Read {
        claim: HostStartupClaim,
        registration: HostStartupRegistration,
        query: String,
    },
    Retire {
        claim: HostStartupClaim,
        registration: HostStartupRegistration,
    },
}

#[derive(Clone, Copy)]
enum StartupAuthority<'a> {
    Local(&'a TrustedKickoff),
    Host(&'a HostStartupClaim, &'a HostStartupRegistration),
}

fn startup_transport_budget() -> u32 {
    static MAX_TOKENS: LazyLock<u32> = LazyLock::new(|| {
        let policy: Value =
            serde_json::from_str(include_str!("../../../config/startup_reference.json"))
                .expect("ADR-0142 checked-in startup budget");
        policy["max_tokens"]
            .as_u64()
            .and_then(|value| value.try_into().ok())
            .expect("startup max_tokens must be a u32")
    });
    *MAX_TOKENS
}

pub(crate) fn gateway_http(
    http: McpHttpConfig,
    application: &Arc<GatewayMcpApplication>,
) -> McpHttpConfig {
    let http = http.with_host_startup(application.host_startup_handler());
    match application.artifact_upload_router() {
        None => http,
        Some(router) => {
            http.with_artifact_upload(router, humaux_application::document_upload::CHUNK_BYTES)
        }
    }
}

async fn host_startup_http(
    State(app): State<Arc<GatewayMcpApplication>>,
    Extension(context): Extension<McpHttpContext>,
    Json(input): Json<HostStartupRequest>,
) -> Response {
    let result = app.host_startup(&context, input).await.map_err(|cause| {
        if matches!(
            cause,
            ErrorCode::NotFound
                | ErrorCode::Forbidden
                | ErrorCode::TenantBoundary
                | ErrorCode::Conflict
        ) {
            eprintln!("humaux-gateway: host startup refused ({cause})");
            ErrorCode::Forbidden
        } else {
            cause
        }
    });
    host_startup_response(result)
}

impl StartupReadOutcome {
    fn attempted(self) -> bool {
        matches!(self, Self::Included | Self::Omitted)
    }
}

impl TrustedKickoff {
    fn read_slot(&self) -> StartupReadSlot {
        let digest = json!([
            self.authorization.tenant_id().0,
            self.authorization.principal().0,
            self.authorization.user_id().map(|id| id.0),
            self.authorization_epoch,
            self.workspace_id.0,
            self.project_id,
            self.task.task_id,
            self.task.project_version,
            self.task.binding_version,
            self.session_id,
            self.sequence,
            self.context_generation,
            self.expires_at.unix_timestamp_nanos().to_string(),
            self.supplemental_enabled,
            self.supplemental_tokens,
        ]);
        StartupReadSlot {
            session_id: self.session_id,
            sequence: self.sequence,
            kickoff_sha256: *payload_sha256(digest.to_string().as_bytes()).as_bytes(),
            expires_at: self.expires_at,
        }
    }

    fn check_expiry(&self) -> Result<(), ErrorCode> {
        if self.expires_at <= OffsetDateTime::now_utc() {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    fn check_route(&self, request: &AuthorizedRequest) -> Result<(), ErrorCode> {
        self.check_expiry()?;
        if request.workspace_id() != Some(self.workspace_id)
            || request.authorization() != &self.authorization
            || request.authorization_epoch() != self.authorization_epoch
            || self.session_id.is_nil()
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    async fn check_target(
        &self,
        reads: &crate::bootstrap::ContextRecallReadWiring,
        authorization: &AuthorizationScope,
    ) -> Result<StartupReferenceTarget, ErrorCode> {
        let expected = StartupReferenceTarget {
            project_id: self.project_id,
            task: Some(self.task),
        };
        let current = resolve_startup_reference(
            &reads.hydration(),
            authorization,
            self.workspace_id,
            expected.project_context(),
            &[],
        )
        .await?;
        if current.map(|(target, _)| target) != Some(expected) {
            return Err(ErrorCode::Forbidden);
        }
        Ok(expected)
    }
    fn receipt(
        &self,
        request: &AuthorizedRequest,
        required_scope: &str,
        supplemental_tokens: u32,
        read_slot_sha256: Option<String>,
        section: Option<recall::StartupReferenceSection>,
        outcome: StartupReadOutcome,
    ) -> StartupRead {
        let scope = request.authorization();
        let scope_bytes = json!([
            scope.tenant_id().0,
            scope.principal().0,
            scope.user_id().map(|id| id.0),
            self.workspace_id.0,
            required_scope
        ])
        .to_string();
        let reference_clipped = section.as_ref().is_some_and(|section| section.clipped);
        let section = section
            .and_then(|section| section.content)
            .map(|content| json!({"reference": content}).to_string());
        StartupRead {
            receipt: StartupReadReceipt {
                request_id: request.request_id(),
                scope_sha256: payload_sha256(scope_bytes.as_bytes()).to_hex(),
                authorization_epoch: request.authorization_epoch(),
                project_version: self.task.project_version,
                binding_version: self.task.binding_version,
                session_sha256: payload_sha256(self.session_id.as_bytes()).to_hex(),
                sequence: self.sequence,
                context_generation: self.context_generation,
                package_version: 1,
                package_sha256: section
                    .as_ref()
                    .map(|bytes| payload_sha256(bytes.as_bytes()).to_hex()),
                supplemental_tokens,
                outcome,
            },
            reference_json: section,
            read_slot_sha256,
            reference_clipped,
        }
    }
}

impl GatewayMcpApplication {
    pub(crate) fn new_wired(
        catalog: CanonicalCatalog,
        guard: Arc<GatewayGuard>,
        wiring: crate::bootstrap::McpWiring,
        remember_policy: RememberPolicy,
        remember_event_kind: RememberEventKind,
        context_bootstrap: ContextBootstrap,
    ) -> Self {
        let crate::bootstrap::McpWiring {
            remember_store,
            note_store,
            confirmation_notes,
            context_recall_reads,
            continuity,
            batch_issuer,
            batch_status,
            batch_quota,
            put_batch,
        } = wiring;
        Self {
            catalog: Arc::new(catalog),
            guard,
            context_recall_reads,
            confirmation_notes,
            continuity,
            remember_store,
            note_store,
            continuity_list_merge_attempts: None,
            remember_policy,
            remember_event_kind,
            context_bootstrap,
            semantic_recall: None,
            experience_lookup_budget: None,
            confirm_token_ttl: None,
            undo_window: None,
            mood_half_life: None,
            enumeration: None,
            task_coordination: None,
            artifact_upload: None,
            batch_issuer,
            batch_status,
            batch_quota,
            put_batch,
            #[cfg(test)]
            trusted_continuity_scope: None,
        }
    }

    /// Issuer injection for production bootstrap and tests. [`crate::bootstrap::McpWiring::new`]
    /// leaves the issuer unset so the composition root can keep the W2 `new_wired` call shape.
    pub fn with_batch_issuer(
        mut self,
        issuer: Arc<dyn humaux_application::remember::BatchIssuerPort>,
    ) -> Self {
        self.batch_issuer = Some(issuer);
        self
    }

    pub(crate) fn context_recall_reads(&self) -> &crate::bootstrap::ContextRecallReadWiring {
        &self.context_recall_reads
    }

    pub(crate) fn install_artifact_upload(&mut self, port: Arc<dyn DocumentUploadPort>) {
        self.artifact_upload = Some(port);
    }

    pub fn artifact_upload_router(&self) -> Option<axum::Router> {
        self.artifact_upload.as_ref().map(|upload| {
            crate::artifact::transfer_router(Arc::clone(upload), Arc::clone(&self.guard))
        })
    }

    /// §50 / ADR-0094 D-D: installs the boot-validated list publication budget.
    pub fn with_continuity_list_merge_attempts(mut self, attempts: usize) -> Self {
        self.continuity_list_merge_attempts = Some(attempts);
        self
    }

    pub fn with_experience_lookup_budget(mut self, budget: ExperienceLookupBudget) -> Self {
        self.experience_lookup_budget = Some(budget);
        self
    }

    pub fn with_task_coordination(
        mut self,
        port: Arc<dyn TaskCoordinationPort>,
        lease_ttl: Duration,
    ) -> Result<Self, ErrorCode> {
        if lease_ttl.is_zero() {
            return Err(ErrorCode::InvalidInput);
        }
        self.task_coordination = Some((port, lease_ttl));
        Ok(self)
    }

    /// Sets the §8.5.1 mood half-life (`HUMAUX_GATEWAY_MOOD_HALF_LIFE_SECONDS`, ADR-0030 D-B).
    /// A zero half-life is refused. Until set, `memory.annotate_affect` (and `memory.correct
    /// {affects}`) fail closed through `reject_unsupported`.
    pub fn with_mood_half_life(mut self, half_life: Duration) -> Result<Self, ErrorCode> {
        self.mood_half_life = Some(MoodHalfLife::new(half_life)?);
        Ok(self)
    }

    /// Enables the confirm-gated governance routes with the bootstrap-owned token TTL
    /// (`HUMAUX_GATEWAY_CONFIRM_TOKEN_TTL_SECONDS`, §78.1). A zero TTL is refused.
    pub fn with_confirm_token_ttl(mut self, ttl: Duration) -> Result<Self, ErrorCode> {
        if ttl.is_zero() {
            return Err(ErrorCode::InvalidInput);
        }
        self.confirm_token_ttl = Some(ttl);
        Ok(self)
    }

    /// Sets the §78.1 memory.restore undo window (`HUMAUX_GATEWAY_UNDO_WINDOW_SECONDS`,
    /// ADR-0020). A zero window is refused. Until set, memory.supersede and memory.restore
    /// fail closed through `reject_unsupported` (both append to the lifecycle log).
    pub fn with_undo_window(mut self, window: Duration) -> Result<Self, ErrorCode> {
        if window.is_zero() {
            return Err(ErrorCode::InvalidInput);
        }
        self.undo_window = Some(window);
        Ok(self)
    }

    /// Enables `memory.enumerate` with the bootstrap-owned manifest lifetime and cap
    /// (`HUMAUX_GATEWAY_ENUMERATION_TTL_SECONDS` / `HUMAUX_GATEWAY_ENUMERATION_MANIFEST_CAP`, §78.1, ADR-0062 D-K).
    /// A zero TTL or cap is refused.
    pub fn with_enumeration(
        mut self,
        ttl: Duration,
        manifest_cap: usize,
    ) -> Result<Self, ErrorCode> {
        if ttl.is_zero() || manifest_cap == 0 {
            return Err(ErrorCode::InvalidInput);
        }
        self.enumeration = Some((ttl, manifest_cap));
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn with_trusted_continuity_scope(
        mut self,
        scope: humaux_domain::identity::AuthorizationScope,
    ) -> Self {
        self.trusted_continuity_scope = Some(scope);
        self
    }

    /// Adds the native semantic lane using trusted bootstrap dependencies. Existing local-only
    /// deployments keep failing `recall.search` closed until this is configured.
    #[must_use]
    pub fn with_semantic_recall(mut self, runtime: SemanticRecallRuntime) -> Self {
        let runtime = Arc::new(runtime);
        // §23.1② (card 18): the PG-only read routes (`memory.*`, `context.assemble`) hold no
        // Qdrant transport of their own, so they borrow this one purely to take the live
        // `visible` count. This is the only place that holds both values; without it those two
        // routes would keep reporting `cannot_establish` / `index_count_unavailable` on every
        // successful read while `recall.search` reported a real ratio.
        self.context_bootstrap.attach_index_face(&runtime);
        self.semantic_recall = Some(runtime);
        self
    }

    fn memory_read_wiring(&self) -> memory::MemoryReadWiring {
        memory::MemoryReadWiring {
            config: self.context_bootstrap.clone(),
            ports: self.context_recall_reads.clone(),
        }
    }

    /// Compile-time embedded ADR-0143 launch-candidate catalog (13 tools / 26 ops), loaded once.
    /// Does not alter locked v2 default exposure on `/mcp` or `/mcp/legacy`.
    pub fn launch_catalog(&self) -> Result<&'static LaunchCatalog, ErrorCode> {
        static CATALOG: OnceLock<Result<LaunchCatalog, ErrorCode>> = OnceLock::new();
        CATALOG
            .get_or_init(LaunchCatalog::load)
            .as_ref()
            .map_err(|code| *code)
    }

    /// Single-mapping launch-candidate dispatch adapter (ADR-0143 §1 / §3).
    ///
    /// Expects canonical arguments decoded by `protocol::mcp_profile::validate_launch` alongside
    /// the original lexical `raw_json` (matching v2 [`McpApplication::invoke`]). Validates through
    /// [`LaunchCatalog::validate`], never trusts client-supplied scope/meter/operation_key,
    /// delegates all 23 carried-forward and split operations directly to their canonical v2
    /// `GatewayGuard` + handler paths, and routes the 3 launch-specific handlers
    /// (`artifact.status`, `coordinate.handoff`, `coordinate.record_acceptance`) through
    /// `GatewayGuard` into their canonical handlers.
    pub async fn invoke_launch(
        &self,
        context: &McpHttpContext,
        tool: LaunchToolName,
        arguments: McpToolArguments<'_>,
    ) -> Result<ToolOutput, ErrorCode> {
        let launch = self.validated_launch(tool, arguments)?;
        match launch_route(launch.descriptor.tool(), &launch.action)? {
            LaunchRoute::CarriedForward(v2_tool, expected_v2_key) => {
                self.invoke_launch_carried_forward(context, &launch, v2_tool, expected_v2_key)
                    .await
            }
            LaunchRoute::ArtifactStatus => self.launch_artifact_status(context, &launch).await,
            LaunchRoute::CoordinateHandoff => {
                self.launch_coordinate_handoff(context, &launch).await
            }
            LaunchRoute::CoordinateRecordAcceptance => {
                self.launch_coordinate_record_acceptance(context, &launch)
                    .await
            }
        }
    }

    fn validated_launch<'a>(
        &self,
        tool: LaunchToolName,
        arguments: McpToolArguments<'a>,
    ) -> Result<ValidatedLaunch<'a>, ErrorCode> {
        let decoded = Value::Object(arguments.decoded().clone());
        let catalog = self.launch_catalog()?;
        let descriptor = catalog.validate(tool, &decoded)?;
        // ADR-0058 R8 (b): reject U+0000 before any transaction opens.
        if json_has_nul(&decoded) {
            return Err(ErrorCode::InvalidInput);
        }
        let raw_arguments = arguments.raw_json().ok_or(ErrorCode::InvalidInput)?;
        let prefix = format!("{}.", tool.as_str());
        let action = descriptor
            .operation_key()
            .strip_prefix(&prefix)
            .ok_or(ErrorCode::Internal)?
            .to_owned();
        Ok(ValidatedLaunch {
            catalog,
            descriptor,
            action,
            raw_arguments,
            decoded,
        })
    }

    async fn invoke_launch_carried_forward(
        &self,
        context: &McpHttpContext,
        launch: &ValidatedLaunch<'_>,
        v2_tool: ToolName,
        expected_v2_key: &'static str,
    ) -> Result<ToolOutput, ErrorCode> {
        if launch.descriptor.v2_operation_key() != Some(expected_v2_key) {
            return Err(ErrorCode::Internal);
        }
        let v2_descriptor = self.catalog.validate(v2_tool, &launch.decoded)?;
        if v2_descriptor.operation_key() != expected_v2_key
            || v2_descriptor.required_scope() != launch.descriptor.required_scope()
            || v2_descriptor.feature_key() != launch.descriptor.feature_key()
            || v2_descriptor.meter_kind() != launch.descriptor.meter_kind()
        {
            return Err(ErrorCode::Internal);
        }
        let decoded_object = launch.decoded.as_object().ok_or(ErrorCode::InvalidInput)?;
        let raw_json = RawValue::from_string(launch.raw_arguments.to_owned())
            .map_err(|_| ErrorCode::InvalidInput)?;
        let args = McpToolArguments::from_local_json(decoded_object, &raw_json);
        let result = McpApplication::invoke(self, context, v2_tool, args).await?;
        if !result.is_error {
            launch.catalog.validate_output(
                launch.descriptor.operation_key(),
                &result.structured_content,
            )?;
        }
        Ok(result)
    }

    async fn launch_artifact_status(
        &self,
        context: &McpHttpContext,
        launch: &ValidatedLaunch<'_>,
    ) -> Result<ToolOutput, ErrorCode> {
        let session_id = wire_uuid(&launch.decoded, "session_id")?;
        let requested_workspace = workspace(&launch.decoded)?;
        let Some(upload) = &self.artifact_upload else {
            return self
                .reject_unsupported_launch(context, &launch.descriptor, requested_workspace)
                .await;
        };
        let catalog = launch.catalog;
        let operation_key = launch.descriptor.operation_key();
        self.guard
            .run_launch_local_read(
                context,
                &launch.descriptor,
                requested_workspace,
                launch.raw_arguments,
                |request| async move {
                    let status = crate::artifact::status_session(
                        upload.as_ref(),
                        request.authorization(),
                        session_id,
                        requested_workspace,
                    )
                    .await?;
                    let result = json!({
                        "session_id": session_id,
                        "state": status.state,
                        "deadline_at": rfc3339(status.deadline_at)?,
                    });
                    catalog.validate_output(operation_key, &result)?;
                    output(result)
                },
            )
            .await
    }

    async fn launch_coordinate_handoff(
        &self,
        context: &McpHttpContext,
        launch: &ValidatedLaunch<'_>,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = handoff_workspace(&launch.decoded)?;
        let Some((tasks, _)) = self.task_coordination.clone() else {
            return self
                .reject_unsupported_launch(context, &launch.descriptor, requested_workspace)
                .await;
        };
        let catalog = launch.catalog;
        let operation_key = launch.descriptor.operation_key();
        let value = &launch.decoded;
        self.guard
            .run_launch_local_write(
                context,
                &launch.descriptor,
                requested_workspace,
                launch.raw_arguments,
                |request| async move {
                    let result = crate::coordinate::handoff_run(
                        tasks.as_ref(),
                        request.authorization(),
                        value,
                    )
                    .await?;
                    catalog.validate_output(operation_key, &result)?;
                    output(result)
                },
            )
            .await
    }

    async fn launch_coordinate_record_acceptance(
        &self,
        context: &McpHttpContext,
        launch: &ValidatedLaunch<'_>,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(&launch.decoded)?;
        if self.task_coordination.is_none() {
            return self
                .reject_unsupported_launch(context, &launch.descriptor, requested_workspace)
                .await;
        }
        let pool = Arc::clone(&self.context_recall_reads.pool);
        let catalog = launch.catalog;
        let operation_key = launch.descriptor.operation_key();
        let value = &launch.decoded;
        self.guard
            .run_launch_local_write(
                context,
                &launch.descriptor,
                requested_workspace,
                launch.raw_arguments,
                |request| async move {
                    let result = crate::acceptance::record_acceptance(
                        pool.as_ref(),
                        request.authorization(),
                        value,
                    )
                    .await?;
                    catalog.validate_output(operation_key, &result)?;
                    output(result)
                },
            )
            .await
    }

    async fn reject_unsupported_launch(
        &self,
        context: &McpHttpContext,
        operation: &LaunchOperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<ToolOutput, ErrorCode> {
        self.guard
            .reject_unsupported_launch(context, operation, requested_workspace)
            .await?;
        Err(ErrorCode::DependencyUnavailable)
    }

    fn validated(
        &self,
        tool: ToolName,
        arguments: McpToolArguments<'_>,
    ) -> Result<(OperationDescriptor, String, Value), ErrorCode> {
        let decoded = Value::Object(arguments.decoded().clone());
        let descriptor = self.catalog.validate(tool, &decoded)?;
        // ADR-0058 R8 (b): PostgreSQL cannot store U+0000; every operation passes here before any
        // transaction opens, so no handler sees it (it surfaced as INTERNAL from the write before).
        if json_has_nul(&decoded) {
            return Err(ErrorCode::InvalidInput);
        }
        let raw = arguments.raw_json().ok_or(ErrorCode::InvalidInput)?;
        // Protocol has checked the original JSON against the decoded request and restored the
        // canonical arguments. Keep the original spelling for fingerprints and evidence content.
        Ok((descriptor, raw.to_owned(), decoded))
    }

    async fn reject_unsupported(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<ToolOutput, ErrorCode> {
        self.guard
            .reject_unsupported(context, operation, requested_workspace)
            .await?;
        Err(ErrorCode::DependencyUnavailable)
    }

    async fn remember_begin_batch(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested = workspace(value)?;
        let client_batch_id = value
            .get("client_batch_id")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?
            .to_owned();
        let declared_count = value
            .get("declared_count")
            .and_then(Value::as_u64)
            .and_then(|count| u32::try_from(count).ok())
            .ok_or(ErrorCode::InvalidInput)?;
        let issuer = self.batch_issuer.clone();
        let quota = Arc::clone(&self.batch_quota);
        let ttl = self.guard.reservation_ttl();
        let _ = raw_arguments;
        let issued = self
            .guard
            .run_begin_batch(context, operation, requested, move |request| {
                issue_begin_batch(
                    issuer,
                    quota,
                    request.authorization().clone(),
                    requested.map(|id| id.0),
                    client_batch_id,
                    declared_count,
                    ttl,
                )
            })
            .await?;
        output(json!({
            "batch_id": issued.batch_id,
            "issued": issued.issued,
            "expected": issued.issued,
            "expires_at": rfc3339(issued.expires_at)?,
        }))
    }

    async fn remember_batch_status(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let batch_id = value
            .get("batch_id")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(ErrorCode::InvalidInput)?;
        let reader = Arc::clone(&self.batch_status);
        let status = self
            .guard
            .run_batch_status(context, operation, move |request| {
                let reader = Arc::clone(&reader);
                async move {
                    BatchStatusService::new(reader)
                        .status(request.authorization(), batch_id)
                        .await
                }
            })
            .await?;
        output(json!({
            "batch_id": batch_id,
            "expected": status.expected,
            "redeemed": status.redeemed,
            "remaining": status.remaining,
            "expired": status.expired,
            "expires_at": rfc3339(status.expires_at)?,
        }))
    }

    async fn remember_put_batch(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let wire = PutBatchWire::from_raw(raw_arguments, value)?;
        let batch_id = wire.batch_id;
        let writer = Arc::clone(&self.put_batch);
        let policy = self.remember_policy.clone();
        let bootstrap = self.context_bootstrap.clone();
        let event_kind = self.remember_event_kind;
        let accepted = self
            .guard
            .run_put_batch(context, operation, move |request| {
                let writer = Arc::clone(&writer);
                let policy = policy.clone();
                let bootstrap = bootstrap.clone();
                async move {
                    let service = PutBatchService::new(writer);
                    // §34.2: v2 put_batch has no workspace_id; route from the authorized batch.
                    let workspace = service
                        .authorized_workspace(request.authorization(), batch_id)
                        .await?;
                    let (_, stream) = bootstrap.request_stream(
                        request.authorization().tenant_id(),
                        WorkspaceId(workspace),
                    );
                    let mut command = remember::command(
                        request.authorization(),
                        &policy,
                        &stream,
                        wire.content,
                        PutClassification {
                            visibility_class: policy.visibility_class(),
                            data_class: policy.data_class(),
                            event_kind,
                        },
                        None,
                        OffsetDateTime::now_utc(),
                        SubjectDeclaration::default(),
                        Vec::new(),
                        None,
                    )?;
                    command.batch_id = Some(batch_id);
                    service.write(request.authorization(), command).await
                }
            })
            .await?;
        output(json!({
            "evidence_id": accepted.evidence_id,
            "event_id": accepted.evidence_id,
            "processing_handle": accepted.processing_handle,
            "consistency_token": accepted.consistency_token,
            "status": accepted.status,
            "batch_id": batch_id,
            "ordinal": accepted.ticket_ordinal,
            "remaining": accepted.batch_remaining,
            "ticket_ordinal": accepted.ticket_ordinal,
            "batch_remaining": accepted.batch_remaining,
        }))
    }

    async fn remember_put(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let wire = RememberPutWire::from_raw(raw_arguments, value)?;
        // §6.1.3 rules 1/2 (ADR-0028): parse the declaration here (malformed ⇒ INVALID_INPUT
        // before admission); it is RESOLVED inside `remember_in_txn`, before the Evidence is
        // written, so an unknown id/key rejects with nothing accepted or metered.
        let subjects = parse_subject_declaration(value)?;
        // §8.5.1 (ADR-0030 D-C): `affects` parse here the same way (closed sets, basis-point
        // ranges ⇒ INVALID_INPUT before admission), resolve their target subjects inside
        // `remember_in_txn` before the Evidence is written, and land on `evidence_affects` in
        // that same transaction; the Distill-born memory inherits them (0157 trigger).
        let affects = parse_affects(value, OffsetDateTime::now_utc())?;
        let mood_half_life = match (affects.is_empty(), self.mood_half_life) {
            (true, _) => None,
            (false, Some(half_life)) => Some(half_life),
            (false, None) => return self.reject_unsupported(context, operation, None).await,
        };
        // ADR-0032 D-B: per-call classification within the closed sets, process defaults
        // when absent (backward compatible). Reachability of the class is judged downstream
        // (`remember::command` for scope, the receipt transaction for the TENANT_SHARED role).
        let classification = PutClassification {
            visibility_class: wire
                .visibility_class
                .unwrap_or(self.remember_policy.visibility_class()),
            data_class: wire.data_class.unwrap_or(self.remember_policy.data_class()),
            event_kind: wire.event_kind.unwrap_or(self.remember_event_kind),
        };
        // ADR-0054 D-D: no process default pair — an omitted `workspace_id` routes to the
        // credential's bound workspace (the guard's `requested.or(bound)`).
        let requested_workspace = wire.workspace_id;
        let policy = self.remember_policy.clone();
        let bootstrap = self.context_bootstrap.clone();
        let (source, occurred_at) = match wire.source {
            Some((source, occurred_at)) => (Some(source), occurred_at),
            None => (None, None),
        };
        let result = self
            .guard
            .run_atomic_remember(
                context,
                operation,
                AtomicRememberOp::Remember,
                requested_workspace,
                raw_arguments,
                wire.idempotency_key,
                move |request| {
                    // An unbound PAT naming no workspace has no route: nothing to write to.
                    let workspace = request
                        .workspace_id()
                        .ok_or(ErrorCode::DependencyUnavailable)?;
                    // ADR-0032 D-A (§34.0.1 Q9): the write stream is derived per request at
                    // the read routes' single derivation point — principal tenant + the
                    // membership-narrowed requested workspace + the process family. Pure, no
                    // PG round trip; the pair's checkpoint row is created idempotently by the
                    // first write (`stream_repo::issue_ticket_in_txn`).
                    let (_, stream) =
                        bootstrap.request_stream(request.authorization().tenant_id(), workspace);
                    remember::command(
                        request.authorization(),
                        &policy,
                        &stream,
                        wire.content,
                        classification,
                        occurred_at,
                        OffsetDateTime::now_utc(),
                        subjects,
                        affects,
                        mood_half_life,
                    )
                },
                async move |admitted, request| {
                    accept_remember(
                        &self
                            .remember_store
                            .for_epoch(admitted.authorization_epoch()),
                        admitted.authorization(),
                        request,
                        // T04c and ADR-0078 D-D A1: the receipt transaction verifies the run and project before writing.
                        wire.task_run,
                        wire.project_id,
                        source,
                    )
                    .await
                },
            )
            .await;
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                let Some(reason) = error.conflict_reason else {
                    return Err(error.code);
                };
                // §52 / ADR-0098: preserve the sourced refusal after guard audit and settlement.
                let mut refusal = output(json!({
                    "code": error.code.as_str(), "reason": reason.code(),
                    "reason_label": reason.label().unwrap_or("UNKNOWN"),
                }))?;
                refusal.is_error = true;
                return Ok(refusal);
            }
        };
        let accepted = result.accepted;
        output(json!({
            "evidence_id": accepted.evidence_id,
            "processing_handle": accepted.processing_handle,
            "consistency_token": accepted.consistency_token,
            "status": accepted.status,
            "replayed": result.replayed,
        }))
    }

    /// ADR-0067 D-A `memory.note_put`: the verbatim note lane. The same receipt transaction as `remember.put` writes the
    /// Evidence, the identity contract and the authorised Memory; the response names the real `memory_id`. An above-ceiling
    /// `requested_authority` is the business refusal `AUTHORITY_CEILING_EXCEEDED` (`isError`), nothing stored.
    async fn memory_note_put(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let wire = NotePutWire::from_raw(raw_arguments, value)?;
        if let Some((note_id, supersedes)) = wire.replace {
            return self
                .memory_note_replace(context, operation, raw_arguments, wire, note_id, supersedes)
                .await;
        }
        let subjects = parse_subject_declaration(value)?;
        let affects = parse_affects(value, OffsetDateTime::now_utc())?;
        let mood_half_life = match (affects.is_empty(), self.mood_half_life) {
            (true, _) => None,
            (false, Some(half_life)) => Some(half_life),
            (false, None) => return self.reject_unsupported(context, operation, None).await,
        };
        let classification = PutClassification {
            visibility_class: wire
                .visibility_class
                .unwrap_or(self.remember_policy.visibility_class()),
            data_class: wire.data_class.unwrap_or(self.remember_policy.data_class()),
            event_kind: RememberEventKind::ManualNote,
        };
        let policy = self.remember_policy.clone();
        let bootstrap = self.context_bootstrap.clone();
        let (kind, requested) = (wire.note.kind, wire.note.requested);
        // The refusal is decided after admission (inside `prepare`), so an unauthenticated caller learns nothing about the
        // ceiling; the closure can only return an `ErrorCode`, so it leaves the business refusal here.
        let mut refused = false;
        let refused_slot = &mut refused;
        let result = self
            .guard
            .run_atomic_remember(
                context,
                operation,
                AtomicRememberOp::NoteCreate,
                wire.workspace_id,
                raw_arguments,
                wire.idempotency_key,
                move |request| {
                    if authorize_note(kind, requested).is_err() {
                        *refused_slot = true;
                        return Err(ErrorCode::Forbidden);
                    }
                    let workspace = request
                        .workspace_id()
                        .ok_or(ErrorCode::DependencyUnavailable)?;
                    let (_, stream) =
                        bootstrap.request_stream(request.authorization().tenant_id(), workspace);
                    let now = OffsetDateTime::now_utc();
                    remember::command(
                        request.authorization(),
                        &policy,
                        &stream,
                        wire.content,
                        classification,
                        // D-G: an identity note's occurred_at is the server receipt time.
                        Some(now),
                        now,
                        subjects,
                        affects,
                        mood_half_life,
                    )
                },
                async move |admitted, request| {
                    put_note(
                        &self.note_store.for_epoch(admitted.authorization_epoch()),
                        admitted.authorization(),
                        request,
                        wire.note,
                    )
                    .await
                },
            )
            .await
            .map_err(|error| error.code);
        if refused && matches!(result, Err(ErrorCode::Forbidden)) {
            return self.ceiling_refusal(&wire.requested_authority_wire);
        }
        let stored = result?;
        // §18.2: a SECRET_MATERIAL Memory never gets a card or a vector — the response must not promise indexing. Read
        // from the stored Evidence (a replay answers for the original write, not the current default; PR #7 Codex P2).
        let indexing = if stored.secret_material {
            "excluded"
        } else {
            "scheduled"
        };
        let memory_id = stored.memory_id.ok_or(ErrorCode::Internal)?;
        let value = json!({
            "memory_id": memory_id,
            // ADR-0067 D-J: a fresh note's note_id is its first version's memory_id.
            "note_id": memory_id,
            "evidence_id": stored.accepted.evidence_id,
            "consistency_token": stored.accepted.consistency_token,
            "status": "stored",
            "indexing": indexing,
        });
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// ADR-0092 D-B / §33.10: disjoint root-preview and request-token accept shapes, never auto-confirmed.
    async fn memory_forget(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let roots = value.get("memory_id").is_some() ^ value.get("evidence_ids").is_some();
        let accept = value.get("request_id").is_some() && value.get("confirm_token").is_some();
        if !(roots && value.get("request_id").is_none() && value.get("confirm_token").is_none()
            || accept && value.get("memory_id").is_none() && value.get("evidence_ids").is_none())
        {
            return Err(ErrorCode::InvalidInput);
        }
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let bootstrap = self.memory_read_wiring();
        let result = if accept {
            let request_id = wire_uuid(value, "request_id")?;
            let token = ConfirmToken::decode(
                value["confirm_token"]
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)?,
            )?;
            self.guard
                .run_confirmed_write(
                    context,
                    operation,
                    None,
                    raw_arguments,
                    ConfirmGate {
                        op: DestructiveOp::MemoryForget,
                        target_id: request_id,
                        successor_id: None,
                        presented: Some(token),
                        ttl,
                        request_sha256: None,
                    },
                    move |write| memory::forget_accept(write, bootstrap, request_id),
                )
                .await?;
            json!({"forgotten": true, "deletion_request_id": request_id, "restore_supported": false})
        } else {
            let memory_id = value
                .get("memory_id")
                .map(|_| wire_uuid(value, "memory_id"))
                .transpose()?;
            let evidence_ids: Vec<Uuid> = serde_json::from_value(
                value
                    .get("evidence_ids")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            )
            .map_err(|_| ErrorCode::InvalidInput)?;
            match self
                .guard
                .run_confirmed_write_prepared(
                    context,
                    operation,
                    ttl,
                    memory_id.is_none(),
                    move |request| {
                        memory::forget_prepare(request, bootstrap, memory_id, evidence_ids)
                    },
                )
                .await?
            {
                Some((token, expires, request_id, preview)) => json!({
                    "confirmation_required": true, "confirm_token": token.encode(),
                    "operation": operation.operation_key(), "target": {"deletion_request_id": request_id},
                    "expires_at": rfc3339(expires)?, "preview": preview
                }),
                None => json!({"status":"HOLD", "scope":"evidence_closure"}),
            }
        };
        self.catalog.validate_output(ToolName::Memory, &result)?;
        let mut rendered = output(result)?;
        if rendered.structured_content["confirmation_required"] == true {
            rendered.text = format!(
                "{} memories, {} evidence; not restorable. Next call: {}",
                rendered.structured_content["preview"]["memory_count"],
                rendered.structured_content["preview"]["evidence_count"],
                json!({"action":"forget", "request_id":rendered.structured_content["target"]["deletion_request_id"],
                    "confirm_token":rendered.structured_content["confirm_token"]})
            );
        }
        Ok(rendered)
    }

    /// ADR-0067 D-C: the business refusal `AUTHORITY_CEILING_EXCEEDED` (`isError`), nothing stored.
    fn ceiling_refusal(&self, requested_authority_wire: &str) -> Result<ToolOutput, ErrorCode> {
        self.business_refusal(json!({
            "code": "AUTHORITY_CEILING_EXCEEDED",
            "requested_authority": requested_authority_wire,
            "origin": "AuthenticatedAgent",
            "reason": "the requested authority exceeds the ceiling of the server-fixed origin; nothing was stored",
        }))
    }

    /// A `memory.note_put` business refusal: a validated result shape carried with `isError` (§52.1 keeps 18 codes).
    fn business_refusal(&self, value: Value) -> Result<ToolOutput, ErrorCode> {
        self.catalog.validate_output(ToolName::Memory, &value)?;
        let mut refusal = output(value)?;
        refusal.is_error = true;
        Ok(refusal)
    }

    /// ADR-0067 D-J `memory.note_put` with `note_id` + `supersedes`: a replacement through the shared ADR-0018 gate, the
    /// token bound to the intent digest `H` (`note::replace_intent_sha256`). First call: the pre-mint leg runs the
    /// transaction's checks without writing — a committed key answers its stored result, a stale `supersedes` is the
    /// business refusal `STALE_NOTE_VERSION`, an invisible note `NOT_FOUND` — and only then a token is minted (0 BMO).
    /// Second call: `NoteStore::replace` commits the new version.
    #[allow(clippy::too_many_lines)] // one gate call with its two legs and the three result shapes it can render
    async fn memory_note_replace(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        wire: NotePutWire,
        note_id: Uuid,
        supersedes: Uuid,
    ) -> Result<ToolOutput, ErrorCode> {
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let intent = replace_intent_sha256(
            note_id,
            supersedes,
            wire.note.kind,
            &wire.note.title,
            &wire.note.body,
            wire.note.requested,
            &wire.idempotency_key,
        );
        // D-C: decided after admission (inside the legs), so an unauthenticated caller learns nothing about the ceiling.
        let ceiling_exceeded = authorize_note(wire.note.kind, wire.note.requested).is_err();
        let (refused, stale) = (AtomicBool::new(false), AtomicBool::new(false));
        let (refused_flag, stale_flag) = (&refused, &stale);
        let requested_authority_wire = wire.requested_authority_wire;
        let leg = NoteReplaceLeg {
            store: self.note_store.clone(),
            bootstrap: self.context_bootstrap.clone(),
            policy: self.remember_policy.clone(),
            content: wire.content,
            note: wire.note,
            idempotency_key: wire.idempotency_key,
            note_id,
            supersedes,
            intent,
        };
        let commit_leg = leg.clone();
        let outcome = self
            .guard
            .run_confirmed_write_checked(
                context,
                operation,
                wire.workspace_id,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemoryNoteReplace,
                    target_id: supersedes,
                    successor_id: None,
                    presented: wire.confirm_token,
                    ttl,
                    request_sha256: Some(intent),
                },
                move |pre: PreMint| async move {
                    let checked = if ceiling_exceeded {
                        refused_flag.store(true, Ordering::Relaxed);
                        Err(ErrorCode::Forbidden)
                    } else {
                        leg.run(
                            context,
                            pre.request,
                            pre.finished_audit,
                            pre.reservation_ttl,
                            pre.replay_ttl,
                            None,
                        )
                        .await
                    };
                    match checked {
                        Ok(NoteReplaceOutcome::Stored(done)) => Ok(Some(done)),
                        Ok(NoteReplaceOutcome::Confirmable) => Ok(None),
                        Ok(NoteReplaceOutcome::StaleVersion) => {
                            stale_flag.store(true, Ordering::Relaxed);
                            Err(ErrorCode::Conflict)
                        }
                        Err(code) => Err(code),
                    }
                },
                move |write: ConfirmedWrite| async move {
                    let committed = if ceiling_exceeded {
                        refused_flag.store(true, Ordering::Relaxed);
                        Err(ErrorCode::Forbidden)
                    } else {
                        commit_leg
                            .run(
                                context,
                                write.request,
                                write.finished_audit,
                                write.reservation_ttl,
                                write.replay_ttl,
                                Some(write.claim),
                            )
                            .await
                    };
                    match committed {
                        Ok(NoteReplaceOutcome::Stored(done)) => Ok(done),
                        Ok(NoteReplaceOutcome::StaleVersion) => {
                            stale_flag.store(true, Ordering::Relaxed);
                            Err(ErrorCode::Conflict)
                        }
                        Ok(NoteReplaceOutcome::Confirmable) => Err(ErrorCode::Internal),
                        Err(code) => Err(code),
                    }
                },
            )
            .await;
        if refused.load(Ordering::Relaxed) && matches!(outcome, Err(ErrorCode::Forbidden)) {
            return self.ceiling_refusal(&requested_authority_wire);
        }
        if stale.load(Ordering::Relaxed) && matches!(outcome, Err(ErrorCode::Conflict)) {
            return self.business_refusal(json!({
                "code": "STALE_NOTE_VERSION",
                "note_id": note_id,
                "supersedes": supersedes,
                "reason": "supersedes is not the note's current version; nothing was written",
            }));
        }
        let value = match outcome? {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "memory_id": supersedes, "note_id": note_id },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(stored) => {
                // §18.2, read from the stored Evidence as on create.
                let indexing = if stored.secret_material {
                    "excluded"
                } else {
                    "scheduled"
                };
                json!({
                    "memory_id": stored.memory_id.ok_or(ErrorCode::Internal)?,
                    "note_id": note_id,
                    "supersedes": supersedes,
                    "evidence_id": stored.accepted.evidence_id,
                    "consistency_token": stored.accepted.consistency_token,
                    "status": "stored",
                    "indexing": indexing,
                })
            }
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    async fn context_assemble(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        // card 22b review fix: `task_id` IS served now — it is the §25.4.A(7) TaskId the two
        // binding-backed selectors read, and leaving it on the fail-closed list meant the task
        // dimension could not be exercised on the wire at all. `context_repo` resolves it
        // against `coord.tasks` in the assemble transaction (NotFound when it names nothing).
        let requested_task = value
            .get("task_id")
            .map(|raw| {
                Uuid::parse_str(raw.as_str().ok_or(ErrorCode::InvalidInput)?)
                    .map_err(|_| ErrorCode::InvalidInput)
            })
            .transpose()?
            .map(TaskId);
        // These schema fields are valid contracts but this concrete route has no
        // semantics for them yet.  Admit/audit the request and then fail closed.
        if ["project_id", "query", "limit"]
            .iter()
            .any(|field| value.get(*field).is_some())
        {
            return self
                .reject_unsupported(context, operation, requested_workspace)
                .await;
        }
        let consistency_token = value
            .get("consistency_token")
            .map(|token| {
                token
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(ErrorCode::InvalidInput)
            })
            .transpose()?;
        let reference = value
            .get("reference")
            .map(|reference| {
                serde_json::from_value::<recall::StartupReference>(reference.clone())
                    .map_err(|_| ErrorCode::InvalidInput)
            })
            .transpose()?;
        let reads = self.context_recall_reads.clone();
        let bootstrap = self.context_bootstrap.clone();
        let catalog = self.catalog.clone();
        let publication = reference.map(|reference| {
            let publish: ReadPublication<'_, PendingEnvelope<(ToolOutput, u32)>> =
                Box::new(move |request, pending| {
                    let package = move |(base, remaining)| async move {
                        let packaged = self
                            .append_startup_reference(
                                base,
                                request,
                                requested_task,
                                reference,
                                remaining,
                            )
                            .await;
                        (packaged, remaining)
                    };
                    Box::pin(async move { Ok(pending.prepare(package).await) })
                });
            publish
        });
        let pending = self
            .guard
            .run_local_read_with_publication(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    context::assemble(
                        reads,
                        request.authorization().clone(),
                        request.workspace_id(),
                        requested_task,
                        consistency_token.as_deref(),
                        bootstrap,
                        |result| {
                            let remaining = result.remaining_supplemental_tokens;
                            let value =
                                serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                            catalog.validate_output(ToolName::Context, &value)?;
                            Ok((output(value)?, remaining))
                        },
                    )
                    .await
                },
                publication,
            )
            .await?;
        Ok(pending.finish(record_final_classification).0)
    }

    fn startup_slots(&self) -> &dyn StartupReadSlotPort<Access = VerifiedAccess> {
        self.context_recall_reads.pool.as_ref()
    }

    pub fn host_startup_handler(self: &Arc<Self>) -> MethodRouter {
        post(host_startup_http).with_state(self.clone())
    }

    async fn host_startup(
        &self,
        context: &McpHttpContext,
        input: HostStartupRequest,
    ) -> Result<Value, ErrorCode> {
        if context
            .authorization()
            .is_none_or(|header| header.contains('.'))
        {
            return Err(ErrorCode::Unauthorized);
        }
        let (claim, registration, budget) = match input {
            HostStartupRequest::Read {
                claim,
                registration,
                query,
            } => {
                if query.trim().is_empty() {
                    return Err(ErrorCode::InvalidInput);
                }
                let args = json!({
                    "workspace_id": claim.workspace_id,
                    "task_id": registration.task_id,
                    "reference": {"query": query}
                });
                let raw =
                    RawValue::from_string(args.to_string()).map_err(|_| ErrorCode::Internal)?;
                let args = args.as_object().ok_or(ErrorCode::Internal)?;
                let read = self
                    .read_startup_with(
                        context,
                        McpToolArguments::from_local_json(args, &raw),
                        StartupAuthority::Host(&claim, &registration),
                    )
                    .await?;
                return serde_json::to_value(read).map_err(|_| ErrorCode::Internal);
            }
            HostStartupRequest::Begin {
                claim,
                supplemental_tokens,
            } => (claim, None, supplemental_tokens),
            HostStartupRequest::Retire {
                claim,
                registration,
            } => {
                let budget = registration.supplemental_tokens;
                (claim, Some(registration), budget)
            }
        };
        let workspace = WorkspaceId(claim.workspace_id);
        let args = json!({"workspace_id": workspace.0});
        let operation = &self.catalog.validate(ToolName::Context, &args)?;
        self.guard
            .run_local_read(
                context,
                operation,
                Some(workspace),
                &args.to_string(),
                |request| async move {
                    let kickoff = self
                        .host_kickoff(&request, &claim, registration.as_ref(), budget)
                        .await?;
                    if registration.is_some() {
                        self.finish_host_startup_slot(
                            context,
                            &kickoff,
                            &claim,
                            &claim.read_slot(&kickoff),
                            StartupSlotEnd::Retire,
                        )
                        .await?;
                        return Ok(json!({"retired": true}));
                    }
                    self.begin_startup_with_slot(&kickoff, &claim.read_slot(&kickoff))
                        .await?;
                    self.check_host_run(&request, &claim).await?;
                    let result = serde_json::to_value(HostStartupRegistration {
                        task_id: kickoff.task.task_id,
                        sequence: kickoff.sequence,
                        expires_at: kickoff
                            .expires_at
                            .format(&Rfc3339)
                            .map_err(|_| ErrorCode::Internal)?,
                        supplemental_tokens: kickoff.supplemental_tokens,
                    })
                    .map_err(|_| ErrorCode::Internal)?;
                    self.guard
                        .recheck_read_scope(context, operation, &request)
                        .await?;
                    Ok(result)
                },
            )
            .await
    }

    async fn finish_host_startup_slot(
        &self,
        context: &McpHttpContext,
        kickoff: &TrustedKickoff,
        claim: &HostStartupClaim,
        slot: &StartupReadSlot,
        end: StartupSlotEnd,
    ) -> Result<(), ErrorCode> {
        let oauth = self.guard.startup_oauth_proof(context)?;
        self.startup_slots()
            .finish_registered_startup_slot(
                &kickoff.authorization,
                RegisteredStartupSlot {
                    slot,
                    workspace: kickoff.workspace_id,
                    run: TaskRunId(claim.task_run_id),
                    fence: FencingToken(claim.fencing_token),
                    versions: (kickoff.task.project_version, kickoff.task.binding_version),
                },
                end,
                &|checked_at| oauth.verify(checked_at),
            )
            .await
    }

    async fn check_host_run(
        &self,
        request: &AuthorizedRequest,
        claim: &HostStartupClaim,
    ) -> Result<(TaskId, OffsetDateTime, OffsetDateTime), ErrorCode> {
        self.startup_slots()
            .startup_run(
                request.authorization(),
                TaskRunId(claim.task_run_id),
                FencingToken(claim.fencing_token),
            )
            .await
    }

    async fn host_kickoff(
        &self,
        request: &AuthorizedRequest,
        claim: &HostStartupClaim,
        registration: Option<&HostStartupRegistration>,
        budget: u32,
    ) -> Result<TrustedKickoff, ErrorCode> {
        if budget == 0 || budget > startup_transport_budget() {
            return Err(ErrorCode::InvalidInput);
        }
        if claim.session_id.is_nil() {
            return Err(ErrorCode::Forbidden);
        }
        let (task, started, deadline) = self.check_host_run(request, claim).await?;
        let sequence = u64::try_from(started.unix_timestamp_nanos() / 1_000)
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(ErrorCode::Internal)?;
        let expires_at = if let Some(registered) = registration {
            let expires = OffsetDateTime::parse(&registered.expires_at, &Rfc3339)
                .map_err(|_| ErrorCode::Forbidden)?;
            if registered.task_id != task.0 || registered.sequence != sequence || expires > deadline
            {
                return Err(ErrorCode::Forbidden);
            }
            expires
        } else {
            deadline
        };
        let workspace_id = WorkspaceId(claim.workspace_id);
        let target = resolve_startup_reference(
            &self.context_recall_reads.hydration(),
            request.authorization(),
            workspace_id,
            RecallProjectContext {
                project_id: None,
                task_id: Some(task.0),
            },
            &[],
        )
        .await?
        .ok_or(ErrorCode::Forbidden)?
        .0;
        let kickoff = TrustedKickoff {
            authorization: request.authorization().clone(),
            authorization_epoch: request.authorization_epoch(),
            workspace_id,
            project_id: target.project_id,
            task: target.task.ok_or(ErrorCode::Forbidden)?,
            session_id: claim.session_id,
            sequence,
            context_generation: 0,
            expires_at,
            supplemental_tokens: budget,
            supplemental_enabled: true,
        };
        kickoff.check_route(request)?;
        Ok(kickoff)
    }

    pub async fn begin_startup(&self, kickoff: &TrustedKickoff) -> Result<(), ErrorCode> {
        self.begin_startup_with_slot(kickoff, &kickoff.read_slot())
            .await
    }

    async fn begin_startup_with_slot(
        &self,
        kickoff: &TrustedKickoff,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode> {
        kickoff.check_expiry()?;
        if kickoff.authorization.narrow(kickoff.workspace_id)? != kickoff.authorization
            || kickoff.session_id.is_nil()
        {
            return Err(ErrorCode::Forbidden);
        }
        kickoff
            .check_target(&self.context_recall_reads, &kickoff.authorization)
            .await?;
        self.startup_slots()
            .begin_startup_slot(&kickoff.authorization, slot)
            .await
    }

    pub async fn retire_startup(&self, kickoff: &TrustedKickoff) -> Result<(), ErrorCode> {
        self.startup_slots()
            .retire_startup_slot(&kickoff.authorization, &kickoff.read_slot())
            .await
    }

    pub async fn read_startup(
        &self,
        context: &McpHttpContext,
        arguments: McpToolArguments<'_>,
        kickoff: &TrustedKickoff,
    ) -> Result<StartupRead, ErrorCode> {
        self.read_startup_with(context, arguments, StartupAuthority::Local(kickoff))
            .await
    }

    async fn read_startup_with(
        &self,
        context: &McpHttpContext,
        arguments: McpToolArguments<'_>,
        authority: StartupAuthority<'_>,
    ) -> Result<StartupRead, ErrorCode> {
        let (operation, raw_arguments, value) = self.validated(ToolName::Context, arguments)?;
        let workspace = startup_read_workspace(&value)?;
        let task = value
            .get("task_id")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok());
        let reference: Option<recall::StartupReference> = value
            .get("reference")
            .map(|value| serde_json::from_value(value.clone()).map_err(|_| ErrorCode::InvalidInput))
            .transpose()?;
        let reference_project = reference
            .as_ref()
            .and_then(|reference| reference.project_id);
        let reads = &self.context_recall_reads;
        let (request, target, kickoff) = self
            .guard
            .run_local_read(
                context,
                &operation,
                workspace,
                &raw_arguments,
                |request| async move {
                    let kickoff = match authority {
                        StartupAuthority::Local(kickoff) => kickoff.clone(),
                        StartupAuthority::Host(claim, registration) => {
                            self.host_kickoff(
                                &request,
                                claim,
                                Some(registration),
                                registration.supplemental_tokens,
                            )
                            .await?
                        }
                    };
                    kickoff.check_route(&request)?;
                    if workspace != Some(kickoff.workspace_id)
                        || task != Some(kickoff.task.task_id)
                        || reference_project.is_some_and(|project| project != kickoff.project_id)
                    {
                        return Err(ErrorCode::Forbidden);
                    }
                    let target = kickoff.check_target(reads, request.authorization()).await?;
                    Ok((request, target, kickoff))
                },
            )
            .await?;

        let supplemental_tokens = kickoff.supplemental_tokens;
        let slot = match authority {
            StartupAuthority::Local(_) => kickoff.read_slot(),
            StartupAuthority::Host(claim, _) => claim.read_slot(&kickoff),
        };
        let (section, outcome) = self
            .recall_startup(
                &request,
                &kickoff,
                &slot,
                reference,
                target,
                matches!(authority, StartupAuthority::Host(..)),
            )
            .await?;
        match authority {
            StartupAuthority::Local(_) => {
                self.guard
                    .recheck_read_scope(context, &operation, &request)
                    .await?;
                kickoff.check_target(reads, request.authorization()).await?;
                kickoff.check_expiry()?;
                if outcome.attempted() {
                    self.startup_slots()
                        .recheck_startup_slot(request.authorization(), &slot)
                        .await?;
                }
            }
            StartupAuthority::Host(claim, _) => {
                kickoff.check_target(reads, request.authorization()).await?;
                self.finish_host_startup_slot(
                    context,
                    &kickoff,
                    claim,
                    &slot,
                    StartupSlotEnd::Publish,
                )
                .await?;
            }
        }
        let read_slot_sha256 = outcome
            .attempted()
            .then(|| hex::encode(slot.kickoff_sha256));
        Ok(kickoff.receipt(
            &request,
            operation.required_scope(),
            supplemental_tokens,
            read_slot_sha256,
            section,
            outcome,
        ))
    }

    async fn recall_startup(
        &self,
        request: &AuthorizedRequest,
        kickoff: &TrustedKickoff,
        slot: &StartupReadSlot,
        reference: Option<recall::StartupReference>,
        target: StartupReferenceTarget,
        host_transport: bool,
    ) -> Result<(Option<recall::StartupReferenceSection>, StartupReadOutcome), ErrorCode> {
        let result = match (kickoff.supplemental_enabled, reference) {
            (false, _) | (_, None) => (None, StartupReadOutcome::NotRequested),
            (_, Some(reference)) if kickoff.supplemental_tokens == 0 || reference.zero_budget() => {
                (None, StartupReadOutcome::NoBudget)
            }
            (true, Some(reference)) => {
                self.startup_slots()
                    .consume_startup_slot(request.authorization(), slot)
                    .await?;
                match recall::startup_reference(
                    self.context_recall_reads.clone(),
                    self.semantic_recall.clone(),
                    self.catalog.clone(),
                    request,
                    self.context_bootstrap.clone(),
                    recall::StartupReferenceRequest {
                        reference,
                        task_id: Some(kickoff.task.task_id),
                        remaining_tokens: kickoff.supplemental_tokens,
                        expected_target: Some(target),
                        host_transport,
                    },
                )
                .await
                {
                    Ok(section) if section.content.is_some() => {
                        (Some(section), StartupReadOutcome::Included)
                    }
                    Ok(section) => (Some(section), StartupReadOutcome::Omitted),
                    Err(_) => (None, StartupReadOutcome::Omitted),
                }
            }
        };
        Ok(result)
    }

    async fn append_startup_reference(
        &self,
        base: ToolOutput,
        request: AuthorizedRequest,
        task: Option<TaskId>,
        reference: recall::StartupReference,
        remaining: u32,
    ) -> ToolOutput {
        let section = recall::startup_reference(
            self.context_recall_reads.clone(),
            self.semantic_recall.clone(),
            self.catalog.clone(),
            &request,
            self.context_bootstrap.clone(),
            recall::StartupReferenceRequest {
                reference,
                task_id: task.map(|task| task.0),
                remaining_tokens: remaining,
                expected_target: None,
                host_transport: false,
            },
        )
        .await;
        let reason = match section {
            Ok(recall::StartupReferenceSection {
                content: Some(content),
                ..
            }) => {
                let mut value = base.structured_content.clone();
                value["reference"] = content;
                if let Ok(augmented) = self
                    .catalog
                    .validate_output(ToolName::Context, &value)
                    .and_then(|()| output(value))
                {
                    return augmented;
                }
                "reference_invalid"
            }
            Ok(_) => "reference_budget",
            Err(reason) => reason,
        };
        match reason {
            "reference_budget" => eprintln!("humaux-gateway: context reference_budget"),
            "reference_customer_unbound" => {
                eprintln!("humaux-gateway: context reference_customer_unbound")
            }
            "reference_project_unresolved" => {
                eprintln!("humaux-gateway: context reference_project_unresolved")
            }
            "reference_query_unavailable" => {
                eprintln!("humaux-gateway: context reference_query_unavailable")
            }
            "reference_no_hits" => eprintln!("humaux-gateway: context reference_no_hits"),
            "reference_timeout" => eprintln!("humaux-gateway: context reference_timeout"),
            _ => eprintln!("humaux-gateway: context reference_unavailable"),
        }
        base
    }

    async fn artifact_get(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let artifact_id = value["artifact_id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(ErrorCode::InvalidInput)?;
        let budget = self.catalog.operations()[operation.operation_key()].budget_bytes;
        let query_budget = i64::try_from(budget).map_err(|_| ErrorCode::Internal)?;
        self.guard
            .run_local_read(
                context,
                operation,
                None,
                raw_arguments,
                |request| async move {
                    let version = self
                        .context_recall_reads
                        .document_reader()
                        .read_document_version(request.authorization(), artifact_id, query_budget)
                        .await?;
                    let value = json!({
                        "artifact_id": artifact_id,
                        "document_id": version.document_id,
                        "version_id": version.version_id,
                        "extraction_id": version.extraction_id,
                        "text": version.text,
                        "payload_sha256": version.payload_sha256.to_hex(),
                        "original_retained": false,
                    });
                    self.catalog.validate_output(ToolName::Artifact, &value)?;
                    let result = output(value)?;
                    if result.text.len() as u64 > budget {
                        return Err(ErrorCode::CannotEstablishCompleteness);
                    }
                    Ok(result)
                },
            )
            .await
    }

    async fn artifact_create_upload(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let Some(upload) = &self.artifact_upload else {
            return self
                .reject_unsupported(context, operation, requested_workspace)
                .await;
        };
        self.guard
            .run_local_write(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                |request| async move {
                    let workspace = request.workspace_id().ok_or(ErrorCode::Forbidden)?;
                    let result = crate::artifact::create(
                        upload.as_ref(),
                        request.authorization(),
                        workspace,
                        value,
                    )
                    .await?;
                    self.catalog.validate_output(ToolName::Artifact, &result)?;
                    output(result)
                },
            )
            .await
    }

    async fn artifact_search(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        self.guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                |request| async move {
                    let result = crate::artifact::search(
                        self.context_recall_reads.document_searcher(),
                        request.authorization(),
                        value,
                    )
                    .await?;
                    self.catalog.validate_output(ToolName::Artifact, &result)?;
                    output(result)
                },
            )
            .await
    }

    async fn memory_get(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        // ADR-0067 D-J2: `memory_id` XOR `note_id` is the input schema's `oneOf`, enforced for every handler by
        // `CanonicalCatalog::validate` in `validated()`; only the id present is parsed, never a fallback between them.
        let target = match value.get("note_id") {
            Some(note_id) => MemoryGetTarget::Note(
                note_id
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .ok_or(ErrorCode::InvalidInput)?,
            ),
            None => MemoryGetTarget::Memory(MemoryId::parse(
                value
                    .get("memory_id")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::InvalidInput)?,
            )?),
        };
        let requested_workspace = workspace(value)?;
        // ADR-0067 D-H: absent = false, the pre-40b contract.
        let include_history = value
            .get("include_history")
            .map(|v| v.as_bool().ok_or(ErrorCode::InvalidInput))
            .transpose()?
            .unwrap_or(false);
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        let pending = self
            .guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    memory::get(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        target,
                        include_history,
                        |result| {
                            let value =
                                serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                            catalog.validate_output(ToolName::Memory, &value)?;
                            output(value)
                        },
                    )
                    .await
                },
            )
            .await?;
        Ok(pending.finish(record_final_classification))
    }

    async fn continuity_get(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let project_id = ProjectId::parse(
            value["project_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )?;
        let requested_workspace = workspace(value)?;
        let continuity = self.continuity.clone();
        let budget = self.context_bootstrap.budget();
        let catalog = self.catalog.clone();
        #[cfg(test)]
        if let Some(authorization) = self.trusted_continuity_scope.clone() {
            return self
                .guard
                .run_continuity_read_with_trusted_scope(
                    context,
                    operation,
                    requested_workspace,
                    raw_arguments,
                    authorization,
                    move |request| async move {
                        continuity::get(
                            &continuity.reader(),
                            request.authorization().clone(),
                            project_id,
                            request.workspace_id(),
                            budget,
                            |result| {
                                let value = serde_json::to_value(result)
                                    .map_err(|_| ErrorCode::Internal)?;
                                catalog.validate_output(ToolName::Continuity, &value)?;
                                output(value)
                            },
                        )
                        .await
                    },
                )
                .await;
        }
        self.guard
            .run_continuity_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    continuity::get(
                        &continuity.reader(),
                        request.authorization().clone(),
                        project_id,
                        request.workspace_id(),
                        budget,
                        |result| {
                            let value =
                                serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                            catalog.validate_output(ToolName::Continuity, &value)?;
                            output(value)
                        },
                    )
                    .await
                },
            )
            .await
    }

    /// ADR-0094 `continuity.publish`: the accepted-write path over [`GatewayGuard::run_local_write`]. The
    /// catalog has already checked the facet kind is one of the nine publishable ones; the adapter owns the
    /// transaction, the in-transaction slot read and the compare-and-set. A lost CAS is a successful
    /// `{code:"CONFLICT", reason, reason_label, current_slot_version}` result (§52 D-B), never a write.
    async fn continuity_publish(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let project_id = ProjectId::parse(
            value["project_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )?;
        let facet_kind = value["facet_kind"]
            .as_str()
            .ok_or(ErrorCode::InvalidInput)?
            .parse::<ContinuityFacetKind>()?;
        let body = value.get("body").ok_or(ErrorCode::InvalidInput)?.clone();
        let (memories, evidence) = publish_sources(value)?;
        let removals = publish_removals(value)?;
        let list_merge_attempts = self
            .continuity_list_merge_attempts
            .ok_or(ErrorCode::Internal)?;
        let requested_workspace = workspace(value)?;
        let publication = self.continuity.publisher();
        let catalog = self.catalog.clone();
        self.guard
            .run_local_write(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let workspace_id = request.workspace_id().ok_or(ErrorCode::InvalidInput)?;
                    let outcome = continuity::publish(
                        publication,
                        request.authorization().clone(),
                        continuity::PublishFacetCommand {
                            list_merge_attempts,
                            project_id,
                            workspace_id,
                            facet_kind,
                            body,
                            memories,
                            evidence,
                            removals,
                        },
                    )
                    .await?;
                    let value = publish_output(&outcome);
                    catalog.validate_output(ToolName::Continuity, &value)?;
                    output(value)
                },
            )
            .await
    }

    /// ADR-0069 `memory.grep`: the enumerate read gate (same admission, workspace rule and cursor lifetime), a literal
    /// line search instead of a manifest. No enumeration TTL configured ⇒ fail closed like `memory.enumerate`.
    async fn memory_grep(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let Some((ttl, _)) = self.enumeration else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let pattern = value
            .get("pattern")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?
            .to_owned();
        let page_size = u16::try_from(
            value
                .get("limit")
                .map_or(Ok(50), |v| v.as_u64().ok_or(ErrorCode::InvalidInput))?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let cursor = value
            .get("cursor")
            .map(|v| v.as_str().map(str::to_owned).ok_or(ErrorCode::InvalidInput))
            .transpose()?;
        let statuses: Option<Vec<&str>> = value
            .get("statuses")
            .map(|v| {
                v.as_array()
                    .ok_or(ErrorCode::InvalidInput)?
                    .iter()
                    .map(|s| s.as_str().ok_or(ErrorCode::InvalidInput))
                    .collect()
            })
            .transpose()?;
        let archive = value
            .get("archive")
            .map(|v| v.as_str().ok_or(ErrorCode::InvalidInput))
            .transpose()?;
        let lifecycle = Lifecycle::for_enumerate(statuses.as_deref(), archive)?;
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        let mac_key = self.guard.enumeration_mac_key();
        self.guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let value = memory::grep(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        memory::GrepParams {
                            pattern: &pattern,
                            lifecycle,
                            page_size,
                            cursor: cursor.as_deref(),
                            ttl,
                            mac_key: &mac_key,
                        },
                    )
                    .await?;
                    catalog.validate_output(ToolName::Memory, &value)?;
                    output(value)
                },
            )
            .await
    }

    async fn memory_enumerate(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        // ADR-0067 D-G: the note axes narrow the memory manifest only; the candidate and subject listings below would
        // silently drop them (and skip the window check), so the combination is refused.
        if (value.get("candidates").and_then(Value::as_bool) == Some(true)
            || value.get("subjects").and_then(Value::as_bool) == Some(true))
            && [
                "note_kinds",
                "since",
                "until",
                "statuses",
                "archive",
                "note_id",
            ]
            .iter()
            .any(|key| value.get(*key).is_some())
        {
            return Err(ErrorCode::InvalidInput);
        }
        // ADR-0026 D-E: `{candidates:true}` lists PENDING distill candidates instead of memories
        // (same read gate + workspace rule). The smaller schema change vs. a new op.
        if value.get("candidates").and_then(Value::as_bool) == Some(true) {
            return self
                .memory_enumerate_candidates(context, operation, raw_arguments, value)
                .await;
        }
        // ADR-0028: `{subjects:true}` lists the tenant's registered subjects (§6.1.3) — the
        // registry read-back, same read gate + workspace rule.
        if value.get("subjects").and_then(Value::as_bool) == Some(true) {
            return self
                .memory_enumerate_subjects(context, operation, raw_arguments, value)
                .await;
        }
        let Some((ttl, manifest_cap)) = self.enumeration else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let page_size = u16::try_from(
            value
                .get("limit")
                .map_or(Ok(50), |v| v.as_u64().ok_or(ErrorCode::InvalidInput))?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let cursor = value
            .get("cursor")
            .map(|v| v.as_str().map(str::to_owned).ok_or(ErrorCode::InvalidInput))
            .transpose()?;
        // §6.1.3 D-D (ADR-0028): an exact subject filter on the manifest predicate.
        let subject_id = value
            .get("subject_id")
            .map(|v| SubjectId::parse(v.as_str().ok_or(ErrorCode::InvalidInput)?))
            .transpose()?
            .map(|id| id.0);
        let notes = note_enumeration_filter(value)?;
        // ADR-0067 D-J2: items carry `status` whenever the request named `statuses`.
        let with_status = value.get("statuses").is_some();
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        let mac_key = self.guard.enumeration_mac_key();
        let pending = self
            .guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    memory::enumerate(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        MemoryEnumerationParams {
                            cursor: cursor.as_deref(),
                            page_size,
                            ttl,
                            manifest_cap,
                            mac_key: &mac_key,
                            subject_id,
                        },
                        notes,
                        with_status,
                        |result| {
                            let value =
                                serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                            catalog.validate_output(ToolName::Memory, &value)?;
                            output(value)
                        },
                    )
                    .await
                },
            )
            .await?;
        Ok(pending.finish(record_final_classification))
    }

    /// ADR-0026 D-E: `memory.enumerate {candidates:true}` — the tenant's PENDING distill
    /// candidates visible to the caller. Same read gate as memory.enumerate.
    async fn memory_enumerate_candidates(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let limit = i64::try_from(
            value
                .get("limit")
                .map_or(Ok(50), |v| v.as_u64().ok_or(ErrorCode::InvalidInput))?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?
        .clamp(1, 100);
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        self.guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let result = memory::list_candidates(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        limit,
                    )
                    .await?;
                    let value = serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                    catalog.validate_output(ToolName::Memory, &value)?;
                    output(value)
                },
            )
            .await
    }

    /// §6.1.3 / ADR-0028: `memory.enumerate {subjects:true}` — the tenant's registered subjects
    /// with keys and roles, under RLS. Same read gate as memory.enumerate.
    async fn memory_enumerate_subjects(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let limit = i64::try_from(
            value
                .get("limit")
                .map_or(Ok(50), |v| v.as_u64().ok_or(ErrorCode::InvalidInput))?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?
        .clamp(1, 100);
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        self.guard
            .run_local_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let result = memory::list_subjects(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        limit,
                    )
                    .await?;
                    let value = serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                    catalog.validate_output(ToolName::Memory, &value)?;
                    output(value)
                },
            )
            .await
    }

    /// §6.1.3 / ADR-0028 D-F (card 7 D-E1): `memory.subject_register` / `memory.subject_link_key`
    /// — the two non-destructive registry writes, through the guard's admitted-write runner (no
    /// confirm gate). Kinds/roles/key kinds are the closed domain sets; anything else is
    /// INVALID_INPUT before admission.
    async fn memory_subject_write(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
        op: SubjectWriteOp,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let text = |field: &str| -> Result<String, ErrorCode> {
            value
                .get(field)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(ErrorCode::InvalidInput)
        };
        enum Write {
            Register {
                kind: SubjectKind,
                display_name: String,
                roles: Vec<SubjectRole>,
            },
            LinkKey {
                subject_id: SubjectId,
                key: SubjectKey,
            },
        }
        let write = match op {
            SubjectWriteOp::Register => Write::Register {
                kind: SubjectKind::parse(&text("kind")?)
                    .filter(|kind| *kind != SubjectKind::Document)
                    .ok_or(ErrorCode::InvalidInput)?,
                display_name: text("display_name")?,
                roles: match value.get("roles") {
                    None => Vec::new(),
                    Some(list) => list
                        .as_array()
                        .ok_or(ErrorCode::InvalidInput)?
                        .iter()
                        .map(|r| {
                            r.as_str()
                                .and_then(SubjectRole::parse)
                                .ok_or(ErrorCode::InvalidInput)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                },
            },
            SubjectWriteOp::LinkKey => Write::LinkKey {
                subject_id: SubjectId::parse(&text("subject_id")?)?,
                key: SubjectKey::new(
                    SubjectKeyKind::parse(&text("kind")?).ok_or(ErrorCode::InvalidInput)?,
                    text("value")?,
                )?,
            },
        };
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        self.guard
            .run_local_write(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let authorization = request.authorization().clone();
                    let workspace = request.workspace_id();
                    let subject = match write {
                        Write::Register {
                            kind,
                            display_name,
                            roles,
                        } => {
                            memory::register_subject(
                                authorization,
                                workspace,
                                bootstrap,
                                kind,
                                display_name,
                                roles,
                            )
                            .await?
                        }
                        Write::LinkKey { subject_id, key } => {
                            memory::link_subject_key(
                                authorization,
                                workspace,
                                bootstrap,
                                subject_id,
                                key,
                            )
                            .await?
                        }
                    };
                    let value = serde_json::to_value(subject).map_err(|_| ErrorCode::Internal)?;
                    catalog.validate_output(ToolName::Memory, &value)?;
                    output(value)
                },
            )
            .await
    }

    /// §8.5.1 / ADR-0030 D-C `memory.annotate_affect` — the non-destructive affect write,
    /// through the guard's admitted-write runner (no confirm gate, like the subject registry
    /// ops). Kinds/labels/scope kinds are the closed domain sets and every basis-point value is
    /// range-checked by the domain constructors: anything outside is INVALID_INPUT before
    /// admission, never clamped.
    async fn memory_annotate_affect(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let memory_id =
            MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let inputs = parse_affects(value, OffsetDateTime::now_utc())?;
        if inputs.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        let requested_workspace = workspace(value)?;
        let Some(mood_half_life) = self.mood_half_life else {
            return self
                .reject_unsupported(context, operation, requested_workspace)
                .await;
        };
        let bootstrap = self.memory_read_wiring();
        let catalog = self.catalog.clone();
        self.guard
            .run_local_write(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request| async move {
                    let result = memory::annotate_affect(
                        request.authorization().clone(),
                        request.workspace_id(),
                        bootstrap,
                        memory_id,
                        inputs,
                        mood_half_life,
                    )
                    .await?;
                    let value = serde_json::to_value(result).map_err(|_| ErrorCode::Internal)?;
                    catalog.validate_output(ToolName::Memory, &value)?;
                    output(value)
                },
            )
            .await
    }

    async fn coordinate_task(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
        op: TaskOp,
    ) -> Result<ToolOutput, ErrorCode> {
        let wire = TaskWire::parse(op, value)?;
        let Some((tasks, lease_ttl)) = self.task_coordination.clone() else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let catalog = self.catalog.clone();
        self.guard
            .run_local_write(
                context,
                operation,
                None,
                raw_arguments,
                move |request| async move {
                    let scope = request.authorization();
                    let result = match wire {
                        TaskWire::Submit { title, description } => {
                            let task = tasks.submit_task(scope, &title, &description).await?;
                            json!({"task_id": task.0})
                        }
                        TaskWire::Claim { task } => {
                            let claimed = tasks.claim_task(scope, task, lease_ttl).await?;
                            json!({
                                "task_run_id": claimed.task_run_id.0,
                                "fencing_token": claimed.fencing_token.0,
                                "lease_expires_at": rfc3339(claimed.lease_expires_at)?,
                            })
                        }
                        TaskWire::Heartbeat { run } => {
                            require_run_task(tasks.as_ref(), scope, run.task, run.run).await?;
                            let expires = tasks.heartbeat(scope, run.run, run.token, lease_ttl).await?;
                            json!({"lease_expires_at": rfc3339(expires)?})
                        }
                        TaskWire::Complete { run, summary } => {
                            require_run_task(tasks.as_ref(), scope, run.task, run.run).await?;
                            tasks.complete(scope, run.run, run.token, &summary).await?;
                            json!({"task_id": run.task.0, "state": TaskRunOutcome::Completed.as_str()})
                        }
                        TaskWire::Fail { run, summary } => {
                            require_run_task(tasks.as_ref(), scope, run.task, run.run).await?;
                            tasks.fail(scope, run.run, run.token, &summary).await?;
                            json!({"task_id": run.task.0, "state": TaskRunOutcome::Failed.as_str()})
                        }
                    };
                    catalog.validate_output(ToolName::Coordinate, &result)?;
                    output(result)
                },
            )
            .await
    }

    /// ADR-0018 / ADR-0032: bind the token and write stream to the credential's workspace.
    async fn memory_supersede(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let target = MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let successor = MemoryId::parse(
            value["replacement_memory_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )?;
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let (Some(ttl), Some(undo_window)) = (self.confirm_token_ttl, self.undo_window) else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let confirmation_notes = Arc::clone(&self.confirmation_notes);
        let bootstrap = self.memory_read_wiring();
        let outcome = self
            .guard
            .run_confirmed_write_checked(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemorySupersede,
                    target_id: target.0,
                    successor_id: Some(successor.0),
                    presented,
                    ttl,
                    request_sha256: None,
                },
                move |pre: PreMint| async move {
                    confirmation_notes
                        .refuse_note_targets(pre.request.authorization(), &[target.0, successor.0])
                        .await
                        .map(|()| None)
                },
                move |write| async move {
                    memory::supersede(write, bootstrap, target, successor, undo_window).await
                },
            )
            .await?;
        match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => {
                let value = json!({
                    "confirmation_required": true,
                    "confirm_token": token.encode(),
                    "operation": operation.operation_key(),
                    "target": {
                        "memory_id": target.0,
                        "replacement_memory_id": successor.0,
                    },
                    "expires_at": rfc3339(expires_at)?,
                });
                self.catalog.validate_output(ToolName::Memory, &value)?;
                output(value)
            }
            ConfirmedOutcome::Executed(done) => {
                let value = json!({
                    "memory_id": target.0,
                    "replacement_memory_id": successor.0,
                    "superseded_at": rfc3339(done.superseded_at)?,
                    "stream_seq": done.stream_seq,
                    "commit_seq": done.commit_seq,
                });
                self.catalog.validate_output(ToolName::Memory, &value)?;
                output(value)
            }
        }
    }

    /// ADR-0025: the successor ID is assigned inside the confirmed transaction.
    async fn memory_correct(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let target = MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let text = value["text"].as_str().ok_or(ErrorCode::InvalidInput)?;
        let content = Value::String(text.to_owned());
        let content_raw = serde_json::to_vec(&content).map_err(|_| ErrorCode::Internal)?;
        let digest = payload_sha256(&content_raw);
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let (Some(ttl), Some(undo_window)) = (self.confirm_token_ttl, self.undo_window) else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let subjects = parse_subject_declaration(value)?;
        // ADR-0030 D-E: validate the successor's affects before touching the token.
        let affects = parse_affects(value, OffsetDateTime::now_utc())?;
        let mood_half_life = match (affects.is_empty(), self.mood_half_life) {
            (true, _) => None,
            (false, Some(half_life)) => Some(half_life),
            (false, None) => return self.reject_unsupported(context, operation, None).await,
        };
        let confirmation_notes = Arc::clone(&self.confirmation_notes);
        let bootstrap = self.memory_read_wiring();
        let consistency_token_ttl = self.remember_policy.consistency_token_ttl();
        let outcome = self
            .guard
            .run_confirmed_write_checked(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemoryCorrect,
                    target_id: target.0,
                    successor_id: None,
                    presented,
                    ttl,
                    request_sha256: None,
                },
                // ADR-0067 D-J (G26): a note is versioned through memory.note_put, never corrected; refused pre-mint.
                move |pre: PreMint| async move {
                    confirmation_notes
                        .refuse_note_targets(pre.request.authorization(), &[target.0])
                        .await
                        .map(|()| None)
                },
                move |write| async move {
                    memory::correct(
                        write,
                        bootstrap,
                        target,
                        content,
                        digest,
                        undo_window,
                        consistency_token_ttl,
                        subjects,
                        affects,
                        mood_half_life,
                    )
                    .await
                },
            )
            .await?;
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "memory_id": target.0 },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(done) => json!({
                "memory_id": done.new_memory_id.0,
                "superseded": done.superseded.0,
                "evidence_id": done.evidence_id,
                "superseded_at": rfc3339(done.superseded_at)?,
                "stream_seq": done.stream_seq,
                "commit_seq": done.commit_seq,
                "consistency_token": done.consistency_token,
                "subject_ids": done.subject_ids,
                "affect_ids": done.affect_ids,
            }),
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// ADR-0020 D-B: carry undo refusal reasons in the result envelope.
    async fn memory_restore(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let target = MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        // §78.1: requiring a configured undo window keeps both lifecycle routes fail-closed.
        let (Some(ttl), Some(_window)) = (self.confirm_token_ttl, self.undo_window) else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let confirmation_notes = Arc::clone(&self.confirmation_notes);
        let bootstrap = self.memory_read_wiring();
        let consistency_token_ttl = self.remember_policy.consistency_token_ttl();
        let outcome = self
            .guard
            .run_confirmed_write_checked(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemoryRestore,
                    target_id: target.0,
                    successor_id: None,
                    presented,
                    ttl,
                    request_sha256: None,
                },
                // ADR-0067 D-J (G26): a note target is refused pre-mint; the confirmed leg also checks the successor.
                move |pre: PreMint| async move {
                    confirmation_notes
                        .refuse_note_targets(pre.request.authorization(), &[target.0])
                        .await
                        .map(|()| None)
                },
                move |write| async move {
                    memory::restore(write, bootstrap, target, consistency_token_ttl).await
                },
            )
            .await?;
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "memory_id": target.0 },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(RestoreResult::Restored(done)) => json!({
                "memory_id": target.0,
                "restored_at": rfc3339(done.restored_at)?,
                "stream_seq": done.stream_seq,
                "commit_seq": done.commit_seq,
                "consistency_token": done.consistency_token,
            }),
            // D-B: a refused undo is a success-shaped CONFLICT-with-reason result, not an
            // ErrorCode (which would carry no reason through the frozen §52.1 error map).
            ConfirmedOutcome::Executed(RestoreResult::Refused(reason)) => json!({
                "code": "CONFLICT",
                "reason": reason.code(),
                "reason_label": reason.label().unwrap_or("UNKNOWN"),
            }),
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// §36/§10.1 `memory.confirm` through the same §33.10 confirm gate (ADR-0026, Card 6).
    /// Promotes a `private.distill_candidates` row into UserConfirmed Evidence + a new Memory.
    /// The gate target is the `candidate_id` (not a memory_id); `candidate_sha256` binds the
    /// confirm to the exact reviewed body. A refused confirm (already confirmed / expired) is a
    /// success-shaped `{code:CONFLICT, reason:<u16>}` (§52.1 keeps 18 codes).
    async fn memory_confirm(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let candidate_id = Uuid::parse_str(
            value["candidate_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let candidate_sha256 = hex::decode(
            value["candidate_sha256"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        if candidate_sha256.len() != 32 {
            return Err(ErrorCode::InvalidInput);
        }
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let subjects = parse_subject_declaration(value)?;
        let bootstrap = self.memory_read_wiring();
        let consistency_token_ttl = self.remember_policy.consistency_token_ttl();
        let outcome = self
            .guard
            .run_confirmed_write(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemoryConfirm,
                    target_id: candidate_id,
                    successor_id: None,
                    presented,
                    ttl,
                    request_sha256: None,
                },
                move |write| async move {
                    memory::confirm(
                        write,
                        bootstrap,
                        candidate_id,
                        candidate_sha256,
                        consistency_token_ttl,
                        subjects,
                    )
                    .await
                },
            )
            .await?;
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "candidate_id": candidate_id },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(ConfirmOutcome::Confirmed(done)) => json!({
                "memory_id": done.memory_id,
                "evidence_id": done.evidence_id,
                "candidate_id": done.candidate_id,
                "stream_seq": done.stream_seq,
                "commit_seq": done.commit_seq,
                "consistency_token": done.consistency_token,
                "subject_ids": done.subject_ids,
            }),
            ConfirmedOutcome::Executed(ConfirmOutcome::Refused(reason)) => json!({
                "code": "CONFLICT",
                "reason": reason.code(),
                "reason_label": reason.label().unwrap_or("UNKNOWN"),
            }),
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// §36 `memory.reject` through the same §33.10 confirm gate (ADR-0026, Card 6). Marks a
    /// pending candidate REJECTED; writes no Evidence/Memory.
    async fn memory_reject(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let candidate_id = Uuid::parse_str(
            value["candidate_id"]
                .as_str()
                .ok_or(ErrorCode::InvalidInput)?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let bootstrap = self.memory_read_wiring();
        let outcome = self
            .guard
            .run_confirmed_write(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op: DestructiveOp::MemoryReject,
                    target_id: candidate_id,
                    successor_id: None,
                    presented,
                    ttl,
                    request_sha256: None,
                },
                move |write| async move { memory::reject(write, bootstrap, candidate_id).await },
            )
            .await?;
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "candidate_id": candidate_id },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(RejectOutcome::Rejected(candidate_id)) => json!({
                "candidate_id": candidate_id,
                "state": "rejected",
            }),
            ConfirmedOutcome::Executed(RejectOutcome::Refused(reason)) => json!({
                "code": "CONFLICT",
                "reason": reason.code(),
                "reason_label": reason.label().unwrap_or("UNKNOWN"),
            }),
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// The closed arguments of the four binding ops (§36 + §25.4.A(7)/(9)).
    ///
    /// `task_id` is required by exactly the MANDATORY pair and refused on the PINNED pair; a
    /// bind with no task is `INVALID_INPUT`, never a tenant-wide MANDATORY binding by accident.
    /// `replaces_binding_id` is `memory.bind`'s authorized A->B replacement and is refused
    /// everywhere else.
    fn binding_write_arguments(
        value: &Value,
        op: DestructiveOp,
    ) -> Result<BindingWriteArguments, ErrorCode> {
        let memory = MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let uuid_arg = |name: &str| -> Result<Option<Uuid>, ErrorCode> {
            value
                .get(name)
                .map(|raw| {
                    Uuid::parse_str(raw.as_str().ok_or(ErrorCode::InvalidInput)?)
                        .map_err(|_| ErrorCode::InvalidInput)
                })
                .transpose()
        };
        let task = uuid_arg("task_id")?.map(TaskId);
        let replaces_binding_id = uuid_arg("replaces_binding_id")?;
        let mandatory = matches!(op, DestructiveOp::MemoryBind | DestructiveOp::MemoryUnbind);
        if mandatory != task.is_some() || (!mandatory && replaces_binding_id.is_some()) {
            return Err(ErrorCode::InvalidInput);
        }
        // card 22c / ADR-0046: `purpose` is REQUIRED on bind and refused on the other three.
        // No default: "reference or instruction" is the whole question this field exists to
        // answer, and a defaulted answer is one nobody gave.
        let purpose = match value.get("purpose") {
            Some(raw) => Some(
                BindingPurpose::parse_wire(raw.as_str().ok_or(ErrorCode::InvalidInput)?)
                    .ok_or(ErrorCode::InvalidInput)?,
            ),
            None => None,
        };
        if purpose.is_some() != matches!(op, DestructiveOp::MemoryBind) {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(BindingWriteArguments {
            memory,
            task,
            replaces_binding_id,
            purpose,
        })
    }

    /// §36 `memory.pin` / `memory.unpin` and, since card 22b (ADR-0045), `memory.bind` /
    /// `memory.unbind`, through the same §33.10 confirm gate (ADR-0019).
    ///
    /// One arm for all four: identical wire shape (`memory_id` + optional `confirm_token`,
    /// plus the required `task_id` for the MANDATORY pair), the closed `op` is the only
    /// difference, and the token is bound to it (a pin confirmation never executes an unpin,
    /// and a bind confirmation mints neither actor for the other pair — `ElevatedActor` and
    /// `ConfirmedUserActor` each refuse the other's ops). No `workspace_id` on the wire: the
    /// route is the credential's bound workspace (same rule as `memory.get` /
    /// `memory.supersede`); `task_id` IS on the wire because a task is not a credential route.
    // card 22c added the `purpose` leg (the intent digest for the confirm gate, the closed
    // wire value, and the two reported fields). Splitting the arm per op would duplicate the
    // whole ConfirmGate envelope four times over three closed values; the length is the price
    // of keeping "one confirm gate, four ops" literally one function.
    #[allow(clippy::too_many_lines)]
    async fn memory_binding_write(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
        op: DestructiveOp,
    ) -> Result<ToolOutput, ErrorCode> {
        let BindingWriteArguments {
            memory,
            task,
            replaces_binding_id,
            purpose,
        } = Self::binding_write_arguments(value, op)?;
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let bootstrap = self.memory_read_wiring();
        let outcome = self
            .guard
            .run_confirmed_write(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op,
                    // §25.4.A(7)/(8): the MANDATORY pair's token binds the PAIR (memory, task).
                    // The successor leg is exactly what §33.10 rule 9 reserves for an
                    // operation's second argument (memory.supersede's replacement uses it), so
                    // a confirmation for "bind S to T" cannot execute "bind S to U".
                    target_id: memory.0,
                    // card 22c: the successor leg is the whole intent digest (task + purpose),
                    // not the bare task id — `humaux_domain::context::binding_confirmation_successor`,
                    // shared with the adapter's confirm check.
                    successor_id: task.map(|task| {
                        humaux_domain::context::binding_confirmation_successor(task, purpose)
                    }),
                    presented,
                    ttl,
                    request_sha256: None,
                },
                move |write| async move {
                    // D-E (card 13, ADR-0035): the binding lands at the request's authorized
                    // WORKSPACE route; carry it out so BindingWritten can report the scope.
                    let scope_workspace = write.request.workspace_id();
                    memory::write_binding(
                        write,
                        bootstrap,
                        op,
                        memory,
                        task,
                        replaces_binding_id,
                        purpose,
                    )
                    .await
                    .map(|done| (done, scope_workspace))
                },
            )
            .await?;
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": match task {
                    Some(task) => json!({ "memory_id": memory.0, "task_id": task.0 }),
                    None => json!({ "memory_id": memory.0 }),
                },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed((done, scope_workspace)) => {
                // write_binding rejects a missing workspace before it can return Ok, so this is
                // always Some on the executed path; refuse rather than emit a scope-less binding.
                let scope_workspace = scope_workspace.ok_or(ErrorCode::Internal)?;
                // The four ops share one output branch and differ only in these three closed
                // values (memory.output.schema.json `BindingWritten`).
                let (mode, state, scope) = match op {
                    DestructiveOp::MemoryPin => (
                        "PINNED",
                        "pinned",
                        json!({"kind":"WORKSPACE","id":scope_workspace.0}),
                    ),
                    DestructiveOp::MemoryUnpin => (
                        "PINNED",
                        "unpinned",
                        json!({"kind":"WORKSPACE","id":scope_workspace.0}),
                    ),
                    _ => {
                        let task = task.ok_or(ErrorCode::Internal)?;
                        (
                            "MANDATORY",
                            if op == DestructiveOp::MemoryBind {
                                "bound"
                            } else {
                                "unbound"
                            },
                            json!({"kind":"TASK","id":task.0}),
                        )
                    }
                };
                let mut value = json!({
                    "memory_id": memory.0,
                    "binding_id": done.binding_id,
                    "mode": mode,
                    "state": state,
                    "inserted": done.inserted,
                    "scope": scope,
                });
                // card 22c (ADR-0046): bind, and only bind, reports what it was FOR and
                // whether an authorization actually exists now. `task_authorized` is the
                // adapter's read-back, not an echo of `purpose` — the idempotent arm writes
                // nothing, so the two can legitimately disagree.
                if let Some(purpose) = purpose {
                    value["purpose"] = json!(purpose.wire());
                    value["task_authorization"] = json!(if done.task_authorized {
                        "granted"
                    } else {
                        "none"
                    });
                }
                value
            }
        };
        // Both results are branches of memory.output.schema.json (tools/list advertises it).
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    /// §36 `memory.archive` / `memory.unarchive` through the same §33.10 confirm gate
    /// (ADR-0024, Q3). One arm for both: identical wire shape (`memory_id` + optional
    /// `confirm_token`), the closed `op` is the only difference and the token is bound to it (an
    /// archive confirmation never runs an unarchive). No `workspace_id` on the wire: the route
    /// is the credential's bound workspace (same rule as `memory.get` / `memory.supersede`).
    /// Archive appends an ARCHIVE lifecycle event and sets `archived_at`; unarchive appends a
    /// RESTORE undoing it and clears `archived_at`. An already-in-state call is a success-shaped
    /// `{code:"CONFLICT", reason:1201}` (D-B — §52.1 keeps 18 codes).
    async fn memory_archive_write(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
        op: DestructiveOp,
    ) -> Result<ToolOutput, ErrorCode> {
        let memory = MemoryId::parse(value["memory_id"].as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let presented = value
            .get("confirm_token")
            .map(|token| {
                token
                    .as_str()
                    .ok_or(ErrorCode::InvalidInput)
                    .and_then(ConfirmToken::decode)
            })
            .transpose()?;
        let Some(ttl) = self.confirm_token_ttl else {
            return self.reject_unsupported(context, operation, None).await;
        };
        let bootstrap = self.memory_read_wiring();
        let outcome = self
            .guard
            .run_confirmed_write(
                context,
                operation,
                None,
                raw_arguments,
                ConfirmGate {
                    op,
                    target_id: memory.0,
                    successor_id: None,
                    presented,
                    ttl,
                    request_sha256: None,
                },
                move |write| async move { memory::archive(write, bootstrap, op, memory).await },
            )
            .await?;
        let changed_field = if op == DestructiveOp::MemoryArchive {
            "archived_at"
        } else {
            "unarchived_at"
        };
        let value = match outcome {
            ConfirmedOutcome::ConfirmationRequired { token, expires_at } => json!({
                "confirmation_required": true,
                "confirm_token": token.encode(),
                "operation": operation.operation_key(),
                "target": { "memory_id": memory.0 },
                "expires_at": rfc3339(expires_at)?,
            }),
            ConfirmedOutcome::Executed(ArchiveResult::Done(done)) => json!({
                "memory_id": memory.0,
                changed_field: rfc3339(done.changed_at)?,
                "stream_seq": done.stream_seq,
                "commit_seq": done.commit_seq,
            }),
            // D-B: an already-in-state archive/unarchive is a success-shaped CONFLICT-with-reason.
            ConfirmedOutcome::Executed(ArchiveResult::Refused(reason)) => json!({
                "code": "CONFLICT",
                "reason": reason.code(),
                "reason_label": reason.label().unwrap_or("UNKNOWN"),
            }),
        };
        self.catalog.validate_output(ToolName::Memory, &value)?;
        output(value)
    }

    pub async fn experience_lookup(
        &self,
        context: &McpHttpContext,
        arguments: McpToolArguments<'_>,
        budget: &ExperienceLookupBudget,
    ) -> Result<ToolOutput, ErrorCode> {
        let (operation, raw_arguments, value) =
            self.validated(ToolName::ExperienceLookup, arguments)?;
        self.lookup(context, &operation, &raw_arguments, value, budget)
            .await
    }

    async fn lookup(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: Value,
        budget: &ExperienceLookupBudget,
    ) -> Result<ToolOutput, ErrorCode> {
        let input: recall::ExperienceLookupInput =
            serde_json::from_value(value).map_err(|_| ErrorCode::InvalidInput)?;
        let workspace = WorkspaceId(input.workspace_id);
        let task = input.task_id;
        let publish: ReadPublication<'_, PendingLookupPublication> =
            Box::new(move |request, mut pending| {
                Box::pin(async move {
                    if let Some(claim) = pending.claim.take() {
                        let occurrences = pending.value["items"]
                            .as_array_mut()
                            .ok_or(ErrorCode::Internal)?;
                        let ledger: &dyn LookupPublicationPort =
                            self.context_recall_reads.pool.as_ref();
                        let allowance = LookupUsage {
                            items: budget.max_items(),
                            tokens: budget.max_tokens(),
                        };
                        let debit = ledger
                            .debit_lookup_publication(
                                request.authorization(),
                                &claim,
                                allowance,
                                &|remaining| select_lookup_usage(budget, occurrences, remaining),
                            )
                            .await?;
                        occurrences.truncate(debit.items as usize);
                        #[cfg(feature = "host-e2e-lookup")]
                        pending.record_witness(&request, &claim, debit);
                    }
                    Ok(pending)
                })
            });
        let pending = self
            .guard
            .run_retrieval_read(
                context,
                operation,
                Some(workspace),
                raw_arguments,
                |request, _| async move {
                    let runtime = self
                        .semantic_recall
                        .as_ref()
                        .ok_or(ErrorCode::DependencyUnavailable)?;
                    let charge_attempt = || {
                        self.guard.rate_experience_lookup(
                            context,
                            request.authorization().tenant_id().0,
                            task,
                        )
                    };
                    let read = recall::experience_lookup(
                        &self.context_recall_reads,
                        runtime,
                        &self.context_bootstrap,
                        &request,
                        input,
                        budget,
                        charge_attempt,
                    )
                    .await?;
                    let (claim, items) = match read {
                        Some((claim, references)) => (
                            Some(claim),
                            references
                                .into_iter()
                                .map(experience_lookup_item)
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        None => (None, Vec::new()),
                    };
                    Ok(PendingLookupPublication {
                        claim,
                        value: json!({"items": items}),
                        #[cfg(feature = "host-e2e-lookup")]
                        witness: None,
                    })
                },
                Some(publish),
            )
            .await?;
        if pending.claim.is_some() {
            return Err(ErrorCode::DependencyUnavailable);
        }
        self.catalog
            .validate_output(ToolName::ExperienceLookup, &pending.value)?;
        let output = output(pending.value)?;
        #[cfg(feature = "host-e2e-lookup")]
        if let Some(witness) = pending.witness {
            write_lookup_witness(context.request_id(), witness, &output.text)?;
        }
        Ok(output)
    }

    async fn recall_search(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        raw_arguments: &str,
        value: &Value,
    ) -> Result<ToolOutput, ErrorCode> {
        let requested_workspace = workspace(value)?;
        let workspace_id = requested_workspace.ok_or(ErrorCode::DependencyUnavailable)?;
        let runtime = self
            .semantic_recall
            .clone()
            .ok_or(ErrorCode::DependencyUnavailable)?;
        let query = value["query"]
            .as_str()
            .ok_or(ErrorCode::InvalidInput)?
            .to_owned();
        let consistency_token = value
            .get("consistency_token")
            .map(|token| {
                token
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(ErrorCode::InvalidInput)
            })
            .transpose()?;
        let limit = value
            .get("limit")
            .map(|limit| {
                limit
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or(ErrorCode::InvalidInput)
            })
            .transpose()?;
        // §6.1.3/ADR-0029: `subject_ids` is schema-validated as an array of uuid strings
        // upstream; a malformed element here is still INVALID_INPUT, never a silent drop.
        let subject_ids = value
            .get("subject_ids")
            .map(|ids| {
                ids.as_array()
                    .ok_or(ErrorCode::InvalidInput)?
                    .iter()
                    .map(|id| SubjectId::parse(id.as_str().ok_or(ErrorCode::InvalidInput)?))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        // §8.5.1/ADR-0030 D-D: the explicit affect query + optional mood point, parsed the one
        // way every affect-carrying op parses (closed sets, basis-point ranges, lo <= hi).
        let affect = parse_filter(value)?;
        let mood_congruence = parse_mood(value)?;
        let project_context = value
            .get("project_context")
            .map(|context| {
                serde_json::from_value(context.clone()).map_err(|_| ErrorCode::InvalidInput)
            })
            .transpose()?;
        let input = RecallSearchRequest {
            query,
            workspace_id,
            consistency_token,
            mode: value.get("mode").and_then(Value::as_str).map(str::to_owned),
            completeness_request: value
                .get("completeness_request")
                .and_then(Value::as_str)
                .map(str::to_owned),
            limit,
            subject_ids,
            affect,
            mood_congruence,
        };
        let reads = self.context_recall_reads.clone();
        let bootstrap = self.context_bootstrap.clone();
        let catalog = self.catalog.clone();
        let pending = self
            .guard
            .run_retrieval_read(
                context,
                operation,
                requested_workspace,
                raw_arguments,
                move |request, deadline| async move {
                    recall::search_with_reference(
                        reads,
                        runtime,
                        catalog,
                        request.authorization().clone(),
                        request.request_id(),
                        bootstrap,
                        recall::RecallReadRequest {
                            input,
                            project_context,
                            startup: None,
                            execution_deadline: Some(deadline),
                        },
                    )
                    .await
                },
                None,
            )
            .await?;
        Ok(pending.finish(record_final_classification))
    }
}

#[async_trait]
impl McpApplication for GatewayMcpApplication {
    async fn check_access(
        &self,
        context: &McpHttpContext,
        operation: McpOperation,
    ) -> Result<(), ErrorCode> {
        if matches!(operation, McpOperation::Preflight) {
            self.guard.preflight(context).await
        } else {
            self.guard.protocol(context, operation).await
        }
    }

    // One flat arm per wired operation key, deliberately. `xtask architecture-check`'s *tool
    // surface truth* arm PARSES this dispatch to recover the routed key set and compares it
    // against `SUPPORTED_OPERATION_KEYS` and §33's table in both directions; folding the four
    // binding ops (or any other family) into one predicate arm would hide those keys from the
    // gate that exists to notice them going missing. Length is the cost of that readability.
    #[allow(clippy::too_many_lines)]
    async fn invoke(
        &self,
        context: &McpHttpContext,
        tool: ToolName,
        arguments: McpToolArguments<'_>,
    ) -> Result<ToolOutput, ErrorCode> {
        let (operation, raw_arguments, value) = self.validated(tool, arguments)?;
        match operation.operation_key() {
            "remember.put" => {
                self.remember_put(context, &operation, &raw_arguments, &value)
                    .await
            }
            "remember.put_batch" => {
                self.remember_put_batch(context, &operation, &raw_arguments, &value)
                    .await
            }
            "remember.begin_batch" => {
                self.remember_begin_batch(context, &operation, &raw_arguments, &value)
                    .await
            }
            "remember.batch_status" => {
                self.remember_batch_status(context, &operation, &value)
                    .await
            }
            "memory.note_put" => {
                self.memory_note_put(context, &operation, &raw_arguments, &value)
                    .await
            }
            "context.assemble" => {
                self.context_assemble(context, &operation, &raw_arguments, &value)
                    .await
            }
            "recall.search" => {
                self.recall_search(context, &operation, &raw_arguments, &value)
                    .await
            }
            "experience_lookup.lookup" => {
                let budget = self
                    .experience_lookup_budget
                    .as_ref()
                    .ok_or(ErrorCode::DependencyUnavailable)?;
                self.lookup(context, &operation, &raw_arguments, value, budget)
                    .await
            }
            "memory.get" => {
                self.memory_get(context, &operation, &raw_arguments, &value)
                    .await
            }
            "artifact.get" => {
                self.artifact_get(context, &operation, &raw_arguments, &value)
                    .await
            }
            "artifact.create_upload" => {
                self.artifact_create_upload(context, &operation, &raw_arguments, &value)
                    .await
            }
            "artifact.search" => {
                self.artifact_search(context, &operation, &raw_arguments, &value)
                    .await
            }
            "memory.enumerate" => {
                self.memory_enumerate(context, &operation, &raw_arguments, &value)
                    .await
            }
            "memory.grep" => {
                self.memory_grep(context, &operation, &raw_arguments, &value)
                    .await
            }
            "continuity.get" => {
                self.continuity_get(context, &operation, &raw_arguments, &value)
                    .await
            }
            "continuity.publish" => {
                self.continuity_publish(context, &operation, &raw_arguments, &value)
                    .await
            }
            "coordinate.task_submit" => {
                self.coordinate_task(context, &operation, &raw_arguments, &value, TaskOp::Submit)
                    .await
            }
            "coordinate.task_claim" => {
                self.coordinate_task(context, &operation, &raw_arguments, &value, TaskOp::Claim)
                    .await
            }
            "coordinate.task_heartbeat" => {
                self.coordinate_task(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    TaskOp::Heartbeat,
                )
                .await
            }
            "coordinate.task_complete" => {
                self.coordinate_task(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    TaskOp::Complete,
                )
                .await
            }
            "coordinate.task_fail" => {
                self.coordinate_task(context, &operation, &raw_arguments, &value, TaskOp::Fail)
                    .await
            }
            key if key == DestructiveOp::MemorySupersede.operation_key() => {
                self.memory_supersede(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryCorrect.operation_key() => {
                self.memory_correct(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryConfirm.operation_key() => {
                self.memory_confirm(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryForget.operation_key() => {
                self.memory_forget(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryReject.operation_key() => {
                self.memory_reject(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryPin.operation_key() => {
                self.memory_binding_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryPin,
                )
                .await
            }
            key if key == DestructiveOp::MemoryUnpin.operation_key() => {
                self.memory_binding_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryUnpin,
                )
                .await
            }
            key if key == DestructiveOp::MemoryBind.operation_key() => {
                self.memory_binding_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryBind,
                )
                .await
            }
            key if key == DestructiveOp::MemoryUnbind.operation_key() => {
                self.memory_binding_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryUnbind,
                )
                .await
            }
            key if key == DestructiveOp::MemoryRestore.operation_key() => {
                self.memory_restore(context, &operation, &raw_arguments, &value)
                    .await
            }
            key if key == DestructiveOp::MemoryArchive.operation_key() => {
                self.memory_archive_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryArchive,
                )
                .await
            }
            key if key == DestructiveOp::MemoryUnarchive.operation_key() => {
                self.memory_archive_write(
                    context,
                    &operation,
                    &raw_arguments,
                    &value,
                    DestructiveOp::MemoryUnarchive,
                )
                .await
            }
            key if SubjectWriteOp::parse_operation_key(key).is_some() => {
                let op = SubjectWriteOp::parse_operation_key(key).ok_or(ErrorCode::Internal)?;
                self.memory_subject_write(context, &operation, &raw_arguments, &value, op)
                    .await
            }
            key if AffectWriteOp::parse_operation_key(key) == Some(AffectWriteOp::Annotate) => {
                self.memory_annotate_affect(context, &operation, &raw_arguments, &value)
                    .await
            }
            _ => {
                self.reject_unsupported(context, &operation, workspace(&value)?)
                    .await
            }
        }
    }
}

/// Which of the five wired `coordinate.task_*` operations [`GatewayMcpApplication::coordinate_task`] runs.
#[derive(Clone, Copy)]
enum TaskOp {
    Submit,
    Claim,
    Heartbeat,
    Complete,
    Fail,
}

/// The three wire fields that name one lease holder's run (ADR-0078 Q10). The token is the client's, kept verbatim.
struct RunRef {
    task: TaskId,
    run: TaskRunId,
    token: FencingToken,
}

impl RunRef {
    fn parse(value: &Value) -> Result<Self, ErrorCode> {
        Ok(Self {
            task: TaskId(wire_uuid(value, "task_id")?),
            run: TaskRunId(wire_uuid(value, "task_run_id")?),
            token: FencingToken(
                value
                    .get("fencing_token")
                    .and_then(Value::as_i64)
                    .filter(|token| *token >= 1)
                    .ok_or(ErrorCode::InvalidInput)?,
            ),
        })
    }
}

/// A `coordinate.task_*` call decoded from validated arguments.
enum TaskWire {
    Submit { title: String, description: String },
    Claim { task: TaskId },
    Heartbeat { run: RunRef },
    Complete { run: RunRef, summary: String },
    Fail { run: RunRef, summary: String },
}

impl TaskWire {
    fn parse(op: TaskOp, value: &Value) -> Result<Self, ErrorCode> {
        let text = |field: &str| -> Result<String, ErrorCode> {
            value
                .get(field)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(ErrorCode::InvalidInput)
        };
        Ok(match op {
            TaskOp::Submit => Self::Submit {
                title: text("title")?,
                description: text("description")?,
            },
            TaskOp::Claim => Self::Claim {
                task: TaskId(wire_uuid(value, "task_id")?),
            },
            TaskOp::Heartbeat => Self::Heartbeat {
                run: RunRef::parse(value)?,
            },
            TaskOp::Complete => Self::Complete {
                run: RunRef::parse(value)?,
                summary: text("summary")?,
            },
            TaskOp::Fail => Self::Fail {
                run: RunRef::parse(value)?,
                summary: text("summary")?,
            },
        })
    }
}

fn wire_uuid(value: &Value, field: &str) -> Result<Uuid, ErrorCode> {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .ok_or(ErrorCode::InvalidInput)
}

/// `memory.note_put`'s validated arguments (ADR-0067): the same raw-content binding as [`RememberPutWire`], plus the note's
/// own decisions taken at the input edge (kind, verbatim body + digest, title, requested authority).
struct NotePutWire {
    content: PreparedEvidencePayload,
    note: NoteIntake,
    /// The caller's `requested_authority` spelling, echoed in the refusal (`None` = the default).
    requested_authority_wire: String,
    idempotency_key: String,
    workspace_id: Option<WorkspaceId>,
    visibility_class: Option<VisibilityClass>,
    data_class: Option<DataClass>,
    /// ADR-0067 D-J: `(note_id, supersedes)` of a replacement; `None` for a create.
    replace: Option<(Uuid, Uuid)>,
    /// ADR-0067 D-J: the second replacement call's token (only with `replace`).
    confirm_token: Option<ConfirmToken>,
}

#[derive(Deserialize)]
struct RawNotePutWire {
    content: Box<RawValue>,
    title: Option<String>,
    note_kind: String,
    requested_authority: Option<String>,
    idempotency_key: String,
    workspace_id: Option<Uuid>,
    visibility_class: Option<String>,
    data_class: Option<String>,
    note_id: Option<Uuid>,
    supersedes: Option<Uuid>,
    confirm_token: Option<String>,
    evidence_refs: Option<Vec<Uuid>>,
}

impl NotePutWire {
    fn from_raw(raw_arguments: &str, decoded: &Value) -> Result<Self, ErrorCode> {
        let raw: RawNotePutWire =
            serde_json::from_str(raw_arguments).map_err(|_| ErrorCode::InvalidInput)?;
        let refs = raw.evidence_refs.as_deref().unwrap_or_default();
        if refs.len() > 16
            || refs.iter().collect::<std::collections::BTreeSet<_>>().len() != refs.len()
        {
            return Err(ErrorCode::InvalidInput);
        }
        if !refs.is_empty() {
            // ponytail: refused until M06-4 wires evidence refs
            return Err(ErrorCode::InvalidInput);
        }
        let content: Value =
            serde_json::from_str(raw.content.get()).map_err(|_| ErrorCode::InvalidInput)?;
        if decoded.get("content") != Some(&content) {
            return Err(ErrorCode::InvalidInput);
        }
        let body = NoteBody::new(content.as_str().ok_or(ErrorCode::InvalidInput)?)?;
        let title = note_title(raw.title.as_deref(), &body)?;
        let kind = NoteKind::parse_wire(&raw.note_kind).ok_or(ErrorCode::InvalidInput)?;
        let requested_authority_wire = raw
            .requested_authority
            .unwrap_or_else(|| "PrivateKnowledge".to_owned());
        let requested =
            parse_requested_authority(&requested_authority_wire).ok_or(ErrorCode::InvalidInput)?;
        let replace = match (raw.note_id, raw.supersedes) {
            (Some(note_id), Some(supersedes)) => Some((note_id, supersedes)),
            (None, None) => None,
            _ => return Err(ErrorCode::InvalidInput),
        };
        let confirm_token = raw
            .confirm_token
            .as_deref()
            .map(ConfirmToken::decode)
            .transpose()?;
        // ADR-0067 D-J: a replacement has no scope input (the version inherits the head's visibility and data class) and
        // declares nothing its token does not bind; a token without a replacement is meaningless.
        let declares = raw.visibility_class.is_some()
            || raw.data_class.is_some()
            || ["subject_ids", "subject_keys", "affects"]
                .iter()
                .any(|field| decoded.get(*field).is_some());
        if (replace.is_some() && declares) || (replace.is_none() && confirm_token.is_some()) {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            content: PreparedEvidencePayload::new(raw.content.get().as_bytes().to_vec(), content)?,
            note: NoteIntake {
                kind,
                title,
                body,
                requested,
            },
            requested_authority_wire,
            idempotency_key: raw.idempotency_key,
            workspace_id: raw.workspace_id.map(WorkspaceId),
            visibility_class: raw
                .visibility_class
                .as_deref()
                .map(remember::parse_visibility_class)
                .transpose()?,
            data_class: raw
                .data_class
                .as_deref()
                .map(remember::parse_data_class)
                .transpose()?,
            replace,
            confirm_token,
        })
    }
}

/// ADR-0067 D-J: everything one replacement leg needs to build its receipt request, owned so each leg's future is `Send`.
#[derive(Clone)]
struct NoteReplaceLeg {
    store: crate::bootstrap::NoteStoreFactory,
    bootstrap: ContextBootstrap,
    policy: RememberPolicy,
    content: PreparedEvidencePayload,
    note: NoteIntake,
    idempotency_key: String,
    note_id: Uuid,
    supersedes: Uuid,
    intent: [u8; 32],
}

impl NoteReplaceLeg {
    /// One leg: the challenge when `claim` is `None`, the confirmed commit otherwise. The fingerprint is hex `H`; the
    /// classification is the deployment default, which the adapter replaces with the head's (D-J: no scope input).
    async fn run(
        self,
        context: &McpHttpContext,
        request: AuthorizedRequest,
        finished_audit: AuditEvent,
        reservation_ttl: Duration,
        replay_ttl: Duration,
        claim: Option<LifecycleConfirmation>,
    ) -> Result<NoteReplaceOutcome, ErrorCode> {
        let workspace = request
            .workspace_id()
            .ok_or(ErrorCode::DependencyUnavailable)?;
        let (_, stream) = self
            .bootstrap
            .request_stream(request.authorization().tenant_id(), workspace);
        let now = OffsetDateTime::now_utc();
        let command = remember::command(
            request.authorization(),
            &self.policy,
            &stream,
            self.content,
            PutClassification {
                visibility_class: self.policy.visibility_class(),
                data_class: self.policy.data_class(),
                event_kind: RememberEventKind::ManualNote,
            },
            // D-G: a version's occurred_at is the server receipt time.
            Some(now),
            now,
            SubjectDeclaration::default(),
            Vec::new(),
            None,
        )?;
        replace_note(
            &self.store.for_epoch(request.authorization_epoch()),
            request.authorization(),
            AtomicRememberRequest {
                request_id: request.request_id(),
                idempotency_key: self.idempotency_key,
                request_fingerprint: hex::encode(self.intent),
                workspace_id: Some(workspace),
                reservation_ttl,
                replay_ttl,
                command,
                finished_audit,
            },
            self.note,
            self.note_id,
            self.supersedes,
            claim,
        )
        .await
        .map_err(|error| GatewayGuard::receipt_write_error(context, error).code)
    }
}

struct PutBatchWire {
    content: PreparedEvidencePayload,
    batch_id: Uuid,
}

#[derive(Deserialize)]
struct RawPutBatchWire {
    content: Box<RawValue>,
    batch_id: Uuid,
}

impl PutBatchWire {
    fn from_raw(raw_arguments: &str, decoded: &Value) -> Result<Self, ErrorCode> {
        let raw: RawPutBatchWire =
            serde_json::from_str(raw_arguments).map_err(|_| ErrorCode::InvalidInput)?;
        let content: Value =
            serde_json::from_str(raw.content.get()).map_err(|_| ErrorCode::InvalidInput)?;
        if decoded.get("content") != Some(&content) {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            content: PreparedEvidencePayload::new(raw.content.get().as_bytes().to_vec(), content)?,
            batch_id: raw.batch_id,
        })
    }
}

struct RememberPutWire {
    source: Option<(SourceIdentity, Option<OffsetDateTime>)>,
    content: PreparedEvidencePayload,
    idempotency_key: String,
    workspace_id: Option<WorkspaceId>,
    /// ADR-0032 D-B per-call overrides, each parsed into its closed set (unknown ⇒
    /// `INVALID_INPUT` before admission; the schema already refuses them at the catalog).
    visibility_class: Option<VisibilityClass>,
    data_class: Option<DataClass>,
    event_kind: Option<RememberEventKind>,
    /// Design v0.2 §15 T04c: the §30.2 run this put is written under, both halves or neither.
    task_run: Option<(TaskRunId, FencingToken)>,
    /// ADR-0078 D-D rung A1: the project this put declares, resolved server-side in the receipt transaction. Any uuid
    /// parses; whether it names a visible project is decided there, so a refusal is one `INVALID_INPUT` after admission.
    project_id: Option<ProjectId>,
}

#[derive(Deserialize)]
struct RawRememberPutWire {
    source: Option<RawSourceWire>,
    content: Box<RawValue>,
    idempotency_key: String,
    workspace_id: Option<Uuid>,
    visibility_class: Option<String>,
    data_class: Option<String>,
    event_kind: Option<String>,
    task_run: Option<RawTaskRunWire>,
    project_id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSourceWire {
    kind: String,
    object_key: String,
    version: Option<String>,
    thread_key: Option<String>,
    occurred_at: Option<String>,
}

/// `remember.schema.json` `task_run`: both fields required, nothing else, so a half pair is unrepresentable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTaskRunWire {
    task_run_id: Uuid,
    fencing_token: i64,
}

impl RememberPutWire {
    fn from_raw(raw_arguments: &str, decoded: &Value) -> Result<Self, ErrorCode> {
        let raw: RawRememberPutWire =
            serde_json::from_str(raw_arguments).map_err(|_| ErrorCode::InvalidInput)?;
        if raw.source.is_some() && (raw.task_run.is_some() || raw.project_id.is_some()) {
            return Err(ErrorCode::InvalidInput);
        }
        let source = raw
            .source
            .map(|source| {
                remember::parse_source(
                    &source.kind,
                    &source.object_key,
                    source.version.as_deref(),
                    source.thread_key.as_deref(),
                    source.occurred_at.as_deref(),
                )
            })
            .transpose()?;
        let content: Value =
            serde_json::from_str(raw.content.get()).map_err(|_| ErrorCode::InvalidInput)?;
        if decoded.get("content") != Some(&content) {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            source,
            content: PreparedEvidencePayload::new(raw.content.get().as_bytes().to_vec(), content)?,
            idempotency_key: raw.idempotency_key,
            workspace_id: raw.workspace_id.map(WorkspaceId),
            visibility_class: raw
                .visibility_class
                .as_deref()
                .map(remember::parse_visibility_class)
                .transpose()?,
            data_class: raw
                .data_class
                .as_deref()
                .map(remember::parse_data_class)
                .transpose()?,
            event_kind: raw
                .event_kind
                .as_deref()
                .map(RememberEventKind::parse)
                .transpose()?,
            // §30.2: a token is a claimed `fencing_seq`, never below 1 (0248 CHECK); the schema's `minimum` says the same.
            task_run: match raw.task_run {
                Some(run) if run.fencing_token < 1 => return Err(ErrorCode::InvalidInput),
                Some(run) => Some((TaskRunId(run.task_run_id), FencingToken(run.fencing_token))),
                None => None,
            },
            project_id: raw.project_id.map(ProjectId),
        })
    }
}

fn startup_read_workspace(value: &Value) -> Result<Option<WorkspaceId>, ErrorCode> {
    if value.as_object().is_none_or(|fields| {
        fields
            .keys()
            .any(|key| !matches!(key.as_str(), "workspace_id" | "task_id" | "reference"))
    }) {
        return Err(ErrorCode::InvalidInput);
    }
    workspace(value)
}

fn batch_quota_request_id(tenant_id: Uuid, client_batch_id: &str) -> Uuid {
    let digest = Sha256::digest(format!("batch-quota:{tenant_id}:{client_batch_id}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

fn batch_quota_fingerprint(declared_count: u32) -> String {
    hex::encode(Sha256::digest(declared_count.to_string().as_bytes()))
}

async fn issue_begin_batch(
    issuer: Option<Arc<dyn BatchIssuerPort>>,
    quota: Arc<dyn BatchQuotaPort>,
    authorization: humaux_domain::identity::AuthorizationScope,
    requested_workspace: Option<Uuid>,
    client_batch_id: String,
    declared_count: u32,
    ttl: Duration,
) -> Result<BeginBatchIssued, ErrorCode> {
    let workspace = resolve_batch_workspace(&authorization, requested_workspace)?;
    let issuer = issuer.ok_or(ErrorCode::DependencyUnavailable)?;
    let request_id = batch_quota_request_id(authorization.tenant_id().0, &client_batch_id);
    let fingerprint = batch_quota_fingerprint(declared_count);
    let claim = quota
        .reserve(
            &authorization,
            request_id,
            declared_count,
            &fingerprint,
            ttl,
        )
        .await?;
    let issued = BeginBatchService::new(issuer)
        .begin(BeginBatchRequest {
            authorization: authorization.clone(),
            scope_kind: "workspace".to_owned(),
            scope_id: workspace,
            client_batch_id,
            declared_count,
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(24),
        })
        .await;
    settle_begin_batch_quota(quota, &authorization, claim, issued).await
}

async fn settle_begin_batch_quota(
    quota: Arc<dyn BatchQuotaPort>,
    authorization: &humaux_domain::identity::AuthorizationScope,
    claim: BatchQuotaClaim,
    issued: Result<BeginBatchIssued, ErrorCode>,
) -> Result<BeginBatchIssued, ErrorCode> {
    match issued {
        Ok(issued) => {
            consume_begin_batch_quota(quota, authorization, claim).await?;
            Ok(issued)
        }
        Err(code) => {
            release_fresh_begin_batch_quota(quota, authorization, claim).await;
            Err(code)
        }
    }
}

async fn consume_begin_batch_quota(
    quota: Arc<dyn BatchQuotaPort>,
    authorization: &humaux_domain::identity::AuthorizationScope,
    claim: BatchQuotaClaim,
) -> Result<(), ErrorCode> {
    match claim {
        BatchQuotaClaim::Fresh {
            reservation_id,
            request_id,
        }
        | BatchQuotaClaim::Resume {
            reservation_id,
            request_id,
        } => {
            quota
                .consume(authorization, reservation_id, request_id)
                .await
        }
        BatchQuotaClaim::AlreadyCharged => Ok(()),
    }
}

async fn release_fresh_begin_batch_quota(
    quota: Arc<dyn BatchQuotaPort>,
    authorization: &humaux_domain::identity::AuthorizationScope,
    claim: BatchQuotaClaim,
) {
    if let BatchQuotaClaim::Fresh {
        reservation_id,
        request_id,
    } = claim
    {
        let _ = quota
            .release(authorization, reservation_id, request_id)
            .await;
    }
}

fn workspace(value: &Value) -> Result<Option<WorkspaceId>, ErrorCode> {
    let Some(value) = value.get("workspace_id") else {
        return Ok(None);
    };
    let value = value.as_str().ok_or(ErrorCode::InvalidInput)?;
    Ok(Some(WorkspaceId(
        Uuid::parse_str(value).map_err(|_| ErrorCode::InvalidInput)?,
    )))
}

fn handoff_workspace(value: &Value) -> Result<Option<WorkspaceId>, ErrorCode> {
    let Some(facet) = value.get("facet") else {
        return Ok(None);
    };
    workspace(facet)
}

fn decode_sha256(value: &str) -> Result<[u8; 32], ErrorCode> {
    hex::decode(value)
        .map_err(|_| ErrorCode::InvalidInput)?
        .try_into()
        .map_err(|_| ErrorCode::InvalidInput)
}

/// §25.3.1: a publication carries its exact source set, `(id, sha256)`, never ids alone — 0136
/// rejects a source whose bytes or visibility no longer match instead of dropping it.
fn publish_sources(
    value: &Value,
) -> Result<(Vec<ContinuityMemorySource>, Vec<ContinuityEvidenceSource>), ErrorCode> {
    let sources = value.get("sources").ok_or(ErrorCode::InvalidInput)?;
    let memory_items = sources
        .get("memories")
        .and_then(Value::as_array)
        .ok_or(ErrorCode::InvalidInput)?;
    let mut memories = Vec::with_capacity(memory_items.len());
    for item in memory_items {
        let memory_id = item
            .get("memory_id")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        let content_sha256 = item
            .get("content_sha256")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        memories.push(ContinuityMemorySource {
            memory_id: Uuid::parse_str(memory_id).map_err(|_| ErrorCode::InvalidInput)?,
            content_sha256: decode_sha256(content_sha256)?,
        });
    }
    let evidence_items = sources
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or(ErrorCode::InvalidInput)?;
    let mut evidence = Vec::with_capacity(evidence_items.len());
    for item in evidence_items {
        let evidence_id = item
            .get("evidence_id")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        let payload_sha256 = item
            .get("payload_sha256")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        evidence.push(ContinuityEvidenceSource {
            evidence_id: Uuid::parse_str(evidence_id).map_err(|_| ErrorCode::InvalidInput)?,
            payload_sha256: decode_sha256(payload_sha256)?,
        });
    }
    Ok((memories, evidence))
}

fn publish_removals(value: &Value) -> Result<Vec<String>, ErrorCode> {
    let Some(removals) = value.get("removals") else {
        return Ok(Vec::new());
    };
    removals
        .as_array()
        .ok_or(ErrorCode::InvalidInput)?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or(ErrorCode::InvalidInput)
        })
        .collect()
}

fn publish_output(outcome: &continuity::PublishOutcome) -> Value {
    match outcome {
        continuity::PublishOutcome::Published(published) => json!({
            "contract_version": "1",
            "project_id": published.project_id.0.to_string(),
            "facet_kind": published.facet_kind.as_str(),
            "facet_version_id": published.result.facet_version_id.0.to_string(),
            "facet_version": published.result.facet_version,
            "slot_version": published.result.slot_version,
            "body_sha256": hex::encode(published.result.body_sha256),
        }),
        continuity::PublishOutcome::Conflict {
            reason,
            current_slot_version,
        } => json!({
            "code": "CONFLICT",
            "reason": reason.code(),
            "reason_label": reason.label().unwrap_or("UNKNOWN"),
            "current_slot_version": current_slot_version,
        }),
    }
}

/// ADR-0067 D-G / D-J2: `memory.enumerate`'s note and history axes, typed at the edge. An unknown kind, a bound that is
/// not RFC 3339, a `note_id` that is not a uuid, or a `statuses` / `archive` value [`Lifecycle::for_enumerate`] refuses
/// (`revoked` / `expired` included, L-6) is `INVALID_INPUT`; `since >= until` is refused by the adapter, next to the
/// predicate it would describe.
fn note_enumeration_filter(value: &Value) -> Result<NoteEnumerationFilter, ErrorCode> {
    let note_kinds = value
        .get("note_kinds")
        .map(|kinds| -> Result<Vec<NoteKind>, ErrorCode> {
            kinds
                .as_array()
                .ok_or(ErrorCode::InvalidInput)?
                .iter()
                .map(|kind| {
                    kind.as_str()
                        .and_then(NoteKind::parse_wire)
                        .ok_or(ErrorCode::InvalidInput)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let bound = |name: &str| {
        value
            .get(name)
            .map(|at| {
                at.as_str()
                    .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok())
                    .ok_or(ErrorCode::InvalidInput)
            })
            .transpose()
    };
    let statuses = value
        .get("statuses")
        .map(|statuses| -> Result<Vec<&str>, ErrorCode> {
            statuses
                .as_array()
                .ok_or(ErrorCode::InvalidInput)?
                .iter()
                .map(|status| status.as_str().ok_or(ErrorCode::InvalidInput))
                .collect()
        })
        .transpose()?;
    let archive = value
        .get("archive")
        .map(|archive| archive.as_str().ok_or(ErrorCode::InvalidInput))
        .transpose()?;
    let note_id = value
        .get("note_id")
        .map(|id| {
            id.as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(ErrorCode::InvalidInput)
        })
        .transpose()?;
    Ok(NoteEnumerationFilter {
        note_kinds,
        occurred_since: bound("since")?,
        occurred_until: bound("until")?,
        note_id,
        lifecycle: Lifecycle::for_enumerate(statuses.as_deref(), archive)?,
    })
}

fn rfc3339(at: OffsetDateTime) -> Result<String, ErrorCode> {
    at.format(&Rfc3339).map_err(|_| ErrorCode::Internal)
}

struct PendingLookupPublication {
    claim: Option<LookupPublicationClaim>,
    value: Value,
    #[cfg(feature = "host-e2e-lookup")]
    witness: Option<Value>,
}

#[cfg(feature = "host-e2e-lookup")]
impl PendingLookupPublication {
    fn record_witness(
        &mut self,
        request: &AuthorizedRequest,
        claim: &LookupPublicationClaim,
        usage: LookupUsage,
    ) {
        if usage.items != 0 {
            self.witness = Some(json!({
                "request_id": request.request_id(),
                "task": claim.task.0,
                "task_run": claim.run.0,
                "fence": claim.fence.0,
                "authorization_epoch": request.authorization_epoch(),
                "project_version": claim.project_version,
                "binding_version": claim.binding_version,
                "server_token_bound": usage.tokens,
                "items": usage.items,
            }));
        }
    }
}

#[cfg(feature = "host-e2e-lookup")]
fn write_lookup_witness(request: Uuid, mut witness: Value, text: &str) -> Result<(), ErrorCode> {
    use sha2::{Digest, Sha256};
    use std::{fs::OpenOptions, io::Write};

    witness["result_sha256"] = json!(hex::encode(Sha256::digest(text.as_bytes())));
    witness["published_unix_ns"] = json!(OffsetDateTime::now_utc().unix_timestamp_nanos());
    let mut receipt = serde_json::to_vec(&witness).map_err(|_| ErrorCode::Internal)?;
    receipt.push(b'\n');
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("/lookup-witness/{request}.json"))
        .and_then(|mut file| file.write_all(&receipt))
        .map_err(|_| ErrorCode::DependencyUnavailable)
}

fn lookup_token_bound(bytes: &[u8], budget: &ExperienceLookupBudget) -> Option<u32> {
    let content = std::str::from_utf8(bytes).ok()?;
    let frame =
        json!({"role": "tool", "name": ToolName::ExperienceLookup.as_str(), "content": content});
    u32::try_from(serde_json::to_vec(&frame).ok()?.len())
        .ok()?
        .checked_add(budget.token_margin())
}

fn select_lookup_usage(
    budget: &ExperienceLookupBudget,
    items: &[Value],
    remaining: LookupUsage,
) -> Result<LookupUsage, ErrorCode> {
    let value =
        budget_experience_lookup(budget, items, remaining.items, remaining.tokens, |bytes| {
            lookup_token_bound(bytes, budget)
        })?;
    let count = value["items"].as_array().ok_or(ErrorCode::Internal)?.len();
    if count == 0 {
        return Ok(LookupUsage::default());
    }
    let bytes = serde_json::to_vec(&value).map_err(|_| ErrorCode::Internal)?;
    let tokens = lookup_token_bound(&bytes, budget).ok_or(ErrorCode::Internal)?;
    Ok(LookupUsage {
        items: count as u32,
        tokens,
    })
}

fn experience_lookup_item(reference: CrossBusinessReference) -> Result<Value, ErrorCode> {
    let recorded_at = reference
        .recorded_at
        .format(&Rfc3339)
        .map_err(|_| ErrorCode::Internal)?;
    let mut source = json!({"label": "其他项目·未核验"});
    if let Some(name) = reference.source_project {
        source["project_name"] = json!(name);
    }
    if let Some(name) = reference.source_business {
        source["business_name"] = json!(name);
    }
    Ok(json!({
        "excerpt": reference.excerpt,
        "recorded_at": recorded_at,
        "source": source,
        "verification": reference.verification,
        "prerequisites": "前提未知",
    }))
}

fn output(structured_content: Value) -> Result<ToolOutput, ErrorCode> {
    if !structured_content.is_object() {
        return Err(ErrorCode::Internal);
    }
    let text = serde_json::to_string(&structured_content).map_err(|_| ErrorCode::Internal)?;
    Ok(ToolOutput {
        text,
        structured_content,
        is_error: false,
    })
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../crates/adapters/tests/support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_source_parse_refuses_incompatible_context() {
        let mut value = json!({"content":"text", "idempotency_key":"source-parse", "source":{"kind":"AgentNote", "object_key":"key"}});
        assert!(
            RememberPutWire::from_raw(&value.to_string(), &value)
                .unwrap()
                .source
                .is_some()
        );
        for (field, context) in [
            ("project_id", json!(Uuid::nil())),
            (
                "task_run",
                json!({"task_run_id":Uuid::nil(), "fencing_token":1}),
            ),
        ] {
            value[field] = context;
            assert!(matches!(
                RememberPutWire::from_raw(&value.to_string(), &value),
                Err(ErrorCode::InvalidInput)
            ));
            value.as_object_mut().unwrap().remove(field);
        }
        value["source"] = json!({"object_key":"key"});
        assert!(matches!(
            RememberPutWire::from_raw(&value.to_string(), &value),
            Err(ErrorCode::InvalidInput)
        ));
        value.as_object_mut().unwrap().remove("source");
        assert!(
            RememberPutWire::from_raw(&value.to_string(), &value)
                .unwrap()
                .source
                .is_none()
        );
    }

    #[test]
    fn note_evidence_refs_are_refused_before_admission() {
        let mut value =
            json!({"content":"text", "note_kind":"note", "idempotency_key":"refs-parse"});
        assert!(NotePutWire::from_raw(&value.to_string(), &value).is_ok());
        value["evidence_refs"] = json!([]);
        assert!(NotePutWire::from_raw(&value.to_string(), &value).is_ok());
        let id = Uuid::nil();
        let cases = [json!([id]), json!([id, id]), json!(vec![id; 17])];
        let refused = cases
            .into_iter()
            .filter(|refs| {
                value["evidence_refs"] = refs.clone();
                matches!(
                    NotePutWire::from_raw(&value.to_string(), &value),
                    Err(ErrorCode::InvalidInput)
                )
            })
            .count();
        assert_eq!(refused, 3);
    }

    use std::{
        collections::BTreeMap,
        ffi::OsString,
        net::{Ipv6Addr, SocketAddr},
        os::unix::ffi::OsStringExt,
        str::FromStr,
        sync::Arc,
        time::Duration,
    };

    use humaux_adapters::postgres::RuntimeDbPool;
    use humaux_domain::{
        context::ContextBudget,
        dataclass::DataClass,
        identity::{BoundedSet, PrincipalId, VisibilityClass},
        ids::{TenantId, UserId, WorkspaceId},
    };
    use humaux_protocol::{
        edge::{Cidr, TrustedProxyConfig, compute_api_key_hash},
        mcp::{McpAdapter, McpHttpConfig},
        mcp_catalog::CanonicalCatalog,
    };
    use humaux_testkit::run_db_fixture;
    use postgres::{Client, GenericClient, NoTls};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use uuid::Uuid;

    use super::operation_receipt_fixture::{
        Fixture, Handle, SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes,
    };
    use crate::guard::{GuardRatePolicies, GuardSettings};

    #[test]
    fn g_m03_5_batch_retries_db_skip_across_windows() {
        use crate::auth::BatchTouch;
        use std::time::SystemTime;

        run_db_fixture::<Fixture, _>("M03-4 batch retries DB skip", |mut handle| {
            let mut seed = || {
                let prefix = format!("touch_{}", Uuid::now_v7().simple());
                let wire = format!("{prefix}.{}", "d".repeat(32));
                handle.seed_synthetic_service_credential(
                    SyntheticCredentialScopes::ContextRead,
                    &prefix,
                    &wire,
                    &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
                )
            };
            let (a, b) = (seed(), seed());
            let (a_id, b_id) = (PrincipalId(a.api_key_id), PrincipalId(b.api_key_id));
            // Both sends in join! enter the same batch before the single-threaded writer is polled.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let batch = rt.block_on(async {
                BatchTouch::new(
                    Arc::new(handle.fresh_runtime().await.unwrap()),
                    Duration::from_secs(60),
                    60,
                )
            });
            let t0 = SystemTime::now();
            let at = |seconds| t0 + Duration::from_secs(seconds);
            let stamp =
                |principal, seconds| rt.block_on(batch.stamp(principal, at(seconds))).unwrap();

            let a_initial = handle.credential_activity(&a);
            stamp(a_id, 0);
            let a_first = handle.credential_activity(&a);
            assert!(a_first.1);
            assert_ne!(a_first, a_initial, "A must write once in its first window");
            stamp(a_id, 59);
            assert_eq!(handle.credential_activity(&a), a_first);

            // Local t=60 is due, while A's fresh database stamp leaves the full DB window.
            handle.age_credential_activity(&a, 0);
            let (a_before_skip, b_initial) = (
                handle.credential_activity(&a),
                handle.credential_activity(&b),
            );
            let (a_attempt, b_attempt) = rt.block_on(async {
                tokio::join!(batch.stamp(a_id, at(60)), batch.stamp(b_id, at(60)))
            });
            a_attempt.unwrap();
            b_attempt.unwrap();
            assert_eq!(
                handle.credential_activity(&a),
                a_before_skip,
                "DB must skip A at local t=60"
            );
            assert_ne!(
                handle.credential_activity(&b),
                b_initial,
                "B must write in the mixed batch"
            );

            // At local t=63, A's persisted stamp is 61 seconds old. Making B eligible at the DB
            // isolates the local claim check: a successful B must still own its local window.
            handle.age_credential_activity(&a, 61);
            handle.age_credential_activity(&b, 61);
            let (a_before_retry, b_before_repeat) = (
                handle.credential_activity(&a),
                handle.credential_activity(&b),
            );
            stamp(a_id, 63);
            assert_ne!(
                handle.credential_activity(&a),
                a_before_retry,
                "A must write once DB time reaches its second window"
            );
            stamp(b_id, 63);
            assert_eq!(
                handle.credential_activity(&b),
                b_before_repeat,
                "A's miss must preserve B's successful local claim"
            );
            stamp(b_id, 120);
            assert_ne!(
                handle.credential_activity(&b),
                b_before_repeat,
                "B must write in its own second window"
            );
        });
    }

    const HOST: &str = "mcp.test";
    const ORIGIN: &str = "https://mcp.test";
    const BARRIER_RUN_ID: &str = "HUMAUX_CONTINUITY_W2_BARRIER_RUN_ID";
    const BARRIER_SIDE: &str = "HUMAUX_CONTINUITY_W2_BARRIER_SIDE";
    const SAME_KEY_SENTINEL: &str = "W2_EXPECTED_SAME_KEY_429:v1";
    const SAME_KEY_PANIC: &str = "W2_EXPECTED_SAME_KEY_429_PANIC:v1";

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum BarrierSide {
        A,
        B,
    }

    impl BarrierSide {
        fn as_str(self) -> &'static str {
            match self {
                Self::A => "A",
                Self::B => "B",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum BarrierConfig {
        Disabled,
        Enabled { run_id: Uuid, side: BarrierSide },
    }

    fn parse_barrier_config(
        run_id: Result<String, std::env::VarError>,
        side: Result<String, std::env::VarError>,
    ) -> Result<BarrierConfig, String> {
        match (run_id, side) {
            (Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => {
                Ok(BarrierConfig::Disabled)
            }
            (Ok(run_id), Ok(side)) => {
                let parsed = Uuid::parse_str(&run_id)
                    .map_err(|_| format!("{BARRIER_RUN_ID} must be a canonical UUID"))?;
                if parsed.hyphenated().to_string() != run_id {
                    return Err(format!("{BARRIER_RUN_ID} must be a canonical UUID"));
                }
                let side = match side.as_str() {
                    "A" => BarrierSide::A,
                    "B" => BarrierSide::B,
                    _ => return Err(format!("{BARRIER_SIDE} must be A or B")),
                };
                Ok(BarrierConfig::Enabled {
                    run_id: parsed,
                    side,
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(format!(
                "{BARRIER_RUN_ID} and {BARRIER_SIDE} must both be absent or both be valid: {error}"
            )),
        }
    }

    fn barrier_config() -> BarrierConfig {
        parse_barrier_config(std::env::var(BARRIER_RUN_ID), std::env::var(BARRIER_SIDE))
            .unwrap_or_else(|error| panic!("invalid W2 barrier configuration: {error}"))
    }

    use crate::limiter::RatePolicy;

    fn rate() -> RatePolicy {
        RatePolicy::new(10_000, 10_000).expect("nonbinding continuity fixture rate")
    }

    fn test_guard(runtime: Arc<RuntimeDbPool>) -> Arc<GatewayGuard> {
        Arc::new(
            crate::bootstrap::build_gateway_guard(
                runtime,
                GuardSettings {
                    credential_pepper: SYNTHETIC_CREDENTIAL_PEPPER.to_vec(),
                    credential_pepper_previous: None,
                    trusted_proxies: TrustedProxyConfig {
                        trusted_proxy_cidrs: vec![Cidr::from_str("127.0.0.1/32").unwrap()],
                        max_forwarded_hops: 1,
                    },
                    global_denylist: vec![],
                    global_emergency_allowlist: vec![],
                    tenant_network: BTreeMap::new(),
                    rate_max_subjects: [50_000; 5],
                    rates: GuardRatePolicies {
                        preauth_ip: rate(),
                        credential: rate(),
                        user: rate(),
                        tenant: rate(),
                        operation: rate(),
                        lock_timeout: Duration::from_secs(2),
                        preauth_ipv6_prefix_bits: 64,
                    },
                    reservation_ttl: Duration::from_secs(30),
                    handler_timeout: Duration::from_secs(5),
                    finalize_timeout: Duration::from_secs(2),
                    replay_ttl: Duration::from_secs(60),
                },
            )
            .expect("explicit guard settings"),
        )
    }

    fn test_application(
        handle: &Handle,
        runtime: RuntimeDbPool,
        scope: humaux_domain::identity::AuthorizationScope,
    ) -> GatewayMcpApplication {
        let policy = RememberPolicy::new(
            crate::remember::ProcessFamily::new("workspace", "knowledge", "ingest", "v1").unwrap(),
            handle.reasoning_domain_id,
            Duration::from_secs(60),
            DataClass::Internal,
            VisibilityClass::WorkspaceShared,
        )
        .unwrap();
        let bootstrap = ContextBootstrap::new(
            ContextBudget::new(2_048, 1_024).unwrap(),
            humaux_contracts::retrieval_config::resolve_registered_retrieval_profile(
                &Default::default(),
            )
            .unwrap(),
            &policy,
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        let runtime = Arc::new(runtime);
        GatewayMcpApplication::new(
            CanonicalCatalog::load().unwrap(),
            test_guard(Arc::clone(&runtime)),
            runtime,
            policy,
            RememberEventKind::UserMessage,
            bootstrap,
        )
        .with_continuity_list_merge_attempts(
            humaux_contracts::config_registry::continuity_list_merge_attempts(None)
                .expect("registered continuity default"),
        )
        .with_trusted_continuity_scope(scope)
    }

    fn set_context(
        client: &mut impl GenericClient,
        tenant: Uuid,
        workspace: Uuid,
        principal: Uuid,
        user: Uuid,
    ) {
        client
            .query_one(
                "SELECT set_config('humaux.tenant_id',$1,true),\
                        set_config('humaux.workspace_id',$2,true),\
                        set_config('humaux.principal_id',$3,true),\
                        set_config('humaux.user_id',$4,true)",
                &[
                    &tenant.to_string(),
                    &workspace.to_string(),
                    &principal.to_string(),
                    &user.to_string(),
                ],
            )
            .unwrap();
    }

    fn register_for(client: &mut Client, handle: &Handle, project: Uuid, title: &str) {
        client.batch_execute("BEGIN").unwrap();
        set_context(
            client,
            handle.tenant_id,
            handle.workspace_id,
            handle.principal_id,
            handle.user_id,
        );
        client
            .query_one(
                "SELECT private.register_continuity_project($1,$2,$3,$4,$5,$6)",
                &[
                    &handle.tenant_id,
                    &handle.workspace_id,
                    &project,
                    &handle.principal_id,
                    &Some(handle.user_id),
                    &title,
                ],
            )
            .unwrap();
        client.batch_execute("COMMIT").unwrap();
    }

    fn publish_goal(client: &mut Client, handle: &mut Handle, project: Uuid, memory: Uuid) {
        let memory_hash: Vec<u8> = handle
            .admin
            .query_one(
                "SELECT sha256(convert_to(content::text,'UTF8'))\
                 FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$2",
                &[&handle.tenant_id, &memory],
            )
            .unwrap()
            .get(0);
        client.batch_execute("BEGIN").unwrap();
        set_context(
            client,
            handle.tenant_id,
            handle.workspace_id,
            handle.principal_id,
            handle.user_id,
        );
        client
            .query_one(
                "SELECT facet_version_id FROM private.publish_continuity_facet(\
                   $1,$2,$3,$4,$5,'GOAL',0,'CURRENT',$6,$7,$8,$9,$10)",
                &[
                    &handle.tenant_id,
                    &handle.workspace_id,
                    &project,
                    &handle.principal_id,
                    &Some(handle.user_id),
                    &json!({"goal":"native continuity"}),
                    &vec![memory],
                    &vec![memory_hash],
                    &Vec::<Uuid>::new(),
                    &Vec::<Vec<u8>>::new(),
                ],
            )
            .unwrap();
        client.batch_execute("COMMIT").unwrap();
    }

    async fn start(
        application: GatewayMcpApplication,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let catalog = CanonicalCatalog::load().unwrap().trusted_catalog().unwrap();
        let adapter = McpAdapter::new(
            Arc::new(application),
            catalog,
            McpHttpConfig::new(vec![HOST.into()], vec![ORIGIN.into()], 64 * 1024).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                adapter
                    .router()
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (address, server)
    }

    async fn stop_server(server: tokio::task::JoinHandle<()>) {
        server.abort();
        match server.await {
            Ok(()) => eprintln!(
                "continuity_server_join pid={} result=clean",
                std::process::id()
            ),
            Err(error) if error.is_cancelled() => eprintln!(
                "continuity_server_join pid={} result=cancelled",
                std::process::id()
            ),
            Err(error) => panic!("continuity test server failed: {error}"),
        }
    }

    async fn request_and_stop(
        address: SocketAddr,
        bearer: &str,
        project: Uuid,
        logical_request: &'static str,
        forwarded: Option<Ipv6Addr>,
        server: tokio::task::JoinHandle<()>,
    ) -> Value {
        let bearer = bearer.to_owned();
        let request = tokio::spawn(async move {
            request(address, &bearer, project, logical_request, forwarded).await
        });
        let result = request.await;
        stop_server(server).await;
        match result {
            Ok(value) => value,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => panic!("continuity request task failed: {error}"),
        }
    }

    fn barrier_sql(statement: &'static str) -> String {
        match statement {
            "ready" => "INSERT INTO control.w2_test_request_intervals(run_uuid,side,ready_at)\nVALUES($1,$2,clock_timestamp())".to_owned(),
            "start" => "UPDATE control.w2_test_request_intervals\nSET request_start_at=clock_timestamp()\nWHERE run_uuid=$1 AND side=$2 AND request_start_at IS NULL".to_owned(),
            "end" => "UPDATE control.w2_test_request_intervals\nSET request_end_at=clock_timestamp()\nWHERE run_uuid=$1 AND side=$2 AND request_start_at IS NOT NULL\n  AND request_end_at IS NULL".to_owned(),
            "both_ready" => "SELECT count(*) FROM control.w2_test_request_intervals\nWHERE run_uuid=$1 AND side IN ('A','B') AND ready_at IS NOT NULL".to_owned(),
            "both_end" => "SELECT count(*) FROM control.w2_test_request_intervals\nWHERE run_uuid=$1 AND side IN ('A','B') AND request_end_at IS NOT NULL".to_owned(),
            _ => unreachable!("fixed W2 barrier statement"),
        }
    }

    async fn barrier_statement(dsn: String, config: BarrierConfig, statement: &'static str) {
        let BarrierConfig::Enabled { run_id, side } = config else {
            return;
        };
        tokio::task::spawn_blocking(move || {
            // dep: PostgreSQL(role_gateway) — test fixture pool for a §33.10 dispatch-table integration test
            let mut client = Client::connect(&dsn, NoTls)
                .unwrap_or_else(|error| panic!("W2 barrier connect failed: {error}"));
            let side = side.as_str();
            match statement {
                "ready" => assert_eq!(
                    client
                        .execute(&barrier_sql(statement), &[&run_id, &side])
                        .unwrap(),
                    1,
                    "W2 barrier ready must insert exactly one row"
                ),
                "start" => assert_eq!(
                    client
                        .execute(&barrier_sql(statement), &[&run_id, &side])
                        .unwrap(),
                    1,
                    "W2 barrier start must update exactly one row"
                ),
                "end" => assert_eq!(
                    client
                        .execute(&barrier_sql(statement), &[&run_id, &side])
                        .unwrap(),
                    1,
                    "W2 barrier end must update exactly one row"
                ),
                "both_ready" | "both_end" => loop {
                    let sql = barrier_sql(statement);
                    let count: i64 = client.query_one(&sql, &[&run_id]).unwrap().get(0);
                    if count == 2 {
                        break;
                    }
                    if count > 2 {
                        panic!("W2 barrier {statement} observed unexpected row count {count}");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                },
                _ => unreachable!("fixed W2 barrier statement"),
            }
        })
        .await
        .unwrap_or_else(|error| panic!("W2 barrier worker failed: {error}"));
    }

    async fn barrier_request_and_stop(
        dsn: &str,
        config: BarrierConfig,
        address: SocketAddr,
        bearer: &str,
        project: Uuid,
        forwarded: Option<Ipv6Addr>,
        server: tokio::task::JoinHandle<()>,
    ) -> Value {
        barrier_statement(dsn.to_owned(), config, "ready").await;
        barrier_statement(dsn.to_owned(), config, "both_ready").await;
        barrier_statement(dsn.to_owned(), config, "start").await;
        let bearer = bearer.to_owned();
        let result =
            tokio::spawn(
                async move { request(address, &bearer, project, "A_then_B", forwarded).await },
            )
            .await;
        match result {
            Ok(value) => {
                barrier_statement(dsn.to_owned(), config, "end").await;
                stop_server(server).await;
                barrier_statement(dsn.to_owned(), config, "both_end").await;
                value
            }
            Err(error) if error.is_panic() => {
                stop_server(server).await;
                std::panic::resume_unwind(error.into_panic());
            }
            Err(error) => {
                stop_server(server).await;
                panic!("continuity request task failed: {error}");
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn request(
        address: SocketAddr,
        bearer: &str,
        project: Uuid,
        logical_request: &str,
        forwarded: Option<Ipv6Addr>,
    ) -> Value {
        let body = json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{
                "name":"continuity",
                "arguments":{"action":"get","project_id":project},
                "_meta":{
                    "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientInfo":{"name":"continuity-w2","version":"1"},
                    "io.modelcontextprotocol/clientCapabilities":{}
                }
            }
        })
        .to_string();
        let headers = [
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "continuity"),
            ("Authorization", bearer),
        ];
        // dep: HTTP(gateway) — test helper dials the gateway's own HTTP listener to exercise the wire contract
        let mut stream = TcpStream::connect(address).await.unwrap();
        let mut wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            wire.push_str(name);
            wire.push_str(": ");
            wire.push_str(value);
            wire.push_str("\r\n");
        }
        if let Some(forwarded) = forwarded {
            wire.push_str("Forwarded: ");
            wire.push_str(&forwarded.to_string());
            wire.push_str("\r\n");
        }
        wire.push_str("\r\n");
        wire.push_str(&body);
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response_bytes = response.len();
        let response = String::from_utf8(response).unwrap();
        let (head, encoded_body) = response.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap_or("<missing>");
        let mut content_length = None;
        let mut transfer_encoding = None;
        let mut content_type = None;
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| {
                let name = name.trim();
                let value = value.trim();
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => content_length = Some(value),
                    "transfer-encoding" => transfer_encoding = Some(value),
                    "content-type" => content_type = Some(value),
                    _ => {}
                }
                let value = if matches!(
                    name.to_ascii_lowercase().as_str(),
                    "authorization" | "cookie" | "set-cookie" | "x-api-key"
                ) {
                    "<redacted>"
                } else {
                    value
                };
                format!("{name}={value}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        let encoded_body_bytes = encoded_body.len();
        let diagnostic = || {
            format!(
                "pid={} logical_request={logical_request} status_line={status_line:?} \
                 headers=[{headers}] response_bytes={response_bytes} \
                 encoded_body_bytes={encoded_body_bytes} content_length={content_length:?} \
                 transfer_encoding={transfer_encoding:?} content_type={content_type:?} \
                 body_prefix={:?}",
                std::process::id(),
                encoded_body
                    .as_bytes()
                    .get(..encoded_body_bytes.min(256))
                    .unwrap_or_default()
                    .escape_ascii()
                    .to_string(),
            )
        };
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("continuity HTTP response missing status: {}", diagnostic()));
        assert!(
            transfer_encoding.is_none(),
            "continuity HTTP response unsupported transfer encoding: {}",
            diagnostic()
        );
        if let Some(content_length) = content_length {
            let content_length = content_length.parse::<usize>().unwrap_or_else(|_| {
                panic!(
                    "continuity HTTP response invalid Content-Length: {}",
                    diagnostic()
                )
            });
            assert_eq!(
                encoded_body_bytes,
                content_length,
                "continuity HTTP response Content-Length mismatch: {}",
                diagnostic()
            );
        }
        let body = if encoded_body.starts_with("event:") {
            encoded_body
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap()
        } else {
            encoded_body
        };
        let value: Value = serde_json::from_str(body).unwrap_or_else(|error| {
            panic!(
                "continuity HTTP response parse failure: {} error={error}",
                diagnostic(),
            );
        });
        if status == 429 && direct_preauth_same_key() {
            assert_eq!(
                value["result"]["isError"],
                true,
                "strict same-key 429 must be an MCP error: {}",
                diagnostic()
            );
            assert_eq!(
                value["result"]["structuredContent"]["code"],
                "RATE_LIMITED",
                "strict same-key 429 must be RATE_LIMITED: {}",
                diagnostic()
            );
            eprintln!("{SAME_KEY_SENTINEL}");
            panic!("{SAME_KEY_PANIC}");
        }
        assert_eq!(
            status,
            200,
            "continuity HTTP response unexpected status: {}",
            diagnostic()
        );
        value
    }

    fn direct_preauth_same_key() -> bool {
        match std::env::var("HUMAUX_CONTINUITY_DIRECT_PREAUTH_SAME_KEY") {
            Err(std::env::VarError::NotPresent) => false,
            Ok(value) if value == "1" => true,
            _ => panic!("HUMAUX_CONTINUITY_DIRECT_PREAUTH_SAME_KEY must be unset or 1"),
        }
    }

    fn fixture_forwarded(tenant_id: Uuid) -> Option<Ipv6Addr> {
        (!direct_preauth_same_key()).then(|| {
            Ipv6Addr::from((0x2001_0db8_u128 << 96) | (tenant_id.as_u128() & ((1_u128 << 96) - 1)))
        })
    }

    #[test]
    fn w2_barrier_config_is_pure_and_fail_closed() {
        let run_id = Uuid::now_v7();
        assert_eq!(
            parse_barrier_config(
                Err(std::env::VarError::NotPresent),
                Err(std::env::VarError::NotPresent)
            ),
            Ok(BarrierConfig::Disabled)
        );
        assert_eq!(
            parse_barrier_config(Ok(run_id.to_string()), Ok("A".to_owned())),
            Ok(BarrierConfig::Enabled {
                run_id,
                side: BarrierSide::A,
            })
        );
        for (run_id, side) in [
            (Ok(run_id.to_string()), Err(std::env::VarError::NotPresent)),
            (Err(std::env::VarError::NotPresent), Ok("B".to_owned())),
            (Ok("not-a-uuid".to_owned()), Ok("A".to_owned())),
            (Ok(run_id.to_string().to_uppercase()), Ok("A".to_owned())),
            (Ok(run_id.to_string()), Ok("C".to_owned())),
            (
                Err(std::env::VarError::NotUnicode(OsString::from_vec(vec![
                    0xff,
                ]))),
                Ok("A".to_owned()),
            ),
        ] {
            assert!(parse_barrier_config(run_id, side).is_err());
        }
    }

    #[test]
    fn w2_barrier_sql_is_whitespace_separated_and_parameterized() {
        let cases = [
            (
                "ready",
                "INSERT INTO control.w2_test_request_intervals(run_uuid,side,ready_at)",
                &["$1", "$2"][..],
            ),
            (
                "start",
                "UPDATE control.w2_test_request_intervals",
                &["$1", "$2"][..],
            ),
            (
                "end",
                "UPDATE control.w2_test_request_intervals",
                &["$1", "$2"][..],
            ),
            (
                "both_ready",
                "SELECT count(*) FROM control.w2_test_request_intervals",
                &["$1"][..],
            ),
            (
                "both_end",
                "SELECT count(*) FROM control.w2_test_request_intervals",
                &["$1"][..],
            ),
        ];
        for (statement, prefix, placeholders) in cases {
            let sql = barrier_sql(statement);
            assert!(!sql.as_bytes().contains(&b'\\'), "{statement}: {sql:?}");
            assert!(sql.starts_with(prefix), "{statement}: {sql}");
            for placeholder in placeholders {
                assert!(sql.contains(placeholder), "{statement}: {sql}");
            }
            assert!(sql.contains("\n"), "{statement}: {sql}");
        }
        assert!(barrier_sql("ready").contains("VALUES($1,$2,clock_timestamp())"));
        assert!(barrier_sql("start").contains("SET request_start_at=clock_timestamp()"));
        assert!(barrier_sql("end").contains("SET request_end_at=clock_timestamp()"));
        assert!(barrier_sql("both_ready").contains("ready_at IS NOT NULL"));
        assert!(barrier_sql("both_end").contains("request_end_at IS NOT NULL"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn trusted_multi_workspace_omission_resolves_exact_project_parent_not_first() {
        run_db_fixture::<Fixture, _>(
            "trusted_multi_workspace_omission_resolves_exact_project_parent_not_first",
            |mut handle| {
                let prefix = format!("ct{}", Uuid::now_v7().simple());
                let wire = format!("{prefix}.{}", "d".repeat(32));
                let credential = handle.seed_synthetic_service_credential_and_window(
                    SyntheticCredentialScopes::RememberWriteAndContextRead,
                    &prefix,
                    &wire,
                    &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
                    20,
                );
                let source = handle.seed_workspace_visible_context_record();
                let project = Uuid::now_v7();
                let parent_b = handle.workspace_id;
                assert_ne!(parent_b, Uuid::nil(), "fixture parent B must be non-nil");
                let workspace_a =
                    handle.seed_workspace_with_id(Uuid::from_u128(parent_b.as_u128() - 1));
                let scope_a_then_b = humaux_domain::identity::AuthorizationScope::new(
                    TenantId(handle.tenant_id),
                    PrincipalId(handle.principal_id),
                    Some(UserId(handle.user_id)),
                    BoundedSet::new([WorkspaceId(workspace_a), WorkspaceId(parent_b)]).unwrap(),
                );
                let scope_b_then_a = humaux_domain::identity::AuthorizationScope::new(
                    TenantId(handle.tenant_id),
                    PrincipalId(handle.principal_id),
                    Some(UserId(handle.user_id)),
                    BoundedSet::new([WorkspaceId(parent_b), WorkspaceId(workspace_a)]).unwrap(),
                );
                assert!(
                    workspace_a < parent_b,
                    "A must sort before B for the mutation control"
                );
                assert_eq!(
                    scope_a_then_b
                        .allowed_workspace_ids()
                        .iter()
                        .next()
                        .copied(),
                    Some(WorkspaceId(workspace_a)),
                    "the first allowed workspace is deliberately the wrong parent A"
                );
                let mut gateway = handle.gateway_client().unwrap();
                register_for(&mut gateway, &handle, project, "parent-b");
                publish_goal(&mut gateway, &mut handle, project, source.memory_id);
                let dsn = handle.gateway_dsn_for_process().to_owned();
                let forwarded = fixture_forwarded(handle.tenant_id);
                let barrier = barrier_config();
                let runtime_handle = handle.rt.handle().clone();
                let first_only = runtime_handle.block_on(async {
                    // dep: PostgreSQL(role_gateway) — test fixture pool for a dispatch-table integration test
                    let runtime = RuntimeDbPool::connect(&dsn).await.unwrap();
                    let scope = humaux_domain::identity::AuthorizationScope::new(
                        TenantId(handle.tenant_id),
                        PrincipalId(handle.principal_id),
                        Some(UserId(handle.user_id)),
                        BoundedSet::new([WorkspaceId(workspace_a)]).unwrap(),
                    );
                    let (address, server) = start(test_application(&handle, runtime, scope)).await;
                    request_and_stop(
                        address,
                        &credential.bearer,
                        project,
                        "first_only",
                        forwarded,
                        server,
                    )
                    .await
                });
                assert_eq!(
                    first_only["result"]["structuredContent"]["code"], "NOT_FOUND",
                    "a first-only A authorization cannot read the B parent"
                );
                let first = runtime_handle.block_on(async {
                    // dep: PostgreSQL(role_gateway) — test fixture pool for a dispatch-table integration test
                    let runtime = RuntimeDbPool::connect(&dsn).await.unwrap();
                    let (address, server) =
                        start(test_application(&handle, runtime, scope_a_then_b)).await;
                    match barrier {
                        BarrierConfig::Disabled => {
                            request_and_stop(
                                address,
                                &credential.bearer,
                                project,
                                "A_then_B",
                                forwarded,
                                server,
                            )
                            .await
                        }
                        BarrierConfig::Enabled { .. } => {
                            barrier_request_and_stop(
                                &dsn,
                                barrier,
                                address,
                                &credential.bearer,
                                project,
                                forwarded,
                                server,
                            )
                            .await
                        }
                    }
                });
                let second = runtime_handle.block_on(async {
                    // dep: PostgreSQL(role_gateway) — test fixture pool for a dispatch-table integration test
                    let runtime = RuntimeDbPool::connect(&dsn).await.unwrap();
                    let (address, server) =
                        start(test_application(&handle, runtime, scope_b_then_a)).await;
                    request_and_stop(
                        address,
                        &credential.bearer,
                        project,
                        "B_then_A",
                        forwarded,
                        server,
                    )
                    .await
                });
                for value in [&first, &second] {
                    assert_ne!(value["result"]["isError"], true, "{value}");
                    assert_eq!(
                        value["result"]["structuredContent"]["project_id"],
                        project.to_string()
                    );
                    assert_eq!(
                        value["result"]["structuredContent"]["facets"]
                            .as_array()
                            .unwrap()
                            .len(),
                        17
                    );
                }
                assert_eq!(
                    first["result"]["structuredContent"]["project_id"],
                    second["result"]["structuredContent"]["project_id"]
                );
                assert_eq!(
                    first["result"]["structuredContent"]["facets"],
                    second["result"]["structuredContent"]["facets"],
                    "scope insertion order must not affect the B parent result"
                );
                assert_eq!(
                    first["result"]["structuredContent"]["coverage"],
                    second["result"]["structuredContent"]["coverage"]
                );
            },
        );
    }

    #[test]
    fn remember_preserves_content_bytes_and_rejects_mismatched_decoding() {
        let raw = r#"{"operation":"put","content":"kept\u0020raw","idempotency_key":"one"}"#;
        let decoded: Value = serde_json::from_str(raw).unwrap();
        assert!(
            CanonicalCatalog::load()
                .unwrap()
                .validate(ToolName::Remember, &decoded)
                .is_ok()
        );
        let prepared = RememberPutWire::from_raw(raw, &decoded).unwrap();
        assert_eq!(prepared.content.raw_json(), br#""kept\u0020raw""#);
        let mut unrelated = decoded;
        unrelated["content"] = json!("changed");
        assert!(matches!(
            RememberPutWire::from_raw(raw, &unrelated),
            Err(ErrorCode::InvalidInput)
        ));
    }

    #[test]
    fn launch_route_covers_all_26_operations_without_gaps_or_exclusions() {
        use std::collections::BTreeSet;

        let launch_catalog = LaunchCatalog::load().unwrap();
        let catalog_keys: Vec<&str> = launch_catalog.operations().map(|op| op.key).collect();
        assert_eq!(catalog_keys.len(), 26);
        assert_eq!(LAUNCH_SUPPORTED_OPERATION_KEYS.len(), 26);
        let unique_supported: BTreeSet<&str> =
            LAUNCH_SUPPORTED_OPERATION_KEYS.into_iter().collect();
        let unique_catalog: BTreeSet<&str> = catalog_keys.iter().copied().collect();
        assert_eq!(unique_supported.len(), 26);
        assert_eq!(unique_supported, unique_catalog);

        let mut carried_forward_count = 0usize;
        let mut launch_specific_count = 0usize;
        for op in launch_catalog.operations() {
            let route = launch_route(op.tool, op.action).unwrap_or_else(|error| {
                panic!("missing launch route for {}: {error}", op.key);
            });
            match route {
                LaunchRoute::CarriedForward(v2_tool, v2_key) => {
                    carried_forward_count += 1;
                    assert_eq!(op.v2_operation_key, Some(v2_key), "{}", op.key);
                    assert!(
                        SUPPORTED_OPERATION_KEYS.contains(&v2_key),
                        "carried-forward key `{v2_key}` must stay wired in v2"
                    );
                    assert!(
                        v2_key.starts_with(&format!("{}.", v2_tool.as_str())),
                        "tool/key mismatch: {v2_tool:?} vs {v2_key}"
                    );
                }
                LaunchRoute::ArtifactStatus => {
                    launch_specific_count += 1;
                    assert_eq!(op.key, "artifact.status");
                }
                LaunchRoute::CoordinateHandoff => {
                    launch_specific_count += 1;
                    assert_eq!(op.key, "coordinate.handoff");
                }
                LaunchRoute::CoordinateRecordAcceptance => {
                    launch_specific_count += 1;
                    assert_eq!(op.key, "coordinate.record_acceptance");
                }
            }
        }
        assert_eq!(carried_forward_count, 23);
        assert_eq!(launch_specific_count, 3);

        // Locked v2 default surface remains 100% unchanged.
        assert_eq!(SUPPORTED_OPERATION_KEYS.len(), 36);
        for launch_only in [
            "artifact.status",
            "coordinate.handoff",
            "coordinate.record_acceptance",
        ] {
            assert!(
                !SUPPORTED_OPERATION_KEYS.contains(&launch_only),
                "v2 surface must not expose `{launch_only}`"
            );
        }

        // Excluded v2-only / deferred operations must never map.
        for (tool, action) in [
            (LaunchToolName::Coordinate, "lock_acquire"),
            (LaunchToolName::Coordinate, "lock_release"),
            (LaunchToolName::Coordinate, "canvas_get"),
            (LaunchToolName::Coordinate, "canvas_update"),
            (LaunchToolName::Artifact, "list"),
            (LaunchToolName::Memory, "pin"),
            (LaunchToolName::Memory, "note_put"),
            (LaunchToolName::MemoryManage, "archive"),
        ] {
            assert_eq!(
                launch_route(tool, action),
                Err(ErrorCode::InvalidInput),
                "{}.{}",
                tool.as_str(),
                action
            );
        }
        assert!(LaunchToolName::parse("code").is_none());
        assert!(LaunchToolName::parse("coordinate_board").is_none());
    }

    #[test]
    fn launch_catalog_preserves_scope_meter_and_confirmation_parity() {
        use humaux_protocol::mcp_catalog::MeterKind;

        let launch_catalog = LaunchCatalog::load().unwrap();
        let frozen: Value = serde_json::from_str(include_str!(
            "../../../tests/clients/reference/launch_ops.json"
        ))
        .unwrap();
        let frozen_ops = frozen["launch"].as_object().unwrap();
        assert_eq!(frozen_ops.len(), 26);

        let meter_label = |kind: MeterKind| match kind {
            MeterKind::Ordinary => "ordinary1",
            MeterKind::Zero => "zeroControl",
            MeterKind::BatchReservation => "batchReservation",
            MeterKind::BatchConsumption => "batchConsumption",
        };
        for op in launch_catalog.operations() {
            let entry = &frozen_ops[op.key];
            assert_eq!(
                op.required_scope,
                entry["scope"].as_str().unwrap(),
                "{}",
                op.key
            );
            assert_eq!(
                meter_label(op.meter_kind),
                entry["meter"]["meter_kind"].as_str().unwrap(),
                "{}",
                op.key
            );
            assert_eq!(
                op.feature_key,
                entry["meter"]["feature_key"].as_str().unwrap(),
                "{}",
                op.key
            );
            assert_eq!(
                op.confirmation,
                entry["confirmation"].as_str(),
                "{}",
                op.key
            );
            assert_eq!(op.v2_operation_key, entry["v2"].as_str(), "{}", op.key);
        }

        let by_key = |key: &str| {
            launch_catalog
                .operations()
                .find(|op| op.key == key)
                .unwrap_or_else(|| panic!("missing launch op {key}"))
        };
        assert_eq!(
            by_key("coordinate.task_heartbeat").meter_kind,
            MeterKind::Zero
        );
        assert_eq!(
            by_key("ingest_status.batch_status").meter_kind,
            MeterKind::Zero
        );
        assert_eq!(
            by_key("remember.begin_batch").meter_kind,
            MeterKind::BatchReservation
        );
        assert_eq!(
            by_key("remember.put_batch").meter_kind,
            MeterKind::BatchConsumption
        );
        assert_eq!(
            by_key("memory_manage.correct").confirmation,
            Some("memory.correct")
        );
        assert_eq!(
            by_key("memory_manage.supersede").confirmation,
            Some("memory.supersede")
        );
        assert_eq!(
            by_key("memory_forget.forget").confirmation,
            Some("memory.forget")
        );
    }

    #[test]
    fn launch_validation_rejects_excluded_ops_bad_locators_and_spoofed_acceptance() {
        use humaux_protocol::mcp_profile::validate_launch;

        let launch_catalog = LaunchCatalog::load().unwrap();
        let id = "018f0000-0000-7000-8000-000000000001";
        let id_b = "018f0000-0000-7000-8000-000000000002";
        let id_c = "018f0000-0000-7000-8000-000000000003";
        let id_d = "018f0000-0000-7000-8000-000000000004";
        let reject = |tool: LaunchToolName, args: Value| {
            let err = validate_launch(tool, &args)
                .map_err(|error| error.code())
                .and_then(|validated| launch_catalog.validate(tool, &validated.args).map(|_| ()));
            assert_eq!(err, Err(ErrorCode::InvalidInput), "{tool:?} {args}");
        };
        reject(
            LaunchToolName::Coordinate,
            json!({"action": "lock_release", "task_id": id}),
        );
        reject(
            LaunchToolName::Coordinate,
            json!({"action": "canvas_get", "project_id": id}),
        );
        reject(
            LaunchToolName::Artifact,
            json!({"action": "status", "artifact_id": id}),
        );
        reject(
            LaunchToolName::Artifact,
            json!({"action": "status", "session_id": id, "artifact_id": id}),
        );
        reject(LaunchToolName::Artifact, json!({"action": "list"}));
        let acceptance = json!({
            "action": "record_acceptance",
            "task_id": id,
            "candidate_id": id_b,
            "task_run_id": id_c,
            "gate_kind": "STRUCTURE",
            "evidence_id": id_d,
            "receipt_head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "receipt_environment": "ci",
            "receipt_attempt": 1,
            "criterion_id": "structure.schema",
            "criterion_version": "1"
        });
        let mut waived = acceptance.clone();
        waived["result"] = json!("WAIVED");
        reject(LaunchToolName::Coordinate, waived);
        let mut spoofed_verifier = acceptance.clone();
        spoofed_verifier["verifier"] = json!("CI");
        reject(LaunchToolName::Coordinate, spoofed_verifier);
        let mut spoofed_kind = acceptance;
        spoofed_kind["verifier_kind"] = json!("USER");
        reject(LaunchToolName::Coordinate, spoofed_kind);
    }
}
