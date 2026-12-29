//! `application::remember` — Remember intake and whole-write application port (§34 / §58; ADR-0130 D2/D7a).
//! Depends-on: crates=[async-trait, humaux-domain, serde_json, time, tokio, uuid]; services=[];
//!   env=[]; modules=[application::lifecycle_execution, domain::affect, domain::audit, domain::authority, domain::continuity, domain::coordination, domain::error, domain::evidence, domain::identity, domain::ids, domain::note, domain::source, domain::subject]
//! Called-by: [adapters::consolidation_reasoner, adapters::contribution_reasoner, adapters::distill_reasoner, adapters::ingest_ticket_repo, adapters::operation_receipt, adapters::quota_repo, adapters::remember, application::affect, application::lifecycle_execution, gateway::bootstrap, gateway::guard, gateway::mcp_application, gateway::memory, gateway::remember, tests]
//! Invariants: [one port call owns the complete PG transaction; no transaction handles cross this boundary;
//!   BeginBatchService holds only BatchIssuerPort; RememberStore holds no BatchIssuerPort; batch_status is read-only;
//!   PutBatchPort writes on the runtime pool and never holds BatchIssuerPort]
//! Spec: §8.5.1; §34.0.1; §34.2; §58; §60

use crate::lifecycle_execution::LifecycleConfirmation;
use humaux_domain::{
    affect::{
        AffectAnnotation, AffectFilter, AffectKind, AffectTargetScope, AffectTargetScopeKind,
        BasisPointRange, BasisPoints, EmotionLabel, MoodHalfLife, MoodPoint,
    },
    audit::AuditEvent,
    authority::AuthorityClass,
    continuity::ProjectId,
    coordination::{FencingToken, TaskRunId},
    error::{ConflictReason, ErrorCode},
    evidence::{EvidenceOriginClass, EvidencePayloadSha256},
    identity::AuthorizationScope,
    ids::WorkspaceId,
    note::{NoteBody, NoteKind},
    source::SourceIdentity,
    subject::{SubjectDeclaration, SubjectId, SubjectKey, SubjectKeyKind},
};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// Wire-side parse of the optional `subject_ids` / `subject_keys` arguments shared by
/// `remember.put`, `memory.note_put`, `memory.confirm` and `memory.correct` (contracts/mcp/*.schema.json). Absent
/// ⇒ an empty declaration; a malformed id, unknown key kind, blank value, duplicate or over-long
/// list ⇒ `INVALID_INPUT`.
pub fn parse_subject_declaration(value: &Value) -> Result<SubjectDeclaration, ErrorCode> {
    let ids = match value.get("subject_ids") {
        None => Vec::new(),
        Some(list) => list
            .as_array()
            .ok_or(ErrorCode::InvalidInput)?
            .iter()
            .map(|id| SubjectId::parse(id.as_str().ok_or(ErrorCode::InvalidInput)?))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let keys = match value.get("subject_keys") {
        None => Vec::new(),
        Some(list) => list
            .as_array()
            .ok_or(ErrorCode::InvalidInput)?
            .iter()
            .map(|key| {
                let kind = key
                    .get("kind")
                    .and_then(Value::as_str)
                    .and_then(SubjectKeyKind::parse)
                    .ok_or(ErrorCode::InvalidInput)?;
                let value = key
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::InvalidInput)?;
                SubjectKey::new(kind, value)
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    SubjectDeclaration::new(ids, keys)
}

/// One annotation to append (`memory.annotate_affect.affects[]` / `memory.correct.affects[]`).
/// `target_subject_key` is an exact trusted key resolved under RLS (rule 2); the annotation's own
/// `target_subject` is an explicit id (rule 1). At most one of the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectInput {
    /// Trusted annotation (§34).
    pub annotation: AffectAnnotation,
    /// Absent ⇒ `now()` at write time.
    pub observed_at: Option<OffsetDateTime>,
    /// Trusted target_subject_key (§34).
    pub target_subject_key: Option<SubjectKey>,
}

/// `remember()` input — already-resolved/validated fields for `private.evidence_objects` +
/// `private.events`, one call = one `evidence_kind = 'EVENT'` row pair (the only subtype this
/// task's `remember` MCP contract produces, §34; `'ARTIFACT'` rows are a different write path,
/// out of scope). Mapping raw MCP `remember(content, kind, source, ...)` input into this shape
/// (client-facing `kind` string -> one of the 9 `event_kind` CHECK values, `source.type` ->
/// [`EvidenceOriginClass`], etc.) belongs to ingress; §60 starts from a validated command.
#[derive(Debug, Clone)]
pub struct RememberCommand {
    /// Trusted tenant_id (§34).
    pub tenant_id: Uuid,
    /// Authenticated actor from the trusted gateway request context. This is deliberately
    /// distinct from `visibility_user_id`: workspace-shared Evidence has no visibility user,
    /// but RLS still needs the acting member in `humaux.user_id`.
    pub authorization_user_id: Option<Uuid>,
    /// `projection.stream_log` / `stream_checkpoints` locator (§15.1's other five PK columns,
    /// beyond `tenant_id`) — which pipeline this Evidence's stream_seq is issued against.
    pub scope_kind: String,
    /// Trusted scope_id (§34).
    pub scope_id: Uuid,
    /// Trusted domain (§34).
    pub domain: String,
    /// Trusted projection_kind (§34).
    pub projection_kind: String,
    /// Trusted projection_version (§34).
    pub projection_version: String,
    /// Explicit policy/configuration input for §15.5's token `expiry or policy` field.
    /// It is validated against the one issuance clock captured by [`remember`] before any DB
    /// write. This is an API break: callers must provide their own configured/policy expiry;
    /// the adapter intentionally has no business TTL default.
    pub consistency_token_expires_at: OffsetDateTime,
    /// `Some` = batch write (redeem one ticket, §34.1 row 1); `None` = single sync write, ticket
    /// untouched (§34.1 row 3, `expected_source = "none"`).
    pub batch_id: Option<Uuid>,
    /// §48.0① sole-constructor anchor — accepted as the already-hashed
    /// [`EvidencePayloadSha256`] (never a raw `[u8; 32]`) so this command struct cannot be
    /// built with a digest that skipped `evidence::payload_sha256`'s "no trim/NFC/NFKC/
    /// transcode" contract; the type has no `pub` field and no second constructor, so the only
    /// way a caller has one to put here is to have called that function.
    pub payload_sha256: EvidencePayloadSha256,
    /// Trusted data_class (§34).
    pub data_class: String,
    /// Trusted origin_class (§34).
    pub origin_class: EvidenceOriginClass,
    /// Trusted origin_principal_id (§34).
    pub origin_principal_id: Option<Uuid>,
    /// Trusted origin_connector_id (§34).
    pub origin_connector_id: Option<Uuid>,
    /// Trusted visibility_class (§34).
    pub visibility_class: String,
    /// Trusted visibility_user_id (§34).
    pub visibility_user_id: Option<Uuid>,
    /// Trusted visibility_workspace_id (§34).
    pub visibility_workspace_id: Option<Uuid>,
    /// Trusted reasoning_domain_id (§34).
    pub reasoning_domain_id: Uuid,
    /// Trusted occurred_at (§34).
    pub occurred_at: Option<OffsetDateTime>,
    /// Trusted event_kind (§34).
    pub event_kind: String,
    /// Trusted event_payload (§34).
    pub event_payload: serde_json::Value,
    /// §6.1.3 rules 1/2 (ADR-0028): the explicit `subject_ids` / `subject_keys` this Evidence is
    /// about. Resolved under the tenant's RLS before the first write and recorded on
    /// `private.evidence_subjects` in the same transaction; an unknown id/key is
    /// `INVALID_INPUT` and nothing is written.
    pub subjects: SubjectDeclaration,
    /// §8.5.1 (ADR-0030 D-C): the affects declared at `remember.put`. Their `target_subject`
    /// ids/keys are resolved with `subjects` BEFORE the first write; the rows land on
    /// `private.evidence_affects` in this same transaction (0157) and reach every memory born
    /// from this Evidence through the `memory_evidence` PRIMARY trigger. Empty = none.
    pub affects: Vec<AffectInput>,
    /// The frozen MOOD half-life policy stamped onto MOOD rows; required only when `affects`
    /// carries a MOOD (`DEPENDENCY_UNAVAILABLE` otherwise).
    pub mood_half_life: Option<MoodHalfLife>,
}

/// `remember()`'s accepted result (§34 / §15.5, verbatim field set).
#[derive(Debug, Clone)]
pub struct RememberAccepted {
    /// Trusted evidence_id (§34).
    pub evidence_id: Uuid,
    /// §34: "通过 processing_handle / memory / context 查询处理结果" — opaque to the caller,
    /// currently just the evidence id's string form (one Evidence : one handle, §34's own
    /// "一个 Evidence 后续可产生多条 memory_id" is a *query-time* fan-out, not something this
    /// handle itself encodes).
    pub processing_handle: String,
    /// §15.5 opaque read-your-writes token, emitted only after the Evidence transaction commits.
    /// Its one encoder is the adapter token encoder; it is not an
    /// authentication token, and `recall` validates tenant/workspace against the authenticated
    /// request context separately.
    pub consistency_token: String,
    /// Trusted ticket_ordinal (§34).
    pub ticket_ordinal: Option<i32>,
    /// Trusted batch_remaining (§34).
    pub batch_remaining: Option<i64>,
    /// Trusted status (§34).
    pub status: &'static str,
}

/// Trusted application inputs. This is not a deserializable MCP request or a credential.
#[derive(Clone)]
pub struct AtomicRememberRequest {
    /// Trusted request_id (§34).
    pub request_id: Uuid,
    /// Trusted idempotency_key (§34).
    pub idempotency_key: String,
    /// Trusted request_fingerprint (§34).
    pub request_fingerprint: String,
    /// Trusted workspace_id (§34).
    pub workspace_id: Option<WorkspaceId>,
    /// Trusted reservation_ttl (§34).
    pub reservation_ttl: Duration,
    /// Trusted replay_ttl (§34).
    pub replay_ttl: Duration,
    /// Trusted command (§34).
    pub command: RememberCommand,
    /// Trusted finished_audit (§34).
    pub finished_audit: AuditEvent,
}

/// Whether a sourced put wrote new Evidence or pointed its receipt at the Evidence its source identity already held
/// (ADR-0098 D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dedupe {
    /// This call wrote the Evidence (every unsourced put, and a replay of any key).
    New,
    /// The identity already held an Evidence with the same bytes: this call wrote a receipt, an operation and its audit
    /// rows, and no Evidence, ticket or outbox row.
    Existing,
}

/// Committed or replayed whole-write outcome (§34.0.1).
#[derive(Debug)]
pub struct AtomicRememberResult {
    /// Trusted accepted (§34).
    pub accepted: RememberAccepted,
    /// Trusted replayed (§34).
    pub replayed: bool,
    /// [`Dedupe::Existing`] only on a fresh dedupe hit. A replay reports [`Dedupe::New`]: `replayed` is its answer.
    // ponytail: a replay of a dedupe-hit key does not recompute `Existing`; upgrade path is reading the Evidence's
    // origin principal against the receipt's when the wire (M06-2) needs the distinction.
    pub dedupe: Dedupe,
    /// ADR-0067: the Memory the same transaction wrote (or, on a replay, wrote originally) for a `memory.note_put`;
    /// `None` for `remember.put`.
    pub memory_id: Option<Uuid>,
    /// §18.2: the stored Evidence is `SECRET_MATERIAL` (no card, no vector). On a replay it is read from the stored
    /// row, so a changed gateway default cannot change the answer for the same idempotency key (PR #7 Codex P2).
    /// Resolved for `memory.note_put` only; always `false` for `remember.put`.
    pub secret_material: bool,
}

/// Why a sourced put was refused (ADR-0098 D1): the terminal [`ErrorCode`] plus, for a `CONFLICT`, the §52 D-B
/// sub-reason. It adds no code of its own, so `ErrorCode` stays at 18 codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourcedPutError {
    /// The terminal code; the transaction rolled back.
    pub code: ErrorCode,
    /// `Some(SOURCE_VERSION_CONFLICT)` when the source identity already holds different bytes, else `None`. The stored
    /// bytes are untouched and the idempotency key is left unused.
    pub conflict_reason: Option<ConflictReason>,
}

impl From<ErrorCode> for SourcedPutError {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            conflict_reason: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptWriteError {
    Retired,
    Refused(SourcedPutError),
}

impl ReceiptWriteError {
    pub fn into_sourced(self) -> SourcedPutError {
        match self {
            Self::Retired => ErrorCode::Conflict.into(),
            Self::Refused(error) => error,
        }
    }
}

impl From<ErrorCode> for ReceiptWriteError {
    fn from(code: ErrorCode) -> Self {
        Self::Refused(code.into())
    }
}

#[async_trait::async_trait]
pub trait ReceiptRateAdmission: Send + Sync {
    async fn rate_if_receipt_active(
        &self,
        auth: &AuthorizationScope,
        workspace: Option<WorkspaceId>,
        operation: &str,
        key: &str,
        debit: &(dyn Fn() -> Result<(), ErrorCode> + Sync),
    ) -> Result<bool, ErrorCode>;
}

/// Whole remember write, including receipt, quota, audit, stream and in-transaction doors (§34.0.1 / §60).
#[async_trait::async_trait]
pub trait RememberStore: Send + Sync {
    /// Commit once or return the existing refusal; never split the collaborating PG doors (ADR-0130 D7a).
    async fn store(
        &self,
        authorization: &AuthorizationScope,
        request: AtomicRememberRequest,
        task_run: Option<(TaskRunId, FencingToken)>,
        project: Option<ProjectId>,
        source: Option<SourceIdentity>,
    ) -> Result<AtomicRememberResult, ReceiptWriteError>;
}

/// Accept one remember operation through its complete transaction port (§34.0.1 / §58).
pub async fn remember(
    store: &dyn RememberStore,
    authorization: &AuthorizationScope,
    request: AtomicRememberRequest,
    task_run: Option<(TaskRunId, FencingToken)>,
    project: Option<ProjectId>,
    source: Option<SourceIdentity>,
) -> Result<AtomicRememberResult, ReceiptWriteError> {
    store
        .store(authorization, request, task_run, project, source)
        .await
}

/// Schema ceiling for `remember.begin_batch.declared_count` (contracts/mcp/remember.schema.json).
pub const BATCH_DECLARED_COUNT_MAX: u32 = 1000;

/// Trusted `begin_batch` inputs. Tenant comes from [`AuthorizationScope`], never from a client field.
#[derive(Debug, Clone)]
pub struct BeginBatchRequest {
    /// Authenticated caller scope (§6.1.1).
    pub authorization: AuthorizationScope,
    /// Ticket locator kind; batch accepts only `workspace`.
    pub scope_kind: String,
    /// Ticket locator id.
    pub scope_id: Uuid,
    /// Caller idempotency key scoped to the tenant (§15.6.1 / §34.2).
    pub client_batch_id: String,
    /// Caller-declared ticket count; frozen as `expected` at commit (§15.6.1).
    pub declared_count: u32,
    /// Batch window written onto every issued ticket (§34.2).
    pub expires_at: OffsetDateTime,
}

/// Committed issuance result (§34.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeginBatchIssued {
    /// Server-minted batch id.
    pub batch_id: Uuid,
    /// Persisted ticket count, including on replay (§34.2).
    pub issued: u32,
    /// Expiry fixed on first issuance and returned unchanged on replay (§34.2).
    pub expires_at: OffsetDateTime,
}

/// Read-only batch aggregate (`remember.batch_status`, meter_kind `zeroControl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchStatus {
    /// Frozen ticket count; never shrinks after issuance (§15.6.1).
    pub expected: u32,
    /// Tickets whose `redeemed_event_id` is set.
    pub redeemed: u32,
    /// Tickets still `ISSUED`.
    pub remaining: u32,
    /// Tickets marked `EXPIRED`.
    pub expired: u32,
    /// Batch window from the issued rows.
    pub expires_at: OffsetDateTime,
}

/// Issuer capability for transaction A. Implementations must use the dedicated issuer pool (§34.2).
#[async_trait::async_trait]
pub trait BatchIssuerPort: Send + Sync {
    /// Insert or replay one batch. Must not fall back to a runtime pool.
    async fn issue(&self, request: &BeginBatchRequest) -> Result<BeginBatchIssued, ErrorCode>;
}

/// Read-only batch aggregate. Implementations must not write tickets or shrink `expected`.
#[async_trait::async_trait]
pub trait BatchStatusReadPort: Send + Sync {
    /// Return the authorized tenant/scope aggregate, or a terminal refusal.
    async fn status(
        &self,
        authorization: &AuthorizationScope,
        batch_id: Uuid,
    ) -> Result<BatchStatus, ErrorCode>;
}

/// Transaction B write for `remember.put_batch` (§34.2 / §60). Implementations use the runtime
/// pool only and never mint tickets.
#[async_trait::async_trait]
pub trait PutBatchPort: Send + Sync {
    /// Resolve the authorized workspace for this batch. Unknown, cross-tenant and
    /// out-of-grant batches share one refusal so existence is not leaked.
    async fn authorized_workspace(
        &self,
        authorization: &AuthorizationScope,
        batch_id: Uuid,
    ) -> Result<Uuid, ErrorCode>;

    /// Redeem one ticket and write Evidence in one runtime transaction.
    async fn write(
        &self,
        authorization: &AuthorizationScope,
        command: RememberCommand,
    ) -> Result<RememberAccepted, ErrorCode>;
}

/// Application service for `remember.put_batch`. Holds only [`PutBatchPort`].
pub struct PutBatchService {
    writer: Arc<dyn PutBatchPort>,
}

impl PutBatchService {
    /// Wire the runtime-pool write capability. The issuer pool is not accepted here.
    pub fn new(writer: Arc<dyn PutBatchPort>) -> Self {
        Self { writer }
    }

    /// Resolve the batch workspace from the trusted grant, without writing.
    pub async fn authorized_workspace(
        &self,
        authorization: &AuthorizationScope,
        batch_id: Uuid,
    ) -> Result<Uuid, ErrorCode> {
        if authorization.user_id().is_none() {
            return Err(ErrorCode::Forbidden);
        }
        self.writer
            .authorized_workspace(authorization, batch_id)
            .await
    }

    /// Write one batched Evidence row. The command must already carry `batch_id`.
    pub async fn write(
        &self,
        authorization: &AuthorizationScope,
        command: RememberCommand,
    ) -> Result<RememberAccepted, ErrorCode> {
        if authorization.user_id().is_none() {
            return Err(ErrorCode::Forbidden);
        }
        if command.batch_id.is_none() {
            return Err(ErrorCode::InvalidInput);
        }
        self.writer.write(authorization, command).await
    }
}

/// Application service for `remember.begin_batch` (§34.2). Holds only [`BatchIssuerPort`].
pub struct BeginBatchService {
    issuer: Arc<dyn BatchIssuerPort>,
}

impl BeginBatchService {
    /// Wire the issuer capability. The remember write path is a separate service.
    pub fn new(issuer: Arc<dyn BatchIssuerPort>) -> Self {
        Self { issuer }
    }

    /// Validate the trusted request, then issue through the issuer port only.
    pub async fn begin(&self, request: BeginBatchRequest) -> Result<BeginBatchIssued, ErrorCode> {
        validate_begin_batch(&request)?;
        self.issuer.issue(&request).await
    }
}

/// Application service for `remember.batch_status`. Holds only [`BatchStatusReadPort`].
pub struct BatchStatusService {
    reader: Arc<dyn BatchStatusReadPort>,
}

impl BatchStatusService {
    /// Wire the read-only status port.
    pub fn new(reader: Arc<dyn BatchStatusReadPort>) -> Self {
        Self { reader }
    }

    /// Read the authorized aggregate. This call performs no ticket writes.
    pub async fn status(
        &self,
        authorization: &AuthorizationScope,
        batch_id: Uuid,
    ) -> Result<BatchStatus, ErrorCode> {
        self.reader.status(authorization, batch_id).await
    }
}

/// `1 ≤ declared_count ≤ 1000`, non-empty idempotency key, and `scope_kind == "workspace"` inside the caller grant.
pub fn validate_begin_batch(request: &BeginBatchRequest) -> Result<(), ErrorCode> {
    if request.client_batch_id.is_empty()
        || request.scope_kind.is_empty()
        || request.declared_count == 0
        || request.declared_count > BATCH_DECLARED_COUNT_MAX
    {
        return Err(ErrorCode::InvalidInput);
    }
    authorize_batch_scope(
        &request.authorization,
        &request.scope_kind,
        request.scope_id,
    )
}

/// Batch locators are workspace-only. Any other `scope_kind` is `InvalidInput`; a workspace
/// outside the caller's allowed set is `TenantBoundary` (§6.1.1).
pub fn authorize_batch_scope(
    authorization: &AuthorizationScope,
    scope_kind: &str,
    scope_id: Uuid,
) -> Result<(), ErrorCode> {
    if scope_kind != "workspace" {
        return Err(ErrorCode::InvalidInput);
    }
    if !authorization
        .allowed_workspace_ids()
        .contains(&WorkspaceId(scope_id))
    {
        return Err(ErrorCode::TenantBoundary);
    }
    Ok(())
}

/// Derive the single authorized workspace for a batch call from the trusted grant.
/// A sole allowed workspace may be omitted; several workspaces require an explicit
/// selection already inside the grant. An empty grant or a wider client workspace is refused.
pub fn resolve_batch_workspace(
    authorization: &AuthorizationScope,
    requested: Option<Uuid>,
) -> Result<Uuid, ErrorCode> {
    let allowed = authorization.allowed_workspace_ids();
    if allowed.is_empty() {
        return Err(ErrorCode::TenantBoundary);
    }
    match requested {
        Some(workspace) => {
            authorize_batch_scope(authorization, "workspace", workspace)?;
            Ok(workspace)
        }
        None if allowed.len() == 1 => Ok(allowed.iter().next().expect("one workspace").0),
        None => Err(ErrorCode::InvalidInput),
    }
}

/// Quota claim for one `remember.begin_batch` idempotency key (§34.2 / §35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchQuotaClaim {
    /// First reservation of `declared_count` units.
    Fresh {
        /// Ledger reservation id.
        reservation_id: Uuid,
        /// Stable usage key derived from tenant and `client_batch_id`.
        request_id: Uuid,
    },
    /// A prior attempt reserved these units and has not finished.
    Resume {
        /// Ledger reservation id.
        reservation_id: Uuid,
        /// Stable usage key derived from tenant and `client_batch_id`.
        request_id: Uuid,
    },
    /// The same key and declared count were already charged.
    AlreadyCharged,
}

/// Runtime-pool quota reservation for batch issuance. The issuer pool never writes quota.
#[async_trait::async_trait]
pub trait BatchQuotaPort: Send + Sync {
    /// Reserve `declared_count` BMO units, or report an idempotent replay.
    async fn reserve(
        &self,
        authorization: &AuthorizationScope,
        request_id: Uuid,
        declared_count: u32,
        fingerprint: &str,
        ttl: Duration,
    ) -> Result<BatchQuotaClaim, ErrorCode>;

    /// Charge a finished reservation. A replay of an already consumed row is success.
    async fn consume(
        &self,
        authorization: &AuthorizationScope,
        reservation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), ErrorCode>;

    /// Release a reservation that never issued tickets.
    async fn release(
        &self,
        authorization: &AuthorizationScope,
        reservation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), ErrorCode>;
}

/// One note as the gateway edge validated it (ADR-0067 D-C/D-D/D-E).
#[derive(Debug, Clone)]
pub struct NoteIntake {
    /// The author's classification; selects the stored `memory_type`.
    pub kind: NoteKind,
    /// The stored title: explicit or derived (`domain::note::note_title`).
    pub title: String,
    /// The validated verbatim body and its digest.
    pub body: NoteBody,
    /// The exact authority the caller asked for (default `PrivateKnowledge`); granted as asked or refused.
    pub requested: AuthorityClass,
}

/// ADR-0067 D-J: how one replacement call ended. Business refusals with no `ErrorCode` of their own are variants
/// (§52.1 stays at 18 codes).
#[derive(Debug)]
pub enum NoteReplaceOutcome {
    /// Committed by this call, or (`replayed`) earlier under the same key and intent.
    Stored(AtomicRememberResult),
    /// Challenge leg: every check holds, the caller may mint a token. Nothing was written.
    Confirmable,
    /// `supersedes` is not the note's head: `STALE_NOTE_VERSION`. Nothing was written.
    StaleVersion,
}

/// Commit note changes, receipts, BMO and audit together (ADR-0067 D-A/D-J / §34.0.1).
#[async_trait::async_trait]
pub trait NoteStore: Send + Sync {
    /// Return the committed or replayed result from the original receipt transaction.
    async fn put(
        &self,
        authorization: &AuthorizationScope,
        request: AtomicRememberRequest,
        note: NoteIntake,
    ) -> Result<AtomicRememberResult, ReceiptWriteError>;

    /// Check the replacement when confirmation is absent, or commit it with its token in the receipt transaction.
    async fn replace(
        &self,
        authorization: &AuthorizationScope,
        request: AtomicRememberRequest,
        note: NoteIntake,
        note_id: Uuid,
        supersedes: Uuid,
        confirmation: Option<LifecycleConfirmation>,
    ) -> Result<NoteReplaceOutcome, ReceiptWriteError>;
}

/// Accept a new identity note through the complete transaction port (ADR-0067 D-A).
pub async fn put_note(
    store: &dyn NoteStore,
    authorization: &AuthorizationScope,
    request: AtomicRememberRequest,
    note: NoteIntake,
) -> Result<AtomicRememberResult, ReceiptWriteError> {
    store.put(authorization, request, note).await
}

/// Execute the challenge or confirmed replacement through the same receipt transaction port (ADR-0067 D-J).
pub async fn replace_note(
    store: &dyn NoteStore,
    authorization: &AuthorizationScope,
    request: AtomicRememberRequest,
    note: NoteIntake,
    note_id: Uuid,
    supersedes: Uuid,
    confirmation: Option<LifecycleConfirmation>,
) -> Result<NoteReplaceOutcome, ReceiptWriteError> {
    store
        .replace(
            authorization,
            request,
            note,
            note_id,
            supersedes,
            confirmation,
        )
        .await
}

fn bp_field(
    value: &Value,
    field: &str,
    ctor: fn(i16) -> Result<BasisPoints, ErrorCode>,
) -> Result<Option<BasisPoints>, ErrorCode> {
    value
        .get(field)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_i64()
                .and_then(|n| i16::try_from(n).ok())
                .ok_or(ErrorCode::InvalidInput)
                .and_then(ctor)
        })
        .transpose()
}

fn uuid_field(value: &Value, field: &str) -> Result<Option<Uuid>, ErrorCode> {
    value
        .get(field)
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(ErrorCode::InvalidInput)
        })
        .transpose()
}

/// `affects: [{kind,label?,valence?,arousal?,dominance?,intensity,confidence,target_subject_id?|
/// target_subject_key?,target_scope?,observed_at?}]`. Absent ⇒ empty. Anything outside the closed
/// sets or basis-point ranges ⇒ `INVALID_INPUT` (fail closed, never clamped).
pub fn parse_affects(value: &Value, now: OffsetDateTime) -> Result<Vec<AffectInput>, ErrorCode> {
    let Some(list) = value.get("affects") else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or(ErrorCode::InvalidInput)?
        .iter()
        .map(|input| parse_affect_input(input, now))
        .collect()
}

fn parse_affect_input(v: &Value, now: OffsetDateTime) -> Result<AffectInput, ErrorCode> {
    let text = |field: &str| v.get(field).and_then(Value::as_str);
    let kind = text("kind")
        .and_then(AffectKind::parse)
        .ok_or(ErrorCode::InvalidInput)?;
    let label = match v.get("label").filter(|l| !l.is_null()) {
        None => None,
        Some(l) => Some(
            l.as_str()
                .and_then(EmotionLabel::parse)
                .ok_or(ErrorCode::InvalidInput)?,
        ),
    };
    let target_scope = match v.get("target_scope").filter(|s| !s.is_null()) {
        None => None,
        Some(s) => Some(AffectTargetScope {
            kind: s
                .get("kind")
                .and_then(Value::as_str)
                .and_then(AffectTargetScopeKind::parse)
                .ok_or(ErrorCode::InvalidInput)?,
            id: uuid_field(s, "id")?.ok_or(ErrorCode::InvalidInput)?,
        }),
    };
    let target_subject_key = match v.get("target_subject_key").filter(|k| !k.is_null()) {
        None => None,
        Some(k) => Some(SubjectKey::new(
            k.get("kind")
                .and_then(Value::as_str)
                .and_then(SubjectKeyKind::parse)
                .ok_or(ErrorCode::InvalidInput)?,
            k.get("value")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::InvalidInput)?,
        )?),
    };
    let observed_at = match text("observed_at") {
        None => None,
        Some(s) => Some(
            OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map_err(|_| ErrorCode::InvalidInput)?,
        ),
    };
    // ADR-0030 D-B / review P2: a MOOD whose observed_at lies in the future would never decay
    // (elapsed saturates at zero), so a client could defeat the Emotion/Mood distinction by
    // post-dating the observation. Reject anything later than now + a small clock-skew allowance;
    // the DB cannot express this bound (now() is not immutable), so the write path is the guard.
    if let Some(at) = observed_at {
        let skew = time::Duration::minutes(5);
        if at - now > skew {
            return Err(ErrorCode::InvalidInput);
        }
    }
    Ok(AffectInput {
        annotation: AffectAnnotation {
            kind,
            label,
            valence: bp_field(v, "valence", BasisPoints::signed)?,
            arousal: bp_field(v, "arousal", BasisPoints::signed)?,
            dominance: bp_field(v, "dominance", BasisPoints::signed)?,
            intensity: bp_field(v, "intensity", BasisPoints::unit)?
                .ok_or(ErrorCode::InvalidInput)?,
            confidence: bp_field(v, "confidence", BasisPoints::unit)?
                .ok_or(ErrorCode::InvalidInput)?,
            target_subject: uuid_field(v, "target_subject_id")?.map(SubjectId),
            target_scope,
        },
        observed_at,
        target_subject_key,
    })
}

fn range_field(value: &Value, field: &str) -> Result<Option<BasisPointRange>, ErrorCode> {
    let Some(pair) = value.get(field).filter(|p| !p.is_null()) else {
        return Ok(None);
    };
    let pair = pair.as_array().ok_or(ErrorCode::InvalidInput)?;
    let [lo, hi] = pair.as_slice() else {
        return Err(ErrorCode::InvalidInput);
    };
    let bp = |v: &Value| {
        v.as_i64()
            .and_then(|n| i16::try_from(n).ok())
            .ok_or(ErrorCode::InvalidInput)
            .and_then(BasisPoints::signed)
    };
    Ok(Some(BasisPointRange::new(bp(lo)?, bp(hi)?)?))
}

fn closed_list<T>(
    value: &Value,
    field: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<Vec<T>, ErrorCode> {
    match value.get(field).filter(|l| !l.is_null()) {
        None => Ok(Vec::new()),
        Some(list) => list
            .as_array()
            .ok_or(ErrorCode::InvalidInput)?
            .iter()
            .map(|x| x.as_str().and_then(parse).ok_or(ErrorCode::InvalidInput))
            .collect(),
    }
}

/// `recall.search.affect: {kinds?, labels_any?, valence:[lo,hi]?, arousal?, dominance?,
/// min_effective_intensity?}` → `Some(filter)`; absent ⇒ `None`; present but empty ⇒ `None`
/// too (no clause = no narrowing). `lo > hi` or an unknown label/kind ⇒ `INVALID_INPUT`.
pub fn parse_filter(value: &Value) -> Result<Option<AffectFilter>, ErrorCode> {
    let Some(a) = value.get("affect").filter(|a| !a.is_null()) else {
        return Ok(None);
    };
    if !a.is_object() {
        return Err(ErrorCode::InvalidInput);
    }
    let filter = AffectFilter {
        kinds: closed_list(a, "kinds", AffectKind::parse)?,
        labels_any: closed_list(a, "labels_any", EmotionLabel::parse)?,
        valence: range_field(a, "valence")?,
        arousal: range_field(a, "arousal")?,
        dominance: range_field(a, "dominance")?,
        min_effective_intensity: bp_field(a, "min_effective_intensity", BasisPoints::unit)?,
    };
    Ok((!filter.is_empty()).then_some(filter))
}

/// `recall.search.mood_congruence: {valence, arousal}` → the reader's mood point.
pub fn parse_mood(value: &Value) -> Result<Option<MoodPoint>, ErrorCode> {
    let Some(m) = value.get("mood_congruence").filter(|m| !m.is_null()) else {
        return Ok(None);
    };
    Ok(Some(MoodPoint {
        valence: bp_field(m, "valence", BasisPoints::signed)?.ok_or(ErrorCode::InvalidInput)?,
        arousal: bp_field(m, "arousal", BasisPoints::signed)?.ok_or(ErrorCode::InvalidInput)?,
    }))
}

/// ADR-0058 R8: whether any string of `value` — object keys included, at any depth — carries
/// U+0000, which PostgreSQL `text`/`jsonb` cannot store. Every model-reply parser refuses such a
/// reply as malformed before any write (refused, never stripped: ADR-0048), and the gateway
/// refuses such caller input as `INVALID_INPUT` at validation.
pub fn json_has_nul(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(json_has_nul),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| key.contains('\0') || json_has_nul(item)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_subject_declaration_accepts_ids_and_keys_and_rejects_garbage() {
        let id = SubjectId::new();
        let ok = parse_subject_declaration(&json!({
            "subject_ids": [id.0.to_string()],
            "subject_keys": [{"kind": "CRM", "value": "CRM-1001"}],
        }))
        .unwrap();
        assert_eq!(ok.ids, vec![id]);
        assert_eq!(ok.keys[0].value, "CRM-1001");
        assert!(parse_subject_declaration(&json!({})).unwrap().is_empty());
        assert_eq!(
            parse_subject_declaration(&json!({"subject_ids": ["nope"]})),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            parse_subject_declaration(&json!({"subject_keys": [{"kind": "crm", "value": "x"}]})),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            parse_subject_declaration(&json!({"subject_keys": [{"kind": "CRM", "value": ""}]})),
            Err(ErrorCode::InvalidInput)
        );
    }

    /// ADR-0058 R8 — fault: `Value::String` answers `false`.
    #[test]
    fn json_has_nul_finds_u0000_in_any_string_or_key_at_any_depth() {
        for nul in [
            serde_json::json!("a\u{0}b"),
            serde_json::json!({ "memories": [{ "affects": [{ "label": "\u{0}" }] }] }),
            serde_json::json!({ "k\u{0}": 1 }),
            serde_json::json!([[["\u{0}"]]]),
        ] {
            assert!(json_has_nul(&nul), "{nul}");
        }
        for clean in [
            serde_json::json!({ "content": "a\\u0000b", "n": 0, "b": false, "x": null }),
            serde_json::json!("\u{1}"),
        ] {
            assert!(!json_has_nul(&clean), "{clean}");
        }
    }

    #[test]
    fn parse_affects_accepts_valid_mood_near_clock_upper_bound() {
        let now = time::Date::MAX.with_hms(23, 59, 0).unwrap().assume_utc();
        let input = json!({"affects": [{
            "kind": "MOOD", "intensity": 1, "confidence": 1,
            "observed_at": "2026-01-01T00:00:00Z"
        }]});

        let result = std::panic::catch_unwind(|| super::parse_affects(&input, now))
            .expect("a valid clock near Date::MAX must not panic")
            .expect("the observation precedes the clock");
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn parse_affects_keeps_the_skew_boundary_at_a_non_utc_clock_upper_bound() {
        let now = time::Date::MAX
            .with_hms(23, 59, 0)
            .unwrap()
            .assume_offset(time::UtcOffset::from_hms(1, 0, 0).unwrap());
        let parse = |observed_at: &str| {
            super::parse_affects(
                &json!({"affects": [{
                    "kind": "MOOD", "intensity": 1, "confidence": 1, "observed_at": observed_at
                }]}),
                now,
            )
            .map(|affects| affects.len())
        };

        assert_eq!(parse("9999-12-31T23:04:00Z"), Ok(1));
        assert_eq!(parse("9999-12-31T23:04:01Z"), Err(ErrorCode::InvalidInput));
    }

    #[test]
    fn parse_affects_accepts_closed_values_and_fails_closed_on_range() {
        let now = OffsetDateTime::parse(
            "2026-11-22T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .expect("fixed test clock");
        let parse_affects = |value: &Value| super::parse_affects(value, now);
        let subject = Uuid::now_v7();
        let parsed = parse_affects(&json!({"affects": [{
            "kind": "EMOTION", "label": "FRUSTRATION", "valence": -8000, "arousal": 5000,
            "dominance": -4000, "intensity": 9000, "confidence": 10000,
            "target_subject_id": subject.to_string(), "observed_at": "2026-09-01T00:00:00Z",
            "target_scope": {"kind": "TASK", "id": Uuid::now_v7().to_string()}
        }, {
            "kind": "MOOD", "intensity": 8200, "confidence": 7000,
            "target_subject_key": {"kind": "CRM", "value": "CRM-1"}
        }]}))
        .expect("valid affects");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].annotation.kind, AffectKind::Emotion);
        assert_eq!(parsed[0].annotation.label, Some(EmotionLabel::Frustration));
        assert_eq!(
            parsed[0].annotation.valence.map(BasisPoints::get),
            Some(-8000)
        );
        assert_eq!(
            parsed[0].annotation.target_subject,
            Some(SubjectId(subject))
        );
        assert!(parsed[0].observed_at.is_some());
        assert_eq!(parsed[1].annotation.kind, AffectKind::Mood);
        assert_eq!(
            parsed[1]
                .target_subject_key
                .as_ref()
                .map(|k| k.value.as_str()),
            Some("CRM-1")
        );
        assert!(parse_affects(&json!({})).expect("absent").is_empty());
        // review P2: a post-dated MOOD would never decay — the write path must refuse it.
        assert_eq!(
            parse_affects(
                &json!({"affects": [{"kind": "MOOD", "intensity": 1, "confidence": 1, "observed_at": "2026-11-22T00:05:01Z"}]})
            ),
            Err(ErrorCode::InvalidInput)
        );
        assert!(parse_affects(&json!({"affects": [{"kind": "MOOD", "intensity": 1, "confidence": 1, "observed_at": "2026-11-22T00:05:00Z"}]})).is_ok());
        for bad in [
            json!({"affects": [{"kind": "EMOTION", "intensity": 10001, "confidence": 1}]}),
            json!({"affects": [{"kind": "EMOTION", "valence": -10001, "intensity": 1, "confidence": 1}]}),
            json!({"affects": [{"kind": "emotion", "intensity": 1, "confidence": 1}]}),
            json!({"affects": [{"kind": "MOOD", "label": "BOREDOM", "intensity": 1, "confidence": 1}]}),
            json!({"affects": [{"kind": "MOOD", "confidence": 1}]}),
            json!({"affects": [{"kind": "MOOD", "intensity": 1, "confidence": 1, "observed_at": "yesterday"}]}),
            json!({"affects": [{"kind": "MOOD", "intensity": 1, "confidence": 1, "target_scope": {"kind": "TENANT", "id": Uuid::now_v7().to_string()}}]}),
        ] {
            assert_eq!(parse_affects(&bad), Err(ErrorCode::InvalidInput), "{bad}");
        }
    }

    #[test]
    fn parse_filter_and_mood_reject_inverted_ranges_and_unknown_labels() {
        let f = parse_filter(&json!({"affect": {
            "kinds": ["EMOTION"], "labels_any": ["FRUSTRATION", "ANGER"],
            "valence": [-10000, -1], "min_effective_intensity": 5000
        }}))
        .expect("valid")
        .expect("non-empty");
        assert_eq!(f.kinds, vec![AffectKind::Emotion]);
        assert_eq!(f.labels_any.len(), 2);
        assert_eq!(
            f.valence.map(|r| (r.lo.get(), r.hi.get())),
            Some((-10000, -1))
        );
        assert_eq!(f.min_effective_intensity.map(BasisPoints::get), Some(5000));
        assert_eq!(parse_filter(&json!({})), Ok(None));
        assert_eq!(
            parse_filter(&json!({"affect": {}})),
            Ok(None),
            "no clause = no narrowing"
        );
        assert_eq!(
            parse_filter(&json!({"affect": {"valence": [1, -1]}})),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            parse_filter(&json!({"affect": {"labels_any": ["BOREDOM"]}})),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            parse_filter(&json!({"affect": {"min_effective_intensity": -1}})),
            Err(ErrorCode::InvalidInput)
        );
        let mood = parse_mood(&json!({"mood_congruence": {"valence": -8000, "arousal": 5000}}))
            .expect("valid")
            .expect("present");
        assert_eq!((mood.valence.get(), mood.arousal.get()), (-8000, 5000));
        assert_eq!(
            parse_mood(&json!({"mood_congruence": {"valence": -8000}})),
            Err(ErrorCode::InvalidInput)
        );
    }

    fn test_scope(workspace: Uuid) -> AuthorizationScope {
        AuthorizationScope::new(
            humaux_domain::ids::TenantId::new(),
            humaux_domain::identity::PrincipalId::new(),
            None,
            humaux_domain::identity::BoundedSet::new([WorkspaceId(workspace)]).unwrap(),
        )
    }

    fn begin_request(scope: AuthorizationScope, declared_count: u32) -> BeginBatchRequest {
        BeginBatchRequest {
            scope_id: scope.allowed_workspace_ids().iter().next().unwrap().0,
            authorization: scope,
            scope_kind: "workspace".to_string(),
            client_batch_id: "client-batch".to_string(),
            declared_count,
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
        }
    }

    struct RecordingIssuer {
        calls: std::sync::Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl BatchIssuerPort for RecordingIssuer {
        async fn issue(&self, request: &BeginBatchRequest) -> Result<BeginBatchIssued, ErrorCode> {
            *self.calls.lock().unwrap() += 1;
            Ok(BeginBatchIssued {
                batch_id: Uuid::now_v7(),
                issued: request.declared_count,
                expires_at: request.expires_at,
            })
        }
    }

    struct RecordingStatus {
        reads: std::sync::Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl BatchStatusReadPort for RecordingStatus {
        async fn status(
            &self,
            _authorization: &AuthorizationScope,
            _batch_id: Uuid,
        ) -> Result<BatchStatus, ErrorCode> {
            *self.reads.lock().unwrap() += 1;
            Ok(BatchStatus {
                expected: 3,
                redeemed: 1,
                remaining: 2,
                expired: 0,
                expires_at: OffsetDateTime::now_utc(),
            })
        }
    }

    #[tokio::test]
    async fn begin_batch_service_rejects_invalid_count_without_calling_issuer() {
        let issuer = Arc::new(RecordingIssuer {
            calls: std::sync::Mutex::new(0),
        });
        let service = BeginBatchService::new(issuer.clone());
        let scope = test_scope(Uuid::now_v7());
        assert_eq!(
            service.begin(begin_request(scope.clone(), 0)).await,
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            service
                .begin(begin_request(scope, BATCH_DECLARED_COUNT_MAX + 1))
                .await,
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(*issuer.calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn begin_batch_service_refuses_workspace_outside_authorization() {
        let issuer = Arc::new(RecordingIssuer {
            calls: std::sync::Mutex::new(0),
        });
        let service = BeginBatchService::new(issuer.clone());
        let mut request = begin_request(test_scope(Uuid::now_v7()), 2);
        request.scope_id = Uuid::now_v7();
        assert_eq!(service.begin(request).await, Err(ErrorCode::TenantBoundary));
        assert_eq!(*issuer.calls.lock().unwrap(), 0);
    }

    #[test]
    fn authorize_batch_scope_rejects_non_workspace_kinds() {
        let workspace = Uuid::now_v7();
        let scope = test_scope(workspace);
        for kind in ["tenant", "project", "user"] {
            assert_eq!(
                authorize_batch_scope(&scope, kind, workspace),
                Err(ErrorCode::InvalidInput),
                "{kind} must fail closed even when scope_id is an allowed workspace"
            );
            let mut request = begin_request(scope.clone(), 2);
            request.scope_kind = kind.to_string();
            assert_eq!(
                validate_begin_batch(&request),
                Err(ErrorCode::InvalidInput),
                "{kind} must not pass validate_begin_batch"
            );
        }
        assert_eq!(
            authorize_batch_scope(&scope, "workspace", workspace),
            Ok(())
        );
        assert_eq!(
            authorize_batch_scope(&scope, "workspace", Uuid::now_v7()),
            Err(ErrorCode::TenantBoundary)
        );
    }

    #[test]
    fn resolve_batch_workspace_narrows_from_the_trusted_grant() {
        let only = Uuid::now_v7();
        let scope = test_scope(only);
        assert_eq!(resolve_batch_workspace(&scope, None), Ok(only));
        assert_eq!(resolve_batch_workspace(&scope, Some(only)), Ok(only));
        assert_eq!(
            resolve_batch_workspace(&scope, Some(Uuid::now_v7())),
            Err(ErrorCode::TenantBoundary)
        );
        let empty = AuthorizationScope::new(
            humaux_domain::ids::TenantId::new(),
            humaux_domain::identity::PrincipalId::new(),
            None,
            humaux_domain::identity::BoundedSet::new([]).unwrap(),
        );
        assert_eq!(
            resolve_batch_workspace(&empty, None),
            Err(ErrorCode::TenantBoundary)
        );
        let second = Uuid::now_v7();
        let many = AuthorizationScope::new(
            humaux_domain::ids::TenantId::new(),
            humaux_domain::identity::PrincipalId::new(),
            None,
            humaux_domain::identity::BoundedSet::new([WorkspaceId(only), WorkspaceId(second)])
                .unwrap(),
        );
        assert_eq!(
            resolve_batch_workspace(&many, None),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(resolve_batch_workspace(&many, Some(second)), Ok(second));
    }

    #[test]
    fn authorize_batch_scope_still_rejects_foreign_workspace() {
        let workspace = Uuid::now_v7();
        let scope = test_scope(workspace);
        assert_eq!(
            authorize_batch_scope(&scope, "workspace", Uuid::now_v7()),
            Err(ErrorCode::TenantBoundary)
        );
    }

    #[tokio::test]
    async fn begin_batch_service_rejects_non_workspace_scope_without_calling_issuer() {
        let issuer = Arc::new(RecordingIssuer {
            calls: std::sync::Mutex::new(0),
        });
        let service = BeginBatchService::new(issuer.clone());
        let scope = test_scope(Uuid::now_v7());
        for kind in ["tenant", "project", "user"] {
            let mut request = begin_request(scope.clone(), 2);
            request.scope_kind = kind.to_string();
            assert_eq!(
                service.begin(request).await,
                Err(ErrorCode::InvalidInput),
                "{kind}"
            );
        }
        assert_eq!(*issuer.calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn begin_batch_service_issues_only_through_issuer_port() {
        let issuer = Arc::new(RecordingIssuer {
            calls: std::sync::Mutex::new(0),
        });
        let service = BeginBatchService::new(issuer.clone());
        let issued = service
            .begin(begin_request(test_scope(Uuid::now_v7()), 4))
            .await
            .expect("valid begin_batch");
        assert_eq!(issued.issued, 4);
        assert_eq!(*issuer.calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn batch_status_service_is_read_only() {
        let reader = Arc::new(RecordingStatus {
            reads: std::sync::Mutex::new(0),
        });
        let service = BatchStatusService::new(reader.clone());
        let status = service
            .status(&test_scope(Uuid::now_v7()), Uuid::now_v7())
            .await
            .expect("status");
        assert_eq!(status.expected, 3);
        assert_eq!(status.redeemed, 1);
        assert_eq!(status.remaining, 2);
        assert_eq!(status.expired, 0);
        assert_eq!(*reader.reads.lock().unwrap(), 1);
    }
}
