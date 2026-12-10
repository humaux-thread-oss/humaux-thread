//! `application::lifecycle_execution` — whole-transaction memory governance ports (§36; ADR-0130).
//! Depends-on: crates=[async-trait, humaux-domain, serde_json, sha2, time, uuid]; services=[]; env=[]; modules=[application::remember, domain::affect, domain::authority, domain::confirm, domain::error, domain::evidence, domain::identity, domain::ids, domain::subject]
//! Called-by: [adapters::affect_repo, adapters::candidate_repo, adapters::context_repo, adapters::memory_governance_repo, adapters::operation_receipt, adapters::subject_repo, application::affect, application::remember, gateway::bootstrap, gateway::guard, gateway::mcp_application, gateway::memory, tests]
//! Invariants: [one port call owns one complete PG transaction; authorization and final read gate remain unchanged]
//! Spec: §36; ADR-0130
use crate::remember::AffectInput;
use async_trait::async_trait;
use humaux_domain::{
    affect::MoodHalfLife,
    authority::MemoryId,
    confirm::DestructiveOp,
    error::{ConflictReason, ErrorCode},
    evidence::EvidencePayloadSha256,
    identity::AuthorizationScope,
    ids::{TaskId, WorkspaceId},
    subject::{
        SubjectDeclaration, SubjectId, SubjectKey, SubjectKeyKind, SubjectKind, SubjectRole,
    },
};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use uuid::Uuid;
/// The adapter builds the audit record from ingress provenance in the transaction (§77).
pub struct LifecycleAudit {
    pub event_id: Uuid,
    pub ts: SystemTime,
    pub tenant_id: Uuid,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub result: String,
    pub request_id: String,
    pub trace_id: String,
    pub client_ip: String,
    pub user_agent_hash: String,
    pub risk_tags: Vec<String>,
    pub before_fingerprint: Option<String>,
    pub after_fingerprint: Option<String>,
    pub metadata: Vec<(String, String)>,
}

/// Consume the presented digest, without exposing the token secret, in the lifecycle transaction (ADR-0130).
pub struct LifecycleConfirmation {
    pub op: DestructiveOp,
    pub target_id: Uuid,
    pub successor_id: Option<Uuid>,
    pub nonce_sha256: [u8; 32],
    pub request_sha256: Option<[u8; 32]>,
}

pub struct LifecycleStream {
    pub tenant_id: Uuid,
    pub scope_kind: String,
    pub scope_id: Uuid,
    pub domain: String,
    pub projection_kind: String,
    pub projection_version: String,
}

pub struct SupersedeRequest {
    pub request_id: Uuid,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub target: MemoryId,
    pub successor: MemoryId,
    /// Issue the lifecycle ticket on the projection stream that get and recall read (§36).
    pub stream: LifecycleStream,
    pub claim: LifecycleConfirmation,
    pub finished_audit: LifecycleAudit,
    /// Stamp the restore cutoff on the SUPERSEDE event when it is written (§78.1; ADR-0020 D-A/D-D).
    pub undo_window: Duration,
}

/// ADR-0113 D-C: the candidate ID fixes the captured target revisions.
pub fn curation_supersede_sha256(
    auth: &AuthorizationScope,
    candidate_id: Uuid,
    target: MemoryId,
    successor: MemoryId,
    manifest_sha256: &[u8; 32],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"humaux.curation.supersede.v1\0");
    digest.update(auth.principal().0.as_bytes());
    digest.update(candidate_id.as_bytes());
    digest.update(target.0.as_bytes());
    digest.update(successor.0.as_bytes());
    digest.update(manifest_sha256);
    digest.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupersedeOutcome {
    pub superseded_at: OffsetDateTime,
    pub stream_seq: i64,
    pub commit_seq: i64,
}

pub struct RestoreRequest {
    pub request_id: Uuid,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub target: MemoryId,
    pub stream: LifecycleStream,
    pub claim: LifecycleConfirmation,
    pub finished_audit: LifecycleAudit,
    /// §15.5 lifetime of the returned consistency_token (the workspace remember policy's TTL).
    pub consistency_token_ttl: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreDone {
    pub restored_at: OffsetDateTime,
    pub stream_seq: i64,
    pub commit_seq: i64,
    pub consistency_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreResult {
    Restored(RestoreDone),
    Refused(ConflictReason),
}

pub struct ArchiveRequest {
    pub request_id: Uuid,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub target: MemoryId,
    pub stream: LifecycleStream,
    pub claim: LifecycleConfirmation,
    pub finished_audit: LifecycleAudit,
    pub op: DestructiveOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveDone {
    /// For unarchive, record when the flag was cleared (§36; ADR-0024).
    pub changed_at: OffsetDateTime,
    pub stream_seq: i64,
    pub commit_seq: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveResult {
    Done(ArchiveDone),
    Refused(ConflictReason),
}

pub struct CorrectRequest {
    pub request_id: Uuid,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub target: MemoryId,
    /// Persist the corrected content verbatim in both the Evidence and the Memory (ADR-0025).
    pub content: serde_json::Value,
    /// Digest of the exact raw bytes of `content` (§48.0①), for `E2`.
    pub payload_sha256: EvidencePayloadSha256,
    pub stream: LifecycleStream,
    pub claim: LifecycleConfirmation,
    pub finished_audit: LifecycleAudit,
    /// Corrections stay reversible through the supersede restore window (§78.1; ADR-0025).
    pub undo_window: Duration,
    /// §15.5 consistency_token lifetime for the token returned on `M2`'s new stream seq.
    pub consistency_token_ttl: Duration,
    /// Resolve explicit subjects under tenant RLS before spending the token, leaving it intact on unknown subjects (§6.1.3; ADR-0028).
    pub subjects: SubjectDeclaration,
    /// Keep prior affect on the old version; resolve new affect targets before token consumption and use the same lifecycle ticket (§8.5.1; ADR-0030 D-E).
    pub affects: Vec<AffectInput>,
    /// MOOD input requires a frozen half-life policy and otherwise returns `DEPENDENCY_UNAVAILABLE` (§8.5.1).
    pub mood_half_life: Option<MoodHalfLife>,
}

#[derive(Debug, Clone)]
pub struct CorrectDone {
    pub new_memory_id: MemoryId,
    pub superseded: MemoryId,
    pub evidence_id: Uuid,
    pub superseded_at: OffsetDateTime,
    pub stream_seq: i64,
    pub commit_seq: i64,
    pub consistency_token: String,
    /// Return inherited and explicit subjects in link order (§6.1.3).
    pub subject_ids: Vec<Uuid>,
    /// Return the new affect annotations in write order (§8.5.1).
    pub affect_ids: Vec<Uuid>,
}

#[async_trait]
pub trait LifecycleStore: Send + Sync {
    async fn supersede(
        &self,
        auth: &AuthorizationScope,
        command: SupersedeRequest,
    ) -> Result<SupersedeOutcome, ErrorCode>;
    async fn restore(
        &self,
        auth: &AuthorizationScope,
        command: RestoreRequest,
    ) -> Result<RestoreResult, ErrorCode>;
    async fn correct(
        &self,
        auth: &AuthorizationScope,
        command: CorrectRequest,
    ) -> Result<CorrectDone, ErrorCode>;
    async fn archive(
        &self,
        auth: &AuthorizationScope,
        command: ArchiveRequest,
    ) -> Result<ArchiveResult, ErrorCode>;
}

pub async fn supersede(
    store: &dyn LifecycleStore,
    auth: &AuthorizationScope,
    command: SupersedeRequest,
) -> Result<SupersedeOutcome, ErrorCode> {
    store.supersede(auth, command).await
}

pub async fn restore(
    store: &dyn LifecycleStore,
    auth: &AuthorizationScope,
    command: RestoreRequest,
) -> Result<RestoreResult, ErrorCode> {
    store.restore(auth, command).await
}

pub async fn correct(
    store: &dyn LifecycleStore,
    auth: &AuthorizationScope,
    command: CorrectRequest,
) -> Result<CorrectDone, ErrorCode> {
    store.correct(auth, command).await
}

pub async fn archive(
    store: &dyn LifecycleStore,
    auth: &AuthorizationScope,
    command: ArchiveRequest,
) -> Result<ArchiveResult, ErrorCode> {
    store.archive(auth, command).await
}

#[derive(Debug, Clone)]
pub struct SubjectListing {
    pub subject_id: Uuid,
    pub kind: SubjectKind,
    pub display_name: String,
    pub keys: Vec<(SubjectKeyKind, String)>,
    pub roles: Vec<SubjectRole>,
}

#[async_trait]
pub trait SubjectStore: Send + Sync {
    /// Exclude merged subjects from the live registry (§6.1.3).
    async fn list_subjects(
        &self,
        auth: &AuthorizationScope,
        limit: i64,
    ) -> Result<Vec<SubjectListing>, ErrorCode>;

    async fn register_subject(
        &self,
        auth: &AuthorizationScope,
        kind: SubjectKind,
        display_name: &str,
        roles: &[SubjectRole],
    ) -> Result<SubjectListing, ErrorCode>;

    async fn link_key(
        &self,
        auth: &AuthorizationScope,
        subject_id: SubjectId,
        key: &SubjectKey,
    ) -> Result<SubjectListing, ErrorCode>;
}

pub async fn list_subjects(
    store: &dyn SubjectStore,
    auth: &AuthorizationScope,
    limit: i64,
) -> Result<Vec<SubjectListing>, ErrorCode> {
    store.list_subjects(auth, limit).await
}

pub async fn register_subject(
    store: &dyn SubjectStore,
    auth: &AuthorizationScope,
    kind: SubjectKind,
    display_name: &str,
    roles: &[SubjectRole],
) -> Result<SubjectListing, ErrorCode> {
    store
        .register_subject(auth, kind, display_name, roles)
        .await
}

pub async fn link_subject_key(
    store: &dyn SubjectStore,
    auth: &AuthorizationScope,
    subject_id: SubjectId,
    key: &SubjectKey,
) -> Result<SubjectListing, ErrorCode> {
    store.link_key(auth, subject_id, key).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingPurpose {
    ReferenceOnly,
    /// A task authorization grant commits atomically with its binding (ADR-0046).
    AdoptTaskInstruction,
}

pub struct BindingWriteRequest {
    pub request_id: Uuid,
    /// The gateway's confirmed pin authorization epoch, carried from verified request scope.
    pub pin_authorization_epoch: Option<i64>,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub memory: MemoryId,
    pub workspace: WorkspaceId,
    pub task: Option<TaskId>,
    pub replaces_binding_id: Option<Uuid>,
    pub purpose: Option<BindingPurpose>,
    pub claim: LifecycleConfirmation,
    pub finished_audit: LifecycleAudit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingWriteOutcome {
    pub binding_id: Uuid,
    pub inserted: bool,
    pub task_authorized: bool,
}

#[async_trait]
pub trait BindingStore: Send + Sync {
    async fn pin_confirmed(
        &self,
        auth: &AuthorizationScope,
        request: BindingWriteRequest,
    ) -> Result<BindingWriteOutcome, ErrorCode>;

    async fn unpin_confirmed(
        &self,
        auth: &AuthorizationScope,
        request: BindingWriteRequest,
    ) -> Result<BindingWriteOutcome, ErrorCode>;

    async fn bind_confirmed(
        &self,
        auth: &AuthorizationScope,
        request: BindingWriteRequest,
    ) -> Result<BindingWriteOutcome, ErrorCode>;

    async fn unbind_confirmed(
        &self,
        auth: &AuthorizationScope,
        request: BindingWriteRequest,
    ) -> Result<BindingWriteOutcome, ErrorCode>;
}

pub async fn write_binding(
    store: &dyn BindingStore,
    auth: &AuthorizationScope,
    op: DestructiveOp,
    request: BindingWriteRequest,
) -> Result<BindingWriteOutcome, ErrorCode> {
    match op {
        DestructiveOp::MemoryPin => store.pin_confirmed(auth, request).await,
        DestructiveOp::MemoryUnpin => store.unpin_confirmed(auth, request).await,
        DestructiveOp::MemoryBind => store.bind_confirmed(auth, request).await,
        DestructiveOp::MemoryUnbind => store.unbind_confirmed(auth, request).await,
        DestructiveOp::MemorySupersede
        | DestructiveOp::MemoryRestore
        | DestructiveOp::MemoryArchive
        | DestructiveOp::MemoryUnarchive
        | DestructiveOp::MemoryCorrect
        | DestructiveOp::MemoryConfirm
        | DestructiveOp::MemoryReject
        | DestructiveOp::MemoryForget
        | DestructiveOp::AccountDelete
        | DestructiveOp::MemoryNoteReplace => Err(ErrorCode::InvalidInput),
    }
}
