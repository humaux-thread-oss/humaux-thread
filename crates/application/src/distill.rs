//! `application::distill` — Candidate confirmation/rejection use cases (§36; ADR-0130 D2/D7a).
//! Depends-on: crates=[async-trait, humaux-domain, serde_json, time, uuid]; services=[]; env=[]; modules=[domain::confirm, domain::error, domain::identity, domain::ids, domain::subject]
//! Called-by: [gateway::bootstrap, adapters::distill_repo, gateway::memory, gateway::mcp_application]
//! Invariants: [one store call owns the entire transaction; confirmation is explicit]
//! Spec: §36; ADR-0026; ADR-0130

use async_trait::async_trait;
use humaux_domain::{
    confirm::DestructiveOp,
    error::{ConflictReason, ErrorCode},
    identity::AuthorizationScope,
    ids::WorkspaceId,
    subject::SubjectDeclaration,
};
use serde_json::Value;
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use uuid::Uuid;

/// The adapter builds the audit record from ingress provenance in the transaction (§77).
pub struct CandidateAudit {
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

/// Consume the presented digest, without exposing the token secret, in the decision transaction (ADR-0130 D7a).
pub struct CandidateConfirmation {
    pub op: DestructiveOp,
    pub target_id: Uuid,
    pub successor_id: Option<Uuid>,
    pub nonce_sha256: [u8; 32],
    pub request_sha256: Option<[u8; 32]>,
}

pub struct CandidateStream {
    pub tenant_id: Uuid,
    pub scope_kind: String,
    pub scope_id: Uuid,
    pub domain: String,
    pub projection_kind: String,
    pub projection_version: String,
}

pub struct CandidateWrite {
    pub request_id: Uuid,
    pub lease_authorization_epoch: Option<i64>,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    pub candidate_id: Uuid,
    pub confirmation: CandidateConfirmation,
    pub audit: CandidateAudit,
}

pub struct ConfirmCandidate {
    pub write: CandidateWrite,
    pub candidate_sha256: Vec<u8>,
    pub stream: CandidateStream,
    pub consistency_token_ttl: Duration,
    /// Resolve explicit subjects inside the confirmation transaction (ADR-0130 D7a; §6.1.3).
    pub subjects: SubjectDeclaration,
}

#[derive(Debug, Clone)]
pub struct ConfirmDone {
    pub memory_id: Uuid,
    pub evidence_id: Uuid,
    pub candidate_id: Uuid,
    pub stream_seq: i64,
    pub commit_seq: i64,
    pub consistency_token: String,
    pub subject_ids: Vec<Uuid>,
}

pub enum ConfirmOutcome {
    Confirmed(ConfirmDone),
    Refused(ConflictReason),
}

/// Rejection writes no Evidence or Memory (§36).
pub enum RejectOutcome {
    Rejected(Uuid),
    Refused(ConflictReason),
}

/// One PENDING candidate as `memory.enumerate {candidates:true}` returns it.
#[derive(Debug, Clone)]
pub struct PendingCandidate {
    pub candidate_id: Uuid,
    pub candidate_sha256: Vec<u8>,
    pub candidate_body: Value,
    pub requested_class: String,
    pub memory_type: String,
    pub rejection_reason: String,
    pub confidence: f32,
    pub source_evidence_id: Uuid,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[async_trait]
pub trait CandidateDecisionStore: Send + Sync {
    /// Publish through the existing lifecycle transaction (ADR-0130 D7a).
    async fn confirm(
        &self,
        auth: &AuthorizationScope,
        command: ConfirmCandidate,
    ) -> Result<ConfirmOutcome, ErrorCode>;
    /// Settle rejection, token, quota and audit together (ADR-0130 D7a).
    async fn reject(
        &self,
        auth: &AuthorizationScope,
        command: CandidateWrite,
    ) -> Result<RejectOutcome, ErrorCode>;
    async fn list_pending(
        &self,
        auth: &AuthorizationScope,
        workspace: WorkspaceId,
        limit: i64,
    ) -> Result<Vec<PendingCandidate>, ErrorCode>;
}

pub async fn confirm_candidate(
    store: &dyn CandidateDecisionStore,
    auth: &AuthorizationScope,
    command: ConfirmCandidate,
) -> Result<ConfirmOutcome, ErrorCode> {
    store.confirm(auth, command).await
}

pub async fn reject_candidate(
    store: &dyn CandidateDecisionStore,
    auth: &AuthorizationScope,
    command: CandidateWrite,
) -> Result<RejectOutcome, ErrorCode> {
    store.reject(auth, command).await
}

pub async fn list_pending_candidates(
    store: &dyn CandidateDecisionStore,
    auth: &AuthorizationScope,
    workspace: WorkspaceId,
    limit: i64,
) -> Result<Vec<PendingCandidate>, ErrorCode> {
    store.list_pending(auth, workspace, limit).await
}
