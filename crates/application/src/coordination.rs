//! `application::coordination` — Task lifecycle and run ownership (§30.2; ADR-0078 Q10).
//! Depends-on: crates=[async-trait, hex, humaux-domain, serde, serde_json, sha2, time, uuid]; services=[]; env=[]; modules=[application::session, domain::acceptance, domain::coordination, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::coord_acceptance_repo, adapters::coord_repo, adapters::coord_task_repo, gateway::acceptance, gateway::coordinate, gateway::mcp_application, gateway::oauth_http, gateway::recall, tests]
//! Invariants: [the adapter owns each transaction and uses the database clock and fencing sequence; a hand-off intent digest covers the sealed payload and facet input, never the idempotency key]
//! Spec: §30.2; ADR-0106 D-D; ADR-0109; ADR-0130 D2/D7a; ADR-0143 §3

use crate::session::{SessionPolicy, SessionSecret, VerifiedSession};
use humaux_domain::{
    acceptance::{AcceptanceReceipt, RecordAcceptanceCommand},
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::{TaskId, WorkspaceId},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

pub const MAX_CUSTOMER_BINDING_TASKS: usize = 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomerBindingAction {
    Bind,
    Rebind,
    Revoke,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomerBindingDraft {
    pub customer_id: Uuid,
    pub action: CustomerBindingAction,
    pub task_ids: Vec<Uuid>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomerBindingTask {
    pub task_id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub expected_customer_id: Option<Uuid>,
    pub task_version: i64,
    pub binding_version: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomerBindingIntent {
    pub tenant_id: Uuid,
    pub customer_id: Uuid,
    pub action: CustomerBindingAction,
    pub identity_ids: Vec<Uuid>,
    pub customer_role_ids: Vec<Uuid>,
    pub tasks: Vec<CustomerBindingTask>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CustomerBindingReceipt {
    pub receipt_id: Uuid,
    pub expires: u64,
    pub intent: CustomerBindingIntent,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CustomerBindingPreview {
    Ready(CustomerBindingReceipt),
    Conflict { tasks: Vec<Uuid> },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CustomerBindingCommit {
    Applied,
    Conflict { tasks: Vec<Uuid> },
    ReceiptUnavailable,
}

pub struct CustomerBindingSession<'a> {
    pub verified: VerifiedSession,
    pub secret: &'a SessionSecret,
    pub policy: SessionPolicy,
}

pub const MAX_CROSS_CUSTOMER_QUERY_CUSTOMERS: usize = 32;
pub const MAX_CROSS_CUSTOMER_QUERY_LIMIT: u16 = 50;
pub const DEFAULT_CROSS_CUSTOMER_QUERY_LIMIT: u16 = 20;
pub const MAX_CROSS_CUSTOMER_QUERY_OFFSET: u32 = 10_000;
pub const CROSS_CUSTOMER_QUERY_INTENT: &str = "confirm_cross_customer_read";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCustomerQueryRequest {
    pub tenant_id: Uuid,
    pub customer_ids: Vec<Uuid>,
    pub limit: u16,
    pub offset: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCustomerQueryItem {
    pub task_id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub customer_id: Uuid,
    pub title: String,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCustomerCustomerSummary {
    pub customer_id: Uuid,
    pub task_count: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrossCustomerQueryPage {
    pub items: Vec<CrossCustomerQueryItem>,
    pub total_matching: i64,
    pub has_more: bool,
    pub summaries: Vec<CrossCustomerCustomerSummary>,
}

#[async_trait::async_trait]
pub trait TaskCustomerConfirmationPort: Send + Sync {
    async fn preview(
        &self,
        session: CustomerBindingSession<'_>,
        tenant_id: Uuid,
        draft: CustomerBindingDraft,
        ttl: Duration,
    ) -> Result<CustomerBindingPreview, ErrorCode>;

    async fn confirm(
        &self,
        session: CustomerBindingSession<'_>,
        receipt: &CustomerBindingReceipt,
    ) -> Result<CustomerBindingCommit, ErrorCode>;

    async fn cross_customer_query(
        &self,
        session: CustomerBindingSession<'_>,
        request: CrossCustomerQueryRequest,
    ) -> Result<CrossCustomerQueryPage, ErrorCode>;
}

/// A lease opened by [`claim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimedTaskRun {
    /// The new run.
    pub task_run_id: TaskRunId,
    /// §30.2 token for every later heartbeat, close or verification of this run.
    pub fencing_token: FencingToken,
    /// DB-clock expiry of the lease.
    pub lease_expires_at: OffsetDateTime,
}

#[async_trait::async_trait]
pub trait TaskCoordinationPort: Send + Sync {
    async fn submit_task(
        &self,
        scope: &AuthorizationScope,
        title: &str,
        description: &str,
    ) -> Result<TaskId, ErrorCode>;

    async fn claim_task(
        &self,
        scope: &AuthorizationScope,
        task_id: TaskId,
        lease_ttl: Duration,
    ) -> Result<ClaimedTaskRun, ErrorCode>;

    async fn heartbeat(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        lease_ttl: Duration,
    ) -> Result<OffsetDateTime, ErrorCode>;

    async fn complete(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        summary: &str,
    ) -> Result<(), ErrorCode>;

    async fn fail(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        summary: &str,
    ) -> Result<(), ErrorCode>;

    async fn task_of_run(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
    ) -> Result<TaskId, ErrorCode>;

    async fn handoff(
        &self,
        scope: &AuthorizationScope,
        command: &HandoffCommand,
    ) -> Result<HandoffReceipt, ErrorCode>;
}

/// Memory source pinned by a hand-off facet publication (ADR-0094 D-C).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffMemorySource {
    pub memory_id: Uuid,
    pub content_sha256: [u8; 32],
}

/// Evidence source pinned by a hand-off facet publication (ADR-0094 D-C).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffEvidenceSource {
    pub evidence_id: Uuid,
    pub payload_sha256: [u8; 32],
}

/// One M14 facet publication carried by [`HandoffCommand`]. Types stay in this module so
/// coordination does not take an application-layer edge onto Continuity (ADR-0130 D7a).
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffFacetPublish {
    pub list_merge_attempts: usize,
    pub workspace_id: WorkspaceId,
    pub project_id: Uuid,
    pub facet_kind: String,
    pub body: Value,
    pub memories: Vec<HandoffMemorySource>,
    pub evidence: Vec<HandoffEvidenceSource>,
    pub removals: Vec<String>,
}

/// `coordinate.handoff` / ADR-0109 `run_yield(HANDOFF)` input.
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffCommand {
    pub task_id: TaskId,
    pub project_id: Uuid,
    pub task_run_id: TaskRunId,
    pub fencing_token: FencingToken,
    pub idempotency_key: String,
    pub summary: String,
    pub remaining_items: Vec<Value>,
    pub original_receipts: Vec<Value>,
    pub artifact_pointers: Vec<Value>,
    pub facet: HandoffFacetPublish,
}

/// Immutable seal returned by a successful hand-off or a same-intent retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffReceipt {
    pub handoff_id: Uuid,
    pub task_id: TaskId,
    pub project_id: Uuid,
    pub task_run_id: TaskRunId,
    pub fencing_token: FencingToken,
    pub idempotency_key: String,
    pub intent_sha256: String,
    pub created_at: OffsetDateTime,
}

impl HandoffCommand {
    /// Rejects a command the 0369 checks would refuse, before any write.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.fencing_token.0 <= 0 {
            return Err(ErrorCode::InvalidInput);
        }
        if !idempotency_key_ok(&self.idempotency_key) {
            return Err(ErrorCode::InvalidInput);
        }
        let summary_len = self.summary.chars().count();
        if !(1..=8192).contains(&summary_len) {
            return Err(ErrorCode::InvalidInput);
        }
        if self.facet.project_id != self.project_id {
            return Err(ErrorCode::InvalidInput);
        }
        if self.facet.list_merge_attempts == 0 || self.facet.facet_kind.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(())
    }

    /// SHA-256 of the canonical hand-off intent, lowercase hex. The idempotency key is the retry
    /// identity and is excluded from this digest (0369).
    pub fn intent_sha256(&self) -> Result<String, ErrorCode> {
        self.validate()?;
        let intent = serde_json::json!({
            "task_id": self.task_id.0.to_string(),
            "project_id": self.project_id.to_string(),
            "task_run_id": self.task_run_id.0.to_string(),
            "fencing_token": self.fencing_token.0,
            "summary": self.summary,
            "remaining_items": self.remaining_items,
            "original_receipts": self.original_receipts,
            "artifact_pointers": self.artifact_pointers,
            "facet": {
                "list_merge_attempts": self.facet.list_merge_attempts,
                "workspace_id": self.facet.workspace_id.0.to_string(),
                "project_id": self.facet.project_id.to_string(),
                "facet_kind": self.facet.facet_kind,
                "body": self.facet.body,
                "memories": self.facet.memories.iter().map(|source| {
                    serde_json::json!({
                        "memory_id": source.memory_id.to_string(),
                        "content_sha256": hex::encode(source.content_sha256),
                    })
                }).collect::<Vec<_>>(),
                "evidence": self.facet.evidence.iter().map(|source| {
                    serde_json::json!({
                        "evidence_id": source.evidence_id.to_string(),
                        "payload_sha256": hex::encode(source.payload_sha256),
                    })
                }).collect::<Vec<_>>(),
                "removals": self.facet.removals,
            },
        });
        let bytes = serde_json::to_vec(&intent).map_err(|_| ErrorCode::Internal)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

fn idempotency_key_ok(key: &str) -> bool {
    let len = key.len();
    (1..=128).contains(&len)
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

pub struct StartupReadSlot {
    pub session_id: Uuid,
    pub sequence: std::num::NonZeroU64,
    pub kickoff_sha256: [u8; 32],
    pub expires_at: OffsetDateTime,
}

pub struct RegisteredStartupSlot<'a> {
    pub slot: &'a StartupReadSlot,
    pub workspace: WorkspaceId,
    pub run: TaskRunId,
    pub fence: FencingToken,
    pub versions: (i64, i64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StartupSlotEnd {
    Publish,
    Retire,
}

pub type StartupOAuthVerifier<'a, A> =
    dyn Fn(OffsetDateTime) -> Result<A, ErrorCode> + Send + Sync + 'a;

pub struct LookupPublicationClaim {
    pub task: TaskId,
    pub run: TaskRunId,
    pub fence: FencingToken,
    pub project: Uuid,
    pub project_version: i64,
    pub binding_version: i64,
}

#[derive(Clone, Copy, Default)]
pub struct LookupUsage {
    pub items: u32,
    pub tokens: u32,
}

pub type LookupDebit<'a> = dyn Fn(LookupUsage) -> Result<LookupUsage, ErrorCode> + Send + Sync + 'a;

#[async_trait::async_trait]
pub trait LookupPublicationPort: Send + Sync {
    async fn debit_lookup_publication(
        &self,
        scope: &AuthorizationScope,
        claim: &LookupPublicationClaim,
        limit: LookupUsage,
        select_prefix: &LookupDebit<'_>,
    ) -> Result<LookupUsage, ErrorCode>;
}

#[async_trait::async_trait]
pub trait StartupReadSlotPort: Send + Sync {
    type Access;

    async fn startup_run(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        fence: FencingToken,
    ) -> Result<(TaskId, OffsetDateTime, OffsetDateTime), ErrorCode>;

    async fn begin_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode>;

    async fn consume_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode>;

    async fn recheck_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode>;

    async fn retire_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode>;

    async fn finish_registered_startup_slot(
        &self,
        scope: &AuthorizationScope,
        registered: RegisteredStartupSlot<'_>,
        end: StartupSlotEnd,
        verify_access: &StartupOAuthVerifier<'_, Self::Access>,
    ) -> Result<(), ErrorCode>;
}

/// ADR-0106 D-D: one acceptance operation. The adapter owns the transaction.
#[async_trait::async_trait]
pub trait RecordAcceptancePort: Send + Sync {
    /// Record one gate result against a sealed candidate, or return the idempotent receipt.
    async fn record_acceptance(
        &self,
        scope: &AuthorizationScope,
        command: &RecordAcceptanceCommand,
    ) -> Result<AcceptanceReceipt, ErrorCode>;
}

/// Hand the write to the adapter transaction. The adapter loads Evidence origin and derives the verifier.
pub async fn record_acceptance(
    port: &dyn RecordAcceptancePort,
    scope: &AuthorizationScope,
    command: &RecordAcceptanceCommand,
) -> Result<AcceptanceReceipt, ErrorCode> {
    port.record_acceptance(scope, command).await
}

/// ADR-0078 Q10: the task/run pair is checked before the write; the run's task ID is immutable.
pub async fn require_run_task(
    port: &dyn TaskCoordinationPort,
    scope: &AuthorizationScope,
    task: TaskId,
    run: TaskRunId,
) -> Result<(), ErrorCode> {
    if port.task_of_run(scope, run).await? == task {
        Ok(())
    } else {
        Err(ErrorCode::NotFound)
    }
}
