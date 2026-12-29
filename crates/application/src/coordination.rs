//! `application::coordination` — Task lifecycle and run ownership (§30.2; ADR-0078 Q10).
//! Depends-on: crates=[async-trait, humaux-domain, serde, time, uuid]; services=[]; env=[]; modules=[application::session, domain::acceptance, domain::coordination, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::coord_acceptance_repo, adapters::coord_repo, adapters::coord_task_repo, gateway::mcp_application, gateway::oauth_http, gateway::recall, tests]
//! Invariants: [the adapter owns each transaction and uses the database clock and fencing sequence]
//! Spec: §30.2; ADR-0130 D2/D7a; ADR-0106 D-D; ADR-0143 §3

use crate::session::{SessionPolicy, SessionSecret, VerifiedSession};
use humaux_domain::{
    acceptance::{AcceptanceReceipt, RecordAcceptanceCommand},
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::{TaskId, WorkspaceId},
};
use serde::{Deserialize, Serialize};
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
