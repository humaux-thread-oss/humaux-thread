//! `application::coordination` — Task lifecycle and run ownership (§30.2; ADR-0078 Q10).
//! Depends-on: crates=[async-trait, humaux-domain, time]; services=[]; env=[]; modules=[domain::coordination, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::coord_repo, gateway::mcp_application]
//! Invariants: [the adapter owns each transaction and uses the database clock and fencing sequence]
//! Spec: §30.2; ADR-0130 D2/D7a

use humaux_domain::{
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::TaskId,
};
use std::time::Duration;
use time::OffsetDateTime;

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
