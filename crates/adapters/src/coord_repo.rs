//! `adapters::coord_repo` — M18 task-run lifecycle: submit, claim, heartbeat, complete, fail, handoff, `task_of_run`, and the
//!   `verify_task_run` / `recheck_run_live_in_txn` ports (§30.1 state, §30.2 lease and fencing token).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx]; services=[PostgreSQL(any) w=[coord.startup_read_slots, coord.task_runs, coord.tasks] x=[private.declared_project_visible]]; env=[]; modules=[adapters::context_repo, adapters::coord_task_repo, adapters::oauth_repo, adapters::postgres, application::bearer, application::coordination, domain::coordination, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::evidence_repo, adapters::operation_receipt, tests]
//! Invariants: [lease_owner is always AuthorizationScope::principal, never a caller-supplied value; every lease time
//!   is read and compared on the DB clock (clock_timestamp()), never the application clock; claim, heartbeat,
//!   complete and fail take the task row FOR UPDATE before judging the lease, so they serialize per task; a run passes
//!   verification only if it is open, its lease is unexpired, its owner is the caller and its token equals the task's
//!   current fencing_seq; verify_task_run takes the task row FOR SHARE in a statement of its own and judges the run in
//!   a fresh one, never both in one statement (#76); a caller that blocks after verifying ends its transaction with
//!   recheck_run_live_in_txn, because the row lock stops competing writers but not the clock (#91); complete and fail
//!   bump coord.tasks.authorization_epoch by one (ADR-0046 D-C), claim and heartbeat never touch it; complete and
//!   fail write the closed run's outcome_summary in the same statement that finishes it; a run's task_id never
//!   changes, so [`task_of_run`] followed by a verified write cannot race; submit hands the INSERT to
//!   coord_task_repo and places the task in its only workspace's Unfiled project in the same transaction; every
//!   rejection is an existing ErrorCode variant]
//! Spec: Baseline §30; §30.1; §30.2; §34.0.1; §52; §62; §6.2.1; ADR-0046 D-C; ADR-0078 Q10; ADR-0078 D-D; ADR-0102 D-A; ADR-0102 D-D
//!
//! Runs on [`RuntimeDbPool`] (`role_gateway`, which holds SELECT, INSERT, UPDATE on `coord.*`,
//! §6.2.1). Each pool-level operation opens its own transaction with the scope's tenant GUCs
//! (FORCE RLS on both tables, §62); [`verify_task_run`] and [`recheck_run_live_in_txn`] run inside the caller's
//! transaction instead, which must already carry them and must run at READ COMMITTED.
//!
//! Write-time proof (§30.2, §34.0.1; ADR-0078 D-D: a write after lease expiry does not inherit): a caller that writes
//! under a run calls [`verify_task_run`] first (task row FOR SHARE, then a fresh statement judges the run) and, after
//! its last statement that can block, [`recheck_run_live_in_txn`] (a fresh statement on the DB clock) immediately
//! before COMMIT, so a lease that ran out while the caller waited rolls the whole transaction back.
//!
//! The lease TTL is caller-supplied configuration (§78.1); this module holds no default.
//!
//! Rejections (§52, no new variant):
//! - run or task absent, or in another tenant: [`ErrorCode::NotFound`];
//! - caller is not the run's `lease_owner`: [`ErrorCode::Forbidden`];
//! - run finished, lease expired, stale token, task not claimable, or claim against an
//!   unexpired lease: [`ErrorCode::Conflict`];
//! - zero TTL, a blank title, description or summary, or a submit scope that does not hold exactly one workspace:
//!   [`ErrorCode::InvalidInput`];
//! - PG failure: [`ErrorCode::DependencyUnavailable`]; an unknown `state` label: [`ErrorCode::Internal`].

use std::time::Duration;

use humaux_application::bearer::VerifiedAccess;
use humaux_application::coordination::{
    HandoffCommand, HandoffReceipt, LookupDebit, LookupPublicationClaim, LookupPublicationPort,
    LookupUsage, RegisteredStartupSlot, StartupOAuthVerifier, StartupReadSlot, StartupReadSlotPort,
    StartupSlotEnd, TaskCoordinationPort,
};
use humaux_domain::coordination::{FencingToken, TaskRunId, TaskRunOutcome, TaskState};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, PrincipalId};
use humaux_domain::ids::TaskId;
use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::context_repo::set_authorization_local;
use crate::postgres::RuntimeDbPool;
use crate::{coord_task_repo, oauth_repo};

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

async fn begin_startup_slot_txn(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
) -> Result<Txn<'static>, ErrorCode> {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db)?;
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(scope.tenant_id().0.to_string())
        .execute(&mut *txn)
        .await
        .map_err(db)?;
    Ok(txn)
}

#[async_trait::async_trait]
impl StartupReadSlotPort for RuntimeDbPool {
    type Access = VerifiedAccess;

    async fn begin_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        let changed = sqlx::query(
            "INSERT INTO coord.startup_read_slots AS slot
                (tenant_id, principal_id, session_id, sequence, kickoff_sha256, expires_at)
             SELECT $1, $2, $3, $4::text::numeric, $5, $6
             WHERE $6 > clock_timestamp()
             ON CONFLICT (tenant_id, principal_id, session_id) DO UPDATE
             SET sequence = EXCLUDED.sequence, kickoff_sha256 = EXCLUDED.kickoff_sha256,
                 expires_at = EXCLUDED.expires_at, consumed = false, retired = false
             WHERE slot.sequence < EXCLUDED.sequence AND EXCLUDED.expires_at > clock_timestamp()",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .bind(slot.sequence.to_string())
        .bind(slot.kickoff_sha256.as_slice())
        .bind(slot.expires_at)
        .execute(&mut *txn)
        .await
        .map_err(db)?;
        if changed.rows_affected() != 1 {
            return Err(ErrorCode::Forbidden);
        }
        txn.commit().await.map_err(db)
    }

    async fn consume_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        // ADR-0142: judge expiry after any wait for the coordinator row.
        sqlx::query(
            "SELECT 1 FROM coord.startup_read_slots
             WHERE tenant_id = $1 AND principal_id = $2 AND session_id = $3 FOR UPDATE",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db)?
        .ok_or(ErrorCode::Forbidden)?;
        let changed = sqlx::query(
            "UPDATE coord.startup_read_slots SET consumed = true
             WHERE tenant_id = $1 AND principal_id = $2 AND session_id = $3
               AND sequence = $4::text::numeric AND kickoff_sha256 = $5
               AND NOT consumed AND NOT retired AND expires_at > clock_timestamp()",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .bind(slot.sequence.to_string())
        .bind(slot.kickoff_sha256.as_slice())
        .execute(&mut *txn)
        .await
        .map_err(db)?;
        if changed.rows_affected() != 1 {
            return Err(ErrorCode::Forbidden);
        }
        // ADR-0142: commit the consumption independently of the recall attempt.
        txn.commit().await.map_err(db)
    }

    async fn recheck_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        sqlx::query(
            "SELECT 1 FROM coord.startup_read_slots
             WHERE tenant_id = $1 AND principal_id = $2 AND session_id = $3
               AND sequence = $4::text::numeric AND kickoff_sha256 = $5
               AND consumed AND NOT retired AND expires_at > clock_timestamp()",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .bind(slot.sequence.to_string())
        .bind(slot.kickoff_sha256.as_slice())
        .fetch_optional(&mut *txn)
        .await
        .map_err(db)?
        .ok_or(ErrorCode::Forbidden)?;
        txn.commit().await.map_err(db)
    }

    async fn retire_startup_slot(
        &self,
        scope: &AuthorizationScope,
        slot: &StartupReadSlot,
    ) -> Result<(), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        sqlx::query(
            "INSERT INTO coord.startup_read_slots AS slot
                (tenant_id, principal_id, session_id, sequence, kickoff_sha256, expires_at, retired)
             VALUES ($1, $2, $3, $4::text::numeric, $5, $6, true)
             ON CONFLICT (tenant_id, principal_id, session_id) DO UPDATE
             SET sequence = EXCLUDED.sequence, kickoff_sha256 = EXCLUDED.kickoff_sha256,
                 expires_at = EXCLUDED.expires_at, retired = true,
                 consumed = (slot.sequence = EXCLUDED.sequence AND slot.consumed)
             WHERE slot.sequence <= EXCLUDED.sequence",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .bind(slot.sequence.to_string())
        .bind(slot.kickoff_sha256.as_slice())
        .bind(slot.expires_at)
        .execute(&mut *txn)
        .await
        .map_err(db)?;
        txn.commit().await.map_err(db)
    }

    async fn startup_run(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        fence: FencingToken,
    ) -> Result<(TaskId, OffsetDateTime, OffsetDateTime), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        let proof = verify_task_run(&mut txn, scope, run, fence).await?;
        let (started_at, lease_expires_at) = sqlx::query_as(
            "SELECT started_at, lease_expires_at FROM coord.task_runs
             WHERE tenant_id = $1 AND task_run_id = $2",
        )
        .bind(scope.tenant_id().0)
        .bind(run.0)
        .fetch_one(&mut *txn)
        .await
        .map_err(db)?;
        txn.commit().await.map_err(db)?;
        Ok((proof.task_id(), started_at, lease_expires_at))
    }

    async fn finish_registered_startup_slot(
        &self,
        scope: &AuthorizationScope,
        registered: RegisteredStartupSlot<'_>,
        end: StartupSlotEnd,
        verify_access: &StartupOAuthVerifier<'_, VerifiedAccess>,
    ) -> Result<(), ErrorCode> {
        let mut txn = begin_startup_slot_txn(self, scope).await?;
        let slot = registered.slot;
        sqlx::query(
            "SELECT 1 FROM coord.startup_read_slots
             WHERE tenant_id = $1 AND principal_id = $2 AND session_id = $3 FOR UPDATE",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db)?
        .ok_or(ErrorCode::Forbidden)?;
        let proof = verify_task_run(&mut txn, scope, registered.run, registered.fence).await?;
        let retire = end == StartupSlotEnd::Retire;
        let (slot_expiry, run_expiry): (OffsetDateTime, OffsetDateTime) = sqlx::query_as(
            "SELECT s.expires_at, r.lease_expires_at
             FROM coord.startup_read_slots s
             JOIN coord.tasks t ON t.tenant_id = s.tenant_id AND t.task_id = $6
             JOIN coord.task_runs r ON r.tenant_id = t.tenant_id AND r.task_id = t.task_id
             WHERE s.tenant_id = $1 AND s.principal_id = $2 AND s.session_id = $3
               AND s.sequence = $4::text::numeric AND s.kickoff_sha256 = $5
               AND NOT s.retired AND (s.consumed OR $9)
               AND t.task_project_version = $7 AND t.customer_binding_version = $8
               AND r.task_run_id = $10",
        )
        .bind(scope.tenant_id().0)
        .bind(scope.principal().0)
        .bind(slot.session_id)
        .bind(slot.sequence.to_string())
        .bind(slot.kickoff_sha256.as_slice())
        .bind(proof.task_id().0)
        .bind(registered.versions.0)
        .bind(registered.versions.1)
        .bind(retire)
        .bind(registered.run.0)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db)?
        .ok_or(ErrorCode::Forbidden)?;
        let deadline = slot_expiry.min(run_expiry).min(slot.expires_at);
        // R85 / issue #66: linearization point; the run and slot rows stay locked until commit.
        let checked_at = oauth_repo::recheck_startup_access(
            &mut txn,
            scope,
            registered.workspace,
            verify_access,
        )
        .await?;
        if deadline <= checked_at {
            return Err(ErrorCode::Forbidden);
        }
        if retire {
            sqlx::query(
                "UPDATE coord.startup_read_slots SET retired = true
                 WHERE tenant_id = $1 AND principal_id = $2 AND session_id = $3",
            )
            .bind(scope.tenant_id().0)
            .bind(scope.principal().0)
            .bind(slot.session_id)
            .execute(&mut *txn)
            .await
            .map_err(db)?;
        }
        txn.commit().await.map_err(db)
    }
}

// ponytail: compatibility for existing adapter callers; remove when those callers migrate.
pub use humaux_application::coordination::ClaimedTaskRun;

/// Proof that [`verify_task_run`] passed inside the caller's transaction. Fields are private:
/// that function is the only constructor, so holding one means the five §30.2 checks ran.
/// Neither `Copy` nor `Clone` (#86 items 5, 6): a consumer takes it by value, so one
/// verification backs at most one write, and a value moved into a write cannot be replayed into
/// another transaction from the same binding.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedTaskRun {
    task_id: TaskId,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
    lease_owner: PrincipalId,
}

impl VerifiedTaskRun {
    /// The run's task.
    pub fn task_id(&self) -> TaskId {
        self.task_id
    }

    /// The verified run.
    pub fn task_run_id(&self) -> TaskRunId {
        self.task_run_id
    }

    /// The token that matched the task's current `fencing_seq`.
    pub fn fencing_token(&self) -> FencingToken {
        self.fencing_token
    }

    /// The lease owner, equal to the verifying scope's principal.
    pub fn lease_owner(&self) -> PrincipalId {
        self.lease_owner
    }
}

fn db(_: sqlx::Error) -> ErrorCode {
    ErrorCode::DependencyUnavailable
}

fn lease_seconds(lease_ttl: Duration) -> Result<f64, ErrorCode> {
    if lease_ttl.is_zero() {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(lease_ttl.as_secs_f64())
}

async fn begin(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
) -> Result<Txn<'static>, ErrorCode> {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db)?;
    set_authorization_local(&mut txn, scope).await?;
    Ok(txn)
}

#[async_trait::async_trait]
impl LookupPublicationPort for RuntimeDbPool {
    async fn debit_lookup_publication(
        &self,
        scope: &AuthorizationScope,
        claim: &LookupPublicationClaim,
        limit: LookupUsage,
        select_prefix: &LookupDebit<'_>,
    ) -> Result<LookupUsage, ErrorCode> {
        let mut txn = begin(self, scope).await?;
        let proof = verify_task_run(&mut txn, scope, claim.run, claim.fence)
            .await
            .map_err(lookup_publication_error)?;
        if proof.task_id() != claim.task {
            return Err(ErrorCode::Forbidden);
        }
        let (items, tokens): (i64, i64) = sqlx::query_as(
            "SELECT r.lookup_published_items, r.lookup_published_token_bound
             FROM coord.task_runs r JOIN coord.tasks t USING (tenant_id, task_id)
             WHERE r.tenant_id = $1 AND r.task_run_id = $2 AND r.fencing_token = $3
               AND t.project_id = $4 AND t.task_project_version = $5 AND t.customer_binding_version = $6
             FOR UPDATE OF r",
        )
        .bind(scope.tenant_id().0)
        .bind(claim.run.0)
        .bind(claim.fence.0)
        .bind(claim.project)
        .bind(claim.project_version)
        .bind(claim.binding_version)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db)?
        .ok_or(ErrorCode::Forbidden)?;
        let remaining = LookupUsage {
            items: limit
                .items
                .saturating_sub(u32::try_from(items).map_err(|_| ErrorCode::Internal)?),
            tokens: limit
                .tokens
                .saturating_sub(u32::try_from(tokens).map_err(|_| ErrorCode::Internal)?),
        };
        let debit = select_prefix(remaining)?;
        if debit.items > remaining.items
            || debit.tokens > remaining.tokens
            || (debit.items == 0) != (debit.tokens == 0)
        {
            return Err(ErrorCode::Internal);
        }
        if debit.items != 0 {
            let updated = sqlx::query(
                "UPDATE coord.task_runs
                 SET lookup_published_items = lookup_published_items + $4,
                     lookup_published_token_bound = lookup_published_token_bound + $5
                 WHERE tenant_id = $1 AND task_run_id = $2 AND fencing_token = $3",
            )
            .bind(scope.tenant_id().0)
            .bind(claim.run.0)
            .bind(claim.fence.0)
            .bind(i64::from(debit.items))
            .bind(i64::from(debit.tokens))
            .execute(&mut *txn)
            .await
            .map_err(db)?;
            if updated.rows_affected() != 1 {
                return Err(ErrorCode::Forbidden);
            }
        }
        recheck_run_live_in_txn(&mut txn, scope, claim.run, claim.fence)
            .await
            .map_err(lookup_publication_error)?;
        txn.commit().await.map_err(db)?;
        Ok(debit)
    }
}

fn lookup_publication_error(code: ErrorCode) -> ErrorCode {
    match code {
        ErrorCode::NotFound | ErrorCode::Conflict => ErrorCode::Forbidden,
        _ => code,
    }
}

/// Inserts a task in `SUBMITTED` (§30.1) under the scope's tenant, carrying the wire's `description`
/// (ADR-0078 Q10), in the Unfiled project of the scope's only workspace (ADR-0102 D-D): a scope with zero or several
/// workspaces is `INVALID_INPUT`, since a submit names no project. The INSERT is `coord_task_repo`'s (D-A).
pub async fn submit(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    title: &str,
    description: &str,
) -> Result<TaskId, ErrorCode> {
    if title.trim().is_empty() || description.trim().is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    let mut txn = begin(pool, scope).await?;
    let project = coord_task_repo::unfiled_project_in_txn(&mut txn, scope).await?;
    let task_id =
        coord_task_repo::insert_task_in_txn(&mut txn, scope, title, description, project).await?;
    txn.commit().await.map_err(db)?;
    Ok(task_id)
}

/// Opens a lease on `task_id` for the scope's principal (§30.2). Allowed from `SUBMITTED`, or
/// from `CLAIMED` / `WORKING` once the open run's lease has expired on the DB clock; that run is
/// closed in the same transaction. The task moves to `CLAIMED`, `fencing_seq` increments, and
/// the new run carries the incremented value as its token.
pub async fn claim(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_id: TaskId,
    lease_ttl: Duration,
) -> Result<ClaimedTaskRun, ErrorCode> {
    let seconds = lease_seconds(lease_ttl)?;
    let mut txn = begin(pool, scope).await?;
    let (state, project): (String, Uuid) = sqlx::query_as(
        "SELECT state, project_id FROM coord.tasks WHERE task_id = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(task_id.0)
    .bind(scope.tenant_id().0)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    require_visible_task_project(&mut txn, scope, project).await?;
    match TaskState::from_db_str(&state).ok_or(ErrorCode::Internal)? {
        TaskState::Submitted | TaskState::Claimed | TaskState::Working => {}
        _ => return Err(ErrorCode::Conflict),
    }
    // A fresh statement under the row lock: sees every run the previous lock holder committed.
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM coord.task_runs \
         WHERE task_id = $1 AND finished_at IS NULL AND lease_expires_at > clock_timestamp())",
    )
    .bind(task_id.0)
    .fetch_one(&mut *txn)
    .await
    .map_err(db)?;
    if held {
        return Err(ErrorCode::Conflict);
    }
    sqlx::query(
        "UPDATE coord.task_runs SET finished_at = clock_timestamp() \
         WHERE task_id = $1 AND finished_at IS NULL",
    )
    .bind(task_id.0)
    .execute(&mut *txn)
    .await
    .map_err(db)?;
    let token: i64 = sqlx::query_scalar(
        "UPDATE coord.tasks SET state = $2, fencing_seq = fencing_seq + 1 \
         WHERE task_id = $1 RETURNING fencing_seq",
    )
    .bind(task_id.0)
    .bind(TaskState::Claimed.as_db_str())
    .fetch_one(&mut *txn)
    .await
    .map_err(db)?;
    let row = sqlx::query(
        "INSERT INTO coord.task_runs (tenant_id, task_id, lease_owner, lease_expires_at, fencing_token) \
         VALUES ($1, $2, $3, clock_timestamp() + make_interval(secs => $4), $5) \
         RETURNING task_run_id, lease_expires_at",
    )
    .bind(scope.tenant_id().0)
    .bind(task_id.0)
    .bind(scope.principal().0)
    .bind(seconds)
    .bind(token)
    .fetch_one(&mut *txn)
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok(ClaimedTaskRun {
        task_run_id: TaskRunId(row.get("task_run_id")),
        fencing_token: FencingToken(token),
        lease_expires_at: row.get("lease_expires_at"),
    })
}

#[async_trait::async_trait]
impl TaskCoordinationPort for RuntimeDbPool {
    async fn submit_task(
        &self,
        scope: &AuthorizationScope,
        title: &str,
        description: &str,
    ) -> Result<TaskId, ErrorCode> {
        submit(self, scope, title, description).await
    }

    async fn claim_task(
        &self,
        scope: &AuthorizationScope,
        task_id: TaskId,
        lease_ttl: Duration,
    ) -> Result<ClaimedTaskRun, ErrorCode> {
        claim(self, scope, task_id, lease_ttl).await
    }

    async fn heartbeat(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        lease_ttl: Duration,
    ) -> Result<OffsetDateTime, ErrorCode> {
        heartbeat(self, scope, run, token, lease_ttl).await
    }

    async fn complete(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        summary: &str,
    ) -> Result<(), ErrorCode> {
        complete(self, scope, run, token, summary).await
    }

    async fn fail(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
        token: FencingToken,
        summary: &str,
    ) -> Result<(), ErrorCode> {
        fail(self, scope, run, token, summary).await
    }

    async fn task_of_run(
        &self,
        scope: &AuthorizationScope,
        run: TaskRunId,
    ) -> Result<TaskId, ErrorCode> {
        task_of_run(self, scope, run).await
    }

    async fn handoff(
        &self,
        scope: &AuthorizationScope,
        command: &HandoffCommand,
    ) -> Result<HandoffReceipt, ErrorCode> {
        coord_task_repo::handoff(self, scope, command).await
    }
}

/// Extends a verified lease to DB-clock now + `lease_ttl` and moves `CLAIMED` to `WORKING`.
/// Returns the new expiry.
pub async fn heartbeat(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
    lease_ttl: Duration,
) -> Result<OffsetDateTime, ErrorCode> {
    let seconds = lease_seconds(lease_ttl)?;
    let mut txn = begin(pool, scope).await?;
    let run = lock_and_verify(&mut txn, scope, task_run_id, fencing_token).await?;
    let expires: OffsetDateTime = sqlx::query_scalar(
        "UPDATE coord.task_runs SET lease_expires_at = clock_timestamp() + make_interval(secs => $2) \
         WHERE task_run_id = $1 RETURNING lease_expires_at",
    )
    .bind(task_run_id.0)
    .bind(seconds)
    .fetch_one(&mut *txn)
    .await
    .map_err(db)?;
    sqlx::query("UPDATE coord.tasks SET state = $2 WHERE task_id = $1 AND state = $3")
        .bind(run.task_id.0)
        .bind(TaskState::Working.as_db_str())
        .bind(TaskState::Claimed.as_db_str())
        .execute(&mut *txn)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    Ok(expires)
}

/// Closes a verified run recording `summary` as its outcome, moves its task to `COMPLETED` and bumps its
/// `authorization_epoch`.
pub async fn complete(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
    summary: &str,
) -> Result<(), ErrorCode> {
    close(
        pool,
        scope,
        task_run_id,
        fencing_token,
        summary,
        TaskRunOutcome::Completed,
    )
    .await
}

/// Closes a verified run recording `summary` as its outcome, moves its task to `FAILED` and bumps its
/// `authorization_epoch`.
pub async fn fail(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
    summary: &str,
) -> Result<(), ErrorCode> {
    close(
        pool,
        scope,
        task_run_id,
        fencing_token,
        summary,
        TaskRunOutcome::Failed,
    )
    .await
}

/// The task a run belongs to, read under the scope's tenant; [`ErrorCode::NotFound`] if the run is absent or in another
/// tenant. ADR-0078 Q10: the wire names `task_id` next to `task_run_id`, and the gateway refuses a pair that disagrees
/// before it asks for any write. Sound without a lock because `task_runs.task_id` is never updated.
pub async fn task_of_run(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
) -> Result<TaskId, ErrorCode> {
    let mut txn = begin(pool, scope).await?;
    let task_id: Uuid = sqlx::query_scalar(
        "SELECT task_id FROM coord.task_runs WHERE task_run_id = $1 AND tenant_id = $2",
    )
    .bind(task_run_id.0)
    .bind(scope.tenant_id().0)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    txn.commit().await.map_err(db)?;
    Ok(TaskId(task_id))
}

async fn close(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
    summary: &str,
    outcome: TaskRunOutcome,
) -> Result<(), ErrorCode> {
    if summary.trim().is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    let mut txn = begin(pool, scope).await?;
    let run = lock_and_verify(&mut txn, scope, task_run_id, fencing_token).await?;
    sqlx::query(
        "UPDATE coord.task_runs SET finished_at = clock_timestamp(), outcome_summary = $2 \
         WHERE task_run_id = $1",
    )
    .bind(task_run_id.0)
    .bind(summary)
    .execute(&mut *txn)
    .await
    .map_err(db)?;
    let state = match outcome {
        TaskRunOutcome::Completed => TaskState::Completed,
        TaskRunOutcome::Failed => TaskState::Failed,
    };
    // ADR-0046 D-C / migration 0173 §3: closing a task invalidates every task-binding grant issued
    // under its previous epoch, so a terminal transition bumps it. claim, re-claim and heartbeat do
    // not: they change the executor, not the task's authority.
    sqlx::query(
        "UPDATE coord.tasks SET state = $2, \
         authorization_epoch = authorization_epoch + 1 \
         WHERE task_id = $1",
    )
    .bind(run.task_id.0)
    .bind(state.as_db_str())
    .execute(&mut *txn)
    .await
    .map_err(db)?;
    txn.commit().await.map_err(db)
}

/// Takes the run's task row FOR UPDATE (the lock [`claim`] takes), then verifies in a fresh
/// statement so the judgement reads the lease as the last lock holder committed it.
async fn lock_and_verify(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
) -> Result<VerifiedTaskRun, ErrorCode> {
    let project = sqlx::query_scalar(
        "SELECT project_id FROM coord.tasks \
         WHERE task_id = (SELECT task_id FROM coord.task_runs WHERE task_run_id = $1) FOR UPDATE",
    )
    .bind(task_run_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    require_visible_task_project(txn, scope, project).await?;
    verify_task_run(txn, scope, task_run_id, fencing_token).await
}

// ADR-0102 D-A: check the project after locking the task row shared with project moves.
async fn require_visible_task_project(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    project: Uuid,
) -> Result<(), ErrorCode> {
    let workspaces: Vec<Uuid> = scope
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect();
    let visible = sqlx::query_scalar("SELECT private.declared_project_visible($1, $2, $3)")
        .bind(scope.tenant_id().0)
        .bind(project)
        .bind(&workspaces)
        .fetch_one(&mut **txn)
        .await
        .map_err(db)?;
    if visible {
        Ok(())
    } else {
        Err(ErrorCode::NotFound)
    }
}

/// §30.2 verification port, run inside the caller's transaction (which carries the scope's
/// tenant GUCs and runs at READ COMMITTED). Passes only if the run is in the scope's tenant, is
/// not finished, its lease is unexpired on the DB clock at the judging statement, its
/// `lease_owner` is the scope's principal, and `fencing_token` equals both the run's token and
/// the task's current `fencing_seq`. Holds the task row FOR SHARE until the caller's transaction
/// ends, so no claim, heartbeat or close of that task can commit in between.
///
/// Two statements, in this order (#76): the task row is locked in a statement of its own, then a
/// fresh statement reads the run, the task and `clock_timestamp()` and judges. One statement
/// that joined the run and waited for the lock would, after a wait, re-read only the locked task
/// row (PostgreSQL's READ COMMITTED re-check) and keep the run version from its first snapshot,
/// so a run closed by the lock's previous holder could still verify.
///
/// The lock does not stop time: a caller that blocks after this call (a quota window lock, say)
/// must end with [`recheck_run_live_in_txn`] as its last statement before COMMIT.
///
/// # Lock order
///
/// The task row is the only lock this function takes, and it takes it first, as [`claim`],
/// [`heartbeat`], [`complete`] and [`fail`] do (FOR UPDATE, via `lock_and_verify` for the last
/// three). No coord operation takes another lock after the task row, so none can close a cycle
/// with this one; a caller takes its own other blocking locks (the quota window, say) after it.
///
/// # Deadlock warning
///
/// While the caller's transaction holds that FOR SHARE, the caller must not await a pool-level
/// coord operation on the same task ([`claim`], [`heartbeat`], [`complete`], [`fail`]): each one
/// opens its own connection and waits for FOR UPDATE on the row this transaction holds, while
/// this transaction waits for the awaited call. PostgreSQL sees one blocked backend, not a cycle,
/// so it never breaks this app-level deadlock (#86 item 6).
pub async fn verify_task_run(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
) -> Result<VerifiedTaskRun, ErrorCode> {
    // Statement 1: the lock only. `task_runs.task_id` never changes, so the subselect's snapshot is
    // enough to name the row; no row means the run is absent (or another tenant's) and nothing is held.
    sqlx::query(
        "SELECT 1 FROM coord.tasks \
         WHERE task_id = (SELECT task_id FROM coord.task_runs WHERE task_run_id = $1 AND tenant_id = $2) \
           AND tenant_id = $2 \
         FOR SHARE",
    )
    .bind(task_run_id.0)
    .bind(scope.tenant_id().0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    // Statement 2: a new snapshot taken after the lock was granted, so it sees whatever the previous lock holder
    // committed to the run.
    let row = sqlx::query(
        "SELECT r.task_id, r.lease_owner, r.fencing_token, t.fencing_seq, \
                r.finished_at IS NOT NULL AS finished, \
                r.lease_expires_at > clock_timestamp() AS live \
         FROM coord.task_runs r \
         JOIN coord.tasks t ON t.task_id = r.task_id AND t.tenant_id = r.tenant_id \
         WHERE r.task_run_id = $1 AND r.tenant_id = $2",
    )
    .bind(task_run_id.0)
    .bind(scope.tenant_id().0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    let lease_owner: Option<Uuid> = row.get("lease_owner");
    let run_token: Option<i64> = row.get("fencing_token");
    let fencing_seq: i64 = row.get("fencing_seq");
    let finished: bool = row.get("finished");
    let live: Option<bool> = row.get("live");
    if lease_owner != Some(scope.principal().0) {
        return Err(ErrorCode::Forbidden);
    }
    if finished {
        return Err(ErrorCode::Conflict);
    }
    if live != Some(true) {
        return Err(ErrorCode::Conflict);
    }
    if run_token != Some(fencing_token.0) || fencing_seq != fencing_token.0 {
        return Err(ErrorCode::Conflict);
    }
    Ok(VerifiedTaskRun {
        task_id: TaskId(row.get("task_id")),
        task_run_id,
        fencing_token,
        lease_owner: scope.principal(),
    })
}

/// §34.0.1 / ADR-0078 D-D: the last statement before COMMIT of a transaction that wrote under a run
/// [`verify_task_run`] passed in this same transaction (#91). One fresh statement on the DB clock:
/// the run is still open, its lease is still unexpired, its owner is the scope's principal and its
/// token equals both the run's and the task's current `fencing_seq`; otherwise
/// [`ErrorCode::Conflict`], and the caller returns without committing so everything it wrote rolls
/// back. Takes no lock: the FOR SHARE from [`verify_task_run`] already keeps the owner, the token
/// and the open state from changing, so only the lease deadline can have moved, and only time moves it.
///
/// Call it after the caller's last statement that can wait (quota finish, audits, receipt); a
/// statement that runs after it can wait again. The ids are the pair the caller verified, not a proof
/// value: the carrier insert consumes that proof by value.
pub async fn recheck_run_live_in_txn(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    task_run_id: TaskRunId,
    fencing_token: FencingToken,
) -> Result<(), ErrorCode> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM coord.task_runs r \
         JOIN coord.tasks t ON t.task_id = r.task_id AND t.tenant_id = r.tenant_id \
         WHERE r.task_run_id = $1 AND r.tenant_id = $2 AND r.lease_owner = $3 \
           AND r.finished_at IS NULL AND r.lease_expires_at > clock_timestamp() \
           AND r.fencing_token = $4 AND t.fencing_seq = $4)",
    )
    .bind(task_run_id.0)
    .bind(scope.tenant_id().0)
    .bind(scope.principal().0)
    .bind(fencing_token.0)
    .fetch_one(&mut **txn)
    .await
    .map_err(db)?;
    if live {
        Ok(())
    } else {
        Err(ErrorCode::Conflict)
    }
}
