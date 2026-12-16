//! `adapters::tests::coord_task_run` — M29 T04a gates G-T04a-1..5: §30.2 lease expiry, fencing token, lease owner, the
//!   §30.1 state closed set (§78.2) and the ADR-0046 epoch bump on close, plus G-T04a-6..8 (#76): the verification
//!   judges the run after the task lock is held, and the write-time recheck; against a real Postgres.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-testkit, postgres, sqlx, tokio]; services=[PostgreSQL(any)
//!   r=[coord.task_runs_one_open_lease_per_task, coord.workspace_unfiled_projects]
//!   w=[control.tenants, control.workspaces, coord.task_runs, coord.tasks],
//!   PostgreSQL(role_gateway)];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::coord_repo, adapters::postgres, adapters::retrieve,
//!   domain::coordination, domain::error, domain::identity, domain::ids, humaux-testkit, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [each handle owns a throwaway control.tenants row and one workspace (ADR-0102 D-D: submit places a task
//!   in its workspace's Unfiled project) and purges the tenant on drop; lease expiry is
//!   moved on the DB clock by SQL, never by sleeping; every rejection case has a passing positive control in the same
//!   test; a two-connection test proves its block through pg_blocking_pids, never a timed sleep; no DSN or
//!   unreachable DB goes through the §79.2 three-state skip]
//! Spec: Baseline §30.1; §30.2; §78.2; §79.2; §80.1; ADR-0046 D-C; ADR-0103 D-A
//!
//! Runs on the real `coord.tasks` / `coord.task_runs` (migration 0248) through `role_gateway`, rows
//! scoped to a tenant this file creates (the repo's DB-lane convention, as in `jobs_claim.rs`).
//! `verify_task_run` is called inside a test-owned `role_gateway` transaction that carries only the
//! tenant GUC, the way T04c's caller will hold it. G-T04a-6/7 run the two connections of #76 on scoped threads: the
//! owner connection plays the close (or the held verification) and the test waits until PostgreSQL itself reports the
//! other backend blocked on it.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use humaux_adapters::coord_repo::{self, VerifiedTaskRun};
use humaux_adapters::postgres::{PoolSettings, RuntimeDbPool};
use humaux_adapters::retrieve;
use humaux_domain::coordination::{FencingToken, TaskKind, TaskRunId, TaskState};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TaskId, TenantId, WorkspaceId};
use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use sqlx::postgres::PgPoolOptions;
use sqlx::types::Uuid;

/// Test-local lease length; long enough that no test run reaches it on its own.
const TTL: Duration = Duration::from_secs(300);

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

struct Handle {
    rt: tokio::runtime::Runtime,
    gateway: RuntimeDbPool,
    /// Plain `role_gateway` pool for caller-owned transactions around `verify_task_run`.
    raw: sqlx::Pool<sqlx::Postgres>,
    admin: Client,
    /// Owner DSN, for the extra owner connections of the two-connection tests.
    admin_dsn: String,
    tenant_id: Uuid,
    /// The tenant's only workspace, the one every [`scope`] holds.
    workspace_id: Uuid,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // Catalog-driven: the tenant's tasks, runs, Unfiled project (with its slots and marker) and workspace go in FK order.
        let purged = purge_tenant_fixture_sql(&self.tenant_id.to_string())
            .and_then(|sql| self.admin.batch_execute(&sql).map_err(|e| e.to_string()));
        if let Err(error) = purged {
            eprintln!(
                "coord_task_run cleanup failed for tenant {}: {error}",
                self.tenant_id
            );
        }
    }
}

struct CoordFixture;

impl DbIntegrationFixture for CoordFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(any) — open a role-scoped PG connection/pool for this test
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let migrated: bool = admin
            .query_one(
                "SELECT to_regclass('coord.task_runs_one_open_lease_per_task') IS NOT NULL",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !migrated {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "missing object: coord.task_runs_one_open_lease_per_task (migration 0248)"
                    .to_string(),
            ));
        }
        let tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"e2e-fixture coord_task_run.rs throwaway tenant"],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let workspace_id: Uuid = admin
            .query_one(
                "INSERT INTO control.workspaces (tenant_id, name) VALUES ($1, 'w') RETURNING workspace_id",
                &[&tenant_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let gateway_dsn = dsn_as_role(&dsn, "role_gateway");
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let gateway = rt
            // dep: PostgreSQL(role_gateway) — the fixture's two-connection-capped gateway pool
            .block_on(RuntimeDbPool::connect_with(
                &gateway_dsn,
                &PoolSettings {
                    max_connections: 2,
                    min_connections: 0,
                    acquire_timeout: Duration::from_secs(10),
                    idle_timeout: Duration::from_secs(60),
                    max_lifetime: Duration::from_secs(600),
                    statement_timeout: Duration::from_secs(30),
                    idle_in_transaction_timeout: Duration::from_secs(30),
                    application_name: "coord_task_run".to_owned(),
                },
            ))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let raw = rt
            // dep: PostgreSQL(role_gateway) — the fixture's two-connection-capped raw pool
            .block_on(
                PgPoolOptions::new()
                    .max_connections(2)
                    .connect(&gateway_dsn),
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        // #273 F4: assert the caps from the pools themselves (not from the literals above), so a revert to the default
        // 10-connection pools is a red fixture instead of a `too many clients` red under concurrency.
        let (gateway_cap, _) = retrieve::query_log_limits(&gateway);
        assert_eq!(gateway_cap, 2, "gateway fixture pool max_connections");
        assert_eq!(
            raw.options().get_max_connections(),
            2,
            "raw fixture pool max_connections"
        );
        Ok(Handle {
            rt,
            gateway,
            raw,
            admin,
            admin_dsn: dsn,
            tenant_id,
            workspace_id,
        })
    }
}

/// A scope of `tenant` holding the one `workspace`.
fn scope_in(tenant: Uuid, workspace: Uuid) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId::new(),
        None,
        BoundedSet::new([WorkspaceId(workspace)]).expect("one workspace"),
    )
}

/// A fresh principal in the fixture tenant's workspace.
fn scope(h: &Handle) -> AuthorizationScope {
    scope_in(h.tenant_id, h.workspace_id)
}

fn submit(h: &Handle, s: &AuthorizationScope) -> TaskId {
    h.rt.block_on(coord_repo::submit(
        &h.gateway,
        s,
        "coord_task_run",
        "coord_task_run description",
    ))
    .expect("submit")
}

fn claim(
    h: &Handle,
    s: &AuthorizationScope,
    task: TaskId,
) -> Result<coord_repo::ClaimedTaskRun, ErrorCode> {
    h.rt.block_on(coord_repo::claim(&h.gateway, s, task, TTL))
}

fn heartbeat(
    h: &Handle,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<(), ErrorCode> {
    h.rt.block_on(coord_repo::heartbeat(&h.gateway, s, run, token, TTL))
        .map(|_| ())
}

fn complete(
    h: &Handle,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<(), ErrorCode> {
    h.rt.block_on(coord_repo::complete(
        &h.gateway,
        s,
        run,
        token,
        "coord_task_run summary",
    ))
}

fn fail(
    h: &Handle,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<(), ErrorCode> {
    h.rt.block_on(coord_repo::fail(
        &h.gateway,
        s,
        run,
        token,
        "coord_task_run summary",
    ))
}

/// A `role_gateway` transaction carrying the scope's tenant GUC, the shape every caller of the port holds.
async fn begin_scoped(
    raw: &sqlx::Pool<sqlx::Postgres>,
    s: &AuthorizationScope,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    // dep: PostgreSQL(any) — transaction entry for the verify call
    let mut txn = raw.begin().await.expect("begin");
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(s.tenant_id().0.to_string())
        .execute(&mut *txn)
        .await
        .expect("tenant GUC");
    txn
}

/// `verify_task_run` in its own scoped transaction, rolled back when it returns.
async fn verify_once(
    raw: &sqlx::Pool<sqlx::Postgres>,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<VerifiedTaskRun, ErrorCode> {
    let mut txn = begin_scoped(raw, s).await;
    let out = coord_repo::verify_task_run(&mut txn, s, run, token).await;
    txn.rollback().await.expect("rollback");
    out
}

/// `verify_task_run` inside a caller-owned transaction carrying the scope's tenant GUC.
fn verify(
    h: &Handle,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<VerifiedTaskRun, ErrorCode> {
    h.rt.block_on(verify_once(&h.raw, s, run, token))
}

/// `recheck_run_live_in_txn` in its own scoped transaction, rolled back when it returns.
fn recheck(
    h: &Handle,
    s: &AuthorizationScope,
    run: TaskRunId,
    token: FencingToken,
) -> Result<(), ErrorCode> {
    h.rt.block_on(async {
        let mut txn = begin_scoped(&h.raw, s).await;
        let out = coord_repo::recheck_run_live_in_txn(&mut txn, s, run, token).await;
        txn.rollback().await.expect("rollback");
        out
    })
}

/// Moves the run's lease into the past on the DB clock (no sleep).
fn expire(h: &mut Handle, run: TaskRunId) {
    let n = h
        .admin
        .execute(
            "UPDATE coord.task_runs SET lease_expires_at = clock_timestamp() - interval '1 second' \
             WHERE task_run_id = $1",
            &[&run.0],
        )
        .expect("expire lease");
    assert_eq!(n, 1, "exactly the one run is expired");
}

fn task_state(h: &mut Handle, task: TaskId) -> String {
    h.admin
        .query_one(
            "SELECT state FROM coord.tasks WHERE task_id = $1",
            &[&task.0],
        )
        .expect("task row")
        .get(0)
}

fn task_epoch(h: &mut Handle, task: TaskId) -> i64 {
    h.admin
        .query_one(
            "SELECT authorization_epoch FROM coord.tasks WHERE task_id = $1",
            &[&task.0],
        )
        .expect("task row")
        .get(0)
}

/// G-T04a-1: a lease past `lease_expires_at` on the DB clock fails verification, heartbeat and
/// close.
#[test]
fn g_t04a_1_expired_lease_fails_verification() {
    run_db_fixture::<CoordFixture, _>("g_t04a_1_expired_lease_fails_verification", |mut h| {
        let a = scope(&h);
        let task = submit(&h, &a);
        let run = claim(&h, &a, task).expect("claim");
        let verified = verify(&h, &a, run.task_run_id, run.fencing_token).expect("live lease");
        assert_eq!(verified.task_id(), task);
        assert_eq!(verified.lease_owner(), a.principal());

        expire(&mut h, run.task_run_id);
        assert_eq!(
            verify(&h, &a, run.task_run_id, run.fencing_token),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(
            heartbeat(&h, &a, run.task_run_id, run.fencing_token),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(
            complete(&h, &a, run.task_run_id, run.fencing_token),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(task_state(&mut h, task), "CLAIMED");
    });
}

/// G-T04a-2: after a re-claim, the previous token is rejected on both the old run and the new
/// one; the new token works.
#[test]
fn g_t04a_2_reclaim_rejects_old_token() {
    run_db_fixture::<CoordFixture, _>("g_t04a_2_reclaim_rejects_old_token", |mut h| {
        let a = scope(&h);
        let b = scope(&h);
        let task = submit(&h, &a);
        let first = claim(&h, &a, task).expect("first claim");
        assert_eq!(
            claim(&h, &b, task),
            Err(ErrorCode::Conflict),
            "a live lease is not claimable"
        );

        expire(&mut h, first.task_run_id);
        let second = claim(&h, &a, task).expect("re-claim after expiry");
        assert!(second.fencing_token > first.fencing_token);
        assert_ne!(second.task_run_id, first.task_run_id);

        let old = first.fencing_token;
        for run in [first.task_run_id, second.task_run_id] {
            assert_eq!(verify(&h, &a, run, old), Err(ErrorCode::Conflict));
            assert_eq!(heartbeat(&h, &a, run, old), Err(ErrorCode::Conflict));
            assert_eq!(complete(&h, &a, run, old), Err(ErrorCode::Conflict));
        }

        heartbeat(&h, &a, second.task_run_id, second.fencing_token).expect("current heartbeat");
        assert_eq!(task_state(&mut h, task), "WORKING");
        verify(&h, &a, second.task_run_id, second.fencing_token).expect("current token");
        complete(&h, &a, second.task_run_id, second.fencing_token).expect("current complete");
        assert_eq!(task_state(&mut h, task), "COMPLETED");
    });
}

/// G-T04a-3: a caller other than `lease_owner` is rejected, and so is another tenant; the owner
/// passes.
#[test]
fn g_t04a_3_non_owner_rejected() {
    run_db_fixture::<CoordFixture, _>("g_t04a_3_non_owner_rejected", |mut h| {
        let a = scope(&h);
        let b = scope(&h);
        let foreign = scope_in(TenantId::new().0, WorkspaceId::new().0);
        let task = submit(&h, &a);
        let run = claim(&h, &a, task).expect("claim");
        let owner: Uuid = h
            .admin
            .query_one(
                "SELECT lease_owner FROM coord.task_runs WHERE task_run_id = $1",
                &[&run.task_run_id.0],
            )
            .expect("run row")
            .get(0);
        assert_eq!(owner, a.principal().0, "lease_owner is the scope principal");

        let (id, token) = (run.task_run_id, run.fencing_token);
        assert_eq!(verify(&h, &b, id, token), Err(ErrorCode::Forbidden));
        assert_eq!(heartbeat(&h, &b, id, token), Err(ErrorCode::Forbidden));
        assert_eq!(complete(&h, &b, id, token), Err(ErrorCode::Forbidden));
        assert_eq!(fail(&h, &b, id, token), Err(ErrorCode::Forbidden));
        assert_eq!(verify(&h, &foreign, id, token), Err(ErrorCode::NotFound));

        verify(&h, &a, id, token).expect("owner verifies");
        fail(&h, &a, id, token).expect("owner fails the run");
        assert_eq!(task_state(&mut h, task), "FAILED");
    });
}

/// G-M18-24 (kind only): compare the deployed CHECK before exercising the submit path.
#[test]
fn g_m18_24_task_kind_matches_db() {
    run_db_fixture::<CoordFixture, _>("g_m18_24_task_kind_matches_db", |mut h| {
        let def: String = h
            .admin
            .query_one(
                "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c \
                 JOIN pg_attribute a ON a.attrelid = c.conrelid AND c.conkey = ARRAY[a.attnum] \
                 WHERE c.conrelid = 'coord.tasks'::regclass AND c.conname = 'tasks_kind_check' \
                   AND c.contype = 'c' AND c.convalidated AND a.attname = 'kind' AND a.attnotnull",
                &[],
            )
            .expect("validated tasks_kind_check on coord.tasks.kind NOT NULL")
            .get(0);
        let db: BTreeSet<_> = def.split('\'').skip(1).step_by(2).collect();
        let rust: BTreeSet<_> = TaskKind::ALL.into_iter().map(TaskKind::as_db_str).collect();
        assert_eq!(
            db, rust,
            "G-M18-24 tasks_kind_check vs TaskKind::ALL: {def}"
        );
        assert_eq!(rust.len(), TaskKind::ALL.len(), "distinct kind labels");
        assert_eq!(rust, BTreeSet::from(["WORK", "GROUP", "MILESTONE"]));

        let task = submit(&h, &scope(&h));
        let submitted: String = h
            .admin
            .query_one(
                "SELECT kind FROM coord.tasks WHERE task_id = $1",
                &[&task.0],
            )
            .expect("submitted task")
            .get(0);
        assert_eq!(submitted, "WORK");
        for (kind, label) in [
            (TaskKind::Work, "WORK"),
            (TaskKind::Group, "GROUP"),
            (TaskKind::Milestone, "MILESTONE"),
        ] {
            let stored: String = h
                .admin
                .query_one(
                    "UPDATE coord.tasks SET kind = $2 WHERE task_id = $1 RETURNING kind",
                    &[&task.0, &kind.as_db_str()],
                )
                .expect("valid task kind")
                .get(0);
            assert_eq!(stored, label);
            assert_eq!(TaskKind::from_db_str(&stored), Some(kind));
        }
        let default: String = h
            .admin
            .query_one(
                "UPDATE coord.tasks SET kind = DEFAULT WHERE task_id = $1 RETURNING kind",
                &[&task.0],
            )
            .expect("task kind default")
            .get(0);
        assert_eq!(default, "WORK");
        assert_eq!(TaskKind::from_db_str("work"), None);
        let error = h
            .admin
            .execute(
                "UPDATE coord.tasks SET kind = 'work' WHERE task_id = $1",
                &[&task.0],
            )
            .expect_err("lowercase kind");
        assert_eq!(
            error.as_db_error().and_then(|e| e.constraint()),
            Some("tasks_kind_check")
        );
    });
}

#[test]
fn task_parent_scope_and_legacy_submit() {
    run_db_fixture::<CoordFixture, _>("task_parent_scope_and_legacy_submit", |mut h| {
        let other = CoordFixture::isolate().expect("second tenant");
        assert_ne!(h.tenant_id, other.tenant_id);
        let child = submit(&h, &scope(&h)).0;
        let group = submit(&h, &scope(&h)).0;
        let foreign = submit(&other, &scope(&other)).0;
        let mut tx = h.admin.transaction().expect("fixture-only task links");
        let assert_work = |tx: &mut postgres::Transaction<'_>, parent: Option<Uuid>| {
            let row = tx
                .query_one(
                    "SELECT t.state, t.kind, t.parent_task_id FROM coord.tasks t \
                     JOIN coord.workspace_unfiled_projects u USING (tenant_id, project_id) \
                     WHERE t.task_id = $1 AND t.tenant_id = $2 AND u.workspace_id = $3",
                    &[&child, &h.tenant_id, &h.workspace_id],
                )
                .expect("submitted task in its workspace's Unfiled project");
            assert_eq!(row.get::<_, String>(0), "SUBMITTED");
            assert_eq!(row.get::<_, String>(1), "WORK");
            assert_eq!(row.get::<_, Option<Uuid>>(2), parent);
        };
        assert_work(&mut tx, None);
        for (task, tenant) in [(group, h.tenant_id), (foreign, other.tenant_id)] {
            assert_eq!(
                tx.execute(
                    "UPDATE coord.tasks SET kind = 'GROUP' \
                     WHERE task_id = $1 AND tenant_id = $2 AND parent_task_id IS NULL",
                    &[&task, &tenant],
                )
                .expect("root group"),
                1
            );
        }
        let link = "UPDATE coord.tasks SET parent_task_id = $2 WHERE task_id = $1";
        assert_eq!(tx.execute(link, &[&child, &group]).expect("same tenant"), 1);
        assert_work(&mut tx, Some(group));

        for (parent, state, constraint, case) in [
            (foreign, "23503", "tasks_parent_fkey", "cross-tenant GROUP"),
            (Uuid::nil(), "23503", "tasks_parent_fkey", "missing parent"),
            (child, "23514", "tasks_parent_not_self", "self-parent"),
        ] {
            let error = tx
                .transaction()
                .expect("savepoint")
                .execute(link, &[&child, &parent])
                .expect_err(case);
            let db = error.as_db_error().expect("Postgres rejection");
            assert_eq!(db.code().code(), state, "{case}");
            assert_eq!(db.constraint(), Some(constraint), "{case}");
        }
        let error = tx
            .transaction()
            .expect("savepoint")
            .execute("DELETE FROM coord.tasks WHERE task_id = $1", &[&group])
            .expect_err("cannot delete a referenced group");
        let db = error.as_db_error().expect("Postgres rejection");
        assert_eq!(db.code().code(), "23503");
        assert_eq!(db.constraint(), Some("tasks_parent_fkey"));
        assert_work(&mut tx, Some(group));
        assert_eq!(
            tx.execute(link, &[&child, &None::<Uuid>])
                .expect("clear parent"),
            1
        );
        assert_work(&mut tx, None);
        tx.rollback()
            .expect("discard fixture links before tenant purge");
    });
}

/// G-T04a-4 (§78.2): the `tasks_state_check` labels equal `TaskState::ALL` as a set, and every
/// label round-trips.
#[test]
fn g_t04a_4_task_state_closed_set_matches_db() {
    run_db_fixture::<CoordFixture, _>("g_t04a_4_task_state_closed_set_matches_db", |mut h| {
        let def: String = h
            .admin
            .query_one(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
                 WHERE conrelid = 'coord.tasks'::regclass AND conname = 'tasks_state_check'",
                &[],
            )
            .expect("tasks_state_check")
            .get(0);
        let db: BTreeSet<&str> = def.split('\'').skip(1).step_by(2).collect();
        let rust: BTreeSet<&str> = TaskState::ALL.iter().map(|s| s.as_db_str()).collect();
        assert_eq!(rust.len(), TaskState::ALL.len(), "distinct spellings");
        assert_eq!(
            db, rust,
            "CHECK labels vs TaskState::ALL; constraint: {def}"
        );
        for label in &db {
            let state = TaskState::from_db_str(label).expect("label maps to a variant");
            assert_eq!(state.as_db_str(), *label);
        }
        let default: String = h
            .admin
            .query_one(
                "SELECT pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d \
                 JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum \
                 WHERE d.adrelid = 'coord.tasks'::regclass AND a.attname = 'state'",
                &[],
            )
            .expect("state default")
            .get(0);
        assert!(
            default.contains(&format!("'{}'", TaskState::Submitted.as_db_str())),
            "state defaults to SUBMITTED: {default}"
        );
    });
}

/// G-T04a-5 (ADR-0046 D-C, migration 0173 §3): complete and fail each bump `authorization_epoch` by
/// exactly one, each on its own task; claim, heartbeat and re-claim leave it unchanged.
#[test]
fn g_t04a_5_terminal_close_bumps_authorization_epoch() {
    run_db_fixture::<CoordFixture, _>(
        "g_t04a_5_terminal_close_bumps_authorization_epoch",
        |mut h| {
            let a = scope(&h);
            for outcome in [TaskState::Completed, TaskState::Failed] {
                let task = submit(&h, &a);
                let before = task_epoch(&mut h, task);
                let first = claim(&h, &a, task).expect("claim");
                heartbeat(&h, &a, first.task_run_id, first.fencing_token).expect("heartbeat");
                expire(&mut h, first.task_run_id);
                let run = claim(&h, &a, task).expect("re-claim");
                assert_eq!(
                    task_epoch(&mut h, task),
                    before,
                    "claim, heartbeat and re-claim keep the epoch"
                );
                let closed = match outcome {
                    TaskState::Completed => complete(&h, &a, run.task_run_id, run.fencing_token),
                    _ => fail(&h, &a, run.task_run_id, run.fencing_token),
                };
                closed.expect("owner closes the run");
                assert_eq!(
                    task_epoch(&mut h, task),
                    before + 1,
                    "{} bumps the epoch by exactly one",
                    outcome.as_db_str()
                );
                assert_eq!(task_state(&mut h, task), outcome.as_db_str());
            }
        },
    );
}

/// Include indirect waiters: a second claimant can queue behind the first claimant's tuple lock.
fn wait_blocked_by(admin: &mut Client, pid: i32, minimum: i64, timeout: Duration) {
    let give_up = Instant::now() + timeout;
    loop {
        let count: i64 = admin
            .query_one(
                "WITH RECURSIVE waiters(pid) AS (SELECT $1::int UNION \
                 SELECT a.pid FROM pg_stat_activity a JOIN waiters w \
                 ON w.pid = ANY(pg_blocking_pids(a.pid))) SELECT count(*) - 1 FROM waiters",
                &[&pid],
            )
            .expect("pg_blocking_pids")
            .get(0);
        if count >= minimum {
            return;
        }
        assert!(
            Instant::now() < give_up,
            "expected at least {minimum} backends blocked on pid {pid}, saw {count}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn legacy_blocked_stops_queued_claims() {
    run_db_fixture::<CoordFixture, _>("legacy_blocked_stops_queued_claims", |mut h| {
        let a = scope(&h);
        let b = scope(&h);
        let task = submit(&h, &a);
        let (rt, raw, gateway) = (&h.rt, &h.raw, &h.gateway);
        std::thread::scope(|s| {
            let mut gate = rt.block_on(begin_scoped(raw, &a));
            let pid: i32 = rt
                .block_on(
                    sqlx::query_scalar(
                        "UPDATE coord.tasks SET state = 'BLOCKED' \
                         WHERE task_id = $1 AND state = 'SUBMITTED' RETURNING pg_backend_pid()",
                    )
                    .bind(task.0)
                    .fetch_one(&mut *gate),
                )
                .expect("seed legacy row under lock");
            let first = s.spawn(|| rt.block_on(coord_repo::claim(gateway, &a, task, TTL)));
            let second = s.spawn(|| rt.block_on(coord_repo::claim(gateway, &b, task, TTL)));
            wait_blocked_by(&mut h.admin, pid, 2, Duration::from_secs(15));
            rt.block_on(gate.commit()).expect("publish BLOCKED");
            assert_eq!(
                first.join().expect("first claimant"),
                Err(ErrorCode::Conflict)
            );
            assert_eq!(
                second.join().expect("second claimant"),
                Err(ErrorCode::Conflict)
            );
        });

        let hidden = scope_in(h.tenant_id, WorkspaceId::new().0);
        let foreign = scope_in(TenantId::new().0, WorkspaceId::new().0);
        for caller in [&hidden, &foreign] {
            assert_eq!(claim(&h, caller, task), Err(ErrorCode::NotFound));
        }
        let submitter_elsewhere = AuthorizationScope::new(
            a.tenant_id(),
            a.principal(),
            a.user_id(),
            hidden.allowed_workspace_ids().clone(),
        );
        assert_eq!(
            claim(&h, &submitter_elsewhere, task),
            Err(ErrorCode::NotFound)
        );
        let row = h.admin.query_one(
            "SELECT state, fencing_seq, (SELECT count(*) FROM coord.task_runs WHERE task_id = $1) \
             FROM coord.tasks WHERE task_id = $1",
            &[&task.0],
        ).expect("legacy task");
        assert_eq!(row.get::<_, String>(0), "BLOCKED");
        assert_eq!(row.get::<_, i64>(1), 0);
        assert_eq!(row.get::<_, i64>(2), 0);

        let ready = submit(&h, &a);
        let run = claim(&h, &b, ready).expect("ordinary submitted task");
        assert_eq!(run.fencing_token, FencingToken(1));
        complete(&h, &b, run.task_run_id, run.fencing_token).expect("close control");
        assert_eq!(task_state(&mut h, ready), "COMPLETED");
        assert_eq!(claim(&h, &a, ready), Err(ErrorCode::Conflict));
    });
}

#[test]
fn g04_concurrent_claim_grants_one_fence() {
    run_db_fixture::<CoordFixture, _>("g04_concurrent_claim_grants_one_fence", |mut h| {
        let a = scope(&h);
        let b = scope(&h);
        let task = submit(&h, &a);
        let (rt, raw, gateway) = (&h.rt, &h.raw, &h.gateway);
        let (first, second) = std::thread::scope(|s| {
            let mut gate = rt.block_on(begin_scoped(raw, &a));
            let pid: i32 = rt
                .block_on(
                    sqlx::query_scalar(
                        "SELECT pg_backend_pid() FROM coord.tasks WHERE task_id = $1 FOR UPDATE",
                    )
                    .bind(task.0)
                    .fetch_one(&mut *gate),
                )
                .expect("hold the submitted task");
            let first = s.spawn(|| rt.block_on(coord_repo::claim(gateway, &a, task, TTL)));
            let second = s.spawn(|| rt.block_on(coord_repo::claim(gateway, &b, task, TTL)));
            wait_blocked_by(&mut h.admin, pid, 2, Duration::from_secs(15));
            rt.block_on(gate.rollback())
                .expect("release both claimants");
            (
                first.join().expect("first claimant"),
                second.join().expect("second claimant"),
            )
        });
        let (winner, run) = match (first, second) {
            (Ok(run), Err(ErrorCode::Conflict)) => (a, run),
            (Err(ErrorCode::Conflict), Ok(run)) => (b, run),
            results => panic!("expected one grant and one Conflict, got {results:?}"),
        };
        assert_eq!(run.fencing_token, FencingToken(1), "one initial fence");
        let rows = h
            .admin
            .query(
                "SELECT task_run_id, lease_owner, fencing_token, \
             finished_at IS NULL AND lease_expires_at > clock_timestamp() AS live \
             FROM coord.task_runs WHERE task_id = $1",
                &[&task.0],
            )
            .expect("task runs");
        assert_eq!(rows.len(), 1, "exactly one run persisted");
        let row = &rows[0];
        assert_eq!(row.get::<_, Uuid>("task_run_id"), run.task_run_id.0);
        assert_eq!(row.get::<_, Uuid>("lease_owner"), winner.principal().0);
        assert_eq!(row.get::<_, i64>("fencing_token"), run.fencing_token.0);
        assert!(row.get::<_, bool>("live"));
        verify(&h, &winner, run.task_run_id, run.fencing_token).expect("current task fence");
    });
}

/// A's side of `coord_repo::close`, left uncommitted: its task row FOR UPDATE, the run finished and the task moved to
/// `outcome` with its epoch bumped, on a connection of its own. Returns that connection (transaction open) and its pid.
fn open_close(dsn: &str, task: TaskId, run: TaskRunId, outcome: TaskState) -> (Client, i32) {
    // dep: PostgreSQL(any) — owner connection that holds the close open
    let mut closer = Client::connect(dsn, NoTls).expect("connect closer");
    closer.batch_execute("BEGIN").expect("begin close");
    closer
        .query(
            "SELECT 1 FROM coord.tasks WHERE task_id = $1 FOR UPDATE",
            &[&task.0],
        )
        .expect("lock task");
    closer
        .execute(
            "UPDATE coord.task_runs SET finished_at = clock_timestamp(), outcome_summary = 'coord_task_run summary' \
             WHERE task_run_id = $1",
            &[&run.0],
        )
        .expect("finish run");
    closer
        .execute(
            "UPDATE coord.tasks SET state = $2, authorization_epoch = authorization_epoch + 1 WHERE task_id = $1",
            &[&task.0, &outcome.as_db_str()],
        )
        .expect("move task");
    let pid = closer
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("pid")
        .get(0);
    (closer, pid)
}

/// G-T04a-6 (#76, §30.2): `verify_task_run` that has to wait for the task row while a close holds it must judge the run
/// as that close committed it. Before the fix one statement read the run and waited for the lock, kept the run version
/// of its first snapshot after the wait, and verified a finished run. Both closes (complete and fail) are covered.
#[test]
fn g_t04a_6_verify_waiting_for_a_close_sees_the_close() {
    run_db_fixture::<CoordFixture, _>(
        "g_t04a_6_verify_waiting_for_a_close_sees_the_close",
        |mut h| {
            let a = scope(&h);
            for outcome in [TaskState::Completed, TaskState::Failed] {
                let task = submit(&h, &a);
                let run = claim(&h, &a, task).expect("claim");
                verify(&h, &a, run.task_run_id, run.fencing_token)
                    .expect("positive control: the open run verifies");

                let (rt, raw, dsn) = (&h.rt, &h.raw, h.admin_dsn.as_str());
                let admin = &mut h.admin;
                let verdict = std::thread::scope(|s| {
                    // Owned by this closure, so a failed wait below drops it (the server rolls back) before the
                    // scope joins the verifier.
                    let (mut closer, closer_pid) = open_close(dsn, task, run.task_run_id, outcome);
                    let verifier = s.spawn(|| {
                        rt.block_on(verify_once(raw, &a, run.task_run_id, run.fencing_token))
                    });
                    wait_blocked_by(admin, closer_pid, 1, Duration::from_secs(60));
                    closer.batch_execute("COMMIT").expect("commit the close");
                    verifier.join().expect("verifier thread")
                });
                assert_eq!(
                    verdict,
                    Err(ErrorCode::Conflict),
                    "{}: a run finished while the verification waited is not verified",
                    outcome.as_db_str()
                );
                assert_eq!(task_state(&mut h, task), outcome.as_db_str());
            }
        },
    );
}

/// G-T04a-7 (#76): the other order. A verification that got the task row first holds it until its transaction ends, so
/// a close (complete and fail alike) waits for it and then proceeds.
#[test]
// ponytail: nesting past clippy.toml's 5 (§78.4 / G-M01-8, measured 39973585345); M01-6 refactors nothing
#[allow(clippy::excessive_nesting)]
fn g_t04a_7_close_waits_for_a_held_verification() {
    run_db_fixture::<CoordFixture, _>("g_t04a_7_close_waits_for_a_held_verification", |mut h| {
        let a = scope(&h);
        for outcome in [TaskState::Completed, TaskState::Failed] {
            let task = submit(&h, &a);
            let run = claim(&h, &a, task).expect("claim");
            let (rt, raw, gateway) = (&h.rt, &h.raw, &h.gateway);
            let admin = &mut h.admin;
            std::thread::scope(|s| {
                let mut txn = rt.block_on(begin_scoped(raw, &a));
                rt.block_on(coord_repo::verify_task_run(
                    &mut txn,
                    &a,
                    run.task_run_id,
                    run.fencing_token,
                ))
                .expect("B verifies the open run");
                let verifier_pid: i32 = rt
                    .block_on(sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *txn))
                    .expect("pid");
                let closer = s.spawn(|| {
                    rt.block_on(async {
                        let (run, token) = (run.task_run_id, run.fencing_token);
                        match outcome {
                            TaskState::Completed => {
                                coord_repo::complete(
                                    gateway,
                                    &a,
                                    run,
                                    token,
                                    "coord_task_run summary",
                                )
                                .await
                            }
                            _ => {
                                coord_repo::fail(gateway, &a, run, token, "coord_task_run summary")
                                    .await
                            }
                        }
                    })
                });
                wait_blocked_by(admin, verifier_pid, 1, Duration::from_secs(60));
                let finished: bool = admin
                    .query_one(
                        "SELECT finished_at IS NOT NULL FROM coord.task_runs WHERE task_run_id = $1",
                        &[&run.task_run_id.0],
                    )
                    .expect("run row")
                    .get(0);
                assert!(
                    !finished,
                    "the close has not got past the held verification"
                );
                rt.block_on(txn.rollback()).expect("B ends its transaction");
                closer
                    .join()
                    .expect("closer thread")
                    .expect("the close proceeds once the verification's transaction ended");
            });
            assert_eq!(task_state(&mut h, task), outcome.as_db_str());
            assert_eq!(
                verify(&h, &a, run.task_run_id, run.fencing_token),
                Err(ErrorCode::Conflict),
                "{}: the closed run no longer verifies",
                outcome.as_db_str()
            );
        }
    });
}

/// G-T04a-8 (#91): `recheck_run_live_in_txn` is the verification's judgement again, as one statement on the DB clock:
/// it passes for the open, unexpired, owned run with the current token, and is Conflict for an expired lease, a stale
/// token, another principal, a finished run and an unknown run.
#[test]
fn g_t04a_8_recheck_judges_the_lease_again() {
    run_db_fixture::<CoordFixture, _>("g_t04a_8_recheck_judges_the_lease_again", |mut h| {
        let a = scope(&h);
        let b = scope(&h);
        let task = submit(&h, &a);
        let first = claim(&h, &a, task).expect("claim");
        let (id, token) = (first.task_run_id, first.fencing_token);
        recheck(&h, &a, id, token).expect("positive control: the open run passes");
        assert_eq!(
            recheck(&h, &b, id, token),
            Err(ErrorCode::Conflict),
            "another principal"
        );
        assert_eq!(
            recheck(&h, &a, id, FencingToken(token.0 + 1)),
            Err(ErrorCode::Conflict),
            "a token the task has not reached"
        );
        assert_eq!(
            recheck(&h, &a, TaskRunId(Uuid::new_v4()), token),
            Err(ErrorCode::Conflict),
            "an unknown run"
        );

        expire(&mut h, id);
        assert_eq!(
            recheck(&h, &a, id, token),
            Err(ErrorCode::Conflict),
            "an expired lease"
        );
        let second = claim(&h, &a, task).expect("re-claim after expiry");
        assert_eq!(
            recheck(&h, &a, id, token),
            Err(ErrorCode::Conflict),
            "the old run, superseded by a re-claim"
        );
        recheck(&h, &a, second.task_run_id, second.fencing_token).expect("the new run passes");
        complete(&h, &a, second.task_run_id, second.fencing_token).expect("close");
        assert_eq!(
            recheck(&h, &a, second.task_run_id, second.fencing_token),
            Err(ErrorCode::Conflict),
            "a finished run"
        );
    });
}
