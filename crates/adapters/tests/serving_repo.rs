//! `adapters::tests::serving_repo` — T5.2+T5.3 integration test — `serving_repo` (§16.2/§16.3) against a real
//!   Postgres.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-projection, humaux-testkit, postgres, sqlx, tokio];
//!   services=[PostgreSQL(owner) r=[projection.processing_gaps, projection.ux_serving_one] w=[control.memberships,
//!   control.tenants, control.users, projection.embedding_fingerprints, projection.rebuild_runs,
//!   projection.stream_checkpoints, projection.stream_log, projection.tenant_placements],
//!   PostgreSQL(role_gateway) x=[projection.sparse_coverage_identity], PostgreSQL(role_maintenance)
//!   r=[projection.rebuild_runs, projection.stream_checkpoints, projection.tenant_placements]
//!   x=[projection.rebuild_close, projection.rebuild_open], PostgreSQL(role_migration_owner) r=[projection.rebuild_runs]];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, adapters::serving_repo,
//!   domain::identity, domain::ids, humaux-testkit, projection::serving]
//! Called-by: [cargo-test]
//! Invariants: [the serving switch is atomic and gated by open processing gaps; rows are scoped to a throwaway
//!   tenant; no DSN, unreachable DB or ux_serving_one missing is a visible SKIP]
//! Spec: Baseline §16.2; §16.3; §79.2
//!
//! Same
//! convention as `stream_repo.rs`: shared tables (`0007_projection.sql`, migration `0065`'s
//! `ux_serving_one`), not a scratch schema — every test scopes rows to a throwaway
//! `control.tenants` row this file owns and cleans up on `Drop`.
//!
//! Three-state skip (§79.2): no DSN, unreachable DB, or `ux_serving_one` missing all print a
//! visible SKIP and return.

use std::sync::mpsc::sync_channel;
use std::thread::{self, Scope, ScopedJoinHandle};
use std::time::{Duration, Instant, SystemTime};

use humaux_adapters::postgres::{MaintenanceDbPool, RuntimeDbPool};
use humaux_adapters::serving_repo::{self, SwitchOutcome};
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TenantId, UserId, WorkspaceId};
use humaux_projection::serving::{ContinuationVerdict, StreamFamily, SwitchRejection};
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::error::SqlState;
use postgres::{Client, GenericClient, NoTls};
use sqlx::types::Uuid;
use sqlx::{Connection, PgConnection};

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    // See `stream_repo.rs`'s sibling helper for why this exact `options=-c%20role%3D<role>`
    // form (URL-encoded libpq `options`) is used over the `options[role]=X` form.
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

struct Handle {
    rt: tokio::runtime::Runtime,
    /// §16.2 读路由现在收 [`RuntimeDbPool`]（`role_gateway`）——见 `serving_repo::
    /// serving_version` 的 rustdoc。**换掉而不是并存**：多留一个用不到的 pool 会在
    /// `--all-targets -D warnings` 下因 dead_code 变红，而且这两条断言的价值恰恰在于
    /// 实证「gateway 这个角色真能穿 RLS 读到 `serving` 列」。
    runtime: RuntimeDbPool,
    maintenance: MaintenanceDbPool,
    admin: Client,
    tenant_id: Uuid,
    user_id: Uuid,
    auth: AuthorizationScope,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // Best-effort cleanup (repo CLAUDE.md hard rule ④: this file never touches a
        // schema/table of its own, only rows it created under its own throwaway tenant).
        let _ = self.admin.batch_execute(&format!(
            "DELETE FROM projection.stream_log WHERE tenant_id = '{0}'; \
             DELETE FROM projection.rebuild_runs WHERE tenant_id = '{0}'; \
             DELETE FROM projection.stream_checkpoints WHERE tenant_id = '{0}'; \
             DELETE FROM projection.tenant_placements WHERE tenant_id = '{0}'; \
             DELETE FROM projection.embedding_fingerprints WHERE embedding_version = '{0}'; \
             DELETE FROM control.memberships WHERE tenant_id = '{0}'; \
             DELETE FROM control.users WHERE user_id = '{1}'; \
             DELETE FROM control.tenants WHERE tenant_id = '{0}';",
            self.tenant_id, self.user_id
        ));
    }
}

const U6_DOOR: &str =
    "projection.sparse_coverage_identity(uuid,text,uuid,text,text,text,text,text,text)";

type OpenedRebuild = (Uuid, i32, i64, bool);

struct U6Fixture {
    family: StreamFamily,
    label: String,
}

impl U6Fixture {
    fn seed(handle: &mut Handle) -> Self {
        let family = StreamFamily::new(
            TenantId(handle.tenant_id),
            "workspace",
            Uuid::new_v4(),
            "private_memory",
            "PRIVATE_MEMORY",
        );
        seed_checkpoint(&mut handle.admin, &family, "v1", true, false);
        seed_checkpoint(&mut handle.admin, &family, "v2", false, true);
        let label = handle.tenant_id.to_string();
        handle
            .admin
            .execute(
                "INSERT INTO projection.embedding_fingerprints (fingerprint_sha256, embedding_version, \
                   provider, model_id, model_revision, dimension, task_type, preprocessing_version, \
                   projection_contract_version, dtype, normalization, distance) \
                 VALUES (sha256(convert_to($1,'UTF8')), $1,'fixture','fixture','1',1,'fixture','1','1', \
                         'float32','none','Cosine')",
                &[&label],
            )
            .unwrap();
        handle
            .admin
            .execute(
                "INSERT INTO projection.tenant_placements (tenant_id, projection_family, collection_name) \
                 VALUES ($1, 'private_memory_v1', 'shared_fixture')",
                &[&handle.tenant_id],
            )
            .unwrap();
        Self { family, label }
    }

    fn open(&self, admin: &mut Client) -> Uuid {
        let mut txn = admin.transaction().unwrap();
        bind_maintenance(&mut txn, self.family.tenant_id.0).unwrap();
        let (run, _, _, _) = self.open_in_txn(&mut txn, &self.label).unwrap();
        txn.commit().unwrap();
        run
    }

    fn open_in_txn(
        &self,
        txn: &mut postgres::Transaction<'_>,
        fingerprint: &str,
    ) -> Result<OpenedRebuild, postgres::Error> {
        let row = txn.query_one(
            "SELECT run_id, generation, boundary_seq, resumed FROM projection.rebuild_open(\
                $1,'workspace',$2,'private_memory','PRIVATE_MEMORY','v1',sha256(convert_to($3,'UTF8')))",
            &[&self.family.tenant_id.0, &self.family.scope_id, &fingerprint],
        )?;
        Ok((row.get(0), row.get(1), row.get(2), row.get(3)))
    }

    fn close(&self, admin: &mut Client, run: Uuid) {
        let report = self.report(admin, run);
        let mut txn = admin.transaction().unwrap();
        // dep: PostgreSQL(role_maintenance) — production rebuild_close ACL
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .unwrap();
        txn.query_one(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&self.label],
        )
        .unwrap();
        close_with_receipt(&mut txn, run, &report).unwrap();
        txn.commit().unwrap();
    }

    fn report(&self, client: &mut impl GenericClient, run: Uuid) -> String {
        client.query_one(
            "SELECT jsonb_build_object( \
                 'run_id', r.run_id, 'generation', r.generation, 'boundary_seq', r.boundary_seq, 'h2', 0, \
                 'bm25_missing_points', 0, 'sparse_coverage', jsonb_build_object( \
                   'activation', k.sparse_activation, 'embedding_version', $2::text, 'strays', 0, \
                   'placement', p.sparse_route_id))::text \
             FROM projection.rebuild_runs r JOIN projection.stream_checkpoints k USING \
                 (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version) \
             JOIN projection.tenant_placements p USING (tenant_id) WHERE r.run_id = $1",
            &[&run, &self.label],
        )
        .unwrap().get(0)
    }

    fn read(
        &self,
        admin: &mut Client,
        tenant_context: Uuid,
        workspace_context: Uuid,
        requested_tenant: Uuid,
        collection: &str,
    ) -> Option<Vec<u8>> {
        let mut txn = admin.transaction().unwrap();
        // dep: PostgreSQL(role_gateway) — production U6 read ACL
        txn.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
        txn.query_one(
            "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.workspace_id', $2, true)",
            &[&tenant_context.to_string(), &workspace_context.to_string()],
        )
        .unwrap();
        let result = txn
            .query_one(
                "SELECT projection.sparse_coverage_identity($1,'workspace',$2,'private_memory', \
                    'PRIVATE_MEMORY','v1',$3,NULL,$4)",
                &[
                    &requested_tenant,
                    &self.family.scope_id,
                    &collection,
                    &self.label,
                ],
            )
            .unwrap()
            .get(0);
        txn.rollback().unwrap();
        result
    }

    fn current(&self, admin: &mut Client) -> Option<Vec<u8>> {
        self.read(
            admin,
            self.family.tenant_id.0,
            self.family.scope_id,
            self.family.tenant_id.0,
            "shared_fixture",
        )
    }

    fn read_in_snapshot(
        &self,
        handle: &Handle,
        auth: &AuthorizationScope,
    ) -> Option<serving_repo::SparseCoverageIdentity> {
        handle.rt.block_on(async {
            let dsn = std::env::var("HUMAUX_TEST_PG_DSN").unwrap();
            // dep: PostgreSQL(role_gateway) — same role and authorized snapshot as the read path
            let mut conn = PgConnection::connect(&dsn_as_role(&dsn, "role_gateway"))
                .await
                .unwrap();
            // dep: PostgreSQL(role_gateway) — transaction-owned U6 read
            let mut txn = conn.begin().await.unwrap();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *txn).await.unwrap();
            sqlx::query("SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)")
                .bind(auth.tenant_id().0.to_string())
                .bind(handle.user_id.to_string())
                .execute(&mut *txn).await.unwrap();
            serving_repo::sparse_coverage_identity_in_txn(
                &mut txn, auth, &self.family.with_version("v1"), "shared_fixture", None, &self.label,
            ).await.unwrap()
        })
    }
}

fn close_with_receipt(
    txn: &mut postgres::Transaction<'_>,
    run: Uuid,
    report: &str,
) -> Result<(), postgres::Error> {
    txn.query_one(
        "SELECT projection.rebuild_close($1, 0, 'equivalent', 0, NULL, $2::text::jsonb)",
        &[&run, &report],
    )?;
    Ok(())
}

fn receipt_state(admin: &mut Client, run: Uuid) -> (bool, bool, Option<String>) {
    let row = admin.query_one(
        "SELECT closed_at IS NOT NULL, coalesce(report ? 'sparse_coverage', false), \
                report->>'sparse_coverage_unavailable' FROM projection.rebuild_runs WHERE run_id = $1",
        &[&run],
    ).unwrap();
    (row.get(0), row.get(1), row.get(2))
}

fn activate_again(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
) -> Result<(), postgres::Error> {
    txn.execute("UPDATE projection.stream_checkpoints SET serving = false WHERE tenant_id = $1 AND projection_version = 'v1'", &[&tenant])?;
    txn.execute("UPDATE projection.stream_checkpoints SET serving = true WHERE tenant_id = $1 AND projection_version = 'v1'", &[&tenant])?;
    Ok(())
}

fn bind_maintenance(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
) -> Result<(), postgres::Error> {
    // dep: PostgreSQL(role_maintenance) — same executor as the switch and close
    txn.batch_execute("SET LOCAL ROLE role_maintenance")?;
    txn.query_one(
        "SELECT set_config('humaux.tenant_id', $1, true)",
        &[&tenant.to_string()],
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
enum HeldWrite {
    Close,
    Activation,
    Highwater,
}

fn backend_pid(txn: &mut postgres::Transaction<'_>) -> i32 {
    txn.query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0)
}

fn start_maintenance_session<'scope, 'env, T: Send + 'scope>(
    scope: &'scope Scope<'scope, 'env>,
    tenant: Uuid,
    operation: impl FnOnce(&mut postgres::Transaction<'_>) -> Result<T, postgres::Error> + Send + 'scope,
) -> (i32, ScopedJoinHandle<'scope, Result<T, postgres::Error>>) {
    let (send, recv) = sync_channel(1);
    let worker = scope.spawn(move || {
        let dsn = std::env::var("HUMAUX_TEST_PG_DSN").unwrap();
        // dep: PostgreSQL(owner) — independent PG session under the maintenance role
        let mut client = Client::connect(&dsn, NoTls).unwrap();
        let mut txn = client
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::ReadCommitted)
            .start()?;
        bind_maintenance(&mut txn, tenant)?;
        txn.batch_execute("SET LOCAL statement_timeout = '10s'")?;
        send.send(backend_pid(&mut txn)).unwrap();
        let result = operation(&mut txn)?;
        txn.commit()?;
        Ok(result)
    });
    (recv.recv_timeout(Duration::from_secs(5)).unwrap(), worker)
}

fn observe_checkpoint_wait(observer: &mut impl GenericClient, waiter: i32, blocker: i32) -> bool {
    let start = Instant::now();
    loop {
        let blockers: Vec<i32> = observer
            .query_one("SELECT pg_blocking_pids($1)", &[&waiter])
            .unwrap()
            .get(0);
        if blockers.contains(&blocker) {
            eprintln!("READ COMMITTED checkpoint wait: PID {waiter} blocked by {blockers:?}");
            return true;
        }
        if start.elapsed() > Duration::from_secs(5) {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn commit_ordered_sessions(
    mut first: postgres::Transaction<'_>,
    held: HeldWrite,
    tenant: Uuid,
    run: Uuid,
    receipt: String,
) -> Result<(), postgres::Error> {
    let results = thread::scope(|scope| {
        let first_pid = backend_pid(&mut first);
        let (pid, second) = start_maintenance_session(scope, tenant, |txn| {
            if matches!(held, HeldWrite::Close) {
                activate_again(txn, tenant)
            } else {
                close_with_receipt(txn, run, &receipt)
            }
        });
        let blocked = observe_checkpoint_wait(&mut first, pid, first_pid);
        first.commit().unwrap();
        (blocked, second.join().unwrap())
    });
    assert!(
        results.0,
        "the second READ COMMITTED session must wait for the first lock"
    );
    eprintln!("READ COMMITTED lock wait observed");
    results.1
}

fn exercise_close_wait(name: &str, held: HeldWrite) {
    with_u6(name, |mut handle, fixture, _| {
        let tenant = handle.tenant_id;
        let run = fixture.open(&mut handle.admin);
        let receipt = fixture.report(&mut handle.admin, run);
        // dep: PostgreSQL(owner) — first READ COMMITTED session owns the blocking transaction
        let mut first = handle
            .admin
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::ReadCommitted)
            .start()
            .unwrap();
        if matches!(held, HeldWrite::Highwater) {
            first.execute(
                "UPDATE projection.stream_checkpoints SET issued_highwater = 1 WHERE tenant_id = $1 AND projection_version = 'v1'",
                &[&tenant],
            ).unwrap();
        } else {
            bind_maintenance(&mut first, tenant).unwrap();
            if matches!(held, HeldWrite::Close) {
                close_with_receipt(&mut first, run, &receipt).unwrap();
            } else {
                activate_again(&mut first, tenant).unwrap();
            }
        }
        let second = commit_ordered_sessions(first, held, tenant, run, receipt);
        let state = receipt_state(&mut handle.admin, run);
        eprintln!("Final receipt: {state:?}");
        match held {
            HeldWrite::Close => {
                second.unwrap();
                assert_eq!(state, (true, true, None), "close sealed before activation");
            }
            HeldWrite::Activation => {
                second.unwrap();
                assert_eq!(
                    state,
                    (true, false, Some("route_changed_at_close".into())),
                    "activation committed first, so close must explicitly reject U6 evidence"
                );
            }
            HeldWrite::Highwater => {
                let err = second.unwrap_err();
                assert_eq!(
                    err.code(),
                    Some(&SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE)
                );
                assert!(
                    err.as_db_error()
                        .unwrap()
                        .message()
                        .contains("boundary_moved")
                );
                assert_eq!(
                    state,
                    (false, false, None),
                    "moved H2 leaves the rebuild open without U6 evidence"
                );
            }
        }
        assert_eq!(
            fixture.current(&mut handle.admin),
            None,
            "the gateway gets no stale identity"
        );
    });
}

#[test]
fn u6_close_commits_before_waiting_activation() {
    exercise_close_wait(
        "u6_close_commits_before_waiting_activation",
        HeldWrite::Close,
    );
}

#[test]
fn u6_activation_commits_before_waiting_close() {
    exercise_close_wait(
        "u6_activation_commits_before_waiting_close",
        HeldWrite::Activation,
    );
}

#[test]
fn u6_h2_change_refuses_waiting_close() {
    exercise_close_wait("u6_h2_change_refuses_waiting_close", HeldWrite::Highwater);
}

fn activation(
    client: &mut impl GenericClient,
    tenant: Uuid,
    version: &str,
) -> (bool, Option<Uuid>) {
    let row = client
        .query_one(
            "SELECT serving, sparse_activation FROM projection.stream_checkpoints \
             WHERE tenant_id = $1 AND projection_version = $2",
            &[&tenant, &version],
        )
        .unwrap();
    (row.get(0), row.get(1))
}

fn switch_checkpoints(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
    version: &str,
) -> Result<(), postgres::Error> {
    // Hold the same two maintenance UPDATEs as the switch adapter before committing.
    let cleared = txn.execute(
        "UPDATE projection.stream_checkpoints SET serving = false WHERE tenant_id = $1 AND serving",
        &[&tenant],
    )?;
    let activated = txn.execute(
        "UPDATE projection.stream_checkpoints SET serving = true, shadow = false \
         WHERE tenant_id = $1 AND projection_version = $2",
        &[&tenant, &version],
    )?;
    assert_eq!((cleared, activated), (1, 1));
    Ok(())
}

fn assert_one_open(client: &mut Client, tenant: Uuid) {
    let active: i64 = client
        .query_one(
            "SELECT count(*) FROM projection.rebuild_runs \
             WHERE tenant_id = $1 AND projection_version = 'v1' AND closed_at IS NULL",
            &[&tenant],
        )
        .unwrap()
        .get(0);
    assert_eq!(active, 1, "both opens must leave exactly one active run");
}

#[test]
fn u6_open_commits_before_waiting_resume_and_switch() {
    run_db_fixture::<ServingFixture, _>(
        "u6_open_commits_before_waiting_resume_and_switch",
        |mut handle| {
            let fixture = &U6Fixture::seed(&mut handle);
            let tenant = handle.tenant_id;
            assert_eq!(activation(&mut handle.admin, tenant, "v1"), (true, None));
            assert_eq!(fixture.current(&mut handle.admin), None);
            let (run, old_activation, receipt) = thread::scope(|scope| {
                // dep: PostgreSQL(owner) — the fixture owner can assume role_maintenance
                let mut first = handle
                    .admin
                    .build_transaction()
                    .isolation_level(postgres::IsolationLevel::ReadCommitted)
                    .start()
                    .unwrap();
                bind_maintenance(&mut first, tenant).unwrap();
                let (run, generation, boundary, resumed) =
                    fixture.open_in_txn(&mut first, &fixture.label).unwrap();
                assert!(!resumed);
                let old_activation = activation(&mut first, tenant, "v1")
                    .1
                    .expect("first open binds legacy serving");
                let receipt = fixture.report(&mut first, run);
                let first_pid = backend_pid(&mut first);
                let (announce_resume, resume_acquired) = sync_channel(1);
                let (commit_resume, release_resume) = sync_channel(1);
                let (resume_pid, resume) = start_maintenance_session(scope, tenant, move |txn| {
                    let reopened = fixture.open_in_txn(txn, &fixture.label)?;
                    announce_resume.send(()).unwrap();
                    release_resume
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap();
                    Ok((reopened, activation(txn, tenant, "v1")))
                });
                assert!(observe_checkpoint_wait(&mut first, resume_pid, first_pid));
                first.commit().unwrap();

                // #905: a wait edge alone does not establish the next checkpoint owner.
                resume_acquired
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                let (switch_pid, switch) = start_maintenance_session(scope, tenant, |txn| {
                    switch_checkpoints(txn, tenant, "v2")
                });
                let blocked = observe_checkpoint_wait(&mut handle.admin, switch_pid, resume_pid);
                commit_resume.send(()).unwrap();
                let (reopened, binding) = resume.join().unwrap().unwrap();
                switch.join().unwrap().unwrap();
                assert!(blocked, "the switch must wait on the resume transaction");
                assert_eq!(reopened, (run, generation, boundary, true));
                assert_eq!(
                    binding,
                    (true, Some(old_activation)),
                    "waiting resume must see the committed activation before the switch"
                );
                eprintln!(
                    "open first: same fingerprint resumed {run}, preserving activation {old_activation}"
                );
                (run, old_activation, receipt)
            });
            assert_one_open(&mut handle.admin, tenant);
            let (serving, v2_activation) = activation(&mut handle.admin, tenant, "v2");
            assert!(serving);
            let v2_activation = v2_activation.expect("the switch must mint v2 activation");
            assert_ne!(old_activation, v2_activation);
            assert_eq!(
                activation(&mut handle.admin, tenant, "v1"),
                (false, Some(old_activation))
            );

            let switched_back = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &fixture.family,
                    "v1",
                    Some(("v1".into(), 0)),
                    Some(("v2".into(), 0)),
                    ContinuationVerdict::Pass,
                ))
                .unwrap();
            assert_eq!(switched_back, SwitchOutcome::Switched);
            let (serving, reactivated) = activation(&mut handle.admin, tenant, "v1");
            assert!(serving);
            let reactivated = reactivated.expect("serving switch back must rotate v1 activation");
            assert_ne!(reactivated, old_activation);
            assert_ne!(reactivated, v2_activation);
            let mut close = handle.admin.transaction().unwrap();
            bind_maintenance(&mut close, tenant).unwrap();
            close_with_receipt(&mut close, run, &receipt).unwrap();
            close.commit().unwrap();
            assert_eq!(
                receipt_state(&mut handle.admin, run),
                (true, false, Some("route_changed_at_close".into())),
                "the stale activation must be refused at close",
            );
            assert_eq!(fixture.current(&mut handle.admin), None);
            eprintln!(
                "switch back: activation {reactivated}; stale receipt rejected: route_changed_at_close"
            );
        },
    );
}

#[test]
fn u6_switch_commits_before_waiting_opens_and_refuses_other_fingerprint() {
    run_db_fixture::<ServingFixture, _>(
        "u6_switch_commits_before_waiting_opens_and_refuses_other_fingerprint",
        |mut handle| {
            let fixture = &U6Fixture::seed(&mut handle);
            let tenant = handle.tenant_id;
            assert_eq!(activation(&mut handle.admin, tenant, "v1"), (true, None));
            let switched_activation = thread::scope(|scope| {
                // dep: PostgreSQL(owner) — the fixture owner can assume role_maintenance
                let mut first = handle
                    .admin
                    .build_transaction()
                    .isolation_level(postgres::IsolationLevel::ReadCommitted)
                    .start()
                    .unwrap();
                bind_maintenance(&mut first, tenant).unwrap();
                switch_checkpoints(&mut first, tenant, "v2").unwrap();
                switch_checkpoints(&mut first, tenant, "v1").unwrap();
                let switched_activation = activation(&mut first, tenant, "v1")
                    .1
                    .expect("switch minted activation");
                let first_pid = backend_pid(&mut first);
                let (announce_open, open_acquired) = sync_channel(1);
                let (commit_open, release_open) = sync_channel(1);
                let (open_pid, open) = start_maintenance_session(scope, tenant, move |txn| {
                    let opened = fixture.open_in_txn(txn, &fixture.label)?;
                    announce_open.send(()).unwrap();
                    release_open.recv_timeout(Duration::from_secs(10)).unwrap();
                    Ok((opened, activation(txn, tenant, "v1")))
                });
                assert!(observe_checkpoint_wait(&mut first, open_pid, first_pid));
                first.commit().unwrap();

                open_acquired.recv_timeout(Duration::from_secs(5)).unwrap();
                let (other_pid, other) = start_maintenance_session(scope, tenant, |txn| {
                    fixture.open_in_txn(txn, "other fingerprint")
                });
                let blocked = observe_checkpoint_wait(&mut handle.admin, other_pid, open_pid);
                commit_open.send(()).unwrap();
                let ((run, _, _, resumed), binding) = open.join().unwrap().unwrap();
                assert!(
                    blocked,
                    "the unregistered open must wait on the registered open"
                );
                assert!(!resumed);
                assert_eq!(
                    binding,
                    (true, Some(switched_activation)),
                    "waiting open must preserve the committed serving activation"
                );
                let error = other.join().unwrap().unwrap_err();
                assert_eq!(
                    error.code(),
                    Some(&SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE)
                );
                let reason = error.as_db_error().unwrap().message();
                assert_eq!(
                    reason,
                    "rebuild refused: rebuild_open_with_other_fingerprint"
                );
                eprintln!(
                    "switch first: open {run} kept {switched_activation}; losing open refused with 55000 {reason}"
                );
                switched_activation
            });
            assert_one_open(&mut handle.admin, tenant);
            assert_eq!(
                activation(&mut handle.admin, tenant, "v1"),
                (true, Some(switched_activation))
            );
            assert_eq!(fixture.current(&mut handle.admin), None);
        },
    );
}

fn with_u6(name: &str, test: impl FnOnce(Handle, U6Fixture, Uuid)) {
    run_db_fixture::<ServingFixture, _>(name, |mut handle| {
        let fixture = U6Fixture::seed(&mut handle);
        handle
            .admin
            .execute(
                "UPDATE projection.stream_checkpoints SET sparse_activation = uuidv7() \
                 WHERE tenant_id = $1 AND serving",
                &[&handle.tenant_id],
            )
            .unwrap();
        let run = fixture.open(&mut handle.admin);
        fixture.close(&mut handle.admin, run);
        assert!(
            fixture.current(&mut handle.admin).is_some(),
            "valid U6 control"
        );
        test(handle, fixture, run);
    });
}

#[test]
fn u6_rejects_mismatched_tenant_and_force_rls_applies_to_owner() {
    with_u6(
        "u6_rejects_mismatched_tenant_and_force_rls_applies_to_owner",
        |mut handle, fixture, run| {
            let foreign = Uuid::new_v4();
            assert_eq!(
                fixture.read(
                    &mut handle.admin,
                    handle.tenant_id,
                    fixture.family.scope_id,
                    foreign,
                    "shared_fixture"
                ),
                None,
                "U6 tenant parameter must match the authorized tenant"
            );
            assert_eq!(
                fixture.read(
                    &mut handle.admin,
                    foreign,
                    fixture.family.scope_id,
                    handle.tenant_id,
                    "shared_fixture"
                ),
                None,
                "foreign authorization cannot read an existing receipt"
            );
            let mut txn = handle.admin.transaction().unwrap();
            // dep: PostgreSQL(role_migration_owner) — FORCE RLS witness
            txn.batch_execute("SET LOCAL ROLE role_migration_owner")
                .unwrap();
            txn.query_one(
                "SELECT set_config('humaux.tenant_id', $1, true)",
                &[&foreign.to_string()],
            )
            .unwrap();
            let visible: i64 = txn
                .query_one(
                    "SELECT count(*) FROM projection.rebuild_runs WHERE run_id = $1",
                    &[&run],
                )
                .unwrap()
                .get(0);
            assert_eq!(visible, 0, "FORCE RLS also filters the function owner");
        },
    );
}

#[test]
fn u6_rejects_mismatched_workspace() {
    with_u6(
        "u6_rejects_mismatched_workspace",
        |mut handle, fixture, _| {
            assert_eq!(
                fixture.read(
                    &mut handle.admin,
                    handle.tenant_id,
                    Uuid::new_v4(),
                    handle.tenant_id,
                    "shared_fixture"
                ),
                None,
                "U6 workspace must match the authorized workspace"
            );
        },
    );
}

#[test]
fn u6_rejects_changed_placement() {
    with_u6("u6_rejects_changed_placement", |mut handle, fixture, _| {
        handle.admin.execute(
            "UPDATE projection.tenant_placements SET collection_name = 'new_fixture' WHERE tenant_id = $1",
            &[&handle.tenant_id],
        ).unwrap();
        assert_eq!(
            fixture.read(
                &mut handle.admin,
                handle.tenant_id,
                fixture.family.scope_id,
                handle.tenant_id,
                "new_fixture"
            ),
            None,
            "U6 receipt must match the current placement"
        );
    });
}

#[test]
fn u6_placement_aba_cannot_reuse_identity() {
    with_u6(
        "u6_placement_aba_cannot_reuse_identity",
        |mut handle, fixture, _| {
            let before = fixture.current(&mut handle.admin);
            handle.admin.execute(
            "UPDATE projection.tenant_placements SET point_count = point_count + 1, sparse_route_id = uuidv7() WHERE tenant_id = $1",
            &[&handle.tenant_id],
        ).unwrap();
            assert_eq!(
                fixture.current(&mut handle.admin),
                before,
                "counts preserve the identity and a caller cannot replace it"
            );
            for collection in ["other_fixture", "shared_fixture"] {
                handle.admin.execute(
                "UPDATE projection.tenant_placements SET collection_name = $2 WHERE tenant_id = $1",
                &[&handle.tenant_id, &collection],
            ).unwrap();
            }
            assert_eq!(
                fixture.current(&mut handle.admin),
                None,
                "A-to-B-to-A cannot revive a U6 identity"
            );
        },
    );
}

fn u6_raw_authorization(
    fixture: &U6Fixture,
    tenant_context: Option<String>,
    workspace_context: Option<String>,
    tenant: Option<Uuid>,
    workspace: Option<Uuid>,
) -> Option<Vec<u8>> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").unwrap();
    // dep: PostgreSQL(role_gateway) — a fresh session can genuinely lack the GUCs
    let mut client = Client::connect(&dsn_as_role(&dsn, "role_gateway"), NoTls).unwrap();
    let mut txn = client.transaction().unwrap();
    for (name, value) in [
        ("humaux.tenant_id", tenant_context),
        ("humaux.workspace_id", workspace_context),
    ] {
        if let Some(value) = value {
            txn.query_one("SELECT set_config($1, $2, true)", &[&name, &value])
                .unwrap();
        }
    }
    txn.query_one(
        "SELECT projection.sparse_coverage_identity($1,'workspace',$2,'private_memory', \
          'PRIVATE_MEMORY','v1','shared_fixture',NULL,$3)",
        &[&tenant, &workspace, &fixture.label],
    )
    .unwrap()
    .get(0)
}

#[test]
fn u6_invalid_sql_authorization_matches_a_missing_receipt() {
    with_u6(
        "u6_invalid_sql_authorization_matches_a_missing_receipt",
        |mut handle, fixture, _| {
            let tenant = handle.tenant_id;
            let workspace = fixture.family.scope_id;
            let nil = Uuid::nil();
            let read = |t, w, p_t, p_w| u6_raw_authorization(&fixture, t, w, p_t, p_w);
            let good = || (Some(tenant.to_string()), Some(workspace.to_string()));
            let (t, w) = good();
            assert!(
                read(t, w, Some(tenant), Some(workspace)).is_some(),
                "valid receipt control"
            );
            let unrelated = Uuid::new_v4();
            let absent = read(
                Some(tenant.to_string()),
                Some(unrelated.to_string()),
                Some(tenant),
                Some(unrelated),
            );
            assert_eq!(absent, None);
            let (t, w) = good();
            for (name, actual) in [
                (
                    "NULL tenant",
                    read(t.clone(), w.clone(), None, Some(workspace)),
                ),
                (
                    "NULL workspace",
                    read(t.clone(), w.clone(), Some(tenant), None),
                ),
                (
                    "missing tenant GUC",
                    read(None, w.clone(), Some(tenant), Some(workspace)),
                ),
                (
                    "missing workspace GUC",
                    read(t.clone(), None, Some(tenant), Some(workspace)),
                ),
                (
                    "empty tenant GUC",
                    read(
                        Some(String::new()),
                        w.clone(),
                        Some(tenant),
                        Some(workspace),
                    ),
                ),
                (
                    "empty workspace GUC",
                    read(
                        t.clone(),
                        Some(String::new()),
                        Some(tenant),
                        Some(workspace),
                    ),
                ),
                (
                    "nil tenant",
                    read(Some(nil.to_string()), w, Some(nil), Some(workspace)),
                ),
            ] {
                assert_eq!(actual, absent, "{name} has the same result as no receipt");
            }
            let mut nil_workspace = fixture;
            nil_workspace.family.scope_id = nil;
            seed_checkpoint(&mut handle.admin, &nil_workspace.family, "v1", false, true);
            handle.admin.execute(
            "UPDATE projection.stream_checkpoints SET serving = true, shadow = false WHERE tenant_id = $1 AND scope_id = $2",
            &[&tenant, &nil],
        ).unwrap();
            let run = nil_workspace.open(&mut handle.admin);
            nil_workspace.close(&mut handle.admin, run);
            let row_has_receipt: bool = handle.admin.query_one(
            "SELECT report ? 'sparse_coverage' FROM projection.rebuild_runs WHERE run_id = $1", &[&run],
        ).unwrap().get(0);
            assert!(row_has_receipt);
            assert_eq!(
                u6_raw_authorization(
                    &nil_workspace,
                    t,
                    Some(nil.to_string()),
                    Some(tenant),
                    Some(nil)
                ),
                absent,
                "nil workspace with a present receipt has the same result as no receipt"
            );
        },
    );
}

#[test]
fn u6_rejects_receipt_from_another_run() {
    with_u6(
        "u6_rejects_receipt_from_another_run",
        |mut handle, fixture, run| {
            handle.admin.execute(
            "UPDATE projection.rebuild_runs SET report = jsonb_set(report, '{run_id}', to_jsonb(uuidv7())) \
             WHERE run_id = $1", &[&run],
        ).unwrap();
            assert_eq!(
                fixture.current(&mut handle.admin),
                None,
                "U6 receipt belongs to another run"
            );
        },
    );
}

#[test]
fn u6_same_version_new_rebuild_invalidates_previous_identity() {
    with_u6(
        "u6_same_version_new_rebuild_invalidates_previous_identity",
        |mut handle, fixture, run| {
            let auth = AuthorizationScope::new(
                TenantId(handle.tenant_id),
                PrincipalId(handle.user_id),
                Some(UserId(handle.user_id)),
                BoundedSet::new([WorkspaceId(fixture.family.scope_id)]).unwrap(),
            );
            assert_eq!(fixture.read_in_snapshot(&handle, &handle.auth), None);
            let prior = fixture.read_in_snapshot(&handle, &auth);
            assert!(prior.is_some());
            assert_ne!(fixture.open(&mut handle.admin), run);
            let f = &fixture.family;
            let version = handle
                .rt
                .block_on(serving_repo::serving_version(
                    &handle.runtime,
                    &handle.auth,
                    f,
                ))
                .unwrap();
            assert_eq!(version.as_deref(), Some("v1"));
            let readback = fixture.read_in_snapshot(&handle, &auth);
            assert_eq!(
                readback, None,
                "same-version open rebuild invalidates the prior U6 identity"
            );
            assert_ne!(readback, prior);
        },
    );
}

#[test]
fn u6_rejects_missing_second_zero() {
    with_u6(
        "u6_rejects_missing_second_zero",
        |mut handle, fixture, run| {
            handle.admin.execute(
            "UPDATE projection.rebuild_runs SET report = report #- '{sparse_coverage,strays}' WHERE run_id = $1",
            &[&run],
        ).unwrap();
            assert_eq!(
                fixture.current(&mut handle.admin),
                None,
                "U6 requires the second observed zero"
            );
        },
    );
}

#[test]
fn u6_rejects_nonzero_strays() {
    with_u6("u6_rejects_nonzero_strays", |mut handle, fixture, run| {
        handle.admin.execute(
            "UPDATE projection.rebuild_runs SET report = jsonb_set(report, '{sparse_coverage,strays}', '1') \
             WHERE run_id = $1", &[&run],
        ).unwrap();
        assert_eq!(
            fixture.current(&mut handle.admin),
            None,
            "U6 requires zero observed strays"
        );
    });
}

#[test]
fn u6_switch_away_and_back_does_not_revive_receipt() {
    with_u6(
        "u6_switch_away_and_back_does_not_revive_receipt",
        |mut handle, fixture, _| {
            for (current, next) in [("v1", "v2"), ("v2", "v1")] {
                let switched = handle
                    .rt
                    .block_on(serving_repo::switch_projection_version(
                        &handle.maintenance,
                        &fixture.family,
                        next,
                        Some((next.to_owned(), 0)),
                        Some((current.to_owned(), 0)),
                        ContinuationVerdict::Pass,
                    ))
                    .unwrap();
                assert_eq!(switched, SwitchOutcome::Switched);
            }
            assert_eq!(
                fixture.current(&mut handle.admin),
                None,
                "old U6 receipt cannot revive on reactivation"
            );
        },
    );
}

#[test]
fn u6_execute_acl_and_unverified_checkpoint_fail_closed() {
    run_db_fixture::<ServingFixture, _>(
        "u6_execute_acl_and_unverified_checkpoint_fail_closed",
        |mut handle| {
            let public: bool = handle
                .admin
                .query_one(
                    "SELECT has_function_privilege('public', $1, 'EXECUTE')",
                    &[&U6_DOOR],
                )
                .unwrap()
                .get(0);
            assert!(!public, "U6 door cannot be executed by PUBLIC");
            let permissions: (bool, bool) = {
                let row = handle.admin.query_one(
                "SELECT has_table_privilege('role_gateway', 'projection.rebuild_runs', 'SELECT'), \
                        has_column_privilege('role_maintenance','projection.stream_checkpoints', \
                                             'sparse_activation','UPDATE')", &[],
            ).unwrap();
                (row.get(0), row.get(1))
            };
            assert_eq!(permissions, (false, false));
            let fixture = U6Fixture::seed(&mut handle);
            assert_eq!(
                fixture.current(&mut handle.admin),
                None,
                "default activation carries no U6 proof"
            );
        },
    );
}

struct ServingFixture;

impl DbIntegrationFixture for ServingFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;

        for table in [
            "projection.stream_log",
            "projection.stream_checkpoints",
            "projection.processing_gaps",
        ] {
            let exists: bool = admin
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
                .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
                .get(0);
            if !exists {
                return Err(DbFixtureSkipReason::IsolationSetupFailed(format!(
                    "{table} does not exist — run `cargo xtask migrate` first"
                )));
            }
        }

        let ux_serving_one_exists: bool = admin
            .query_one(
                "SELECT to_regclass('projection.ux_serving_one') IS NOT NULL",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !ux_serving_one_exists {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "projection.ux_serving_one does not exist — run `cargo xtask migrate` \
                 (migration 0065) first"
                    .to_string(),
            ));
        }

        let tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"serving_repo.rs throwaway tenant"],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);

        let user_id: Uuid = admin
            .query_one(
                "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        admin
            .execute(
                "INSERT INTO control.memberships(tenant_id, user_id, role, state) \
                 VALUES ($1, $2, 'member', 'ACTIVE')",
                &[&tenant_id, &user_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let auth = AuthorizationScope::new(
            TenantId(tenant_id),
            PrincipalId(user_id),
            Some(UserId(user_id)),
            BoundedSet::<WorkspaceId>::new([]).map_err(|e| {
                DbFixtureSkipReason::IsolationSetupFailed(format!("auth scope: {e:?}"))
            })?,
        );

        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let runtime = rt
            // dep: PostgreSQL(role_gateway) — test opens a direct PG connection for setup/verification
            .block_on(RuntimeDbPool::connect(&dsn_as_role(&dsn, "role_gateway")))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let maintenance = rt
            // dep: PostgreSQL(role_maintenance) — test opens a direct PG connection for setup/verification
            .block_on(MaintenanceDbPool::connect(&dsn_as_role(
                &dsn,
                "role_maintenance",
            )))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;

        Ok(Handle {
            rt,
            runtime,
            maintenance,
            admin,
            tenant_id,
            user_id,
            auth,
        })
    }
}

fn family(handle: &Handle) -> StreamFamily {
    StreamFamily::new(
        TenantId(handle.tenant_id),
        "workspace",
        Uuid::new_v4(),
        "code",
        "retrieval_card",
    )
}

fn seed_checkpoint(
    admin: &mut Client,
    family: &StreamFamily,
    version: &str,
    serving: bool,
    shadow: bool,
) {
    admin
        .execute(
            "INSERT INTO projection.stream_checkpoints \
               (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version, \
                serving, shadow) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            &[
                &family.tenant_id.0,
                &family.scope_kind,
                &family.scope_id,
                &family.domain,
                &family.projection_kind,
                &version,
                &serving,
                &shadow,
            ],
        )
        .expect("seed stream_checkpoints row");
}

/// One `FAILED` `stream_log` row — the cheapest way to make `processing_gaps` (a view over
/// `FAILED | LOST`) report a non-zero `open_gaps` for a given key, same technique
/// `stream_repo.rs`'s own tests use.
fn seed_gap_row(admin: &mut Client, family: &StreamFamily, version: &str, seq: i64) {
    let now = SystemTime::now();
    admin
        .execute(
            "INSERT INTO projection.stream_log \
               (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version, \
                stream_seq, commit_seq, state, issued_at, settled_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$7,'FAILED',$8,$8)",
            &[
                &family.tenant_id.0,
                &family.scope_kind,
                &family.scope_id,
                &family.domain,
                &family.projection_kind,
                &version,
                &seq,
                &now,
            ],
        )
        .expect("seed FAILED stream_log row (open gap)");
}

fn read_serving_flags(admin: &mut Client, family: &StreamFamily, version: &str) -> (bool, bool) {
    let row = admin
        .query_one(
            "SELECT serving, shadow FROM projection.stream_checkpoints \
             WHERE tenant_id=$1 AND scope_kind=$2 AND scope_id=$3 AND domain=$4 \
               AND projection_kind=$5 AND projection_version=$6",
            &[
                &family.tenant_id.0,
                &family.scope_kind,
                &family.scope_id,
                &family.domain,
                &family.projection_kind,
                &version,
            ],
        )
        .expect("row must exist");
    (row.get(0), row.get(1))
}

/// §16.2 DB-layer constraint (migration `0065`): at most one `serving = true` row per stream
/// family, enforced by `ux_serving_one` — not by application discipline. A second `INSERT`
/// with `serving = true` for the same 5-column family must fail with a real
/// `unique_violation`, not merely be discouraged by convention.
#[test]
fn ux_serving_one_rejects_second_serving_row_for_same_family() {
    run_db_fixture::<ServingFixture, _>(
        "ux_serving_one_rejects_second_serving_row_for_same_family",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);

            let err = handle
                .admin
                .execute(
                    "INSERT INTO projection.stream_checkpoints \
                       (tenant_id, scope_kind, scope_id, domain, projection_kind, \
                        projection_version, serving, shadow) \
                     VALUES ($1,$2,$3,$4,$5,'v2',true,false)",
                    &[
                        &f.tenant_id.0,
                        &f.scope_kind,
                        &f.scope_id,
                        &f.domain,
                        &f.projection_kind,
                    ],
                )
                .expect_err(
                    "a second `serving = true` row for the same family must be rejected by \
                     ux_serving_one, not merely discouraged",
                );
            assert_eq!(
                err.code(),
                Some(&SqlState::UNIQUE_VIOLATION),
                "must fail as a real unique_violation (23505), not some other error class"
            );
        },
    );
}

/// §16.2's sole read-routing entry point: a family with one `serving` row and one `shadow`
/// row (same family, different `projection_version`) — `serving_version` must return the
/// `serving` version and only it. This is "shadow 行不出现在任何读路由结果里" pinned directly
/// at the one function retrieval is meant to call through.
#[test]
fn serving_version_never_returns_a_shadow_only_version() {
    run_db_fixture::<ServingFixture, _>(
        "serving_version_never_returns_a_shadow_only_version",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);

            let version = handle
                .rt
                .block_on(serving_repo::serving_version(
                    &handle.runtime,
                    &handle.auth,
                    &f,
                ))
                .expect("read must succeed")
                .expect("a serving row exists");
            assert_eq!(
                version, "v1",
                "must read the serving row, never the shadow row"
            );
        },
    );
}

/// `serving_version` on a family with no `serving = true` row yet (only shadow backfilling)
/// returns `None`, not an error and not the shadow version as a fallback.
#[test]
fn serving_version_is_none_when_only_a_shadow_row_exists() {
    run_db_fixture::<ServingFixture, _>(
        "serving_version_is_none_when_only_a_shadow_row_exists",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);

            let version = handle
                .rt
                .block_on(serving_repo::serving_version(
                    &handle.runtime,
                    &handle.auth,
                    &f,
                ))
                .expect("read must succeed");
            assert_eq!(version, None);
        },
    );
}

/// 正对照 (positive control): all three §16.3 criteria genuinely true — `visible(shadow) ==
/// visible(serving)`, zero open gaps on the shadow version, `ContinuationVerdict::Pass` —
/// `switch_projection_version` must commit the atomic switch (`SwitchOutcome::Switched`), the
/// old `v1` row must still exist with `serving = false` (rollback target, §16.3), and the new
/// `v2` row must end up `serving = true, shadow = false`.
#[test]
fn switch_projection_version_succeeds_when_all_three_criteria_hold_and_old_row_survives() {
    run_db_fixture::<ServingFixture, _>(
        "switch_projection_version_succeeds_when_all_three_criteria_hold_and_old_row_survives",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);
            // v2 has zero FAILED/LOST rows ⇒ shadow_open_gaps == 0.

            let outcome = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    "v2",
                    Some(("v2".to_string(), 10)),
                    Some(("v1".to_string(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("switch call must not error");
            assert_eq!(outcome, SwitchOutcome::Switched);

            let (v1_serving, v1_shadow) = read_serving_flags(&mut handle.admin, &f, "v1");
            assert!(!v1_serving, "old version must be retired");
            assert!(!v1_shadow, "old version was never shadow to begin with");
            let (v2_serving, v2_shadow) = read_serving_flags(&mut handle.admin, &f, "v2");
            assert!(v2_serving, "new version must now be serving");
            assert!(!v2_shadow, "new version must no longer be flagged shadow");

            // §16.3 "旧 version 行留作回滚目标" — the v1 row must still be present, not deleted.
            let v1_still_exists: bool = handle
                .admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM projection.stream_checkpoints \
                     WHERE tenant_id=$1 AND scope_kind=$2 AND scope_id=$3 AND domain=$4 \
                       AND projection_kind=$5 AND projection_version='v1')",
                    &[
                        &f.tenant_id.0,
                        &f.scope_kind,
                        &f.scope_id,
                        &f.domain,
                        &f.projection_kind,
                    ],
                )
                .expect("query must succeed")
                .get(0);
            assert!(
                v1_still_exists,
                "old version row must survive as a rollback target"
            );
        },
    );
}

/// §16.3 gate / G80-28 恒真闸检测, exercised through the real DB-backed switch function (the
/// pure-logic form lives in `humaux_projection::serving`'s own tests): baseline has
/// `visible_shadow == visible_serving` and would switch; injecting "shadow 少回填 1 个点"
/// (`visible_shadow` one less, all else — open_gaps, continuation — held identical) must flip
/// the outcome from `Switched` to `Rejected`, and the DB must show **no** state change at all
/// (not even the first of the two `UPDATE`s) — proving the rejection happens strictly before
/// any write, not as a half-applied switch.
#[test]
fn switch_projection_version_rejects_and_writes_nothing_when_shadow_missing_one_visible_point() {
    run_db_fixture::<ServingFixture, _>(
        "switch_projection_version_rejects_and_writes_nothing_when_shadow_missing_one_visible_point",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);

            let outcome = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    "v2",
                    Some(("v2".to_string(), 9)), // one short of visible_serving — the injected shortfall
                    Some(("v1".to_string(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("switch call must not error even when rejected");
            assert!(
                matches!(outcome, SwitchOutcome::Rejected(_)),
                "a one-point shadow shortfall must be rejected, not silently switched \
                 (if this stays Switched the criterion is a 恒真闸)"
            );

            let (v1_serving, _) = read_serving_flags(&mut handle.admin, &f, "v1");
            let (v2_serving, v2_shadow) = read_serving_flags(&mut handle.admin, &f, "v2");
            assert!(
                v1_serving,
                "rejection must leave the old serving row untouched"
            );
            assert!(
                !v2_serving,
                "rejection must never flip the new row to serving"
            );
            assert!(v2_shadow, "rejection must leave the shadow flag untouched");
        },
    );
}

/// §16.3 criterion ②: a `FAILED` row on the shadow version (`open_gaps == 1`) must reject the
/// switch even though criteria ① and ③ both hold.
#[test]
fn switch_projection_version_rejects_when_shadow_has_an_open_gap() {
    run_db_fixture::<ServingFixture, _>(
        "switch_projection_version_rejects_when_shadow_has_an_open_gap",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);
            seed_gap_row(&mut handle.admin, &f, "v2", 1);

            let outcome = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    "v2",
                    Some(("v2".to_string(), 10)),
                    Some(("v1".to_string(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("switch call must not error");
            assert!(matches!(outcome, SwitchOutcome::Rejected(_)));

            let (v1_serving, _) = read_serving_flags(&mut handle.admin, &f, "v1");
            assert!(
                v1_serving,
                "rejection must leave the old serving row untouched"
            );
        },
    );
}

/// Blocker regression (§16.3 "旧 version 行留作回滚目标"): `new_version` names no row in
/// `stream_checkpoints` at all — the exact real-PG repro from the review (typo'd version
/// string / a shadow row that was never created / one deleted concurrently). Criteria ①②③ all
/// genuinely hold given the caller's honest inputs (zero `processing_gaps` rows for a
/// nonexistent version really do count to zero, so criterion ② alone can't catch this). Before
/// the fix, the clear-`UPDATE` on `v1` committed while the set-`UPDATE` on the missing `v2`
/// matched zero rows, leaving the family with **zero** `serving` rows while still reporting
/// `Switched`. Must now report `SwitchOutcome::TargetVersionMissing` and leave `v1` untouched.
#[test]
fn switch_projection_version_reports_target_missing_and_writes_nothing_when_new_version_row_absent()
{
    run_db_fixture::<ServingFixture, _>(
        "switch_projection_version_reports_target_missing_and_writes_nothing_when_new_version_row_absent",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            // Deliberately no "v2" row seeded — this is the whole point of the regression.

            let outcome = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    "v2",
                    Some(("v2".to_string(), 10)),
                    Some(("v1".to_string(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("switch call must not error");
            assert_eq!(
                outcome,
                SwitchOutcome::TargetVersionMissing,
                "a missing target row must be its own distinguishable outcome, never silently \
                 reported as Switched"
            );

            let (v1_serving, _) = read_serving_flags(&mut handle.admin, &f, "v1");
            assert!(
                v1_serving,
                "the old serving row must survive untouched — the family must never end up \
                 with zero serving rows"
            );
        },
    );
}

/// §16.2/§16.3 version-consistency check: a `visible_serving` count tagged with a version that
/// does not match the family's actual current `serving` version must be rejected
/// (`VisibleVersionMismatch`), never silently trusted as if it were a real comparison.
#[test]
fn switch_projection_version_rejects_when_declared_serving_version_does_not_match_db() {
    run_db_fixture::<ServingFixture, _>(
        "switch_projection_version_rejects_when_declared_serving_version_does_not_match_db",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint(&mut handle.admin, &f, "v1", true, false);
            seed_checkpoint(&mut handle.admin, &f, "v2", false, true);

            let outcome = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    "v2",
                    Some(("v2".to_string(), 10)),
                    // Declares "v0" — nothing in the DB is serving "v0"; the real serving
                    // version is "v1". Must be rejected, not silently trusted at face value.
                    Some(("v0".to_string(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("switch call must not error");
            assert!(
                matches!(outcome, SwitchOutcome::Rejected(_)),
                "a declared version that does not match the DB's actual serving version must \
                 reject the switch"
            );

            let (v1_serving, _) = read_serving_flags(&mut handle.admin, &f, "v1");
            assert!(
                v1_serving,
                "rejection must leave the old serving row untouched"
            );
        },
    );
}

/// The read route is bound to the authenticated tenant before its own transaction starts; a
/// caller cannot pass a family from another tenant even though the gateway pool is reusable.
#[test]
fn serving_version_rejects_family_outside_authenticated_tenant() {
    run_db_fixture::<ServingFixture, _>(
        "serving_version_rejects_family_outside_authenticated_tenant",
        |handle| {
            let foreign = StreamFamily::new(
                TenantId(Uuid::new_v4()),
                "workspace",
                Uuid::new_v4(),
                "code",
                "retrieval_card",
            );
            let result = handle.rt.block_on(serving_repo::serving_version(
                &handle.runtime,
                &handle.auth,
                &foreign,
            ));
            assert!(matches!(
                result,
                Err(serving_repo::ServingRepoError::CrossTenant)
            ));
        },
    );
}

// ---- ADR-0140 / M11-EMB4: 1024d -> 384d dual-generation shadow backfill, switch & rollback ----

const V4_1024D_VERSION: &str = "text-embedding-v4@2026-08";
const A8M_384D_VERSION: &str = "bekko-embedding-v1-a8m@0123456789abcdef0123456789abcdef01234567";

fn seed_checkpoint_with_watermarks(
    admin: &mut Client,
    family: &StreamFamily,
    version: &str,
    serving: bool,
    shadow: bool,
    issued_highwater: i64,
    projection_highwater: i64,
) {
    admin
        .execute(
            "INSERT INTO projection.stream_checkpoints \
               (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version, \
                issued_highwater, projection_highwater, serving, shadow) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[
                &family.tenant_id.0,
                &family.scope_kind,
                &family.scope_id,
                &family.domain,
                &family.projection_kind,
                &version,
                &issued_highwater,
                &projection_highwater,
                &serving,
                &shadow,
            ],
        )
        .expect("seed watermarked stream_checkpoints row");
}

fn seed_stream_log_rows(
    admin: &mut Client,
    family: &StreamFamily,
    version: &str,
    seqs: std::ops::RangeInclusive<i64>,
    state: &str,
) {
    let now = SystemTime::now();
    let settled = matches!(
        state,
        "DONE" | "SKIPPED_BY_POLICY" | "FAILED" | "TOMBSTONED"
    )
    .then_some(now);
    for seq in seqs {
        admin
            .execute(
                "INSERT INTO projection.stream_log \
                   (tenant_id, scope_kind, scope_id, domain, projection_kind, projection_version, \
                    stream_seq, commit_seq, state, issued_at, settled_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10)",
                &[
                    &family.tenant_id.0,
                    &family.scope_kind,
                    &family.scope_id,
                    &family.domain,
                    &family.projection_kind,
                    &version,
                    &seq,
                    &state,
                    &now,
                    &settled,
                ],
            )
            .expect("seed stream_log row");
    }
}

fn read_watermarks(admin: &mut Client, family: &StreamFamily, version: &str) -> (i64, i64) {
    let row = admin
        .query_one(
            "SELECT issued_highwater, projection_highwater FROM projection.stream_checkpoints \
             WHERE tenant_id=$1 AND scope_kind=$2 AND scope_id=$3 AND domain=$4 \
               AND projection_kind=$5 AND projection_version=$6",
            &[
                &family.tenant_id.0,
                &family.scope_kind,
                &family.scope_id,
                &family.domain,
                &family.projection_kind,
                &version,
            ],
        )
        .expect("checkpoint row must exist");
    (row.get(0), row.get(1))
}

fn read_serving(handle: &Handle, family: &StreamFamily) -> Option<String> {
    handle
        .rt
        .block_on(serving_repo::serving_version(
            &handle.runtime,
            &handle.auth,
            family,
        ))
        .expect("serving_version read")
}

fn try_switch(
    handle: &Handle,
    family: &StreamFamily,
    target: &str,
    shadow_count: u64,
    serving_version: &str,
    serving_count: u64,
    verdict: ContinuationVerdict,
) -> SwitchOutcome {
    handle
        .rt
        .block_on(serving_repo::switch_projection_version(
            &handle.maintenance,
            family,
            target,
            Some((target.to_owned(), shadow_count)),
            Some((serving_version.to_owned(), serving_count)),
            verdict,
        ))
        .expect("switch_projection_version call")
}

fn advance_shadow_backfill(
    admin: &mut Client,
    family: &StreamFamily,
    version: &str,
    from_seq: i64,
    up_to_seq: i64,
) {
    seed_stream_log_rows(admin, family, version, from_seq..=up_to_seq, "DONE");
    admin
        .execute(
            "UPDATE projection.stream_checkpoints SET projection_highwater=$4 \
             WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3",
            &[&family.tenant_id.0, &family.scope_id, &version, &up_to_seq],
        )
        .expect("advance shadow projection_highwater");
}

fn read_checkpoint_updated_at(
    admin: &mut Client,
    family: &StreamFamily,
    version: &str,
) -> SystemTime {
    admin
        .query_one(
            "SELECT updated_at FROM projection.stream_checkpoints \
             WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3",
            &[&family.tenant_id.0, &family.scope_id, &version],
        )
        .expect("read checkpoint updated_at")
        .get(0)
}

/// ADR-0140 / M11-EMB4: initializing and backfilling the 384d `bekko-embedding-v1-a8m` shadow
/// generation alongside active 1024d `text-embedding-v4@2026-08` keeps `serving_version()` pinned
/// to `text-embedding-v4@2026-08` with zero mutations to the active generation's checkpoint or log.
#[test]
fn emb4_shadow_384d_backfill_keeps_1024d_serving_active_without_source_rewrite() {
    run_db_fixture::<ServingFixture, _>(
        "emb4_shadow_384d_backfill_keeps_1024d_serving_active_without_source_rewrite",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                V4_1024D_VERSION,
                true,
                false,
                10,
                10,
            );
            seed_stream_log_rows(&mut handle.admin, &f, V4_1024D_VERSION, 1..=10, "DONE");
            let v4_updated_before =
                read_checkpoint_updated_at(&mut handle.admin, &f, V4_1024D_VERSION);

            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                A8M_384D_VERSION,
                false,
                true,
                10,
                0,
            );

            for (from_seq, progress) in [(0_i64, 0_i64), (1, 5), (6, 10)] {
                if progress > 0 {
                    advance_shadow_backfill(
                        &mut handle.admin,
                        &f,
                        A8M_384D_VERSION,
                        from_seq,
                        progress,
                    );
                }
                assert_eq!(
                    read_serving(&handle, &f).as_deref(),
                    Some(V4_1024D_VERSION),
                    "active serving stays on 1024d v4 during shadow backfill (progress={progress})"
                );
                let state = handle
                    .rt
                    .block_on(serving_repo::family_read_state(
                        &handle.runtime,
                        &handle.auth,
                        &f.with_version(A8M_384D_VERSION),
                        serving_repo::UnservedLedger::Skip,
                    ))
                    .expect("family_read_state");
                assert!(state.initialized);
                assert_eq!(state.serving.as_deref(), Some(V4_1024D_VERSION));
            }

            assert_eq!(
                read_checkpoint_updated_at(&mut handle.admin, &f, V4_1024D_VERSION),
                v4_updated_before
            );
            let v4_done_rows: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM projection.stream_log \
                     WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3 AND state='DONE'",
                    &[&f.tenant_id.0, &f.scope_id, &V4_1024D_VERSION],
                )
                .expect("count v4 rows")
                .get(0);
            assert_eq!(v4_done_rows, 10);
            assert_eq!(
                read_watermarks(&mut handle.admin, &f, V4_1024D_VERSION),
                (10, 10)
            );
            assert_eq!(
                read_watermarks(&mut handle.admin, &f, A8M_384D_VERSION),
                (10, 10)
            );
        },
    );
}

/// ADR-0140 / M11-EMB4 red tests: atomic serving switch is refused whenever the 384d shadow
/// generation has an incomplete/lagging projection watermark, a visible count mismatch, an open
/// gap, or a non-pass continuation verdict; active serving remains on `text-embedding-v4@2026-08`.
#[test]
fn emb4_partial_384d_backfill_refuses_atomic_switch_and_keeps_1024d_serving() {
    run_db_fixture::<ServingFixture, _>(
        "emb4_partial_384d_backfill_refuses_atomic_switch_and_keeps_1024d_serving",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                V4_1024D_VERSION,
                true,
                false,
                10,
                10,
            );
            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                A8M_384D_VERSION,
                false,
                true,
                10,
                6,
            );
            seed_stream_log_rows(&mut handle.admin, &f, A8M_384D_VERSION, 1..=6, "DONE");

            // 1. Lagging projection watermark (6 < 10) refused even with equal visible counts.
            assert_eq!(
                try_switch(
                    &handle,
                    &f,
                    A8M_384D_VERSION,
                    10,
                    V4_1024D_VERSION,
                    10,
                    ContinuationVerdict::Pass,
                ),
                SwitchOutcome::Rejected(vec![SwitchRejection::OpenGaps])
            );
            assert_eq!(read_serving(&handle, &f).as_deref(), Some(V4_1024D_VERSION));

            // Align shadow watermark to (10, 10) for isolated count/verdict/gap fault checks.
            advance_shadow_backfill(&mut handle.admin, &f, A8M_384D_VERSION, 7, 10);

            // 2. Visible count mismatch (shadow missing 1 visible point).
            assert_eq!(
                try_switch(
                    &handle,
                    &f,
                    A8M_384D_VERSION,
                    9,
                    V4_1024D_VERSION,
                    10,
                    ContinuationVerdict::Pass,
                ),
                SwitchOutcome::Rejected(vec![SwitchRejection::VisibleMismatch])
            );

            // 3. Non-pass continuation verdicts refused even with watermark + count parity.
            for verdict in [
                ContinuationVerdict::Fail,
                ContinuationVerdict::Inconclusive,
                ContinuationVerdict::CannotEstablish,
            ] {
                assert_eq!(
                    try_switch(
                        &handle,
                        &f,
                        A8M_384D_VERSION,
                        10,
                        V4_1024D_VERSION,
                        10,
                        verdict,
                    ),
                    SwitchOutcome::Rejected(vec![SwitchRejection::BenchmarkNotPass])
                );
            }

            // 4. Open gap on shadow version (FAILED row) refused even at aligned watermarks.
            seed_gap_row(&mut handle.admin, &f, A8M_384D_VERSION, 11);
            assert_eq!(
                try_switch(
                    &handle,
                    &f,
                    A8M_384D_VERSION,
                    10,
                    V4_1024D_VERSION,
                    10,
                    ContinuationVerdict::Pass,
                ),
                SwitchOutcome::Rejected(vec![SwitchRejection::OpenGaps])
            );

            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, V4_1024D_VERSION),
                (true, false)
            );
            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, A8M_384D_VERSION),
                (false, true)
            );
            assert_eq!(read_serving(&handle, &f).as_deref(), Some(V4_1024D_VERSION));
        },
    );
}

/// ADR-0140 / M11-EMB4 green switch & reversible rollback proof: once 384d shadow achieves full
/// watermark + count parity with zero open gaps, atomic serving switch promotes it cleanly, and
/// rolling back restores the still-intact 1024d `text-embedding-v4@2026-08` generation atomically.
#[test]
fn emb4_atomic_switch_to_384d_and_reversible_rollback_to_1024d() {
    run_db_fixture::<ServingFixture, _>(
        "emb4_atomic_switch_to_384d_and_reversible_rollback_to_1024d",
        |mut handle| {
            let f = family(&handle);
            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                V4_1024D_VERSION,
                true,
                false,
                10,
                10,
            );
            seed_checkpoint_with_watermarks(
                &mut handle.admin,
                &f,
                A8M_384D_VERSION,
                false,
                true,
                10,
                10,
            );
            seed_stream_log_rows(&mut handle.admin, &f, V4_1024D_VERSION, 1..=10, "DONE");
            seed_stream_log_rows(&mut handle.admin, &f, A8M_384D_VERSION, 1..=10, "DONE");

            // Forward switch: 1024d -> 384d.
            let promoted = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    A8M_384D_VERSION,
                    Some((A8M_384D_VERSION.to_owned(), 10)),
                    Some((V4_1024D_VERSION.to_owned(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("forward switch");
            assert_eq!(promoted, SwitchOutcome::Switched);
            assert_eq!(
                handle
                    .rt
                    .block_on(serving_repo::serving_version(
                        &handle.runtime,
                        &handle.auth,
                        &f
                    ))
                    .expect("serving after promotion")
                    .as_deref(),
                Some(A8M_384D_VERSION)
            );
            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, A8M_384D_VERSION),
                (true, false)
            );
            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, V4_1024D_VERSION),
                (false, false)
            );
            assert_eq!(
                read_watermarks(&mut handle.admin, &f, V4_1024D_VERSION),
                (10, 10)
            );

            // Reversible rollback: 384d -> intact 1024d.
            let rolled_back = handle
                .rt
                .block_on(serving_repo::switch_projection_version(
                    &handle.maintenance,
                    &f,
                    V4_1024D_VERSION,
                    Some((V4_1024D_VERSION.to_owned(), 10)),
                    Some((A8M_384D_VERSION.to_owned(), 10)),
                    ContinuationVerdict::Pass,
                ))
                .expect("rollback switch");
            assert_eq!(rolled_back, SwitchOutcome::Switched);
            assert_eq!(
                handle
                    .rt
                    .block_on(serving_repo::serving_version(
                        &handle.runtime,
                        &handle.auth,
                        &f
                    ))
                    .expect("serving after rollback")
                    .as_deref(),
                Some(V4_1024D_VERSION)
            );
            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, V4_1024D_VERSION),
                (true, false)
            );
            assert_eq!(
                read_serving_flags(&mut handle.admin, &f, A8M_384D_VERSION),
                (false, false)
            );
            assert_eq!(
                read_watermarks(&mut handle.admin, &f, A8M_384D_VERSION),
                (10, 10)
            );
        },
    );
}
