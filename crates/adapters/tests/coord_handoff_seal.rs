//! `adapters::tests::coord_handoff_seal` — M18-HANDOFF-0: sealed `coord.handoffs` rows stay
//!   tenant-isolated, immutable, and unique on `(tenant_id, idempotency_key)`.
//! Depends-on: crates=[humaux-testkit, postgres, uuid]; services=[PostgreSQL(owner)
//!   r=[coord.handoffs] w=[control.tenants, control.workspaces, coord.handoffs, coord.task_runs, coord.tasks, private.continuity_projects],
//!   PostgreSQL(role_gateway) r=[coord.handoffs] w=[coord.handoffs]];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[humaux-testkit, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [each handle owns throwaway tenants and purges them on drop; gateway assertions run
//!   under role_gateway with the tenant GUC; a seal requires an active lease
//!   (finished_at IS NULL AND lease_expires_at > clock_timestamp()); missing migration 0369 fails the fixture]
//! Spec: ADR-0109 D-C; ADR-0143 §3; §62; §79.2

use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::error::SqlState;
use postgres::{Client, NoTls};
use uuid::Uuid;

const INTENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

struct Seal {
    tenant_id: Uuid,
    project_id: Uuid,
    task_id: Uuid,
    task_run_id: Uuid,
    fencing_token: i64,
}

struct Handle {
    admin: Client,
    gateway: Client,
    tenants: Vec<Uuid>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        for tenant_id in &self.tenants {
            let purged = purge_tenant_fixture_sql(&tenant_id.to_string())
                .and_then(|sql| self.admin.batch_execute(&sql).map_err(|e| e.to_string()));
            if let Err(error) = purged {
                eprintln!("coord_handoff_seal cleanup failed for tenant {tenant_id}: {error}");
            }
        }
    }
}

struct SealFixture;

impl DbIntegrationFixture for SealFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — fixture setup, catalog witnesses, and tenant purge
        let admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let mut admin = admin;
        let sealed: bool = admin
            .query_one(
                "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('coord.handoffs')
                                 AND attname = 'idempotency_key' AND NOT attisdropped)",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !sealed {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "missing object: coord.handoffs.idempotency_key (migration 0369)".to_string(),
            ));
        }
        // dep: PostgreSQL(role_gateway) — sealed-row reads and writes under the tenant GUC
        let gateway = Client::connect(&dsn_as_role(&dsn, "role_gateway"), NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        Ok(Handle {
            admin,
            gateway,
            tenants: Vec::new(),
        })
    }
}

fn seed(handle: &mut Handle) -> Seal {
    let tenant_id: Uuid = handle
        .admin
        .query_one(
            "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
            &[&"e2e-fixture coord_handoff_seal.rs throwaway tenant"],
        )
        .expect("tenant")
        .get(0);
    handle.tenants.push(tenant_id);
    let workspace_id: Uuid = handle
        .admin
        .query_one(
            "INSERT INTO control.workspaces (tenant_id, name) VALUES ($1, 'w') RETURNING workspace_id",
            &[&tenant_id],
        )
        .expect("workspace")
        .get(0);
    let project_id = Uuid::now_v7();
    handle
        .admin
        .execute(
            "INSERT INTO private.continuity_projects (tenant_id, workspace_id, project_id, title)
             VALUES ($1, $2, $3, 'handoff')",
            &[&tenant_id, &workspace_id, &project_id],
        )
        .expect("project");
    let task_id: Uuid = handle
        .admin
        .query_one(
            "INSERT INTO coord.tasks (tenant_id, title, project_id, fencing_seq, state)
             VALUES ($1, 'handoff', $2, 1, 'WORKING') RETURNING task_id",
            &[&tenant_id, &project_id],
        )
        .expect("task")
        .get(0);
    let owner = Uuid::now_v7();
    let task_run_id: Uuid = handle
        .admin
        .query_one(
            "INSERT INTO coord.task_runs (tenant_id, task_id, lease_owner, lease_expires_at, fencing_token)
             VALUES ($1, $2, $3, clock_timestamp() + interval '5 minutes', 1)
             RETURNING task_run_id",
            &[&tenant_id, &task_id, &owner],
        )
        .expect("run")
        .get(0);
    Seal {
        tenant_id,
        project_id,
        task_id,
        task_run_id,
        fencing_token: 1,
    }
}

fn as_tenant(client: &mut Client, tenant_id: Uuid) {
    client
        .execute(
            "SELECT set_config('humaux.tenant_id', $1, false)",
            &[&tenant_id.to_string()],
        )
        .expect("tenant guc");
}

fn insert_seal(client: &mut Client, seal: &Seal, key: &str) -> Result<u64, postgres::Error> {
    client.execute(
        "INSERT INTO coord.handoffs (
            tenant_id, task_id, project_id, task_run_id, fencing_token, idempotency_key,
            intent_sha256, task_project_version, customer_binding_version, authorization_epoch,
            remaining_items, original_receipts, artifact_pointers, summary)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, 0, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb, 'sealed')",
        &[
            &seal.tenant_id,
            &seal.task_id,
            &seal.project_id,
            &seal.task_run_id,
            &seal.fencing_token,
            &key,
            &INTENT,
        ],
    )
}

#[test]
fn sealed_handoff_is_readable_by_its_tenant() {
    run_db_fixture::<SealFixture, _>("sealed_handoff_is_readable_by_its_tenant", |mut handle| {
        let seal = seed(&mut handle);
        as_tenant(&mut handle.gateway, seal.tenant_id);
        insert_seal(&mut handle.gateway, &seal, "handoff-1").expect("gateway inserts one seal");
        let count: i64 = handle
            .gateway
            .query_one(
                "SELECT count(*) FROM coord.handoffs WHERE idempotency_key = 'handoff-1'",
                &[],
            )
            .expect("gateway reads its seal")
            .get(0);
        assert_eq!(count, 1);
    });
}

#[test]
fn sealed_handoff_is_hidden_from_another_tenant() {
    run_db_fixture::<SealFixture, _>(
        "sealed_handoff_is_hidden_from_another_tenant",
        |mut handle| {
            let owner = seed(&mut handle);
            let other = seed(&mut handle);
            as_tenant(&mut handle.gateway, owner.tenant_id);
            insert_seal(&mut handle.gateway, &owner, "handoff-rls").expect("owner seal");
            as_tenant(&mut handle.gateway, other.tenant_id);
            let visible: i64 = handle
                .gateway
                .query_one("SELECT count(*) FROM coord.handoffs", &[])
                .expect("other tenant read")
                .get(0);
            assert_eq!(visible, 0, "FORCE RLS must hide the other tenant's seal");
            let cross = insert_seal(&mut handle.gateway, &owner, "handoff-cross");
            let error = cross.expect_err("cross-tenant insert must fail");
            assert!(
                matches!(
                    error.code(),
                    Some(&SqlState::INSUFFICIENT_PRIVILEGE) | Some(&SqlState::CHECK_VIOLATION)
                ),
                "cross-tenant seal must be rejected, got {:?}",
                error.code()
            );
            let landed: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM coord.handoffs WHERE idempotency_key = 'handoff-cross'",
                    &[],
                )
                .expect("owner counts rejected seal")
                .get(0);
            assert_eq!(landed, 0);
        },
    );
}

#[test]
fn gateway_cannot_update_or_delete_a_seal() {
    run_db_fixture::<SealFixture, _>("gateway_cannot_update_or_delete_a_seal", |mut handle| {
        let seal = seed(&mut handle);
        as_tenant(&mut handle.gateway, seal.tenant_id);
        insert_seal(&mut handle.gateway, &seal, "handoff-immutable").expect("seal");
        let update = handle
            .gateway
            .execute(
                "UPDATE coord.handoffs SET summary = 'changed' WHERE idempotency_key = 'handoff-immutable'",
                &[],
            )
            .expect_err("gateway UPDATE");
        assert_eq!(update.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
        let delete = handle
            .gateway
            .execute(
                "DELETE FROM coord.handoffs WHERE idempotency_key = 'handoff-immutable'",
                &[],
            )
            .expect_err("gateway DELETE");
        assert_eq!(delete.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
        let owner_update = handle
            .admin
            .execute(
                "UPDATE coord.handoffs SET summary = 'changed' WHERE tenant_id = $1",
                &[&seal.tenant_id],
            )
            .expect_err("owner UPDATE");
        assert_eq!(owner_update.code(), Some(&SqlState::CHECK_VIOLATION));
        let owner_delete = handle
            .admin
            .execute(
                "DELETE FROM coord.handoffs WHERE tenant_id = $1",
                &[&seal.tenant_id],
            )
            .expect_err("owner DELETE");
        assert_eq!(owner_delete.code(), Some(&SqlState::CHECK_VIOLATION));
    });
}

#[test]
fn duplicate_idempotency_key_conflicts_inside_one_tenant() {
    run_db_fixture::<SealFixture, _>(
        "duplicate_idempotency_key_conflicts_inside_one_tenant",
        |mut handle| {
            let first = seed(&mut handle);
            as_tenant(&mut handle.gateway, first.tenant_id);
            insert_seal(&mut handle.gateway, &first, "same-key").expect("first seal");
            let second_run = seed_second_run(&mut handle, &first);
            let duplicate = insert_seal(&mut handle.gateway, &second_run, "same-key");
            let error = duplicate.expect_err("duplicate idempotency key");
            assert_eq!(error.code(), Some(&SqlState::UNIQUE_VIOLATION));

            let other = seed(&mut handle);
            as_tenant(&mut handle.gateway, other.tenant_id);
            insert_seal(&mut handle.gateway, &other, "same-key")
                .expect("the same key in another tenant is a different seal");
        },
    );
}

fn seed_second_run(handle: &mut Handle, seal: &Seal) -> Seal {
    handle
        .admin
        .execute(
            "UPDATE coord.task_runs SET finished_at = clock_timestamp() WHERE task_run_id = $1",
            &[&seal.task_run_id],
        )
        .expect("close the first run");
    handle
        .admin
        .execute(
            "UPDATE coord.tasks SET fencing_seq = 2 WHERE task_id = $1",
            &[&seal.task_id],
        )
        .expect("advance the fence");
    let owner = Uuid::now_v7();
    let task_run_id: Uuid = handle
        .admin
        .query_one(
            "INSERT INTO coord.task_runs (tenant_id, task_id, lease_owner, lease_expires_at, fencing_token)
             VALUES ($1, $2, $3, clock_timestamp() + interval '5 minutes', 2)
             RETURNING task_run_id",
            &[&seal.tenant_id, &seal.task_id, &owner],
        )
        .expect("second run")
        .get(0);
    Seal {
        tenant_id: seal.tenant_id,
        project_id: seal.project_id,
        task_id: seal.task_id,
        task_run_id,
        fencing_token: 2,
    }
}

#[test]
fn finished_run_cannot_seal_a_handoff() {
    run_db_fixture::<SealFixture, _>("finished_run_cannot_seal_a_handoff", |mut handle| {
        let seal = seed(&mut handle);
        handle
            .admin
            .execute(
                "UPDATE coord.task_runs SET finished_at = clock_timestamp() WHERE task_run_id = $1",
                &[&seal.task_run_id],
            )
            .expect("finish the run");
        as_tenant(&mut handle.gateway, seal.tenant_id);
        let error = insert_seal(&mut handle.gateway, &seal, "handoff-finished")
            .expect_err("finished run must not seal");
        assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION));
        let landed: i64 = handle
            .admin
            .query_one(
                "SELECT count(*) FROM coord.handoffs WHERE idempotency_key = 'handoff-finished'",
                &[],
            )
            .expect("count rejected seal")
            .get(0);
        assert_eq!(landed, 0);
    });
}

#[test]
fn expired_lease_cannot_seal_a_handoff() {
    run_db_fixture::<SealFixture, _>("expired_lease_cannot_seal_a_handoff", |mut handle| {
        let seal = seed(&mut handle);
        handle
            .admin
            .execute(
                "UPDATE coord.task_runs SET lease_expires_at = clock_timestamp() - interval '1 second'
                 WHERE task_run_id = $1",
                &[&seal.task_run_id],
            )
            .expect("expire the lease");
        as_tenant(&mut handle.gateway, seal.tenant_id);
        let error = insert_seal(&mut handle.gateway, &seal, "handoff-expired")
            .expect_err("expired lease must not seal");
        assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION));
        let landed: i64 = handle
            .admin
            .query_one(
                "SELECT count(*) FROM coord.handoffs WHERE idempotency_key = 'handoff-expired'",
                &[],
            )
            .expect("count rejected seal")
            .get(0);
        assert_eq!(landed, 0);
    });
}

#[test]
fn force_rls_remains_on_coord_handoffs() {
    run_db_fixture::<SealFixture, _>("force_rls_remains_on_coord_handoffs", |mut handle| {
        let row = handle
            .admin
            .query_one(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                 WHERE oid = 'coord.handoffs'::regclass",
                &[],
            )
            .expect("catalog");
        let enabled: bool = row.get(0);
        let forced: bool = row.get(1);
        assert!(enabled && forced);
    });
}
