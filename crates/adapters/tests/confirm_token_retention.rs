//! `adapters::tests::confirm_token_retention` — §33.10 rule 9 / card 21 (card 1 review P2, folded) —
//!   `control.sweep_confirm_tokens` against a real Postgres, through the one caller-side door
//!   (`confirm_token_repo::sweep_expired`) and the maintenance role that owns it.
//! Depends-on: crates=[humaux-adapters, humaux-testkit, postgres, sha2, sqlx, tokio]; services=[PostgreSQL(any)
//!   w=[control.confirm_tokens, control.tenants, control.users, control.workspaces],
//!   PostgreSQL(role_maintenance)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::confirm_token_repo,
//!   adapters::postgres, adapters::tests::support::throwaway_db, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [four rows cover the sweep predicate's truth table and a fifth in another tenant proves RLS scoping;
//!   every test owns its throwaway database humaux_thread_c35_confirm_<pid>_<n> (a sweep deletes rows, so never on
//!   the shared dev database, ruling E8); no DSN or unreachable DB is a visible SKIP]
//! Spec: Baseline §79.2; ADR-0062 D-G
//!
//! What this pins that the migration manifests cannot: 0169/0170's manifests assert the sweep
//! *exists* with the right owner, `search_path` and EXECUTE set. They never assert what it
//! deletes. The retention predicate — the whole point of the migration — was verified by one
//! hand-run and then by nothing, on a table whose defect was unbounded growth. Four rows in the
//! caller's tenant cover the predicate's whole truth table, and a fifth in a second tenant
//! covers the RLS scoping that keeps a sweep from becoming a cross-tenant erase.
//!
//! Three-state skip (§79.2): no DSN or an unreachable DB prints a visible SKIP and returns.

use std::time::{Duration, SystemTime};

use humaux_adapters::confirm_token_repo;
use humaux_adapters::postgres::MaintenanceDbPool;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use sha2::{Digest, Sha256};
use sqlx::types::Uuid;

#[path = "support/throwaway_db.rs"]
#[allow(dead_code)]
mod throwaway_db;
use throwaway_db::ThrowawayDb;

/// The audit-retention window this file sweeps with: a token consumed inside it survives, one
/// consumed before it does not.
const RETENTION: Duration = Duration::from_secs(3600);
/// Larger than any row count seeded here: the bound itself is pinned by `maintenance_doors.rs` (T-G1).
const LIMIT: i32 = 100;

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

/// Fields drop in order: the pool and the owner connection close before `_db` drops the database.
struct Handle {
    rt: tokio::runtime::Runtime,
    maintenance: MaintenanceDbPool,
    admin: Client,
    dsn: String,
    tenant_id: Uuid,
    other_tenant_id: Uuid,
    user_id: Uuid,
    _db: ThrowawayDb,
}

struct ConfirmTokenFixture;

impl DbIntegrationFixture for ConfirmTokenFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let db = throwaway_db::create("c35_confirm")?;
        let dsn = db.dsn();
        // dep: PostgreSQL(any) — opens the owner connection to this test's throwaway database
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;

        let tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"confirm_token_retention.rs throwaway tenant"],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let other_tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"confirm_token_retention.rs bystander tenant"],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let user_id = Uuid::new_v4();
        admin
            .execute(
                "INSERT INTO control.users (user_id) VALUES ($1)",
                &[&user_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;

        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        // dep: PostgreSQL(role_maintenance) — opens the role-scoped connection for `isolate`
        let maintenance = rt
            .block_on(MaintenanceDbPool::connect(&dsn_as_role(
                &dsn,
                "role_maintenance",
            )))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;

        Ok(Handle {
            rt,
            maintenance,
            admin,
            dsn,
            tenant_id,
            other_tenant_id,
            user_id,
            _db: db,
        })
    }
}

/// Seeds one token with the exact `(issued_at, expires_at, consumed_at)` the case under test
/// needs. `label` is both the `operation` key and the nonce seed, so every row is identifiable
/// after the sweep without reading any secret material.
fn seed_token(
    handle: &mut Handle,
    tenant_id: Uuid,
    label: &str,
    expires_in: i64,
    consumed_secs_ago: Option<i64>,
) {
    let now = SystemTime::now();
    let issued_at = now - Duration::from_secs(24 * 3600);
    let expires_at = if expires_in >= 0 {
        now + Duration::from_secs(expires_in as u64)
    } else {
        now - Duration::from_secs((-expires_in) as u64)
    };
    let consumed_at = consumed_secs_ago.map(|s| now - Duration::from_secs(s as u64));
    let nonce = Sha256::digest(label.as_bytes()).to_vec();
    let user_id = handle.user_id;
    handle
        .admin
        .execute(
            // ADR-0054 D-C (migration 0187): an ADR-0054 gateway names the workspace every token
            // was minted for — the rows seeded here have that shape, one workspace per token.
            "WITH w AS (INSERT INTO control.workspaces (tenant_id, name) \
                          VALUES ($1, 'confirm_token_retention.rs workspace') RETURNING workspace_id) \
             INSERT INTO control.confirm_tokens \
               (tenant_id, user_id, operation, target_id, nonce_sha256, issued_at, expires_at, \
                consumed_at, workspace_id) \
             SELECT $1, $2::uuid, $3::text, $4::uuid, $5::bytea, $6::timestamptz, $7::timestamptz, \
                    $8::timestamptz, w.workspace_id FROM w",
            &[
                &tenant_id,
                &user_id,
                &label,
                &Uuid::new_v4(),
                &nonce,
                &issued_at,
                &expires_at,
                &consumed_at,
            ],
        )
        .expect("seed confirm token");
}

/// The `operation` labels still present for one tenant, sorted.
fn surviving(handle: &mut Handle, tenant_id: Uuid) -> Vec<String> {
    handle
        .admin
        .query(
            "SELECT operation FROM control.confirm_tokens WHERE tenant_id = $1 ORDER BY operation",
            &[&tenant_id],
        )
        .expect("read surviving tokens")
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect()
}

/// The whole retention predicate in one pass: expired-and-never-consumed goes, expired-and-
/// consumed-long-ago goes, expired-but-consumed-recently STAYS (the §9 audit answer "which
/// confirm token authorized this destructive call" must outlive the call), unexpired STAYS
/// (it can still gate a call), and another tenant's expired row STAYS (FORCE RLS scopes the
/// definer's own DELETE — a sweep is never a cross-tenant erase).
///
/// Fault injection: drop `expires_at < now()` from the door's predicate (0218, 0169's verbatim) and `still.unexpired` goes
/// with it; drop the `consumed_at IS NULL OR ...` clause and the recently-consumed audit row is
/// erased; call the sweep without a tenant context and the count is 0 instead of 2.
#[test]
fn the_sweep_deletes_only_expired_tokens_no_longer_wanted_as_audit() {
    run_db_fixture::<ConfirmTokenFixture, _>(
        "the_sweep_deletes_only_expired_tokens_no_longer_wanted_as_audit",
        |mut handle| {
            let tenant_id = handle.tenant_id;
            let other = handle.other_tenant_id;
            // deletable: expired, never consumed — nothing happened, no audit event to keep.
            seed_token(&mut handle, tenant_id, "memory.pin", -60, None);
            // deletable: expired AND consumed longer ago than the retention window.
            seed_token(&mut handle, tenant_id, "memory.unpin", -60, Some(7200));
            // kept: expired but consumed inside the retention window (still audit).
            seed_token(&mut handle, tenant_id, "memory.archive", -60, Some(60));
            // kept: not expired yet — it can still gate a call.
            seed_token(&mut handle, tenant_id, "memory.restore", 600, None);
            // kept: another tenant's expired, unconsumed row.
            seed_token(&mut handle, other, "memory.confirm", -60, None);

            let deleted = handle
                .rt
                .block_on(confirm_token_repo::sweep_expired(
                    &handle.maintenance,
                    tenant_id,
                    RETENTION,
                    LIMIT,
                ))
                .expect("sweep runs under role_maintenance");
            assert_eq!(
                deleted, 2,
                "exactly the two rows that can no longer gate anything and are no longer audit"
            );
            assert_eq!(
                surviving(&mut handle, tenant_id),
                vec!["memory.archive".to_owned(), "memory.restore".to_owned()],
                "a recently-consumed token and an unexpired one must both survive"
            );
            assert_eq!(
                surviving(&mut handle, other),
                vec!["memory.confirm".to_owned()],
                "RLS scopes the definer's DELETE: another tenant's rows are untouchable"
            );

            // Idempotent: a second sweep of the same tenant finds nothing left to delete.
            let again = handle
                .rt
                .block_on(confirm_token_repo::sweep_expired(
                    &handle.maintenance,
                    tenant_id,
                    RETENTION,
                    LIMIT,
                ))
                .expect("second sweep");
            assert_eq!(again, 0, "the sweep must converge, not re-delete");

            // A zero retention makes the recently-consumed row deletable too — proof the
            // interval is the CALLER's policy and not a literal frozen inside the function.
            let zero = handle
                .rt
                .block_on(confirm_token_repo::sweep_expired(
                    &handle.maintenance,
                    tenant_id,
                    Duration::ZERO,
                    LIMIT,
                ))
                .expect("zero-retention sweep");
            assert_eq!(zero, 1, "the consumed-recently row is retention-gated");
            assert_eq!(
                surviving(&mut handle, tenant_id),
                vec!["memory.restore".to_owned()],
                "an unexpired token is never deletable, at any retention"
            );
        },
    );
}

/// §6.2.1: the sweep is the ONLY door. `role_maintenance` holds no table-level DELETE on
/// `control.confirm_tokens` (0169 granted one, `xtask rls-check` caught it, 0170 revoked it) —
/// so an operator who skips the function and types the predicate by hand is refused by the
/// database, not by convention. This is the assertion that keeps the retraction honest.
#[test]
fn the_maintenance_role_cannot_delete_a_confirm_token_directly() {
    run_db_fixture::<ConfirmTokenFixture, _>(
        "the_maintenance_role_cannot_delete_a_confirm_token_directly",
        |mut handle| {
            let tenant_id = handle.tenant_id;
            seed_token(&mut handle, tenant_id, "memory.pin", -60, None);

            // dep: PostgreSQL(any) — opens the role-scoped connection for `the_maintenance_role_cannot_delete_a_confirm_token_directly`
            let mut maintenance =
                Client::connect(&dsn_as_role(&handle.dsn, "role_maintenance"), NoTls)
                    .expect("role_maintenance connects");
            maintenance
                .batch_execute(&format!("SET humaux.tenant_id = '{tenant_id}'"))
                .expect("tenant context");
            let refused = maintenance.execute(
                "DELETE FROM control.confirm_tokens WHERE expires_at < now()",
                &[],
            );
            let error = refused.expect_err("a direct DELETE must be refused");
            assert_eq!(
                error.code().map(|c| c.code()),
                Some("42501"),
                "insufficient_privilege, not some other failure: {error}"
            );
            assert_eq!(
                surviving(&mut handle, tenant_id),
                vec!["memory.pin".to_owned()],
                "the row must still be there after the refused DELETE"
            );
        },
    );
}

#[test]
fn issue_13_rehearsal_seed_and_counts() {
    const SCRIPT: &str = include_str!("../../../docs/ops/rehearse.sh");

    fn quoted(name: &str) -> &str {
        let prefix = format!("{name}=");
        SCRIPT
            .lines()
            .find_map(|line| line.trim_start().strip_prefix(prefix.as_str()))
            .and_then(|assignment| {
                let content = assignment.split_once('"')?.1;
                content.split_once('"').map(|(value, _)| value)
            })
            .unwrap_or_else(|| panic!("missing quoted assignment {name}"))
    }

    fn counts_for(cell: Uuid, name: &str) -> String {
        let cell = cell.to_string();
        let tenants = quoted("MD_TENANTS_SQL").replace("$CELL_ID", &cell);
        let counts = SCRIPT
            .split_once("MD_COUNTS_SQL=\"")
            .expect("count query start")
            .1
            .split_once('"')
            .expect("count query end")
            .0
            .replace("$MD_TENANTS_SQL", &tenants)
            .replace("$CELL_ID", &cell);
        let key = match name {
            "MD_SEEDED" | "MD_REMAINING" => quoted("MD_COUNT_ROW_SQL"),
            other => quoted(other),
        };
        if matches!(name, "MD_SEEDED" | "MD_REMAINING") {
            assert_eq!(quoted(name), "$MD_COUNT_ROW_SQL");
        }
        key.replace("$MD_COUNTS_SQL", &counts)
            .replace("$MD_TENANTS_SQL", &tenants)
            .replace("$CELL_ID", &cell)
    }

    fn seed(db: &mut Client, cell: Uuid) {
        let seed = SCRIPT
            .split_once("<<'MDSQL'\n")
            .expect("rehearsal seed start")
            .1
            .split_once("\nMDSQL\n")
            .expect("rehearsal seed end")
            .0;
        let seed = seed
            .replace(":'k'", "'6'")
            .replace(":'run_id'", &format!("'{cell}'"));
        let mut transaction = db.transaction().expect("disposable transaction");
        if let Err(error) = transaction.batch_execute(&seed) {
            let error = error.as_db_error().expect("SQL error");
            panic!(
                "rehearsal seed SQLSTATE={} constraint={:?}: {}",
                error.code().code(),
                error.constraint(),
                error.message()
            );
        }
        transaction.commit().expect("rehearsal seed");
    }

    fn tenants(db: &mut Client, cell: Uuid) -> Vec<Uuid> {
        let ids: Vec<_> = db
            .query(&counts_for(cell, "MD_TENANTS_SQL"), &[])
            .expect("fixture tenants")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(ids.len(), 8);
        ids
    }

    fn purge(db: &mut Client, tenant: Uuid) -> [i64; 3] {
        let mut transaction = db.transaction().expect("disposable purge transaction");
        transaction
            .batch_execute("SET LOCAL ROLE role_maintenance")
            .expect("maintenance role");
        transaction
            .query_one(
                "SELECT set_config('humaux.tenant_id', $1, true)",
                &[&tenant.to_string()],
            )
            .expect("maintenance tenant");
        let row = transaction
            .query_one(
                "SELECT control.sweep_confirm_tokens('0'::interval,2),
                ops.purge_expired_selection_snapshots(2),
                ops.purge_terminal_jobs('0'::interval,'0'::interval,'1 minute'::interval,2)",
                &[],
            )
            .expect("real maintenance doors");
        transaction.commit().expect("maintenance receipts");
        [row.get(0), row.get(1), row.get(2)]
    }

    fn text(db: &mut Client, cell: Uuid, name: &str) -> String {
        db.query_one(&counts_for(cell, name), &[])
            .expect(name)
            .get(0)
    }

    fn number(db: &mut Client, cell: Uuid, name: &str) -> i64 {
        db.query_one(&counts_for(cell, name), &[])
            .expect(name)
            .get(0)
    }

    run_db_fixture::<ConfirmTokenFixture, _>("issue-13 disposable rehearsal", |mut handle| {
        let db = &mut handle.admin;
        let version: i32 = db
            .query_one("SELECT current_setting('server_version_num')::int", &[])
            .expect("PG19 version")
            .get(0);
        assert_eq!(version / 10000, 19);
        let cell = Uuid::new_v4();
        let bystander = Uuid::new_v4();
        seed(db, cell);
        seed(db, bystander);
        let target_tenants = tenants(db, cell);
        let bystander_tenants = tenants(db, bystander);
        assert_eq!(purge(db, bystander_tenants[0]), [2; 3]);
        assert_eq!(number(db, cell, "MD_K9_RECEIPTS"), 0);
        let initial = text(db, cell, "MD_SEEDED");
        assert_eq!(initial, "48 48 48");
        assert_eq!(number(db, cell, "MD_LEFT_SQL"), 144);
        assert_eq!(purge(db, target_tenants[0]), [2; 3]);
        let interrupted = number(db, cell, "MD_LEFT_SQL");
        assert_eq!(interrupted, 138);
        assert_eq!(number(db, cell, "MD_K9_RECEIPTS"), 3);
        for tenant in target_tenants {
            for _ in 0..3 {
                purge(db, tenant);
            }
        }
        let remaining = text(db, cell, "MD_REMAINING");
        assert_eq!(remaining, "0 0 0");
        assert_eq!(number(db, cell, "MD_LEFT_SQL"), 0);
        let receipts = text(db, cell, "MD_RECEIPTS");
        assert_eq!(receipts, "48 48 48");
        let untouched = text(db, bystander, "MD_REMAINING");
        assert_eq!(untouched, "46 46 46");
        assert_eq!(text(db, bystander, "MD_RECEIPTS"), "2 2 2");
        println!(
            "issue-13 PG{version}: seeded={initial}; interrupted={interrupted}; remaining={remaining}; receipts={receipts}; other fixture={untouched}"
        );
    });
}
