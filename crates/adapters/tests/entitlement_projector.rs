//! `adapters::tests::entitlement_projector` — the persisted entitlement projector of migration 0267 against a real
//!   PostgreSQL throwaway database: `recompute` is deterministic and idempotent over a tenant's grants, keeps the period
//!   the renewal door advanced, leaves a grantless tenant alone; onboarding grants a plan version and leaves the snapshot
//!   to the projector; no runtime role reads the raw grants (G-M04-13).
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, serde_json, tokio,
//!   uuid]; services=[PostgreSQL(owner) r=[control.audit_events, control.bmo_forward_approvals, control.plans] w=[control.entitlement_grants,
//!   control.entitlement_snapshots, control.plan_versions, control.quota_windows, control.tenants]
//!   x=[control.ensure_admission_tier, control.ensure_user, control.entitlement_grants_for_projection,
//!   control.onboard_tenant, control.write_entitlement_snapshot],
//!   PostgreSQL(role_migration_owner) x=[control.approve_forward_bmo_plan],
//!   PostgreSQL(role_maintenance) x=[control.consume_forward_bmo_plan],
//!   PostgreSQL(role_gateway) w=[control.usage_reservations] x=[control.pin_lease_plan, control.route_pin_charge]];
//!   env=[]; modules=[adapters::entitlement_repo, adapters::plan_repo, adapters::postgres,
//!   adapters::tests::support::throwaway_db, application::entitlement, application::membership_admin, application::operator_provisioning, domain::error, domain::ids, domain::plan, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [every test owns its throwaway database humaux_thread_m04_ent_<pid>_<n>, created and migrated by the
//!   fixture and dropped by its Drop even on panic; recompute runs as role_maintenance through entitlement_repo, the
//!   stored rows are read back as the database owner so the assertions judge the table and not the repository's reading
//!   of it; every expected snapshot is the full effective object, never a presence check; no DSN or unreachable DB is a
//!   visible §79.2 skip]
//! Spec: Baseline §76; §71.1; §72.2.1; §78.2; §79.2

use humaux_adapters::entitlement_repo::{self, RecomputeOutcome};
use humaux_adapters::plan_repo;
use humaux_adapters::postgres::MaintenanceDbPool;
use humaux_application::entitlement::GrantSource;
use humaux_application::membership_admin::AdminAction;
use humaux_application::operator_provisioning;
use humaux_domain::error::ErrorCode;
use humaux_domain::ids::TenantId;
use humaux_domain::plan::EntitlementKey;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::error::SqlState;
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use uuid::Uuid;

#[path = "support/throwaway_db.rs"]
#[allow(dead_code)]
mod throwaway_db;
use throwaway_db::ThrowawayDb;

const PER_PERIOD: &str = "mcp.billable_operations.per_period";
const EMERGENCY: &str = "mcp.billable_operations.emergency";
const BYOK: &str = "feature.byok";

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

/// Fields drop in order: the pool and the owner connection close before `_db` drops the database.
struct Handle {
    rt: tokio::runtime::Runtime,
    maintenance: MaintenanceDbPool,
    admin: Client,
    _db: ThrowawayDb,
}

struct ProjectorFixture;

impl DbIntegrationFixture for ProjectorFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let setup = |e: String| DbFixtureSkipReason::IsolationSetupFailed(e);
        let db = throwaway_db::create("m04_ent")?;
        let dsn = db.dsn();
        // dep: PostgreSQL(owner) — the fixture's owner connection to this test's throwaway database
        let admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let rt = tokio::runtime::Runtime::new().map_err(|e| setup(e.to_string()))?;
        // dep: PostgreSQL(role_maintenance) — the projector doors' only caller role
        let maintenance = rt
            .block_on(MaintenanceDbPool::connect(&dsn_as_role(
                &dsn,
                "role_maintenance",
            )))
            .map_err(|e| setup(e.to_string()))?;
        Ok(Handle {
            rt,
            maintenance,
            admin,
            _db: db,
        })
    }
}

impl Handle {
    fn tenant(&mut self, name: &str) -> Uuid {
        self.admin
            .query_one(
                "INSERT INTO control.tenants (name, state) VALUES ($1, 'ACTIVE') RETURNING tenant_id",
                &[&name],
            )
            .expect("insert tenant")
            .get(0)
    }

    /// One grant row, written as the owner (the production writer, onboarding, is the owner definer).
    fn grant(&mut self, tenant: Uuid, source: &str, feature: &str, value: &Value, priority: i32) {
        self.admin
            .execute(
                "INSERT INTO control.entitlement_grants (tenant_id, source, feature, value, valid_from, priority) \
                 VALUES ($1, $2, $3, $4, now() - interval '1 minute', $5)",
                &[&tenant, &source, &feature, value, &priority],
            )
            .expect("insert grant");
    }

    fn revoke_all(&mut self, tenant: Uuid, source: &str) {
        self.admin
            .execute(
                "UPDATE control.entitlement_grants SET revoked_at = now() WHERE tenant_id = $1 AND source = $2",
                &[&tenant, &source],
            )
            .expect("revoke grants");
    }

    fn recompute(&self, tenant: Uuid) -> Result<RecomputeOutcome, ErrorCode> {
        self.rt.block_on(entitlement_repo::recompute(
            &self.maintenance,
            TenantId(tenant),
        ))
    }

    fn effective(&mut self, tenant: Uuid) -> Value {
        self.admin
            .query_one(
                "SELECT effective FROM control.entitlement_snapshots WHERE tenant_id = $1",
                &[&tenant],
            )
            .expect("snapshot row")
            .get(0)
    }

    fn computed_at(&mut self, tenant: Uuid) -> String {
        self.admin
            .query_one(
                "SELECT computed_at::text FROM control.entitlement_snapshots WHERE tenant_id = $1",
                &[&tenant],
            )
            .expect("snapshot row")
            .get(0)
    }

    fn source_grant_id_count(&mut self, tenant: Uuid) -> i64 {
        self.admin
            .query_one(
                "SELECT cardinality(source_grant_ids)::bigint FROM control.entitlement_snapshots WHERE tenant_id = $1",
                &[&tenant],
            )
            .expect("snapshot row")
            .get(0)
    }
}

fn plan_policy() -> Value {
    json!({
        "limit": 7, "period": "subscription_period", "charge_policy": "success_only",
        "period_start": "2030-01-01T00:00:00.000Z", "period_end": "2030-02-01T00:00:00.000Z",
    })
}

/// Seeds `plan_versions` (a values-file array) as role_maintenance through the owner door.
fn seed_plans(h: &Handle, plan_versions: &Value) {
    let specs = plan_repo::parse_catalogue(&json!({ "plan_versions": plan_versions }).to_string())
        .expect("the plans parse");
    h.rt.block_on(plan_repo::seed(&h.maintenance, &specs))
        .expect("the plans seed");
}

/// §76: recompute turns grants into exactly the snapshot they say, again and again. A higher-priority ADMIN override
/// wins its feature only while active; revoking it restores the plan's value; a second recompute with nothing changed
/// writes nothing (computed_at stays). Fault: let a revoked grant project, or rewrite the snapshot on every call ⇒ red.
#[test]
fn recompute_is_deterministic_idempotent_and_follows_overrides() {
    run_db_fixture::<ProjectorFixture, _>(
        "recompute_is_deterministic_idempotent_and_follows_overrides",
        |mut h| {
            let tenant = h.tenant("projector one");
            h.grant(tenant, "PLAN", PER_PERIOD, &plan_policy(), 0);
            h.grant(tenant, "PLAN", EMERGENCY, &json!({ "limit": 3 }), 0);
            h.grant(tenant, "PLAN", BYOK, &json!(true), 0);

            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            let plan_only = json!({
                PER_PERIOD: plan_policy(),
                EMERGENCY: { "limit": 3 },
                BYOK: true,
            });
            assert_eq!(h.effective(tenant), plan_only);
            assert_eq!(h.source_grant_id_count(tenant), 3);

            let stamped = h.computed_at(tenant);
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Unchanged));
            assert_eq!(h.effective(tenant), plan_only);
            assert_eq!(
                h.computed_at(tenant),
                stamped,
                "an identical recompute writes nothing"
            );

            h.grant(tenant, "ADMIN", EMERGENCY, &json!({ "limit": 99 }), 10);
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            assert_eq!(
                h.effective(tenant),
                json!({ PER_PERIOD: plan_policy(), EMERGENCY: { "limit": 99 }, BYOK: true })
            );
            assert_eq!(h.source_grant_id_count(tenant), 3);

            h.revoke_all(tenant, "ADMIN");
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            assert_eq!(h.effective(tenant), plan_only);

            h.revoke_all(tenant, "PLAN");
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            assert_eq!(h.effective(tenant), json!({}));
            assert_eq!(h.source_grant_id_count(tenant), 0);
        },
    );
}

/// §72.2.1: a recompute never moves a period the renewal door advanced — the stored boundaries win over the grant's —
/// while every other term follows the grants. Fault: take the boundaries from the winning grant ⇒ red (the window
/// would be re-cut over a period already issued).
#[test]
fn recompute_keeps_the_period_the_renewal_advanced() {
    run_db_fixture::<ProjectorFixture, _>(
        "recompute_keeps_the_period_the_renewal_advanced",
        |mut h| {
            let tenant = h.tenant("projector two");
            h.grant(tenant, "PLAN", PER_PERIOD, &plan_policy(), 0);
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));

            // What control.renew_quota_period leaves after promoting the next period.
            h.admin
                .execute(
                    "UPDATE control.entitlement_snapshots \
                        SET effective = jsonb_set(jsonb_set(effective, \
                              ARRAY['mcp.billable_operations.per_period', 'period_start'], '\"2030-03-01T00:00:00.000Z\"'), \
                              ARRAY['mcp.billable_operations.per_period', 'period_end'], '\"2030-04-01T00:00:00.000Z\"') \
                      WHERE tenant_id = $1",
                    &[&tenant],
                )
                .expect("advance the stored period");

            // An override states a new limit and no boundaries at all.
            h.grant(
                tenant,
                "ADMIN",
                PER_PERIOD,
                &json!({ "limit": 9, "period": "subscription_period", "charge_policy": "success_only" }),
                10,
            );
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            assert_eq!(
                h.effective(tenant),
                json!({ PER_PERIOD: {
                    "limit": 9, "period": "subscription_period", "charge_policy": "success_only",
                    "period_start": "2030-03-01T00:00:00.000Z", "period_end": "2030-04-01T00:00:00.000Z",
                }})
            );
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Unchanged));
        },
    );
}

/// A tenant with no grant row at all (onboarded before grants existed) keeps its stored snapshot: NoGrants, never an
/// empty overwrite. Fault: write the empty projection when there are no rows ⇒ red.
#[test]
fn a_tenant_without_grants_keeps_its_snapshot() {
    run_db_fixture::<ProjectorFixture, _>("a_tenant_without_grants_keeps_its_snapshot", |mut h| {
        let tenant = h.tenant("projector legacy");
        h.admin
            .execute(
                "INSERT INTO control.entitlement_snapshots (tenant_id, effective, source_grant_ids) VALUES ($1, $2, '{}')",
                &[&tenant, &json!({ PER_PERIOD: plan_policy() })],
            )
            .expect("legacy snapshot");
        assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::NoGrants));
        assert_eq!(h.effective(tenant), json!({ PER_PERIOD: plan_policy() }));
    });
}

/// A tenant with no grants writes nothing whether or not it exists, and the nil tenant is refused before any SQL.
/// Fault: drop the nil check ⇒ red.
#[test]
fn recompute_for_an_unknown_tenant_writes_nothing() {
    run_db_fixture::<ProjectorFixture, _>(
        "recompute_for_an_unknown_tenant_writes_nothing",
        |mut h| {
            assert_eq!(h.recompute(Uuid::new_v4()), Ok(RecomputeOutcome::NoGrants));
            assert_eq!(h.recompute(Uuid::nil()), Err(ErrorCode::InvalidInput));
            let snapshots: i64 = h
                .admin
                .query_one("SELECT count(*) FROM control.entitlement_snapshots", &[])
                .expect("count")
                .get(0);
            assert_eq!(snapshots, 0);
        },
    );
}

/// G-M04-13 (§76): no runtime role touches the raw grants, and the two projector doors refuse a caller whose tenant
/// GUC does not name the tenant. Fault: GRANT SELECT on the table to role_gateway ⇒ the gateway read below succeeds ⇒ red
/// (the ACL matrix gate is the structural half, `entitlement_grants_are_owner_only` in maintenance::rls_check).
#[test]
fn no_runtime_role_reads_the_grants_and_the_doors_pin_the_tenant() {
    run_db_fixture::<ProjectorFixture, _>(
        "no_runtime_role_reads_the_grants_and_the_doors_pin_the_tenant",
        |mut h| {
            let tenant = h.tenant("projector acl");
            let other = h.tenant("projector acl other");
            h.grant(tenant, "PLAN", BYOK, &json!(true), 0);
            for role in [
                "role_gateway",
                "role_private_worker",
                "role_consolidation_worker",
                "role_public_worker",
                "role_retrieval_worker",
                "role_batch_issuer",
                "role_admin",
                "role_maintenance",
            ] {
                // dep: PostgreSQL(owner) — SET LOCAL ROLE to each runtime role, rolled back with the transaction
                let mut txn = h.admin.transaction().expect("txn");
                txn.batch_execute(&format!("SET LOCAL ROLE {role}"))
                    .expect("set role");
                let read = txn.query("SELECT count(*) FROM control.entitlement_grants", &[]);
                let error = read.expect_err(role);
                assert_eq!(
                    error.code(),
                    Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                    "{role}: {error}"
                );
            }
            for role in ["role_gateway", "role_private_worker", "role_admin"] {
                // dep: PostgreSQL(owner) — SET LOCAL ROLE to a role without EXECUTE, rolled back with the transaction
                let mut txn = h.admin.transaction().expect("txn");
                txn.batch_execute(&format!("SET LOCAL ROLE {role}"))
                    .expect("set role");
                let error = txn
                    .query(
                        "SELECT * FROM control.entitlement_grants_for_projection($1)",
                        &[&tenant],
                    )
                    .expect_err(role);
                assert_eq!(
                    error.code(),
                    Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                    "{role}: {error}"
                );
            }
            // role_maintenance holds the doors, but only for the tenant its GUC names.
            // dep: PostgreSQL(role_maintenance) — SET LOCAL ROLE role_maintenance, rolled back with the transaction
            let mut txn = h.admin.transaction().expect("txn");
            txn.batch_execute("SET LOCAL ROLE role_maintenance")
                .expect("set role");
            txn.execute(
                "SELECT set_config('humaux.tenant_id', $1, true)",
                &[&other.to_string()],
            )
            .expect("guc");
            let error = txn
                .query(
                    "SELECT * FROM control.entitlement_grants_for_projection($1)",
                    &[&tenant],
                )
                .expect_err("a foreign tenant");
            assert_eq!(
                error.code(),
                Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                "{error}"
            );
            drop(txn);
            // dep: PostgreSQL(role_maintenance) — SET LOCAL ROLE role_maintenance, rolled back with the transaction
            let mut txn = h.admin.transaction().expect("txn");
            txn.batch_execute("SET LOCAL ROLE role_maintenance")
                .expect("set role");
            txn.execute(
                "SELECT set_config('humaux.tenant_id', $1, true)",
                &[&other.to_string()],
            )
            .expect("guc");
            let error = txn
                .query(
                    "SELECT control.write_entitlement_snapshot($1, $2, '{}', now())",
                    &[&tenant, &json!({})],
                )
                .expect_err("a foreign tenant");
            assert_eq!(
                error.code(),
                Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                "{error}"
            );
        },
    );
}

/// §78.2: the Rust grant sources are exactly the values `control.entitlement_grants.source` accepts. Fault: a variant
/// without its CHECK value (or the reverse) ⇒ red.
#[test]
fn grant_source_enum_matches_the_check() {
    run_db_fixture::<ProjectorFixture, _>("grant_source_enum_matches_the_check", |mut h| {
        let definition: String = h
            .admin
            .query_one(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
                  WHERE conrelid = 'control.entitlement_grants'::regclass AND contype = 'c' \
                    AND conname = 'entitlement_grants_source_check'",
                &[],
            )
            .expect("the source CHECK")
            .get(0);
        let mut in_check: Vec<&str> = definition
            .split('\'')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, literal)| literal)
            .collect();
        in_check.sort_unstable();
        let mut in_rust: Vec<&str> = GrantSource::ALL.map(GrantSource::as_str).to_vec();
        in_rust.sort_unstable();
        assert_eq!(in_check, in_rust, "{definition}");
    });
}

#[test]
fn plan_version_grant_condition_matches_pg_catalog() {
    run_db_fixture::<ProjectorFixture, _>("plan_version_grant_condition", |mut h| {
        let rows = h
            .admin
            .query(
                "SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint
             WHERE conrelid='control.entitlement_grants'::regclass AND contype='c'
               AND pg_get_constraintdef(oid) LIKE '%bmo_plan_version_id IS NULL%'",
                &[],
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        let definition: String = rows[0].get(0);
        let validated: bool = rows[0].get(1);
        assert!(validated);
        assert_eq!(
            definition,
            format!(
                "CHECK (((bmo_plan_version_id IS NULL) OR ((source = '{}'::text) AND (feature = '{}'::text))))",
                GrantSource::Plan.as_str(),
                EntitlementKey::PerPeriod.wire(),
            )
        );
        assert!(GrantSource::ALL.contains(&GrantSource::Plan));
        assert!(EntitlementKey::ALL.contains(&EntitlementKey::PerPeriod));
        let mut tx = h.admin.transaction().unwrap();
        tx.batch_execute("CREATE TEMP TABLE grant_check_probe (LIKE control.entitlement_grants INCLUDING DEFAULTS INCLUDING CONSTRAINTS)").unwrap();
        let probe = "INSERT INTO grant_check_probe (tenant_id, source, feature, value, bmo_plan_version_id) VALUES ($1, $2, $3, '{}'::jsonb, $4)";
        let tenant = Uuid::new_v4();
        let version = Uuid::new_v4();
        tx.execute(
            probe,
            &[
                &tenant,
                &GrantSource::Plan.as_str(),
                &EntitlementKey::PerPeriod.wire(),
                &version,
            ],
        )
        .unwrap();
        tx.execute(
            probe,
            &[
                &tenant,
                &GrantSource::Admin.as_str(),
                &EntitlementKey::PerPeriod.wire(),
                &Option::<Uuid>::None,
            ],
        )
        .unwrap();
        for (source, feature) in [
            (
                GrantSource::Admin.as_str(),
                EntitlementKey::PerPeriod.wire(),
            ),
            (GrantSource::Plan.as_str(), EntitlementKey::Credit.wire()),
        ] {
            tx.batch_execute("SAVEPOINT invalid_grant").unwrap();
            let error = tx
                .execute(probe, &[&tenant, &source, &feature, &version])
                .expect_err("invalid versioned grant");
            assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION));
            tx.batch_execute(
                "ROLLBACK TO SAVEPOINT invalid_grant; RELEASE SAVEPOINT invalid_grant",
            )
            .unwrap();
        }
        tx.rollback().unwrap();
    });
}

/// §71.1 / §76: onboarding grants a plan version — one PLAN grant per template key, the per-period one carrying the
/// onboarding period — and writes no snapshot; the projector then stores exactly the plan's terms. A draft, an unknown
/// plan, a retired or future plan version and a plan without a per-period window are refused and leave no tenant
/// behind. Fault: write the snapshot in the door, or grant a draft, retired or future version ⇒ red.
#[test]
#[allow(clippy::too_many_lines)] // One real-PG oracle: exact grants, refusals, and the projector's stored terms.
fn onboarding_grants_the_plan_and_the_projector_stores_its_terms() {
    run_db_fixture::<ProjectorFixture, _>(
        "onboarding_grants_the_plan_and_the_projector_stores_its_terms",
        |mut h| {
            seed_plans(
                &h,
                &json!([
                    { "plan_key": "t_ok", "version": 1, "price_cents": 0, "currency": "USD", "billing_interval": "month",
                      "lease_block": 4, "published": true, "provider_product_ref": {},
                      "entitlement_template": {
                        PER_PERIOD: { "limit": 5, "period": "subscription_period", "charge_policy": "success_only" },
                        EMERGENCY: { "limit": 2 },
                        BYOK: true } },
                    { "plan_key": "t_draft", "version": 1, "price_cents": 0, "currency": "USD", "billing_interval": "month",
                      "lease_block": 4, "published": false, "provider_product_ref": {},
                      "entitlement_template": {
                        PER_PERIOD: { "limit": 5, "period": "subscription_period", "charge_policy": "success_only" } } },
                    { "plan_key": "t_retired", "version": 1, "price_cents": 0, "currency": "USD", "billing_interval": "month",
                      "lease_block": 4, "published": false, "provider_product_ref": {},
                      "entitlement_template": {
                        PER_PERIOD: { "limit": 5, "period": "subscription_period", "charge_policy": "success_only" } } },
                    { "plan_key": "t_future", "version": 1, "price_cents": 0, "currency": "USD", "billing_interval": "month",
                      "lease_block": 4, "published": false, "provider_product_ref": {},
                      "entitlement_template": {
                        PER_PERIOD: { "limit": 5, "period": "subscription_period", "charge_policy": "success_only" } } },
                    { "plan_key": "t_flat", "version": 1, "price_cents": 0, "currency": "USD", "billing_interval": "month",
                      "lease_block": 4, "published": true, "provider_product_ref": {},
                      "entitlement_template": { EMERGENCY: { "limit": 2 } } },
                ]),
            );
            // §71.1: set each draft's publication once (0262); retirement follows publication in the past.
            assert_eq!(
                h.admin.execute(
                    "UPDATE control.plan_versions v SET valid_from = clock_timestamp() - interval '2 days', \
                     retired_at = clock_timestamp() - interval '1 day' FROM control.plans p \
                     WHERE v.plan_id = p.plan_id AND p.plan_key = 't_retired' AND v.version = 1",
                    &[],
                ).expect("publish and retire the plan version"),
                1
            );
            assert_eq!(
                h.admin.execute(
                    "UPDATE control.plan_versions v SET valid_from = clock_timestamp() + interval '1 day' \
                     FROM control.plans p WHERE v.plan_id = p.plan_id AND p.plan_key = 't_future' AND v.version = 1",
                    &[],
                ).expect("publish the future plan version"),
                1
            );
            h.admin
                .batch_execute(
                    "SELECT control.ensure_admission_tier('prov', NULL, NULL, NULL, 10, 10); \
                     SELECT control.ensure_admission_tier('prov', 'reg', NULL, NULL, 10, 10);",
                )
                .expect("deployment tiers");
            let owner: Uuid = h
                .admin
                .query_one(
                    "SELECT user_id FROM control.ensure_user($1, $1)",
                    &[&"owner@example.com"],
                )
                .expect("ensure_user")
                .get(0);
            let onboard = |h: &mut Handle, name: &str, plan: &str| {
                let mut txn = h.admin.transaction().expect("txn");
                let row = txn.query_one(
                    "SELECT tenant_id FROM control.onboard_tenant($1, $2, 'default', 'default', $3, 1, \
                     '2098-12-01T00:00:00Z'::timestamptz, '2099-01-01T00:00:00Z'::timestamptz, 'prov', 'reg', 10, 10, \
                     ARRAY['private_memory','PRIVATE_MEMORY','v1'])",
                    &[&name, &owner, &plan],
                );
                match row {
                    Ok(row) => {
                        let tenant: Uuid = row.get(0);
                        txn.commit().expect("commit");
                        Ok(tenant)
                    }
                    Err(e) => Err(e
                        .as_db_error()
                        .map(|d| (d.code().clone(), d.message().to_owned()))),
                }
            };

            for (name, plan, reason) in [
                ("draft tenant", "t_draft", "plan_version_not_offered"),
                ("unknown tenant", "t_nowhere", "plan_version_not_offered"),
                ("retired tenant", "t_retired", "plan_version_not_offered"),
                ("future tenant", "t_future", "plan_version_not_offered"),
                ("flat tenant", "t_flat", "plan_version_without_period_quota"),
            ] {
                let refused = onboard(&mut h, name, plan).expect_err(plan);
                assert_eq!(
                    refused,
                    Some((
                        SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE,
                        reason.to_owned()
                    ))
                );
            }
            let tenants: i64 = h
                .admin
                .query_one(
                    "SELECT count(*) FROM control.tenants \
                      WHERE name IN ('draft tenant', 'unknown tenant', 'retired tenant', 'future tenant', 'flat tenant')",
                    &[],
                )
                .expect("count")
                .get(0);
            assert_eq!(tenants, 0, "a refused onboarding leaves no tenant");

            let tenant = onboard(&mut h, "ok tenant", "t_ok").expect("onboard");
            let grants: Vec<(String, String, Value, i32)> = h
                .admin
                .query(
                    "SELECT source, feature, value, priority FROM control.entitlement_grants \
                      WHERE tenant_id = $1 AND revoked_at IS NULL AND valid_until IS NULL ORDER BY feature",
                    &[&tenant],
                )
                .expect("grants")
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                .collect();
            assert_eq!(
                grants,
                [
                    ("PLAN".to_owned(), BYOK.to_owned(), json!(true), 0),
                    (
                        "PLAN".to_owned(),
                        EMERGENCY.to_owned(),
                        json!({ "limit": 2 }),
                        0
                    ),
                    (
                        "PLAN".to_owned(),
                        PER_PERIOD.to_owned(),
                        json!({
                            "limit": 5, "period": "subscription_period", "charge_policy": "success_only",
                            "period_start": "2098-12-01T00:00:00.000Z", "period_end": "2099-01-01T00:00:00.000Z",
                        }),
                        0
                    ),
                ]
            );
            let snapshots: i64 = h
                .admin
                .query_one(
                    "SELECT count(*) FROM control.entitlement_snapshots WHERE tenant_id = $1",
                    &[&tenant],
                )
                .expect("count")
                .get(0);
            assert_eq!(snapshots, 0, "onboarding writes grants, never the snapshot");
            let selected_plan: Uuid = h.admin.query_one(
                "SELECT v.plan_version_id FROM control.plan_versions v JOIN control.plans p USING (plan_id)
                   WHERE p.plan_key = 't_ok' AND v.version = 1",
                &[],
            ).expect("offered version").get(0);
            let authored: Option<Uuid> = h.admin.query_one(
                "SELECT bmo_plan_version_id FROM control.entitlement_grants WHERE tenant_id=$1 AND feature=$2",
                &[&tenant, &PER_PERIOD],
            ).expect("authored provenance").get(0);
            assert_eq!(authored, Some(selected_plan));

            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
            let projected: Option<Uuid> = h.admin.query_one(
                "SELECT bmo_plan_version_id FROM control.entitlement_snapshots WHERE tenant_id=$1",
                &[&tenant],
            ).expect("projected provenance").get(0);
            assert_eq!(projected, Some(selected_plan));
            assert_eq!(
                h.effective(tenant),
                json!({
                    PER_PERIOD: {
                        "limit": 5, "period": "subscription_period", "charge_policy": "success_only",
                        "period_start": "2098-12-01T00:00:00.000Z", "period_end": "2099-01-01T00:00:00.000Z",
                    },
                    EMERGENCY: { "limit": 2 },
                    BYOK: true,
                })
            );
            assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Unchanged));
        },
    );
}

#[test]
fn forward_bmo_approval_acl() {
    run_db_fixture::<ProjectorFixture, _>("forward_bmo_approval_acl", |mut h| {
        let approval = "control.approve_forward_bmo_plan(uuid,uuid,text,integer,timestamptz,timestamptz,text,text,text,text,text)";
        let consumption = "control.consume_forward_bmo_plan(uuid,uuid)";
        for (role, can_approve, can_consume) in [
            ("role_migration_owner", true, true),
            ("role_maintenance", false, true),
            ("role_gateway", false, false),
            ("role_admin", false, false),
        ] {
            let privileges = h
                .admin
                .query_one(
                    "SELECT has_function_privilege($1, $2, 'EXECUTE'),                             has_function_privilege($1, $3, 'EXECUTE')",
                    &[&role, &approval, &consumption],
                )
                .expect("owner approval and restricted consumption doors");
            assert_eq!(privileges.get::<_, bool>(0), can_approve, "{role}");
            assert_eq!(privileges.get::<_, bool>(1), can_consume, "{role}");
        }
    });
}

fn approve_forward(
    db: &mut Client,
    tenant: Uuid,
    approval: Uuid,
    version: i32,
    window: &(String, String),
) -> Result<bool, postgres::Error> {
    let mut txn = db.transaction()?;
    // dep: PostgreSQL(role_migration_owner) — enter the owner-only approval door within the synthetic transaction
    txn.batch_execute("SET LOCAL ROLE role_migration_owner")?;
    txn.execute(
        "SELECT set_config('humaux.tenant_id', $1, true)",
        &[&tenant.to_string()],
    )?;
    let created = txn
        .query_one(
            "SELECT control.approve_forward_bmo_plan($1,$2,'forward_test',$3,                $4::text::timestamptz,$5::text::timestamptz,'commercial-owner',                'OWNER-0358','test approved plan','trace-0358','synthetic-approval')",
            &[&tenant, &approval, &version, &window.0, &window.1],
        )?
        .get(0);
    txn.commit()?;
    Ok(created)
}

fn seed_forward_legacy_window(h: &mut Handle, tenant: Uuid, legacy: Uuid) -> (String, String) {
    let window: (String, String) = {
        let row = h.admin.query_one(
                "INSERT INTO control.quota_windows
                     (tenant_id, entitlement_key, window_start, window_end, hard_limit, reserved, consumed)
                     VALUES ($1,$2,now()-interval '1 day',now()+interval '1 day',7,1,2)
                     RETURNING window_start::text,window_end::text",
            &[&tenant, &PER_PERIOD],
        ).expect("issued legacy window");
        (row.get(0), row.get(1))
    };
    let mut policy = plan_policy();
    policy["period_start"] = json!(window.0);
    policy["period_end"] = json!(window.1);
    h.grant(tenant, "PLAN", PER_PERIOD, &policy, 0);
    assert_eq!(h.recompute(tenant), Ok(RecomputeOutcome::Written));
    {
        let mut txn = h.admin.transaction().expect("old gateway");
        // dep: PostgreSQL(role_gateway) — insert the in-flight old reservation under the tenant scope
        txn.batch_execute("SET LOCAL ROLE role_gateway")
            .expect("gateway");
        txn.execute(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&tenant.to_string()],
        )
        .expect("scope");
        txn.execute(
            "INSERT INTO control.usage_reservations
              (request_id, tenant_id, principal_id, entitlement_key, window_start, operation,
               request_fingerprint, units, expires_at)
             VALUES ($1,$2,$3,$4,$5::text::timestamptz,'memory.get',repeat('a',64),1,now()+interval '1 minute')",
            &[&legacy, &tenant, &Uuid::new_v4(), &PER_PERIOD, &window.0],
        ).expect("in-flight legacy reservation");
        txn.commit().expect("legacy reservation committed");
    }
    window
}

fn assert_partial_forward_issue_rolls_back(h: &mut Handle, tenant: Uuid, approval: Uuid) {
    {
        let mut txn = h.admin.transaction().expect("test partial consumption");
        // dep: PostgreSQL(role_maintenance) — omit the projector and require commit to fail
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .expect("maintenance");
        txn.execute(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&tenant.to_string()],
        )
        .expect("scope");
        assert!(
            txn.query_one(
                "SELECT control.consume_forward_bmo_plan($1,$2)",
                &[&tenant, &approval]
            )
            .expect("stage a grant")
            .get::<_, bool>(0)
        );
        assert_eq!(
            txn.commit().unwrap_err().code(),
            Some(&SqlState::CHECK_VIOLATION)
        );
    }
    let empty = h.admin.query_one(
                "SELECT consumed_at IS NULL, NOT EXISTS (SELECT FROM control.entitlement_grants
                     WHERE grant_id = $1) FROM control.bmo_forward_approvals WHERE approval_id = $1",
        &[&approval],
    ).expect("rollback inspection");
    assert!(empty.get::<_, bool>(0));
    assert!(empty.get::<_, bool>(1));
}

fn assert_forward_routes(
    h: &mut Handle,
    tenant: Uuid,
    legacy: Uuid,
    plan: Uuid,
    window: &(String, String),
) {
    {
        let mut txn = h.admin.transaction().expect("gateway route");
        // dep: PostgreSQL(role_gateway) — verify the actual old and new charge selector
        txn.batch_execute("SET LOCAL ROLE role_gateway")
            .expect("gateway");
        txn.execute(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&tenant.to_string()],
        )
        .expect("scope");
        let route = |txn: &mut postgres::Transaction<'_>, request: Uuid| {
            txn.query_one(
                "SELECT control.route_pin_charge($1,$2,$3,$4::text::timestamptz)",
                &[&tenant, &request, &plan, &window.0],
            )
            .expect("charge route")
            .get::<_, bool>(0)
        };
        assert!(
            !route(&mut txn, legacy),
            "legacy in-flight key stays on its ledger"
        );
        assert!(
            route(&mut txn, Uuid::new_v4()),
            "fresh key selects the approved lease"
        );
    }
    // The current projector has one cached plan ID. A later successor must not inherit this approval.
    h.admin.execute(
                "INSERT INTO control.quota_windows (tenant_id,entitlement_key,window_start,window_end,hard_limit)
                     VALUES ($1,$2,$3::text::timestamptz + interval '1 hour',$4::text::timestamptz + interval '1 hour',7)",
        &[&tenant,&PER_PERIOD,&window.0,&window.1],
    ).expect("fixture successor window");
    h.admin.execute(
                "UPDATE control.entitlement_snapshots SET successor_from=now()-interval '1 hour',
                     successor=jsonb_build_object($2::text, (effective -> $2::text) || jsonb_build_object(
                     'period_start',$3::text::timestamptz+interval '1 hour',
                     'period_end',$4::text::timestamptz+interval '1 hour')) WHERE tenant_id=$1",
        &[&tenant,&PER_PERIOD,&window.0,&window.1],
    ).expect("fixture advances the projection selector");
    let mut txn = h.admin.transaction().expect("later gateway read");
    // dep: PostgreSQL(role_gateway) — the subsequent window must not inherit the approval
    txn.batch_execute("SET LOCAL ROLE role_gateway")
        .expect("gateway");
    txn.execute(
        "SELECT set_config('humaux.tenant_id', $1, true)",
        &[&tenant.to_string()],
    )
    .expect("scope");
    assert!(
        txn.query("SELECT * FROM control.pin_lease_plan($1)", &[&tenant])
            .expect("plan projection")
            .is_empty()
    );
}

fn approve_forward_test_plan(
    h: &mut Handle,
    tenant: Uuid,
    other: Uuid,
    approval: Uuid,
    window: &(String, String),
    admin: &AdminAction<'_>,
) {
    assert!(approve_forward(&mut h.admin, tenant, approval, 3, window).is_err());
    assert!(approve_forward(&mut h.admin, other, approval, 2, window).is_err());
    assert!(
        approve_forward(
            &mut h.admin,
            tenant,
            approval,
            2,
            &(window.1.clone(), window.0.clone())
        )
        .is_err()
    );
    assert!(approve_forward(&mut h.admin, tenant, approval, 2, window).unwrap());
    assert!(!approve_forward(&mut h.admin, tenant, approval, 2, window).unwrap());
    assert_eq!(
        approve_forward(&mut h.admin, tenant, approval, 1, window)
            .unwrap_err()
            .code(),
        Some(&SqlState::UNIQUE_VIOLATION)
    );

    assert!(
        h.rt.block_on(operator_provisioning::issue_forward_bmo_plan(
            &h.maintenance,
            other,
            approval,
            admin
        ))
        .is_err()
    );
    assert!(
        h.rt.block_on(operator_provisioning::issue_forward_bmo_plan(
            &h.maintenance,
            tenant,
            Uuid::new_v4(),
            admin
        ))
        .is_err()
    );
    let wrong_policy = Uuid::new_v4();
    assert!(approve_forward(&mut h.admin, tenant, wrong_policy, 4, window).unwrap());
    let error =
        h.rt.block_on(operator_provisioning::issue_forward_bmo_plan(
            &h.maintenance,
            tenant,
            wrong_policy,
            admin,
        ))
        .expect_err("publication alone does not authorize changing the issued policy");
    assert!(
        error
            .to_string()
            .contains("would change the issued BMO policy"),
        "{error}"
    );
}

#[test]
fn forward_bmo_approval_projects_once_preserving_the_legacy_window() {
    run_db_fixture::<ProjectorFixture, _>(
        "forward_bmo_approval_projects_once_preserving_the_legacy_window",
        |mut h| {
            let tenant = h.tenant("forward legacy");
            let other = h.tenant("forward other");
            seed_plans(
                &h,
                &json!([1, 2, 3, 4].map(|version| json!({
                    "plan_key": "forward_test", "version": version,
                    "price_cents": 0, "currency": "USD", "billing_interval": "month",
                    "lease_block": 2, "published": version != 3, "provider_product_ref": {},
                    "entitlement_template": {
                        PER_PERIOD: { "limit": if version == 4 { 8 } else { 7 }, "period": "subscription_period", "charge_policy": "success_only" }
                    }
                }))),
            );
            let approval = Uuid::new_v4();
            let legacy = Uuid::new_v4();
            let window = seed_forward_legacy_window(&mut h, tenant, legacy);
            let admin = AdminAction {
                actor: "maintenance-operator",
                reason: "synthetic forward issuance",
                ticket: "ISSUE-0358",
                trace_id: "issue-trace-0358",
                step_up_auth_context: "synthetic-step-up",
            };
            approve_forward_test_plan(&mut h, tenant, other, approval, &window, &admin);
            assert_partial_forward_issue_rolls_back(&mut h, tenant, approval);
            let results = h.rt.block_on(async {
                tokio::join!(
                    operator_provisioning::issue_forward_bmo_plan(
                        &h.maintenance,
                        tenant,
                        approval,
                        &admin
                    ),
                    operator_provisioning::issue_forward_bmo_plan(
                        &h.maintenance,
                        tenant,
                        approval,
                        &admin
                    ),
                )
            });
            assert_ne!(results.0.expect("issue"), results.1.expect("retry"));
            let proof = h.admin.query_one(
                "SELECT a.plan_version_id, (g.valid_from = a.consumed_at AND
                     g.valid_from >= a.approved_at AND g.valid_from > w.window_start
                     AND g.valid_until = w.window_end),
                     (w.hard_limit = 7 AND w.reserved = 1 AND w.consumed = 2),
                     (SELECT count(*) FROM control.audit_events e WHERE e.tenant_id = a.tenant_id
                     AND e.resource_id = $1::uuid::text AND e.action IN
                     ('APPROVE_FORWARD_BMO_PLAN','ISSUE_FORWARD_BMO_PLAN')),
                     (SELECT r.status FROM control.usage_reservations r
                     WHERE r.tenant_id = a.tenant_id AND r.request_id = $2), pv.version
                     FROM control.bmo_forward_approvals a
                     JOIN control.entitlement_grants g ON g.grant_id=a.approval_id
                     JOIN control.plan_versions pv ON pv.plan_version_id=a.plan_version_id
                     JOIN control.quota_windows w ON w.tenant_id=a.tenant_id AND w.window_start=a.window_start
                     WHERE a.approval_id=$1",
                &[&approval,&legacy],
            ).expect("same approval, grant, counts, reservation and audit");
            let plan: Uuid = proof.get(0);
            assert!(proof.get::<_, bool>(1));
            assert!(proof.get::<_, bool>(2));
            assert_eq!(proof.get::<_, i64>(3), 2);
            assert_eq!(proof.get::<_, String>(4), "RESERVED");
            assert_eq!(proof.get::<_, i32>(5), 2);
            assert_forward_routes(&mut h, tenant, legacy, plan, &window);
        },
    );
}
