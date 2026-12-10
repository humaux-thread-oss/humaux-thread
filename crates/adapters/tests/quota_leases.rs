//! Depends-on: crates=[humaux-testkit, postgres, uuid]; services=[PostgreSQL(owner) r=[control.quota_windows, ops.usage_journal] w=[control.tenants, control.quota_windows, control.plans, control.plan_versions, control.entitlement_snapshots], PostgreSQL(role_gateway) x=[control.claim_quota_lease, control.spend_quota_lease], PostgreSQL(role_maintenance) x=[control.seal_quota_lease, control.settle_quota_lease, control.reap_quota_leases]]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::tests::support::throwaway_db, humaux-testkit]
//! Called-by: [cargo-test]
//! Spec: G-M04-2..7

use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, GenericClient, NoTls, error::SqlState};
use std::{sync::Barrier, thread};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "support/throwaway_db.rs"]
mod throwaway_db;

struct Fixture;
struct Ledger {
    admin: Client,
    db: throwaway_db::ThrowawayDb,
    tenant: Uuid,
    boot: Uuid,
    principal: Uuid,
    plan_version: Uuid,
}

impl DbIntegrationFixture for Fixture {
    type Handle = Ledger;

    fn isolate() -> Result<Ledger, DbFixtureSkipReason> {
        let db = throwaway_db::create("m04_leases")?;
        let admin = Client::connect(&db.dsn(), NoTls)
            .map_err(|err| DbFixtureSkipReason::ConnectFailed(err.to_string()))?;
        let mut ledger = Ledger {
            admin,
            db,
            tenant: Uuid::new_v4(),
            boot: Uuid::new_v4(),
            principal: Uuid::new_v4(),
            plan_version: Uuid::new_v4(),
        };
        ledger.seed();
        Ok(ledger)
    }
}

impl Ledger {
    fn seed(&mut self) {
        let plan = Uuid::new_v4();
        self.admin.execute("INSERT INTO control.tenants(tenant_id,name,state) VALUES($1,'lease fixture','ACTIVE')", &[&self.tenant]).unwrap();
        self.admin
            .execute(
                "INSERT INTO control.plans(plan_id,plan_key) VALUES($1,'lease_fixture')",
                &[&plan],
            )
            .unwrap();
        self.admin.execute(
            "INSERT INTO control.plan_versions(plan_version_id,plan_id,version,price_cents,billing_interval,entitlement_template,lease_block,valid_from) VALUES($1,$2,1,0,'month','{}',4,now())",
            &[&self.plan_version,&plan],
        ).unwrap();
        self.admin.execute(
            "INSERT INTO control.entitlement_snapshots(tenant_id,effective) VALUES($1,'{\"mcp.billable_operations.per_period\":{}}')",
            &[&self.tenant],
        ).unwrap();
        self.admin.execute(
            "INSERT INTO control.quota_windows(tenant_id,entitlement_key,window_start,window_end,hard_limit,issued_snapshot_at)
             VALUES($1,'mcp.billable_operations.per_period',date_trunc('day', now())-interval '1 day',date_trunc('day', now())+interval '1 day',7,now()),
                   ($1,'mcp.billable_operations.per_period',date_trunc('day', now())+interval '1 day',date_trunc('day', now())+interval '2 days',99,now())",
            &[&self.tenant],
        ).unwrap();
    }

    fn role(&self, role: &str) -> Client {
        let mut client = Client::connect(&self.db.dsn(), NoTls).unwrap();
        client
            .batch_execute(&format!("SET ROLE {role}; SET statement_timeout='6s'"))
            .unwrap();
        client
            .query_one(
                "SELECT set_config('humaux.tenant_id',$1,false)",
                &[&self.tenant.to_string()],
            )
            .unwrap();
        client
    }

    fn claim(&self, gateway: &mut Client, lease: Uuid) -> i32 {
        gateway
            .query_one(
                "SELECT granted_slots FROM control.claim_quota_lease($1,$2,$3,60000,$4)",
                &[&self.tenant, &lease, &self.boot, &self.plan_version],
            )
            .unwrap()
            .get(0)
    }

    fn spend(
        &self,
        conn: &mut impl GenericClient,
        lease: Uuid,
        slot: i32,
        op: Uuid,
    ) -> Result<(Uuid, bool), postgres::Error> {
        self.spend_in_window(conn, lease, slot, op, "- interval '1 day'")
    }

    fn spend_in_window(
        &self,
        conn: &mut impl GenericClient,
        lease: Uuid,
        slot: i32,
        op: Uuid,
        offset: &str,
    ) -> Result<(Uuid, bool), postgres::Error> {
        spend(
            (self.tenant, self.boot, self.principal),
            conn,
            lease,
            slot,
            op,
            offset,
        )
    }

    fn window(&mut self) -> (i64, i64, i64) {
        let r = self.admin.query_one(
            "SELECT reserved,consumed,(SELECT count(*) FROM ops.usage_journal WHERE tenant_id=$1)
             FROM control.quota_windows WHERE tenant_id=$1 AND window_start < now()", &[&self.tenant],
        ).unwrap();
        (r.get(0), r.get(1), r.get(2))
    }

    fn settle(&self, maintenance: &mut Client, lease: Uuid) -> i64 {
        maintenance
            .query_one(
                "SELECT control.settle_quota_lease($1,$2)",
                &[&self.tenant, &lease],
            )
            .unwrap()
            .get(0)
    }
}

fn spend(
    scope: (Uuid, Uuid, Uuid),
    conn: &mut impl GenericClient,
    lease: Uuid,
    slot: i32,
    op: Uuid,
    offset: &str,
) -> Result<(Uuid, bool), postgres::Error> {
    let (tenant, boot, principal) = scope;
    let row = conn.query_one(&format!(
        "SELECT event_id, inserted FROM control.spend_quota_lease($1,$2,$3,1,date_trunc('day',now()) {offset},$4,$5,'memory.create',$6,0,$7)"
    ), &[&tenant,&lease,&boot,&slot,&op,&principal,&"a".repeat(64)])?;
    Ok((row.get(0), row.get(1)))
}

#[test]
fn competing_spenders_claim_a_slot_at_most_once() {
    run_db_fixture::<Fixture, _>(
        "competing_spenders_claim_a_slot_at_most_once",
        |mut ledger| {
            let (lease, other) = (Uuid::new_v4(), Uuid::new_v4());
            let mut gateway = ledger.role("role_gateway");
            assert_eq!(ledger.claim(&mut gateway, lease), 4);
            assert_eq!(
                ledger.claim(&mut gateway, lease),
                4,
                "claim retry must not reserve a second block"
            );
            assert_eq!(
                ledger.claim(&mut gateway, other),
                3,
                "last block is capped by window capacity"
            );
            let go = Barrier::new(2);
            let tenant_scope = (ledger.tenant, ledger.boot, ledger.principal);
            let outcomes = thread::scope(|scope| {
                let mut one = ledger.role("role_gateway");
                let mut two = ledger.role("role_gateway");
                let start = &go;
                let first = scope.spawn(move || {
                    start.wait();
                    spend(
                        tenant_scope,
                        &mut one,
                        lease,
                        0,
                        Uuid::new_v4(),
                        "- interval '1 day'",
                    )
                });
                let second = scope.spawn(move || {
                    start.wait();
                    spend(
                        tenant_scope,
                        &mut two,
                        lease,
                        0,
                        Uuid::new_v4(),
                        "- interval '1 day'",
                    )
                });
                [first.join().unwrap(), second.join().unwrap()]
            });
            assert_eq!(
                outcomes
                    .iter()
                    .filter(|r| r.as_ref().is_ok_and(|x| x.1))
                    .count(),
                1,
                "G-M04-2: distinct operations cannot spend the same slot"
            );
            assert_eq!(
                outcomes
                    .iter()
                    .filter_map(|r| r.as_ref().err())
                    .filter(|e| e.code() == Some(&SqlState::UNIQUE_VIOLATION))
                    .count(),
                1
            );
            assert_eq!(ledger.window(), (7, 0, 1));
        },
    );
}

#[test]
fn closed_and_wrong_window_spends_cannot_charge() {
    run_db_fixture::<Fixture, _>(
        "closed_and_wrong_window_spends_cannot_charge",
        |mut ledger| {
            let lease = Uuid::new_v4();
            let mut gateway = ledger.role("role_gateway");
            let mut maintenance = ledger.role("role_maintenance");
            assert_eq!(ledger.claim(&mut gateway, lease), 4);
            let wrong = ledger.spend_in_window(
                &mut gateway,
                lease,
                0,
                Uuid::new_v4(),
                "+ interval '1 day'",
            );
            assert_eq!(
                wrong.unwrap_err().code(),
                Some(&SqlState::T_R_SERIALIZATION_FAILURE),
                "G-M04-4: a successor window cannot borrow the prior lease"
            );
            maintenance
                .execute(
                    "SELECT control.seal_quota_lease($1,$2)",
                    &[&ledger.tenant, &lease],
                )
                .unwrap();
            let closed = ledger.spend(&mut gateway, lease, 0, Uuid::new_v4());
            assert_eq!(
                closed.unwrap_err().code(),
                Some(&SqlState::T_R_SERIALIZATION_FAILURE),
                "G-M04-3: sealed spend is a hard refusal"
            );
            assert_eq!(ledger.window(), (4, 0, 0));
            assert_eq!(ledger.settle(&mut maintenance, lease), 0);
            assert_eq!(ledger.window(), (0, 0, 0));
        },
    );
}

#[test]
fn retries_rollbacks_and_gapped_settlement_preserve_counts() {
    run_db_fixture::<Fixture, _>(
        "retries_rollbacks_and_gapped_settlement_preserve_counts",
        |mut ledger| {
            let (lease, other, op) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
            let mut gateway = ledger.role("role_gateway");
            let mut maintenance = ledger.role("role_maintenance");
            ledger.claim(&mut gateway, lease);
            ledger.claim(&mut gateway, other);
            let committed = ledger.spend(&mut gateway, lease, 3, op).unwrap();
            assert!(committed.1);
            assert_eq!(
                ledger.spend(&mut gateway, other, 0, op).unwrap(),
                (committed.0, false),
                "G-M04-5: lost-response retry must resolve original event"
            );
            let rolled = Uuid::new_v4();
            {
                let mut started = gateway.transaction().unwrap();
                assert!(ledger.spend(&mut started, lease, 1, rolled).unwrap().1);
                started
                    .execute("CREATE TEMP TABLE m04_business_write(id integer)", &[])
                    .unwrap();
                started
                    .execute("INSERT INTO m04_business_write VALUES (1)", &[])
                    .unwrap();
                started.rollback().unwrap();
            }
            assert_eq!(
                ledger.window(),
                (7, 0, 1),
                "G-M04-6: rollback must erase the journal row with the business write"
            );
            assert!(
                gateway
                    .query_one("SELECT to_regclass('m04_business_write') IS NULL", &[])
                    .unwrap()
                    .get::<_, bool>(0)
            );
            maintenance
                .execute(
                    "SELECT control.seal_quota_lease($1,$2)",
                    &[&ledger.tenant, &lease],
                )
                .unwrap();
            assert_eq!(
                ledger.settle(&mut maintenance, lease),
                1,
                "G-M04-7: settle counts rows, not highest slot"
            );
            assert_eq!(ledger.settle(&mut maintenance, lease), 1);
            assert_eq!(ledger.window(), (3, 1, 1));
            maintenance
                .execute(
                    "SELECT control.seal_quota_lease($1,$2)",
                    &[&ledger.tenant, &other],
                )
                .unwrap();
            let reaped: i64 = maintenance
                .query_one("SELECT control.reap_quota_leases($1,1)", &[&ledger.tenant])
                .unwrap()
                .get(0);
            assert_eq!(reaped, 1);
            assert_eq!(ledger.window(), (0, 1, 1));
        },
    );
}
