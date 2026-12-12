//! `billing-worker::tests::process` — real PG + fake Creem processor gates (§71.3).
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-domain, humaux-infra-egress, humaux-testkit, postgres, serde_json, time, tokio, uuid];
//!   services=[HTTP(loopback), PostgreSQL(owner) r=[control.subscriptions, control.subscription_events, control.entitlement_grants, control.entitlement_snapshots, control.billing_inbox, control.billing_payments, control.billing_fixture_recompute_hit] w=[control.tenants, control.plans, control.plan_versions, control.billing_inbox, control.entitlement_grants] x=[control.billing_fixture_delay, control.billing_fixture_recompute_fault], PostgreSQL(role_maintenance)]; env=[];
//!   modules=[adapters::billing_processor_repo, adapters::postgres, adapters::entitlement_repo, adapters::tests::support::throwaway_db, application::billing, application::billing_process, billing-worker::creem, billing-worker::creem_egress, billing-worker::process, billing-worker::fake_creem, billing-worker::mode, billing-worker::normalize, billing-worker::tests::support::fixture_credential, domain::billing, domain::egress, domain::error, domain::ids, domain::plan, infra-egress::http, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [real maintenance identity; complete snapshot and effect counts; no mock PostgreSQL]
//! Spec: Baseline §71.3; §76; §79.2
#[path = "../src/fake_creem.rs"]
mod fake_creem;
#[path = "support/fixture_credential.rs"]
mod fixture_credential;
#[path = "../../../crates/adapters/tests/support/throwaway_db.rs"]
mod throwaway_db;
use humaux_adapters::{
    billing_processor_repo, entitlement_repo,
    postgres::{MaintenanceDbPool, load_pool_settings},
};
use humaux_billing_worker::{
    creem::CreemClient,
    creem_egress::CreemEgress,
    mode::BillingMode,
    normalize,
    process::{ProcessorBudget, ProcessorConfig, process_one, stored_envelope},
};
use humaux_domain::{egress::ProcessorId, error::ErrorCode, ids::TenantId};
use humaux_infra_egress::http::HttpEgressConfig;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;
struct Fixture;
struct Handle {
    admin: Client,
    rt: tokio::runtime::Runtime,
    pool: MaintenanceDbPool,
    tenant: Uuid,
    config: ProcessorConfig,
    _db: throwaway_db::ThrowawayDb,
}
impl DbIntegrationFixture for Fixture {
    type Handle = Handle;
    fn isolate() -> Result<Handle, DbFixtureSkipReason> {
        let setup = |e: String| DbFixtureSkipReason::IsolationSetupFailed(e);
        let db = throwaway_db::create("m04_process")?;
        let dsn = db.dsn();
        // dep: PostgreSQL(owner) — isolated seeding and independent readback (§79.2).
        let mut admin = Client::connect(&dsn, NoTls).map_err(|e| setup(e.to_string()))?;
        let rt = tokio::runtime::Runtime::new().map_err(|e| setup(e.to_string()))?;
        let sep = if dsn.contains('?') { '&' } else { '?' };
        // dep: PostgreSQL(role_maintenance) — real scoped processor identity (§79.2).
        let pool = rt
            .block_on(MaintenanceDbPool::connect(&format!(
                "{dsn}{sep}options=-c%20role%3Drole_maintenance"
            )))
            .map_err(|e| setup(e.to_string()))?;
        let tenant = admin.query_one("INSERT INTO control.tenants(name,state) VALUES ('process fixture','ACTIVE') RETURNING tenant_id", &[]).unwrap().get(0);
        let plan: Uuid = admin
            .query_one(
                "INSERT INTO control.plans(plan_key) VALUES ('process_fixture') RETURNING plan_id",
                &[],
            )
            .unwrap()
            .get(0);
        let mut versions = Vec::new();
        for (n, template) in [(1_i32, paid()), (2, free())] {
            versions.push(admin.query_one("INSERT INTO control.plan_versions(plan_id,version,price_cents,billing_interval,entitlement_template,lease_block) VALUES ($1,$2,0,'month',$3,1) RETURNING plan_version_id", &[&plan,&n,&template]).unwrap().get::<_,Uuid>(0));
        }
        assert_eq!(versions.len(), 2);
        let config = ProcessorConfig {
            plans: [("prod_fixture".into(), versions[0])].into(),
            free_plan_version: versions[1],
            budget: ProcessorBudget::default(),
        };
        Ok(Handle {
            admin,
            rt,
            pool,
            tenant,
            config,
            _db: db,
        })
    }
}
fn paid() -> Value {
    json!({"feature.byok":true,"feature.cloud_intelligence":true})
}
fn free() -> Value {
    json!({"feature.byok":false})
}
fn deliver(h: &mut Handle, id: &str, arrival: &str, tenant: Uuid) {
    deliver_for(h, id, arrival, tenant, "sub_fixture");
}
fn deliver_for(h: &mut Handle, id: &str, arrival: &str, tenant: Uuid, reference: &str) {
    let payload = json!({"id":id,"eventType":format!("subscription.{arrival}"),"created_at":1000,"object":{"id":reference,"status":arrival,"product":"prod_fixture","metadata":{"tenant_id":tenant},"current_period_start_date":"2020-01-01T00:00:00Z","current_period_end_date":"2099-01-01T00:00:00Z","last_transaction":{"id":"txn_fixture","amount":500,"amount_paid":500,"currency":"USD","period_start":1577836800000_i64,"period_end":4070908800000_i64}}});
    // dep: PostgreSQL(owner) — authenticated ingress with provider payment facts (§71.3).
    let stored = h.admin.execute("INSERT INTO control.billing_inbox(provider,event_id,event_type,object_id,payload) VALUES ('creem',$1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&id,&payload["eventType"].as_str().unwrap(),&reference,&payload]).unwrap();
    assert_eq!(stored, 1);
}
fn process(h: &Handle, current: &str) -> bool {
    process_with(h, current, "prod_fixture", false).unwrap()
}
fn process_with(
    h: &Handle,
    current: &str,
    product: &str,
    fail_once: bool,
) -> Result<bool, ErrorCode> {
    process_fetched(
        h,
        fetched_subscription(current, product),
        fail_once.then_some(503),
    )
}
fn process_fetched(
    h: &Handle,
    subscription: Value,
    failure_status: Option<u16>,
) -> Result<bool, ErrorCode> {
    h.rt.block_on(async {
        // dep: HTTP(loopback) — merged Creem-shaped server; no external call (§79.4).
        let (base, server) = if failure_status.is_some() {
            fake_creem::start_with_failure(subscription, json!({}), failure_status).await
        } else {
            fake_creem::start(subscription, json!({})).await
        };
        let secret = Box::leak(Uuid::new_v4().to_string().into_boxed_str());
        let provider = CreemClient::new(
            &base,
            &BillingMode::parse(Some("fake"), None).unwrap(),
            Arc::new(CreemEgress::new(
                TenantId(h.tenant),
                ProcessorId(Uuid::new_v4()),
                HttpEgressConfig::default(),
                Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
                Arc::new(fixture_credential::FixtureCredential(secret)),
            )),
        )
        .unwrap();
        // §71.3: the signature contract remains the merged ingress boundary, not JSON reserialization.
        assert_eq!(fake_creem::sign(b"{}", secret.as_bytes()).len(), 64);
        let result = process_one(&h.pool, &provider, &h.config).await;
        server.abort();
        result
    })
}
fn fetched_subscription(current: &str, product: &str) -> Value {
    json!({"id":"sub_fixture","customer":"cust_fixture","product":{"id":product},"status":current,"current_period_start_date":"2020-01-01T00:00:00Z","current_period_end_date":"2099-01-01T00:00:00Z"})
}

async fn controlled_fetch(
    tenant: Uuid,
    reference: &str,
    state: &str,
) -> (
    CreemClient,
    Arc<fake_creem::FetchOrder>,
    tokio::task::JoinHandle<()>,
) {
    let mut subscription = fetched_subscription(state, "prod_fixture");
    subscription["id"] = json!(reference);
    let order = Arc::new(fake_creem::FetchOrder {
        newer: subscription.clone(),
        fetches: AtomicUsize::new(0),
        release_first: Notify::new(),
    });
    // dep: HTTP(loopback) — record authenticated requests and hold the first response.
    let (base, server) =
        fake_creem::start_controlled(subscription, json!({}), None, Some(order.clone())).await;
    let client = CreemClient::new(
        &base,
        &BillingMode::parse(Some("fake"), None).unwrap(),
        Arc::new(CreemEgress::new(
            TenantId(tenant),
            ProcessorId(Uuid::new_v4()),
            HttpEgressConfig::default(),
            Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
            Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
        )),
    )
    .unwrap();
    (client, order, server)
}

/// The second event must hold its event key, wait on this tenant's quota and have no subscription lock.
async fn wait_for_quota(admin: &mut Client, tenant: Uuid, second: &fake_creem::FetchOrder) {
    let quota = format!("quota-window:{tenant}:mcp.billable_operations.per_period");
    loop {
        assert_eq!(
            second.fetches.load(Ordering::SeqCst),
            0,
            "second reference fetched before quota was released"
        );
        let waiting: bool = tokio::task::block_in_place(|| {
            admin.query_one(
                "WITH locks AS (SELECT pid, granted, (classid::bigint << 32) | objid::bigint AS key
                 FROM pg_catalog.pg_locks WHERE locktype='advisory' AND objsubid=1 AND
                 database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))
                 SELECT EXISTS (SELECT 1 FROM locks q JOIN locks e USING(pid)
                   WHERE NOT q.granted AND q.key=hashtextextended($1,0)
                     AND e.granted AND e.key=hashtextextended('billing-event:creem:order_b',0)
                     AND NOT EXISTS (SELECT 1 FROM locks s WHERE s.pid=q.pid
                       AND s.key=hashtextextended('billing-subscription:creem:sub_b',0)))",
                &[&quota],
            ).unwrap().get(0)
        });
        if waiting {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn processor_orders_different_references_by_tenant() {
    run_db_fixture::<Fixture, _>(
        "processor_orders_different_references_by_tenant",
        |mut h| {
            let tenant = h.tenant;
            let other: Uuid = h.admin.query_one("INSERT INTO control.tenants(name,state) VALUES ('independent','ACTIVE') RETURNING tenant_id", &[]).unwrap().get(0);
            deliver(&mut h, "order_a", "canceled", tenant);
            deliver_for(&mut h, "order_b", "active", tenant, "sub_b");
            deliver_for(&mut h, "order_c", "active", other, "sub_c");
            h.rt.block_on(async {
                let (a, first, s1) = controlled_fetch(tenant, "sub_fixture", "canceled").await;
                let (b, second, s2) = controlled_fetch(tenant, "sub_b", "active").await;
                let (c, third, s3) = controlled_fetch(other, "sub_c", "active").await;
                let rest = async {
                    while first.fetches.load(Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let observe = async {
                        wait_for_quota(&mut h.admin, tenant, &second).await;
                        third.release_first.notify_one();
                        assert_eq!(process_one(&h.pool, &c, &h.config).await, Ok(true));
                        assert_eq!(third.fetches.load(Ordering::SeqCst), 1);
                        assert_eq!(second.fetches.load(Ordering::SeqCst), 0);
                        first.release_first.notify_one();
                        second.release_first.notify_one();
                    };
                    tokio::join!(process_one(&h.pool, &b, &h.config), observe).0
                };
                let result = tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::join!(process_one(&h.pool, &a, &h.config), rest)
                })
                .await;
                s1.abort();
                s2.abort();
                s3.abort();
                assert_eq!(result.unwrap(), (Ok(true), Ok(true)));
                assert_eq!(second.fetches.load(Ordering::SeqCst), 1);
            });
            let processed: i64 = h
                .admin
                .query_one(
                    "SELECT count(*) FROM control.billing_inbox WHERE status='PROCESSED'",
                    &[],
                )
                .unwrap()
                .get(0);
            assert_eq!(processed, 3);
            assert_eq!(snapshot(&mut h), paid());
        },
    );
}

/// G-M04-25: an older response committed last cannot overwrite a newer authoritative observation (§71.3).
#[test]
fn concurrent_subscription_observations_are_ordered() {
    run_db_fixture::<Fixture, _>(
        "concurrent_subscription_observations_are_ordered",
        |mut h| {
            let tenant = h.tenant;
            deliver(&mut h, "ordering_1", "past_due", tenant);
            deliver(&mut h, "ordering_2", "active", tenant);
            h.rt.block_on(async {
                let order = Arc::new(fake_creem::FetchOrder {
                    newer: fetched_subscription("active", "prod_fixture"),
                    fetches: AtomicUsize::new(0),
                    release_first: Notify::new(),
                });
                // dep: HTTP(loopback) — the first fetch is older, independent of arrival payload (§71.3).
                let (base, server) = fake_creem::start_controlled(
                    fetched_subscription("past_due", "prod_fixture"),
                    json!({}),
                    None,
                    Some(order.clone()),
                )
                .await;
                let provider = CreemClient::new(
                    &base,
                    &BillingMode::parse(Some("fake"), None).unwrap(),
                    Arc::new(CreemEgress::new(
                        TenantId(tenant),
                        ProcessorId(Uuid::new_v4()),
                        HttpEgressConfig::default(),
                        Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
                        Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
                    )),
                )
                .unwrap();
                let newer_done = AtomicBool::new(false);
                let older = process_one(&h.pool, &provider, &h.config);
                let newer = async {
                    while order.fetches.load(Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let result = process_one(&h.pool, &provider, &h.config).await;
                    newer_done.store(true, Ordering::SeqCst);
                    result
                };
                let release = release_older(&mut h.admin, &order, &newer_done);
                let results = tokio::time::timeout(Duration::from_secs(20), async {
                    tokio::join!(older, newer, release)
                })
                .await;
                server.abort();
                let (older, newer, ()) = results.expect("G-M04-25: both workers must finish");
                assert_eq!((older, newer), (Ok(true), Ok(true)));
                assert_eq!(order.fetches.load(Ordering::SeqCst), 2);
            });
            let rows = h
                .admin
                .query("SELECT state FROM control.subscriptions", &[])
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].get::<_, String>(0),
                "ACTIVE",
                "G-M04-25: newer fetch must win"
            );
            assert_eq!(snapshot(&mut h), paid());
            let events: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(source_event_id,to_state) ORDER BY source_event_id) FROM control.subscription_events", &[]).unwrap().get(0);
            assert_eq!(
                events,
                json!([["ordering_1", "PAST_DUE"], ["ordering_2", "ACTIVE"]])
            );
            let inbox: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(event_id,status,error_class) ORDER BY event_id) FROM control.billing_inbox", &[]).unwrap().get(0);
            assert_eq!(
                inbox,
                json!([
                    ["ordering_1", "PROCESSED", null],
                    ["ordering_2", "PROCESSED", null]
                ])
            );
        },
    );
}
async fn release_older(
    admin: &mut Client,
    order: &fake_creem::FetchOrder,
    newer_done: &AtomicBool,
) {
    loop {
        // §71.3: a lock waiter permits serial progress; without it, force the newer worker to commit first.
        let waiters: i64 = tokio::task::block_in_place(|| {
            admin.query_one("SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())", &[]).unwrap().get(0)
        });
        if waiters == 1 || newer_done.load(Ordering::SeqCst) {
            order.release_first.notify_one();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// §71.3: an unordered body cannot replace the fetched product's pinned plan.
#[test]
fn fetched_product_wins_over_body() {
    run_db_fixture::<Fixture, _>("fetched_product_wins_over_body", |mut h| {
        let tenant = h.tenant;
        h.config
            .plans
            .insert("prod_fetched".into(), h.config.free_plan_version);
        deliver(&mut h, "stale_product", "active", tenant);
        assert_eq!(process_with(&h, "active", "prod_fetched", false), Ok(true));
        let rows = h
            .admin
            .query("SELECT plan_version_id FROM control.subscriptions", &[])
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, Uuid>(0), h.config.plans["prod_fetched"]);
        assert_eq!(snapshot(&mut h), free());
    });
}
/// §71.3: a provider outage cannot consume an acknowledged webhook; invalid answers are terminal.
#[test]
fn transient_fetch_retries_received() {
    run_db_fixture::<Fixture, _>("transient_fetch_retries_received", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "retry_fetch", "active", tenant);
        let before = effects(&mut h);
        let result = process_with(&h, "active", "prod_fixture", true);
        let row = h
            .admin
            .query_one(
                "SELECT status,error_class FROM control.billing_inbox WHERE event_id='retry_fetch'",
                &[],
            )
            .unwrap();
        assert_eq!(
            (row.get::<_, String>(0), row.get::<_, Option<String>>(1)),
            ("RECEIVED".into(), None)
        );
        assert_eq!(result, Err(ErrorCode::DependencyUnavailable));
        assert_eq!(effects(&mut h), before);
        assert!(process(&h, "active"));
        assert_eq!(snapshot(&mut h), paid());
        deliver(&mut h, "invalid_fetch", "active", tenant);
        assert!(process(&h, "invalid-status"));
        let actual: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(event_id,status,error_class) ORDER BY event_id) FROM control.billing_inbox", &[]).unwrap().get(0);
        assert_eq!(
            actual,
            json!([
                ["invalid_fetch", "FAILED", "INVALID_INPUT"],
                ["retry_fetch", "PROCESSED", null]
            ])
        );
        let count: i64 = h
            .admin
            .query_one("SELECT count(*) FROM control.subscription_events", &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 1);
    });
}
fn snapshot(h: &mut Handle) -> Value {
    h.admin
        .query_one(
            "SELECT effective FROM control.entitlement_snapshots WHERE tenant_id=$1",
            &[&h.tenant],
        )
        .unwrap()
        .get(0)
}
fn effects(h: &mut Handle) -> Value {
    h.admin.query_one("SELECT jsonb_build_object('subscriptions',(SELECT jsonb_agg(to_jsonb(s)) FROM control.subscriptions s),'events',(SELECT jsonb_agg(to_jsonb(e)) FROM control.subscription_events e),'grants',(SELECT jsonb_agg(to_jsonb(g)) FROM control.entitlement_grants g),'snapshots',(SELECT jsonb_agg(to_jsonb(p)) FROM control.entitlement_snapshots p))", &[]).unwrap().get(0)
}
/// G-M04-10: replays have zero effects and reversed delivery order still follows the current fetch.
#[test]
fn replay_and_reordered_delivery() {
    run_db_fixture::<Fixture, _>("replay_and_reordered_delivery", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "cancel_first", "canceled", tenant);
        assert!(process(&h, "active"));
        assert_eq!(snapshot(&mut h), paid());
        let before = effects(&mut h);
        // §71.3: persisted replay after processor restart, independently of the inbox PK.
        h.admin.execute("UPDATE control.billing_inbox SET status='RECEIVED',processed_at=NULL WHERE event_id='cancel_first'", &[]).unwrap();
        assert!(process(&h, "past_due"));
        assert_eq!(effects(&mut h), before);
        deliver(&mut h, "paid_later", "paid", tenant);
        assert!(process(&h, "canceled"));
        assert_eq!(snapshot(&mut h), free());
        let row = h.admin.query_one("SELECT state,(SELECT count(*) FROM control.subscriptions),(SELECT count(*) FROM control.subscription_events),(SELECT count(*) FROM control.billing_inbox WHERE status='PROCESSED') FROM control.subscriptions", &[]).unwrap();
        assert_eq!(
            (
                row.get::<_, String>(0),
                row.get::<_, i64>(1),
                row.get::<_, i64>(2),
                row.get::<_, i64>(3)
            ),
            ("CANCELED".into(), 1, 2, 2)
        );
        assert!(!process(&h, "active"));
    });
}
/// G-M04-21: paid-only key disappears immediately on failure; recovery and scheduled cancel retain paid scope.
#[test]
fn past_due_projects_entire_free_template() {
    run_db_fixture::<Fixture, _>("past_due_projects_entire_free_template", |mut h| {
        let tenant = h.tenant;
        for (n, status) in [
            "active",
            "past_due",
            "active",
            "scheduled_cancel",
            "unpaid",
            "expired",
        ]
        .into_iter()
        .enumerate()
        {
            deliver(&mut h, &format!("evt_{n}"), "active", tenant);
            assert!(process(&h, status));
            assert_eq!(
                snapshot(&mut h),
                if matches!(status, "active" | "scheduled_cancel") {
                    paid()
                } else {
                    free()
                }
            );
        }
        let before = effects(&mut h);
        deliver(&mut h, "unknown_tenant", "active", Uuid::new_v4());
        assert!(process(&h, "active"));
        assert_eq!(effects(&mut h), before);
        let rows = h
            .admin
            .query(
                "SELECT event_id,status,error_class FROM control.billing_inbox ORDER BY event_id",
                &[],
            )
            .unwrap();
        let actual: Vec<(String, String, Option<String>)> = rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        let mut expected: Vec<_> = (0..6)
            .map(|n| (format!("evt_{n}"), "PROCESSED".into(), None))
            .collect();
        expected.push((
            "unknown_tenant".into(),
            "FAILED".into(),
            Some("NOT_FOUND".into()),
        ));
        assert_eq!(actual, expected);
        let count: i64 = h
            .admin
            .query_one("SELECT count(*) FROM control.subscription_events", &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 6);
    });
}

fn money_payload(h: &Handle, id: &str, kind: &str, reference: &str) -> Value {
    let transaction = json!({"id":"txn_charge","transaction":"txn_charge","subscription":"sub_fixture","amount":1000,"amount_due":1210,"amount_paid":1210,"tax_amount":210,"currency":"USD","period_start":1577836800000_i64,"period_end":4070908800000_i64});
    let metadata = json!({"tenant_id":h.tenant});
    let reversal = matches!(kind, "refund.created" | "dispute.created");
    let mut payload = json!({"id":id,"eventType":kind,"created_at":1700000000000_i64,"object":{
        "id":reference,"subscription":{"id":"sub_fixture","metadata":metadata},
        "order":transaction,"last_transaction":transaction,"transaction":transaction,
        "refund_amount":123,"amount":211,"currency":"USD"}});
    if !reversal {
        payload["object"]["metadata"] = metadata;
    }
    payload
}
fn insert_payload(h: &mut Handle, payload: &Value) {
    assert_eq!(h.admin.execute("INSERT INTO control.billing_inbox(provider,event_id,event_type,object_id,payload) VALUES ('creem',$1,$2,$3,$4)", &[&payload["id"].as_str().unwrap(),&payload["eventType"].as_str().unwrap(),&payload["object"]["id"].as_str().unwrap(),payload]).unwrap(), 1);
}
fn payments(h: &mut Handle) -> Value {
    h.admin.query_one("SELECT coalesce(jsonb_agg(jsonb_build_array(provider_txn_ref,kind,amount_cents,currency) ORDER BY kind,provider_txn_ref),'[]'::jsonb) FROM control.billing_payments", &[]).unwrap().get(0)
}
/// §71.3: a settlement error rolls back payment, subscription and C2 effects.
#[test]
fn settlement_failure_rolls_back_billing_effects() {
    run_db_fixture::<Fixture, _>("settlement_failure_rolls_back_billing_effects", |mut h| {
        let event = "settlement_fault";
        let payload = money_payload(&h, event, "checkout.completed", "checkout_fault");
        insert_payload(&mut h, &payload);
        let tenant = h.tenant;
        let fault_fn = format!("control.{name}", name = "billing_test_reject_settlement");
        // dep: PostgreSQL(owner) — a one-event settlement fault in the throwaway database only.
        h.admin.batch_execute(&format!(
            "CREATE FUNCTION {fault_fn}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'billing test settlement fault' USING ERRCODE = '57014'; END $$; \
             CREATE TRIGGER billing_test_reject_settlement BEFORE UPDATE OF status ON control.billing_inbox \
             FOR EACH ROW WHEN (NEW.status = 'PROCESSED' AND NEW.event_id = '{event}' \
             AND NEW.payload #>> '{{object,metadata,tenant_id}}' = '{tenant}') \
             EXECUTE FUNCTION {fault_fn}()"
        )).unwrap();

        assert_eq!(
            process_with(&h, "active", "prod_fixture", false),
            Err(ErrorCode::DependencyUnavailable)
        );
        let inbox: Value = h.admin.query_one(
            "SELECT jsonb_build_array(status,error_class,processed_at) FROM control.billing_inbox WHERE event_id=$1",
            &[&event],
        ).unwrap().get(0);
        assert_eq!(inbox, json!(["RECEIVED", null, null]));
        assert_eq!(
            payments(&mut h),
            json!([]),
            "no committed payment, amount or currency"
        );
        assert_eq!(
            effects(&mut h),
            json!({"subscriptions":null,"events":null,"grants":null,"snapshots":null}),
            "no committed subscription, subscription event, plan grant or entitlement snapshot"
        );

        // dep: PostgreSQL(owner) — removing the fixture fault lets the same verified event retry.
        h.admin
            .batch_execute("DROP TRIGGER billing_test_reject_settlement ON control.billing_inbox")
            .unwrap();
        assert!(process(&h, "active"));
        assert_eq!(
            payments(&mut h),
            json!([["txn_charge", "CHARGE", 1210, "USD"]])
        );
        assert_eq!(snapshot(&mut h), paid());
    });
}

/// G-M04-18: gross tax-inclusive webhook amount_paid is stored (§71.3, lead ruling 2026-10-29).
#[test]
fn money_source_and_charge_replay() {
    run_db_fixture::<Fixture, _>("money_source_and_charge_replay", |mut h| {
        let mut payload = money_payload(
            &h,
            "checkout_paid",
            "checkout.completed",
            "checkout_fixture",
        );
        payload["object"]["order"]
            .as_object_mut()
            .unwrap()
            .remove("period_start");
        payload["object"]["order"]
            .as_object_mut()
            .unwrap()
            .remove("period_end");
        insert_payload(&mut h, &payload);
        assert!(process(&h, "active"));
        assert_eq!(
            payments(&mut h),
            json!([["txn_charge", "CHARGE", 1210, "USD"]]),
            "G-M04-18: gross amount_paid=1210, not pre-tax amount=1000"
        );
        assert_eq!(snapshot(&mut h), paid());
        let before = effects(&mut h);
        h.admin.execute("UPDATE control.billing_inbox SET status='RECEIVED',processed_at=NULL WHERE event_id='checkout_paid'", &[]).unwrap();
        assert!(process(&h, "active"));
        assert_eq!(effects(&mut h), before);
        payload["id"] = json!("stale_checkout");
        payload["object"]["order"]["transaction"] = json!("txn_stale");
        payload["object"]["order"]["period_start"] = json!(1);
        payload["object"]["order"]["period_end"] = json!(2);
        insert_payload(&mut h, &payload);
        assert!(process(&h, "active"));
        let period: Value = h.admin.query_one("SELECT jsonb_build_array(extract(epoch from period_start)::bigint,extract(epoch from period_end)::bigint) FROM control.billing_payments WHERE kind='CHARGE' AND provider_txn_ref='txn_stale'", &[]).unwrap().get(0);
        assert_eq!(period, json!([1577836800_i64, 4070908800_i64]));
        let before = effects(&mut h);
        payload["id"] = json!("no_period");
        insert_payload(&mut h, &payload);
        let mut fetched = fetched_subscription("active", "prod_fixture");
        fetched["current_period_start_date"] = Value::Null;
        assert_eq!(process_fetched(&h, fetched, None), Ok(true));
        let failed: Value = h.admin.query_one("SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox WHERE event_id='no_period'", &[]).unwrap().get(0);
        assert_eq!(failed, json!(["FAILED", "INVALID_INPUT"]));
        assert_eq!(effects(&mut h), before);
        let mut renewal = money_payload(&h, "renewal_paid", "subscription.paid", "sub_fixture");
        renewal["object"]["last_transaction"]["id"] = json!("txn_renewal");
        insert_payload(&mut h, &renewal);
        assert!(process(&h, "active"));
        assert_eq!(
            payments(&mut h),
            json!([
                ["txn_charge", "CHARGE", 1210, "USD"],
                ["txn_renewal", "CHARGE", 1210, "USD"],
                ["txn_stale", "CHARGE", 1210, "USD"]
            ])
        );
        let mut refund = money_payload(&h, "full_refund", "refund.created", "rf_full");
        refund["object"]["refund_amount"] = json!(1210);
        insert_payload(&mut h, &refund);
        assert!(process(&h, "active"));
        assert_eq!(
            payments(&mut h),
            json!([
                ["txn_charge", "CHARGE", 1210, "USD"],
                ["txn_renewal", "CHARGE", 1210, "USD"],
                ["txn_stale", "CHARGE", 1210, "USD"],
                ["rf_full", "REFUND", 1210, "USD"]
            ])
        );
    });
}
/// G-M04-19: each reversal has its own key and amount; partial refund downgrades the entire snapshot (§76).
#[test]
fn partial_refund_and_dispute_downgrade() {
    run_db_fixture::<Fixture, _>("partial_refund_and_dispute_downgrade", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "initial", "active", tenant);
        assert!(process(&h, "active"));
        assert_eq!(snapshot(&mut h), paid());
        for (id, kind, reference) in [
            ("refund_1", "refund.created", "rf_1"),
            ("refund_2", "refund.created", "rf_2"),
            ("dispute_1", "dispute.created", "dp_1"),
        ] {
            let mut payload = money_payload(&h, id, kind, reference);
            payload["object"]["checkout"] = json!({"metadata":{"tenant_id":h.tenant}});
            payload["object"]
                .as_object_mut()
                .unwrap()
                .remove("subscription");
            insert_payload(&mut h, &payload);
            assert!(process(&h, "active"));
            assert_eq!(
                snapshot(&mut h),
                free(),
                "G-M04-19: reversal downgrades immediately"
            );
            let before = effects(&mut h);
            h.admin.execute("UPDATE control.billing_inbox SET status='RECEIVED',processed_at=NULL WHERE event_id=$1", &[&id]).unwrap();
            assert!(process(&h, "active"));
            assert_eq!(effects(&mut h), before);
        }
        assert_eq!(
            payments(&mut h),
            json!([
                ["dp_1", "CHARGEBACK", 211, "USD"],
                ["rf_1", "REFUND", 123, "USD"],
                ["rf_2", "REFUND", 123, "USD"]
            ]),
            "G-M04-19: exact partial refunds, no full-charge substitution"
        );
        let rows: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(event_id,status,error_class) ORDER BY event_id) FROM control.billing_inbox", &[]).unwrap().get(0);
        assert_eq!(
            rows,
            json!([
                ["dispute_1", "PROCESSED", null],
                ["initial", "PROCESSED", null],
                ["refund_1", "PROCESSED", null],
                ["refund_2", "PROCESSED", null]
            ])
        );
    });
}
/// §71.3: malformed money fails terminally without partial grants or payments; historic reversals are ledger-only.
#[test]
fn invalid_money_and_historic_refund() {
    run_db_fixture::<Fixture, _>("invalid_money_and_historic_refund", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "initial", "active", tenant);
        assert!(process(&h, "active"));
        let before = effects(&mut h);
        for (id, amount, currency) in [
            ("negative", json!(-1), "USD"),
            ("currency", json!(500), "EUR"),
            ("missing", Value::Null, "USD"),
        ] {
            let mut payload = money_payload(&h, id, "checkout.completed", id);
            payload["object"]["order"]["amount_paid"] = amount;
            payload["object"]["order"]["currency"] = json!(currency);
            insert_payload(&mut h, &payload);
            assert!(process(&h, "active"));
        }
        assert_eq!(effects(&mut h), before);
        assert_eq!(payments(&mut h), json!([]));
        let mut payload = money_payload(&h, "historic", "refund.created", "rf_old");
        payload["object"]["transaction"]["period_end"] = json!(1609459200000_i64);
        insert_payload(&mut h, &payload);
        assert!(process(&h, "active"));
        assert_eq!(effects(&mut h), before);
        assert_eq!(snapshot(&mut h), paid());
        assert_eq!(payments(&mut h), json!([["rf_old", "REFUND", 123, "USD"]]));
        let rows: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(event_id,status,error_class) ORDER BY event_id) FROM control.billing_inbox", &[]).unwrap().get(0);
        assert_eq!(
            rows,
            json!([
                ["currency", "FAILED", "INVALID_INPUT"],
                ["historic", "PROCESSED", null],
                ["initial", "PROCESSED", null],
                ["missing", "FAILED", "INVALID_INPUT"],
                ["negative", "FAILED", "INVALID_INPUT"]
            ])
        );
    });
}
/// §71.3: conflicting nested tenants and foreign historical reversals have no money/grant effects.
#[test]
fn reversal_tenant_boundaries() {
    run_db_fixture::<Fixture, _>("reversal_tenant_boundaries", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "initial", "active", tenant);
        assert!(process(&h, "active"));
        let other: Uuid = h.admin.query_one("INSERT INTO control.tenants(name,state) VALUES ('other fixture','ACTIVE') RETURNING tenant_id", &[]).unwrap().get(0);
        let before = effects(&mut h);
        for kind in ["refund.created", "dispute.created"] {
            for conflict in [true, false] {
                let id = format!("{kind}_{conflict}");
                let mut payload = money_payload(&h, &id, kind, &id);
                payload["object"]["checkout"] = json!({"metadata":{"tenant_id":other}});
                if !conflict {
                    payload["object"]["subscription"]["metadata"]["tenant_id"] = json!(other);
                    payload["object"]["transaction"]["period_start"] = json!(1);
                    payload["object"]["transaction"]["period_end"] = json!(2);
                }
                insert_payload(&mut h, &payload);
                assert!(process(&h, "active"));
                let row: Value = h.admin.query_one("SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox WHERE event_id=$1", &[&id]).unwrap().get(0);
                let expected = if conflict {
                    "TENANT_BOUNDARY"
                } else {
                    "FORBIDDEN"
                };
                assert_eq!(row, json!(["FAILED", expected]));
                assert_eq!(effects(&mut h), before);
                assert_eq!(payments(&mut h), json!([]));
                assert_eq!(snapshot(&mut h), paid());
            }
        }
    });
}
/// G-M04-19 / §71.3: a reversal arriving before checkout must survive and project Free.
#[test]
fn reversal_before_subscription_delivery() {
    for (kind, reference, payment_kind, amount) in [
        ("refund.created", "rf_first", "REFUND", 123),
        ("dispute.created", "dp_first", "CHARGEBACK", 211),
    ] {
        run_db_fixture::<Fixture, _>("reversal_before_subscription_delivery", |mut h| {
            let tenant = h.tenant;
            let plan = h.config.plans["prod_fixture"];
            h.admin.execute("INSERT INTO control.entitlement_grants(tenant_id,source,source_ref_id,feature,value,valid_from,priority) SELECT $1,'PLAN',$2,e.key,e.value,clock_timestamp(),0 FROM jsonb_each($3::jsonb) e", &[&tenant,&plan,&paid()]).unwrap();
            let recompute = entitlement_repo::recompute(&h.pool, TenantId(tenant));
            h.rt.block_on(recompute).unwrap();
            assert_eq!(snapshot(&mut h), paid());
            let count: i64 = h.admin.query_one("SELECT count(*) FROM control.subscriptions WHERE provider_subscription_ref='sub_fixture'", &[]).unwrap().get(0);
            assert_eq!(count, 0);
            let payload = money_payload(&h, "reversal_first", kind, reference);
            insert_payload(&mut h, &payload);
            assert!(process(&h, "active"));
            let inbox: Value = h.admin.query_one("SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox WHERE event_id='reversal_first'", &[]).unwrap().get(0);
            assert_eq!(
                inbox,
                json!(["PROCESSED", null]),
                "G-M04-19: unordered reversal must survive"
            );
            assert_eq!(
                payments(&mut h),
                json!([[reference, payment_kind, amount, "USD"]])
            );
            assert_eq!(snapshot(&mut h), free());
            let events: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(source_event_id,to_state) ORDER BY source_event_id) FROM control.subscription_events", &[]).unwrap().get(0);
            assert_eq!(events, json!([["reversal_first", "CANCELED"]]));
            for (id, arrival) in [
                ("delayed_paid", "paid"),
                ("resent_paid", "paid"),
                ("updated", "update"),
            ] {
                deliver(&mut h, id, arrival, tenant);
                assert!(process(&h, "active"));
                assert_eq!(
                    snapshot(&mut h),
                    free(),
                    "recorded reversal survives {arrival}"
                );
                let state: String = h.admin.query_one("SELECT state FROM control.subscriptions WHERE provider_subscription_ref='sub_fixture'", &[]).unwrap().get(0);
                assert_eq!(state, "CANCELED");
            }
            assert_eq!(
                payments(&mut h),
                json!([
                    ["txn_fixture", "CHARGE", 500, "USD"],
                    [reference, payment_kind, amount, "USD"]
                ])
            );
        });
    }
}

/// G-M04-26: late cancellation and current-period reversal affect only their own subscription (§71.3).
#[test]
fn late_canceled_preserves_own_subscription_grants() {
    run_db_fixture::<Fixture, _>(
        "late_canceled_preserves_own_subscription_grants",
        |mut h| {
            let tenant = h.tenant;
            deliver(&mut h, "old_cancel", "canceled", tenant);
            assert!(process(&h, "canceled"));
            let mut new = fetched_subscription("active", "prod_fixture");
            new["id"] = json!("sub_new");
            deliver(&mut h, "new_active", "active", tenant);
            h.admin.execute("UPDATE control.billing_inbox SET object_id='sub_new',payload=jsonb_set(payload,'{object,id}',to_jsonb('sub_new'::text)) WHERE event_id='new_active'", &[]).unwrap();
            assert_eq!(process_fetched(&h, new, None), Ok(true));
            assert_eq!(snapshot(&mut h), paid());
            let grants: Value = h.admin.query_one("SELECT coalesce(jsonb_agg(grant_id ORDER BY grant_id),'[]'::jsonb) FROM control.entitlement_grants WHERE source_ref_id=(SELECT subscription_id FROM control.subscriptions WHERE provider_subscription_ref='sub_new') AND revoked_at IS NULL AND valid_until>clock_timestamp()", &[]).unwrap().get(0);
            assert_eq!(grants.as_array().unwrap().len(), 2);
            for reversal in [false, true] {
                if reversal {
                    let payload = money_payload(&h, "old_refund", "refund.created", "rf_old");
                    insert_payload(&mut h, &payload);
                } else {
                    deliver(&mut h, "old_late", "canceled", tenant);
                }
                assert!(process(&h, "canceled"));
                let current: Value = h.admin.query_one("SELECT coalesce(jsonb_agg(grant_id ORDER BY grant_id),'[]'::jsonb) FROM control.entitlement_grants WHERE source_ref_id=(SELECT subscription_id FROM control.subscriptions WHERE provider_subscription_ref='sub_new') AND revoked_at IS NULL AND valid_until>clock_timestamp()", &[]).unwrap().get(0);
                assert_eq!(current, grants, "G-M04-26: sub_B PLAN grants survive sub_A");
                assert_eq!(snapshot(&mut h), paid(), "G-M04-26: snapshot stays paid");
            }
            let states: Value = h.admin.query_one("SELECT jsonb_agg(jsonb_build_array(provider_subscription_ref,state) ORDER BY provider_subscription_ref) FROM control.subscriptions", &[]).unwrap().get(0);
            assert_eq!(
                states,
                json!([["sub_fixture", "CANCELED"], ["sub_new", "ACTIVE"]])
            );
        },
    );
}
/// G-M04-27: rate limits and DB-cancelled advisory waits retain the acknowledged inbox (§71.3).
#[test]
fn transient_rate_limit_and_lock_cancel_stay_received() {
    run_db_fixture::<Fixture, _>(
        "transient_rate_limit_and_lock_cancel_stay_received",
        |mut h| {
            let tenant = h.tenant;
            deliver(&mut h, "transient", "active", tenant);
            let before = effects(&mut h);
            let result = process_fetched(
                &h,
                fetched_subscription("active", "prod_fixture"),
                Some(429),
            );
            assert_received_without_effects(&mut h, result, &before);
            let dsn = h._db.dsn();
            h.pool =
                // dep: PostgreSQL(role_maintenance) — real lock cancellation, not a mocked error (§79.2).
                h.rt.block_on(MaintenanceDbPool::connect(&format!(
                    "{dsn}{}options=-c%20role%3Drole_maintenance%20-c%20lock_timeout%3D50ms",
                    if dsn.contains('?') { '&' } else { '?' }
                )))
                .unwrap();
            h.admin.batch_execute("BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('billing-subscription:creem:sub_fixture',0))").unwrap();
            let result = process_with(&h, "active", "prod_fixture", false);
            h.admin.batch_execute("ROLLBACK").unwrap();
            assert_received_without_effects(&mut h, result, &before);
            assert!(process(&h, "active"));
            assert_eq!(snapshot(&mut h), paid());
        },
    );
}
fn assert_received_without_effects(
    h: &mut Handle,
    result: Result<bool, ErrorCode>,
    before: &Value,
) {
    let row: Value = h.admin.query_one("SELECT jsonb_build_array(status,error_class,(SELECT count(*) FROM control.subscription_events)) FROM control.billing_inbox WHERE event_id='transient'", &[]).unwrap().get(0);
    assert_eq!(
        row,
        json!(["RECEIVED", null, 0]),
        "G-M04-27: transient stays RECEIVED"
    );
    assert_eq!(result, Err(ErrorCode::DependencyUnavailable));
    assert_eq!(&effects(h), before);
}

fn small_budget() -> ProcessorBudget {
    ProcessorBudget {
        invocation: Duration::from_secs(6),
        acquire: Duration::from_millis(400),
        provider: Duration::from_millis(500),
        lock: Duration::from_millis(200),
        statement: Duration::from_secs(2),
        transaction: Duration::from_secs(5),
    }
}

fn retry_transient(h: &mut Handle, before: &Value, result: Result<bool, ErrorCode>) {
    assert_received_without_effects(h, result, before);
    assert_eq!(payments(h), json!([]));
    assert!(process(h, "active"));
    assert_eq!(snapshot(h), paid());
    let rows: i64 = h.admin.query_one(
        "SELECT count(*) FROM control.billing_inbox WHERE event_id='transient' AND status='PROCESSED' AND error_class IS NULL", &[],
    ).unwrap().get(0);
    assert_eq!(rows, 1);
}

#[test]
fn processor_http_timeout_rolls_back_and_retries() {
    run_db_fixture::<Fixture, _>("processor_http_timeout_rolls_back_and_retries", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "transient", "active", tenant);
        h.config.budget = small_budget();
        let before = effects(&mut h);
        let result = h.rt.block_on(async {
            let (provider, order, server) = controlled_fetch(tenant, "sub_fixture", "active").await;
            let started = tokio::time::Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                process_one(&h.pool, &provider, &h.config),
            )
            .await;
            order.release_first.notify_one();
            server.abort();
            assert_eq!(order.fetches.load(Ordering::SeqCst), 1);
            assert!(started.elapsed() >= h.config.budget.provider);
            result.expect("provider cap must beat the overall deadline")
        });
        retry_transient(&mut h, &before, result);
    });
}

fn one_connection(h: &Handle) -> MaintenanceDbPool {
    let dsn = h._db.dsn();
    let sep = if dsn.contains('?') { '&' } else { '?' };
    // dep: PostgreSQL(role_maintenance) — pool capacity is confined to this fixture.
    h.rt.block_on(MaintenanceDbPool::connect_with(
        &format!("{dsn}{sep}options=-c%20role%3Drole_maintenance"),
        &load_pool_settings(Some("1")).unwrap(),
    ))
    .unwrap()
}

#[test]
fn processor_invalid_budgets_precede_pool_acquisition() {
    run_db_fixture::<Fixture, _>(
        "processor_invalid_budgets_precede_pool_acquisition",
        |mut h| {
            let tenant = h.tenant;
            deliver(&mut h, "transient", "active", tenant);
            h.pool = one_connection(&h);
            let before = effects(&mut h);
            let b = small_budget();
            h.rt.block_on(async {
                let busy = billing_processor_repo::begin_processor(&h.pool)
                    .await
                    .unwrap();
                let (client, order, server) =
                    controlled_fetch(tenant, "sub_fixture", "active").await;
                for budget in [
                    ProcessorBudget {
                        provider: Duration::ZERO,
                        ..b
                    },
                    ProcessorBudget {
                        lock: Duration::from_micros(1500),
                        ..b
                    },
                    ProcessorBudget {
                        invocation: Duration::MAX,
                        ..b
                    },
                    ProcessorBudget {
                        provider: Duration::MAX,
                        ..b
                    },
                    ProcessorBudget {
                        lock: b.statement,
                        ..b
                    },
                    ProcessorBudget {
                        statement: b.transaction,
                        ..b
                    },
                    ProcessorBudget {
                        invocation: b.transaction,
                        ..b
                    },
                    ProcessorBudget {
                        provider: b.transaction / 5,
                        ..b
                    },
                ] {
                    h.config.budget = budget;
                    let result = tokio::time::timeout(
                        Duration::from_secs(1),
                        process_one(&h.pool, &client, &h.config),
                    )
                    .await;
                    assert_eq!(
                        result.unwrap(),
                        Err(ErrorCode::InvalidInput),
                        "invalid budget must fail before IO"
                    );
                }
                assert_eq!(order.fetches.load(Ordering::SeqCst), 0);
                server.abort();
                busy.rollback().await.unwrap();
            });
            assert_eq!(effects(&mut h), before);
            h.config.budget = b;
            assert!(process(&h, "active"));
        },
    );
}

#[test]
fn processor_saturated_pool_obeys_acquire_cap() {
    run_db_fixture::<Fixture, _>("processor_saturated_pool_obeys_acquire_cap", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "transient", "active", tenant);
        h.config.budget = small_budget();
        h.pool = one_connection(&h);
        let before = effects(&mut h);
        let result = h.rt.block_on(async {
            let busy = billing_processor_repo::begin_processor(&h.pool)
                .await
                .unwrap();
            let (client, order, server) = controlled_fetch(tenant, "sub_fixture", "active").await;
            let started = tokio::time::Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                process_one(&h.pool, &client, &h.config),
            )
            .await;
            assert!(started.elapsed() >= h.config.budget.acquire);
            assert_eq!(order.fetches.load(Ordering::SeqCst), 0);
            server.abort();
            busy.rollback().await.unwrap();
            result.expect("pool saturation must stop at the acquire cap")
        });
        retry_transient(&mut h, &before, result);
    });
}

#[test]
fn processor_pg_lock_timeout_precedes_fetch() {
    run_db_fixture::<Fixture, _>("processor_pg_lock_timeout_precedes_fetch", |mut h| {
        let tenant = h.tenant;
        deliver(&mut h, "transient", "active", tenant);
        h.config.budget = small_budget();
        let before = effects(&mut h);
        let quota = format!("quota-window:{tenant}:mcp.billable_operations.per_period");
        let mut blocker = h.admin.transaction().unwrap();
        blocker
            .query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&quota],
            )
            .unwrap();
        let result = h.rt.block_on(async {
            let (client, order, server) = controlled_fetch(tenant, "sub_fixture", "active").await;
            let started = tokio::time::Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                process_one(&h.pool, &client, &h.config),
            )
            .await;
            assert!(started.elapsed() >= h.config.budget.lock);
            assert_eq!(order.fetches.load(Ordering::SeqCst), 0);
            server.abort();
            result.expect("configured lock timeout must precede statement timeout")
        });
        blocker.rollback().unwrap();
        retry_transient(&mut h, &before, result);
    });
}

/// One slow settlement tests statement_timeout. Two individually legal statements
/// test the transaction cap across the payment savepoint and outer settlement.
#[derive(Clone, Copy)]
enum DelayAt {
    Settle,
    PaymentAndSettle,
    Entitlement,
}

fn install_delay(h: &mut Handle, point: DelayAt) -> (&'static str, &'static str) {
    // dep: PostgreSQL(owner) — only this throwaway database has the delaying triggers.
    h.admin
        .batch_execute(
            "CREATE FUNCTION control.billing_fixture_delay() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_catalog.pg_sleep(1.7); RETURN NEW; END $$;",
        )
        .unwrap();
    let (statement, drop_trigger) = if matches!(point, DelayAt::Entitlement) {
        h.admin.batch_execute(&format!(
            "CREATE TRIGGER delay_snapshot BEFORE INSERT OR UPDATE ON control.entitlement_snapshots
             FOR EACH ROW WHEN (NEW.tenant_id='{}') EXECUTE FUNCTION control.billing_fixture_delay()",
            h.tenant
        )).unwrap();
        (
            "write_entitlement_snapshot",
            "DROP TRIGGER delay_snapshot ON control.entitlement_snapshots",
        )
    } else {
        h.admin
            .batch_execute(
                "CREATE TRIGGER delay_settle BEFORE UPDATE OF status ON control.billing_inbox
         FOR EACH ROW WHEN (NEW.event_id='transient' AND NEW.status='PROCESSED')
         EXECUTE FUNCTION control.billing_fixture_delay()",
            )
            .unwrap();
        (
            "billing_inbox_settle",
            "DROP TRIGGER delay_settle ON control.billing_inbox",
        )
    };
    if matches!(point, DelayAt::PaymentAndSettle) {
        h.admin
            .batch_execute(
                "CREATE TRIGGER delay_payment BEFORE INSERT ON control.billing_payments
             FOR EACH ROW EXECUTE FUNCTION control.billing_fixture_delay()",
            )
            .unwrap();
    }
    (statement, drop_trigger)
}

fn delayed_settlement(mut h: Handle, point: DelayAt) {
    let aggregate = matches!(point, DelayAt::PaymentAndSettle);
    let payload = money_payload(&h, "transient", "checkout.completed", "checkout_timed");
    insert_payload(&mut h, &payload);
    let before = effects(&mut h);
    h.config.budget = ProcessorBudget {
        statement: if aggregate {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(500)
        },
        transaction: Duration::from_millis(2800),
        ..small_budget()
    };
    let (statement, drop_trigger) = install_delay(&mut h, point);
    let (result, backend) = h.rt.block_on(async {
        let (client, order, server) = controlled_fetch(h.tenant, "sub_fixture", "active").await;
        order.release_first.notify_one();
        let mut payment_seen = false;
        let mut settling = None;
        let attempt = process_one(&h.pool, &client, &h.config);
        tokio::pin!(attempt);
        let result = loop {
            tokio::select! {
                result = &mut attempt => break result,
                () = tokio::time::sleep(Duration::from_millis(20)) => {
                    let row = tokio::task::block_in_place(|| h.admin.query_opt(
                        "SELECT pid,query FROM pg_catalog.pg_stat_activity WHERE datname=current_database()
                         AND pid<>pg_backend_pid() AND state='active' AND wait_event='PgSleep'", &[],
                    ).unwrap());
                    if let Some(row) = row {
                        let query: String = row.get(1);
                        payment_seen |= query.contains("billing_append_payment");
                        if query.contains(statement) {
                            settling = Some(row.get::<_, i32>(0));
                        }
                    }
                }
            }
        };
        server.abort();
        assert_eq!(order.fetches.load(Ordering::SeqCst), 1);
        assert_eq!(payment_seen, aggregate);
        (result, settling.expect("must observe PgSleep in the selected billing statement"))
    });
    if aggregate {
        h.admin
            .batch_execute("DROP TRIGGER delay_payment ON control.billing_payments")
            .unwrap();
    }
    h.admin.batch_execute(drop_trigger).unwrap();
    let inbox: Value = h
        .admin
        .query_one(
            "SELECT jsonb_build_array(status,error_class,processed_at IS NULL)
         FROM control.billing_inbox WHERE event_id='transient'",
            &[],
        )
        .unwrap()
        .get(0);
    eprintln!("PgSleep in {statement} pid={backend} result={result:?} inbox={inbox}");
    assert_eq!(
        result,
        Err(ErrorCode::DependencyUnavailable),
        "slow settlement must abort"
    );
    assert_eq!(inbox, json!(["RECEIVED", null, true]));
    retry_transient(&mut h, &before, result);
    if aggregate {
        let terminated: bool = h
            .admin
            .query_one(
                "SELECT NOT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1)",
                &[&backend],
            )
            .unwrap()
            .get(0);
        assert!(terminated, "transaction timeout must end the session");
    }
    assert_eq!(
        payments(&mut h),
        json!([["txn_charge", "CHARGE", 1210, "USD"]])
    );
}

#[test]
fn processor_pg_statement_timeout_undoes_effects() {
    run_db_fixture::<Fixture, _>("processor_pg_statement_timeout_undoes_effects", |h| {
        delayed_settlement(h, DelayAt::Settle);
    });
}

#[test]
fn processor_pg_transaction_timeout_spans_savepoint() {
    run_db_fixture::<Fixture, _>("processor_pg_transaction_timeout_spans_savepoint", |h| {
        delayed_settlement(h, DelayAt::PaymentAndSettle);
    });
}

#[test]
fn processor_pg_statement_timeout_during_entitlement_recompute() {
    run_db_fixture::<Fixture, _>(
        "processor_pg_statement_timeout_during_entitlement_recompute",
        |h| {
            delayed_settlement(h, DelayAt::Entitlement);
        },
    );
}

mod issue_292 {
    use super::*;
    use humaux_application::billing::{
        BillingProvider, CheckoutRequest, CheckoutSession, ExternalCustomerRef,
        ExternalSubscriptionRef, PortalSession, ProviderSubscription, VerifiedBillingEvent,
    };
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Wake, Waker},
    };
    use tokio::{
        sync::watch,
        time::{Instant, sleep_until, timeout_at},
    };

    #[derive(Default)]
    struct ReadyProvider(AtomicUsize);

    #[async_trait::async_trait]
    impl BillingProvider for ReadyProvider {
        async fn fetch_subscription(
            &self,
            _: &ExternalSubscriptionRef,
        ) -> Result<ProviderSubscription, ErrorCode> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ErrorCode::DependencyUnavailable)
        }

        async fn create_checkout(&self, _: CheckoutRequest) -> Result<CheckoutSession, ErrorCode> {
            panic!("processor must not create a checkout")
        }

        async fn create_portal(&self, _: &ExternalCustomerRef) -> Result<PortalSession, ErrorCode> {
            panic!("processor must not create a portal")
        }

        async fn cancel_subscription_now(
            &self,
            _: &ExternalSubscriptionRef,
        ) -> Result<ProviderSubscription, ErrorCode> {
            panic!("C2a must not cancel a subscription")
        }

        async fn verify_webhook(
            &self,
            _: &[(&str, &str)],
            _: &[u8],
        ) -> Result<VerifiedBillingEvent, ErrorCode> {
            panic!("processor consumes verified inbox rows")
        }
    }

    struct AttemptWake(watch::Sender<()>);

    impl Wake for AttemptWake {
        fn wake(self: Arc<Self>) {
            self.0.send_replace(());
        }
    }

    async fn wait_for_subscription_lock(
        admin: &mut Client,
        key: &str,
        mut attempt: Pin<&mut impl Future>,
        waker: &Waker,
    ) -> i32 {
        loop {
            let waiting = tokio::task::block_in_place(|| {
                admin.query_opt(
                "SELECT pid FROM pg_catalog.pg_locks
                             WHERE locktype='advisory' AND objsubid=1 AND NOT granted
                               AND database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
                               AND ((classid::bigint << 32) | objid::bigint)=hashtextextended($1,0)",
                &[&key],
            ).unwrap()
            });
            if let Some(row) = waiting {
                return row.get::<_, i32>(0);
            }
            assert!(
                attempt
                    .as_mut()
                    .poll(&mut Context::from_waker(waker))
                    .is_pending(),
                "processor completed before the subscription lock barrier"
            );
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn expired_invocation_never_polls_ready_provider() {
        run_db_fixture::<Fixture, _>("expired_invocation_never_polls_ready_provider", |mut h| {
            let payload = money_payload(&h, "transient", "checkout.completed", "checkout_deadline");
            insert_payload(&mut h, &payload);
            let before = effects(&mut h);
            h.config.budget = ProcessorBudget {
                lock: Duration::from_secs(1),
                ..small_budget()
            };
            let key = "billing-subscription:creem:sub_fixture";
            // dep: PostgreSQL(owner) — hold the subscription lock from a separate fixture connection.
            let mut blocker_conn = Client::connect(&h._db.dsn(), NoTls).unwrap();
            let mut blocker = blocker_conn.transaction().unwrap();
            blocker
                .query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    &[&key],
                )
                .unwrap();
            let provider = ReadyProvider::default();
            let result = h.rt.block_on(async {
                let mut attempt = std::pin::pin!(process_one(&h.pool, &provider, &h.config));
                let (signal, mut wakes) = watch::channel(());
                let waker = Waker::from(Arc::new(AttemptWake(signal)));
                let started = Instant::now();
                assert!(
                    attempt
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let expires_by = Instant::now() + h.config.budget.invocation;
                let earliest_deadline = started + h.config.budget.invocation;
                let pid = timeout_at(
                    earliest_deadline,
                    wait_for_subscription_lock(&mut h.admin, key, attempt.as_mut(), &waker),
                )
                .await
                .expect("processor must reach the real subscription lock");
                wakes.borrow_and_update();
                // Release SQL under budget, then park the consumer with its response ready.
                tokio::task::block_in_place(|| blocker.rollback()).unwrap();
                timeout_at(earliest_deadline, wakes.changed())
                    .await
                    .expect("lock response must wake the parked processor before the deadline")
                    .unwrap();
                let lock_completed: bool = tokio::task::block_in_place(|| {
                    h.admin
                        .query_one(
                            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity a
                       JOIN pg_catalog.pg_locks l USING(pid)
                       WHERE a.pid=$1 AND a.state='idle in transaction'
                         AND l.locktype='advisory' AND l.objsubid=1 AND l.granted
                         AND ((l.classid::bigint << 32) | l.objid::bigint)=hashtextextended($2,0))",
                            &[&pid, &key],
                        )
                        .unwrap()
                        .get(0)
                });
                assert!(
                    lock_completed,
                    "subscription lock response must be ready for the next poll"
                );
                assert!(
                    Instant::now() < earliest_deadline,
                    "barrier must complete under budget"
                );
                sleep_until(expires_by).await;
                attempt.await
            });
            assert_eq!(
                provider.0.load(Ordering::SeqCst),
                0,
                "expired invocation polled the ready provider"
            );
            retry_transient(&mut h, &before, result);
            assert_eq!(
                payments(&mut h),
                json!([["txn_charge", "CHARGE", 1210, "USD"]])
            );
        });
    }

    fn install_recompute_fault(h: &mut Handle, sqlstate: &str) {
        // A sequence records the fault even when the snapshot statement rolls back.
        h.admin.batch_execute(&format!(
            "CREATE SEQUENCE control.billing_fixture_recompute_hit;
                     CREATE FUNCTION control.billing_fixture_recompute_fault() RETURNS trigger
                     LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
                     BEGIN
                       PERFORM nextval('control.billing_fixture_recompute_hit')
                       WHERE EXISTS (SELECT 1 FROM control.billing_payments WHERE provider_txn_ref='txn_charge')
                         AND EXISTS (SELECT 1 FROM control.subscriptions WHERE tenant_id=NEW.tenant_id)
                         AND EXISTS (SELECT 1 FROM control.subscription_events WHERE source_event_id='transient')
                         AND EXISTS (SELECT 1 FROM control.entitlement_grants WHERE tenant_id=NEW.tenant_id);
                       RAISE EXCEPTION USING ERRCODE='{sqlstate}', MESSAGE='fixture snapshot write fault';
                     END $$;
                     CREATE TRIGGER billing_fixture_recompute_fault AFTER INSERT OR UPDATE ON control.entitlement_snapshots
                     FOR EACH ROW WHEN (NEW.tenant_id='{}')
                     EXECUTE FUNCTION control.billing_fixture_recompute_fault()",
            h.tenant
        )).unwrap();
    }

    #[test]
    fn recompute_sqlstates_roll_back_and_respect_inbox_retry_policy() {
        for (sqlstate, retryable) in [
            ("55P03", true),
            ("40P01", true),
            ("25P04", true),
            ("XX000", false),
        ] {
            run_db_fixture::<Fixture, _>(
                "recompute_sqlstates_roll_back_and_respect_inbox_retry_policy",
                |mut h| {
                    let payload =
                        money_payload(&h, "transient", "checkout.completed", "checkout_recompute");
                    insert_payload(&mut h, &payload);
                    let before = effects(&mut h);
                    install_recompute_fault(&mut h, sqlstate);
                    let result = process_with(&h, "active", "prod_fixture", false);
                    let hit: bool = h
                        .admin
                        .query_one(
                            "SELECT is_called FROM control.billing_fixture_recompute_hit",
                            &[],
                        )
                        .unwrap()
                        .get(0);
                    assert!(
                        hit,
                        "{sqlstate}: snapshot write must fault after the billing effects were staged"
                    );
                    let state =
                        |admin: &mut Client| -> Value {
                            admin.query_one(
                        "SELECT jsonb_build_array(status,error_class,processed_at IS NULL)
                         FROM control.billing_inbox WHERE event_id='transient'",
                        &[],
                    ).unwrap().get(0)
                        };
                    let inbox = state(&mut h.admin);
                    eprintln!(
                        "snapshot SQLSTATE={sqlstate} staged={hit} result={result:?} inbox={inbox}"
                    );
                    if retryable {
                        assert_eq!(
                            result,
                            Err(ErrorCode::DependencyUnavailable),
                            "snapshot SQLSTATE {sqlstate}: transient classification"
                        );
                        assert_eq!(inbox, json!(["RECEIVED", null, true]), "{sqlstate}");
                    } else {
                        assert_eq!(
                            result,
                            Ok(true),
                            "snapshot SQLSTATE {sqlstate}: terminal settlement"
                        );
                        assert_eq!(
                            inbox,
                            json!(["FAILED", ErrorCode::Internal.as_str(), false]),
                            "{sqlstate}"
                        );
                    }
                    assert_eq!(
                        effects(&mut h),
                        before,
                        "{sqlstate}: rollback of subscription, event, grants and snapshot"
                    );
                    assert_eq!(
                        payments(&mut h),
                        json!([]),
                        "{sqlstate}: rollback of payment"
                    );
                    h.admin.batch_execute("DROP TRIGGER billing_fixture_recompute_fault ON control.entitlement_snapshots").unwrap();
                    if retryable {
                        retry_transient(&mut h, &before, result);
                        assert_eq!(
                            payments(&mut h),
                            json!([["txn_charge", "CHARGE", 1210, "USD"]])
                        );
                        assert!(
                            !process(&h, "active"),
                            "{sqlstate}: processed event cannot be reclaimed"
                        );
                    } else {
                        assert!(
                            !process(&h, "active"),
                            "{sqlstate}: failed event cannot be reclaimed"
                        );
                        assert_eq!(state(&mut h.admin), inbox);
                        assert_eq!(effects(&mut h), before);
                        assert_eq!(payments(&mut h), json!([]));
                    }
                },
            );
        }
    }
}

/// §71.3 / §76: onboarding grants from any legacy plan version end on cancellation.
#[test]
fn cancellation_ends_third_version_onboarding_grants() {
    run_db_fixture::<Fixture, _>(
        "cancellation_ends_third_version_onboarding_grants",
        |mut h| {
            let version: Uuid = h.admin.query_one("INSERT INTO control.plan_versions(plan_id,version,price_cents,billing_interval,entitlement_template,lease_block) SELECT plan_id,3,0,'month',$1,1 FROM control.plan_versions WHERE plan_version_id=$2 RETURNING plan_version_id", &[&paid(), &h.config.free_plan_version]).unwrap().get(0);
            assert_eq!(h.admin.execute("INSERT INTO control.entitlement_grants(tenant_id,source,source_ref_id,feature,value,valid_from,priority) SELECT $1,'PLAN',$2,key,value,clock_timestamp(),0 FROM jsonb_each($3)", &[&h.tenant, &version, &paid()]).unwrap(), 2);
            let tenant = h.tenant;
            deliver(&mut h, "legacy_cancel", "canceled", tenant);
            assert!(process(&h, "canceled"));
            assert_eq!(snapshot(&mut h), free(), "legacy cancel");
            let ended: i64 = h.admin.query_one("SELECT count(*) FROM control.entitlement_grants WHERE source_ref_id=$1 AND revoked_at IS NOT NULL AND valid_until<=clock_timestamp()", &[&version]).unwrap().get(0);
            assert_eq!(ended, 2);
        },
    );
}

/// A paid subscription's pre-0305 PLAN pointers survive a late canceled sibling event.
#[test]
fn legacy_paid_grants_survive_late_canceled_sibling() {
    legacy_paid_grants(false);
}

/// Upgrade an already populated 0305 state before exercising the installed 0306 door.
#[test]
fn legacy_paid_grants_survive_0305_upgrade() {
    legacy_paid_grants(true);
}

fn legacy_paid_grants(upgrade: bool) {
    run_db_fixture::<Fixture, _>("legacy_paid_grants", |mut h| {
        if upgrade {
            h.admin
                .batch_execute(include_str!(
                    "../../../migrations/0305_billing_own_subscription.sql"
                ))
                .unwrap();
        }
        let tenant = h.tenant;
        deliver(&mut h, "legacy_old", "canceled", tenant);
        assert!(process(&h, "canceled"));
        let mut paid_sub = fetched_subscription("active", "prod_fixture");
        paid_sub["id"] = json!("sub_paid");
        deliver(&mut h, "legacy_paid", "active", tenant);
        h.admin.execute("UPDATE control.billing_inbox SET object_id='sub_paid',payload=jsonb_set(payload,'{object,id}',to_jsonb('sub_paid'::text)) WHERE event_id='legacy_paid'", &[]).unwrap();
        assert_eq!(process_fetched(&h, paid_sub, None), Ok(true));
        let plan = h.config.plans["prod_fixture"];
        assert_eq!(h.admin.execute("UPDATE control.entitlement_grants SET source_ref_id=$1 WHERE tenant_id=$2 AND source='PLAN' AND revoked_at IS NULL AND source_ref_id=(SELECT subscription_id FROM control.subscriptions WHERE tenant_id=$2 AND provider_subscription_ref='sub_paid')", &[&plan, &tenant]).unwrap(), 2);
        let grants: Value = h.admin.query_one("SELECT jsonb_agg(grant_id ORDER BY grant_id) FROM control.entitlement_grants WHERE tenant_id=$1 AND source_ref_id=$2 AND revoked_at IS NULL", &[&tenant, &plan]).unwrap().get(0);
        if upgrade {
            h.admin
                .batch_execute(include_str!(
                    "../../../migrations/0306_billing_legacy_guard.sql"
                ))
                .unwrap();
        }
        deliver(&mut h, "legacy_late", "canceled", tenant);
        assert!(process(&h, "canceled"));
        let after: Value = h.admin.query_one("SELECT coalesce(jsonb_agg(grant_id ORDER BY grant_id),'[]'::jsonb) FROM control.entitlement_grants WHERE tenant_id=$1 AND source_ref_id=$2 AND revoked_at IS NULL", &[&tenant, &plan]).unwrap().get(0);
        assert_eq!(after, grants, "paid legacy grant identities survive");
        assert_eq!(snapshot(&mut h), paid(), "paid snapshot survives");
    });
}

async fn stage_precommit_effects(
    claim: &mut impl humaux_application::billing_process::BillingClaim,
    event: &humaux_application::billing::VerifiedBillingEvent,
    envelope: &impl humaux_application::billing_process::BillingEventPayload,
    config: &ProcessorConfig,
) {
    use humaux_application::{
        billing::{ExternalCustomerRef, ExternalSubscriptionRef, ProviderSubscription},
        billing_process::{BillingEffects, PaymentFacts},
    };
    use humaux_domain::{
        billing::{PaymentKind, SubscriptionState},
        plan::Currency,
    };
    use time::OffsetDateTime;

    let tenant = envelope.tenant(event).unwrap();
    let reference = envelope.subscription_ref(event).unwrap();
    let period = [1_577_836_800, 4_070_908_800]
        .map(|seconds| OffsetDateTime::from_unix_timestamp(seconds).unwrap());
    let fetched = ProviderSubscription {
        reference: ExternalSubscriptionRef(reference.into()),
        customer: ExternalCustomerRef("cust_fixture".into()),
        product: "prod_fixture".into(),
        status: normalize::status("active").unwrap(),
        current_period_start: period[0],
        current_period_end: period[1],
    };
    let mut staged = claim.begin_effects().await.unwrap();
    let plan = config.plans[&fetched.product];
    let free = config.free_plan_version;
    staged.scope_tenant(tenant).await.unwrap();
    staged
        .lock_subscription(tenant, event, reference)
        .await
        .unwrap();
    assert!(
        staged
            .append_payment(
                tenant,
                event,
                &fetched,
                plan,
                free,
                &PaymentFacts {
                    kind: PaymentKind::Charge,
                    reference: "txn_charge",
                    amount: 1210,
                    currency: Currency::Usd,
                    period,
                    occurred_at: OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
                }
            )
            .await
            .unwrap()
    );
    assert!(
        staged
            .apply_subscription(
                tenant,
                event,
                &fetched,
                plan,
                free,
                SubscriptionState::Active,
            )
            .await
            .unwrap()
    );
    staged.recompute_entitlements(tenant).await.unwrap();
    staged.release().await.unwrap();
}

#[test]
fn processor_precommit_deadline_rolls_back_and_retries() {
    use humaux_application::billing_process::{BillingClaim, BillingInbox};
    use humaux_domain::billing::InboxStatus;
    use tokio::time::{Instant, sleep_until};

    run_db_fixture::<Fixture, _>(
        "processor_precommit_deadline_rolls_back_and_retries",
        |mut h| {
            let event_id = "precommit_deadline";
            let payload = money_payload(&h, event_id, "checkout.completed", "checkout_deadline");
            insert_payload(&mut h, &payload);
            let before = effects(&mut h);
            let result = h.rt.block_on(async {
                let budget = h.config.budget;
                let started = Instant::now();
                let deadline = started + budget.acquire;
                budget.validate().unwrap();
                let inbox = billing_processor_repo::processor_inbox(
                    &h.pool,
                    stored_envelope,
                    budget,
                    deadline,
                );
                let (mut claim, event, envelope) = inbox.claim().await.unwrap().unwrap();
                assert_eq!(event.event_id, event_id);
                stage_precommit_effects(&mut claim, &event, &envelope, &h.config).await;

                // Wait for the injected absolute deadline with the savepoint already released.
                assert!(
                    Instant::now() < deadline,
                    "stage effects before the deadline"
                );
                sleep_until(deadline).await;
                let active_claim =
                    "SELECT EXTRACT(EPOCH FROM (clock_timestamp() - xact_start))::double precision
                    FROM pg_catalog.pg_stat_activity
                    WHERE datname=current_database() AND state='idle in transaction'";
                let transaction_age: f64 = tokio::task::block_in_place(|| {
                    h.admin.query_one(active_claim, &[]).unwrap().get(0)
                });
                assert!(Instant::now() >= deadline);
                assert!(transaction_age < budget.transaction.as_secs_f64());
                println!(
                    "precommit deadline expired with live PG transaction age={transaction_age:.3}s"
                );
                let result = claim.settle(&event, InboxStatus::Processed, None).await;
                assert!(
                    started.elapsed() < budget.transaction,
                    "PG transaction budget must still have headroom"
                );
                result
            });
            let terminal = |admin: &mut Client| -> Value {
                admin
                    .query_one(
                        "SELECT jsonb_build_array(status,error_class,processed_at IS NULL)
                 FROM control.billing_inbox WHERE provider='creem' AND event_id=$1",
                        &[&event_id],
                    )
                    .unwrap()
                    .get(0)
            };
            let inbox = terminal(&mut h.admin);
            let persisted_payments = payments(&mut h);
            println!(
                "precommit settle={result:?} owner inbox={inbox} payments={persisted_payments}"
            );
            assert_eq!(
                result,
                Err(ErrorCode::DependencyUnavailable),
                "expired application deadline must reject commit"
            );
            assert_eq!(inbox, json!(["RECEIVED", null, true]));
            assert_eq!(persisted_payments, json!([]));
            assert_eq!(effects(&mut h), before);

            assert!(process(&h, "active"));
            assert_eq!(terminal(&mut h.admin), json!(["PROCESSED", null, false]));
            assert_eq!(
                payments(&mut h),
                json!([["txn_charge", "CHARGE", 1210, "USD"]])
            );
            assert_eq!(snapshot(&mut h), paid());
        },
    );
}
