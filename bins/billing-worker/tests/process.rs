//! `billing-worker::tests::process` — real PG + fake Creem processor gates (§71.3).
//! Depends-on: crates=[async-trait, axum, humaux-adapters, humaux-application, humaux-domain, humaux-infra-egress, humaux-testkit, postgres, serde_json, time, tokio, uuid];
//!   services=[HTTP(loopback), PostgreSQL(owner) r=[control.subscriptions, control.subscription_events, control.entitlement_grants, control.entitlement_snapshots, control.billing_inbox, control.billing_payments, control.billing_fixture_recompute_hit, control.commit_timeout_crossed, control.handover_fault_hits] w=[control.tenants, control.plans, control.plan_versions, control.billing_inbox, control.entitlement_grants] x=[control.billing_fixture_delay, control.billing_fixture_recompute_fault, control.commit_timeout_barrier, control.reject_handover_snapshot], PostgreSQL(role_maintenance)]; env=[];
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
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State, connect_info::Connected},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    serve::IncomingStream,
};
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
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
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
    deliver_for_admin(&mut h.admin, id, arrival, tenant, reference);
}
fn deliver_for_admin(admin: &mut Client, id: &str, arrival: &str, tenant: Uuid, reference: &str) {
    let payload = json!({"id":id,"eventType":format!("subscription.{arrival}"),"created_at":1000,"object":{"id":reference,"status":arrival,"product":"prod_fixture","metadata":{"tenant_id":tenant},"current_period_start_date":"2020-01-01T00:00:00Z","current_period_end_date":"2099-01-01T00:00:00Z","last_transaction":{"id":"txn_fixture","amount":500,"amount_paid":500,"currency":"USD","period_start":1577836800000_i64,"period_end":4070908800000_i64}}});
    // dep: PostgreSQL(owner) — authenticated ingress with provider payment facts (§71.3).
    let stored = admin.execute("INSERT INTO control.billing_inbox(provider,event_id,event_type,object_id,payload) VALUES ('creem',$1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&id,&payload["eventType"].as_str().unwrap(),&reference,&payload]).unwrap();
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
async fn wait_for_quota(admin: &mut Client, tenant: Uuid, second_fetches: &AtomicUsize) {
    let quota = format!("quota-window:{tenant}:mcp.billable_operations.per_period");
    loop {
        assert_eq!(
            second_fetches.load(Ordering::SeqCst),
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
                        wait_for_quota(&mut h.admin, tenant, &second.fetches).await;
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
    insert_payload_admin(&mut h.admin, payload);
}
fn insert_payload_admin(admin: &mut Client, payload: &Value) {
    assert_eq!(admin.execute("INSERT INTO control.billing_inbox(provider,event_id,event_type,object_id,payload) VALUES ('creem',$1,$2,$3,$4)", &[&payload["id"].as_str().unwrap(),&payload["eventType"].as_str().unwrap(),&payload["object"]["id"].as_str().unwrap(),payload]).unwrap(), 1);
}
fn payments(h: &mut Handle) -> Value {
    h.admin.query_one("SELECT coalesce(jsonb_agg(jsonb_build_array(provider_txn_ref,kind,amount_cents,currency) ORDER BY kind,provider_txn_ref),'[]'::jsonb) FROM control.billing_payments", &[]).unwrap().get(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoverScenario {
    Standard,
    Recovered,
    LostResponse,
    DisconnectedResponse,
    Unknown,
    ConfirmReadbackTimeout,
    InflightPost,
    TerminalReplay,
    BeforeCancel,
    CancelNonterminal,
    CancelError(StatusCode),
}

struct HandoverProvider {
    subscriptions: BTreeMap<String, Value>,
    requests: Vec<(&'static str, String)>,
    scenario: HandoverScenario,
    cancel_failed_at: Option<Instant>,
    final_b: Option<Value>,
    order: Option<Arc<HandoverOrder>>,
}

#[derive(Default)]
struct HandoverOrder {
    first_arrived: Notify,
    release_first: Notify,
    second_fetches: AtomicUsize,
}

#[derive(Clone)]
struct HandoverSocket(Arc<std::net::TcpStream>);

impl Connected<IncomingStream<'_, tokio::net::TcpListener>> for HandoverSocket {
    fn connect_info(stream: IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        #[cfg(unix)]
        let socket = {
            use std::os::fd::AsFd;
            stream.io().as_fd().try_clone_to_owned().unwrap()
        };
        #[cfg(windows)]
        let socket = {
            use std::os::windows::io::AsSocket;
            stream.io().as_socket().try_clone_to_owned().unwrap()
        };
        Self(Arc::new(socket.into()))
    }
}

async fn handover_get(
    State(provider): State<Arc<Mutex<HandoverProvider>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    if !fake_creem::authenticated(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let reference = query
        .get("subscription_id")
        .filter(|_| query.len() == 1)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let (object, hold, hang_readback) = {
        let mut provider = provider.lock().unwrap();
        let first = provider.requests.is_empty();
        let terminal_a = provider.subscriptions[HANDOVER_A]["status"] == "canceled";
        let method = if matches!(
            provider.scenario,
            HandoverScenario::DisconnectedResponse
                | HandoverScenario::InflightPost
                | HandoverScenario::TerminalReplay
        ) && reference == HANDOVER_A
            && terminal_a
        {
            "GET canceled"
        } else if matches!(
            provider.scenario,
            HandoverScenario::CancelNonterminal | HandoverScenario::CancelError(_)
        ) && reference == HANDOVER_A
            && provider.subscriptions[HANDOVER_A]["status"] == "past_due"
        {
            "GET past_due"
        } else {
            "GET"
        };
        provider.requests.push((method, reference.clone()));
        if reference == HANDOVER_B
            && terminal_a
            && let Some(changed) = provider.final_b.take()
        {
            return Ok(Json(changed));
        }
        let order = provider.order.clone();
        if reference == "sub_b"
            && let Some(order) = &order
        {
            order.second_fetches.fetch_add(1, Ordering::SeqCst);
        }
        let object = provider
            .subscriptions
            .get(reference)
            .cloned()
            .ok_or(StatusCode::NOT_FOUND)?;
        let hold = match provider.scenario {
            HandoverScenario::BeforeCancel if reference == HANDOVER_A => provider.order.take(),
            HandoverScenario::TerminalReplay if reference == HANDOVER_B && terminal_a => {
                provider.order.take()
            }
            HandoverScenario::InflightPost
            | HandoverScenario::TerminalReplay
            | HandoverScenario::BeforeCancel => None,
            _ => order.filter(|_| first && reference == HANDOVER_B),
        };
        (
            object,
            hold,
            reference == HANDOVER_A && provider.cancel_failed_at.is_some(),
        )
    };
    if hang_readback {
        return std::future::pending().await;
    }
    if let Some(order) = hold {
        order.first_arrived.notify_one();
        order.release_first.notified().await;
    }
    Ok(Json(object))
}

async fn handover_cancel(
    State(provider): State<Arc<Mutex<HandoverProvider>>>,
    connection: Option<Extension<ConnectInfo<HandoverSocket>>>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
    if !fake_creem::authenticated(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (scenario, canceled, hold) = {
        let mut provider = provider.lock().unwrap();
        provider.requests.push(("POST", reference.clone()));
        if serde_json::from_slice::<Value>(&body).ok() != Some(json!({"mode":"immediate"})) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let scenario = provider.scenario;
        let subscription = provider
            .subscriptions
            .get_mut(&reference)
            .ok_or(StatusCode::NOT_FOUND)?;
        if !matches!(subscription["status"].as_str(), Some("past_due" | "unpaid")) {
            return Err(StatusCode::CONFLICT);
        }
        if scenario == HandoverScenario::CancelNonterminal {
            let observed = subscription.clone();
            provider.requests.push(("RETURN 200 past_due", reference));
            return Ok(Json(observed));
        }
        if let HandoverScenario::CancelError(status) = scenario {
            provider.requests.push(("RETURN fixed error", reference));
            return Err(status);
        }
        if scenario == HandoverScenario::Unknown {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if scenario == HandoverScenario::ConfirmReadbackTimeout {
            provider.cancel_failed_at = Some(Instant::now());
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if scenario != HandoverScenario::InflightPost {
            subscription["status"] = json!("canceled");
        }
        let mut canceled = subscription.clone();
        let hold = if scenario == HandoverScenario::InflightPost {
            canceled["status"] = json!("canceled");
            Some(provider.order.take().expect("first cancellation POST"))
        } else {
            None
        };
        if scenario == HandoverScenario::DisconnectedResponse {
            let Some(Extension(ConnectInfo(HandoverSocket(socket)))) = connection else {
                panic!("disconnect scenario requires the accepted socket");
            };
            // Shut down the POST socket before Axum can write response headers.
            socket.shutdown(std::net::Shutdown::Both).unwrap();
            provider.requests.push(("SHUTDOWN", reference.clone()));
        }
        (scenario, canceled, hold)
    };
    if scenario == HandoverScenario::LostResponse {
        // The cancellation takes effect before the caller's provider deadline elapses without a reply.
        return std::future::pending().await;
    }
    if let Some(order) = hold {
        order.first_arrived.notify_one();
        order.release_first.notified().await;
        let mut provider = provider.lock().unwrap();
        provider
            .subscriptions
            .insert(reference.clone(), canceled.clone());
        provider.requests.push(("RETURN canceled", reference));
    }
    Ok(Json(canceled))
}

const HANDOVER_A: &str = "sub_fixture";
const HANDOVER_B: &str = "sub_successor";
const HANDOVER_EVENT: &str = "evt_successor_paid";

struct HandoverReadback {
    subscriptions: Value,
    events: Value,
    live_grants: Value,
    predecessor_grant_ids: Value,
    inbox: Value,
    snapshot: Value,
    charges: Value,
}

fn handover_readback(h: &mut Handle) -> HandoverReadback {
    let row = h.admin.query_one(
        "SELECT
          (SELECT jsonb_agg(jsonb_build_array(provider_subscription_ref,state,plan_version_id)
                           ORDER BY provider_subscription_ref)
             FROM control.subscriptions WHERE tenant_id=$1 AND provider='creem'),
          (SELECT COALESCE(jsonb_agg(jsonb_build_array(s.provider_subscription_ref,e.from_state,
                    e.to_state,e.source_provider,e.source_event_id) ORDER BY s.provider_subscription_ref),'[]')
             FROM control.subscription_events e JOIN control.subscriptions s USING (subscription_id)
            WHERE e.tenant_id=$1 AND (e.source_event_id IS NULL OR e.source_event_id=$2)),
          (SELECT COALESCE(jsonb_agg(jsonb_build_array(s.provider_subscription_ref,g.feature,g.value)
                           ORDER BY s.provider_subscription_ref,g.feature),'[]')
             FROM control.entitlement_grants g JOIN control.subscriptions s
               ON s.subscription_id=g.source_ref_id AND s.tenant_id=g.tenant_id
            WHERE g.tenant_id=$1 AND g.source='PLAN' AND g.revoked_at IS NULL
              AND g.valid_from<=clock_timestamp() AND (g.valid_until IS NULL OR g.valid_until>clock_timestamp())),
          (SELECT jsonb_agg(g.grant_id ORDER BY g.grant_id)
             FROM control.entitlement_grants g JOIN control.subscriptions s
               ON s.subscription_id=g.source_ref_id AND s.tenant_id=g.tenant_id
            WHERE g.tenant_id=$1 AND g.source='PLAN' AND s.provider_subscription_ref=$3),
          (SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox
            WHERE provider='creem' AND event_id=$2)",
        &[&h.tenant, &HANDOVER_EVENT, &HANDOVER_A],
    ).unwrap();
    HandoverReadback {
        subscriptions: row.get(0),
        events: row.get(1),
        live_grants: row.get(2),
        predecessor_grant_ids: row.get(3),
        inbox: row.get::<_, Option<Value>>(4).unwrap_or(Value::Null),
        snapshot: snapshot(h),
        charges: payments(h),
    }
}

fn check_handover(h: Handle, gate: &str, a_status: &str, a_state: &str) {
    check_handover_scenario(h, gate, a_status, a_state, HandoverScenario::Standard);
}

fn seed_handover(h: &mut Handle, gate: &str, a_status: &str) -> (Value, Value) {
    let tenant = h.tenant;
    let a_plan = h.config.plans["prod_fixture"];
    let b_paid = json!({"feature.byok":true});
    let b_plan: Uuid = h.admin.query_one(
        "INSERT INTO control.plan_versions(plan_id,version,price_cents,billing_interval,entitlement_template,lease_block)
         SELECT plan_id,3,1000,'month',$1,1 FROM control.plan_versions WHERE plan_version_id=$2
         RETURNING plan_version_id",
        &[&b_paid, &a_plan],
    ).unwrap().get(0);
    h.config.plans.insert("prod_successor".into(), b_plan);
    let start = (time::OffsetDateTime::now_utc() - time::Duration::days(1))
        .date()
        .with_hms(0, 0, 0)
        .unwrap()
        .assume_utc();
    let end = start + time::Duration::days(30);
    let fetched = |reference, product, status| {
        let mut object = fetched_subscription(status, product);
        object["id"] = json!(reference);
        object["current_period_start_date"] = json!(format!("{}T00:00:00Z", start.date()));
        object["current_period_end_date"] = json!(format!("{}T00:00:00Z", end.date()));
        object
    };
    let a = fetched(HANDOVER_A, "prod_fixture", a_status);
    let b = fetched(HANDOVER_B, "prod_successor", "active");
    deliver(h, "evt_predecessor_active", "active", tenant);
    assert_eq!(
        process_fetched(h, fetched(HANDOVER_A, "prod_fixture", "active"), None),
        Ok(true),
    );
    assert_eq!(snapshot(h), paid(), "{gate}: predecessor paid seed");
    if a_status != "active" {
        deliver(h, "evt_predecessor_update", a_status, tenant);
        assert_eq!(process_fetched(h, a.clone(), None), Ok(true));
    }
    (a, b)
}

fn deliver_successor(h: &mut Handle, event: &str, txn: &str, b: &Value) {
    let payload = successor_payload(h, event, txn, b);
    insert_payload(h, &payload);
}

fn successor_payload(h: &Handle, event: &str, txn: &str, b: &Value) -> Value {
    let reference = b["id"].as_str().unwrap();
    let milliseconds = |field: &str| {
        time::OffsetDateTime::parse(
            b[field].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .unix_timestamp()
            * 1000
    };
    let mut payload = money_payload(h, event, "subscription.paid", reference);
    payload["created_at"] = json!(time::OffsetDateTime::now_utc().unix_timestamp() * 1000);
    let transaction = &mut payload["object"]["last_transaction"];
    transaction["id"] = json!(txn);
    transaction["subscription"] = json!(reference);
    transaction["period_start"] = json!(milliseconds("current_period_start_date"));
    transaction["period_end"] = json!(milliseconds("current_period_end_date"));
    payload
}

fn handover_server(
    h: &Handle,
    remote: Arc<Mutex<HandoverProvider>>,
) -> (CreemClient, tokio::task::JoinHandle<()>) {
    let disconnect = remote.lock().unwrap().scenario == HandoverScenario::DisconnectedResponse;
    let router = Router::new()
        .route("/v1/subscriptions", get(handover_get))
        .route(
            "/v1/subscriptions/{reference}/cancel",
            post(handover_cancel),
        )
        .with_state(remote);
    let (base, server) = h.rt.block_on(async {
        if !disconnect {
            return fake_creem::serve(router).await;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<HandoverSocket>(),
            )
            .await
            .unwrap();
        });
        (base, server)
    });
    let provider = CreemClient::new(
        &base,
        &BillingMode::parse(Some("fake"), None).unwrap(),
        Arc::new(CreemEgress::new(
            TenantId(h.tenant),
            ProcessorId(Uuid::new_v4()),
            HttpEgressConfig::default(),
            Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
            Arc::new(fixture_credential::FixtureCredential(fake_creem::TEST_KEY)),
        )),
    )
    .unwrap();
    (provider, server)
}

fn check_handover_scenario(
    mut h: Handle,
    gate: &str,
    a_status: &str,
    a_state: &str,
    scenario: HandoverScenario,
) {
    let (a, b) = seed_handover(&mut h, gate, a_status);
    let a_plan = h.config.plans["prod_fixture"];
    let b_plan = h.config.plans["prod_successor"];
    let b_paid = json!({"feature.byok":true});
    let before = handover_readback(&mut h);
    assert_eq!(before.subscriptions, json!([[HANDOVER_A, a_state, a_plan]]));
    assert_eq!(
        before.snapshot,
        if a_status == "past_due" {
            free()
        } else {
            paid()
        }
    );
    assert!(
        before
            .live_grants
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
    assert_eq!(before.charges, json!([]));
    let before_effects = effects(&mut h);
    let readback_timeout = scenario == HandoverScenario::ConfirmReadbackTimeout;
    let before_ledger = readback_timeout.then(|| handover_ledger(&mut h));

    deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);

    let remote_status = if scenario == HandoverScenario::Recovered {
        "active"
    } else {
        a_status
    };
    let mut remote_a = a;
    remote_a["status"] = json!(remote_status);
    if scenario == HandoverScenario::LostResponse || readback_timeout {
        h.config.budget.provider = Duration::from_secs(2);
    }
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), remote_a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario,
        cancel_failed_at: None,
        final_b: None,
        order: None,
    }));
    let (provider, server) = handover_server(&h, remote.clone());
    let Some(first) = run_handover_attempt(
        &mut h,
        gate,
        scenario,
        (&before, &before_effects, before_ledger),
        &provider,
        &remote,
        &server,
    ) else {
        return;
    };

    // Force a new claim of the exact event to exercise durable effects dedupe beyond inbox uniqueness.
    assert_eq!(h.admin.execute(
        "UPDATE control.billing_inbox SET status='RECEIVED',processed_at=NULL,error_class=NULL
          WHERE provider='creem' AND event_id=$1",
        &[&HANDOVER_EVENT],
    ).unwrap(), 1);
    let replay = h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    let replayed = handover_readback(&mut h);
    let replay_effects = effects(&mut h);
    server.abort();
    let provider_replay = remote.lock().unwrap();
    let replay_requests = &provider_replay.requests[first.requests.len()..];

    let (expected_inbox, expected_charges) = assert_handover_outcome(
        gate,
        scenario,
        [a_state, a_status, remote_status],
        [a_plan, b_plan],
        b_paid,
        (before, before_effects),
        &first,
    );
    assert_eq!(replay, Ok(true), "{gate}: reclaimed successor event");
    assert_eq!(replayed.inbox, expected_inbox, "{gate}: replay settlement");
    assert_eq!(
        replay_effects, first.effects,
        "{gate}: replay must preserve persisted rows"
    );
    assert_eq!(
        replayed.charges, expected_charges,
        "{gate}: replay must preserve charges"
    );
    assert!(
        replay_requests.iter().all(|(method, reference)| {
            *method == "GET"
                && (reference == HANDOVER_B
                    || scenario == HandoverScenario::Recovered && reference == HANDOVER_A)
        }),
        "{gate}: replay must never POST (and successful replay skips A), got {replay_requests:?}",
    );
}

struct HandoverAttempt {
    result: Result<bool, ErrorCode>,
    readback: HandoverReadback,
    effects: Value,
    requests: Vec<(&'static str, String)>,
    remote_a_state: Value,
}

fn run_handover_attempt(
    h: &mut Handle,
    gate: &str,
    scenario: HandoverScenario,
    (before, before_effects, before_ledger): (&HandoverReadback, &Value, Option<Value>),
    provider: &CreemClient,
    remote: &Mutex<HandoverProvider>,
    server: &tokio::task::JoinHandle<()>,
) -> Option<HandoverAttempt> {
    let readback_timeout = scenario == HandoverScenario::ConfirmReadbackTimeout;
    let watchdog = Duration::from_secs(8);
    let started_at = Instant::now();
    let result = if readback_timeout {
        h.rt.block_on(async {
            tokio::time::timeout(watchdog, process_one(&h.pool, provider, &h.config))
                .await
                .expect("confirmation GET must time out at the provider cap")
        })
    } else {
        h.rt.block_on(process_one(&h.pool, provider, &h.config))
    };
    let returned_at = Instant::now();
    let first = handover_readback(h);
    let first_effects = effects(h);
    let requests = remote.lock().unwrap().requests.clone();
    let remote_a_state = remote.lock().unwrap().subscriptions[HANDOVER_A]["status"].clone();

    if scenario == HandoverScenario::Unknown || readback_timeout {
        server.abort();
    }
    if let Some(before_ledger) = before_ledger {
        let failed_at = remote.lock().unwrap().cancel_failed_at.unwrap();
        let elapsed_after_post = returned_at.duration_since(failed_at);
        assert!(
            elapsed_after_post >= h.config.budget.provider
                && returned_at.duration_since(started_at) < watchdog,
            "{gate}: processor must hit the readback cap before the attempt watchdog, waited {elapsed_after_post:?} after POST 503"
        );
        let inbox: Value = h.admin.query_one(
            "SELECT jsonb_build_array(status,error_class,processed_at) FROM control.billing_inbox
             WHERE provider='creem' AND event_id=$1",
            &[&HANDOVER_EVENT],
        ).unwrap().get(0);
        let ledger = handover_ledger(h);
        assert_eq!(
            (result, inbox, &first_effects == before_effects, &ledger),
            (
                Err(ErrorCode::DependencyUnavailable),
                json!(["RECEIVED", null, null]),
                true,
                &before_ledger
            ),
            "{gate}: retryable, no settlement, no changes to subscriptions/events/grants/snapshot or ledger; HTTP {requests:?}"
        );
    }

    if scenario == HandoverScenario::Unknown || readback_timeout {
        assert_eq!(
            result,
            Err(ErrorCode::DependencyUnavailable),
            "{gate}: retryable"
        );
        assert_eq!(
            first.inbox,
            json!(["RECEIVED", null]),
            "{gate}: no settlement"
        );
        assert_eq!(&first_effects, before_effects, "{gate}: zero local effects");
        assert_eq!(first.charges, before.charges, "{gate}: no ledger change");
        assert_eq!(remote_a_state, json!("past_due"), "{gate}: A unconfirmed");
        assert_eq!(
            requests,
            [
                ("GET", HANDOVER_B.into()),
                ("GET", HANDOVER_A.into()),
                ("POST", HANDOVER_A.into()),
                ("GET", HANDOVER_A.into()),
            ],
            "{gate}: one POST and one readback before retry"
        );
        return None;
    }

    if scenario == HandoverScenario::DisconnectedResponse {
        assert_eq!(
            result,
            Ok(true),
            "{gate}: require terminal readback after shutdown before local admission; trace {requests:?}"
        );
    }

    Some(HandoverAttempt {
        result,
        readback: first,
        effects: first_effects,
        requests,
        remote_a_state,
    })
}

fn assert_handover_outcome(
    gate: &str,
    scenario: HandoverScenario,
    [a_state, a_status, remote_status]: [&str; 3],
    [a_plan, b_plan]: [Uuid; 2],
    b_paid: Value,
    (before, before_effects): (HandoverReadback, Value),
    first: &HandoverAttempt,
) -> (Value, Value) {
    let mut expected_requests = vec![("GET", HANDOVER_B)];
    let (
        expected_inbox,
        expected_subscriptions,
        expected_events,
        expected_grants,
        expected_snapshot,
        expected_charges,
    ) = if remote_status == "active" {
        if scenario == HandoverScenario::Recovered {
            expected_requests.push(("GET", HANDOVER_A));
        }
        (
            json!(["FAILED", "CONFLICT"]),
            before.subscriptions,
            before.events,
            before.live_grants,
            before.snapshot,
            before.charges,
        )
    } else {
        expected_requests.push(("GET", HANDOVER_A));
        if a_status == "past_due" {
            expected_requests.push(("POST", HANDOVER_A));
        }
        if scenario == HandoverScenario::LostResponse {
            expected_requests.push(("GET", HANDOVER_A));
        }
        if scenario == HandoverScenario::DisconnectedResponse {
            expected_requests.extend([("SHUTDOWN", HANDOVER_A), ("GET canceled", HANDOVER_A)]);
        }
        expected_requests.push(("GET", HANDOVER_B));
        (
            json!(["PROCESSED", null]),
            json!([
                [HANDOVER_A, "CANCELED", a_plan],
                [HANDOVER_B, "ACTIVE", b_plan]
            ]),
            json!([
                [HANDOVER_A, a_state, "CANCELED", null, null],
                [HANDOVER_B, null, "ACTIVE", "creem", HANDOVER_EVENT]
            ]),
            json!([[HANDOVER_B, "feature.byok", true]]),
            b_paid,
            json!([["txn_successor", "CHARGE", 1210, "USD"]]),
        )
    };
    assert_eq!(first.result, Ok(true), "{gate}: claimed successor event");
    assert_eq!(
        json!([
            first.readback.inbox,
            first.readback.subscriptions,
            first.readback.events,
            first.readback.live_grants,
            first.readback.snapshot,
            first.readback.charges,
            first.requests,
            first.remote_a_state
        ]),
        json!([
            expected_inbox,
            expected_subscriptions,
            expected_events,
            expected_grants,
            expected_snapshot,
            expected_charges,
            expected_requests,
            if a_status == "past_due" && remote_status == "past_due" {
                "canceled"
            } else {
                remote_status
            }
        ]),
        "{gate}: inbox, subscriptions, event sources, live PLAN grants, snapshot, charges, HTTP, remote A",
    );
    assert_eq!(
        first.readback.predecessor_grant_ids, before.predecessor_grant_ids,
        "{gate}: A grant history"
    );
    if remote_status == "active" {
        assert_eq!(
            first.effects, before_effects,
            "{gate}: decline leaves all effects unchanged"
        );
    }
    (expected_inbox, expected_charges)
}

#[test]
fn m04_c2b_handover_past_due() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_handover_past_due), |h| {
        check_handover(h, "G-M04-21b", "past_due", "PAST_DUE");
    });
}

#[test]
fn m04_c2b_handover_scheduled_cancel() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_handover_scheduled_cancel), |h| {
        check_handover(h, "G-M04-28", "scheduled_cancel", "CANCEL_AT_PERIOD_END");
    });
}

#[test]
fn m04_c2b_handover_active_conflict() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_handover_active_conflict), |h| {
        check_handover(h, "G-M04-29", "active", "ACTIVE");
    });
}

#[test]
fn m04_c2b_confirmation_recovered_a() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_confirmation_recovered_a), |h| {
        check_handover_scenario(
            h,
            "recovered-A",
            "past_due",
            "PAST_DUE",
            HandoverScenario::Recovered,
        );
    });
}

#[test]
fn m04_c2b_confirmation_lost_response() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_confirmation_lost_response), |h| {
        check_handover_scenario(
            h,
            "lost response",
            "past_due",
            "PAST_DUE",
            HandoverScenario::LostResponse,
        );
    });
}

#[test]
fn m04_c2b_confirmation_disconnect() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_confirmation_disconnect), |h| {
        check_handover_scenario(
            h,
            "cancel response disconnected",
            "past_due",
            "PAST_DUE",
            HandoverScenario::DisconnectedResponse,
        );
    });
}

#[test]
fn m04_c2b_confirmation_unknown_cancel() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_confirmation_unknown_cancel), |h| {
        check_handover_scenario(
            h,
            "unknown cancel",
            "past_due",
            "PAST_DUE",
            HandoverScenario::Unknown,
        );
    });
}

#[test]
fn m04_c2b_confirmation_readback_timeout() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_confirmation_readback_timeout), |h| {
        check_handover_scenario(
            h,
            "confirmation GET A timeout",
            "past_due",
            "PAST_DUE",
            HandoverScenario::ConfirmReadbackTimeout,
        );
    });
}

fn assert_past_due_handover(h: &mut Handle, before: &HandoverReadback) {
    let a_plan = h.config.plans["prod_fixture"];
    let b_plan = h.config.plans["prod_successor"];
    let after = handover_readback(h);
    assert_eq!(after.inbox, json!(["PROCESSED", null]));
    assert_eq!(
        after.subscriptions,
        json!([
            [HANDOVER_A, "CANCELED", a_plan],
            [HANDOVER_B, "ACTIVE", b_plan]
        ])
    );
    assert_eq!(
        after.events,
        json!([
            [HANDOVER_A, "PAST_DUE", "CANCELED", null, null],
            [HANDOVER_B, null, "ACTIVE", "creem", HANDOVER_EVENT]
        ])
    );
    assert_eq!(
        after.live_grants,
        json!([[HANDOVER_B, "feature.byok", true]])
    );
    assert_eq!(after.predecessor_grant_ids, before.predecessor_grant_ids);
    assert_eq!(after.snapshot, json!({"feature.byok":true}));
    assert_eq!(
        after.charges,
        json!([["txn_successor", "CHARGE", 1210, "USD"]])
    );
}

#[test]
fn m04_c2b_cancel_rate_limited_stays_received() {
    let gate = stringify!(m04_c2b_cancel_rate_limited_stays_received);
    run_db_fixture::<Fixture, _>(gate, |h| {
        check_handover_cancel_reply(
            h,
            gate,
            HandoverScenario::CancelError(StatusCode::TOO_MANY_REQUESTS),
            None,
        );
    });
}

#[test]
fn m04_c2b_cancel_permanent_failure_is_not_reclaimed() {
    let gate = stringify!(m04_c2b_cancel_permanent_failure_is_not_reclaimed);
    run_db_fixture::<Fixture, _>(gate, |h| {
        check_handover_cancel_reply(
            h,
            gate,
            HandoverScenario::CancelError(StatusCode::BAD_REQUEST),
            Some("PROVIDER_PERMANENT"),
        );
    });
}

#[test]
fn m04_c2b_cancel_nonterminal_success_stays_received() {
    let gate = stringify!(m04_c2b_cancel_nonterminal_success_stays_received);
    run_db_fixture::<Fixture, _>(gate, |h| {
        check_handover_cancel_reply(h, gate, HandoverScenario::CancelNonterminal, None);
    });
}

#[test]
fn m04_c2b_cancel_unauthorized_is_not_reclaimed() {
    let gate = stringify!(m04_c2b_cancel_unauthorized_is_not_reclaimed);
    run_db_fixture::<Fixture, _>(gate, |h| {
        check_handover_cancel_reply(
            h,
            gate,
            HandoverScenario::CancelError(StatusCode::UNAUTHORIZED),
            Some("UNAUTHORIZED"),
        );
    });
}

fn check_handover_cancel_reply(
    mut h: Handle,
    gate: &str,
    scenario: HandoverScenario,
    failure_class: Option<&str>,
) {
    let (a, b) = seed_handover(&mut h, gate, "past_due");
    deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
    let owner_inbox = |h: &mut Handle| -> Value {
        h.admin
            .query_one(
                "SELECT to_jsonb(i) FROM control.billing_inbox i
                 WHERE provider='creem' AND event_id=$1",
                &[&HANDOVER_EVENT],
            )
            .unwrap()
            .get(0)
    };
    let baseline = owner_inbox(&mut h);
    assert_eq!(baseline["status"], "RECEIVED");
    assert!(baseline["error_class"].is_null());
    assert!(baseline["processed_at"].is_null());
    let before_effects = effects(&mut h);
    let before_ledger = handover_ledger(&mut h);
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario,
        cancel_failed_at: None,
        final_b: None,
        order: None,
    }));
    let (provider, server) = handover_server(&h, remote.clone());
    let poll = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    let result = poll(&h);
    let requests = [
        ("GET", HANDOVER_B.into()),
        ("GET past_due", HANDOVER_A.into()),
        ("POST", HANDOVER_A.into()),
        (
            if scenario == HandoverScenario::CancelNonterminal {
                "RETURN 200 past_due"
            } else {
                "RETURN fixed error"
            },
            HANDOVER_A.into(),
        ),
        ("GET past_due", HANDOVER_A.into()),
    ];
    assert_eq!(
        remote.lock().unwrap().requests,
        requests,
        "{gate}: HTTP path"
    );
    let observed = owner_inbox(&mut h);
    assert_eq!(
        effects(&mut h),
        before_effects,
        "{gate}: zero local effects"
    );
    assert_eq!(
        handover_ledger(&mut h),
        before_ledger,
        "{gate}: zero ledger effects"
    );
    if let Some(failure_class) = failure_class {
        assert_eq!(result, Ok(true), "{gate}: must settle a terminal failure");
        assert_eq!(observed["status"], "FAILED");
        assert_eq!(observed["error_class"], failure_class);
        assert!(!observed["processed_at"].is_null());
        assert_eq!(
            poll(&h),
            Ok(false),
            "{gate}: failed event cannot be reclaimed"
        );
        assert_eq!(owner_inbox(&mut h), observed);
        assert_eq!(effects(&mut h), before_effects);
        assert_eq!(handover_ledger(&mut h), before_ledger);
        assert_eq!(remote.lock().unwrap().requests, requests);
    } else {
        assert_eq!(
            result,
            Err(ErrorCode::DependencyUnavailable),
            "{gate}: unresolved cancellation is retryable"
        );
        assert_eq!(observed, baseline, "{gate}: preserve the full RECEIVED row");
    }
    server.abort();
}

#[test]
fn m04_c2b_commit_timeout_applied() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_commit_timeout_applied), |h| {
        check_handover_commit_timeout(h, true, false);
    });
}

#[test]
fn m04_c2b_commit_timeout_not_applied() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_commit_timeout_not_applied), |h| {
        check_handover_commit_timeout(h, false, true);
    });
}

fn check_handover_commit_timeout(mut h: Handle, applied: bool, reject_commit: bool) {
    let (mut a, mut b) = seed_handover(&mut h, "outer COMMIT timeout", "past_due");
    a["customer"] = json!("cust_commit_timeout");
    b["customer"] = a["customer"].clone();
    deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
    let inbox = |h: &mut Handle| -> Value {
        h.admin
            .query_one(
                "SELECT to_jsonb(i) FROM control.billing_inbox i
                 WHERE provider='creem' AND event_id=$1",
                &[&HANDOVER_EVENT],
            )
            .unwrap()
            .get(0)
    };
    let baseline_inbox = inbox(&mut h);
    assert_eq!(baseline_inbox["status"], "RECEIVED");
    assert_eq!(baseline_inbox["processed_at"], Value::Null);
    assert_eq!(baseline_inbox["error_class"], Value::Null);
    let baseline = handover_readback(&mut h);
    let baseline_effects = effects(&mut h);
    let baseline_ledger = handover_ledger(&mut h);
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario: HandoverScenario::TerminalReplay,
        cancel_failed_at: None,
        final_b: None,
        order: None,
    }));
    let (provider, server) = handover_server(&h, remote.clone());
    let observer = install_handover_commit_barrier(&mut h, reject_commit);
    let outcome = expire_handover_commit(&h, &provider, observer);
    h.admin
        .batch_execute("DROP TRIGGER commit_timeout_barrier ON control.billing_inbox")
        .unwrap();

    let mut requests = vec![
        ("GET", HANDOVER_B.into()),
        ("GET", HANDOVER_A.into()),
        ("POST", HANDOVER_A.into()),
        ("GET", HANDOVER_B.into()),
    ];
    {
        let remote = remote.lock().unwrap();
        assert_eq!(remote.requests, requests);
        assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "canceled");
    }
    let poll = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    if applied {
        assert_eq!(
            inbox(&mut h)["status"],
            "PROCESSED",
            "timed-out COMMIT must settle B"
        );
        assert_eq!(outcome, "committed");
    } else {
        assert_eq!(
            inbox(&mut h),
            baseline_inbox,
            "rejected COMMIT must preserve original RECEIVED row"
        );
        assert_eq!(effects(&mut h), baseline_effects);
        assert_eq!(handover_ledger(&mut h), baseline_ledger);
        assert_eq!(outcome, "aborted");
        assert_eq!(poll(&h), Ok(true));
        requests.extend([
            ("GET", HANDOVER_B.into()),
            ("GET canceled", HANDOVER_A.into()),
            ("GET", HANDOVER_B.into()),
        ]);
    }
    assert_eq!(remote.lock().unwrap().requests, requests);
    assert_past_due_handover(&mut h, &baseline);
    let settled = inbox(&mut h);
    assert!(!settled["processed_at"].is_null());
    let settled_effects = effects(&mut h);
    let settled_ledger = handover_ledger(&mut h);
    assert_eq!(poll(&h), Ok(false));
    assert_eq!(inbox(&mut h), settled);
    assert_eq!(effects(&mut h), settled_effects);
    assert_eq!(handover_ledger(&mut h), settled_ledger);
    assert_eq!(remote.lock().unwrap().requests, requests);
    server.abort();
}

fn install_handover_commit_barrier(h: &mut Handle, reject_commit: bool) -> Client {
    h.admin
        .batch_execute(&format!(
            "CREATE SEQUENCE control.commit_timeout_crossed;
             CREATE FUNCTION control.commit_timeout_barrier() RETURNS trigger
             LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
             BEGIN
                 PERFORM pg_advisory_xact_lock(752,75);
                 PERFORM nextval('control.commit_timeout_crossed');
                 IF {reject_commit} THEN
                     RAISE EXCEPTION 'synthetic outer COMMIT rejection';
                 END IF;
                 RETURN NULL;
             END;
             $fn$;
             CREATE CONSTRAINT TRIGGER commit_timeout_barrier
             AFTER UPDATE ON control.billing_inbox DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW
             WHEN (NEW.provider='creem' AND NEW.event_id='{HANDOVER_EVENT}'
                   AND NEW.status='PROCESSED')
             EXECUTE FUNCTION control.commit_timeout_barrier()"
        ))
        .unwrap();

    // dep: PostgreSQL(owner) — independent observer of the disposable COMMIT fixture.
    let mut observer = Client::connect(&h._db.dsn(), NoTls).unwrap();
    observer
        .batch_execute("SELECT pg_advisory_lock(752,75)")
        .unwrap();
    observer
}

fn waiting_handover_commit(observer: &mut Client) -> Option<(i32, String)> {
    observer
        .query_opt(
            "SELECT a.pid,a.backend_xid::text FROM pg_stat_activity a
             JOIN pg_locks l USING (pid)
             WHERE a.datname=current_database() AND a.state='active'
               AND upper(rtrim(a.query,'; '))='COMMIT'
               AND a.wait_event_type='Lock' AND a.wait_event='advisory'
               AND l.locktype='advisory' AND l.classid=752 AND l.objid=75
               AND l.objsubid=2 AND NOT l.granted
               AND pg_backend_pid()=ANY(pg_blocking_pids(a.pid))",
            &[],
        )
        .unwrap()
        .map(|row| (row.get::<_, i32>(0), row.get::<_, String>(1)))
}

fn observe_handover_commit(
    mut observer: Client,
    waiting: tokio::sync::oneshot::Sender<()>,
    expired: tokio::sync::oneshot::Receiver<()>,
) -> String {
    let limit = Instant::now() + Duration::from_secs(10);
    let pending = loop {
        if let Some(pending) = waiting_handover_commit(&mut observer) {
            break pending;
        }
        assert!(
            Instant::now() < limit,
            "outer COMMIT must reach the event barrier"
        );
    };
    waiting.send(()).unwrap();
    expired.blocking_recv().unwrap();
    assert_eq!(
        waiting_handover_commit(&mut observer),
        Some(pending.clone()),
        "same outer COMMIT must still await release after processor timeout"
    );
    observer
        .batch_execute("SELECT pg_advisory_unlock(752,75)")
        .unwrap();
    let mut ended = observer.transaction().unwrap();
    ended
        .batch_execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='6s'")
        .unwrap();
    ended
        .query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&format!("billing-event:creem:{HANDOVER_EVENT}")],
        )
        .expect("the original transaction must release its event lock");
    let row = ended
        .query_one(
            "SELECT pg_xact_status($1::text::xid8),
                    (SELECT is_called FROM control.commit_timeout_crossed)",
            &[&pending.1],
        )
        .unwrap();
    assert!(
        row.get::<_, bool>(1),
        "COMMIT must cross the released barrier"
    );
    let outcome: String = row.get(0);
    ended.rollback().unwrap();
    use std::io::Write as _;
    writeln!(
        std::io::stderr().lock(),
        "outer COMMIT event={HANDOVER_EVENT} pid={} xid={} pending before and after DependencyUnavailable; status={outcome}",
        pending.0, pending.1
    )
    .unwrap();
    outcome
}

fn expire_handover_commit(h: &Handle, provider: &CreemClient, observer: Client) -> String {
    let clock = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    clock.block_on(async {
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        let (expired_tx, expired_rx) = tokio::sync::oneshot::channel();
        let observe = tokio::task::spawn_blocking(move || {
            observe_handover_commit(observer, waiting_tx, expired_rx)
        });
        let attempt = process_one(&h.pool, provider, &h.config);
        tokio::pin!(attempt);
        tokio::select! {
            result = &mut attempt => panic!("outer COMMIT was not held: {result:?}"),
            signal = waiting_rx => signal.expect("owner must observe the waiting COMMIT"),
        }
        tokio::time::pause();
        tokio::time::advance(h.config.budget.invocation).await;
        assert_eq!(attempt.await, Err(ErrorCode::DependencyUnavailable));
        tokio::time::resume();
        expired_tx.send(()).unwrap();
        observe.await.unwrap()
    })
}

fn late_event_successor_rows(h: &mut Handle) -> Value {
    h.admin.query_one(
                    "SELECT jsonb_build_array(to_jsonb(s),
                       (SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e))
                          FROM control.subscription_events e WHERE e.subscription_id=s.subscription_id),
                       (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.grant_id)
                          FROM control.entitlement_grants g WHERE g.tenant_id=s.tenant_id
                            AND g.source='PLAN' AND g.source_ref_id=s.subscription_id),
                       (SELECT to_jsonb(p) FROM control.entitlement_snapshots p WHERE p.tenant_id=s.tenant_id))
                     FROM control.subscriptions s
                     WHERE s.tenant_id=$1 AND s.provider='creem' AND s.provider_subscription_ref=$2",
                    &[&h.tenant, &HANDOVER_B],
                ).unwrap().get(0)
}

fn late_predecessor_event_readback(h: &mut Handle, event: &str, tenant: Uuid) -> Value {
    h.admin.query_one(
                    "SELECT jsonb_build_array(i.status,i.error_class,i.processed_at IS NOT NULL,
                             s.provider_subscription_ref,e.from_state,e.to_state,
                             jsonb_build_array(p.kind,p.amount_cents,p.currency,
                               p.period_start=s.current_period_start AND p.period_end=s.current_period_end))
                       FROM control.billing_inbox i
                       JOIN control.subscription_events e ON (e.source_provider,e.source_event_id)=(i.provider,i.event_id)
                       JOIN control.subscriptions s USING (subscription_id)
                       LEFT JOIN control.billing_payments p ON p.tenant_id=s.tenant_id
                         AND p.provider=i.provider AND p.provider_txn_ref=i.object_id
                      WHERE i.provider='creem' AND i.event_id=$1 AND s.tenant_id=$2",
                    &[&event, &tenant],
                ).unwrap().get(0)
}

#[test]
fn m04_c2b_late_predecessor_events_preserve_successor() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_late_predecessor_events_preserve_successor),
        |mut h| {
            let tenant = h.tenant;
            let (a, b) = seed_handover(&mut h, "late A after handover", "past_due");
            let before = handover_readback(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [(HANDOVER_A.into(), a.clone()), (HANDOVER_B.into(), b)].into(),
                requests: Vec::new(),
                scenario: HandoverScenario::Standard,
                cancel_failed_at: None,
                final_b: None,
                order: None,
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
            assert_eq!(run(&h), Ok(true));
            assert_past_due_handover(&mut h, &before);
            assert_eq!(
                remote.lock().unwrap().requests,
                [
                    ("GET", HANDOVER_B.into()),
                    ("GET", HANDOVER_A.into()),
                    ("POST", HANDOVER_A.into()),
                    ("GET", HANDOVER_B.into()),
                ]
            );

            let successor_before = late_event_successor_rows(&mut h);
            let a_after_handover = handover_predecessor_rows(&mut h);
            let ledger = handover_ledger(&mut h);
            let mut refund = successor_payload(&h, "evt_late_refund_a", "txn_predecessor", &a);
            refund["eventType"] = json!("refund.created");
            refund["object"]["id"] = json!("refund_predecessor");
            let refund_subscription = HANDOVER_A;
            refund["object"]["subscription"]["id"] = json!(refund_subscription);
            let mut transaction = refund["object"]["last_transaction"].take();
            transaction["subscription"] = json!(refund_subscription);
            refund["object"]["transaction"] = transaction;

            for (event, reversal) in [("evt_late_cancel_a", false), ("evt_late_refund_a", true)] {
                if reversal {
                    insert_payload(&mut h, &refund);
                } else {
                    deliver_for(&mut h, event, "canceled", tenant, HANDOVER_A);
                }
                assert_eq!(run(&h), Ok(true), "{event}: claim");
                assert_eq!(
                    late_event_successor_rows(&mut h),
                    successor_before,
                    "{event}: preserve B subscription, source event, PLAN rows and snapshot"
                );
                let applied = late_predecessor_event_readback(&mut h, event, tenant);
                let after_a = handover_predecessor_rows(&mut h);
                assert_eq!(after_a[0]["state"], "CANCELED");
                assert_eq!(after_a[2], a_after_handover[2], "{event}: A PLAN history");
                let payment = if reversal {
                    json!(["REFUND", 123, "USD", true])
                } else {
                    json!([null, null, null, null])
                };
                assert_eq!(
                    applied,
                    json!([
                        "PROCESSED",
                        null,
                        true,
                        HANDOVER_A,
                        "CANCELED",
                        "CANCELED",
                        payment
                    ]),
                    "{event}: settle A and record its own fact"
                );
                if reversal {
                    let after_ledger = handover_ledger(&mut h);
                    assert_eq!(after_ledger.as_array().unwrap().len(), 2);
                    assert_eq!(after_ledger[0]["provider_txn_ref"], "refund_predecessor");
                    assert_eq!(after_ledger[1], ledger[0], "B CHARGE remains identical");
                } else {
                    assert_eq!(handover_ledger(&mut h), ledger, "cancel adds no payment");
                }
            }
            assert_eq!(
                remote.lock().unwrap().requests[4..],
                [("GET", HANDOVER_A.into()), ("GET", HANDOVER_A.into())]
            );
            server.abort();
        },
    );
}

#[test]
fn m04_c2b_before_cancel_interrupted_replay() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_before_cancel_interrupted_replay),
        |mut h| {
            let gate = "before cancel interrupted replay";
            let (a, b) = seed_handover(&mut h, gate, "past_due");
            let before = handover_readback(&mut h);
            let before_effects = effects(&mut h);
            let before_ledger = handover_ledger(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let inbox = |h: &mut Handle| -> Value {
                h.admin
                    .query_one(
                        "SELECT to_jsonb(i) FROM control.billing_inbox i
                     WHERE provider='creem' AND event_id=$1",
                        &[&HANDOVER_EVENT],
                    )
                    .unwrap()
                    .get(0)
            };
            let inbox_before = inbox(&mut h);
            assert_eq!(inbox_before["status"], "RECEIVED");
            let order = Arc::new(HandoverOrder::default());
            let subscriptions = BTreeMap::from([(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)]);
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: subscriptions.clone(),
                requests: Vec::new(),
                scenario: HandoverScenario::BeforeCancel,
                cancel_failed_at: None,
                final_b: None,
                order: Some(order.clone()),
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let mut expected: Vec<(&str, String)> =
                vec![("GET", HANDOVER_B.into()), ("GET", HANDOVER_A.into())];
            interrupt_at_predecessor_get(&mut h, &provider, &order, &remote, &expected);
            {
                let remote = remote.lock().unwrap();
                assert_eq!(
                    remote.requests, expected,
                    "{gate}: interruption emitted no POST"
                );
                assert_eq!(
                    remote.subscriptions, subscriptions,
                    "{gate}: no remote mutation"
                );
            }
            assert_eq!(inbox(&mut h), inbox_before, "{gate}: inbox unchanged");
            assert_eq!(
                effects(&mut h),
                before_effects,
                "{gate}: no business mutation"
            );
            assert_eq!(
                handover_ledger(&mut h),
                before_ledger,
                "{gate}: no ledger mutation"
            );

            assert_eq!(
                h.rt.block_on(process_one(&h.pool, &provider, &h.config)),
                Ok(true)
            );
            expected.extend([
                ("GET", HANDOVER_B.into()),
                ("GET", HANDOVER_A.into()),
                ("POST", HANDOVER_A.into()),
                ("GET", HANDOVER_B.into()),
            ]);
            assert_eq!(
                remote.lock().unwrap().requests,
                expected,
                "{gate}: full fresh query and one POST"
            );
            assert_eq!(
                remote.lock().unwrap().subscriptions[HANDOVER_A]["status"],
                "canceled"
            );
            assert_past_due_handover(&mut h, &before);
            assert!(
                !inbox(&mut h)["processed_at"].is_null(),
                "{gate}: durable settlement"
            );
            server.abort();
        },
    );
}

fn interrupt_at_predecessor_get(
    h: &mut Handle,
    provider: &CreemClient,
    order: &HandoverOrder,
    remote: &Mutex<HandoverProvider>,
    expected: &[(&str, String)],
) {
    h.rt.block_on(async {
        let attempt = process_one(&h.pool, provider, &h.config);
        tokio::pin!(attempt);
        tokio::select! {
            result = &mut attempt => panic!("completed before A GET barrier: {result:?}"),
            arrived = tokio::time::timeout(Duration::from_secs(10), order.first_arrived.notified()) => {
                arrived.expect("fresh A GET must arrive before interruption");
                assert_eq!(remote.lock().unwrap().requests, expected, "zero POST before A GET returns");
            }
        }
    });
    order.release_first.notify_one();

    let event_lock = format!("billing-event:creem:{HANDOVER_EVENT}");
    let mut observer = h.admin.transaction().unwrap();
    observer
        .batch_execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='6s'")
        .unwrap();
    observer
        .query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&event_lock],
        )
        .expect("interrupted processor must release the event lock");
    observer.rollback().unwrap();
}

#[test]
fn m04_c2b_terminal_confirmation_interrupted_replay() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_terminal_confirmation_interrupted_replay),
        |mut h| {
            let gate = "terminal confirmation interrupted replay";
            let (mut a, mut b) = seed_handover(&mut h, gate, "past_due");
            a["customer"] = json!("cust_terminal_replay");
            b["customer"] = a["customer"].clone();
            let before = handover_readback(&mut h);
            let before_effects = effects(&mut h);
            let before_ledger = handover_ledger(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let inbox_sql = "SELECT to_jsonb(i) FROM control.billing_inbox i
                             WHERE provider='creem' AND event_id=$1";
            let inbox_before: Value = h
                .admin
                .query_one(inbox_sql, &[&HANDOVER_EVENT])
                .unwrap()
                .get(0);
            assert_eq!(inbox_before["status"], "RECEIVED");
            assert_eq!(inbox_before["processed_at"], Value::Null);
            assert_eq!(inbox_before["error_class"], Value::Null);

            let order = Arc::new(HandoverOrder::default());
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
                requests: Vec::new(),
                scenario: HandoverScenario::TerminalReplay,
                cancel_failed_at: None,
                final_b: None,
                order: Some(order.clone()),
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let event_lock = format!("billing-event:creem:{HANDOVER_EVENT}");
            let expected: Vec<(&str, String)> = vec![
                ("GET", HANDOVER_B.into()),
                ("GET", HANDOVER_A.into()),
                ("POST", HANDOVER_A.into()),
                ("GET", HANDOVER_B.into()),
            ];
            h.rt.block_on(async {
                let attempt = process_one(&h.pool, &provider, &h.config);
                tokio::pin!(attempt);
                tokio::select! {
                    biased;
                    result = &mut attempt => panic!("{gate}: completed before final B barrier: {result:?}"),
                    arrived = tokio::time::timeout(Duration::from_secs(10), order.first_arrived.notified()) => {
                        arrived.expect("final B must arrive after terminal confirmation");
                        {
                            let remote = remote.lock().unwrap();
                            assert_eq!(remote.requests, expected, "{gate}: one POST before final B");
                            assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "canceled");
                        }
                        let acquired: bool = tokio::task::block_in_place(|| h.admin.query_one(
                            "SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))", &[&event_lock],
                        ).unwrap().get(0));
                        assert!(!acquired, "{gate}: processor still holds its transaction lock");
                    }
                }
                // Dropping the paused invocation also drops its live SQL transaction.
            });
            order.release_first.notify_one();

            let mut observer = h.admin.transaction().unwrap();
            observer
                .batch_execute("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='6s'")
                .unwrap();
            observer
                .query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    &[&event_lock],
                )
                .expect("processor transaction must release the event lock after cancellation");
            observer.rollback().unwrap();
            let inbox_after: Value = h
                .admin
                .query_one(inbox_sql, &[&HANDOVER_EVENT])
                .unwrap()
                .get(0);
            assert_eq!(
                inbox_after, inbox_before,
                "{gate}: same event remains naturally retryable"
            );
            assert_eq!(
                effects(&mut h),
                before_effects,
                "{gate}: zero local business effects"
            );
            assert_eq!(
                handover_ledger(&mut h),
                before_ledger,
                "{gate}: zero ledger effects"
            );

            check_terminal_confirmation_replay(
                &mut h, gate, &provider, &remote, expected, &before, inbox_sql,
            );
            server.abort();
        },
    );
}

fn check_terminal_confirmation_replay(
    h: &mut Handle,
    gate: &str,
    provider: &CreemClient,
    remote: &Mutex<HandoverProvider>,
    mut expected: Vec<(&str, String)>,
    before: &HandoverReadback,
    inbox_sql: &str,
) {
    let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, provider, &h.config));
    assert_eq!(
        run(h),
        Ok(true),
        "{gate}: fresh invocation reclaims original event"
    );
    expected.extend([
        ("GET", HANDOVER_B.into()),
        ("GET canceled", HANDOVER_A.into()),
        ("GET", HANDOVER_B.into()),
    ]);
    assert_eq!(
        remote.lock().unwrap().requests,
        expected,
        "{gate}: fresh terminal A read must skip a second cancellation POST",
    );
    assert_past_due_handover(h, before);
    let settled: Value = h
        .admin
        .query_one(inbox_sql, &[&HANDOVER_EVENT])
        .unwrap()
        .get(0);
    assert!(
        !settled["processed_at"].is_null(),
        "{gate}: durable settlement"
    );
    let committed_effects = effects(h);
    let committed_ledger = handover_ledger(h);
    assert_eq!(
        run(h),
        Ok(false),
        "{gate}: settled delivery is not reclaimed"
    );
    assert_eq!(
        remote.lock().unwrap().requests,
        expected,
        "{gate}: no replay calls"
    );
    assert_eq!(effects(h), committed_effects, "{gate}: no replay effects");
    assert_eq!(
        handover_ledger(h),
        committed_ledger,
        "{gate}: no replay ledger writes"
    );
}

fn terminate_inflight_processor(admin: &mut Client, db: &str, tenant: Uuid) {
    let event = format!("billing-event:creem:{HANDOVER_EVENT}");
    let quota = format!("quota-window:{tenant}:mcp.billable_operations.per_period");
    // dep: PostgreSQL(owner) — identify the single fixture backend holding both transaction locks.
    let target = admin
        .query_one(
            "WITH target AS MATERIALIZED (
               SELECT a.pid,a.backend_xid::text AS xid
                 FROM pg_catalog.pg_stat_activity a
                WHERE a.datname=current_database() AND a.datname::text=$1
                  AND a.pid<>pg_backend_pid() AND a.backend_type='client backend'
                  AND a.state='idle in transaction' AND a.backend_xid IS NOT NULL
                  AND (SELECT count(DISTINCT (l.classid,l.objid)) FROM pg_catalog.pg_locks l
                       WHERE l.pid=a.pid AND l.database=a.datid AND l.granted
                         AND l.locktype='advisory' AND l.objsubid=1
                         AND ((l.classid::bigint << 32) | l.objid::bigint)
                             IN (hashtextextended($2,0),hashtextextended($3,0)))=2
             )
             SELECT pid,xid,pg_terminate_backend(pid,3000) FROM target
             WHERE (SELECT count(*) FROM target)=1",
            &[&db, &event, &quota],
        )
        .expect("exactly one backend owns the disposable event and quota locks during POST");
    let pid: i32 = target.get(0);
    let xid: String = target.get(1);
    assert!(target.get::<_, bool>(2), "fixture backend must exit");
    let status: String = admin
        .query_one("SELECT pg_xact_status($1::text::xid8)", &[&xid])
        .unwrap()
        .get(0);
    assert_eq!(status, "aborted", "original POST transaction must abort");
    eprintln!("POST held before response: fixture PG backend {pid} exited, xid {xid} {status}");
}

#[test]
fn m04_c2b_inflight_post_backend_loss_replay() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_inflight_post_backend_loss_replay),
        |mut h| {
            let gate = "in-flight POST backend loss";
            let (a, b) = seed_handover(&mut h, gate, "past_due");
            h.pool = one_connection(&h);
            let before = handover_readback(&mut h);
            let before_effects = effects(&mut h);
            let before_ledger = handover_ledger(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let inbox_sql = "SELECT to_jsonb(i) FROM control.billing_inbox i
                             WHERE provider='creem' AND event_id=$1";
            let inbox_before: Value = h
                .admin
                .query_one(inbox_sql, &[&HANDOVER_EVENT])
                .unwrap()
                .get(0);
            assert_eq!(inbox_before["status"], "RECEIVED");

            let order = Arc::new(HandoverOrder::default());
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
                requests: Vec::new(),
                scenario: HandoverScenario::InflightPost,
                cancel_failed_at: None,
                final_b: None,
                order: Some(order.clone()),
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let mut expected = vec![
                ("GET", HANDOVER_B.into()),
                ("GET", HANDOVER_A.into()),
                ("POST", HANDOVER_A.into()),
            ];
            let result = h.rt.block_on(async {
                let attempt = process_one(&h.pool, &provider, &h.config);
                tokio::pin!(attempt);
                tokio::select! {
                    result = &mut attempt => panic!("{gate}: completed before POST barrier: {result:?}"),
                    arrived = tokio::time::timeout(Duration::from_secs(5), order.first_arrived.notified()) => {
                        arrived.expect("authenticated POST must reach the barrier");
                    }
                }
                {
                    let remote = remote.lock().unwrap();
                    assert_eq!(remote.requests, expected);
                    assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "past_due");
                }
                tokio::task::block_in_place(|| {
                    terminate_inflight_processor(&mut h.admin, &h._db.name, h.tenant);
                });
                order.release_first.notify_one();
                tokio::time::timeout(Duration::from_secs(5), attempt)
                    .await
                    .expect("first processor invocation must finish after POST release")
            });
            expected.extend([
                ("RETURN canceled", HANDOVER_A.into()),
                ("GET", HANDOVER_B.into()),
            ]);
            assert_eq!(remote.lock().unwrap().requests, expected);
            let inbox_after: Value = h
                .admin
                .query_one(inbox_sql, &[&HANDOVER_EVENT])
                .unwrap()
                .get(0);
            assert_eq!(
                inbox_after, inbox_before,
                "{gate}: full inbox row unchanged"
            );
            assert_eq!(
                effects(&mut h),
                before_effects,
                "{gate}: zero business writes"
            );
            assert_eq!(
                handover_ledger(&mut h),
                before_ledger,
                "{gate}: zero ledger writes"
            );
            assert_eq!(
                result,
                Err(ErrorCode::DependencyUnavailable),
                "{gate}: original attempt cannot commit"
            );

            check_terminal_confirmation_replay(
                &mut h, gate, &provider, &remote, expected, &before, inbox_sql,
            );
            server.abort();
        },
    );
}

#[test]
fn m04_c2b_different_b_serializes_handover() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_different_b_serializes_handover),
        |mut h| {
            let tenant = h.tenant;
            let (a, b) = seed_handover(&mut h, "different-B", "past_due");
            let before = handover_readback(&mut h);
            let other: Uuid = h.admin.query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('independent','ACTIVE') RETURNING tenant_id",
            &[],
        ).unwrap().get(0);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let mut b2 = b.clone();
            b2["id"] = json!("sub_b");
            let b2_payload = successor_payload(&h, "order_b", "txn_loser", &b2);
            let mut independent = b.clone();
            independent["id"] = json!("sub_c");
            independent["product"]["id"] = json!("prod_fixture");
            let order = Arc::new(HandoverOrder::default());
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [
                    (HANDOVER_A.into(), a),
                    (HANDOVER_B.into(), b),
                    ("sub_b".into(), b2),
                    ("sub_c".into(), independent),
                ]
                .into(),
                requests: Vec::new(),
                scenario: HandoverScenario::Standard,
                cancel_failed_at: None,
                final_b: None,
                order: Some(order.clone()),
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let pool = &h.pool;
            let config = &h.config;
            let admin = &mut h.admin;
            let results = h.rt.block_on(async {
                let compete = async {
                    order.first_arrived.notified().await;
                    // Stage B2 only after B1 holds quota and has reached HTTP.
                    tokio::task::block_in_place(|| insert_payload_admin(admin, &b2_payload));
                    let observe = async {
                        wait_for_quota(admin, tenant, &order.second_fetches).await;
                        let deliver_other =
                            || deliver_for_admin(admin, "order_c", "active", other, "sub_c");
                        tokio::task::block_in_place(deliver_other);
                        assert_eq!(process_one(pool, &provider, config).await, Ok(true));
                        assert_eq!(
                            remote.lock().unwrap().requests,
                            [("GET", HANDOVER_B.into()), ("GET", "sub_c".into())],
                            "different-B: other tenant settles while B2 has made no fetch",
                        );
                        order.release_first.notify_one();
                    };
                    tokio::join!(process_one(pool, &provider, config), observe).0
                };
                tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::join!(process_one(pool, &provider, config), compete)
                })
                .await
            });
            server.abort();
            assert_eq!(results.unwrap(), (Ok(true), Ok(true)));
            assert_eq!(
                remote.lock().unwrap().requests,
                [
                    ("GET", HANDOVER_B.into()),
                    ("GET", "sub_c".into()),
                    ("GET", HANDOVER_A.into()),
                    ("POST", HANDOVER_A.into()),
                    ("GET", HANDOVER_B.into()),
                    ("GET", "sub_b".into()),
                ],
                "different-B: one cancel and B2 fetch only after B1 commits",
            );
            let outcome: Value = h.admin.query_one(
            "SELECT jsonb_build_array(
                (SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox WHERE provider='creem' AND event_id='order_b'),
                (SELECT jsonb_build_array(status,error_class) FROM control.billing_inbox WHERE provider='creem' AND event_id='order_c'),
                (SELECT effective FROM control.entitlement_snapshots WHERE tenant_id=$1),
                NOT EXISTS (SELECT 1 FROM control.subscription_events WHERE source_provider='creem' AND source_event_id='order_b'))",
            &[&other],
        ).unwrap().get(0);
            assert_eq!(
                outcome,
                json!([["FAILED", "CONFLICT"], ["PROCESSED", null], paid(), true])
            );
            assert_past_due_handover(&mut h, &before);
        },
    );
}

fn check_final_b(mut h: Handle, field: &str, changed: Value) {
    let (a, b) = seed_handover(&mut h, "final-B", "past_due");
    let before = handover_readback(&mut h);
    let before_effects = effects(&mut h);
    deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
    let mut final_b = b.clone();
    final_b[field] = changed;
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario: HandoverScenario::Standard,
        cancel_failed_at: None,
        final_b: Some(final_b),
        order: None,
    }));
    let (provider, server) = handover_server(&h, remote.clone());
    let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    let result = run(&h);
    let first = handover_readback(&mut h);
    let mut expected = vec![
        ("GET", HANDOVER_B.into()),
        ("GET", HANDOVER_A.into()),
        ("POST", HANDOVER_A.into()),
        ("GET", HANDOVER_B.into()),
    ];
    {
        let remote = remote.lock().unwrap();
        assert_eq!(
            remote.requests, expected,
            "final-B {field}: re-read after cancel"
        );
        assert!(
            remote.final_b.is_none(),
            "final-B {field}: delivered changed response"
        );
        assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "canceled");
    }
    assert_eq!(
        result,
        Err(ErrorCode::DependencyUnavailable),
        "final-B {field}: changed confirmed successor must be rejected as retryable",
    );
    assert_eq!(first.inbox, json!(["RECEIVED", null]));
    assert_eq!(
        effects(&mut h),
        before_effects,
        "final-B {field}: zero local effects"
    );
    assert_eq!(
        first.charges, before.charges,
        "final-B {field}: zero charge"
    );
    assert_eq!(run(&h), Ok(true), "final-B {field}: fresh stable retry");
    server.abort();
    expected.extend([
        ("GET", HANDOVER_B.into()),
        ("GET", HANDOVER_A.into()),
        ("GET", HANDOVER_B.into()),
    ]);
    assert_eq!(
        remote.lock().unwrap().requests,
        expected,
        "final-B {field}: retry without a second POST"
    );
    assert_past_due_handover(&mut h, &before);
}

#[test]
fn m04_c2b_final_b_status() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_final_b_status), |h| {
        check_final_b(h, "status", json!("past_due"));
    });
}

#[test]
fn m04_c2b_final_b_product() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_final_b_product), |h| {
        check_final_b(h, "product", json!({"id":"prod_fixture"}));
    });
}

#[test]
fn m04_c2b_final_b_period() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_final_b_period), |h| {
        check_final_b(h, "current_period_end_date", json!("2099-01-01T00:00:00Z"));
    });
}

fn handover_ledger(h: &mut Handle) -> Value {
    h.admin
        .query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY provider_txn_ref,kind),'[]')
           FROM control.billing_payments p WHERE tenant_id=$1",
            &[&h.tenant],
        )
        .unwrap()
        .get(0)
}

fn process_initial_b(h: &mut Handle, a: Value, b: Value, gate: &str) -> HandoverReadback {
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario: HandoverScenario::Standard,
        cancel_failed_at: None,
        final_b: None,
        order: None,
    }));
    let (provider, server) = handover_server(h, remote.clone());
    let result = h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    server.abort();
    let remote = remote.lock().unwrap();
    assert_eq!(
        remote.requests,
        [("GET", HANDOVER_B.into())],
        "{gate}: initial B fetch must not lead to any GET or POST for A"
    );
    assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "past_due");
    assert_eq!(result, Ok(true), "{gate}: claim and settle");
    let settled: bool = h.admin.query_one(
        "SELECT processed_at IS NOT NULL FROM control.billing_inbox WHERE provider='creem' AND event_id=$1",
        &[&HANDOVER_EVENT],
    ).unwrap().get(0);
    assert!(settled, "{gate}: durable settlement timestamp");
    handover_readback(h)
}

#[test]
fn m04_c2b_initial_b_invalid_product() {
    run_db_fixture::<Fixture, _>(stringify!(m04_c2b_initial_b_invalid_product), |mut h| {
        let gate = "initial B unmapped product";
        let (a, mut b) = seed_handover(&mut h, gate, "past_due");
        b["product"]["id"] = json!("prod_unmapped");
        let before = effects(&mut h);
        let ledger = handover_ledger(&mut h);
        deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
        let after = process_initial_b(&mut h, a, b, gate);
        assert_eq!(
            after.inbox,
            json!(["FAILED", "NOT_FOUND"]),
            "{gate}: terminal rejection"
        );
        assert_eq!(
            effects(&mut h),
            before,
            "{gate}: preserve A and leave B absent"
        );
        assert_eq!(handover_ledger(&mut h), ledger, "{gate}: preserve ledger");
    });
}

fn handover_predecessor_rows(h: &mut Handle) -> Value {
    h.admin
        .query_one(
            "SELECT jsonb_build_array(to_jsonb(s),
           (SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e))
              FROM control.subscription_events e WHERE e.subscription_id=s.subscription_id),
           (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.grant_id)
              FROM control.entitlement_grants g WHERE g.tenant_id=s.tenant_id AND g.source='PLAN'
               AND g.source_ref_id=s.subscription_id))
         FROM control.subscriptions s
         WHERE s.tenant_id=$1 AND s.provider='creem' AND s.provider_subscription_ref=$2",
            &[&h.tenant, &HANDOVER_A],
        )
        .unwrap()
        .get(0)
}

#[test]
fn m04_c2b_initial_b_same_period_reversal() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_initial_b_same_period_reversal),
        |mut h| {
            let gate = "initial B same-period reversal";
            let (a, b) = seed_handover(&mut h, gate, "past_due");
            let a_before = handover_predecessor_rows(&mut h);
            let b_plan = h.config.plans["prod_successor"];
            let mut refund = successor_payload(&h, "evt_successor_refund", "txn_successor", &b);
            refund["eventType"] = json!("refund.created");
            refund["object"]["id"] = json!("refund_successor");
            refund["object"]["subscription"]["id"] = json!(HANDOVER_B);
            refund["object"]["transaction"] = refund["object"]["last_transaction"].clone();
            insert_payload(&mut h, &refund);
            assert_eq!(process_fetched(&h, b.clone(), None), Ok(true));
            assert_eq!(
                payments(&mut h),
                json!([["refund_successor", "REFUND", 123, "USD"]])
            );
            let refund_ledger = handover_ledger(&mut h);
            let seeded = handover_readback(&mut h);
            assert_eq!(
                seeded.subscriptions,
                json!([
                    [HANDOVER_A, "PAST_DUE", h.config.plans["prod_fixture"]],
                    [HANDOVER_B, "CANCELED", b_plan]
                ]),
                "{gate}: durable reversal and eligible predecessor"
            );

            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let after = process_initial_b(&mut h, a, b, gate);
            assert_eq!(
                after.inbox,
                json!(["PROCESSED", null]),
                "{gate}: normal apply"
            );
            assert_eq!(
                handover_predecessor_rows(&mut h),
                a_before,
                "{gate}: A row, events and PLAN grants unchanged"
            );
            assert_eq!(
                after.subscriptions, seeded.subscriptions,
                "{gate}: B stays canceled"
            );
            assert_eq!(
                after.events,
                json!([[HANDOVER_B, "CANCELED", "CANCELED", "creem", HANDOVER_EVENT]])
            );
            assert_eq!(
                after.live_grants, seeded.live_grants,
                "{gate}: keep Free grants"
            );
            assert_eq!(after.snapshot, free(), "{gate}: no paid projection");
            assert_eq!(
                after.charges,
                json!([
                    ["txn_successor", "CHARGE", 1210, "USD"],
                    ["refund_successor", "REFUND", 123, "USD"]
                ]),
                "{gate}: normal apply retains refund and records charge"
            );
            let ledger = handover_ledger(&mut h);
            assert!(
                ledger.as_array().unwrap().contains(&refund_ledger[0]),
                "{gate}: original reversal row retained"
            );
            let refund_event: Value = h.admin.query_one(
            "SELECT jsonb_agg(jsonb_build_array(s.provider_subscription_ref,e.to_state,i.status,i.error_class))
               FROM control.subscription_events e JOIN control.subscriptions s USING (subscription_id)
               JOIN control.billing_inbox i ON i.provider=e.source_provider AND i.event_id=e.source_event_id
              WHERE e.tenant_id=$1 AND e.source_provider='creem' AND e.source_event_id='evt_successor_refund'",
            &[&h.tenant],
        ).unwrap().get(0);
            assert_eq!(
                refund_event,
                json!([[HANDOVER_B, "CANCELED", "PROCESSED", null]]),
                "{gate}: original reversal provenance"
            );
        },
    );
}

fn install_handover_recompute_fault(h: &mut Handle, retryable: bool) {
    let sqlstate = if retryable { "57014" } else { "XX000" };
    // Sequence increments survive rollback in the throwaway DB (§71.3).
    h.admin.batch_execute(&format!(
        "CREATE SEQUENCE control.handover_fault_hits;
         CREATE FUNCTION control.reject_handover_snapshot() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
         BEGIN
           IF EXISTS (
             SELECT 1 FROM control.subscriptions a
             JOIN control.subscription_events ae ON ae.subscription_id=a.subscription_id
             JOIN control.entitlement_grants ag ON ag.source_ref_id=a.subscription_id
             JOIN control.subscriptions b ON b.tenant_id=a.tenant_id
             JOIN control.subscription_events be ON be.subscription_id=b.subscription_id
             JOIN control.entitlement_grants bg ON bg.source_ref_id=b.subscription_id
             JOIN control.billing_payments p ON p.tenant_id=b.tenant_id
             WHERE a.tenant_id=NEW.tenant_id
               AND a.provider='creem' AND a.provider_subscription_ref='{HANDOVER_A}'
               AND a.state='CANCELED' AND ae.from_state='PAST_DUE' AND ae.to_state='CANCELED'
               AND ae.source_provider IS NULL AND ae.source_event_id IS NULL
               AND ag.source='PLAN' AND ag.revoked_at=a.updated_at AND ag.feature='feature.byok'
               AND b.provider='creem' AND b.provider_subscription_ref='{HANDOVER_B}'
               AND b.state='ACTIVE' AND be.source_provider='creem'
               AND be.source_event_id='{HANDOVER_EVENT}'
               AND bg.source='PLAN' AND bg.revoked_at IS NULL AND bg.feature='feature.byok'
               AND p.provider='creem' AND p.kind='CHARGE' AND p.provider_txn_ref='txn_successor'
           ) THEN
             PERFORM nextval('control.handover_fault_hits');
             RAISE EXCEPTION 'handover snapshot fault after A and B effects' USING ERRCODE='{sqlstate}';
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER reject_handover_snapshot BEFORE INSERT OR UPDATE ON control.entitlement_snapshots
         FOR EACH ROW WHEN (NEW.tenant_id='{tenant}')
         EXECUTE FUNCTION control.reject_handover_snapshot()",
        tenant=h.tenant,
    )).unwrap();
}

fn check_handover_recompute_rollback(mut h: Handle, retryable: bool) {
    let (a, b) = seed_handover(&mut h, "atomic rollback", "past_due");
    let before = handover_readback(&mut h);
    let before_rows = effects(&mut h);
    let before_ledger = handover_ledger(&mut h);
    deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
    let remote = Arc::new(Mutex::new(HandoverProvider {
        subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
        requests: Vec::new(),
        scenario: HandoverScenario::Standard,
        cancel_failed_at: None,
        final_b: None,
        order: None,
    }));
    let (provider, server) = handover_server(&h, remote.clone());
    let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
    install_handover_recompute_fault(&mut h, retryable);

    let first = run(&h);
    let hit = h
        .admin
        .query_one(
            "SELECT is_called AND last_value=1 FROM control.handover_fault_hits",
            &[],
        )
        .unwrap()
        .get::<_, bool>(0);
    assert!(
        hit,
        "atomic rollback: recompute fault was reached after both staged effects"
    );
    let expected_inbox = if retryable {
        assert_eq!(first, Err(ErrorCode::DependencyUnavailable));
        json!(["RECEIVED", null, false])
    } else {
        assert_eq!(first, Ok(true));
        json!(["FAILED", "INTERNAL", true])
    };
    let inbox: Value = h
        .admin
        .query_one(
            "SELECT jsonb_build_array(status,error_class,processed_at IS NOT NULL)
           FROM control.billing_inbox WHERE provider='creem' AND event_id=$1",
            &[&HANDOVER_EVENT],
        )
        .unwrap()
        .get(0);
    assert_eq!(inbox, expected_inbox, "atomic rollback: inbox settlement");
    assert_eq!(
        effects(&mut h),
        before_rows,
        "atomic rollback: durable A/B, grants, events and snapshot"
    );
    assert_eq!(
        handover_ledger(&mut h),
        before_ledger,
        "atomic rollback: durable ledger"
    );
    let mut requests = vec![
        ("GET", HANDOVER_B.into()),
        ("GET", HANDOVER_A.into()),
        ("POST", HANDOVER_A.into()),
        ("GET", HANDOVER_B.into()),
    ];
    {
        let remote = remote.lock().unwrap();
        assert_eq!(remote.requests, requests);
        assert_eq!(remote.subscriptions[HANDOVER_A]["status"], "canceled");
    }
    if retryable {
        h.admin
            .batch_execute("DROP TRIGGER reject_handover_snapshot ON control.entitlement_snapshots")
            .unwrap();
        assert_eq!(
            run(&h),
            Ok(true),
            "atomic rollback: same event succeeds once fault is withdrawn"
        );
        assert_past_due_handover(&mut h, &before);
        requests.extend([
            ("GET", HANDOVER_B.into()),
            ("GET", HANDOVER_A.into()),
            ("GET", HANDOVER_B.into()),
        ]);
        assert_eq!(
            remote.lock().unwrap().requests,
            requests,
            "atomic rollback: retry skips an already terminal A cancellation"
        );
    } else {
        assert_eq!(
            run(&h),
            Ok(false),
            "atomic rollback: terminal failure is not reclaimed"
        );
    }
    server.abort();
}

#[test]
fn m04_c2b_recompute_fault_rolls_back_and_retries() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_recompute_fault_rolls_back_and_retries),
        |h| check_handover_recompute_rollback(h, true),
    );
}

#[test]
fn m04_c2b_recompute_fault_rolls_back_before_failed_settlement() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_recompute_fault_rolls_back_before_failed_settlement),
        |h| check_handover_recompute_rollback(h, false),
    );
}

#[test]
fn m04_c2b_replay_keeps_successor_source() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_replay_keeps_successor_source),
        |mut h| {
            let (a, b) = seed_handover(&mut h, "dedupe", "past_due");
            let before = handover_readback(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b)].into(),
                requests: Vec::new(),
                scenario: HandoverScenario::Standard,
                cancel_failed_at: None,
                final_b: None,
                order: None,
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
            assert_eq!(run(&h), Ok(true));
            let source_owners: Value = h.admin.query_one(
            "SELECT coalesce(jsonb_agg(s.provider_subscription_ref),'[]')
               FROM control.subscription_events e JOIN control.subscriptions s USING (subscription_id)
              WHERE e.source_provider='creem' AND e.source_event_id=$1",
            &[&HANDOVER_EVENT],
        ).unwrap().get(0);
            assert_eq!(
                source_owners,
                json!([HANDOVER_B]),
                "dedupe: genuine source belongs only to B"
            );
            assert_past_due_handover(&mut h, &before);
            let settled = effects(&mut h);
            let ledger = handover_ledger(&mut h);
            assert_eq!(
                run(&h),
                Ok(false),
                "dedupe: normal poll cannot reclaim processed inbox"
            );
            assert_eq!(
                h.admin
                    .execute(
                        "UPDATE control.billing_inbox SET status='RECEIVED',processed_at=NULL
              WHERE provider='creem' AND event_id=$1 AND status='PROCESSED'",
                        &[&HANDOVER_EVENT],
                    )
                    .unwrap(),
                1
            );
            assert_eq!(run(&h), Ok(true), "dedupe: forced claim of the same source");
            assert_past_due_handover(&mut h, &before);
            assert_eq!(
                effects(&mut h),
                settled,
                "dedupe: persisted effects unchanged on replay"
            );
            assert_eq!(
                handover_ledger(&mut h),
                ledger,
                "dedupe: ledger reused on replay"
            );
            assert_eq!(
                remote.lock().unwrap().requests,
                [
                    ("GET", HANDOVER_B.into()),
                    ("GET", HANDOVER_A.into()),
                    ("POST", HANDOVER_A.into()),
                    ("GET", HANDOVER_B.into()),
                    ("GET", HANDOVER_B.into()),
                ],
                "dedupe: replay only fetches B",
            );
            server.abort();
        },
    );
}

#[test]
fn m04_c2b_distinct_paid_event_reuses_successor() {
    run_db_fixture::<Fixture, _>(
        stringify!(m04_c2b_distinct_paid_event_reuses_successor),
        |mut h| {
            let gate = "distinct paid event for successor";
            let (a, b) = seed_handover(&mut h, gate, "past_due");
            let before = handover_readback(&mut h);
            deliver_successor(&mut h, HANDOVER_EVENT, "txn_successor", &b);
            let remote = Arc::new(Mutex::new(HandoverProvider {
                subscriptions: [(HANDOVER_A.into(), a), (HANDOVER_B.into(), b.clone())].into(),
                requests: Vec::new(),
                scenario: HandoverScenario::Standard,
                cancel_failed_at: None,
                final_b: None,
                order: None,
            }));
            let (provider, server) = handover_server(&h, remote.clone());
            let run = |h: &Handle| h.rt.block_on(process_one(&h.pool, &provider, &h.config));
            assert_eq!(run(&h), Ok(true));
            assert_past_due_handover(&mut h, &before);
            let predecessor = handover_predecessor_rows(&mut h);
            let ledger = handover_ledger(&mut h);
            let successor_id = late_event_successor_rows(&mut h)[0]["subscription_id"].clone();
            let followup = "evt_successor_paid_followup";
            deliver_successor(&mut h, followup, "txn_successor", &b);
            assert_eq!(run(&h), Ok(true), "{gate}: claim distinct delivery");
            assert_eq!(
                remote.lock().unwrap().requests,
                [
                    ("GET", HANDOVER_B.into()),
                    ("GET", HANDOVER_A.into()),
                    ("POST", HANDOVER_A.into()),
                    ("GET", HANDOVER_B.into()),
                    ("GET", HANDOVER_B.into()),
                ],
                "{gate}: followup only fetches B",
            );
            let source: Value = h.admin.query_one(
            "SELECT jsonb_build_array(i.status,i.error_class,i.processed_at IS NOT NULL,
                   s.provider_subscription_ref,s.subscription_id,e.from_state,e.to_state)
             FROM control.billing_inbox i
             JOIN control.subscription_events e ON (e.source_provider,e.source_event_id)=(i.provider,i.event_id)
             JOIN control.subscriptions s USING (subscription_id)
             WHERE i.provider='creem' AND i.event_id=$1 AND e.tenant_id=$2 AND s.tenant_id=$2",
            &[&followup, &h.tenant],
        ).unwrap().get(0);
            assert_eq!(
                source,
                json!([
                    "PROCESSED",
                    null,
                    true,
                    HANDOVER_B,
                    successor_id,
                    "ACTIVE",
                    "ACTIVE"
                ]),
                "{gate}: followup source belongs to the existing B",
            );
            assert_past_due_handover(&mut h, &before);
            assert_eq!(
                handover_predecessor_rows(&mut h),
                predecessor,
                "{gate}: A unchanged"
            );
            assert_eq!(
                handover_ledger(&mut h),
                ledger,
                "{gate}: same transaction charged once"
            );
            server.abort();
        },
    );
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
