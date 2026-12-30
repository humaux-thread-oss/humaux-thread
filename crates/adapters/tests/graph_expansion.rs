//! `adapters::tests::graph_expansion` — PG19 gates G-M28-4, G-M28-6, G-M28-7, G-M28-8 and the hidden-evidence hop.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-retrieval, humaux-telemetry, humaux-testkit, postgres, time, tokio, uuid];
//!   services=[PostgreSQL(owner) w=[control.memberships, control.private_reasoning_domains, control.tenants, control.users,
//!   control.workspace_memberships, control.workspaces, private.evidence_mentions, private.evidence_objects, private.memory_evidence,
//!   private.memory_records, private.memory_subjects, private.subject_relations, private.subjects],
//!   PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::graph_expansion_repo, adapters::postgres, application::graph_expansion_port, domain::identity, domain::ids,
//!   humaux-testkit, retrieval::envelope, retrieval::graph, telemetry::degrade]
//! Called-by: [cargo-test]
//! Invariants: [hidden intermediates cannot bridge; skipped, timeout, and empty stay distinct; advisory slots are cross-process]
//! Spec: ADR-0146; ADR-0145

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use humaux_adapters::graph_expansion_repo::{GRAPH_EXPANSION_SLOT_NAMESPACE, GraphExpansionRepo};
use humaux_adapters::postgres::RuntimeDbPool;
use humaux_application::graph_expansion_port::{GraphExpansionPort, GraphExpansionRequest};
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TenantId, UserId, WorkspaceId};
use humaux_retrieval::envelope::graph_expand_capped_degradation;
use humaux_retrieval::graph::{GraphExpansionBudget, GraphLegStatus, GraphTruncationReason};
use humaux_telemetry::degrade::DegradeCode;
use postgres::{Client, NoTls};
use time::OffsetDateTime;
use uuid::Uuid;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn admin_dsn() -> String {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").expect("HUMAUX_TEST_PG_DSN");
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "graph expansion tests need a disposable database"
    );
    dsn
}

fn gateway_dsn(admin: &str) -> String {
    humaux_testkit::role_login_dsn(admin, "role_gateway", |name| std::env::var(name).ok())
        .unwrap_or_else(|missing| panic!("missing object: {missing}"))
}

fn connect_admin() -> Client {
    // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
    Client::connect(&admin_dsn(), NoTls).expect("owner connection")
}

struct World {
    tenant: Uuid,
    other_tenant: Uuid,
    user: Uuid,
    other_user: Uuid,
    workspace: Uuid,
    hidden_workspace: Uuid,
    domain: Uuid,
}

fn seed_world(admin: &mut Client) -> World {
    let tenant: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('m28-b1','ACTIVE') RETURNING tenant_id",
            &[],
        )
        .expect("tenant")
        .get(0);
    let other_tenant: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('m28-b1-other','ACTIVE') RETURNING tenant_id",
            &[],
        )
        .expect("other tenant")
        .get(0);
    let user = insert_member(admin, tenant);
    let other_user = insert_member(admin, other_tenant);
    let workspace = insert_workspace(admin, tenant, "w1");
    let hidden_workspace = insert_workspace(admin, tenant, "w2");
    insert_workspace_member(admin, tenant, workspace, user);
    let domain = insert_domain(admin, tenant, user);
    let other_domain = insert_domain(admin, other_tenant, other_user);
    let _ = other_domain;
    World {
        tenant,
        other_tenant,
        user,
        other_user,
        workspace,
        hidden_workspace,
        domain,
    }
}

fn insert_member(admin: &mut Client, tenant: Uuid) -> Uuid {
    let user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("user")
        .get(0);
    admin
        .execute(
            "INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES ($1,$2,'MEMBER','ACTIVE')",
            &[&tenant, &user],
        )
        .expect("membership");
    user
}

fn insert_workspace(admin: &mut Client, tenant: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,$2) RETURNING workspace_id",
            &[&tenant, &name],
        )
        .expect("workspace")
        .get(0)
}

fn insert_workspace_member(admin: &mut Client, tenant: Uuid, workspace: Uuid, user: Uuid) {
    admin
        .execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role,state) \
             VALUES ($1,$2,$3,'MEMBER','ACTIVE')",
            &[&tenant, &workspace, &user],
        )
        .expect("workspace membership");
}

fn insert_domain(admin: &mut Client, tenant: Uuid, user: Uuid) -> Uuid {
    admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
             VALUES ($1,'m28-b1',$2,'ACTIVE') RETURNING reasoning_domain_id",
            &[&tenant, &user],
        )
        .expect("domain")
        .get(0)
}

fn insert_evidence(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    payload: &str,
    visibility: &str,
    workspace: Option<Uuid>,
) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.evidence_objects(\
               tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,\
               visibility_workspace_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'INTERNAL','DirectUserInput',$3,$4,$5) \
             RETURNING evidence_id",
            &[&tenant, &payload, &visibility, &workspace, &domain],
        )
        .expect("evidence")
        .get(0)
}

fn insert_memory(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    label: &str,
    visibility: &str,
    workspace: Option<Uuid>,
) -> Uuid {
    let evidence = insert_evidence(admin, tenant, domain, label, visibility, workspace);
    let mut txn = admin.transaction().expect("memory transaction");
    let memory: Uuid = txn
        .query_one(
            "INSERT INTO private.memory_records(\
               tenant_id,memory_type,content,visibility_class,visibility_workspace_id,\
               authority_class,confidence,status,asserted_at) \
             VALUES ($1,'FACT',jsonb_build_object('text',$2::text),$3,$4,'PrivateKnowledge',1,'active',now()) \
             RETURNING memory_id",
            &[&tenant, &label, &visibility, &workspace],
        )
        .expect("memory")
        .get(0);
    txn.execute(
        "INSERT INTO private.memory_evidence(memory_id,evidence_id,role,ordinal) VALUES ($1,$2,'PRIMARY',0)",
        &[&memory, &evidence],
    )
    .expect("memory evidence");
    txn.commit().expect("memory commit");
    memory
}

fn insert_subject(admin: &mut Client, tenant: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,'WEBSITE',$2) RETURNING subject_id",
            &[&tenant, &name],
        )
        .expect("subject")
        .get(0)
}

fn insert_brand(admin: &mut Client, tenant: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,'BRAND',$2) RETURNING subject_id",
            &[&tenant, &name],
        )
        .expect("brand")
        .get(0)
}

fn link_about(admin: &mut Client, tenant: Uuid, memory: Uuid, subject: Uuid) {
    admin
        .execute(
            "INSERT INTO private.memory_subjects(tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) \
             VALUES ($1,$2,$3,'ABOUT','DECLARED',10000)",
            &[&tenant, &memory, &subject],
        )
        .expect("about link");
}

fn scope(tenant: Uuid, user: Uuid, workspace: Uuid) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(user),
        Some(UserId(user)),
        BoundedSet::new([WorkspaceId(workspace)]).expect("workspace set"),
    )
}

fn request(
    world_scope: AuthorizationScope,
    seeds: Vec<Uuid>,
    budget: GraphExpansionBudget,
) -> GraphExpansionRequest {
    let now = OffsetDateTime::now_utc();
    GraphExpansionRequest {
        authorization: world_scope,
        seed_memory_ids: seeds,
        valid_at: now,
        known_at: now,
        context_id: None,
        budget,
    }
}

const GRAPH_EXPANSION_TEST_LOCK_NAMESPACE: i32 = 0x4D32_3854;
const GRAPH_EXPANSION_TEST_LOCK_KEY: i32 = 1;

struct ExpansionTestLock {
    client: Client,
    exclusive: bool,
}

impl ExpansionTestLock {
    fn exclusive() -> Self {
        Self::acquire(true)
    }

    fn acquire(exclusive: bool) -> Self {
        let mut client = connect_admin();
        let sql = if exclusive {
            "SELECT pg_advisory_lock($1, $2)"
        } else {
            "SELECT pg_advisory_lock_shared($1, $2)"
        };
        client
            .query_one(
                sql,
                &[
                    &GRAPH_EXPANSION_TEST_LOCK_NAMESPACE,
                    &GRAPH_EXPANSION_TEST_LOCK_KEY,
                ],
            )
            .expect("expansion test lock");
        Self { client, exclusive }
    }
}

impl Drop for ExpansionTestLock {
    fn drop(&mut self) {
        let sql = if self.exclusive {
            "SELECT pg_advisory_unlock($1, $2)"
        } else {
            "SELECT pg_advisory_unlock_shared($1, $2)"
        };
        let _ = self.client.query_one(
            sql,
            &[
                &GRAPH_EXPANSION_TEST_LOCK_NAMESPACE,
                &GRAPH_EXPANSION_TEST_LOCK_KEY,
            ],
        );
    }
}

fn expand(req: &GraphExpansionRequest) -> humaux_retrieval::graph::GraphLeg {
    let _lock = ExpansionTestLock::exclusive();
    expand_unguarded(req)
}

fn prepare_expand() -> (tokio::runtime::Runtime, RuntimeDbPool) {
    let dsn = gateway_dsn(&admin_dsn());
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    // dep: PostgreSQL(role_gateway) — test opens a direct PG connection for setup/verification
    let pool = runtime
        .block_on(RuntimeDbPool::connect(&dsn))
        .expect("gateway pool");
    (runtime, pool)
}

fn expand_prepared(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    req: &GraphExpansionRequest,
) -> humaux_retrieval::graph::GraphLeg {
    runtime.block_on(async {
        GraphExpansionRepo::new(pool)
            .expand(req)
            .await
            .expect("expand")
    })
}

fn expand_unguarded(req: &GraphExpansionRequest) -> humaux_retrieval::graph::GraphLeg {
    let (runtime, pool) = prepare_expand();
    expand_prepared(&runtime, &pool, req)
}

fn item_ids(leg: &humaux_retrieval::graph::GraphLeg) -> Vec<Uuid> {
    leg.items.iter().map(|item| item.memory_id.0).collect()
}

fn seed_hidden_bridge(admin: &mut Client, world: &World) -> (Uuid, Uuid, Uuid) {
    let subject_s = insert_subject(admin, world.tenant, "S");
    let subject_s2 = insert_subject(admin, world.tenant, "S2");
    let memory_a = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "A",
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    let memory_b = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "B",
        "WORKSPACE_SHARED",
        Some(world.hidden_workspace),
    );
    let memory_c = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "C",
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    link_about(admin, world.tenant, memory_a, subject_s);
    link_about(admin, world.tenant, memory_b, subject_s);
    link_about(admin, world.tenant, memory_b, subject_s2);
    link_about(admin, world.tenant, memory_c, subject_s2);
    (memory_a, memory_b, memory_c)
}

fn assert_cross_tenant_blocked(admin: &mut Client, world: &World, memory_a: Uuid, memory_c: Uuid) {
    let other_domain = insert_domain(admin, world.other_tenant, world.other_user);
    let other_workspace = insert_workspace(admin, world.other_tenant, "ow");
    insert_workspace_member(admin, world.other_tenant, other_workspace, world.other_user);
    let other_memory = insert_memory(
        admin,
        world.other_tenant,
        other_domain,
        "other",
        "TENANT_SHARED",
        None,
    );
    let foreign = expand(&request(
        scope(world.other_tenant, world.other_user, other_workspace),
        vec![memory_a, other_memory],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        item_ids(&foreign)
            .iter()
            .all(|id| *id != memory_a && *id != memory_c),
        "cross-tenant expansion leaked"
    );
}

fn assert_mentions_do_not_expand(admin: &mut Client, world: &World) {
    let mention_memory = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "mention-src",
        "TENANT_SHARED",
        None,
    );
    let mention_subject = insert_subject(admin, world.tenant, "mention-only");
    let mention_evidence = insert_evidence(
        admin,
        world.tenant,
        world.domain,
        "mention-payload",
        "TENANT_SHARED",
        None,
    );
    admin
        .execute(
            "INSERT INTO private.evidence_mentions(\
               tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,\
               subject_id,rule_version,resolution_status) \
             VALUES ($1,$2,sha256(convert_to('mention-payload','UTF8')),0,4,'subj',$3,'m28-b1','RESOLVED')",
            &[&world.tenant, &mention_evidence, &mention_subject],
        )
        .expect("mention");
    let mention_leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![mention_memory],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        mention_leg.items.is_empty(),
        "mention-only rows produced expansion: {:?}",
        mention_leg.items
    );
}

#[test]
fn g_m28_4_hidden_bridge_and_cross_tenant_blocked() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let (memory_a, memory_b, memory_c) = seed_hidden_bridge(&mut admin, &world);
    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![memory_a],
        GraphExpansionBudget::adr_defaults(),
    ));
    let ids = item_ids(&leg);
    assert!(!ids.contains(&memory_b), "hidden bridge memory surfaced");
    assert!(!ids.contains(&memory_c), "hidden intermediate bridged to C");
    assert_cross_tenant_blocked(&mut admin, &world, memory_a, memory_c);
    assert_mentions_do_not_expand(&mut admin, &world);
}

#[test]
fn g_m28_6_self_loop_and_hub_caps_return_real_truncation_reason() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    assert_hub_neighbor_cap(&mut admin, &world);

    let loop_subject = insert_subject(&mut admin, world.tenant, "loop");
    let loop_seed = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "loop-seed",
        "TENANT_SHARED",
        None,
    );
    link_about(&mut admin, world.tenant, loop_seed, loop_subject);
    let loop_leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![loop_seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(loop_leg.layers_scanned < 32, "self-loop did not terminate");
    assert!(
        loop_leg
            .items
            .iter()
            .all(|item| item.memory_id.0 != loop_seed)
    );

    assert_two_paths_capped(&mut admin, &world);
}

fn assert_hub_neighbor_cap(admin: &mut Client, world: &World) {
    let hub = insert_subject(admin, world.tenant, "hub");
    let seed = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "hub-seed",
        "TENANT_SHARED",
        None,
    );
    link_about(admin, world.tenant, seed, hub);
    for index in 0..20 {
        let memory = insert_memory(
            admin,
            world.tenant,
            world.domain,
            &format!("spoke-{index}"),
            "TENANT_SHARED",
            None,
        );
        link_about(admin, world.tenant, memory, hub);
    }
    let hub_leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(!hub_leg.complete);
    assert_eq!(hub_leg.status, GraphLegStatus::Truncated);
    assert_eq!(
        hub_leg.truncation_reason,
        GraphTruncationReason::NeighborCap
    );
    assert!(hub_leg.items.len() <= 16);
    assert!(hub_leg.items.iter().all(|item| item.paths.len() <= 2));
    assert!(!hub_leg.claims_shortest_path());
    assert!(!hub_leg.claims_full_impact());
}

fn assert_two_paths_capped(admin: &mut Client, world: &World) {
    let left = insert_subject(admin, world.tenant, "left");
    let right = insert_subject(admin, world.tenant, "right");
    let path_seed = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "path-seed",
        "TENANT_SHARED",
        None,
    );
    let path_target = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "path-target",
        "TENANT_SHARED",
        None,
    );
    link_about(admin, world.tenant, path_seed, left);
    link_about(admin, world.tenant, path_seed, right);
    link_about(admin, world.tenant, path_target, left);
    link_about(admin, world.tenant, path_target, right);
    let path_leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![path_seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    let target = path_leg
        .items
        .iter()
        .find(|item| item.memory_id.0 == path_target)
        .expect("two-path target");
    assert!(target.paths.len() <= 2);
    assert!(!target.paths.is_empty());
}

#[test]
#[ignore = "lane(a:disposable) holds LOCK TABLE private.memory_subjects IN ACCESS EXCLUSIVE MODE so the expansion SELECT waits until statement_timeout; on a shared database every reader of memory_subjects queues behind that lock"]
fn g_m28_7_statement_timeout_cancels_cleanly() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let subject = insert_subject(&mut admin, world.tenant, "timeout");
    let seed = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "timeout-seed",
        "TENANT_SHARED",
        None,
    );
    link_about(&mut admin, world.tenant, seed, subject);

    let mut locker = connect_admin();
    let mut lock_txn = locker.transaction().expect("lock txn");
    lock_txn
        .batch_execute("LOCK TABLE private.memory_subjects IN ACCESS EXCLUSIVE MODE")
        .expect("lock memory_subjects");

    let budget = GraphExpansionBudget {
        wall_budget_ms: 40,
        ..GraphExpansionBudget::adr_defaults()
    }
    .checked()
    .expect("budget");
    let started = std::time::Instant::now();
    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![seed],
        budget,
    ));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout blocked too long"
    );
    lock_txn.rollback().expect("release lock");

    assert_eq!(leg.status, GraphLegStatus::TimedOut);
    assert_eq!(leg.truncation_reason, GraphTruncationReason::WallTimeout);
    assert!(!leg.complete);
    assert!(!leg.has_graph_weight());
    assert!(leg.items.is_empty());
}

#[test]
fn g_m28_8_four_advisory_slots_block_fifth_concurrent_caller() {
    let _guard = serial();
    let _slot_guard = ExpansionTestLock::exclusive();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let subject = insert_subject(&mut admin, world.tenant, "slot");
    let seed = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "slot-seed",
        "TENANT_SHARED",
        None,
    );
    let target = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "slot-target",
        "TENANT_SHARED",
        None,
    );
    link_about(&mut admin, world.tenant, seed, subject);
    link_about(&mut admin, world.tenant, target, subject);

    let mut holders = Vec::new();
    for slot in 0..4 {
        let mut client = connect_admin();
        client.batch_execute("BEGIN").expect("begin holder");
        let locked: bool = client
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1, $2)",
                &[&GRAPH_EXPANSION_SLOT_NAMESPACE, &slot],
            )
            .expect("hold slot")
            .get(0);
        assert!(locked, "slot {slot} was already held");
        holders.push(client);
    }

    let req = request(
        scope(world.tenant, world.user, world.workspace),
        vec![seed],
        GraphExpansionBudget::adr_defaults(),
    );
    let blocked = expand_unguarded(&req);
    assert_eq!(blocked.status, GraphLegStatus::SkippedNoSlot);
    assert_eq!(
        blocked.truncation_reason,
        GraphTruncationReason::SlotSaturated
    );
    assert!(!blocked.complete);
    assert!(blocked.items.is_empty());

    holders
        .pop()
        .expect("holder")
        .batch_execute("ROLLBACK")
        .expect("release one slot");
    let admitted = expand_unguarded(&req);
    assert_ne!(admitted.status, GraphLegStatus::SkippedNoSlot);
    assert!(item_ids(&admitted).contains(&target));

    for mut holder in holders {
        holder.batch_execute("ROLLBACK").expect("release holder");
    }
}

fn hold_graph_slots(count: i32) -> Vec<Client> {
    let mut holders = Vec::new();
    for slot in 0..count {
        let mut client = connect_admin();
        client.batch_execute("BEGIN").expect("begin holder");
        let locked: bool = client
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1, $2)",
                &[&GRAPH_EXPANSION_SLOT_NAMESPACE, &slot],
            )
            .expect("hold slot")
            .get(0);
        assert!(locked, "slot {slot} was already held");
        holders.push(client);
    }
    holders
}

fn release_graph_slots(holders: Vec<Client>) {
    for mut holder in holders {
        holder.batch_execute("ROLLBACK").expect("release holder");
    }
}

fn expand_n(req: &GraphExpansionRequest, count: usize) -> Vec<humaux_retrieval::graph::GraphLeg> {
    let prepared: Vec<_> = (0..count).map(|_| prepare_expand()).collect();
    let barrier = std::sync::Barrier::new(count);
    std::thread::scope(|scope| {
        let handles: Vec<_> = prepared
            .into_iter()
            .map(|(runtime, pool)| {
                let req = req.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    expand_prepared(&runtime, &pool, &req)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("caller"))
            .collect()
    })
}

fn expand_six(req: &GraphExpansionRequest) -> Vec<humaux_retrieval::graph::GraphLeg> {
    expand_n(req, 6)
}

fn assert_all_skipped_no_slot(legs: &[humaux_retrieval::graph::GraphLeg]) {
    assert_eq!(legs.len(), 6);
    for leg in legs {
        assert_eq!(leg.status, GraphLegStatus::SkippedNoSlot);
        assert_eq!(leg.truncation_reason, GraphTruncationReason::SlotSaturated);
        assert!(!leg.complete);
        assert!(leg.items.is_empty());
    }
}

fn held_slot_count(admin: &mut Client) -> i64 {
    let namespace = i64::from(GRAPH_EXPANSION_SLOT_NAMESPACE);
    admin
        .query_one(
            "SELECT count(*) FROM pg_locks \
             WHERE locktype = 'advisory' AND granted AND objsubid = 2 \
               AND classid::bigint = $1 \
               AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            &[&namespace],
        )
        .expect("slot lock count")
        .get(0)
}

fn peak_slots_during_six(
    req: &GraphExpansionRequest,
) -> (i64, Vec<humaux_retrieval::graph::GraphLeg>) {
    let peak = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let watcher_peak = std::sync::Arc::clone(&peak);
    let watcher_stop = std::sync::Arc::clone(&stop);
    let watcher = std::thread::spawn(move || {
        let mut admin = connect_admin();
        let held = held_slot_count(&mut admin);
        watcher_peak.fetch_max(held, std::sync::atomic::Ordering::Relaxed);
        ready_tx.send(()).expect("watcher ready");
        while !watcher_stop.load(std::sync::atomic::Ordering::Relaxed) {
            let held = held_slot_count(&mut admin);
            watcher_peak.fetch_max(held, std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(1));
        }
        let held = held_slot_count(&mut admin);
        watcher_peak.fetch_max(held, std::sync::atomic::Ordering::Relaxed);
    });
    ready_rx.recv().expect("watcher ready");
    let finished = expand_six(req);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    watcher.join().expect("slot watcher");
    (peak.load(std::sync::atomic::Ordering::Relaxed), finished)
}

fn seed_six_caller_world(admin: &mut Client) -> (GraphExpansionRequest, Uuid) {
    let world = seed_world(admin);
    let subject = insert_subject(admin, world.tenant, "six");
    let seed = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "six-seed",
        "TENANT_SHARED",
        None,
    );
    let target = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "six-target",
        "TENANT_SHARED",
        None,
    );
    link_about(admin, world.tenant, seed, subject);
    link_about(admin, world.tenant, target, subject);
    (
        request(
            scope(world.tenant, world.user, world.workspace),
            vec![seed],
            GraphExpansionBudget::adr_defaults(),
        ),
        target,
    )
}

fn admitted_count(legs: &[humaux_retrieval::graph::GraphLeg]) -> usize {
    legs.iter()
        .filter(|leg| leg.status != GraphLegStatus::SkippedNoSlot)
        .count()
}

fn assert_admitted_contain_target(legs: &[humaux_retrieval::graph::GraphLeg], target: Uuid) {
    for leg in legs {
        if matches!(
            leg.status,
            GraphLegStatus::SkippedNoSlot | GraphLegStatus::TimedOut
        ) {
            continue;
        }
        assert!(
            item_ids(leg).contains(&target),
            "every admitted caller must expand the seeded target: status={:?} reason={:?}",
            leg.status,
            leg.truncation_reason
        );
    }
    assert!(
        legs.iter().any(|leg| item_ids(leg).contains(&target)),
        "at least one caller must expand the seeded target"
    );
}

fn assert_six_caller_admission(
    peak: i64,
    min_peak: i64,
    finished: &[humaux_retrieval::graph::GraphLeg],
    target: Uuid,
) {
    assert!(
        peak >= min_peak && peak <= 4,
        "six concurrent callers held {peak} slots, expected {min_peak}..=4"
    );
    assert_eq!(finished.len(), 6);
    let admitted = admitted_count(finished);
    assert!(admitted >= 1, "six concurrent callers admitted nobody");
    assert_admitted_contain_target(finished, target);
}

#[test]
fn g_m28_8_six_concurrent_callers_admit_at_most_four_slots() {
    let _guard = serial();
    let _slot_guard = ExpansionTestLock::exclusive();
    let mut admin = connect_admin();
    let (req, target) = seed_six_caller_world(&mut admin);

    let mut holders = hold_graph_slots(4);
    assert_eq!(held_slot_count(&mut admin), 4);
    let started = std::time::Instant::now();
    let skipped = expand_six(&req);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fifth and sixth callers must skip instead of waiting for a slot"
    );
    assert_all_skipped_no_slot(&skipped);
    assert_eq!(admitted_count(&skipped), 0);
    assert_eq!(skipped.len() - admitted_count(&skipped), 6);

    holders
        .pop()
        .expect("holder")
        .batch_execute("ROLLBACK")
        .expect("release one slot");
    assert_eq!(held_slot_count(&mut admin), 3);
    let (peak_one_free, finished_one_free) = peak_slots_during_six(&req);
    assert_six_caller_admission(peak_one_free, 3, &finished_one_free, target);
    release_graph_slots(holders);

    let holders = hold_graph_slots(4);
    assert_eq!(held_slot_count(&mut admin), 4);
    let started = std::time::Instant::now();
    let fifth_sixth = expand_n(&req, 2);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fifth and sixth callers must skip instead of waiting for a slot"
    );
    assert_eq!(fifth_sixth.len(), 2);
    for leg in &fifth_sixth {
        assert_eq!(leg.status, GraphLegStatus::SkippedNoSlot);
        assert_eq!(leg.truncation_reason, GraphTruncationReason::SlotSaturated);
        assert!(!leg.complete);
        assert!(leg.items.is_empty());
    }
    release_graph_slots(holders);

    let (peak, finished) = peak_slots_during_six(&req);
    assert_six_caller_admission(peak, 1, &finished, target);
}

#[test]
fn m28_b1_hidden_evidence_on_relation_blocks_hop() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let website = insert_subject(&mut admin, world.tenant, "site");
    let brand = insert_brand(&mut admin, world.tenant, "brand");
    let seed = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "rel-seed",
        "TENANT_SHARED",
        None,
    );
    let target = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "rel-target",
        "TENANT_SHARED",
        None,
    );
    link_about(&mut admin, world.tenant, seed, website);
    link_about(&mut admin, world.tenant, target, brand);
    let visible = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "fact-visible",
        "TENANT_SHARED",
        None,
    );
    let hidden = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "fact-hidden",
        "WORKSPACE_SHARED",
        Some(world.hidden_workspace),
    );
    let auth = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "fact-auth",
        "TENANT_SHARED",
        None,
    );
    let relation_id = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO private.subject_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,1,$3,$4,'OWNED_BY',tstzmultirange(tstzrange(now() - interval '1 day', NULL, '[)')),\
               'rule:m28_b1@1',$5,$6)",
            &[
                &world.tenant,
                &relation_id,
                &website,
                &brand,
                &vec![visible, hidden],
                &auth,
            ],
        )
        .expect("relation with mixed evidence");

    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        !item_ids(&leg).contains(&target),
        "relation with a hidden factual evidence row was traversed"
    );
}

fn scope_workspaces(tenant: Uuid, user: Uuid, workspaces: &[Uuid]) -> AuthorizationScope {
    let ids = workspaces.iter().copied().map(WorkspaceId);
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(user),
        Some(UserId(user)),
        BoundedSet::new(ids).expect("workspace set"),
    )
}

fn insert_subject_kind(admin: &mut Client, tenant: Uuid, kind: &str, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,$2,$3) RETURNING subject_id",
            &[&tenant, &kind, &name],
        )
        .expect("subject")
        .get(0)
}

fn insert_private_evidence(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    user: Uuid,
    payload: &str,
) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.evidence_objects(\
               tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,\
               visibility_user_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput',\
               'USER_PRIVATE',$3,$4) \
             RETURNING evidence_id",
            &[&tenant, &payload, &user, &domain],
        )
        .expect("private evidence")
        .get(0)
}

fn purge_evidence(admin: &mut Client, evidence: Uuid) {
    admin
        .batch_execute("SET session_replication_role = replica")
        .expect("replica role");
    admin
        .execute(
            "UPDATE private.evidence_objects \
             SET evidence_kind=NULL, payload_sha256=NULL, data_class=NULL, origin_class=NULL, \
                 origin_principal_id=NULL, origin_connector_id=NULL, visibility_class=NULL, \
                 visibility_user_id=NULL, visibility_workspace_id=NULL, reasoning_domain_id=NULL \
             WHERE evidence_id=$1",
            &[&evidence],
        )
        .expect("purge evidence");
    admin
        .batch_execute("SET session_replication_role = DEFAULT")
        .expect("restore role");
}

fn insert_owned_by(
    admin: &mut Client,
    tenant: Uuid,
    src: Uuid,
    dst: Uuid,
    factual: &[Uuid],
    auth: Uuid,
) {
    let relation_id = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO private.subject_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,1,$3,$4,'OWNED_BY',tstzmultirange(tstzrange(now() - interval '1 day', NULL, '[)')),\
               'rule:m28_b1@1',$5,$6)",
            &[&tenant, &relation_id, &src, &dst, &factual.to_vec(), &auth],
        )
        .expect("owned_by relation");
}

struct RelationHop {
    seed: Uuid,
    target: Uuid,
    website: Uuid,
    brand: Uuid,
}

fn seed_relation_hop(admin: &mut Client, world: &World, label: &str) -> RelationHop {
    let website = insert_subject(admin, world.tenant, &format!("{label}-site"));
    let brand = insert_brand(admin, world.tenant, &format!("{label}-brand"));
    let seed = insert_memory(
        admin,
        world.tenant,
        world.domain,
        &format!("{label}-seed"),
        "TENANT_SHARED",
        None,
    );
    let target = insert_memory(
        admin,
        world.tenant,
        world.domain,
        &format!("{label}-target"),
        "TENANT_SHARED",
        None,
    );
    link_about(admin, world.tenant, seed, website);
    link_about(admin, world.tenant, target, brand);
    RelationHop {
        seed,
        target,
        website,
        brand,
    }
}

fn tenant_evidence(admin: &mut Client, world: &World, label: &str) -> Uuid {
    insert_evidence(
        admin,
        world.tenant,
        world.domain,
        label,
        "TENANT_SHARED",
        None,
    )
}

fn assert_hop_blocked(world: &World, hop: &RelationHop, scope: AuthorizationScope, why: &str) {
    let leg = expand(&request(
        scope,
        vec![hop.seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        !item_ids(&leg).contains(&hop.target),
        "{why}: {:?}",
        item_ids(&leg)
    );
    let _ = world;
}

#[test]
fn m28_b1_workspace_shared_evidence_respects_request_scope() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    insert_workspace_member(&mut admin, world.tenant, world.hidden_workspace, world.user);

    let visible_hop = seed_relation_hop(&mut admin, &world, "ws-visible");
    let visible_fact = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "ws-visible-fact",
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    let visible_auth = tenant_evidence(&mut admin, &world, "ws-visible-auth");
    insert_owned_by(
        &mut admin,
        world.tenant,
        visible_hop.website,
        visible_hop.brand,
        &[visible_fact],
        visible_auth,
    );
    let allowed = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![visible_hop.seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        item_ids(&allowed).contains(&visible_hop.target),
        "in-scope workspace evidence did not traverse"
    );

    let empty_hop = seed_relation_hop(&mut admin, &world, "ws-empty");
    let empty_fact = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "ws-empty-fact",
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    let empty_auth = tenant_evidence(&mut admin, &world, "ws-empty-auth");
    insert_owned_by(
        &mut admin,
        world.tenant,
        empty_hop.website,
        empty_hop.brand,
        &[empty_fact],
        empty_auth,
    );
    assert_hop_blocked(
        &world,
        &empty_hop,
        scope_workspaces(world.tenant, world.user, &[]),
        "empty workspace scope traversed WORKSPACE_SHARED evidence",
    );

    let narrowed_hop = seed_relation_hop(&mut admin, &world, "ws-narrow");
    let narrowed_fact = insert_evidence(
        &mut admin,
        world.tenant,
        world.domain,
        "ws-narrow-fact",
        "WORKSPACE_SHARED",
        Some(world.hidden_workspace),
    );
    let narrowed_auth = tenant_evidence(&mut admin, &world, "ws-narrow-auth");
    insert_owned_by(
        &mut admin,
        world.tenant,
        narrowed_hop.website,
        narrowed_hop.brand,
        &[narrowed_fact],
        narrowed_auth,
    );
    assert_hop_blocked(
        &world,
        &narrowed_hop,
        scope(world.tenant, world.user, world.workspace),
        "request scope outside the evidence workspace still traversed",
    );
}

#[test]
fn m28_b1_other_user_private_evidence_blocks_hop() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let peer = insert_member(&mut admin, world.tenant);
    let hop = seed_relation_hop(&mut admin, &world, "private");
    let fact =
        insert_private_evidence(&mut admin, world.tenant, world.domain, peer, "private-fact");
    let auth = tenant_evidence(&mut admin, &world, "private-auth");
    insert_owned_by(
        &mut admin,
        world.tenant,
        hop.website,
        hop.brand,
        &[fact],
        auth,
    );
    assert_hop_blocked(
        &world,
        &hop,
        scope(world.tenant, world.user, world.workspace),
        "another user's USER_PRIVATE evidence traversed",
    );
}

#[test]
fn m28_b1_purged_evidence_blocks_hop() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let hop = seed_relation_hop(&mut admin, &world, "purged");
    let fact = tenant_evidence(&mut admin, &world, "purged-fact");
    let auth = tenant_evidence(&mut admin, &world, "purged-auth");
    insert_owned_by(
        &mut admin,
        world.tenant,
        hop.website,
        hop.brand,
        &[fact],
        auth,
    );
    let before = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![hop.seed],
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(
        item_ids(&before).contains(&hop.target),
        "live tenant evidence did not traverse before purge: status={:?} reason={:?}",
        before.status,
        before.truncation_reason
    );
    purge_evidence(&mut admin, fact);
    assert_hop_blocked(
        &world,
        &hop,
        scope(world.tenant, world.user, world.workspace),
        "purged NULL-visibility evidence traversed",
    );
}

#[test]
fn m28_b1_superseded_memory_does_not_bridge() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let (memory_a, memory_b, memory_c) = seed_hidden_bridge(&mut admin, &world);
    admin
        .execute(
            "UPDATE private.memory_records \
             SET visibility_class='WORKSPACE_SHARED', visibility_workspace_id=$2 \
             WHERE memory_id=$1",
            &[&memory_b, &world.workspace],
        )
        .expect("reveal bridge memory");
    let successor = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "B-next",
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    let updated = admin
        .execute(
            "UPDATE private.memory_records \
             SET status='superseded', superseded_by=$2, superseded_at=clock_timestamp() \
             WHERE memory_id=$1",
            &[&memory_b, &successor],
        )
        .expect("supersede bridge");
    assert_eq!(updated, 1);
    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![memory_a],
        GraphExpansionBudget::adr_defaults(),
    ));
    let ids = item_ids(&leg);
    assert!(
        !ids.contains(&memory_b),
        "superseded bridge memory surfaced"
    );
    assert!(
        !ids.contains(&memory_c),
        "superseded intermediate bridged to C"
    );
}

#[test]
fn m28_b1_traversal_state_cap_trips_before_output_nodes() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let website = insert_subject(&mut admin, world.tenant, "state-site");
    let brand = insert_brand(&mut admin, world.tenant, "state-brand");
    let business = insert_subject_kind(&mut admin, world.tenant, "BUSINESS", "state-biz");
    let seed = insert_memory(
        &mut admin,
        world.tenant,
        world.domain,
        "state-seed",
        "TENANT_SHARED",
        None,
    );
    link_about(&mut admin, world.tenant, seed, website);
    let fact_a = tenant_evidence(&mut admin, &world, "state-fact-a");
    let auth_a = tenant_evidence(&mut admin, &world, "state-auth-a");
    insert_owned_by(&mut admin, world.tenant, website, brand, &[fact_a], auth_a);
    let fact_b = tenant_evidence(&mut admin, &world, "state-fact-b");
    let auth_b = tenant_evidence(&mut admin, &world, "state-auth-b");
    insert_owned_by(&mut admin, world.tenant, brand, business, &[fact_b], auth_b);

    let budget = GraphExpansionBudget {
        max_traversal_states: 3,
        max_output_nodes: 8,
        ..GraphExpansionBudget::adr_defaults()
    }
    .checked()
    .expect("budget");
    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        vec![seed],
        budget,
    ));
    assert!(!leg.complete);
    assert_eq!(leg.status, GraphLegStatus::Truncated);
    assert_eq!(
        leg.truncation_reason,
        GraphTruncationReason::TraversalStateCap
    );
    assert!(leg.items.len() < 8);
}

#[test]
fn m28_b2_visible_seeds_over_max_seeds_report_seed_cap() {
    let _guard = serial();
    let mut admin = connect_admin();
    let world = seed_world(&mut admin);
    let mut seeds = Vec::new();
    for index in 0..13 {
        seeds.push(insert_memory(
            &mut admin,
            world.tenant,
            world.domain,
            &format!("seed-cap-{index}"),
            "TENANT_SHARED",
            None,
        ));
    }
    let before = humaux_telemetry::degrade::degrade_total_count(DegradeCode::GraphExpandCapped);
    let leg = expand(&request(
        scope(world.tenant, world.user, world.workspace),
        seeds,
        GraphExpansionBudget::adr_defaults(),
    ));
    assert!(!leg.complete);
    assert_eq!(leg.status, GraphLegStatus::Truncated);
    assert_eq!(leg.truncation_reason, GraphTruncationReason::SeedCap);
    assert_eq!(
        graph_expand_capped_degradation(&leg),
        vec![DegradeCode::GraphExpandCapped]
    );
    assert_eq!(
        humaux_telemetry::degrade::degrade_total_count(DegradeCode::GraphExpandCapped),
        before + 2,
        "expand emits once and the assertion helper emits once"
    );
}
