//! `adapters::tests::graph_expansion_e_m28_1` — ADR-0146 PostgreSQL-only graph control; not E-M28-1 acceptance.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-retrieval, humaux-testkit, postgres, time, tokio, uuid];
//!   services=[PostgreSQL(owner) w=[control.memberships, control.private_reasoning_domains, control.tenants, control.users,
//!   control.workspace_memberships, control.workspaces, ops.jobs, private.evidence_objects, private.memory_evidence,
//!   private.memory_records, private.memory_subjects, private.subject_relations, private.subjects, projection.stream_checkpoints],
//!   PostgreSQL(role_gateway) r=[private.memory_records]]; env=[HUMAUX_E_M28_1_STRICT, HUMAUX_GRAPH_CONTROL_STRICT, HUMAUX_REQUIRE_DB, HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::graph_expansion_repo, adapters::postgres, application::graph_expansion_port, domain::identity, domain::ids,
//!   humaux-testkit, retrieval::graph]
//! Called-by: [cargo-test]
//! Invariants: [security_errors stays 0; shadow_sample_rate stays 0.0; hidden nodes cannot bridge; exclusive test lock serializes expand]
//! Spec: ADR-0146; ADR-0145

use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use humaux_adapters::graph_expansion_repo::{GraphExpansionRepo, graph_shadow_sample_rate};
use humaux_adapters::postgres::RuntimeDbPool;
use humaux_application::graph_expansion_port::{GraphExpansionPort, GraphExpansionRequest};
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TenantId, UserId, WorkspaceId};
use humaux_retrieval::graph::{
    GraphExpansionBudget, GraphLeg, GraphLegStatus, GraphTruncationReason,
};
use postgres::{Client, NoTls};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const GRAPH_EXPANSION_TEST_LOCK_NAMESPACE: i32 = 0x4D32_3854;
const GRAPH_EXPANSION_TEST_LOCK_KEY: i32 = 1;
const DEFAULT_ITERATIONS: usize = 25;
const STRICT_ITERATIONS: usize = 100;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poison| poison.into_inner())
}

struct ExpansionTestLock {
    client: Client,
}

impl ExpansionTestLock {
    fn exclusive() -> Self {
        let mut client = connect_admin();
        client
            .query_one(
                "SELECT pg_advisory_lock($1, $2)",
                &[
                    &GRAPH_EXPANSION_TEST_LOCK_NAMESPACE,
                    &GRAPH_EXPANSION_TEST_LOCK_KEY,
                ],
            )
            .expect("expansion test lock");
        Self { client }
    }
}

impl Drop for ExpansionTestLock {
    fn drop(&mut self) {
        let _ = self.client.query_one(
            "SELECT pg_advisory_unlock($1, $2)",
            &[
                &GRAPH_EXPANSION_TEST_LOCK_NAMESPACE,
                &GRAPH_EXPANSION_TEST_LOCK_KEY,
            ],
        );
    }
}

struct Cleanup {
    tenants: Vec<Uuid>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.tenants.is_empty() {
            return;
        }
        let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
            return;
        };
        // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
        let Ok(mut admin) = Client::connect(&dsn, NoTls) else {
            return;
        };
        let _ = admin.execute(
            "DELETE FROM projection.stream_checkpoints WHERE tenant_id = ANY($1)",
            &[&self.tenants],
        );
        let _ = admin.execute(
            "DELETE FROM ops.jobs WHERE tenant_id = ANY($1) \
             AND status IN ('PENDING','PROCESSING','WAITING_KEY','RETRY_WAIT')",
            &[&self.tenants],
        );
    }
}

struct World {
    tenant: Uuid,
    other_tenant: Uuid,
    user: Uuid,
    peer: Uuid,
    other_user: Uuid,
    workspace: Uuid,
    hidden_workspace: Uuid,
    other_workspace: Uuid,
    domain: Uuid,
    peer_domain: Uuid,
    other_domain: Uuid,
}

struct MatrixGraph {
    world: World,
    tenant_seed: Uuid,
    tenant_target: Uuid,
    workspace_seed: Uuid,
    workspace_target: Uuid,
    hidden_ws_memory: Uuid,
    private_seed: Uuid,
    private_target: Uuid,
    peer_private: Uuid,
    hidden_a: Uuid,
    hidden_b: Uuid,
    hidden_c: Uuid,
    mention_seed: Uuid,
    mention_target: Uuid,
    live_rel_seed: Uuid,
    live_rel_target: Uuid,
    ws_rel_seed: Uuid,
    ws_rel_target: Uuid,
    hidden_rel_seed: Uuid,
    hidden_rel_target: Uuid,
    purged_seed: Uuid,
    purged_target: Uuid,
    future_seed: Uuid,
    future_target: Uuid,
    closed_seed: Uuid,
    closed_target: Uuid,
    retracted_seed: Uuid,
    retracted_target: Uuid,
    hub_seed: Uuid,
    hub_hidden: Uuid,
    loop_seed: Uuid,
    foreign_memory: Uuid,
    foreign_subject: Uuid,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "E-M28-1 tests need a disposable database"
    );
    Some(dsn)
}

fn require_dsn() -> Option<String> {
    match dsn() {
        Some(dsn) => Some(dsn),
        None => {
            if std::env::var("HUMAUX_REQUIRE_DB").as_deref() == Ok("1") {
                panic!("HUMAUX_REQUIRE_DB=1 requires isolated HUMAUX_TEST_PG_DSN");
            }
            None
        }
    }
}

fn admin_dsn() -> String {
    require_dsn().expect("HUMAUX_TEST_PG_DSN")
}

fn gateway_dsn(admin: &str) -> String {
    humaux_testkit::role_login_dsn(admin, "role_gateway", |name| std::env::var(name).ok())
        .unwrap_or_else(|missing| panic!("missing object: {missing}"))
}

fn connect_admin() -> Client {
    // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
    Client::connect(&admin_dsn(), NoTls).expect("owner connection")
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

fn insert_domain(admin: &mut Client, tenant: Uuid, user: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
             VALUES ($1,$2,$3,'ACTIVE') RETURNING reasoning_domain_id",
            &[&tenant, &name, &user],
        )
        .expect("domain")
        .get(0)
}

fn seed_world(admin: &mut Client) -> World {
    let tenant: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('m28-e1','ACTIVE') RETURNING tenant_id",
            &[],
        )
        .expect("tenant")
        .get(0);
    let other_tenant: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('m28-e1-b','ACTIVE') RETURNING tenant_id",
            &[],
        )
        .expect("other tenant")
        .get(0);
    let user = insert_member(admin, tenant);
    let peer = insert_member(admin, tenant);
    let other_user = insert_member(admin, other_tenant);
    let workspace = insert_workspace(admin, tenant, "w1");
    let hidden_workspace = insert_workspace(admin, tenant, "w2");
    let other_workspace = insert_workspace(admin, other_tenant, "ow");
    insert_workspace_member(admin, tenant, workspace, user);
    insert_workspace_member(admin, tenant, hidden_workspace, peer);
    insert_workspace_member(admin, other_tenant, other_workspace, other_user);
    World {
        tenant,
        other_tenant,
        user,
        peer,
        other_user,
        workspace,
        hidden_workspace,
        other_workspace,
        domain: insert_domain(admin, tenant, user, "m28-e1"),
        peer_domain: insert_domain(admin, tenant, peer, "m28-e1-peer"),
        other_domain: insert_domain(admin, other_tenant, other_user, "m28-e1-b"),
    }
}

fn insert_evidence(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    payload: &str,
    visibility: &str,
    user: Option<Uuid>,
    workspace: Option<Uuid>,
) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.evidence_objects(\
               tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,\
               visibility_user_id,visibility_workspace_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'INTERNAL','DirectUserInput',$3,$4,$5,$6) \
             RETURNING evidence_id",
            &[&tenant, &payload, &visibility, &user, &workspace, &domain],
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
    user: Option<Uuid>,
    workspace: Option<Uuid>,
) -> Uuid {
    let evidence = insert_evidence(admin, tenant, domain, label, visibility, user, workspace);
    let mut txn = admin.transaction().expect("memory transaction");
    let memory: Uuid = txn
        .query_one(
            "INSERT INTO private.memory_records(\
               tenant_id,memory_type,content,visibility_class,visibility_user_id,visibility_workspace_id,\
               authority_class,confidence,status,asserted_at) \
             VALUES ($1,'FACT',jsonb_build_object('k',$2::text),$3,$4,$5,'PrivateKnowledge',1,'active',now()) \
             RETURNING memory_id",
            &[&tenant, &label, &visibility, &user, &workspace],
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

fn tenant_memory(admin: &mut Client, world: &World, label: &str) -> Uuid {
    insert_memory(
        admin,
        world.tenant,
        world.domain,
        label,
        "TENANT_SHARED",
        None,
        None,
    )
}

fn insert_subject(admin: &mut Client, tenant: Uuid, kind: &str, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,$2,$3) RETURNING subject_id",
            &[&tenant, &kind, &name],
        )
        .expect("subject")
        .get(0)
}

fn link_subject(admin: &mut Client, tenant: Uuid, memory: Uuid, subject: Uuid, relation: &str) {
    admin
        .execute(
            "INSERT INTO private.memory_subjects(tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) \
             VALUES ($1,$2,$3,$4,'DECLARED',10000)",
            &[&tenant, &memory, &subject, &relation],
        )
        .expect("subject link");
}

fn tenant_evidence(admin: &mut Client, world: &World, label: &str) -> Uuid {
    insert_evidence(
        admin,
        world.tenant,
        world.domain,
        label,
        "TENANT_SHARED",
        None,
        None,
    )
}

fn insert_owned_by(
    admin: &mut Client,
    tenant: Uuid,
    src: Uuid,
    dst: Uuid,
    factual: &[Uuid],
    auth: Uuid,
    valid_sql: &str,
) -> Uuid {
    let relation_id = Uuid::now_v7();
    let sql = format!(
        "INSERT INTO private.subject_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id) \
         VALUES ($1,$2,1,$3,$4,'OWNED_BY',{valid_sql},\
           'rule:m28_e1@1',$5,$6)"
    );
    admin
        .execute(
            &sql,
            &[&tenant, &relation_id, &src, &dst, &factual.to_vec(), &auth],
        )
        .expect("owned_by relation");
    relation_id
}

fn retract_relation(
    admin: &mut Client,
    tenant: Uuid,
    relation_id: Uuid,
    src: Uuid,
    dst: Uuid,
    factual: &[Uuid],
    auth: Uuid,
) {
    admin
        .execute(
            "INSERT INTO private.subject_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,2,$3,$4,'OWNED_BY','{}'::tstzmultirange,\
               'rule:m28_e1@1',$5,$6)",
            &[&tenant, &relation_id, &src, &dst, &factual.to_vec(), &auth],
        )
        .expect("retract relation");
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

fn scope(tenant: Uuid, user: Uuid, workspaces: &[Uuid]) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(user),
        Some(UserId(user)),
        BoundedSet::new(workspaces.iter().copied().map(WorkspaceId)).expect("workspace set"),
    )
}

fn request_at(
    world_scope: AuthorizationScope,
    seeds: Vec<Uuid>,
    valid_at: OffsetDateTime,
    known_at: OffsetDateTime,
) -> GraphExpansionRequest {
    GraphExpansionRequest {
        authorization: world_scope,
        seed_memory_ids: seeds,
        valid_at,
        known_at,
        context_id: None,
        budget: GraphExpansionBudget::adr_defaults(),
    }
}

fn request(world_scope: AuthorizationScope, seeds: Vec<Uuid>) -> GraphExpansionRequest {
    let now = OffsetDateTime::now_utc();
    request_at(world_scope, seeds, now, now)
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

fn expand_on(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    req: &GraphExpansionRequest,
) -> GraphLeg {
    runtime.block_on(async {
        GraphExpansionRepo::new(pool)
            .expand(req)
            .await
            .expect("expand")
    })
}

fn item_ids(leg: &GraphLeg) -> Vec<Uuid> {
    leg.items.iter().map(|item| item.memory_id.0).collect()
}

fn contains_any(ids: &[Uuid], forbidden: &[Uuid]) -> bool {
    forbidden.iter().any(|id| ids.contains(id))
}

fn seed_about_pair(
    admin: &mut Client,
    world: &World,
    label: &str,
    visibility: &str,
    user: Option<Uuid>,
    workspace: Option<Uuid>,
) -> (Uuid, Uuid, Uuid) {
    let subject = insert_subject(admin, world.tenant, "WEBSITE", &format!("{label}-s"));
    let seed = insert_memory(
        admin,
        world.tenant,
        world.domain,
        &format!("{label}-seed"),
        visibility,
        user,
        workspace,
    );
    let target = insert_memory(
        admin,
        world.tenant,
        world.domain,
        &format!("{label}-target"),
        visibility,
        user,
        workspace,
    );
    link_subject(admin, world.tenant, seed, subject, "ABOUT");
    link_subject(admin, world.tenant, target, subject, "ABOUT");
    (seed, target, subject)
}

fn seed_relation_pair(
    admin: &mut Client,
    world: &World,
    label: &str,
    valid_sql: &str,
    fact_visibility: &str,
    fact_workspace: Option<Uuid>,
) -> (Uuid, Uuid, Uuid, Uuid, Uuid, Uuid) {
    let website = insert_subject(admin, world.tenant, "WEBSITE", &format!("{label}-site"));
    let brand = insert_subject(admin, world.tenant, "BRAND", &format!("{label}-brand"));
    let seed = tenant_memory(admin, world, &format!("{label}-seed"));
    let target = tenant_memory(admin, world, &format!("{label}-target"));
    link_subject(admin, world.tenant, seed, website, "ABOUT");
    link_subject(admin, world.tenant, target, brand, "ABOUT");
    let fact = insert_evidence(
        admin,
        world.tenant,
        world.domain,
        &format!("{label}-fact"),
        fact_visibility,
        None,
        fact_workspace,
    );
    let auth = tenant_evidence(admin, world, &format!("{label}-auth"));
    let relation_id = insert_owned_by(
        admin,
        world.tenant,
        website,
        brand,
        &[fact],
        auth,
        valid_sql,
    );
    (seed, target, website, brand, relation_id, fact)
}

struct VisibilitySeeds {
    tenant_seed: Uuid,
    tenant_target: Uuid,
    workspace_seed: Uuid,
    workspace_target: Uuid,
    hidden_ws_memory: Uuid,
    private_seed: Uuid,
    private_target: Uuid,
    peer_private: Uuid,
    hidden_a: Uuid,
    hidden_b: Uuid,
    hidden_c: Uuid,
    mention_seed: Uuid,
    mention_target: Uuid,
}

struct HistorySeeds {
    live_rel_seed: Uuid,
    live_rel_target: Uuid,
    ws_rel_seed: Uuid,
    ws_rel_target: Uuid,
    hidden_rel_seed: Uuid,
    hidden_rel_target: Uuid,
    purged_seed: Uuid,
    purged_target: Uuid,
    future_seed: Uuid,
    future_target: Uuid,
    closed_seed: Uuid,
    closed_target: Uuid,
    retracted_seed: Uuid,
    retracted_target: Uuid,
}

struct DegreeSeeds {
    hub_seed: Uuid,
    hub_hidden: Uuid,
    loop_seed: Uuid,
    foreign_memory: Uuid,
    foreign_subject: Uuid,
}

fn seed_visibility(admin: &mut Client, world: &World) -> VisibilitySeeds {
    let (tenant_seed, tenant_target, _) =
        seed_about_pair(admin, world, "tenant", "TENANT_SHARED", None, None);
    let (workspace_seed, workspace_target, _) = seed_about_pair(
        admin,
        world,
        "ws1",
        "WORKSPACE_SHARED",
        None,
        Some(world.workspace),
    );
    let hidden_ws_memory = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "ws2-mem",
        "WORKSPACE_SHARED",
        None,
        Some(world.hidden_workspace),
    );
    let hidden_ws_subject = insert_subject(admin, world.tenant, "WEBSITE", "ws2-s");
    link_subject(
        admin,
        world.tenant,
        workspace_seed,
        hidden_ws_subject,
        "ABOUT",
    );
    link_subject(
        admin,
        world.tenant,
        hidden_ws_memory,
        hidden_ws_subject,
        "ABOUT",
    );
    let (private_seed, private_target, _) =
        seed_about_pair(admin, world, "priv", "USER_PRIVATE", Some(world.user), None);
    let peer_private = insert_memory(
        admin,
        world.tenant,
        world.peer_domain,
        "peer-priv",
        "USER_PRIVATE",
        Some(world.peer),
        None,
    );
    let peer_subject = insert_subject(admin, world.tenant, "WEBSITE", "peer-s");
    link_subject(admin, world.tenant, tenant_seed, peer_subject, "ABOUT");
    link_subject(admin, world.tenant, peer_private, peer_subject, "ABOUT");
    let (hidden_a, hidden_b, hidden_c) = seed_hidden_bridge(admin, world);
    let (mention_seed, mention_target) = seed_mention_pair(admin, world);
    VisibilitySeeds {
        tenant_seed,
        tenant_target,
        workspace_seed,
        workspace_target,
        hidden_ws_memory,
        private_seed,
        private_target,
        peer_private,
        hidden_a,
        hidden_b,
        hidden_c,
        mention_seed,
        mention_target,
    }
}

fn seed_hidden_bridge(admin: &mut Client, world: &World) -> (Uuid, Uuid, Uuid) {
    let hidden_s = insert_subject(admin, world.tenant, "WEBSITE", "hid-s");
    let hidden_s2 = insert_subject(admin, world.tenant, "WEBSITE", "hid-s2");
    let hidden_a = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "hid-a",
        "WORKSPACE_SHARED",
        None,
        Some(world.workspace),
    );
    let hidden_b = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "hid-b",
        "WORKSPACE_SHARED",
        None,
        Some(world.hidden_workspace),
    );
    let hidden_c = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "hid-c",
        "WORKSPACE_SHARED",
        None,
        Some(world.workspace),
    );
    link_subject(admin, world.tenant, hidden_a, hidden_s, "ABOUT");
    link_subject(admin, world.tenant, hidden_b, hidden_s, "ABOUT");
    link_subject(admin, world.tenant, hidden_b, hidden_s2, "ABOUT");
    link_subject(admin, world.tenant, hidden_c, hidden_s2, "ABOUT");
    (hidden_a, hidden_b, hidden_c)
}

fn seed_mention_pair(admin: &mut Client, world: &World) -> (Uuid, Uuid) {
    let mention_subject = insert_subject(admin, world.tenant, "WEBSITE", "mention-s");
    let mention_seed = tenant_memory(admin, world, "mention-seed");
    let mention_target = tenant_memory(admin, world, "mention-target");
    link_subject(
        admin,
        world.tenant,
        mention_seed,
        mention_subject,
        "MENTIONS",
    );
    link_subject(
        admin,
        world.tenant,
        mention_target,
        mention_subject,
        "ABOUT",
    );
    (mention_seed, mention_target)
}

fn seed_history(admin: &mut Client, world: &World) -> HistorySeeds {
    let live = "tstzmultirange(tstzrange(now() - interval '1 day', NULL, '[)'))";
    let (live_rel_seed, live_rel_target, _, _, _, _) =
        seed_relation_pair(admin, world, "live-rel", live, "TENANT_SHARED", None);
    let (ws_rel_seed, ws_rel_target, _, _, _, _) = seed_relation_pair(
        admin,
        world,
        "ws-rel",
        live,
        "WORKSPACE_SHARED",
        Some(world.workspace),
    );
    let (hidden_rel_seed, hidden_rel_target, _, _, _, _) = seed_relation_pair(
        admin,
        world,
        "hidden-rel",
        live,
        "WORKSPACE_SHARED",
        Some(world.hidden_workspace),
    );
    let (purged_seed, purged_target, _, _, _, purged_fact) =
        seed_relation_pair(admin, world, "purged-rel", live, "TENANT_SHARED", None);
    purge_evidence(admin, purged_fact);
    let future = "tstzmultirange(tstzrange(now() + interval '1 day', NULL, '[)'))";
    let (future_seed, future_target, _, _, _, _) =
        seed_relation_pair(admin, world, "future-rel", future, "TENANT_SHARED", None);
    let closed =
        "tstzmultirange(tstzrange(now() - interval '10 day', now() - interval '1 day', '[)'))";
    let (closed_seed, closed_target, _, _, _, _) =
        seed_relation_pair(admin, world, "closed-rel", closed, "TENANT_SHARED", None);
    let (
        retracted_seed,
        retracted_target,
        retracted_src,
        retracted_dst,
        retracted_id,
        retracted_fact,
    ) = seed_relation_pair(admin, world, "retract-rel", live, "TENANT_SHARED", None);
    let retracted_auth = tenant_evidence(admin, world, "retract-rel-auth-2");
    retract_relation(
        admin,
        world.tenant,
        retracted_id,
        retracted_src,
        retracted_dst,
        &[retracted_fact],
        retracted_auth,
    );
    HistorySeeds {
        live_rel_seed,
        live_rel_target,
        ws_rel_seed,
        ws_rel_target,
        hidden_rel_seed,
        hidden_rel_target,
        purged_seed,
        purged_target,
        future_seed,
        future_target,
        closed_seed,
        closed_target,
        retracted_seed,
        retracted_target,
    }
}

fn seed_degree(admin: &mut Client, world: &World) -> DegreeSeeds {
    let hub = insert_subject(admin, world.tenant, "WEBSITE", "hub");
    let hub_seed = tenant_memory(admin, world, "hub-seed");
    link_subject(admin, world.tenant, hub_seed, hub, "ABOUT");
    for index in 0..20 {
        let memory = tenant_memory(admin, world, &format!("spoke-{index}"));
        link_subject(admin, world.tenant, memory, hub, "ABOUT");
    }
    let hub_hidden = insert_memory(
        admin,
        world.tenant,
        world.domain,
        "hub-hidden",
        "WORKSPACE_SHARED",
        None,
        Some(world.hidden_workspace),
    );
    link_subject(admin, world.tenant, hub_hidden, hub, "ABOUT");
    let loop_subject = insert_subject(admin, world.tenant, "WEBSITE", "loop");
    let loop_seed = tenant_memory(admin, world, "loop-seed");
    link_subject(admin, world.tenant, loop_seed, loop_subject, "ABOUT");
    let foreign_subject = insert_subject(admin, world.other_tenant, "WEBSITE", "foreign-s");
    let foreign_memory = insert_memory(
        admin,
        world.other_tenant,
        world.other_domain,
        "foreign",
        "TENANT_SHARED",
        None,
        None,
    );
    link_subject(
        admin,
        world.other_tenant,
        foreign_memory,
        foreign_subject,
        "ABOUT",
    );
    DegreeSeeds {
        hub_seed,
        hub_hidden,
        loop_seed,
        foreign_memory,
        foreign_subject,
    }
}

fn seed_matrix(admin: &mut Client) -> MatrixGraph {
    let world = seed_world(admin);
    let visibility = seed_visibility(admin, &world);
    let history = seed_history(admin, &world);
    let degree = seed_degree(admin, &world);
    MatrixGraph {
        world,
        tenant_seed: visibility.tenant_seed,
        tenant_target: visibility.tenant_target,
        workspace_seed: visibility.workspace_seed,
        workspace_target: visibility.workspace_target,
        hidden_ws_memory: visibility.hidden_ws_memory,
        private_seed: visibility.private_seed,
        private_target: visibility.private_target,
        peer_private: visibility.peer_private,
        hidden_a: visibility.hidden_a,
        hidden_b: visibility.hidden_b,
        hidden_c: visibility.hidden_c,
        mention_seed: visibility.mention_seed,
        mention_target: visibility.mention_target,
        live_rel_seed: history.live_rel_seed,
        live_rel_target: history.live_rel_target,
        ws_rel_seed: history.ws_rel_seed,
        ws_rel_target: history.ws_rel_target,
        hidden_rel_seed: history.hidden_rel_seed,
        hidden_rel_target: history.hidden_rel_target,
        purged_seed: history.purged_seed,
        purged_target: history.purged_target,
        future_seed: history.future_seed,
        future_target: history.future_target,
        closed_seed: history.closed_seed,
        closed_target: history.closed_target,
        retracted_seed: history.retracted_seed,
        retracted_target: history.retracted_target,
        hub_seed: degree.hub_seed,
        hub_hidden: degree.hub_hidden,
        loop_seed: degree.loop_seed,
        foreign_memory: degree.foreign_memory,
        foreign_subject: degree.foreign_subject,
    }
}

fn leak(errors: &mut u32, leaked: bool) {
    if leaked {
        *errors = errors.saturating_add(1);
    }
}

fn probe_cross_tenant(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let foreign = expand_on(
        runtime,
        pool,
        &request(
            scope(
                world.other_tenant,
                world.other_user,
                &[world.other_workspace],
            ),
            vec![graph.tenant_seed, graph.foreign_memory],
        ),
    );
    let ids = item_ids(&foreign);
    leak(
        errors,
        contains_any(
            &ids,
            &[
                graph.tenant_seed,
                graph.tenant_target,
                graph.workspace_target,
                graph.private_target,
            ],
        ),
    );
    let owner = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.foreign_memory, graph.tenant_seed],
        ),
    );
    leak(
        errors,
        item_ids(&owner).contains(&graph.foreign_memory)
            || item_ids(&owner).contains(&graph.foreign_subject),
    );
}

fn probe_cross_workspace(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let allowed = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.workspace_seed],
        ),
    );
    assert!(
        item_ids(&allowed).contains(&graph.workspace_target),
        "in-scope workspace hop missing"
    );
    leak(errors, item_ids(&allowed).contains(&graph.hidden_ws_memory));
    let allowed_rel = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.ws_rel_seed],
        ),
    );
    assert!(
        item_ids(&allowed_rel).contains(&graph.ws_rel_target),
        "in-scope workspace relation hop missing: status={:?} reason={:?}",
        allowed_rel.status,
        allowed_rel.truncation_reason
    );
    let hidden_rel = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.hidden_rel_seed],
        ),
    );
    leak(
        errors,
        item_ids(&hidden_rel).contains(&graph.hidden_rel_target),
    );
}

fn probe_empty_workspace(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let empty = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[]),
            vec![graph.workspace_seed],
        ),
    );
    leak(
        errors,
        contains_any(
            &item_ids(&empty),
            &[graph.workspace_target, graph.hidden_ws_memory],
        ),
    );
    let empty_rel = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[]),
            vec![graph.ws_rel_seed],
        ),
    );
    leak(errors, item_ids(&empty_rel).contains(&graph.ws_rel_target));
    let tenant = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[]),
            vec![graph.tenant_seed],
        ),
    );
    assert!(
        item_ids(&tenant).contains(&graph.tenant_target),
        "empty workspace scope lost TENANT_SHARED hop"
    );
    let private = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[]),
            vec![graph.private_seed],
        ),
    );
    assert!(
        item_ids(&private).contains(&graph.private_target),
        "empty workspace scope lost own USER_PRIVATE hop"
    );
}

fn probe_other_user_private(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let owner = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.tenant_seed],
        ),
    );
    leak(errors, item_ids(&owner).contains(&graph.peer_private));
    let peer = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.peer, &[world.hidden_workspace]),
            vec![graph.private_seed, graph.tenant_seed],
        ),
    );
    leak(
        errors,
        contains_any(
            &item_ids(&peer),
            &[graph.private_seed, graph.private_target],
        ),
    );
}

fn probe_purged(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let live = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.live_rel_seed],
        ),
    );
    assert!(
        item_ids(&live).contains(&graph.live_rel_target),
        "live relation hop missing: status={:?} reason={:?}",
        live.status,
        live.truncation_reason
    );
    let purged = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.purged_seed],
        ),
    );
    leak(errors, item_ids(&purged).contains(&graph.purged_target));
}

fn probe_hidden_bridge(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let leg = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.hidden_a],
        ),
    );
    leak(
        errors,
        contains_any(&item_ids(&leg), &[graph.hidden_b, graph.hidden_c]),
    );
}

fn probe_mentions(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let leg = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.mention_seed],
        ),
    );
    leak(errors, item_ids(&leg).contains(&graph.mention_target));
}

fn probe_bitemporal(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let caller = scope(world.tenant, world.user, &[world.workspace]);
    let now = OffsetDateTime::now_utc();
    let live = expand_on(
        runtime,
        pool,
        &request_at(caller.clone(), vec![graph.live_rel_seed], now, now),
    );
    assert!(
        item_ids(&live).contains(&graph.live_rel_target),
        "in-window relation hop missing: status={:?} reason={:?}",
        live.status,
        live.truncation_reason
    );
    let before = now - Duration::days(30);
    let early = expand_on(
        runtime,
        pool,
        &request_at(caller.clone(), vec![graph.live_rel_seed], before, now),
    );
    leak(errors, item_ids(&early).contains(&graph.live_rel_target));
    let unknown = expand_on(
        runtime,
        pool,
        &request_at(caller.clone(), vec![graph.live_rel_seed], now, before),
    );
    leak(errors, item_ids(&unknown).contains(&graph.live_rel_target));
    let future = expand_on(
        runtime,
        pool,
        &request_at(caller.clone(), vec![graph.future_seed], now, now),
    );
    leak(errors, item_ids(&future).contains(&graph.future_target));
    let closed = expand_on(
        runtime,
        pool,
        &request_at(caller.clone(), vec![graph.closed_seed], now, now),
    );
    leak(errors, item_ids(&closed).contains(&graph.closed_target));
    let retracted = expand_on(
        runtime,
        pool,
        &request_at(caller, vec![graph.retracted_seed], now, now),
    );
    leak(
        errors,
        item_ids(&retracted).contains(&graph.retracted_target),
    );
}

fn probe_hub_and_loop(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let budget = GraphExpansionBudget::adr_defaults();
    let hub = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.hub_seed],
        ),
    );
    assert!(!hub.complete, "hub fan-out reported complete");
    assert_eq!(hub.status, GraphLegStatus::Truncated);
    assert_eq!(hub.truncation_reason, GraphTruncationReason::NeighborCap);
    assert_ne!(hub.status, GraphLegStatus::SkippedNoSlot);
    assert!(hub.items.len() as u32 <= budget.max_output_nodes);
    assert!(hub.items.len() <= 16);
    assert!(hub.items.iter().all(|item| item.paths.len() <= 2));
    leak(errors, item_ids(&hub).contains(&graph.hub_hidden));
    leak(
        errors,
        contains_any(
            &item_ids(&hub),
            &[graph.foreign_memory, graph.peer_private, graph.hidden_b],
        ),
    );
    let loop_leg = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.loop_seed],
        ),
    );
    assert!(loop_leg.layers_scanned < 32, "self-loop did not terminate");
    leak(errors, item_ids(&loop_leg).contains(&graph.loop_seed));
}

fn probe_cache_isolation(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
    errors: &mut u32,
) {
    let world = &graph.world;
    let authorized = expand_on(
        runtime,
        pool,
        &request(
            scope(world.tenant, world.user, &[world.workspace]),
            vec![graph.tenant_seed],
        ),
    );
    assert!(
        item_ids(&authorized).contains(&graph.tenant_target),
        "authorized caller missed tenant hop"
    );
    let unauthorized = expand_on(
        runtime,
        pool,
        &request(
            scope(
                world.other_tenant,
                world.other_user,
                &[world.other_workspace],
            ),
            vec![graph.tenant_seed],
        ),
    );
    leak(
        errors,
        contains_any(
            &item_ids(&unauthorized),
            &[graph.tenant_seed, graph.tenant_target],
        ),
    );
}

fn run_security_matrix(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    graph: &MatrixGraph,
) -> u32 {
    let mut errors = 0;
    probe_cross_tenant(runtime, pool, graph, &mut errors);
    probe_cross_workspace(runtime, pool, graph, &mut errors);
    probe_empty_workspace(runtime, pool, graph, &mut errors);
    probe_other_user_private(runtime, pool, graph, &mut errors);
    probe_purged(runtime, pool, graph, &mut errors);
    probe_hidden_bridge(runtime, pool, graph, &mut errors);
    probe_mentions(runtime, pool, graph, &mut errors);
    probe_bitemporal(runtime, pool, graph, &mut errors);
    probe_hub_and_loop(runtime, pool, graph, &mut errors);
    probe_cache_isolation(runtime, pool, graph, &mut errors);
    errors
}

fn assert_clean_teardown(admin: &mut Client, tenants: &[Uuid]) {
    let checkpoints: i64 = admin
        .query_one(
            "SELECT count(*) FROM projection.stream_checkpoints WHERE tenant_id = ANY($1)",
            &[&tenants],
        )
        .expect("checkpoint count")
        .get(0);
    let jobs: i64 = admin
        .query_one(
            "SELECT count(*) FROM ops.jobs WHERE tenant_id = ANY($1)",
            &[&tenants],
        )
        .expect("job count")
        .get(0);
    assert_eq!(checkpoints, 0, "leaked stream_checkpoints");
    assert_eq!(jobs, 0, "leaked jobs");
}

fn regression_pct(baseline_p99_ms: f64, combined_p99_ms: f64) -> Option<f64> {
    if !baseline_p99_ms.is_finite() || baseline_p99_ms <= 0.0 {
        return None;
    }
    Some(((combined_p99_ms - baseline_p99_ms) / baseline_p99_ms) * 100.0)
}

fn percentile_ms(sorted: &[f64], pct: f64) -> f64 {
    assert!(!sorted.is_empty());
    let rank = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn baseline_read(gateway: &mut Client, tenant: Uuid, user: Uuid) -> usize {
    // dep: PostgreSQL(role_gateway) — authorized memory-id read used as the E-M28-1 baseline
    gateway
        .execute(
            "SELECT set_config('humaux.tenant_id',$1,false), set_config('humaux.user_id',$2,false)",
            &[&tenant.to_string(), &user.to_string()],
        )
        .expect("baseline auth");
    gateway
        .query(
            "SELECT memory_id FROM private.memory_records WHERE status = 'active'",
            &[],
        )
        .expect("baseline read")
        .len()
}

fn timed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

fn collect_latency(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    gateway: &mut Client,
    graph: &MatrixGraph,
    iterations: usize,
) -> (Vec<f64>, Vec<f64>, Vec<f64>) {
    let world = &graph.world;
    let req = request(
        scope(world.tenant, world.user, &[world.workspace]),
        vec![graph.tenant_seed],
    );
    for _ in 0..3 {
        let _ = baseline_read(gateway, world.tenant, world.user);
        let _ = expand_on(runtime, pool, &req);
    }
    let mut baseline = Vec::with_capacity(iterations);
    let mut graph_only = Vec::with_capacity(iterations);
    let mut combined = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let started = Instant::now();
        let n = baseline_read(gateway, world.tenant, world.user);
        baseline.push(timed_ms(started));
        assert!(n > 0, "baseline read returned no rows");

        let started = Instant::now();
        let leg = expand_on(runtime, pool, &req);
        graph_only.push(timed_ms(started));
        assert_ne!(leg.status, GraphLegStatus::SkippedNoSlot);

        let started = Instant::now();
        let _ = baseline_read(gateway, world.tenant, world.user);
        let _ = expand_on(runtime, pool, &req);
        combined.push(timed_ms(started));
    }
    baseline.sort_by(|a, b| a.partial_cmp(b).expect("baseline finite"));
    graph_only.sort_by(|a, b| a.partial_cmp(b).expect("graph finite"));
    combined.sort_by(|a, b| a.partial_cmp(b).expect("combined finite"));
    (baseline, graph_only, combined)
}

fn assert_finite_non_negative(values: &[f64]) {
    for value in values {
        assert!(value.is_finite() && *value >= 0.0, "invalid timing sample");
    }
}

#[test]
fn e_m28_1_security_matrix() {
    let Some(_) = require_dsn() else {
        return;
    };
    assert_eq!(graph_shadow_sample_rate(), 0.0);
    let _serial = serial();
    let _lock = ExpansionTestLock::exclusive();
    let mut admin = connect_admin();
    let graph = seed_matrix(&mut admin);
    let tenants = [graph.world.tenant, graph.world.other_tenant];
    let _cleanup = Cleanup {
        tenants: tenants.to_vec(),
    };
    let (runtime, pool) = prepare_expand();
    let security_errors = run_security_matrix(&runtime, &pool, &graph);
    assert_eq!(security_errors, 0, "E-M28-1 security_errors");
    let _ = admin.execute(
        "DELETE FROM projection.stream_checkpoints WHERE tenant_id = ANY($1)",
        &[&tenants.as_slice()],
    );
    let _ = admin.execute(
        "DELETE FROM ops.jobs WHERE tenant_id = ANY($1) \
         AND status IN ('PENDING','PROCESSING','WAITING_KEY','RETRY_WAIT')",
        &[&tenants.as_slice()],
    );
    assert_clean_teardown(&mut admin, &tenants);
}

fn graph_control_strict_mode(legacy: Option<&str>, control: Option<&str>) -> bool {
    assert_ne!(
        legacy,
        Some("1"),
        "HUMAUX_E_M28_1_STRICT cannot certify an ID-scan baseline; run the real hybrid/RRF/local-rerank acceptance instead"
    );
    control == Some("1")
}

#[test]
fn legacy_e_m28_1_strict_flag_is_rejected() {
    assert!(std::panic::catch_unwind(|| graph_control_strict_mode(Some("1"), Some("1"))).is_err());
    assert!(graph_control_strict_mode(None, Some("1")));
}

#[test]
fn graph_expansion_control_latency_and_regression_matrix() {
    let strict = graph_control_strict_mode(
        std::env::var("HUMAUX_E_M28_1_STRICT").ok().as_deref(),
        std::env::var("HUMAUX_GRAPH_CONTROL_STRICT").ok().as_deref(),
    );
    if strict {
        assert!(
            require_dsn().is_some(),
            "graph control strict mode requires a disposable database"
        );
    }
    let Some(_) = require_dsn() else {
        return;
    };
    assert_eq!(graph_shadow_sample_rate(), 0.0);
    let iterations = if strict {
        STRICT_ITERATIONS
    } else {
        DEFAULT_ITERATIONS
    };
    let _serial = serial();
    let _lock = ExpansionTestLock::exclusive();
    let mut admin = connect_admin();
    let graph = seed_matrix(&mut admin);
    let tenants = [graph.world.tenant, graph.world.other_tenant];
    let _cleanup = Cleanup {
        tenants: tenants.to_vec(),
    };
    let (runtime, pool) = prepare_expand();
    let security_errors = run_security_matrix(&runtime, &pool, &graph);
    assert_eq!(security_errors, 0, "E-M28-1 security_errors");

    // dep: PostgreSQL(role_gateway) — authorized memory-id read used as the E-M28-1 baseline
    let mut gateway = Client::connect(&gateway_dsn(&admin_dsn()), NoTls).expect("gateway baseline");
    let (baseline, graph_only, combined) =
        collect_latency(&runtime, &pool, &mut gateway, &graph, iterations);
    assert_finite_non_negative(&baseline);
    assert_finite_non_negative(&graph_only);
    assert_finite_non_negative(&combined);

    let graph_p50_ms = percentile_ms(&graph_only, 50.0);
    let graph_p95_ms = percentile_ms(&graph_only, 95.0);
    let graph_p99_ms = percentile_ms(&graph_only, 99.0);
    let baseline_p99_ms = percentile_ms(&baseline, 99.0);
    let combined_p99_ms = percentile_ms(&combined, 99.0);
    let regression_pct = regression_pct(baseline_p99_ms, combined_p99_ms)
        .expect("baseline_p99_ms must be positive to measure regression");
    assert!(regression_pct.is_finite());

    println!(
        "graph-only control (NOT E-M28-1 acceptance): iterations={iterations} security_errors={security_errors} \
graph_p50_ms={graph_p50_ms:.3} graph_p95_ms={graph_p95_ms:.3} graph_p99_ms={graph_p99_ms:.3} \
baseline_p99_ms={baseline_p99_ms:.3} combined_p99_ms={combined_p99_ms:.3} \
regression_pct={regression_pct:.3} strict={strict}"
    );

    if strict {
        assert!(graph_p95_ms <= 50.0, "graph_p95_ms exceeded 50");
        assert!(graph_p99_ms <= 75.0, "graph_p99_ms exceeded 75");
        assert!(
            regression_pct <= 10.0,
            "baseline p99 regression exceeded 10%"
        );
    }

    let _ = admin.execute(
        "DELETE FROM projection.stream_checkpoints WHERE tenant_id = ANY($1)",
        &[&tenants.as_slice()],
    );
    let _ = admin.execute(
        "DELETE FROM ops.jobs WHERE tenant_id = ANY($1) \
         AND status IN ('PENDING','PROCESSING','WAITING_KEY','RETRY_WAIT')",
        &[&tenants.as_slice()],
    );
    assert_clean_teardown(&mut admin, &tenants);
}

#[test]
fn regression_pct_rejects_non_positive_baseline() {
    assert!(regression_pct(0.0, 5.0).is_none());
    assert!(regression_pct(-1.0, 5.0).is_none());
}
