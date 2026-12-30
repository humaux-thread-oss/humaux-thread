//! `adapters::tests::graph_analysis` — M28-C2b/C2c checks deterministic petgraph analysis, capacity refusal, advisory-lock contention, watermark invalidation, hidden-member serve-time suppression, tenant/scope isolation, PostgreSQL pressure yield, and C-M28-6 rollup snapshot pins.
//! Depends-on: crates=[humaux-adapters, humaux-domain, postgres, sqlx, tokio, uuid]; services=[PostgreSQL(owner) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots] w=[control.private_reasoning_domains, control.tenants, control.users, control.workspaces, private.evidence_objects, private.graph_snapshots, private.memory_evidence, private.memory_records, private.memory_subjects, private.subjects, projection.stream_checkpoints], PostgreSQL(role_consolidation_worker) r=[private.graph_snapshots, private.memory_records, private.memory_subjects, projection.stream_checkpoints], PostgreSQL(role_gateway) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots, private.memory_evidence, private.memory_records, private.memory_subjects, private.subjects]]; env=[HUMAUX_REQUIRE_DB, HUMAUX_TEST_PG_DSN]; modules=[adapters::graph_analysis, adapters::graph_snapshot_repo, domain::error, domain::lifecycle_types]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; same input and fixed seed reproduce manifest and summary digests; INCOMPLETE never becomes READY; a hidden member leaks no name or field; pressure yield writes no snapshot; a rollup pin rejects BUILDING, STALE, INCOMPLETE, cross-tenant, wrong-scope, and obsolete-watermark snapshots]
//! Spec: ADR-0147; Baseline §6.2.2; §78.2

use humaux_adapters::graph_analysis::{
    GraphAnalysisBudget, GraphEdge, GraphNode, analyze_authorized_graph,
};
use humaux_adapters::graph_snapshot_repo::{
    GraphSnapshotJobOutcome, GraphSnapshotPressureBudget, build_graph_snapshot,
    invalidate_stale_snapshots, rollup_manifest_hash_with_snapshot_pin,
    run_bounded_graph_snapshot_job, run_bounded_graph_snapshot_job_with_pressure,
    serve_ready_snapshot, try_graph_snapshot_slot, validate_rollup_snapshot_pin_in_txn,
};
use humaux_domain::GraphSnapshotScopeKind;
use humaux_domain::error::ErrorCode;
use postgres::{Client, NoTls};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct World {
    tenant: Uuid,
    other: Uuid,
    user: Uuid,
    other_user: Uuid,
    workspace: Uuid,
    memory_a: Uuid,
    memory_b: Uuid,
    memory_private: Uuid,
    memory_workspace: Uuid,
    subject: Uuid,
    subject_name: String,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "graph_analysis must run on a disposable database"
    );
    Some(dsn)
}

fn connect() -> Option<Client> {
    let Some(dsn) = dsn() else {
        if std::env::var("HUMAUX_REQUIRE_DB").as_deref() == Ok("1") {
            panic!("HUMAUX_REQUIRE_DB=1 requires isolated HUMAUX_TEST_PG_DSN");
        }
        return None;
    };
    // dep: PostgreSQL(owner) — the disposable database named by HUMAUX_TEST_PG_DSN.
    Some(Client::connect(&dsn, NoTls).expect("connect disposable database"))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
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

fn insert_memory(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    title: &str,
    visibility: &str,
    user: Option<Uuid>,
    workspace: Option<Uuid>,
) -> Uuid {
    admin.batch_execute("BEGIN").expect("begin memory seed");
    let evidence: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,visibility_user_id,visibility_workspace_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'INTERNAL','DirectUserInput',$3,$4,$5,$6) \
             RETURNING evidence_id",
            &[&tenant, &title, &visibility, &user, &workspace, &domain],
        )
        .expect("evidence")
        .get(0);
    let memory: Uuid = admin
        .query_one(
            "INSERT INTO private.memory_records(tenant_id,memory_type,content,visibility_class,visibility_user_id,visibility_workspace_id,authority_class,confidence,status,asserted_at) \
             VALUES ($1,'NOTE',jsonb_build_object('title',$2::text),$3,$4,$5,'PrivateKnowledge',0.9,'active',now()) \
             RETURNING memory_id",
            &[&tenant, &title, &visibility, &user, &workspace],
        )
        .expect("memory")
        .get(0);
    admin
        .execute(
            "INSERT INTO private.memory_evidence(memory_id,evidence_id,role,ordinal) VALUES ($1,$2,'PRIMARY',0)",
            &[&memory, &evidence],
        )
        .expect("memory evidence");
    admin.batch_execute("COMMIT").expect("commit memory seed");
    memory
}

fn seed(admin: &mut Client) -> World {
    let tenant = Uuid::now_v7();
    let other = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO control.tenants(tenant_id,name,state) VALUES ($1,'m28-c2b','ACTIVE'), ($2,'m28-c2b-b','ACTIVE')",
            &[&tenant, &other],
        )
        .expect("tenants");
    let user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("user")
        .get(0);
    let other_user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("other user")
        .get(0);
    let domain = insert_domain(admin, tenant, user, "m28-c2b");
    let workspace: Uuid = admin
        .query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'m28-c2b') RETURNING workspace_id",
            &[&tenant],
        )
        .expect("workspace")
        .get(0);
    let subject_name = "Visible Subject".to_string();
    let subject: Uuid = admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,'PERSON',$2) RETURNING subject_id",
            &[&tenant, &subject_name],
        )
        .expect("subject")
        .get(0);
    let memory_a = insert_memory(admin, tenant, domain, "alpha", "TENANT_SHARED", None, None);
    let memory_b = insert_memory(admin, tenant, domain, "beta", "TENANT_SHARED", None, None);
    let memory_private = insert_memory(
        admin,
        tenant,
        domain,
        "secret-private",
        "USER_PRIVATE",
        Some(other_user),
        None,
    );
    let memory_workspace = insert_memory(
        admin,
        tenant,
        domain,
        "workspace-note",
        "WORKSPACE_SHARED",
        None,
        Some(workspace),
    );
    admin
        .execute(
            "INSERT INTO private.memory_subjects(tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) \
             VALUES ($1,$2,$3,'ABOUT','DECLARED',10000), ($1,$4,$3,'ABOUT','DECLARED',10000)",
            &[&tenant, &memory_a, &subject, &memory_b],
        )
        .expect("memory subjects");
    World {
        tenant,
        other,
        user,
        other_user,
        workspace,
        memory_a,
        memory_b,
        memory_private,
        memory_workspace,
        subject,
        subject_name,
    }
}

async fn pool() -> sqlx::Pool<sqlx::Postgres> {
    let dsn = dsn().expect("dsn");
    // dep: PostgreSQL(owner) — sqlx pool on the disposable database named by HUMAUX_TEST_PG_DSN.
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&dsn)
        .await
        .expect("pool")
}

async fn as_role(txn: &mut sqlx::Transaction<'_, sqlx::Postgres>, role: &str, tenant: Uuid) {
    // dep: PostgreSQL(any) — switch from the fixture owner to the exact runtime role under test.
    sqlx::query(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut **txn)
        .await
        .unwrap_or_else(|err| panic!("set {role}: {err}"));
    sqlx::query("SELECT set_config('humaux.tenant_id',$1,true)")
        .bind(tenant.to_string())
        .execute(&mut **txn)
        .await
        .expect("tenant guc");
}

fn member_ids(admin: &mut Client, snapshot_id: Uuid) -> Vec<Uuid> {
    admin
        .query(
            "SELECT member_id FROM private.graph_community_members WHERE snapshot_id = $1",
            &[&snapshot_id],
        )
        .expect("members")
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

struct CheckpointCleanup {
    tenant: Uuid,
}

impl CheckpointCleanup {
    fn arm(tenant: Uuid) -> Self {
        Self { tenant }
    }

    fn delete_now(&self, admin: &mut Client) {
        admin
            .execute(
                "DELETE FROM projection.stream_checkpoints WHERE tenant_id = $1",
                &[&self.tenant],
            )
            .expect("delete checkpoint");
    }
}

impl Drop for CheckpointCleanup {
    fn drop(&mut self) {
        let Some(dsn) = dsn() else {
            return;
        };
        // dep: PostgreSQL(owner) — delete the throwaway tenant checkpoint on success and panic.
        if let Ok(mut admin) = Client::connect(&dsn, NoTls) {
            let _ = admin.execute(
                "DELETE FROM projection.stream_checkpoints WHERE tenant_id = $1",
                &[&self.tenant],
            );
        }
    }
}

fn summary_digest(admin: &mut Client, snapshot_id: Uuid) -> String {
    admin
        .query_one(
            "SELECT summary_digest FROM private.graph_communities WHERE snapshot_id = $1 ORDER BY community_ordinal LIMIT 1",
            &[&snapshot_id],
        )
        .expect("digest")
        .get(0)
}

async fn build_ready(
    tenant: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    seed: i64,
) -> (Uuid, String) {
    let pool = pool().await;
    // dep: PostgreSQL(owner) — begin the consolidation-worker snapshot build transaction.
    let mut txn = pool.begin().await.expect("txn");
    as_role(&mut txn, "role_consolidation_worker", tenant).await;
    let outcome = build_graph_snapshot(
        &mut txn,
        tenant,
        scope_kind,
        scope_id,
        GraphAnalysisBudget::default(),
        seed,
    )
    .await
    .expect("build");
    txn.commit().await.expect("commit");
    match outcome {
        GraphSnapshotJobOutcome::Ready {
            snapshot_id,
            manifest_sha256,
        } => (snapshot_id, manifest_sha256),
        other => panic!("expected ready, got {other:?}"),
    }
}

#[test]
fn m28_c2b_deterministic_wcc_cycle_and_digest() {
    let node_a = GraphNode {
        kind: "MEMORY",
        id: Uuid::from_u128(2),
    };
    let node_b = GraphNode {
        kind: "MEMORY",
        id: Uuid::from_u128(1),
    };
    let node_c = GraphNode {
        kind: "SUBJECT",
        id: Uuid::from_u128(3),
    };
    let nodes = [node_a, node_b, node_c];
    let edges = [
        GraphEdge {
            src: node_a,
            dst: node_c,
        },
        GraphEdge {
            src: node_c,
            dst: node_b,
        },
        GraphEdge {
            src: node_b,
            dst: node_a,
        },
    ];
    let budget = GraphAnalysisBudget::default();
    let first = analyze_authorized_graph(&nodes, &edges, budget, 42);
    let second = analyze_authorized_graph(&nodes, &edges, budget, 42);
    assert_eq!(first.manifest_sha256, second.manifest_sha256);
    assert_eq!(first.communities, second.communities);
    assert!(first.has_cycle);
    assert_eq!(first.communities.len(), 1);
    assert_eq!(
        first.communities[0].summary_digest,
        second.communities[0].summary_digest
    );
}

#[test]
fn m28_c2b_capacity_refusal_never_ready() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — begin the capacity-refusal snapshot transaction.
        let mut txn = pool.begin().await.expect("txn");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        let budget = GraphAnalysisBudget {
            max_bytes: 1,
            max_nodes: 1,
            max_edges: 1,
            max_path_depth: 2,
        };
        let outcome = build_graph_snapshot(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            budget,
            7,
        )
        .await
        .expect("build");
        let GraphSnapshotJobOutcome::CapacityRefused { snapshot_id } = outcome else {
            panic!("expected capacity refusal, got {outcome:?}");
        };
        let row = sqlx::query(
            "SELECT state, completeness FROM private.graph_snapshots WHERE snapshot_id = $1",
        )
        .bind(snapshot_id)
        .fetch_one(&mut *txn)
        .await
        .expect("row");
        let state: String = sqlx::Row::get(&row, "state");
        let completeness: String = sqlx::Row::get(&row, "completeness");
        assert_ne!(state, "READY");
        assert_eq!(completeness, "INCOMPLETE");
        txn.commit().await.expect("commit");
    });
}

#[test]
fn m28_c2b_single_concurrency_second_job_skips() {
    let Some(_) = connect() else {
        return;
    };
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — hold the graph-analysis advisory lock in the first transaction.
        let mut first = pool.begin().await.expect("first");
        assert!(try_graph_snapshot_slot(&mut first).await.expect("lock"));
        // dep: PostgreSQL(owner) — second transaction must observe the held advisory lock.
        let mut second = pool.begin().await.expect("second");
        assert!(!try_graph_snapshot_slot(&mut second).await.expect("busy"));
        let tenant = Uuid::now_v7();
        let user = Uuid::now_v7();
        let skipped = run_bounded_graph_snapshot_job(
            &mut second,
            tenant,
            GraphSnapshotScopeKind::User,
            user,
            GraphAnalysisBudget::default(),
            1,
        )
        .await
        .expect("second job");
        assert_eq!(skipped, GraphSnapshotJobOutcome::SkippedBusy);
        first.rollback().await.expect("rollback");
        second.rollback().await.expect("rollback 2");
    });
}

#[test]
fn m28_c2b_ready_digest_reproducible_and_watermark_stale() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let (snapshot_id, snapshot_b) = runtime().block_on(async {
        let (snapshot_id, manifest_sha256) =
            build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 42).await;
        let (snapshot_b, manifest_b) =
            build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 42).await;
        assert_eq!(manifest_sha256, manifest_b);
        (snapshot_id, snapshot_b)
    });
    assert_eq!(
        summary_digest(&mut admin, snapshot_id),
        summary_digest(&mut admin, snapshot_b)
    );
    admin
        .execute(
            "INSERT INTO projection.stream_checkpoints(\
                tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,issued_highwater\
             ) VALUES ($1,'USER',$2,'memory','dense','1',9)",
            &[&world.tenant, &world.user],
        )
        .expect("checkpoint");
    let cleanup = CheckpointCleanup::arm(world.tenant);
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — begin watermark invalidation under the consolidation-worker role.
        let mut txn = pool.begin().await.expect("invalidate");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        let changed = invalidate_stale_snapshots(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            GraphAnalysisBudget::default(),
        )
        .await
        .expect("invalidate");
        assert!(changed >= 1);
        let reason: String = sqlx::query_scalar(
            "SELECT invalidated_reason FROM private.graph_snapshots WHERE snapshot_id = $1",
        )
        .bind(snapshot_id)
        .fetch_one(&mut *txn)
        .await
        .expect("reason");
        let state: String =
            sqlx::query_scalar("SELECT state FROM private.graph_snapshots WHERE snapshot_id = $1")
                .bind(snapshot_id)
                .fetch_one(&mut *txn)
                .await
                .expect("state");
        assert_eq!(state, "STALE");
        assert!(!reason.trim().is_empty());
        txn.commit().await.expect("commit invalidate");
    });
    cleanup.delete_now(&mut admin);
    let left: i64 = admin
        .query_one(
            "SELECT count(*) FROM projection.stream_checkpoints WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect("checkpoint count")
        .get(0);
    assert_eq!(left, 0);
}

#[test]
fn m28_c2b_hidden_member_serve_time_negative() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let snapshot_id = runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — begin the READY snapshot used by the hidden-member serve check.
        let mut txn = pool.begin().await.expect("txn");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        let outcome = build_graph_snapshot(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            GraphAnalysisBudget::default(),
            42,
        )
        .await
        .expect("build");
        txn.commit().await.expect("commit");
        let GraphSnapshotJobOutcome::Ready { snapshot_id, .. } = outcome else {
            panic!("expected ready, got {outcome:?}");
        };
        snapshot_id
    });
    admin
        .execute(
            "UPDATE private.memory_records SET status = 'revoked' WHERE memory_id = $1",
            &[&world.memory_a],
        )
        .expect("hide member");
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — serve the READY snapshot as role_gateway after the member hide.
        let mut txn = pool.begin().await.expect("serve");
        as_role(&mut txn, "role_gateway", world.tenant).await;
        let served = serve_ready_snapshot(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            snapshot_id,
        )
        .await
        .expect("serve");
        let rendered = format!("{served:?}");
        assert!(!rendered.contains(&world.subject_name));
        assert!(!rendered.contains(&world.memory_a.to_string()));
        assert!(
            served
                .communities
                .iter()
                .any(|community| community.suppressed)
        );
        for community in &served.communities {
            if community.suppressed {
                assert!(community.summary_digest.is_none());
                assert!(community.members.is_empty());
            }
            for member in &community.members {
                assert_ne!(member.member_id, world.memory_a);
                assert_ne!(
                    member.released_name.as_deref(),
                    Some(world.subject_name.as_str())
                );
            }
        }
        txn.commit().await.expect("commit serve");
    });
}

#[test]
fn m28_c2b_tenant_and_scope_isolation() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let user_snapshot = runtime().block_on(async {
        build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 1)
            .await
            .0
    });
    let members = member_ids(&mut admin, user_snapshot);
    assert!(members.contains(&world.memory_a));
    assert!(members.contains(&world.memory_b));
    assert!(members.contains(&world.subject));
    assert!(!members.contains(&world.memory_private));
    assert!(!members.contains(&world.memory_workspace));

    let workspace_snapshot = runtime().block_on(async {
        build_ready(
            world.tenant,
            GraphSnapshotScopeKind::Workspace,
            world.workspace,
            1,
        )
        .await
        .0
    });
    let workspace_members = member_ids(&mut admin, workspace_snapshot);
    assert!(workspace_members.contains(&world.memory_workspace));
    assert!(!workspace_members.contains(&world.memory_private));

    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — foreign-tenant gateway read must see zero snapshot rows.
        let mut txn = pool.begin().await.expect("foreign");
        as_role(&mut txn, "role_gateway", world.other).await;
        let seen: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM private.graph_snapshots WHERE snapshot_id = $1",
        )
        .bind(user_snapshot)
        .fetch_one(&mut *txn)
        .await
        .expect("foreign count");
        assert_eq!(seen, 0);
        txn.commit().await.expect("commit foreign");
        let _ = world.other_user;
    });
}

#[test]
fn m28_c2b_merged_and_mention_subjects_stay_out_of_export() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let merged: Uuid = admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) \
             VALUES ($1,'PERSON','Merged Away') RETURNING subject_id",
            &[&world.tenant],
        )
        .expect("merged subject")
        .get(0);
    admin
        .execute(
            "UPDATE private.subjects SET merged_into = $1 WHERE subject_id = $2",
            &[&world.subject, &merged],
        )
        .expect("merge subject");
    let mentioned: Uuid = admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) \
             VALUES ($1,'PERSON','Mention Only') RETURNING subject_id",
            &[&world.tenant],
        )
        .expect("mention subject")
        .get(0);
    admin
        .execute(
            "INSERT INTO private.memory_subjects(tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) \
             VALUES ($1,$2,$3,'ABOUT','DECLARED',10000), ($1,$2,$4,'MENTIONS','DECLARED',10000)",
            &[&world.tenant, &world.memory_a, &merged, &mentioned],
        )
        .expect("non-export links");
    let snapshot_id = runtime().block_on(async {
        build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 3)
            .await
            .0
    });
    let members = member_ids(&mut admin, snapshot_id);
    assert!(members.contains(&world.subject));
    assert!(!members.contains(&merged));
    assert!(!members.contains(&mentioned));
    let counts = admin
        .query_one(
            "SELECT node_count, edge_count FROM private.graph_snapshots WHERE snapshot_id = $1",
            &[&snapshot_id],
        )
        .expect("counts");
    let node_count: i32 = counts.get(0);
    let edge_count: i32 = counts.get(1);
    assert_eq!(node_count, 3);
    assert_eq!(edge_count, 2);
}

fn snapshot_count(admin: &mut Client, tenant: Uuid) -> i64 {
    admin
        .query_one(
            "SELECT count(*) FROM private.graph_snapshots WHERE tenant_id = $1",
            &[&tenant],
        )
        .expect("snapshot count")
        .get(0)
}

fn insert_snapshot_row(
    admin: &mut Client,
    tenant: Uuid,
    scope_id: Uuid,
    completeness: &str,
    state: &str,
    watermark: i64,
) -> Uuid {
    let snapshot_id: Uuid = admin
        .query_one(
            "INSERT INTO private.graph_snapshots(\
                tenant_id,scope_kind,scope_id,input_watermark,valid_at,known_at,\
                algorithm,algorithm_version,fixed_seed,node_count,edge_count,completeness,state,\
                manifest_sha256\
             ) VALUES ($1,'USER',$2,$3,now(),now(),'petgraph_wcc_v1','1',1,0,0,$4,'BUILDING',$5) \
             RETURNING snapshot_id",
            &[
                &tenant,
                &scope_id,
                &watermark,
                &completeness,
                &"ab".repeat(32),
            ],
        )
        .expect("insert snapshot")
        .get(0);
    if state == "STALE" {
        admin
            .execute(
                "UPDATE private.graph_snapshots \
                 SET state = 'STALE', invalidated_reason = 'FIXTURE' \
                 WHERE snapshot_id = $1",
                &[&snapshot_id],
            )
            .expect("mark stale");
    } else {
        assert_eq!(state, "BUILDING");
    }
    snapshot_id
}

#[test]
fn m28_c2c_pressure_yield_writes_no_snapshot() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let before = snapshot_count(&mut admin, world.tenant);
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — begin the pressure-yield snapshot transaction.
        let mut txn = pool.begin().await.expect("txn");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        let invalid = run_bounded_graph_snapshot_job_with_pressure(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            GraphAnalysisBudget::default(),
            GraphSnapshotPressureBudget {
                max_active_backends: 0,
            },
            1,
        )
        .await;
        assert_eq!(invalid, Err(ErrorCode::InvalidInput));
        let outcome = run_bounded_graph_snapshot_job_with_pressure(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            GraphAnalysisBudget::default(),
            GraphSnapshotPressureBudget {
                max_active_backends: 1,
            },
            1,
        )
        .await
        .expect("pressure job");
        match outcome {
            GraphSnapshotJobOutcome::YieldedBackpressure {
                active_backends,
                limit,
            } => {
                assert!(active_backends >= 1);
                assert_eq!(limit, 1);
            }
            other => panic!("expected pressure yield, got {other:?}"),
        }
        txn.commit().await.expect("commit");
    });
    assert_eq!(snapshot_count(&mut admin, world.tenant), before);
}

#[test]
fn m28_c2c_ready_pin_binds_rollup_manifest_hash() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let (snapshot_id, manifest_sha256) = runtime().block_on(async {
        build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 11).await
    });
    let pin = runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — validate the READY rollup pin under the consolidation-worker role.
        let mut txn = pool.begin().await.expect("pin");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        let pin = validate_rollup_snapshot_pin_in_txn(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            snapshot_id,
        )
        .await
        .expect("ready pin");
        txn.commit().await.expect("commit pin");
        pin
    });
    assert_eq!(pin.snapshot_id, snapshot_id);
    assert_eq!(pin.manifest_sha256, manifest_sha256);
    assert_eq!(pin.scope_kind, GraphSnapshotScopeKind::User);
    assert_eq!(pin.scope_id, world.user);
    let base = [3u8; 32];
    let first = rollup_manifest_hash_with_snapshot_pin(&base, &pin);
    let second = rollup_manifest_hash_with_snapshot_pin(&base, &pin);
    assert_eq!(first, second);
    let mut other_snapshot = pin.clone();
    other_snapshot.snapshot_id = Uuid::now_v7();
    assert_ne!(
        first,
        rollup_manifest_hash_with_snapshot_pin(&base, &other_snapshot)
    );
    let mut other_watermark = pin.clone();
    other_watermark.input_watermark = pin.input_watermark + 1;
    assert_ne!(
        first,
        rollup_manifest_hash_with_snapshot_pin(&base, &other_watermark)
    );
}

fn seed_pin_negatives(admin: &mut Client, world: &World) -> (Uuid, [Uuid; 3]) {
    let ready_id = runtime().block_on(async {
        build_ready(world.tenant, GraphSnapshotScopeKind::User, world.user, 5)
            .await
            .0
    });
    let building_id =
        insert_snapshot_row(admin, world.tenant, world.user, "COMPLETE", "BUILDING", 0);
    let stale_id = insert_snapshot_row(admin, world.tenant, world.user, "COMPLETE", "STALE", 0);
    let incomplete_id =
        insert_snapshot_row(admin, world.tenant, world.user, "INCOMPLETE", "BUILDING", 0);
    admin
        .execute(
            "UPDATE private.graph_snapshots \
             SET state = 'STALE', invalidated_reason = 'CAPACITY_REFUSED' \
             WHERE snapshot_id = $1",
            &[&incomplete_id],
        )
        .expect("mark incomplete stale");
    (ready_id, [building_id, stale_id, incomplete_id])
}

async fn assert_pin_conflict(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) {
    let err = validate_rollup_snapshot_pin_in_txn(txn, tenant, scope_kind, scope_id, snapshot_id)
        .await
        .expect_err("pin rejected");
    assert_eq!(err, ErrorCode::Conflict);
}

fn reject_non_ready_wrong_scope_and_cross_tenant(
    world: &World,
    ready_id: Uuid,
    rejected: [Uuid; 3],
) {
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — fail-closed pin checks under the consolidation-worker role.
        let mut txn = pool.begin().await.expect("negatives");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        for snapshot_id in rejected {
            assert_pin_conflict(
                &mut txn,
                world.tenant,
                GraphSnapshotScopeKind::User,
                world.user,
                snapshot_id,
            )
            .await;
        }
        assert_pin_conflict(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::Workspace,
            world.workspace,
            ready_id,
        )
        .await;
        txn.commit().await.expect("commit negatives");

        // dep: PostgreSQL(owner) — cross-tenant pin lookup must fail closed.
        let mut foreign = pool.begin().await.expect("foreign pin");
        as_role(&mut foreign, "role_consolidation_worker", world.other).await;
        let cross = validate_rollup_snapshot_pin_in_txn(
            &mut foreign,
            world.other,
            GraphSnapshotScopeKind::User,
            world.user,
            ready_id,
        )
        .await
        .expect_err("cross tenant");
        assert_eq!(cross, ErrorCode::NotFound);
        foreign.commit().await.expect("commit foreign pin");
    });
}

fn reject_obsolete_watermark(admin: &mut Client, world: &World, ready_id: Uuid) {
    admin
        .execute(
            "INSERT INTO projection.stream_checkpoints(\
                tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,issued_highwater\
             ) VALUES ($1,'USER',$2,'memory','dense','1',9)",
            &[&world.tenant, &world.user],
        )
        .expect("checkpoint");
    let cleanup = CheckpointCleanup::arm(world.tenant);
    runtime().block_on(async {
        let pool = pool().await;
        // dep: PostgreSQL(owner) — obsolete watermark must reject the previously READY pin.
        let mut txn = pool.begin().await.expect("stale watermark");
        as_role(&mut txn, "role_consolidation_worker", world.tenant).await;
        assert_pin_conflict(
            &mut txn,
            world.tenant,
            GraphSnapshotScopeKind::User,
            world.user,
            ready_id,
        )
        .await;
        txn.commit().await.expect("commit stale watermark");
    });
    cleanup.delete_now(admin);
    let left: i64 = admin
        .query_one(
            "SELECT count(*) FROM projection.stream_checkpoints WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect("checkpoint count")
        .get(0);
    assert_eq!(left, 0);
}

#[test]
fn m28_c2c_rollup_pin_fail_closed_negatives() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let (ready_id, rejected) = seed_pin_negatives(&mut admin, &world);
    reject_non_ready_wrong_scope_and_cross_tenant(&world, ready_id, rejected);
    reject_obsolete_watermark(&mut admin, &world, ready_id);
}
