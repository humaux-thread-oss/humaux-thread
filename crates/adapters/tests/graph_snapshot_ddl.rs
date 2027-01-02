//! `adapters::tests::graph_snapshot_ddl` — M28-C2a checks migration 0373 offline graph snapshot DDL, fail-closed READY, tenant isolation, role grants, and closed-set parity.
//! Depends-on: crates=[humaux-domain, postgres, uuid]; services=[PostgreSQL(owner) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots] w=[control.tenants, private.graph_communities, private.graph_community_members, private.graph_snapshots], PostgreSQL(role_consolidation_worker) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots] w=[private.graph_communities, private.graph_community_members, private.graph_snapshots], PostgreSQL(role_gateway) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots], PostgreSQL(role_maintenance) r=[private.graph_snapshots] w=[private.graph_snapshots], PostgreSQL(role_private_worker) r=[private.graph_snapshots], PostgreSQL(role_retrieval_worker) r=[private.graph_snapshots]]; env=[HUMAUX_TEST_PG_DSN]; modules=[domain::lifecycle_types]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; INCOMPLETE snapshots never become READY]
//! Spec: ADR-0147; Baseline §6.2.2; §78.2

use humaux_domain::{
    GraphCommunityMemberKind, GraphSnapshotCompleteness, GraphSnapshotScopeKind, GraphSnapshotState,
};
use postgres::{Client, NoTls, error::SqlState};
use std::collections::BTreeSet;
use uuid::Uuid;

const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct World {
    tenant: Uuid,
    other: Uuid,
    scope: Uuid,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "graph_snapshot_ddl must run on a disposable database"
    );
    Some(dsn)
}

fn connect() -> Option<Client> {
    let dsn = dsn()?;
    // dep: PostgreSQL(owner) — the disposable database named by HUMAUX_TEST_PG_DSN.
    Some(Client::connect(&dsn, NoTls).expect("connect disposable database"))
}

fn sqlstate(err: &postgres::Error) -> Option<&SqlState> {
    err.code()
}

fn seed(admin: &mut Client) -> World {
    let tenant = Uuid::now_v7();
    let other = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO control.tenants(tenant_id,name,state) VALUES ($1,'m28-c2','ACTIVE'), ($2,'m28-c2-b','ACTIVE')",
            &[&tenant, &other],
        )
        .expect("tenants");
    World {
        tenant,
        other,
        scope: Uuid::now_v7(),
    }
}

fn as_role(client: &mut Client, role: &str, tenant: Uuid) {
    // dep: PostgreSQL(any) — switch from the fixture owner to the exact runtime role under test.
    client
        .batch_execute(&format!("SET ROLE {role}"))
        .unwrap_or_else(|err| panic!("set {role}: {err}"));
    client
        .query_one(
            "SELECT set_config('humaux.tenant_id',$1,false)",
            &[&tenant.to_string()],
        )
        .expect("tenant guc");
}

fn reset_role(client: &mut Client) {
    client.batch_execute("RESET ROLE").expect("reset role");
}

fn insert_snapshot(client: &mut Client, tenant: Uuid, scope: Uuid, completeness: &str) -> Uuid {
    client
        .query_one(
            "INSERT INTO private.graph_snapshots(\
                tenant_id,scope_kind,scope_id,input_watermark,valid_at,known_at,\
                algorithm,algorithm_version,fixed_seed,completeness,state,manifest_sha256\
             ) VALUES ($1,'USER',$2,7,now(),now(),'petgraph_wcc_v1','1',42,$3,'BUILDING',$4) \
             RETURNING snapshot_id",
            &[&tenant, &scope, &completeness, &DIGEST],
        )
        .expect("insert snapshot")
        .get(0)
}

fn mark_ready(client: &mut Client, tenant: Uuid, snapshot: Uuid) {
    client
        .execute(
            "UPDATE private.graph_snapshots SET state = 'READY', ready_at = now() \
             WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&tenant, &snapshot],
        )
        .expect("mark ready");
}

fn mark_stale(client: &mut Client, tenant: Uuid, snapshot: Uuid, reason: &str) {
    client
        .execute(
            "UPDATE private.graph_snapshots SET state = 'STALE', invalidated_reason = $3 \
             WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&tenant, &snapshot, &reason],
        )
        .expect("mark stale");
}

fn insert_community(client: &mut Client, tenant: Uuid, snapshot: Uuid) -> Uuid {
    client
        .query_one(
            "INSERT INTO private.graph_communities(\
                tenant_id,snapshot_id,community_ordinal,member_count,summary_digest\
             ) VALUES ($1,$2,0,1,$3) RETURNING community_id",
            &[&tenant, &snapshot, &DIGEST],
        )
        .expect("insert community")
        .get(0)
}

fn insert_member(client: &mut Client, tenant: Uuid, snapshot: Uuid, community: Uuid, member: Uuid) {
    client
        .execute(
            "INSERT INTO private.graph_community_members(\
                tenant_id,snapshot_id,community_id,member_kind,member_id\
             ) VALUES ($1,$2,$3,'MEMORY',$4)",
            &[&tenant, &snapshot, &community, &member],
        )
        .expect("insert member");
}

fn check_labels(admin: &mut Client, table: &str, constraint: &str) -> BTreeSet<String> {
    let def: String = admin
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conrelid = to_regclass($1) AND conname = $2 AND contype = 'c' AND convalidated",
            &[&table, &constraint],
        )
        .unwrap_or_else(|err| panic!("validated {constraint} on {table}: {err}"))
        .get(0);
    def.split('\'')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn m28_c2_incomplete_snapshot_cannot_be_ready() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    as_role(&mut admin, "role_consolidation_worker", world.tenant);

    let incomplete = insert_snapshot(&mut admin, world.tenant, world.scope, "INCOMPLETE");
    let err = admin
        .execute(
            "UPDATE private.graph_snapshots SET state = 'READY', ready_at = now() \
             WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&world.tenant, &incomplete],
        )
        .expect_err("INCOMPLETE must not become READY");
    assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));

    for completeness in ["COMPLETE", "CAPPED"] {
        let snapshot = insert_snapshot(&mut admin, world.tenant, world.scope, completeness);
        mark_ready(&mut admin, world.tenant, snapshot);
        mark_stale(
            &mut admin,
            world.tenant,
            snapshot,
            "INPUT_WATERMARK_ADVANCED",
        );
        let err = admin
            .execute(
                "UPDATE private.graph_snapshots SET state = 'READY', invalidated_reason = NULL \
                 WHERE tenant_id = $1 AND snapshot_id = $2",
                &[&world.tenant, &snapshot],
            )
            .expect_err("STALE is terminal");
        assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
        let err = admin
            .execute(
                "UPDATE private.graph_snapshots SET manifest_sha256 = $3 \
                 WHERE tenant_id = $1 AND snapshot_id = $2",
                &[
                    &world.tenant,
                    &snapshot,
                    &"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ],
            )
            .expect_err("manifest is immutable");
        assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
    }
}

#[test]
fn m28_c2_tenant_isolation_and_cross_tenant_fk_blocked() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let home = insert_snapshot(&mut admin, world.tenant, world.scope, "COMPLETE");
    let foreign = insert_snapshot(&mut admin, world.other, world.scope, "COMPLETE");

    as_role(&mut admin, "role_gateway", world.tenant);
    let visible: i64 = admin
        .query_one(
            "SELECT count(*) FROM private.graph_snapshots WHERE snapshot_id = $1",
            &[&home],
        )
        .expect("home select")
        .get(0);
    assert_eq!(visible, 1);
    let hidden: i64 = admin
        .query_one(
            "SELECT count(*) FROM private.graph_snapshots WHERE snapshot_id = $1",
            &[&foreign],
        )
        .expect("foreign select")
        .get(0);
    assert_eq!(hidden, 0);
    reset_role(&mut admin);

    as_role(&mut admin, "role_consolidation_worker", world.tenant);
    let err = admin
        .execute(
            "INSERT INTO private.graph_snapshots(\
                tenant_id,scope_kind,scope_id,input_watermark,valid_at,known_at,\
                algorithm,algorithm_version,fixed_seed,completeness,state,manifest_sha256\
             ) VALUES ($1,'USER',$2,7,now(),now(),'petgraph_wcc_v1','1',42,'COMPLETE','BUILDING',$3)",
            &[&world.other, &world.scope, &DIGEST],
        )
        .expect_err("cross-tenant insert");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reset_role(&mut admin);

    let err = admin
        .execute(
            "INSERT INTO private.graph_communities(\
                tenant_id,snapshot_id,community_ordinal,member_count,summary_digest\
             ) VALUES ($1,$2,0,1,$3)",
            &[&world.tenant, &foreign, &DIGEST],
        )
        .expect_err("cross-tenant community FK");
    assert_eq!(sqlstate(&err), Some(&SqlState::FOREIGN_KEY_VIOLATION));

    let community = insert_community(&mut admin, world.other, foreign);
    let err = admin
        .execute(
            "INSERT INTO private.graph_community_members(\
                tenant_id,snapshot_id,community_id,member_kind,member_id\
             ) VALUES ($1,$2,$3,'MEMORY',$4)",
            &[&world.tenant, &foreign, &community, &Uuid::now_v7()],
        )
        .expect_err("cross-tenant member FK");
    assert_eq!(sqlstate(&err), Some(&SqlState::FOREIGN_KEY_VIOLATION));
}

#[test]
fn m28_c2_role_grants_and_immutability() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let snapshot = insert_snapshot(&mut admin, world.tenant, world.scope, "COMPLETE");
    let community = insert_community(&mut admin, world.tenant, snapshot);
    insert_member(
        &mut admin,
        world.tenant,
        snapshot,
        community,
        Uuid::now_v7(),
    );

    as_role(&mut admin, "role_gateway", world.tenant);
    let seen: i64 = admin
        .query_one("SELECT count(*) FROM private.graph_snapshots", &[])
        .expect("gateway select")
        .get(0);
    assert_eq!(seen, 1);
    let err = admin
        .execute(
            "INSERT INTO private.graph_snapshots(\
                tenant_id,scope_kind,scope_id,input_watermark,valid_at,known_at,\
                algorithm,algorithm_version,fixed_seed,completeness,state,manifest_sha256\
             ) VALUES ($1,'WORKSPACE',$2,1,now(),now(),'petgraph_wcc_v1','1',1,'COMPLETE','BUILDING',$3)",
            &[&world.tenant, &world.scope, &DIGEST],
        )
        .expect_err("gateway insert");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "UPDATE private.graph_snapshots SET node_count = 1 WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&world.tenant, &snapshot],
        )
        .expect_err("gateway update");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "DELETE FROM private.graph_snapshots WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&world.tenant, &snapshot],
        )
        .expect_err("gateway delete");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reset_role(&mut admin);

    as_role(&mut admin, "role_consolidation_worker", world.tenant);
    let built = insert_snapshot(&mut admin, world.tenant, world.scope, "CAPPED");
    let built_community = insert_community(&mut admin, world.tenant, built);
    insert_member(
        &mut admin,
        world.tenant,
        built,
        built_community,
        Uuid::now_v7(),
    );
    mark_ready(&mut admin, world.tenant, built);
    let err = admin
        .execute(
            "UPDATE private.graph_communities SET member_count = 2 \
             WHERE tenant_id = $1 AND snapshot_id = $2 AND community_id = $3",
            &[&world.tenant, &built, &built_community],
        )
        .expect_err("community update");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "DELETE FROM private.graph_community_members \
             WHERE tenant_id = $1 AND snapshot_id = $2 AND community_id = $3",
            &[&world.tenant, &built, &built_community],
        )
        .expect_err("member delete");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reset_role(&mut admin);

    for role in ["role_private_worker", "role_retrieval_worker"] {
        as_role(&mut admin, role, world.tenant);
        let seen: i64 = admin
            .query_one(
                "SELECT count(*) FROM private.graph_snapshots WHERE snapshot_id = $1",
                &[&snapshot],
            )
            .unwrap_or_else(|err| panic!("{role} select: {err}"))
            .get(0);
        assert_eq!(seen, 1, "{role} reads snapshots");
        reset_role(&mut admin);
    }

    as_role(&mut admin, "role_maintenance", world.tenant);
    mark_stale(
        &mut admin,
        world.tenant,
        snapshot,
        "RESTORE_WATERMARK_MISMATCH",
    );
    let state: String = admin
        .query_one(
            "SELECT state FROM private.graph_snapshots WHERE tenant_id = $1 AND snapshot_id = $2",
            &[&world.tenant, &snapshot],
        )
        .expect("maintenance stale")
        .get(0);
    assert_eq!(state, "STALE");
}

#[test]
fn graph_snapshot_conditional_checks_match_catalog() {
    let Some(mut admin) = connect() else {
        return;
    };
    for state in [
        GraphSnapshotState::Building,
        GraphSnapshotState::Ready,
        GraphSnapshotState::Stale,
    ] {
        assert!(GraphSnapshotState::ALL.contains(&state));
    }
    assert!(GraphSnapshotCompleteness::ALL.contains(&GraphSnapshotCompleteness::Incomplete));
    let stale = GraphSnapshotState::Stale.as_str();
    let ready = GraphSnapshotState::Ready.as_str();
    let building = GraphSnapshotState::Building.as_str();
    let incomplete = GraphSnapshotCompleteness::Incomplete.as_str();
    for (constraint, expected) in [
        (
            "graph_snapshots_invalidated_reason_shape",
            format!(
                "CHECK ((((state = '{stale}'::text) AND (invalidated_reason IS NOT NULL) AND (char_length(btrim(invalidated_reason)) > 0)) OR ((state <> '{stale}'::text) AND (invalidated_reason IS NULL))))"
            ),
        ),
        (
            "graph_snapshots_ready_at_shape",
            format!(
                "CHECK ((((state = '{building}'::text) AND (ready_at IS NULL)) OR ((state = '{ready}'::text) AND (ready_at IS NOT NULL)) OR (state = '{stale}'::text)))"
            ),
        ),
        (
            "graph_snapshots_incomplete_never_ready",
            format!(
                "CHECK ((NOT ((state = '{ready}'::text) AND (completeness = '{incomplete}'::text))))"
            ),
        ),
    ] {
        let rows = admin.query("SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid='private.graph_snapshots'::regclass AND conname=$1 AND contype='c'", &[&constraint]).unwrap();
        assert_eq!(rows.len(), 1, "{constraint}");
        assert!(rows[0].get::<_, bool>(1));
        assert_eq!(rows[0].get::<_, String>(0), expected, "{constraint}");
    }
}

#[test]
fn m28_c2_enum_contracts_match_db_checks() {
    let Some(mut admin) = connect() else {
        return;
    };
    let cases = [
        (
            "private.graph_snapshots",
            "graph_snapshots_scope_kind_check",
            GraphSnapshotScopeKind::ALL
                .into_iter()
                .map(GraphSnapshotScopeKind::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.graph_snapshots",
            "graph_snapshots_completeness_check",
            GraphSnapshotCompleteness::ALL
                .into_iter()
                .map(GraphSnapshotCompleteness::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.graph_snapshots",
            "graph_snapshots_state_check",
            GraphSnapshotState::ALL
                .into_iter()
                .map(GraphSnapshotState::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.graph_community_members",
            "graph_community_members_kind_check",
            GraphCommunityMemberKind::ALL
                .into_iter()
                .map(GraphCommunityMemberKind::as_str)
                .collect::<BTreeSet<_>>(),
        ),
    ];
    for (table, constraint, expected) in cases {
        let got = check_labels(&mut admin, table, constraint);
        let expected: BTreeSet<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(got, expected, "{constraint}");
    }
}
