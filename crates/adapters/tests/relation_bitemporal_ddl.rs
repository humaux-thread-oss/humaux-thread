//! `adapters::tests::relation_bitemporal_ddl` — M28-A2a checks migration 0372 bi-temporal relation columns, predicate forgery, evidence dependency counts, and conflict-event idempotency; M28-A2b checks the adapter writer, 23P01 conflict recorder, and all-evidence as-of reader.
//! Depends-on: crates=[humaux-adapters, humaux-domain, postgres, sqlx, tokio, uuid]; services=[PostgreSQL(owner) r=[private.project_task_relation_evidence, private.subject_relation_evidence, private.subject_relations] w=[control.memberships, control.private_reasoning_domains, control.tenants, control.users, control.workspace_memberships, control.workspaces, coord.tasks, private.assertion_conflict_events, private.assertion_contexts, private.continuity_projects, private.evidence_objects, private.project_subject_relations, private.project_task_relation_evidence, private.project_task_relations, private.relation_predicates, private.subject_relations, private.subjects], PostgreSQL(role_gateway) r=[private.assertion_conflict_events, private.assertion_contexts, private.project_subject_relation_evidence, private.project_task_relation_evidence, private.relation_predicates, private.subject_relation_evidence, private.subject_relations] w=[private.assertion_conflict_events, private.assertion_contexts, private.project_task_relation_evidence, private.project_task_relations, private.subject_relations]]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::relation_repo, domain::error, domain::lifecycle_types, domain::relation]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; legacy inserts omit the 0372 columns]
//! Spec: ADR-0145 D5; ADR-0145 D6; ADR-0145 D7; Baseline §6.2.2; §78.2

use humaux_adapters::relation_repo::{
    AsOfVisibility, BiTemporalWriteOutcome, append_bitemporal_revision_in_txn,
    close_known_to_in_txn, ensure_tenant_global_context_in_txn, list_as_of_in_txn,
    list_conflict_events_in_txn,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::relation::{
    AsOfQuery, AssertionContextId, BiTemporalRevisionInput, BiTemporalValidity, DecidedBy,
    RelationEdge, RelationId, RelationKind, RelationPair, RuleRef, Timestamp, Validity,
};
use humaux_domain::{
    AssertionConflictKind, AssertionConflictStatus, AssertionContextKind, RelationPairWire,
    RelationTimeMode,
};
use postgres::{Client, NoTls, error::SqlState};
use sqlx::{Connection, PgConnection};
use std::collections::BTreeSet;
use std::ops::Bound::{Excluded, Included};
use uuid::Uuid;

struct World {
    tenant: Uuid,
    other: Uuid,
    project: Uuid,
    task: Uuid,
    website: Uuid,
    brand: Uuid,
    brand_b: Uuid,
    evidence: Uuid,
    evidence_b: Uuid,
    foreign_evidence: Uuid,
    auth: Uuid,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "relation_bitemporal_ddl must run on a disposable database"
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
            "INSERT INTO control.tenants(tenant_id,name,state) VALUES ($1,'m28-a2a','ACTIVE'), ($2,'m28-a2a-b','ACTIVE')",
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
    let domain = insert_domain(admin, tenant, user, "m28-a2a");
    let other_user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("other user")
        .get(0);
    let other_domain = insert_domain(admin, other, other_user, "m28-a2a-b");
    let workspace: Uuid = admin
        .query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'m28-a2a') RETURNING workspace_id",
            &[&tenant],
        )
        .expect("workspace")
        .get(0);
    let project: Uuid = admin
        .query_one(
            "INSERT INTO private.continuity_projects(project_id,tenant_id,workspace_id,title) VALUES (uuidv7(),$1,$2,'A2a') RETURNING project_id",
            &[&tenant, &workspace],
        )
        .expect("project")
        .get(0);
    let task: Uuid = admin
        .query_one(
            "INSERT INTO coord.tasks(tenant_id,title,project_id) VALUES ($1,'A2a',$2) RETURNING task_id",
            &[&tenant, &project],
        )
        .expect("task")
        .get(0);
    World {
        tenant,
        other,
        project,
        task,
        website: insert_subject(admin, tenant, "WEBSITE", "Site"),
        brand: insert_subject(admin, tenant, "BRAND", "Brand"),
        brand_b: insert_subject(admin, tenant, "BRAND", "Brand B"),
        evidence: insert_evidence(admin, tenant, domain, "a2a-a"),
        evidence_b: insert_evidence(admin, tenant, domain, "a2a-b"),
        foreign_evidence: insert_evidence(admin, other, other_domain, "a2a-foreign"),
        auth: insert_evidence(admin, tenant, domain, "a2a-auth"),
    }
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

fn insert_subject(admin: &mut Client, tenant: Uuid, kind: &str, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,$2,$3) RETURNING subject_id",
            &[&tenant, &kind, &name],
        )
        .expect("subject")
        .get(0)
}

fn insert_evidence(admin: &mut Client, tenant: Uuid, domain: Uuid, payload: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','TENANT_SHARED',$3) \
             RETURNING evidence_id",
            &[&tenant, &payload, &domain],
        )
        .expect("evidence")
        .get(0)
}

fn as_gateway(client: &mut Client, tenant: Uuid) {
    // dep: PostgreSQL(role_gateway) — runtime writes and RLS reads run as the gateway role.
    client
        .batch_execute("SET ROLE role_gateway")
        .expect("set gateway");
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

fn insert_owned_by(
    client: &mut Client,
    world: &World,
    relation_id: Uuid,
    revision: i64,
    dst: Uuid,
    valid_sql: &str,
) {
    let sql = format!(
        "INSERT INTO private.subject_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id) \
         VALUES ($1,$2,$3,$4,$5,'OWNED_BY',{valid_sql},'rule:m28_a2a@1','{{}}',$6)"
    );
    client
        .execute(
            &sql,
            &[
                &world.tenant,
                &relation_id,
                &revision,
                &world.website,
                &dst,
                &world.evidence,
            ],
        )
        .expect("owned_by insert");
}

#[test]
fn dictionary_contexts_and_extension_are_installed() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    // Tenants created after 0372 get TENANT_GLOBAL on the first relation insert.
    insert_owned_by(
        &mut admin,
        &world,
        Uuid::now_v7(),
        1,
        world.brand,
        "tstzmultirange(tstzrange(now(), NULL, '[)'))",
    );
    let ext: bool = admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'btree_gist')",
            &[],
        )
        .expect("extension")
        .get(0);
    assert!(ext);
    let predicates: i64 = admin
        .query_one("SELECT count(*) FROM private.relation_predicates", &[])
        .expect("predicates")
        .get(0);
    assert_eq!(predicates, 6);
    let owned: (bool, String) = {
        let row = admin
            .query_one(
                "SELECT single_valued, time_mode FROM private.relation_predicates WHERE relation_kind = 'OWNED_BY'",
                &[],
            )
            .expect("owned_by");
        (row.get(0), row.get(1))
    };
    assert_eq!(owned, (true, "TEMPORAL".to_owned()));
    let update = admin
        .execute(
            "UPDATE private.relation_predicates SET single_valued = false WHERE relation_kind = 'OWNED_BY'",
            &[],
        )
        .expect_err("predicate update");
    assert_eq!(sqlstate(&update), Some(&SqlState::CHECK_VIOLATION));

    let globals: i64 = admin
        .query_one(
            "SELECT count(*) FROM private.assertion_contexts WHERE tenant_id = $1 AND context_kind = 'TENANT_GLOBAL'",
            &[&world.tenant],
        )
        .expect("global context")
        .get(0);
    assert_eq!(globals, 1);
    let dup = admin
        .execute(
            "INSERT INTO private.assertion_contexts(tenant_id,context_kind,scope_id) VALUES ($1,'TENANT_GLOBAL',NULL)",
            &[&world.tenant],
        )
        .expect_err("second global");
    assert_eq!(sqlstate(&dup), Some(&SqlState::UNIQUE_VIOLATION));
}

#[test]
fn known_to_closes_once_under_gateway() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let relation_id = Uuid::now_v7();
    insert_owned_by(
        &mut admin,
        &world,
        relation_id,
        1,
        world.brand,
        "tstzmultirange(tstzrange(now(), NULL, '[)'))",
    );
    let recorded: std::time::SystemTime = admin
        .query_one(
            "SELECT recorded_at FROM private.subject_relations WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_id],
        )
        .expect("recorded_at")
        .get(0);

    as_gateway(&mut admin, world.tenant);
    admin
        .execute(
            "UPDATE private.subject_relations SET known_to = $3 WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_id, &recorded],
        )
        .expect("close once");
    let reopen = admin
        .execute(
            "UPDATE private.subject_relations SET known_to = NULL WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_id],
        )
        .expect_err("reopen");
    assert_eq!(sqlstate(&reopen), Some(&SqlState::CHECK_VIOLATION));
    reset_role(&mut admin);

    let relation_b = Uuid::now_v7();
    insert_owned_by(
        &mut admin,
        &world,
        relation_b,
        1,
        world.brand_b,
        "tstzmultirange(tstzrange(now() - interval '2 days', now() - interval '1 day', '[)'))",
    );
    as_gateway(&mut admin, world.tenant);
    let early = admin
        .execute(
            "UPDATE private.subject_relations SET known_to = recorded_at - interval '1 second' \
             WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_b],
        )
        .expect_err("early close");
    assert_eq!(sqlstate(&early), Some(&SqlState::CHECK_VIOLATION));
    let other_col = admin
        .execute(
            "UPDATE private.subject_relations SET decided_by = decided_by WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_b],
        )
        .expect_err("other column");
    assert_eq!(
        sqlstate(&other_col),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
    );
    reset_role(&mut admin);
    let owner_other = admin
        .execute(
            "UPDATE private.subject_relations SET decided_by = decided_by WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_b],
        )
        .expect_err("owner other column");
    assert_eq!(sqlstate(&owner_other), Some(&SqlState::CHECK_VIOLATION));
    let deleted = admin
        .execute(
            "DELETE FROM private.subject_relations WHERE tenant_id = $1 AND relation_id = $2",
            &[&world.tenant, &relation_b],
        )
        .expect_err("delete");
    assert_eq!(sqlstate(&deleted), Some(&SqlState::CHECK_VIOLATION));
}

#[test]
fn known_during_exclusion_rejects_overlap_and_accepts_a_cut_successor() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let relation_id = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO private.project_task_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,1,$3,$4,'REFERENCES',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                     'rule:m28_a2a@1','{}',$5)",
            &[
                &world.tenant,
                &relation_id,
                &world.project,
                &world.task,
                &world.evidence,
            ],
        )
        .expect("references");
    let cut: std::time::SystemTime = admin
        .query_one(
            "SELECT recorded_at + interval '1 hour' FROM private.project_task_relations \
             WHERE tenant_id = $1 AND relation_id = $2 AND revision = 1",
            &[&world.tenant, &relation_id],
        )
        .expect("cut")
        .get(0);
    admin
        .execute(
            "UPDATE private.project_task_relations SET known_to = $3 \
             WHERE tenant_id = $1 AND relation_id = $2 AND revision = 1",
            &[&world.tenant, &relation_id, &cut],
        )
        .expect("close");
    let overlap = admin
        .execute(
            "INSERT INTO private.project_task_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id,recorded_at) \
             SELECT tenant_id, relation_id, 2, src_id, dst_id, relation_kind, valid, decided_by,\
                    factual_evidence_ids, authorization_evidence_id, recorded_at \
               FROM private.project_task_relations \
              WHERE tenant_id = $1 AND relation_id = $2 AND revision = 1",
            &[&world.tenant, &relation_id],
        )
        .expect_err("overlap");
    assert_eq!(sqlstate(&overlap), Some(&SqlState::EXCLUSION_VIOLATION));
    admin
        .execute(
            "INSERT INTO private.project_task_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id,recorded_at) \
             SELECT tenant_id, relation_id, 2, src_id, dst_id, relation_kind, valid, decided_by,\
                    factual_evidence_ids, authorization_evidence_id, $3 \
               FROM private.project_task_relations \
              WHERE tenant_id = $1 AND relation_id = $2 AND revision = 1",
            &[&world.tenant, &relation_id, &cut],
        )
        .expect("sequential successor");
}

#[test]
fn owned_by_overlap_is_rejected_unless_valid_ranges_are_disjoint() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let first = Uuid::now_v7();
    insert_owned_by(
        &mut admin,
        &world,
        first,
        1,
        world.brand,
        "tstzmultirange(tstzrange('2026-01-01', '2026-06-01', '[)'))",
    );
    let second = Uuid::now_v7();
    let clash = admin.execute(
        "INSERT INTO private.subject_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id) \
         VALUES ($1,$2,1,$3,$4,'OWNED_BY',tstzmultirange(tstzrange('2026-03-01', '2026-09-01', '[)')),\
                 'rule:m28_a2a@1','{}',$5)",
        &[
            &world.tenant,
            &second,
            &world.website,
            &world.brand_b,
            &world.evidence,
        ],
    );
    assert_eq!(
        sqlstate(&clash.expect_err("owned_by overlap")),
        Some(&SqlState::EXCLUSION_VIOLATION)
    );
    insert_owned_by(
        &mut admin,
        &world,
        Uuid::now_v7(),
        1,
        world.brand_b,
        "tstzmultirange(tstzrange('2026-06-01', '2026-12-01', '[)'))",
    );
    admin
        .execute(
            "INSERT INTO private.subject_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,2,$3,$4,'OWNED_BY','{}','rule:m28_a2a@1','{}',$5)",
            &[
                &world.tenant,
                &first,
                &world.website,
                &world.brand,
                &world.evidence,
            ],
        )
        .expect("owned_by retraction revision");
}

#[test]
fn forged_predicate_and_null_valid_are_rejected() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let forged = admin.execute(
        "INSERT INTO private.subject_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id,single_valued,time_mode) \
         VALUES ($1,$2,1,$3,$4,'OWNED_BY',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                 'rule:m28_a2a@1','{}',$5,false,'TEMPORAL')",
        &[
            &world.tenant,
            &Uuid::now_v7(),
            &world.website,
            &world.brand,
            &world.evidence,
        ],
    );
    assert_eq!(
        sqlstate(&forged.expect_err("forged predicate")),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    let null_valid = admin.execute(
        "INSERT INTO private.subject_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id) \
         VALUES ($1,$2,1,$3,$4,'OWNED_BY',NULL,'rule:m28_a2a@1','{}',$5)",
        &[
            &world.tenant,
            &Uuid::now_v7(),
            &world.website,
            &world.brand,
            &world.evidence,
        ],
    );
    assert_eq!(
        sqlstate(&null_valid.expect_err("null valid")),
        Some(&SqlState::CHECK_VIOLATION)
    );
}

#[test]
fn evidence_children_commit_count_and_immutability() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let relation_id = Uuid::now_v7();
    let mut txn = admin.transaction().expect("txn");
    txn.execute(
        "INSERT INTO private.project_task_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id,dependency_count) \
         VALUES ($1,$2,1,$3,$4,'REFERENCES',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                 'rule:m28_a2a@1',ARRAY[$5]::uuid[],$6,2)",
        &[
            &world.tenant,
            &relation_id,
            &world.project,
            &world.task,
            &world.evidence,
            &world.evidence_b,
        ],
    )
    .expect("parent");
    txn.execute(
        "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
         VALUES ($1,$2,1,$3)",
        &[&world.tenant, &relation_id, &world.evidence],
    )
    .expect("one child");
    let mismatch = txn.commit().expect_err("count mismatch");
    assert_eq!(sqlstate(&mismatch), Some(&SqlState::CHECK_VIOLATION));

    let matched = Uuid::now_v7();
    let mut ok = admin.transaction().expect("match txn");
    ok.execute(
        "INSERT INTO private.project_task_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id,dependency_count) \
         VALUES ($1,$2,1,$3,$4,'REFERENCES',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                 'rule:m28_a2a@1',ARRAY[$5,$6]::uuid[],$7,2)",
        &[
            &world.tenant,
            &matched,
            &world.project,
            &world.task,
            &world.evidence,
            &world.evidence_b,
            &world.auth,
        ],
    )
    .expect("matched parent");
    ok.execute(
        "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
         VALUES ($1,$2,1,$3),($1,$2,1,$4)",
        &[
            &world.tenant,
            &matched,
            &world.evidence,
            &world.evidence_b,
        ],
    )
    .expect("two children");
    ok.commit().expect("matching count commits");

    let cross = admin.execute(
        "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
         VALUES ($1,$2,1,$3)",
        &[&world.tenant, &matched, &world.foreign_evidence],
    );
    assert_eq!(
        sqlstate(&cross.expect_err("cross tenant evidence")),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    let update = admin
        .execute(
            "UPDATE private.project_task_relation_evidence SET revision = revision WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("child update");
    assert_eq!(sqlstate(&update), Some(&SqlState::CHECK_VIOLATION));
    let delete = admin
        .execute(
            "DELETE FROM private.project_task_relation_evidence WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("child delete");
    assert_eq!(sqlstate(&delete), Some(&SqlState::CHECK_VIOLATION));
}

fn insert_project_task_ref_with_count(
    txn: &mut postgres::Transaction<'_>,
    world: &World,
    relation_id: Uuid,
    dependency_count: i32,
) {
    txn.execute(
        "INSERT INTO private.project_task_relations(\
           tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
           factual_evidence_ids,authorization_evidence_id,dependency_count) \
         VALUES ($1,$2,1,$3,$4,'REFERENCES',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                 'rule:m28_a2a@1',ARRAY[$5]::uuid[],$6,$7)",
        &[
            &world.tenant,
            &relation_id,
            &world.project,
            &world.task,
            &world.evidence,
            &world.auth,
            &dependency_count,
        ],
    )
    .expect("parent insert");
}

#[test]
fn extra_evidence_child_inserts_after_immediate_or_commit_are_rejected() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let trigger_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_trigger \
             WHERE tgdeferrable AND tginitdeferred AND NOT tgisinternal \
               AND tgname IN ( \
                 'project_task_relation_evidence_dependency_count', \
                 'project_subject_relation_evidence_dependency_count', \
                 'subject_relation_evidence_dependency_count' \
               )",
            &[],
        )
        .expect("child constraint triggers")
        .get(0);
    assert_eq!(trigger_count, 3);

    as_gateway(&mut admin, world.tenant);

    // 1. Extra child INSERT after SET CONSTRAINTS ALL IMMEDIATE in the same txn must fail 23514.
    let immediate_rel = Uuid::now_v7();
    let mut txn = admin.transaction().expect("immediate txn");
    insert_project_task_ref_with_count(&mut txn, &world, immediate_rel, 1);
    txn.execute(
        "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
         VALUES ($1,$2,1,$3)",
        &[&world.tenant, &immediate_rel, &world.evidence],
    )
    .expect("matching child");
    txn.batch_execute("SET CONSTRAINTS ALL IMMEDIATE")
        .expect("immediate check passes while count matches");
    let extra_immediate = txn
        .execute(
            "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
             VALUES ($1,$2,1,$3)",
            &[&world.tenant, &immediate_rel, &world.evidence_b],
        )
        .expect_err("extra child after SET CONSTRAINTS ALL IMMEDIATE must fail");
    assert_eq!(sqlstate(&extra_immediate), Some(&SqlState::CHECK_VIOLATION));
    txn.rollback().expect("rollback immediate txn");

    // 2. Extra child INSERT in a new transaction after parent COMMIT must fail 23514.
    let committed_rel = Uuid::now_v7();
    let mut first = admin.transaction().expect("commit txn");
    insert_project_task_ref_with_count(&mut first, &world, committed_rel, 1);
    first
        .execute(
            "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
             VALUES ($1,$2,1,$3)",
            &[&world.tenant, &committed_rel, &world.evidence],
        )
        .expect("committed child");
    first.commit().expect("commit valid parent and child");

    let mut later = admin.transaction().expect("later txn");
    later
        .execute(
            "INSERT INTO private.project_task_relation_evidence(tenant_id,relation_id,revision,evidence_id) \
             VALUES ($1,$2,1,$3)",
            &[&world.tenant, &committed_rel, &world.evidence_b],
        )
        .expect("deferred insert queued");
    let extra_commit = later
        .commit()
        .expect_err("extra child in new txn after parent COMMIT must fail");
    assert_eq!(sqlstate(&extra_commit), Some(&SqlState::CHECK_VIOLATION));
    reset_role(&mut admin);
}

#[test]
fn conflict_events_are_idempotent_immutable_and_tenant_isolated() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let relation_id = Uuid::now_v7();
    insert_owned_by(
        &mut admin,
        &world,
        relation_id,
        1,
        world.brand,
        "tstzmultirange(tstzrange(now(), NULL, '[)'))",
    );
    admin
        .execute(
            "INSERT INTO private.assertion_conflict_events(\
               tenant_id,relation_pair,relation_id,revision,conflict_kind,resolution_status,detail_code) \
             VALUES ($1,'SUBJECT_SUBJECT',$2,1,'STRUCTURAL_BLOCKED','OPEN','owned_by_overlap')",
            &[&world.tenant, &relation_id],
        )
        .expect("conflict");
    let replay = admin
        .execute(
            "INSERT INTO private.assertion_conflict_events(\
               tenant_id,relation_pair,relation_id,revision,conflict_kind,resolution_status,detail_code) \
             VALUES ($1,'SUBJECT_SUBJECT',$2,1,'STRUCTURAL_BLOCKED','OPEN','owned_by_overlap')",
            &[&world.tenant, &relation_id],
        )
        .expect_err("replay");
    assert_eq!(sqlstate(&replay), Some(&SqlState::UNIQUE_VIOLATION));
    let update = admin
        .execute(
            "UPDATE private.assertion_conflict_events SET resolution_status = 'DISMISSED' WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("immutable");
    assert_eq!(sqlstate(&update), Some(&SqlState::CHECK_VIOLATION));

    admin
        .execute(
            "INSERT INTO private.project_subject_relations(\
               tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,\
               factual_evidence_ids,authorization_evidence_id) \
             VALUES ($1,$2,1,$3,$4,'TARGETS',tstzmultirange(tstzrange(now(), NULL, '[)')),\
                     'rule:m28_a2a@1',ARRAY[$5]::uuid[],$6)",
            &[
                &world.tenant,
                &Uuid::now_v7(),
                &world.project,
                &world.website,
                &world.evidence,
                &world.auth,
            ],
        )
        .expect("project_subject_relation");
    as_gateway(&mut admin, world.other);
    for (table, sql) in [
        (
            "assertion_conflict_events",
            "SELECT count(*) FROM private.assertion_conflict_events",
        ),
        (
            "assertion_contexts",
            "SELECT count(*) FROM private.assertion_contexts",
        ),
        (
            "project_task_relation_evidence",
            "SELECT count(*) FROM private.project_task_relation_evidence",
        ),
        (
            "project_subject_relation_evidence",
            "SELECT count(*) FROM private.project_subject_relation_evidence",
        ),
        (
            "subject_relation_evidence",
            "SELECT count(*) FROM private.subject_relation_evidence",
        ),
    ] {
        let hidden: i64 = admin.query_one(sql, &[]).expect(table).get(0);
        assert_eq!(hidden, 0, "cross-tenant leak on {table}");
    }
    reset_role(&mut admin);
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
fn relation_conditional_checks_match_catalog() {
    let Some(mut admin) = connect() else {
        return;
    };
    assert!(RelationTimeMode::ALL.contains(&RelationTimeMode::Temporal));
    assert!(AssertionContextKind::ALL.contains(&AssertionContextKind::TenantGlobal));
    for (table, constraint, expected) in [
        (
            "private.relation_predicates",
            "relation_predicates_single_valued_temporal",
            format!(
                "CHECK (((NOT single_valued) OR (time_mode = '{}'::text)))",
                RelationTimeMode::Temporal.as_str()
            ),
        ),
        (
            "private.assertion_contexts",
            "assertion_contexts_scope_shape",
            format!(
                "CHECK (((context_kind = '{}'::text) = (scope_id IS NULL)))",
                AssertionContextKind::TenantGlobal.as_str()
            ),
        ),
    ] {
        let rows = admin.query("SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid=$1::text::regclass AND conname=$2 AND contype='c'", &[&table, &constraint]).unwrap();
        assert_eq!(rows.len(), 1, "{table}/{constraint}");
        assert!(rows[0].get::<_, bool>(1));
        assert_eq!(
            rows[0].get::<_, String>(0),
            expected,
            "{table}/{constraint}"
        );
    }
}

#[test]
fn enum_contracts_match_pg_catalog() {
    let Some(mut admin) = connect() else {
        return;
    };
    let cases = [
        (
            "private.relation_predicates",
            "relation_predicates_time_mode_check",
            RelationTimeMode::ALL
                .into_iter()
                .map(RelationTimeMode::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.assertion_contexts",
            "assertion_contexts_kind_check",
            AssertionContextKind::ALL
                .into_iter()
                .map(AssertionContextKind::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.assertion_conflict_events",
            "assertion_conflict_events_pair_check",
            RelationPairWire::ALL
                .into_iter()
                .map(RelationPairWire::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.assertion_conflict_events",
            "assertion_conflict_events_kind_check",
            AssertionConflictKind::ALL
                .into_iter()
                .map(AssertionConflictKind::as_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.assertion_conflict_events",
            "assertion_conflict_events_status_check",
            AssertionConflictStatus::ALL
                .into_iter()
                .map(AssertionConflictStatus::as_str)
                .collect::<BTreeSet<_>>(),
        ),
    ];
    for (table, constraint, expected) in cases {
        let got: BTreeSet<String> = check_labels(&mut admin, table, constraint);
        let expected: BTreeSet<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(got, expected, "{constraint}");
    }
}

const T0: i64 = 1_767_225_600_000_000;
const DAY: i64 = 86_400_000_000;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn window(start: i64, end: i64) -> Validity {
    Validity::new(&[(
        Included(Timestamp::Micros(start)),
        Excluded(Timestamp::Micros(end)),
    )])
    .unwrap()
}

fn rule() -> DecidedBy {
    DecidedBy::Rule(RuleRef::new("m28_a2b", 1).unwrap())
}

async fn gateway_txn<'a>(
    conn: &'a mut PgConnection,
    tenant: Uuid,
    user: Option<Uuid>,
) -> sqlx::Transaction<'a, sqlx::Postgres> {
    // dep: PostgreSQL(role_gateway) — caller transaction for the bi-temporal adapter APIs.
    let mut txn = conn.begin().await.unwrap();
    // dep: PostgreSQL(role_gateway) — runtime writes and RLS reads run as the gateway role.
    sqlx::query("SET LOCAL ROLE role_gateway")
        .execute(&mut *txn)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *txn)
        .await
        .unwrap();
    if let Some(user) = user {
        sqlx::query("SELECT set_config('humaux.user_id', $1, true)")
            .bind(user.to_string())
            .execute(&mut *txn)
            .await
            .unwrap();
    }
    txn
}

async fn recorded_micros(
    conn: &mut PgConnection,
    pair: RelationPair,
    tenant: Uuid,
    relation_id: Uuid,
    revision: i64,
) -> i64 {
    let table = match pair {
        RelationPair::ProjectTask => "private.project_task_relations",
        RelationPair::ProjectSubject => "private.project_subject_relations",
        RelationPair::SubjectSubject => "private.subject_relations",
    };
    sqlx::query_scalar(&format!(
        "SELECT (extract(epoch FROM recorded_at) * 1000000)::bigint \
           FROM {table} \
          WHERE tenant_id = $1 AND relation_id = $2 AND revision = $3"
    ))
    .bind(tenant)
    .bind(relation_id)
    .bind(revision)
    .fetch_one(conn)
    .await
    .unwrap()
}

fn revision_input(
    context: AssertionContextId,
    validity: BiTemporalValidity,
    evidence: Vec<Uuid>,
    auth: Uuid,
) -> BiTemporalRevisionInput {
    BiTemporalRevisionInput {
        context_id: context,
        validity,
        decided_by: rule(),
        proposed_by: None,
        factual_evidence_ids: evidence,
        authorization_evidence_id: auth,
    }
}

async fn as_of_revisions(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    valid_at: i64,
    known_at: i64,
    context: AssertionContextId,
) -> Vec<i64> {
    list_as_of_in_txn(
        txn,
        RelationPair::ProjectTask,
        &AsOfQuery {
            valid_at: Timestamp::Micros(valid_at),
            known_at: Timestamp::Micros(known_at),
            context_id: Some(context),
        },
        AsOfVisibility {
            user_id: None,
            allowed_workspace_ids: &[],
        },
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| row.revision)
    .collect()
}

async fn close_once_then_append_successor(
    conn: &mut PgConnection,
    world: &World,
    edge: &RelationEdge,
    relation: RelationId,
    context: AssertionContextId,
    recorded: i64,
) {
    let mut txn = gateway_txn(conn, world.tenant, None).await;
    std::thread::sleep(std::time::Duration::from_millis(20));
    let closed_at = recorded + 10_000;
    close_known_to_in_txn(
        &mut txn,
        RelationPair::ProjectTask,
        relation,
        1,
        Timestamp::Micros(closed_at),
    )
    .await
    .unwrap();
    assert_eq!(
        close_known_to_in_txn(
            &mut txn,
            RelationPair::ProjectTask,
            relation,
            1,
            Timestamp::Micros(closed_at + 1),
        )
        .await,
        Err(ErrorCode::Conflict)
    );
    txn.commit().await.unwrap();

    std::thread::sleep(std::time::Duration::from_millis(20));
    let mut txn = gateway_txn(conn, world.tenant, None).await;
    let second = revision_input(
        context,
        BiTemporalValidity::Known(window(T0 + 10 * DAY, T0 + 20 * DAY)),
        vec![world.evidence],
        world.auth,
    );
    assert_eq!(
        append_bitemporal_revision_in_txn(&mut txn, edge, relation, 1, &second)
            .await
            .unwrap(),
        BiTemporalWriteOutcome::Appended { revision: 2 }
    );
    txn.commit().await.unwrap();
}

async fn writer_as_of_case(world: World, dsn: String) {
    let mut conn = PgConnection::connect(&dsn).await.unwrap();
    let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
    let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
    let relation = RelationId::new();
    let edge = RelationEdge {
        src_id: world.project,
        kind: RelationKind::References,
        dst_id: world.task,
    };
    let first = revision_input(
        context,
        BiTemporalValidity::Known(window(T0, T0 + 10 * DAY)),
        vec![world.evidence, world.evidence_b],
        world.auth,
    );
    assert_eq!(
        append_bitemporal_revision_in_txn(&mut txn, &edge, relation, 0, &first)
            .await
            .unwrap(),
        BiTemporalWriteOutcome::Appended { revision: 1 }
    );
    txn.commit().await.unwrap();

    let recorded = recorded_micros(
        &mut conn,
        RelationPair::ProjectTask,
        world.tenant,
        relation.0,
        1,
    )
    .await;
    let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
    assert_eq!(
        as_of_revisions(&mut txn, T0 + DAY, recorded, context).await,
        vec![1]
    );
    let children: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private.project_task_relation_evidence \
          WHERE relation_id = $1 AND revision = 1",
    )
    .bind(relation.0)
    .fetch_one(&mut *txn)
    .await
    .unwrap();
    assert_eq!(children, 2);
    txn.commit().await.unwrap();

    close_once_then_append_successor(&mut conn, &world, &edge, relation, context, recorded).await;

    let recorded2 = recorded_micros(
        &mut conn,
        RelationPair::ProjectTask,
        world.tenant,
        relation.0,
        2,
    )
    .await;
    let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
    assert_eq!(
        as_of_revisions(&mut txn, T0 + DAY, recorded, context).await,
        vec![1]
    );
    assert_eq!(
        as_of_revisions(&mut txn, T0 + 11 * DAY, recorded2, context).await,
        vec![2]
    );

    let retracted = revision_input(context, BiTemporalValidity::retracted(), vec![], world.auth);
    assert_eq!(
        append_bitemporal_revision_in_txn(&mut txn, &edge, relation, 2, &retracted)
            .await
            .unwrap(),
        BiTemporalWriteOutcome::Appended { revision: 3 }
    );
    assert!(
        as_of_revisions(&mut txn, T0 + 11 * DAY, recorded2 + 1_000_000, context)
            .await
            .is_empty()
    );
    txn.commit().await.unwrap();
}

#[test]
fn m28_a2b_writer_inserts_children_and_as_of_reads_both_axes() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    runtime().block_on(writer_as_of_case(world, dsn().unwrap()));
}

#[test]
fn m28_a2b_owned_by_exclusion_23p01_records_conflict_event_idempotently() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().unwrap();
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let decided = rule();
        let first_id = RelationId::new();
        let first_edge = RelationEdge {
            src_id: world.website,
            kind: RelationKind::OwnedBy,
            dst_id: world.brand,
        };
        let input = BiTemporalRevisionInput {
            context_id: context,
            validity: BiTemporalValidity::Known(window(T0, T0 + 150 * DAY)),
            decided_by: decided.clone(),
            proposed_by: None,
            factual_evidence_ids: vec![world.evidence],
            authorization_evidence_id: world.auth,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(&mut txn, &first_edge, first_id, 0, &input)
                .await
                .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        let second_id = RelationId::new();
        let second_edge = RelationEdge {
            src_id: world.website,
            kind: RelationKind::OwnedBy,
            dst_id: world.brand_b,
        };
        let blocked =
            append_bitemporal_revision_in_txn(&mut txn, &second_edge, second_id, 0, &input)
                .await
                .unwrap();
        let BiTemporalWriteOutcome::ConflictBlocked {
            conflict_event_id,
            detail_code,
        } = blocked
        else {
            panic!("expected ConflictBlocked, got {blocked:?}");
        };
        assert_eq!(detail_code, "subject_relations_owned_by_excl");
        let still_open: i64 = sqlx::query_scalar("SELECT 1::bigint")
            .fetch_one(&mut *txn)
            .await
            .unwrap();
        assert_eq!(still_open, 1);
        let replay =
            append_bitemporal_revision_in_txn(&mut txn, &second_edge, second_id, 0, &input)
                .await
                .unwrap();
        assert_eq!(
            replay,
            BiTemporalWriteOutcome::ConflictBlocked {
                conflict_event_id,
                detail_code: "subject_relations_owned_by_excl".to_owned(),
            }
        );
        let events = list_conflict_events_in_txn(&mut txn, RelationPair::SubjectSubject, second_id)
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].conflict_event_id, conflict_event_id);
        assert_eq!(
            events[0].conflict_kind,
            AssertionConflictKind::StructuralBlocked
        );
        assert_eq!(events[0].resolution_status, AssertionConflictStatus::Open);
        txn.commit().await.unwrap();
    });
}

fn evidence_domain(admin: &mut Client, evidence: Uuid) -> Uuid {
    admin
        .query_one(
            "SELECT reasoning_domain_id FROM private.evidence_objects WHERE evidence_id = $1",
            &[&evidence],
        )
        .unwrap()
        .get(0)
}

fn insert_named_workspace(admin: &mut Client, tenant: Uuid, name: &str) -> Uuid {
    admin
        .query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,$2) RETURNING workspace_id",
            &[&tenant, &name],
        )
        .unwrap()
        .get(0)
}

fn grant_workspace_member(admin: &mut Client, tenant: Uuid, workspace: Uuid, user: Uuid) {
    admin
        .execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role,state) \
             VALUES ($1,$2,$3,'MEMBER','ACTIVE')",
            &[&tenant, &workspace, &user],
        )
        .unwrap();
}

async fn as_of_len(
    conn: &mut PgConnection,
    tenant: Uuid,
    user: Option<Uuid>,
    query: &AsOfQuery,
    visibility: AsOfVisibility<'_>,
) -> usize {
    let mut txn = gateway_txn(conn, tenant, user).await;
    let rows = list_as_of_in_txn(&mut txn, RelationPair::ProjectTask, query, visibility)
        .await
        .unwrap();
    txn.rollback().await.unwrap();
    rows.len()
}

fn insert_member(admin: &mut Client, tenant: Uuid) -> Uuid {
    let user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .unwrap()
        .get(0);
    admin
        .execute(
            "INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES ($1,$2,'MEMBER','ACTIVE')",
            &[&tenant, &user],
        )
        .unwrap();
    user
}

fn insert_workspace_evidence(
    admin: &mut Client,
    tenant: Uuid,
    domain: Uuid,
    workspace: Uuid,
    payload: &str,
) -> Uuid {
    admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,visibility_workspace_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','WORKSPACE_SHARED',$3,$4) \
             RETURNING evidence_id",
            &[&tenant, &payload, &workspace, &domain],
        )
        .unwrap()
        .get(0)
}

#[test]
fn m28_a2b_all_required_visible_evidence_hides_relation_if_any_evidence_hidden() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let domain = evidence_domain(&mut admin, world.evidence);
    let w1 = insert_named_workspace(&mut admin, world.tenant, "m28-a2b-w1");
    let w2 = insert_named_workspace(&mut admin, world.tenant, "m28-a2b-w2");
    let both = insert_member(&mut admin, world.tenant);
    let only_w1 = insert_member(&mut admin, world.tenant);
    for (user, workspace) in [(both, w1), (both, w2), (only_w1, w1)] {
        grant_workspace_member(&mut admin, world.tenant, workspace, user);
    }
    let e1 = insert_workspace_evidence(&mut admin, world.tenant, domain, w1, "a2b-w1");
    let e2 = insert_workspace_evidence(&mut admin, world.tenant, domain, w2, "a2b-w2");
    let dsn = dsn().unwrap();
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, Some(both)).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let relation = RelationId::new();
        let edge = RelationEdge {
            src_id: world.project,
            kind: RelationKind::References,
            dst_id: world.task,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(
                &mut txn,
                &edge,
                relation,
                0,
                &revision_input(
                    context,
                    BiTemporalValidity::Known(window(T0, T0 + 10 * DAY)),
                    vec![e1, e2],
                    world.auth,
                ),
            )
            .await
            .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        txn.commit().await.unwrap();
        let recorded = recorded_micros(
            &mut conn,
            RelationPair::ProjectTask,
            world.tenant,
            relation.0,
            1,
        )
        .await;
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + DAY),
            known_at: Timestamp::Micros(recorded),
            context_id: Some(context),
        };
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(both),
                &query,
                AsOfVisibility {
                    user_id: Some(both),
                    allowed_workspace_ids: &[w1, w2],
                },
            )
            .await,
            1
        );
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(only_w1),
                &query,
                AsOfVisibility {
                    user_id: Some(only_w1),
                    allowed_workspace_ids: &[w1],
                },
            )
            .await,
            0
        );
    });
}

#[test]
fn m28_a2b_empty_workspace_scope_hides_workspace_shared_evidence() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let domain = evidence_domain(&mut admin, world.evidence);
    let workspace = insert_named_workspace(&mut admin, world.tenant, "m28-a2b-empty");
    let member = insert_member(&mut admin, world.tenant);
    grant_workspace_member(&mut admin, world.tenant, workspace, member);
    let evidence =
        insert_workspace_evidence(&mut admin, world.tenant, domain, workspace, "a2b-empty");
    let dsn = dsn().unwrap();
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, Some(member)).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let relation = RelationId::new();
        let edge = RelationEdge {
            src_id: world.project,
            kind: RelationKind::References,
            dst_id: world.task,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(
                &mut txn,
                &edge,
                relation,
                0,
                &revision_input(
                    context,
                    BiTemporalValidity::Known(window(T0, T0 + 10 * DAY)),
                    vec![evidence],
                    world.auth,
                ),
            )
            .await
            .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        txn.commit().await.unwrap();
        let recorded = recorded_micros(
            &mut conn,
            RelationPair::ProjectTask,
            world.tenant,
            relation.0,
            1,
        )
        .await;
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + DAY),
            known_at: Timestamp::Micros(recorded),
            context_id: Some(context),
        };
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(member),
                &query,
                AsOfVisibility {
                    user_id: Some(member),
                    allowed_workspace_ids: &[],
                },
            )
            .await,
            0
        );
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(member),
                &query,
                AsOfVisibility {
                    user_id: Some(member),
                    allowed_workspace_ids: &[workspace],
                },
            )
            .await,
            1
        );
    });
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
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,visibility_user_id,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','USER_PRIVATE',$3,$4) \
             RETURNING evidence_id",
            &[&tenant, &payload, &user, &domain],
        )
        .unwrap()
        .get(0)
}

fn purge_evidence(admin: &mut Client, evidence: Uuid) {
    // 0325's purge trigger admits only role_migration_owner inside a frozen deletion request.
    admin
        .batch_execute("SET session_replication_role = replica")
        .unwrap();
    admin
        .execute(
            "UPDATE private.evidence_objects \
             SET evidence_kind=NULL, payload_sha256=NULL, data_class=NULL, origin_class=NULL, \
                 origin_principal_id=NULL, origin_connector_id=NULL, visibility_class=NULL, \
                 visibility_user_id=NULL, visibility_workspace_id=NULL, reasoning_domain_id=NULL \
             WHERE evidence_id=$1",
            &[&evidence],
        )
        .unwrap();
    admin
        .batch_execute("SET session_replication_role = DEFAULT")
        .unwrap();
    let class: Option<String> = admin
        .query_one(
            "SELECT visibility_class FROM private.evidence_objects WHERE evidence_id=$1",
            &[&evidence],
        )
        .unwrap()
        .get(0);
    assert!(class.is_none());
}

#[test]
fn m28_a2b_other_user_private_evidence_hides_relation() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let domain = evidence_domain(&mut admin, world.evidence);
    let owner = insert_member(&mut admin, world.tenant);
    let other = insert_member(&mut admin, world.tenant);
    let evidence = insert_private_evidence(&mut admin, world.tenant, domain, owner, "a2b-private");
    let dsn = dsn().unwrap();
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, Some(owner)).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let relation = RelationId::new();
        let edge = RelationEdge {
            src_id: world.project,
            kind: RelationKind::References,
            dst_id: world.task,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(
                &mut txn,
                &edge,
                relation,
                0,
                &revision_input(
                    context,
                    BiTemporalValidity::Known(window(T0, T0 + 10 * DAY)),
                    vec![evidence],
                    world.auth,
                ),
            )
            .await
            .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        txn.commit().await.unwrap();
        let recorded = recorded_micros(
            &mut conn,
            RelationPair::ProjectTask,
            world.tenant,
            relation.0,
            1,
        )
        .await;
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + DAY),
            known_at: Timestamp::Micros(recorded),
            context_id: Some(context),
        };
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(owner),
                &query,
                AsOfVisibility {
                    user_id: Some(owner),
                    allowed_workspace_ids: &[],
                },
            )
            .await,
            1
        );
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                Some(other),
                &query,
                AsOfVisibility {
                    user_id: Some(other),
                    allowed_workspace_ids: &[],
                },
            )
            .await,
            0
        );
    });
}

#[test]
fn m28_a2b_purged_null_visibility_evidence_hides_relation() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().unwrap();
    let read_dsn = dsn.clone();
    let (recorded, context) = runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let relation = RelationId::new();
        let edge = RelationEdge {
            src_id: world.project,
            kind: RelationKind::References,
            dst_id: world.task,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(
                &mut txn,
                &edge,
                relation,
                0,
                &revision_input(
                    context,
                    BiTemporalValidity::Known(window(T0, T0 + 10 * DAY)),
                    vec![world.evidence],
                    world.auth,
                ),
            )
            .await
            .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        txn.commit().await.unwrap();
        let recorded = recorded_micros(
            &mut conn,
            RelationPair::ProjectTask,
            world.tenant,
            relation.0,
            1,
        )
        .await;
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + DAY),
            known_at: Timestamp::Micros(recorded),
            context_id: Some(context),
        };
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                None,
                &query,
                AsOfVisibility {
                    user_id: None,
                    allowed_workspace_ids: &[],
                },
            )
            .await,
            1
        );
        (recorded, context)
    });
    purge_evidence(&mut admin, world.evidence);
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&read_dsn).await.unwrap();
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + DAY),
            known_at: Timestamp::Micros(recorded),
            context_id: Some(context),
        };
        assert_eq!(
            as_of_len(
                &mut conn,
                world.tenant,
                None,
                &query,
                AsOfVisibility {
                    user_id: None,
                    allowed_workspace_ids: &[],
                },
            )
            .await,
            0
        );
    });
}

#[test]
fn m28_a2b_contains_refused_and_cross_tenant_rls_isolated() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().unwrap();
    runtime().block_on(async move {
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant, None).await;
        let context = ensure_tenant_global_context_in_txn(&mut txn).await.unwrap();
        let contains = RelationEdge {
            src_id: world.project,
            kind: RelationKind::Contains,
            dst_id: world.task,
        };
        let input = BiTemporalRevisionInput {
            context_id: context,
            validity: BiTemporalValidity::Known(window(T0, T0 + DAY)),
            decided_by: rule(),
            proposed_by: None,
            factual_evidence_ids: vec![world.evidence],
            authorization_evidence_id: world.auth,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(&mut txn, &contains, RelationId::new(), 0, &input)
                .await,
            Err(ErrorCode::InvalidInput)
        );
        let relation = RelationId::new();
        let edge = RelationEdge {
            src_id: world.website,
            kind: RelationKind::OwnedBy,
            dst_id: world.brand,
        };
        assert_eq!(
            append_bitemporal_revision_in_txn(&mut txn, &edge, relation, 0, &input)
                .await
                .unwrap(),
            BiTemporalWriteOutcome::Appended { revision: 1 }
        );
        let clash_id = RelationId::new();
        let clash = RelationEdge {
            src_id: world.website,
            kind: RelationKind::OwnedBy,
            dst_id: world.brand_b,
        };
        let blocked = append_bitemporal_revision_in_txn(&mut txn, &clash, clash_id, 0, &input)
            .await
            .unwrap();
        assert!(matches!(
            blocked,
            BiTemporalWriteOutcome::ConflictBlocked { .. }
        ));
        txn.commit().await.unwrap();

        let recorded = recorded_micros(
            &mut conn,
            RelationPair::SubjectSubject,
            world.tenant,
            relation.0,
            1,
        )
        .await;
        let mut txn = gateway_txn(&mut conn, world.other, None).await;
        let query = AsOfQuery {
            valid_at: Timestamp::Micros(T0 + 1),
            known_at: Timestamp::Micros(recorded),
            context_id: None,
        };
        let seen = list_as_of_in_txn(
            &mut txn,
            RelationPair::SubjectSubject,
            &query,
            AsOfVisibility {
                user_id: None,
                allowed_workspace_ids: &[],
            },
        )
        .await
        .unwrap();
        assert!(seen.is_empty());
        let events = list_conflict_events_in_txn(&mut txn, RelationPair::SubjectSubject, clash_id)
            .await
            .unwrap();
        assert!(events.is_empty());
        txn.rollback().await.unwrap();
    });
}
