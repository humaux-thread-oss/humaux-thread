//! `adapters::tests::relation_bitemporal_ddl` — M28-A2a checks migration 0372 bi-temporal relation columns, predicate forgery, evidence dependency counts, and conflict-event idempotency.
//! Depends-on: crates=[humaux-domain, postgres, uuid]; services=[PostgreSQL(owner) w=[control.private_reasoning_domains, control.tenants, control.users, control.workspaces, coord.tasks, private.assertion_conflict_events, private.assertion_contexts, private.continuity_projects, private.evidence_objects, private.project_subject_relations, private.project_task_relation_evidence, private.project_task_relations, private.relation_predicates, private.subject_relations, private.subjects], PostgreSQL(role_gateway) r=[private.assertion_conflict_events, private.assertion_contexts, private.project_subject_relation_evidence, private.project_task_relation_evidence, private.relation_predicates, private.subject_relation_evidence] w=[private.assertion_conflict_events, private.project_task_relation_evidence, private.project_task_relations, private.subject_relations]]; env=[HUMAUX_TEST_PG_DSN]; modules=[domain::lifecycle_types]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; legacy inserts omit the 0372 columns]
//! Spec: ADR-0145 D5; ADR-0145 D6; ADR-0145 D7; Baseline §6.2.2; §78.2

use humaux_domain::{
    AssertionConflictKind, AssertionConflictStatus, AssertionContextKind, RelationPairWire,
    RelationTimeMode,
};
use postgres::{Client, NoTls, error::SqlState};
use std::collections::BTreeSet;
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
