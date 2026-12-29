//! `adapters::tests::subject_graph_ddl` — M28-A1a checks migration 0371 subject-key equality, alias homonyms, resolution-event replay, DOCUMENT merge exclusion, and evidence-mention payload binding.
//! Depends-on: crates=[humaux-domain, postgres, uuid]; services=[PostgreSQL(owner) w=[control.private_reasoning_domains, control.tenants, control.users, private.evidence_mentions, private.evidence_objects, private.subject_aliases, private.subject_keys, private.subject_resolution_events, private.subjects] x=[private.normalize_subject_key], PostgreSQL(role_gateway) r=[private.evidence_mentions, private.subject_aliases, private.subject_resolution_events] w=[private.evidence_mentions, private.subject_aliases, private.subject_keys, private.subject_resolution_events]]; env=[HUMAUX_TEST_PG_DSN]; modules=[domain::lifecycle_types]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; CRM keys keep the caller bytes required by current writers]
//! Spec: ADR-0145 D2; ADR-0145 D3; ADR-0145 D4; Baseline §6.2.2; §78.2

use humaux_domain::{EvidenceMentionStatus, SubjectResolutionEventKind};
use postgres::{Client, NoTls, error::SqlState};
use std::collections::BTreeSet;
use uuid::Uuid;

struct World {
    tenant: Uuid,
    other: Uuid,
    subject_a: Uuid,
    subject_b: Uuid,
    document: Uuid,
    evidence: Uuid,
    payload: Vec<u8>,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "subject_graph_ddl must run on a disposable database"
    );
    Some(dsn)
}

fn connect() -> Option<Client> {
    let dsn = dsn()?;
    // dep: PostgreSQL(owner) — the disposable database named by HUMAUX_TEST_PG_DSN.
    Some(Client::connect(&dsn, NoTls).expect("connect disposable database"))
}

fn seed(admin: &mut Client) -> World {
    let tenant = Uuid::now_v7();
    let other = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO control.tenants(tenant_id,name,state) VALUES ($1,'m28-a1a','ACTIVE'), ($2,'m28-a1a-b','ACTIVE')",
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
    let domain: Uuid = admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
             VALUES ($1,'m28-a1a',$2,'ACTIVE') RETURNING reasoning_domain_id",
            &[&tenant, &user],
        )
        .expect("domain")
        .get(0);
    let subject_a = insert_subject(admin, tenant, "PERSON", "Ada");
    let subject_b = insert_subject(admin, tenant, "ORGANISATION", "Engines");
    let document = insert_subject(admin, tenant, "DOCUMENT", "DOCUMENT");
    let payload_text = "Ada Lovelace CRM-1001";
    let evidence: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','TENANT_SHARED',$3) \
             RETURNING evidence_id",
            &[&tenant, &payload_text, &domain],
        )
        .expect("evidence")
        .get(0);
    let payload: Vec<u8> = admin
        .query_one(
            "SELECT payload_sha256 FROM private.evidence_objects WHERE tenant_id = $1 AND evidence_id = $2",
            &[&tenant, &evidence],
        )
        .expect("payload")
        .get(0);
    World {
        tenant,
        other,
        subject_a,
        subject_b,
        document,
        evidence,
        payload,
    }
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

fn sqlstate(err: &postgres::Error) -> Option<SqlState> {
    err.code().cloned()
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

fn digest() -> Vec<u8> {
    vec![0x11; 32]
}

#[test]
fn normalize_subject_key_rejects_unnormalized_crm_insert() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let normalized: String = admin
        .query_one(
            "SELECT private.normalize_subject_key('CRM', 'CRM-1001')",
            &[],
        )
        .expect("normalize")
        .get(0);
    assert_eq!(normalized, "CRM-1001");
    admin
        .execute(
            "INSERT INTO private.subject_keys(tenant_id,subject_id,key_kind,key_value) \
             VALUES ($1,$2,'CRM',$3)",
            &[&world.tenant, &world.subject_a, &normalized],
        )
        .expect("normalized CRM key");
    let empty = admin
        .execute(
            "INSERT INTO private.subject_keys(tenant_id,subject_id,key_kind,key_value) \
             VALUES ($1,$2,'CRM','')",
            &[&world.tenant, &world.subject_b],
        )
        .expect_err("empty CRM key");
    assert_eq!(sqlstate(&empty), Some(SqlState::CHECK_VIOLATION));
}

#[test]
fn subject_aliases_allow_homonyms_rls_and_trigram_limit() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    for subject in [world.subject_a, world.subject_b] {
        admin
            .execute(
                "INSERT INTO private.subject_aliases(\
                   tenant_id,subject_id,alias_text,normalized_alias,author_or_rule_version,evidence_id) \
                 VALUES ($1,$2,'Ada Lovelace','ada lovelace','m28-a1a',$3)",
                &[&world.tenant, &subject, &world.evidence],
            )
            .expect("homonym alias");
    }
    let n: i64 = admin
        .query_one(
            "SELECT count(*) FROM private.subject_aliases \
             WHERE tenant_id = $1 AND normalized_alias = 'ada lovelace'",
            &[&world.tenant],
        )
        .expect("homonym count")
        .get(0);
    assert_eq!(n, 2);

    as_gateway(&mut admin, world.other);
    let hidden: i64 = admin
        .query_one("SELECT count(*) FROM private.subject_aliases", &[])
        .expect("cross-tenant alias read")
        .get(0);
    assert_eq!(hidden, 0, "FORCE RLS hides the other tenant aliases");
    reset_role(&mut admin);

    let hits: i64 = admin
        .query_one(
            "SELECT count(*) FROM (\
               SELECT alias_id FROM private.subject_aliases \
               WHERE tenant_id = $1 AND normalized_alias % 'ada lovelace' \
               ORDER BY similarity(normalized_alias, 'ada lovelace') DESC \
               LIMIT 20\
             ) bounded",
            &[&world.tenant],
        )
        .expect("trigram lookup")
        .get(0);
    assert!(hits <= 20);
    assert!(hits >= 2);
}

#[test]
fn subject_resolution_events_replay_immutability_and_document_exclusion() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let manifest = digest();
    admin
        .execute(
            "INSERT INTO private.subject_resolution_events(\
               tenant_id,event_kind,source_subject_id,target_subject_id,idempotency_key,manifest_sha256,evidence_id) \
             VALUES ($1,'MERGE',$2,$3,'merge-1',$4,$5)",
            &[
                &world.tenant,
                &world.subject_a,
                &world.subject_b,
                &manifest,
                &world.evidence,
            ],
        )
        .expect("merge event");
    let replay = admin
        .execute(
            "INSERT INTO private.subject_resolution_events(\
               tenant_id,event_kind,source_subject_id,target_subject_id,idempotency_key,manifest_sha256,evidence_id) \
             VALUES ($1,'MERGE',$2,$3,'merge-1',$4,$5)",
            &[
                &world.tenant,
                &world.subject_a,
                &world.subject_b,
                &manifest,
                &world.evidence,
            ],
        )
        .expect_err("replay");
    assert_eq!(sqlstate(&replay), Some(SqlState::UNIQUE_VIOLATION));

    let update = admin
        .execute(
            "UPDATE private.subject_resolution_events SET event_kind = 'UNMERGE' WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("update");
    assert_eq!(sqlstate(&update), Some(SqlState::CHECK_VIOLATION));
    let delete = admin
        .execute(
            "DELETE FROM private.subject_resolution_events WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("delete");
    assert_eq!(sqlstate(&delete), Some(SqlState::CHECK_VIOLATION));

    for (kind, source, target, key) in [
        ("MERGE", world.document, world.subject_a, "doc-source-merge"),
        ("MERGE", world.subject_a, world.document, "doc-target-merge"),
        (
            "UNMERGE",
            world.document,
            world.subject_a,
            "doc-source-unmerge",
        ),
        (
            "UNMERGE",
            world.subject_a,
            world.document,
            "doc-target-unmerge",
        ),
    ] {
        let err = admin
            .execute(
                "INSERT INTO private.subject_resolution_events(\
                   tenant_id,event_kind,source_subject_id,target_subject_id,idempotency_key,manifest_sha256,evidence_id) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7)",
                &[
                    &world.tenant,
                    &kind,
                    &source,
                    &target,
                    &key,
                    &manifest,
                    &world.evidence,
                ],
            )
            .expect_err(key);
        assert_eq!(sqlstate(&err), Some(SqlState::CHECK_VIOLATION), "{key}");
    }
}

#[test]
fn evidence_mentions_bind_payload_span_status_rls_and_immutability() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    admin
        .execute(
            "INSERT INTO private.evidence_mentions(\
               tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,subject_id,rule_version,resolution_status) \
             VALUES ($1,$2,$3,0,3,'ada',$4,'m28-a1a','RESOLVED')",
            &[
                &world.tenant,
                &world.evidence,
                &world.payload,
                &world.subject_a,
            ],
        )
        .expect("valid mention");

    let forged = vec![0x22u8; 32];
    let forged_err = admin
        .execute(
            "INSERT INTO private.evidence_mentions(\
               tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,rule_version,resolution_status) \
             VALUES ($1,$2,$3,0,3,'ada','m28-a1a','UNRESOLVED')",
            &[&world.tenant, &world.evidence, &forged],
        )
        .expect_err("forged payload");
    assert_eq!(sqlstate(&forged_err), Some(SqlState::CHECK_VIOLATION));

    for (start, end) in [(-1, 3), (3, 3), (4, 3)] {
        let err = admin
            .execute(
                "INSERT INTO private.evidence_mentions(\
                   tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,rule_version,resolution_status) \
                 VALUES ($1,$2,$3,$4,$5,'ada','m28-a1a','UNRESOLVED')",
                &[&world.tenant, &world.evidence, &world.payload, &start, &end],
            )
            .expect_err("bad span");
        assert_eq!(sqlstate(&err), Some(SqlState::CHECK_VIOLATION));
    }

    let resolved_null = admin
        .execute(
            "INSERT INTO private.evidence_mentions(\
               tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,rule_version,resolution_status) \
             VALUES ($1,$2,$3,0,3,'ada','m28-a1a','RESOLVED')",
            &[&world.tenant, &world.evidence, &world.payload],
        )
        .expect_err("resolved without subject");
    assert_eq!(sqlstate(&resolved_null), Some(SqlState::CHECK_VIOLATION));

    let unresolved_subject = admin
        .execute(
            "INSERT INTO private.evidence_mentions(\
               tenant_id,evidence_id,payload_sha256,byte_start,byte_end,normalized_surface,subject_id,rule_version,resolution_status) \
             VALUES ($1,$2,$3,0,3,'ada',$4,'m28-a1a','UNRESOLVED')",
            &[
                &world.tenant,
                &world.evidence,
                &world.payload,
                &world.subject_a,
            ],
        )
        .expect_err("unresolved with subject");
    assert_eq!(
        sqlstate(&unresolved_subject),
        Some(SqlState::CHECK_VIOLATION)
    );

    as_gateway(&mut admin, world.other);
    let hidden: i64 = admin
        .query_one("SELECT count(*) FROM private.evidence_mentions", &[])
        .expect("cross-tenant mention read")
        .get(0);
    assert_eq!(hidden, 0, "FORCE RLS hides the other tenant mentions");
    reset_role(&mut admin);

    let update = admin
        .execute(
            "UPDATE private.evidence_mentions SET rule_version = 'other' WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("mention update");
    assert_eq!(sqlstate(&update), Some(SqlState::CHECK_VIOLATION));
    let delete = admin
        .execute(
            "DELETE FROM private.evidence_mentions WHERE tenant_id = $1",
            &[&world.tenant],
        )
        .expect_err("mention delete");
    assert_eq!(sqlstate(&delete), Some(SqlState::CHECK_VIOLATION));
}

#[test]
fn enum_contracts_match_pg_catalog() {
    let Some(mut admin) = connect() else {
        return;
    };
    let kinds = check_labels(
        &mut admin,
        "private.subject_resolution_events",
        "subject_resolution_events_kind_check",
    );
    let expected_kinds: BTreeSet<_> = SubjectResolutionEventKind::ALL
        .into_iter()
        .map(SubjectResolutionEventKind::as_str)
        .map(str::to_owned)
        .collect();
    assert_eq!(kinds, expected_kinds);

    let statuses = check_labels(
        &mut admin,
        "private.evidence_mentions",
        "evidence_mentions_status_check",
    );
    let expected_statuses: BTreeSet<_> = EvidenceMentionStatus::ALL
        .into_iter()
        .map(EvidenceMentionStatus::as_str)
        .map(str::to_owned)
        .collect();
    assert_eq!(statuses, expected_statuses);
}
