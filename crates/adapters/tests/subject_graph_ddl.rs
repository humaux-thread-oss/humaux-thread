//! `adapters::tests::subject_graph_ddl` — M28-A1 checks migration 0371 subject-key equality, alias homonyms, resolution-event replay, DOCUMENT merge exclusion, evidence-mention payload binding, and the subject_repo adapter doors.
//! Depends-on: crates=[humaux-adapters, humaux-domain, postgres, sqlx, tokio, uuid]; services=[PostgreSQL(owner) r=[private.subject_aliases] w=[control.private_reasoning_domains, control.tenants, control.users, private.evidence_mentions, private.evidence_objects, private.subject_aliases, private.subject_keys, private.subject_resolution_events, private.subjects] x=[private.normalize_subject_key], PostgreSQL(role_gateway) r=[private.evidence_mentions, private.subject_aliases, private.subject_resolution_events, private.subjects] w=[private.evidence_mentions, private.subject_aliases, private.subject_keys, private.subject_resolution_events]]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::evidence_mention_repo, adapters::subject_repo, domain::error, domain::subject]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; CRM keys keep the caller bytes required by current writers]
//! Spec: ADR-0145 D2; ADR-0145 D3; ADR-0145 D4; Baseline §6.2.2; §78.2

use humaux_adapters::evidence_mention_repo::record_evidence_mention_in_txn;
use humaux_adapters::subject_repo::{
    add_subject_alias_in_txn, find_alias_candidates_in_txn, record_resolution_event_in_txn,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::subject::EvidenceId;
use humaux_domain::subject::{
    EvidenceMentionInput, EvidenceMentionStatus, MAX_ALIAS_CANDIDATES, SubjectAliasInput,
    SubjectId, SubjectResolutionEventInput, SubjectResolutionEventKind,
};
use postgres::{Client, NoTls, error::SqlState};
use sqlx::{Connection, PgConnection};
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

#[test]
fn subject_resolution_conditional_checks_match_catalog() {
    let Some(mut admin) = connect() else {
        return;
    };
    let event_labels = [
        SubjectResolutionEventKind::Merge,
        SubjectResolutionEventKind::Unmerge,
    ]
    .map(SubjectResolutionEventKind::as_str)
    .map(|label| format!("'{label}'::text"))
    .join(", ");
    assert!(SubjectResolutionEventKind::ALL.contains(&SubjectResolutionEventKind::Merge));
    assert!(SubjectResolutionEventKind::ALL.contains(&SubjectResolutionEventKind::Unmerge));
    assert!(EvidenceMentionStatus::ALL.contains(&EvidenceMentionStatus::Resolved));
    for (table, constraint, expected) in [
        (
            "private.subject_resolution_events",
            "subject_resolution_events_merge_target",
            format!(
                "CHECK (((event_kind <> ALL (ARRAY[{event_labels}])) OR (target_subject_id IS NOT NULL)))"
            ),
        ),
        (
            "private.evidence_mentions",
            "evidence_mentions_resolved_subject",
            format!(
                "CHECK (((resolution_status = '{}'::text) = (subject_id IS NOT NULL)))",
                EvidenceMentionStatus::Resolved.as_str()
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

fn digest32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("payload_sha256 is 32 bytes")
}

fn seed_other_subject_and_evidence(admin: &mut Client, tenant: Uuid) -> (Uuid, Uuid, [u8; 32]) {
    let user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("other user")
        .get(0);
    let domain: Uuid = admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
             VALUES ($1,'m28-a1b-b',$2,'ACTIVE') RETURNING reasoning_domain_id",
            &[&tenant, &user],
        )
        .expect("other domain")
        .get(0);
    let subject = insert_subject(admin, tenant, "PERSON", "Other");
    let payload_text = "Other tenant mention";
    let evidence: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','TENANT_SHARED',$3) \
             RETURNING evidence_id",
            &[&tenant, &payload_text, &domain],
        )
        .expect("other evidence")
        .get(0);
    let payload: Vec<u8> = admin
        .query_one(
            "SELECT payload_sha256 FROM private.evidence_objects WHERE tenant_id = $1 AND evidence_id = $2",
            &[&tenant, &evidence],
        )
        .expect("other payload")
        .get(0);
    (subject, evidence, digest32(&payload))
}

async fn gateway_txn(
    conn: &mut PgConnection,
    tenant: Uuid,
) -> sqlx::Transaction<'_, sqlx::Postgres> {
    // dep: PostgreSQL(any) — pool/txn query execution
    let mut txn = conn.begin().await.expect("begin gateway txn");
    // dep: PostgreSQL(role_gateway) — test switches PG role to exercise RLS
    sqlx::query("SET LOCAL ROLE role_gateway")
        .execute(&mut *txn)
        .await
        .expect("set role_gateway");
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *txn)
        .await
        .expect("tenant guc");
    txn
}

fn block_on<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(fut)
}

async fn rollback_txn(txn: sqlx::Transaction<'_, sqlx::Postgres>) {
    txn.rollback().await.expect("rollback gateway txn");
}

#[test]
fn subject_repo_aliases_homonyms_duplicates_and_bounded_candidates() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().expect("dsn");
    block_on(async {
        // dep: PostgreSQL(owner) — open a connection on the disposable HUMAUX_TEST_PG_DSN database
        let mut conn = PgConnection::connect(&dsn).await.expect("sqlx conn");
        let alias_a = SubjectAliasInput::new(
            SubjectId(world.subject_a),
            "Ada Lovelace",
            "en",
            "m28-a1b",
            EvidenceId(world.evidence),
        )
        .unwrap();
        let alias_b = SubjectAliasInput::new(
            SubjectId(world.subject_b),
            "Ada Lovelace",
            "en",
            "m28-a1b",
            EvidenceId(world.evidence),
        )
        .unwrap();
        let mut txn = gateway_txn(&mut conn, world.tenant).await;
        add_subject_alias_in_txn(&mut txn, world.tenant, &alias_a)
            .await
            .expect("alias a");
        add_subject_alias_in_txn(&mut txn, world.tenant, &alias_b)
            .await
            .expect("homonym alias b");
        txn.commit().await.expect("commit aliases");

        let mut dup_txn = gateway_txn(&mut conn, world.tenant).await;
        let dup = add_subject_alias_in_txn(&mut dup_txn, world.tenant, &alias_a)
            .await
            .expect_err("duplicate alias");
        assert_eq!(dup, ErrorCode::Conflict);
        rollback_txn(dup_txn).await;

        let mut search = gateway_txn(&mut conn, world.tenant).await;
        assert_eq!(
            find_alias_candidates_in_txn(&mut search, world.tenant, "Ada Lovelace", 0)
                .await
                .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            find_alias_candidates_in_txn(
                &mut search,
                world.tenant,
                "Ada Lovelace",
                MAX_ALIAS_CANDIDATES + 1
            )
            .await
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            find_alias_candidates_in_txn(&mut search, world.tenant, "   ", 5)
                .await
                .unwrap_err(),
            ErrorCode::InvalidInput
        );
        let hits = find_alias_candidates_in_txn(&mut search, world.tenant, "  ADA LOVELACE ", 20)
            .await
            .expect("candidates");
        assert!(hits.len() >= 2);
        assert!(hits.len() <= MAX_ALIAS_CANDIDATES);
        for pair in hits.windows(2) {
            assert!(
                pair[0].similarity > pair[1].similarity
                    || (pair[0].similarity == pair[1].similarity
                        && pair[0].alias_id <= pair[1].alias_id)
            );
        }
        rollback_txn(search).await;

        let mut other = gateway_txn(&mut conn, world.other).await;
        let hidden = find_alias_candidates_in_txn(&mut other, world.other, "Ada Lovelace", 20)
            .await
            .expect("tenant b search");
        assert!(hidden.is_empty(), "tenant B sees 0 of tenant A aliases");
        other.rollback().await.expect("rollback tenant b");
        conn.close().await.expect("close sqlx conn");
    });
}

#[test]
fn subject_repo_resolution_events_replay_and_document_exclusion() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().expect("dsn");
    let digest = digest32(&world.payload);
    block_on(async {
        // dep: PostgreSQL(owner) — open a connection on the disposable HUMAUX_TEST_PG_DSN database
        let mut conn = PgConnection::connect(&dsn).await.expect("sqlx conn");
        let mut txn = gateway_txn(&mut conn, world.tenant).await;
        for (kind, source, target, key) in [
            (
                SubjectResolutionEventKind::Merge,
                world.subject_a,
                Some(world.subject_b),
                "merge-ok",
            ),
            (
                SubjectResolutionEventKind::KeyLink,
                world.subject_a,
                None,
                "key-ok",
            ),
            (
                SubjectResolutionEventKind::AliasAdd,
                world.subject_b,
                None,
                "alias-ok",
            ),
        ] {
            let input = SubjectResolutionEventInput::new(
                kind,
                SubjectId(source),
                target.map(SubjectId),
                key,
                digest,
                EvidenceId(world.evidence),
            )
            .unwrap();
            record_resolution_event_in_txn(&mut txn, world.tenant, &input)
                .await
                .unwrap_or_else(|_| panic!("{key}"));
        }
        txn.commit().await.expect("commit events");
        conn.close().await.expect("close sqlx conn");
    });
}

#[test]
fn subject_repo_resolution_events_reject_replay_and_document_merge() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().expect("dsn");
    let digest = digest32(&world.payload);
    block_on(async {
        // dep: PostgreSQL(owner) — open a connection on the disposable HUMAUX_TEST_PG_DSN database
        let mut conn = PgConnection::connect(&dsn).await.expect("sqlx conn");
        let merge = SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::Merge,
            SubjectId(world.subject_a),
            Some(SubjectId(world.subject_b)),
            "merge-ok",
            digest,
            EvidenceId(world.evidence),
        )
        .unwrap();
        let mut seed_txn = gateway_txn(&mut conn, world.tenant).await;
        record_resolution_event_in_txn(&mut seed_txn, world.tenant, &merge)
            .await
            .expect("seed merge");
        seed_txn.commit().await.expect("commit seed merge");

        let replay = SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::Merge,
            SubjectId(world.subject_a),
            Some(SubjectId(world.subject_b)),
            "merge-ok",
            digest,
            EvidenceId(world.evidence),
        )
        .unwrap();
        let mut replay_txn = gateway_txn(&mut conn, world.tenant).await;
        assert_eq!(
            record_resolution_event_in_txn(&mut replay_txn, world.tenant, &replay)
                .await
                .unwrap_err(),
            ErrorCode::Conflict
        );
        rollback_txn(replay_txn).await;
        for (kind, source, target, key) in [
            (
                SubjectResolutionEventKind::Merge,
                world.document,
                Some(world.subject_a),
                "doc-source-merge",
            ),
            (
                SubjectResolutionEventKind::Merge,
                world.subject_a,
                Some(world.document),
                "doc-target-merge",
            ),
            (
                SubjectResolutionEventKind::Unmerge,
                world.document,
                Some(world.subject_a),
                "doc-source-unmerge",
            ),
            (
                SubjectResolutionEventKind::Unmerge,
                world.subject_a,
                Some(world.document),
                "doc-target-unmerge",
            ),
        ] {
            let input = SubjectResolutionEventInput::new(
                kind,
                SubjectId(source),
                target.map(SubjectId),
                key,
                digest,
                EvidenceId(world.evidence),
            )
            .unwrap();
            let mut doc_txn = gateway_txn(&mut conn, world.tenant).await;
            let err = record_resolution_event_in_txn(&mut doc_txn, world.tenant, &input)
                .await
                .expect_err(key);
            assert!(
                matches!(err, ErrorCode::Conflict | ErrorCode::InvalidInput),
                "{key}: {err:?}"
            );
            rollback_txn(doc_txn).await;
        }
        conn.close().await.expect("close sqlx conn");
    });
}

#[test]
fn subject_repo_evidence_mentions_payload_span_and_cross_tenant() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let dsn = dsn().expect("dsn");
    let digest = digest32(&world.payload);
    block_on(async {
        // dep: PostgreSQL(owner) — open a connection on the disposable HUMAUX_TEST_PG_DSN database
        let mut conn = PgConnection::connect(&dsn).await.expect("sqlx conn");
        let mut txn = gateway_txn(&mut conn, world.tenant).await;
        let resolved = EvidenceMentionInput::new(
            EvidenceId(world.evidence),
            digest,
            (0, 3),
            "ada",
            Some(SubjectId(world.subject_a)),
            "m28-a1b",
            EvidenceMentionStatus::Resolved,
        )
        .unwrap();
        record_evidence_mention_in_txn(&mut txn, world.tenant, &resolved)
            .await
            .expect("resolved mention");
        let unresolved = EvidenceMentionInput::new(
            EvidenceId(world.evidence),
            digest,
            (4, 12),
            "lovelace",
            None,
            "m28-a1b",
            EvidenceMentionStatus::Unresolved,
        )
        .unwrap();
        record_evidence_mention_in_txn(&mut txn, world.tenant, &unresolved)
            .await
            .expect("unresolved mention");
        txn.commit().await.expect("commit mentions");
        conn.close().await.expect("close sqlx conn");
    });
}

#[test]
fn subject_repo_evidence_mentions_reject_forged_payload_and_cross_tenant() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let (other_subject, other_evidence, other_payload) =
        seed_other_subject_and_evidence(&mut admin, world.other);
    let dsn = dsn().expect("dsn");
    let digest = digest32(&world.payload);
    block_on(async {
        // dep: PostgreSQL(owner) — open a connection on the disposable HUMAUX_TEST_PG_DSN database
        let mut conn = PgConnection::connect(&dsn).await.expect("sqlx conn");
        let forged = EvidenceMentionInput::new(
            EvidenceId(world.evidence),
            [0x22; 32],
            (0, 3),
            "ada",
            None,
            "m28-a1b",
            EvidenceMentionStatus::Unresolved,
        )
        .unwrap();
        let mut forged_txn = gateway_txn(&mut conn, world.tenant).await;
        let forged_err = record_evidence_mention_in_txn(&mut forged_txn, world.tenant, &forged)
            .await
            .expect_err("forged payload");
        assert!(matches!(
            forged_err,
            ErrorCode::Conflict | ErrorCode::InvalidInput
        ));
        rollback_txn(forged_txn).await;
        assert!(
            EvidenceMentionInput::new(
                EvidenceId(world.evidence),
                digest,
                (3, 3),
                "ada",
                None,
                "m28-a1b",
                EvidenceMentionStatus::Unresolved,
            )
            .is_err()
        );
        let cross_subject = EvidenceMentionInput::new(
            EvidenceId(world.evidence),
            digest,
            (0, 3),
            "ada",
            Some(SubjectId(other_subject)),
            "m28-a1b",
            EvidenceMentionStatus::Resolved,
        )
        .unwrap();
        let mut cross_subject_txn = gateway_txn(&mut conn, world.tenant).await;
        let cross_subject_err =
            record_evidence_mention_in_txn(&mut cross_subject_txn, world.tenant, &cross_subject)
                .await
                .expect_err("cross-tenant subject");
        assert!(matches!(
            cross_subject_err,
            ErrorCode::TenantBoundary | ErrorCode::InvalidInput | ErrorCode::Forbidden
        ));
        rollback_txn(cross_subject_txn).await;
        let cross_evidence = EvidenceMentionInput::new(
            EvidenceId(other_evidence),
            other_payload,
            (0, 3),
            "ada",
            None,
            "m28-a1b",
            EvidenceMentionStatus::Unresolved,
        )
        .unwrap();
        let mut cross_evidence_txn = gateway_txn(&mut conn, world.tenant).await;
        let cross_evidence_err =
            record_evidence_mention_in_txn(&mut cross_evidence_txn, world.tenant, &cross_evidence)
                .await
                .expect_err("cross-tenant evidence");
        assert!(matches!(
            cross_evidence_err,
            ErrorCode::Conflict
                | ErrorCode::TenantBoundary
                | ErrorCode::InvalidInput
                | ErrorCode::Forbidden
        ));
        rollback_txn(cross_evidence_txn).await;
        conn.close().await.expect("close sqlx conn");
    });
}
