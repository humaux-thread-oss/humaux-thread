//! `adapters::tests::subject_keys_converge` — G-M28-5 exact CRM key convergence on PostgreSQL.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-testkit, postgres, sqlx, tokio, uuid];
//!   services=[PostgreSQL(owner) r=[private.subject_keys, private.subjects]
//!   w=[control.api_keys, control.tenants, control.workspaces],
//!   PostgreSQL(role_gateway) r=[private.subject_keys, private.subjects] w=[private.subjects]];
//!   env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, adapters::subject_repo,
//!   domain::error, domain::identity, domain::ids, domain::subject, testkit::disposable, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [80 concurrent role_gateway transactions resolve one exact CRM key to one subject;
//!   the test requires a disposable PostgreSQL database and owns only its synthetic tenant]
//! Spec: §6.1.3; §79.2; ADR-0028; G-M28-5

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use humaux_adapters::{
    postgres::RuntimeDbPool,
    subject_repo::{ensure_subject_by_key_in_txn, link_key, register_subject},
};
use humaux_domain::{
    error::ErrorCode,
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{TenantId, WorkspaceId},
    subject::{SubjectId, SubjectKey, SubjectKeyKind, SubjectKind, SubjectRole},
};
use humaux_testkit::{disposable, fixture_purge};
use postgres::{Client, NoTls};
use sqlx::{Postgres, Transaction, postgres::PgPoolOptions};
use tokio::{sync::Barrier, task::JoinSet, time::timeout};
use uuid::Uuid;

const WRITERS: usize = 80;
const EXISTING_KEY: &str = "CRM-α:427";
const STAGED_KEY: &str = "caller rollback";
const SENTINEL_NAME: &str = "Outer transaction sentinel";

struct Fixture {
    admin: Client,
    auth: AuthorizationScope,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let purge = fixture_purge::purge_tenant_fixture_sql(&self.auth.tenant_id().0.to_string())
            .expect("fixture tenant ID");
        if let Err(error) = self.admin.batch_execute(&purge) {
            eprintln!("subject_keys_converge fixture cleanup: {error}");
        }
    }
}

fn seed_scope(admin: &mut Client) -> AuthorizationScope {
    let row = admin
        .query_one(
            "WITH tenant AS (
                 INSERT INTO control.tenants (name, state)
                 VALUES ('e2e-fixture M28-3 CRM convergence', 'ACTIVE') RETURNING tenant_id
             ), workspace AS (
                 INSERT INTO control.workspaces (tenant_id, name)
                 SELECT tenant_id, 'subject keys converge' FROM tenant
                 RETURNING tenant_id, workspace_id
             )
             INSERT INTO control.api_keys
                 (tenant_id, workspace_id, prefix, key_hash, status, scopes,
                  authorization_version, tenant_security_epoch)
             SELECT tenant_id, workspace_id, tenant_id::text, sha256('synthetic'::bytea),
                    'ACTIVE', '{memory:write}', 1, 0 FROM workspace
             RETURNING tenant_id, workspace_id, api_key_id",
            &[],
        )
        .expect("seed workspace-bound synthetic credential");
    AuthorizationScope::new(
        TenantId(row.get(0)),
        PrincipalId(row.get(2)),
        None,
        BoundedSet::new([WorkspaceId(row.get(1))]).expect("one workspace"),
    )
}

fn subject_count(fixture: &mut Fixture) -> i64 {
    fixture
        .admin
        .query_one(
            "SELECT count(*) FROM private.subjects WHERE tenant_id = $1",
            &[&fixture.auth.tenant_id().0],
        )
        .expect("subject census")
        .get(0)
}

async fn race(gateway_dsn: &str, auth: &AuthorizationScope, key: &SubjectKey) -> SubjectId {
    // dep: PostgreSQL(role_gateway) — one session per writer until the start barrier.
    let pool = PgPoolOptions::new()
        .max_connections(WRITERS as u32)
        .connect(gateway_dsn)
        .await
        .expect("gateway pool");
    let auth = Arc::new(auth.clone());
    let key = Arc::new(key.clone());
    let start = Arc::new(Barrier::new(WRITERS));
    let mut writers = JoinSet::new();
    for _ in 0..WRITERS {
        let (pool, start, auth, key) = (pool.clone(), start.clone(), auth.clone(), key.clone());
        writers.spawn(async move {
            // dep: PostgreSQL(role_gateway) — each caller owns a separate transaction.
            let mut txn = pool.begin().await.expect("open caller transaction");
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *txn)
                .await
                .expect("writer backend");
            start.wait().await;
            let resolved = ensure_subject_by_key_in_txn(
                &mut txn,
                &auth,
                SubjectKind::Organisation,
                "Synthetic organisation",
                &key,
            )
            .await;
            let usable: Result<bool, _> = sqlx::query_scalar(
                "SELECT current_user = 'role_gateway' AND pg_backend_pid() = $1",
            )
            .bind(pid)
            .fetch_one(&mut *txn)
            .await;
            let commit = txn.commit().await;
            (pid, resolved, usable, commit)
        });
    }
    let outcomes = timeout(Duration::from_secs(60), async {
        let mut outcomes = Vec::with_capacity(WRITERS);
        while let Some(outcome) = writers.join_next().await {
            outcomes.push(outcome.expect("writer task"));
        }
        outcomes
    })
    .await
    .expect("80 gateway transactions finish");
    assert_eq!(
        outcomes
            .iter()
            .map(|row| row.0)
            .collect::<BTreeSet<_>>()
            .len(),
        WRITERS,
        "G-M28-5: 80 distinct concurrent gateway backends"
    );
    let failures: Vec<_> = outcomes
        .iter()
        .filter(|(_, resolved, usable, commit)| {
            resolved.is_err() || !matches!(usable, Ok(true)) || commit.is_err()
        })
        .collect();
    assert!(
        failures.is_empty(),
        "G-M28-5: all 80 callers resolve and keep their outer transaction usable; {} failed, first: {:?}",
        failures.len(),
        failures.first()
    );
    let winner = outcomes[0].1.unwrap();
    assert!(outcomes.iter().all(|row| row.1 == Ok(winner)));
    pool.close().await;
    winner
}

async fn register_existing_key(
    ordinary: &RuntimeDbPool,
    auth: &AuthorizationScope,
) -> (SubjectId, SubjectKey) {
    let first = register_subject(
        ordinary,
        auth,
        SubjectKind::Person,
        "Synthetic person",
        &[SubjectRole::Customer],
    )
    .await
    .expect("ordinary registration");
    let second = register_subject(ordinary, auth, SubjectKind::Person, "Synthetic person", &[])
        .await
        .expect("ordinary registration still creates a new subject");
    assert_ne!(first.subject_id, second.subject_id);
    let distinct = SubjectKey::new(SubjectKeyKind::Crm, EXISTING_KEY).unwrap();
    link_key(ordinary, auth, SubjectId(first.subject_id), &distinct)
        .await
        .expect("ordinary link preserves the distinct value");
    assert_eq!(
        link_key(ordinary, auth, SubjectId(second.subject_id), &distinct)
            .await
            .unwrap_err(),
        ErrorCode::Conflict
    );
    (SubjectId(first.subject_id), distinct)
}

async fn check_existing_then_stage_rollback(
    gateway_dsn: &str,
    auth: &AuthorizationScope,
) -> (Transaction<'static, Postgres>, Uuid, SubjectId, SubjectId) {
    // dep: PostgreSQL(role_gateway) — exercise the existing runtime registry entries.
    let ordinary = RuntimeDbPool::connect(gateway_dsn).await.expect("gateway");
    let (expected, distinct) = register_existing_key(&ordinary, auth).await;

    // dep: PostgreSQL(role_gateway) — observe the caller-owned rollback independently.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(gateway_dsn)
        .await
        .expect("gateway pool");
    // dep: PostgreSQL(role_gateway) — keep the outer transaction open for the owner census.
    let mut txn = pool.begin().await.expect("open caller transaction");
    let tenant_id = auth.tenant_id().0;
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *txn)
        .await
        .expect("scope the caller to the fixture tenant");
    let sentinel: Uuid = sqlx::query_scalar(
        "INSERT INTO private.subjects (tenant_id, kind, display_name)
         VALUES ($1, 'PERSON', $2) RETURNING subject_id",
    )
    .bind(tenant_id)
    .bind(SENTINEL_NAME)
    .fetch_one(&mut *txn)
    .await
    .expect("write sentinel before the helper opens its savepoint");
    let existing = ensure_subject_by_key_in_txn(
        &mut txn,
        auth,
        SubjectKind::Organisation,
        "Unused name",
        &distinct,
    )
    .await
    .expect("reuse the already registered key");
    assert_eq!(existing, expected);
    let sentinel_visible: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM private.subjects
                       WHERE tenant_id = $1 AND subject_id = $2 AND display_name = $3)",
    )
    .bind(tenant_id)
    .bind(sentinel)
    .bind(SENTINEL_NAME)
    .fetch_one(&mut *txn)
    .await
    .expect("read the sentinel in the caller transaction after the existing-key call");
    assert!(
        sentinel_visible,
        "G-M28-5: existing-key savepoint rollback must preserve the outer sentinel"
    );

    let new_key = SubjectKey::new(SubjectKeyKind::Crm, STAGED_KEY).unwrap();
    let transient = ensure_subject_by_key_in_txn(
        &mut txn,
        auth,
        SubjectKind::Organisation,
        "Transient",
        &new_key,
    )
    .await
    .expect("outer transaction can still write");
    assert_ne!(transient, existing);
    let staged: (Uuid, String, String) = sqlx::query_as(
        "SELECT k.subject_id, s.kind, s.display_name
         FROM private.subject_keys k JOIN private.subjects s USING (tenant_id, subject_id)
         WHERE k.tenant_id = $1 AND k.key_kind = 'CRM' AND k.key_value = $2
           AND s.merged_into IS NULL",
    )
    .bind(tenant_id)
    .bind(STAGED_KEY)
    .fetch_one(&mut *txn)
    .await
    .expect("read staged key and live subject before caller rollback");
    assert_eq!(
        staged,
        (transient.0, "ORGANISATION".into(), "Transient".into())
    );
    (txn, sentinel, transient, existing)
}

#[test]
#[ignore = "lane(a:shared_db) G-M28-5 holds 80 gateway connections at once against the cluster-wide limit of 100"]
fn g_m28_5_eighty_crm_writers_converge() {
    let admin_dsn = std::env::var("HUMAUX_TEST_PG_DSN").expect("CI owner DSN");
    // dep: PostgreSQL(owner) — seed and census only the synthetic fixture tenant.
    let mut admin = Client::connect(&admin_dsn, NoTls).expect("fixture owner");
    disposable::require_disposable(&mut admin).expect("disposable CI database");
    let version: i32 = admin
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .expect("PostgreSQL version")
        .get(0);
    println!("G-M28-5 PostgreSQL server_version_num={version}");
    let auth = seed_scope(&mut admin);
    let mut fixture = Fixture { admin, auth };
    let gateway_dsn = std::env::var("HUMAUX_GATEWAY_PG_DSN").expect("CI gateway DSN");
    let key = SubjectKey::new(SubjectKeyKind::Crm, " CRM-α:427 ").unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let winner = runtime.block_on(race(&gateway_dsn, &fixture.auth, &key));
    assert_eq!(subject_count(&mut fixture), 1, "no speculative subjects");
    let keys = fixture
        .admin
        .query(
            "SELECT subject_id, key_kind, key_value FROM private.subject_keys WHERE tenant_id = $1",
            &[&fixture.auth.tenant_id().0],
        )
        .expect("key census");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].get::<_, Uuid>(0), winner.0);
    assert_eq!(keys[0].get::<_, String>(1), "CRM");
    assert_eq!(keys[0].get::<_, String>(2).as_bytes(), key.value.as_bytes());

    let (txn, sentinel, transient, existing) = runtime.block_on(
        check_existing_then_stage_rollback(&gateway_dsn, &fixture.auth),
    );
    assert_eq!(subject_count(&mut fixture), 3, "no internal commit");
    runtime.block_on(txn.rollback()).unwrap();
    assert_eq!(
        subject_count(&mut fixture),
        3,
        "caller rollback owns the write"
    );
    let tenant_id = fixture.auth.tenant_id().0;
    let after = fixture
        .admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM private.subjects WHERE tenant_id = $1 AND subject_id = $2),
                    EXISTS (SELECT 1 FROM private.subjects WHERE tenant_id = $1 AND subject_id = $3),
                    EXISTS (SELECT 1 FROM private.subject_keys
                            WHERE tenant_id = $1 AND key_kind = 'CRM' AND key_value = $4)",
            &[&tenant_id, &sentinel, &transient.0, &STAGED_KEY],
        )
        .expect("independent owner read after caller rollback");
    assert!(!after.get::<_, bool>(0), "outer sentinel must roll back");
    assert!(!after.get::<_, bool>(1), "staged subject must roll back");
    assert!(!after.get::<_, bool>(2), "staged key must roll back");
    for (value, expected) in [(EXISTING_KEY, existing), (key.value.as_str(), winner)] {
        let actual: Uuid = fixture
            .admin
            .query_one(
                "SELECT k.subject_id FROM private.subject_keys k
                 JOIN private.subjects s USING (tenant_id, subject_id)
                 WHERE k.tenant_id = $1 AND k.key_kind = 'CRM' AND k.key_value = $2
                   AND s.merged_into IS NULL",
                &[&tenant_id, &value],
            )
            .expect("independent owner read of the original live winner")
            .get(0);
        assert_eq!(actual, expected.0, "original CRM winner changed");
    }
    println!(
        "G-M28-5 CALLER_ROLLBACK_OK sentinel_preserved staged_key_and_subject_visible independent_rollback_clean winners_unchanged"
    );
    println!("G-M28-5 CRM_CONVERGENCE_OK writers={WRITERS} subjects=1 keys=1");
}
