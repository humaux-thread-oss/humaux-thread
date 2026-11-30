//! `maintenance::tests::restore_erasure` — PG19 confirmation, journal and replay contract.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, serde_json, sqlx, tokio, uuid]; services=[subprocess(docker), subprocess(humaux-maintenance), PostgreSQL(owner) r=[control.erasure_journal_v2, control.erasure_journal_v2_head, control.erasure_ledger, private.memory_records] w=[control.api_keys, control.confirm_tokens, control.memberships, control.private_reasoning_domains, control.tenants, control.users, control.workspace_memberships, control.workspaces, private.evidence_objects, private.memory_evidence, private.memory_records] x=[private.erasure_journal_v2_target_hash, private.verify_erasure_journal_v2], PostgreSQL(role_gateway), PostgreSQL(role_maintenance) x=[control.erasure_journal_covers], fs(disposable journal)]; env=[CARGO_BIN_EXE_humaux-maintenance, HUMAUX_ERASURE_JOURNAL_DIR, HUMAUX_GATEWAY_PG_DSN,
//!   HUMAUX_GATEWAY_PROJECTION_LAG_SECONDS, HUMAUX_MAINTENANCE_DR_PGDATA_FS_PATH, HUMAUX_MAINTENANCE_DR_REPO_FS_PATH,
//!   HUMAUX_MAINTENANCE_PG_DSN, HUMAUX_MAINTENANCE_SERVE_CONFIRM_TOKENS_CONSUMED_RETENTION_SECONDS, HUMAUX_MAINTENANCE_SERVE_CYCLE_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_JOBS_DEAD_RETENTION_SECONDS, HUMAUX_MAINTENANCE_SERVE_JOBS_DONE_RETENTION_SECONDS, HUMAUX_MAINTENANCE_SERVE_LOST_AFTER_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_LEAD_SECONDS, HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_SUBSCRIPTION_MONTHS, HUMAUX_MAINTENANCE_SERVE_REDRIVE_COOLDOWN_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_REISSUE_COOLDOWN_SECONDS, HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN, HUMAUX_PRIVATE_WORKER_DISTILL_BUDGET_WINDOW_SECS,
//!   HUMAUX_SEC01_FIXTURE, HUMAUX_TEST_PG_DSN]; modules=[adapters::confirm_token_repo, adapters::forget_repo, adapters::postgres, application::forget, domain::confirm, domain::identity, domain::ids, testkit::disposable]
//! Called-by: [cargo-test]
//! Invariants: [private networkless Docker PG19, seeded synthetic identity and unprivileged confirmation; scratch witness only]
//! Spec: ADR-0092 D-F; ADR-0121 D-E

use std::{fs, os::unix::fs::OpenOptionsExt, path::Path, process::Command};

use humaux_adapters::{
    confirm_token_repo::ConfirmationClaim, forget_repo, postgres::MaintenanceDbPool,
};
use humaux_application::forget::{
    DeletionScopeKind, ErasureJournalStore, ErasureRecord, confirmation_digest,
    erasure_replay_plan, erasure_watermark,
};
use humaux_domain::{
    confirm::DestructiveOp,
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{TenantId, UserId, WorkspaceId},
};
use humaux_testkit::disposable::require_disposable;
use sqlx::Connection;
use uuid::Uuid;

#[cfg(target_os = "linux")]
const PG19: &str =
    "postgres:19.0@sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60";
#[cfg(target_os = "linux")]
const FIXTURE: &str = r#"
root=$(mktemp -d /tmp/sec01.XXXXXX)
initdb -D "$root/data" --auth=trust --locale-provider=libc --lc-collate=en_US.utf8 --lc-ctype=en_US.utf8 >/dev/null
pg_ctl -D "$root/data" -l "$root/postgres.log" -o "-h 127.0.0.1 -k $root" -w start >/dev/null
export PGHOST=127.0.0.1 PGUSER=postgres PGDATABASE=humaux_thread_ci_sec01
createdb "$PGDATABASE"
createdb humaux_thread_ci_sec01_scratch
/maintenance migrate --dev-placeholder-roles --dsn "host=$PGHOST user=postgres dbname=$PGDATABASE"
export HUMAUX_TEST_PG_DSN="postgresql://postgres@127.0.0.1/$PGDATABASE"
export HUMAUX_GATEWAY_PG_DSN="postgresql://role_gateway@127.0.0.1/$PGDATABASE"
export HUMAUX_MAINTENANCE_PG_DSN="postgresql://role_maintenance@127.0.0.1/$PGDATABASE"
export HUMAUX_SEC01_FIXTURE="$root/journal.jsonl"
/test --ignored --exact "$1" --nocapture
"#;

#[cfg(target_os = "linux")]
#[test]
fn isolated_erasure_pg19() {
    pg19_case("erasure_pg19_inner");
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_erasure_pg19_complete_tail() {
    pg19_case("erasure_pg19_complete_tail_inner");
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_erasure_pg19_disabled() {
    pg19_case("erasure_pg19_disabled_inner");
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_erasure_pg19_receipt_refusal() {
    pg19_case("erasure_pg19_receipt_refusal_inner");
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_erasure_pg19_journal_v2() {
    pg19_case("erasure_pg19_journal_v2_inner");
}

#[cfg(target_os = "linux")]
fn pg19_case(name: &str) {
    let binary = env!("CARGO_BIN_EXE_humaux-maintenance");
    let tests = std::env::current_exe().expect("current test executable");
    // dep: subprocess(docker) — PG19 is reachable inside the disposable container only.
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--memory",
            "1536m",
            "--user",
            "postgres",
            "--mount",
        ])
        .arg(format!(
            "type=bind,source={binary},target=/maintenance,readonly"
        ))
        .arg("--mount")
        .arg(format!(
            "type=bind,source={},target=/test,readonly",
            tests.display()
        ))
        .args(["--entrypoint", "bash", PG19, "-euc", FIXTURE, "--", name])
        .output()
        .expect("Docker required");
    assert!(
        output.status.success(),
        "isolated PG19 failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

struct Fixture {
    rt: tokio::runtime::Runtime,
    maintenance: MaintenanceDbPool,
    tenant: Uuid,
    user: Uuid,
    workspace: Uuid,
    domain: Uuid,
    auth: AuthorizationScope,
    gateway_dsn: String,
}

impl Fixture {
    fn seed(owner: &mut postgres::Client) -> Self {
        let [tenant, user, workspace, domain, principal] = std::array::from_fn(|_| Uuid::new_v4());
        // dep: PostgreSQL(owner) — isolated synthetic actor and write scope.
        let mut txn = owner.transaction().unwrap();
        txn.execute("INSERT INTO control.tenants(tenant_id,name,state) VALUES($1,'sec01 synthetic','ACTIVE')", &[&tenant]).unwrap();
        txn.execute(
            "INSERT INTO control.users(user_id,state) VALUES($1,'ACTIVE')",
            &[&user],
        )
        .unwrap();
        txn.execute("INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES($1,$2,'member','ACTIVE')", &[&tenant,&user]).unwrap();
        txn.execute("INSERT INTO control.workspaces(workspace_id,tenant_id,name) VALUES($1,$2,'sec01 synthetic')", &[&workspace,&tenant]).unwrap();
        txn.execute("INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role,state) VALUES($1,$2,$3,'MEMBER','ACTIVE')", &[&tenant,&workspace,&user]).unwrap();
        txn.execute("INSERT INTO control.private_reasoning_domains(reasoning_domain_id,tenant_id,name) VALUES($1,$2,'default')", &[&domain,&tenant]).unwrap();
        let key_hash = [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
        txn.execute(
            "INSERT INTO control.api_keys
             (api_key_id,tenant_id,prefix,key_hash,status,scopes,authorization_version,user_id,workspace_id,tenant_security_epoch,user_security_epoch)
             VALUES($1,$2,$3,$4,'ACTIVE',ARRAY['memory:write'],1,$5,$6,0,0)",
            &[&principal,&tenant,&principal.to_string(),&key_hash,&user,&workspace],
        ).unwrap();
        txn.commit().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dsn = std::env::var("HUMAUX_MAINTENANCE_PG_DSN").unwrap();
        // dep: PostgreSQL(role_maintenance) — actual maintenance identity for the journal.
        let maintenance = rt.block_on(MaintenanceDbPool::connect(&dsn)).unwrap();
        Self {
            rt,
            maintenance,
            tenant,
            user,
            workspace,
            domain,
            auth: AuthorizationScope::new(
                TenantId(tenant),
                PrincipalId(principal),
                Some(UserId(user)),
                BoundedSet::new([WorkspaceId(workspace)]).unwrap(),
            ),
            gateway_dsn: std::env::var("HUMAUX_GATEWAY_PG_DSN").unwrap(),
        }
    }

    fn seed_memory(&self, owner: &mut postgres::Client) -> Uuid {
        // dep: PostgreSQL(owner) — isolated workspace-visible witness.
        let mut txn = owner.transaction().unwrap();
        let evidence: Uuid = txn.query_one(
            "INSERT INTO private.evidence_objects
             (tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,visibility_workspace_id,reasoning_domain_id)
             VALUES($1,'EVENT',$2,'INTERNAL','DirectUserInput','WORKSPACE_SHARED',$3,$4) RETURNING evidence_id",
            &[&self.tenant,&&[3_u8;32][..],&self.workspace,&self.domain],
        ).unwrap().get(0);
        let memory: Uuid = txn.query_one(
            r#"INSERT INTO private.memory_records
             (tenant_id,memory_type,content,visibility_class,visibility_workspace_id,authority_class,confidence,status,asserted_at)
             VALUES($1,'NOTE','{"title":"synthetic deletion"}','WORKSPACE_SHARED',$2,'ProjectConstraint',0.9,'active',clock_timestamp()) RETURNING memory_id"#,
            &[&self.tenant,&self.workspace],
        ).unwrap().get(0);
        txn.execute("INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode) VALUES($1,$2,'PRIMARY','SNAPSHOT')", &[&memory,&evidence]).unwrap();
        txn.commit().unwrap();
        memory
    }
}

fn freeze(h: &Fixture, owner: &mut postgres::Client) -> (Uuid, ConfirmationClaim) {
    let memory = h.seed_memory(owner);
    (
        memory,
        freeze_target(h, owner, DeletionScopeKind::Memory, memory),
    )
}

fn freeze_target(
    h: &Fixture,
    owner: &mut postgres::Client,
    scope: DeletionScopeKind,
    target: Uuid,
) -> ConfirmationClaim {
    let request = h.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — tenant scope shared with the confirmation
        let mut conn = sqlx::PgConnection::connect(&h.gateway_dsn).await.unwrap();
        // dep: PostgreSQL(role_gateway) — keep tenant scope transaction-local
        let mut txn = conn.begin().await.unwrap();
        let frozen = match scope {
            DeletionScopeKind::Memory => {
                forget_repo::freeze_memory_in_txn(&mut txn, &h.auth, target).await
            }
            DeletionScopeKind::EvidenceClosure => {
                forget_repo::freeze_evidence_closure_in_txn(&mut txn, &h.auth, &[target]).await
            }
            _ => unreachable!(),
        }
        .unwrap();
        txn.commit().await.unwrap();
        frozen
    });
    let digest = confirmation_digest(scope, &request.manifest_hash);
    let nonce = [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
    owner.execute(
        "INSERT INTO control.confirm_tokens
          (tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256)
         VALUES ($1,$2,'memory.forget',$3,$4,clock_timestamp()+interval '1 hour',$5,$6)",
        &[&h.tenant,&h.user,&request.request_id,&nonce,&h.workspace,&&digest[..]],
    ).unwrap();
    ConfirmationClaim {
        op: DestructiveOp::MemoryForget,
        target_id: request.request_id,
        successor_id: None,
        nonce_sha256: nonce.try_into().unwrap(),
        request_sha256: Some(digest),
    }
}

fn accept(h: &Fixture, claim: &ConfirmationClaim) {
    confirm(h, claim, true);
}

fn confirm(h: &Fixture, claim: &ConfirmationClaim, commit: bool) {
    h.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — confirmation belongs to the original actor
        let mut conn = sqlx::PgConnection::connect(&h.gateway_dsn).await.unwrap();
        // dep: PostgreSQL(role_gateway) — keep tenant scope transaction-local
        let mut txn = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL synchronous_commit = off")
            .execute(&mut *txn)
            .await
            .unwrap();
        forget_repo::accept_in_txn(&mut txn, &h.auth, claim.target_id, Some(claim))
            .await
            .unwrap();
        let mode: String = sqlx::query_scalar("SHOW synchronous_commit")
            .fetch_one(&mut *txn)
            .await
            .unwrap();
        assert_eq!(mode, "on", "confirmation must override async commit");
        if commit {
            txn.commit().await.unwrap();
        } else {
            txn.rollback().await.unwrap();
        }
    })
}

type JournalHead = (Uuid, i64, Vec<u8>);

fn journal_head(owner: &mut postgres::Client) -> JournalHead {
    // dep: PostgreSQL(owner) — capture the deployment head independently of the journal rows.
    let row = owner.query_one(
        "SELECT generation, record_no, record_sha256 FROM control.erasure_journal_v2_head WHERE singleton",
        &[],
    ).unwrap();
    (row.get(0), row.get(1), row.get(2))
}

fn journal_rows(owner: &mut postgres::Client) -> serde_json::Value {
    // dep: PostgreSQL(owner) — inspect the v2 handoff shape.
    owner.query_one(
        "SELECT coalesce(jsonb_agg(to_jsonb(j) ORDER BY record_no), '[]') FROM control.erasure_journal_v2 j",
        &[],
    ).unwrap().get(0)
}

fn journal_v2_accepts(
    owner: &mut postgres::Client,
    records: &serde_json::Value,
    backup: &JournalHead,
    cutover: &JournalHead,
    inventory: &[Uuid],
) -> bool {
    // dep: PostgreSQL(owner) — run the v2 coverage check against both trusted pins.
    owner
        .query_one(
            "SELECT private.verify_erasure_journal_v2($1,$2,$3,$4,$5,$6,$7,$8)",
            &[
                records, &backup.0, &backup.1, &backup.2, &cutover.0, &cutover.1, &cutover.2,
                &inventory,
            ],
        )
        .unwrap()
        .get(0)
}

#[test]
#[ignore = "lane(c) the default isolated_erasure_pg19_journal_v2 test launches this in networkless PG19"]
fn erasure_pg19_journal_v2_inner() {
    let (mut owner, version) = pg19_owner();
    let h = Fixture::seed(&mut owner);
    let genesis = journal_head(&mut owner);
    let (memory, memory_claim) = freeze(&h, &mut owner);
    confirm(&h, &memory_claim, false);
    assert_eq!(
        journal_head(&mut owner),
        genesis,
        "confirmation rollback advanced head"
    );
    assert_eq!(
        journal_rows(&mut owner),
        serde_json::json!([]),
        "confirmation rollback left a row"
    );
    accept(&h, &memory_claim);
    let backup = journal_head(&mut owner);
    assert_eq!(
        backup.1, 1,
        "committed MEMORY must be in the durable prefix"
    );

    // dep: PostgreSQL(owner) — synthetic private Evidence that the original actor can confirm.
    let evidence: Uuid = owner.query_one(
        "INSERT INTO private.evidence_objects
         (tenant_id,evidence_kind,payload_sha256,data_class,origin_class,origin_principal_id,
          visibility_class,visibility_user_id,reasoning_domain_id)
         VALUES($1,'EVENT',$2,'INTERNAL','DirectUserInput',$3,'USER_PRIVATE',$4,$5) RETURNING evidence_id",
        &[&h.tenant, &&[7_u8;32][..], &h.auth.principal().0, &h.user, &h.domain],
    ).unwrap().get(0);
    let evidence_claim =
        freeze_target(&h, &mut owner, DeletionScopeKind::EvidenceClosure, evidence);
    confirm(&h, &evidence_claim, false);
    assert_eq!(
        journal_head(&mut owner),
        backup,
        "evidence rollback advanced head"
    );
    assert_eq!(
        journal_rows(&mut owner).as_array().unwrap().len(),
        1,
        "evidence rollback left a row"
    );
    accept(&h, &evidence_claim);
    let (last_memory, last_claim) = freeze(&h, &mut owner);
    accept(&h, &last_claim);
    let cutover = journal_head(&mut owner);
    let ids = [
        memory_claim.target_id,
        evidence_claim.target_id,
        last_claim.target_id,
    ];
    let records = journal_rows(&mut owner);
    assert_eq!(
        cutover.1, 3,
        "committed records from both doors advance the head"
    );
    assert!(
        journal_v2_accepts(&mut owner, &records, &backup, &cutover, &ids),
        "valid full chain"
    );

    assert_journal_v2_kind_binding(&mut owner, evidence, memory);
    assert_journal_v2_census(
        &mut owner,
        &h,
        &records,
        [
            ("MEMORY", memory, DeletionScopeKind::Memory, &memory_claim),
            (
                "EVIDENCE",
                evidence,
                DeletionScopeKind::EvidenceClosure,
                &evidence_claim,
            ),
            (
                "MEMORY",
                last_memory,
                DeletionScopeKind::Memory,
                &last_claim,
            ),
        ],
    );
    assert_journal_v2_coverage(&mut owner, &records, &backup, &cutover, &ids);
    println!(
        "PG{version}: both real confirmation doors, rollback, durable head, v1 collision, v2 coverage and payload census checked"
    );
}

fn assert_journal_v2_census(
    owner: &mut postgres::Client,
    h: &Fixture,
    records: &serde_json::Value,
    confirmed: [(&str, Uuid, DeletionScopeKind, &ConfirmationClaim); 3],
) {
    for (index, (kind, target, scope, claim)) in confirmed.into_iter().enumerate() {
        let row = &records[index];
        // dep: PostgreSQL(owner) — independent encoding oracle over each confirmed target.
        let digest: String = owner
            .query_one(
                "SELECT encode(sha256(convert_to($1,'UTF8') || uuid_send($2)), 'hex')",
                &[&kind, &target],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            row["typed_targets"],
            serde_json::json!([{ "kind": kind, "sha256": digest }])
        );
        // dep: PostgreSQL(owner) — independently observe that the durable row preserves the token-bound manifest.
        let manifest: Vec<u8> = owner
            .query_one(
                "SELECT manifest_sha256 FROM control.erasure_journal_v2 WHERE request_id = $1",
                &[&claim.target_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            Some(confirmation_digest(scope, &manifest.try_into().unwrap())),
            claim.request_sha256
        );
        assert_eq!(row.as_object().unwrap().len(), 9);
    }
    let census = records.to_string();
    let identities = [h.tenant, h.user, h.auth.principal().0];
    for id in confirmed.iter().map(|(_, id, _, _)| *id).chain(identities) {
        assert!(
            !census.contains(&id.to_string()),
            "journal contains a raw source UUID"
        );
    }
    assert!(
        !census.contains("synthetic deletion"),
        "journal contains content"
    );
}

fn assert_journal_v2_kind_binding(owner: &mut postgres::Client, evidence: Uuid, memory: Uuid) {
    // dep: PostgreSQL(owner) — reproduce the v1 UUID collision and compare the actual v2 target hash.
    let pair = owner
        .query_one(
            "WITH candidates(group_no,kind,id) AS (
            VALUES (1,'EVIDENCE',$1::uuid), (1,'MEMORY',$2::uuid),
                   (2,'EVIDENCE',$1), (2,'MEMORY',$2), (2,'MEMORY',$1)),
         sets AS (SELECT group_no,
             array_agg(DISTINCT sha256(uuid_send(id)) ORDER BY sha256(uuid_send(id))) AS v1,
             array_agg(DISTINCT private.erasure_journal_v2_target_hash(kind,id)
                       ORDER BY private.erasure_journal_v2_target_hash(kind,id)) AS v2
           FROM candidates GROUP BY group_no)
         SELECT a.v1 = b.v1, cardinality(a.v2), cardinality(b.v2), a.v2 <> b.v2
         FROM sets a, sets b WHERE a.group_no = 1 AND b.group_no = 2",
            &[&evidence, &memory],
        )
        .unwrap();
    assert!(
        pair.get::<_, bool>(0),
        "v1 conflates the original two and three typed targets"
    );
    assert!(
        pair.get::<_, bool>(3),
        "v2 must distinguish the original two and three typed targets"
    );
    assert_eq!((pair.get::<_, i32>(1), pair.get::<_, i32>(2)), (2, 3));
}

fn assert_journal_v2_coverage(
    owner: &mut postgres::Client,
    records: &serde_json::Value,
    backup: &JournalHead,
    cutover: &JournalHead,
    ids: &[Uuid; 3],
) {
    let mut tail = records.clone();
    tail.as_array_mut().unwrap().pop();
    assert!(
        !journal_v2_accepts(owner, &tail, backup, cutover, ids),
        "truncated tail"
    );
    let mut reordered = records.clone();
    reordered.as_array_mut().unwrap().swap(1, 2);
    assert!(
        !journal_v2_accepts(owner, &reordered, backup, cutover, ids),
        "reordered tail"
    );
    let mut gap = records.clone();
    gap[1] = records[2].clone();
    assert!(
        !journal_v2_accepts(owner, &gap, backup, cutover, ids),
        "missing middle record hidden by duplicate"
    );
    let wrong_generation = (Uuid::new_v4(), backup.1, backup.2.clone());
    assert!(
        !journal_v2_accepts(owner, records, &wrong_generation, cutover, ids),
        "wrong generation"
    );
    let wrong_cutover = (wrong_generation.0, cutover.1, cutover.2.clone());
    assert!(
        !journal_v2_accepts(owner, records, backup, &wrong_cutover, ids),
        "wrong independent cutover generation"
    );
    assert!(
        !journal_v2_accepts(owner, records, &wrong_generation, &wrong_cutover, ids),
        "records from a different generation"
    );
    let false_prefix = (backup.0, backup.1, vec![1_u8; 32]);
    assert!(
        !journal_v2_accepts(owner, records, &false_prefix, cutover, ids),
        "wrong independent backup prefix"
    );
    let false_head = (cutover.0, cutover.1, vec![1_u8; 32]);
    assert!(
        !journal_v2_accepts(owner, records, backup, &false_head, ids),
        "wrong independent cutover digest"
    );
    let foreign_inventory = [ids[0], Uuid::new_v4(), ids[2]];
    assert!(
        !journal_v2_accepts(owner, records, backup, cutover, &foreign_inventory),
        "inventory differs at the same count"
    );
    let mut altered = records.clone();
    altered[1]["typed_targets"][0]["sha256"] = serde_json::json!("0".repeat(64));
    assert!(
        !journal_v2_accepts(owner, &altered, backup, cutover, ids),
        "altered typed digest"
    );
    let mut legacy = records.clone();
    legacy[1] = serde_json::json!({"request_id": ids[1], "scope_kind": "EVIDENCE_CLOSURE",
        "target_hashes": ["7".repeat(64)], "confirmed_at_epoch": 1});
    assert!(
        !journal_v2_accepts(owner, &legacy, backup, cutover, ids),
        "untyped v1 cannot supply v2 coverage"
    );
}

#[test]
#[ignore = "lane(c) the default isolated_erasure_pg19 test launches this inside its own networkless PG19 fixture"]
fn erasure_pg19_inner() {
    let path = std::env::var("HUMAUX_SEC01_FIXTURE").expect("disposable journal path");
    let path = Path::new(&path);
    let (mut owner, version) = pg19_owner();
    let h = Fixture::seed(&mut owner);
    let (memory, claim) = freeze(&h, &mut owner);
    let (_, second_claim) = freeze(&h, &mut owner);
    let (_, third_claim) = freeze(&h, &mut owner);
    // dep: PostgreSQL(owner) — retain the pre-confirmation snapshot while the gateway commits.
    let mut snapshot = owner
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .unwrap();
    let before_revoked: bool = snapshot
        .query_one(
            "SELECT status = 'revoked' FROM private.memory_records WHERE memory_id=$1",
            &[&memory],
        )
        .unwrap()
        .get(0);
    assert!(!before_revoked);
    accept(&h, &claim);
    let pending = || {
        h.rt.block_on(h.maintenance.pending_erasure_records(h.tenant, 20))
            .unwrap()
    };
    let drain = || sweep_journal(path);
    let confirmed = pending();
    assert_eq!(
        confirmed.len(),
        1,
        "confirmed deletion scheduled for journal"
    );
    assert_eq!(confirmed[0].request_id, claim.target_id);
    assert!(!drain(), "missing journal refuses receipt");
    assert_eq!(
        pending(),
        confirmed,
        "missing journal leaves request pending"
    );

    write_pre_synced_record(path, &confirmed[0]);
    assert_eq!(
        pending(),
        confirmed,
        "crash after fsync leaves request pending"
    );
    assert!(drain(), "restart settles the existing line");
    assert!(pending().is_empty(), "restart cleared the PG pending row");
    assert!(drain(), "restart settles each request once");
    assert_journal(path, &confirmed);
    let entries = &confirmed;
    let frozen_rows: i64 = snapshot
        .query_one(
            "SELECT count(*) FROM control.erasure_ledger WHERE request_id=$1",
            &[&claim.target_id],
        )
        .unwrap()
        .get(0);
    assert_eq!(frozen_rows, 0, "old PG snapshot has no later receipt");
    snapshot.commit().unwrap();
    let watermark = erasure_watermark(entries, &[]).unwrap();
    assert_eq!(
        watermark.records, 0,
        "snapshot cannot cover post-snapshot confirmation"
    );
    assert!(
        erasure_replay_plan(entries, &watermark, None, &[]).is_none(),
        "missing confirmation coverage refuses replay"
    );
    assert!(
        erasure_replay_plan(&[], &watermark, Some(&confirmed), &[]).is_none(),
        "lost complete line refuses replay"
    );

    assert_scratch_replay(
        memory,
        erasure_replay_plan(entries, &watermark, Some(&confirmed), &[]).unwrap(),
    );
    assert_later_confirmation(&h, path, &second_claim, &third_claim, &confirmed);
    println!(
        "PG{version}: confirmed journal, durable retry, contiguous watermark and scratch replay checked"
    );
}

fn pg19_owner() -> (postgres::Client, i32) {
    // dep: PostgreSQL(owner) — validate disposable source before fixture writes.
    let mut owner = postgres::Client::connect(
        &std::env::var("HUMAUX_TEST_PG_DSN").unwrap(),
        postgres::NoTls,
    )
    .unwrap();
    require_disposable(&mut owner).expect("disposable DELETION source");
    let version: i32 = owner
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .unwrap()
        .get(0);
    assert_eq!(version / 10000, 19);
    (owner, version)
}

fn pending(h: &Fixture) -> Vec<ErasureRecord> {
    h.rt.block_on(h.maintenance.pending_erasure_records(h.tenant, 20))
        .unwrap()
}

fn ledger_count(owner: &mut postgres::Client) -> i64 {
    owner
        .query_one("SELECT count(*) FROM control.erasure_ledger", &[])
        .unwrap()
        .get(0)
}

fn assert_coverage_door(
    owner: &mut postgres::Client,
    h: &Fixture,
    first: &ErasureRecord,
    second: &ErasureRecord,
) {
    const CHECK: &str = "SELECT control.erasure_journal_covers($1::text::jsonb)";
    let prefix = serde_json::json!([journal_json(first)]).to_string();
    let full = serde_json::json!([journal_json(first), journal_json(second)]).to_string();
    let mut changed = second.clone();
    changed.target_sha256 = vec!["00".repeat(32)];
    let tampered = serde_json::json!([journal_json(first), journal_json(&changed)]).to_string();

    // dep: PostgreSQL(role_gateway) — ungranted role exercises the denial
    let mut gateway = postgres::Client::connect(&h.gateway_dsn, postgres::NoTls).unwrap();
    let denied = gateway
        .query_one(CHECK, &[&full])
        .expect_err("gateway EXECUTE must be denied");
    assert_eq!(
        denied.code(),
        Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );

    // dep: PostgreSQL(owner) — the synthetic decoy must exist in the caller's session
    let mut txn = owner.transaction().unwrap();
    // dep: PostgreSQL(owner) — grant the function owner access to the decoy so ACL cannot mask lookup drift
    txn.batch_execute(
        "CREATE TEMP TABLE erasure_ledger (LIKE control.erasure_ledger);
         GRANT SELECT ON pg_temp.erasure_ledger TO role_migration_owner",
    )
    .unwrap();
    // dep: PostgreSQL(role_maintenance) — model the caller's ambient search path
    txn.batch_execute("SET LOCAL ROLE role_maintenance; SET LOCAL search_path = pg_temp, public, control, pg_catalog")
        .unwrap();
    for (input, expected) in [(&prefix, false), (&tampered, false), (&full, true)] {
        let covered: bool = txn.query_one(CHECK, &[input]).unwrap().get(0);
        assert_eq!(
            covered, expected,
            "same-name temporary table cannot shadow the real ledger"
        );
    }
    txn.rollback().unwrap();
}

#[test]
#[ignore = "lane(c) called by the default isolated_erasure_pg19_complete_tail networkless fixture"]
fn erasure_pg19_complete_tail_inner() {
    let path = std::env::var("HUMAUX_SEC01_FIXTURE").unwrap();
    let path = Path::new(&path);
    let (mut owner, _) = pg19_owner();
    let h = Fixture::seed(&mut owner);
    let (_, first) = freeze(&h, &mut owner);
    accept(&h, &first);
    let first_record = pending(&h).remove(0);
    write_pre_synced_record(path, &first_record);
    assert!(sweep_journal(path));
    let prefix = fs::read(path).unwrap();

    let other = Fixture::seed(&mut owner);
    let (_, second) = freeze(&other, &mut owner);
    accept(&other, &second);
    let second_record = pending(&other).remove(0);
    assert!(sweep_journal(path));
    assert_eq!(ledger_count(&mut owner), 2);
    assert!(fs::metadata(path).unwrap().len() > prefix.len() as u64);
    assert_coverage_door(&mut owner, &h, &first_record, &second_record);

    fs::write(path, &prefix).unwrap();
    let (_, third) = freeze(&h, &mut owner);
    accept(&h, &third);
    let still_pending = pending(&h);
    assert_eq!(still_pending[0].request_id, third.target_id);
    assert!(
        !sweep_journal(path),
        "complete receipted tail loss must refuse append"
    );
    assert_eq!(fs::read(path).unwrap(), prefix);
    assert_eq!(ledger_count(&mut owner), 2);
    assert_eq!(pending(&h), still_pending);
}

#[test]
#[ignore = "lane(c) called by the default isolated_erasure_pg19_disabled networkless fixture"]
fn erasure_pg19_disabled_inner() {
    let path = std::env::var("HUMAUX_SEC01_FIXTURE").unwrap();
    let path = Path::new(&path);
    let (mut owner, _) = pg19_owner();
    let h = Fixture::seed(&mut owner);
    let (_, claim) = freeze(&h, &mut owner);
    accept(&h, &claim);
    let confirmed = pending(&h);
    write_pre_synced_record(path, &confirmed[0]);
    for setting in [None, Some(std::ffi::OsStr::new(""))] {
        let receipt = sweep_receipt(path, setting);
        assert_eq!(
            receipt.get("erasure_journal"),
            None,
            "unset and empty both disable journal"
        );
        assert_eq!(ledger_count(&mut owner), 0);
        assert_eq!(pending(&h), confirmed);
    }
}

#[test]
#[ignore = "lane(c) called by the default isolated_erasure_pg19_receipt_refusal networkless fixture"]
fn erasure_pg19_receipt_refusal_inner() {
    let (mut owner, _) = pg19_owner();
    let h = Fixture::seed(&mut owner);
    let (_, claim) = freeze(&h, &mut owner);
    accept(&h, &claim);
    let confirmed = pending(&h);
    let mut wrong = confirmed[0].clone();
    wrong.target_sha256 = vec!["00".repeat(32)];
    for (tenant, record, reason) in [
        (h.tenant, &wrong, "erasure journal: target set mismatch"),
        (
            Uuid::new_v4(),
            &confirmed[0],
            "erasure journal: request identity mismatch",
        ),
    ] {
        let result =
            h.rt.block_on(h.maintenance.record_durable_erasure(tenant, record));
        let Err(forget_repo::ForgetRepoError::Db(sqlx::Error::Database(error))) = result else {
            panic!("maintenance must receive PG receipt refusal: {result:?}");
        };
        assert_eq!(error.code().as_deref(), Some("22023"));
        assert_eq!(error.message(), reason);
        assert_eq!(ledger_count(&mut owner), 0);
        assert_eq!(pending(&h), confirmed);
    }
}

fn write_pre_synced_record(path: &Path, record: &ErasureRecord) {
    // dep: fs(disposable journal) — inject the already-synced line left before DB receipt.
    let journal = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    let bytes = journal_json(record);
    use std::io::Write as _;
    writeln!(&journal, "{bytes}").unwrap();
    journal.sync_all().unwrap();
}

fn assert_later_confirmation(
    h: &Fixture,
    path: &Path,
    second_claim: &ConfirmationClaim,
    third_claim: &ConfirmationClaim,
    confirmed: &[ErasureRecord],
) {
    use std::io::Write as _;
    accept(h, second_claim);
    let second =
        h.rt.block_on(h.maintenance.pending_erasure_records(h.tenant, 20))
            .unwrap();
    assert_eq!(second.len(), 1);
    assert!(
        sweep_journal(path),
        "normal producer appends an absent line"
    );
    let entries = [confirmed, second.as_slice()].concat();
    assert_journal(path, &entries);
    assert_eq!(
        erasure_watermark(&entries, &second).unwrap().records,
        0,
        "receipt past a gap cannot advance the prefix"
    );
    let cut = erasure_watermark(&entries, confirmed).unwrap();
    assert_eq!(
        erasure_replay_plan(&entries, &cut, Some(&entries), confirmed)
            .unwrap()
            .iter()
            .map(|record| record.request_id)
            .collect::<Vec<_>>(),
        [second_claim.target_id, confirmed[0].request_id],
        "restore also resumes snapshot nonterminal requests"
    );
    accept(h, third_claim);
    let third = pending(h);
    assert_eq!(third[0].request_id, third_claim.target_id);
    fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(b"{")
        .unwrap();
    assert!(
        !sweep_journal(path),
        "partial line refuses further receipts"
    );
    assert_eq!(pending(h), third);
}

fn journal_json(record: &ErasureRecord) -> serde_json::Value {
    serde_json::json!({
        "request_id": record.request_id,
        "scope_kind": record.scope.as_db_str(),
        "target_sha256": record.target_sha256,
        "confirmed_at": record.confirmed_at_micros
    })
}

fn assert_journal(path: &Path, records: &[ErasureRecord]) {
    let current: Vec<serde_json::Value> = fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        current,
        records.iter().map(journal_json).collect::<Vec<_>>()
    );
}

fn sweep_journal(path: &Path) -> bool {
    let receipt = sweep_receipt(path, Some(path.parent().unwrap().as_os_str()));
    match receipt["erasure_journal"].as_str() {
        Some("recorded") => true,
        Some("failed") => false,
        _ => panic!("sweep missing journal status: {receipt}"),
    }
}

fn sweep_receipt(path: &Path, setting: Option<&std::ffi::OsStr>) -> serde_json::Value {
    let directory = path.parent().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_humaux-maintenance"));
    let binary = if binary.exists() {
        binary
    } else {
        Path::new("/maintenance")
    };
    // dep: subprocess(humaux-maintenance) — the same journal step used by the daemon.
    let mut command = Command::new(binary);
    if let Some(value) = setting {
        command.env("HUMAUX_ERASURE_JOURNAL_DIR", value);
    } else {
        command.env_remove("HUMAUX_ERASURE_JOURNAL_DIR");
    }
    command
        .args([
            "sweep",
            "once",
            "--actor",
            "sec01-fixture",
            "--reason",
            "erasure rehearsal",
            "--ticket",
            "SEC-01",
            "--step-up-auth",
            "synthetic",
        ])
        .envs([
            ("HUMAUX_MAINTENANCE_SERVE_CYCLE_SECONDS", "5"),
            ("HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN", "50"),
            ("HUMAUX_MAINTENANCE_SERVE_LOST_AFTER_SECONDS", "12"),
            ("HUMAUX_GATEWAY_PROJECTION_LAG_SECONDS", "10"),
            (
                "HUMAUX_MAINTENANCE_SERVE_CONFIRM_TOKENS_CONSUMED_RETENTION_SECONDS",
                "86400",
            ),
            (
                "HUMAUX_MAINTENANCE_SERVE_JOBS_DONE_RETENTION_SECONDS",
                "86400",
            ),
            (
                "HUMAUX_MAINTENANCE_SERVE_JOBS_DEAD_RETENTION_SECONDS",
                "86400",
            ),
            ("HUMAUX_PRIVATE_WORKER_DISTILL_BUDGET_WINDOW_SECS", "60"),
            ("HUMAUX_MAINTENANCE_SERVE_REISSUE_COOLDOWN_SECONDS", "60"),
            ("HUMAUX_MAINTENANCE_SERVE_REDRIVE_COOLDOWN_SECONDS", "60"),
            (
                "HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_LEAD_SECONDS",
                "691200",
            ),
            (
                "HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_SUBSCRIPTION_MONTHS",
                "1",
            ),
        ])
        .env("HUMAUX_MAINTENANCE_DR_PGDATA_FS_PATH", directory)
        .env("HUMAUX_MAINTENANCE_DR_REPO_FS_PATH", directory);
    for task in [
        "LOST",
        "QUOTA_RESERVATIONS",
        "QUOTA_RENEWAL",
        "PROVIDER_BUDGETS",
        "CONFIRM_TOKENS",
        "SNAPSHOTS",
        "JOBS",
        "REISSUE",
        "REDRIVE",
        "INGEST_TICKETS",
    ] {
        command.env(format!("HUMAUX_MAINTENANCE_SERVE_{task}_LIMIT"), "50");
    }
    let output = command.output().expect("run isolated maintenance sweep");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "sweep did not emit receipt: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_scratch_replay(memory: Uuid, replays: Vec<&humaux_application::forget::ErasureRecord>) {
    let mut config: postgres::Config = std::env::var("HUMAUX_TEST_PG_DSN")
        .unwrap()
        .parse()
        .unwrap();
    config.dbname("humaux_thread_ci_sec01_scratch");
    // dep: PostgreSQL(owner) — the isolated scratch database holds the test-only replay witness.
    let mut scratch = config.connect(postgres::NoTls).unwrap();
    require_disposable(&mut scratch).expect("disposable scratch");
    scratch
        .batch_execute("CREATE TEMP TABLE erasure_witness (id uuid PRIMARY KEY)")
        .unwrap();
    let survivor = Uuid::new_v4();
    for id in [memory, survivor] {
        scratch
            .execute("INSERT INTO erasure_witness VALUES ($1)", &[&id])
            .unwrap();
    }
    for replay in replays {
        // dep: PostgreSQL(owner) — test-only purge port; production door belongs to SEC-02.
        let removed = scratch
            .execute(
                "DELETE FROM erasure_witness WHERE encode(sha256(uuid_send(id)), 'hex') = ANY($1)",
                &[&replay.target_sha256],
            )
            .unwrap();
        assert_eq!(
            removed, 1,
            "target hashes resolve exactly one frozen scratch witness"
        );
    }
    let witnesses: Vec<Uuid> = scratch
        .query("SELECT id FROM erasure_witness ORDER BY id", &[])
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        witnesses,
        [survivor],
        "post-snapshot deletion stays hidden in scratch"
    );
}
