//! `gateway::tests::coord_acceptance_gateway` — M18-ACCEPT-2 Gateway launch-prep checks for
//!   `coordinate.record_acceptance` against a disposable PG19 database.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-testkit, postgres, serde_json, tokio, uuid]; services=[PostgreSQL(owner) r=[ops.jobs, private.run_acceptances] w=[control.private_reasoning_domains, control.tenants, control.users, control.workspaces, coord.candidate_members, coord.candidates, coord.task_plan_revisions, coord.task_runs, coord.tasks, private.continuity_projects, private.evidence_objects], PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, domain::error, domain::identity, domain::ids, gateway::acceptance, humaux-testkit, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses humaux_thread_dev; each test keeps one live Tokio Runtime for its pool; Gateway
//!   admission is the only write path under test]
//! Spec: ADR-0106 D-C; ADR-0106 D-D; ADR-0106 D-E; ADR-0080 D-C; ADR-0143 §3; G-M18-14; G-M18-15

use std::time::Duration;

use humaux_adapters::postgres::{PoolSettings, RuntimeDbPool};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TenantId, UserId, WorkspaceId};
use humaux_gateway::acceptance::record_acceptance;
use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use uuid::Uuid;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

fn refuse_shared_dev(dsn: &str) {
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "coord_acceptance_gateway must run on a disposable database"
    );
}

struct Handle {
    rt: tokio::runtime::Runtime,
    gateway: RuntimeDbPool,
    admin: Client,
    tenant_id: Uuid,
    workspace_id: Uuid,
    user_id: Uuid,
    domain_id: Uuid,
}

impl Drop for Handle {
    fn drop(&mut self) {
        let purged = purge_tenant_fixture_sql(&self.tenant_id.to_string())
            .and_then(|sql| self.admin.batch_execute(&sql).map_err(|e| e.to_string()));
        if let Err(error) = purged {
            eprintln!(
                "coord_acceptance_gateway cleanup failed for tenant {}: {error}",
                self.tenant_id
            );
        }
    }
}

struct World {
    task: Uuid,
    run: Uuid,
    evidence: Uuid,
    candidate: Uuid,
    contributor: Uuid,
    child: Uuid,
    reviewer: Uuid,
}

struct AcceptFixture;

impl DbIntegrationFixture for AcceptFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        refuse_shared_dev(&dsn);
        // dep: PostgreSQL(owner) — the disposable database named by HUMAUX_TEST_PG_DSN.
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let migrated: bool = admin
            .query_one(
                "SELECT to_regclass('private.run_acceptances') IS NOT NULL",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !migrated {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "missing object: private.run_acceptances (migration 0370)".to_string(),
            ));
        }
        let tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"e2e-fixture coord_acceptance_gateway.rs throwaway tenant"],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let workspace_id: Uuid = admin
            .query_one(
                "INSERT INTO control.workspaces (tenant_id, name) VALUES ($1, 'w') RETURNING workspace_id",
                &[&tenant_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let user_id: Uuid = admin
            .query_one(
                "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let domain_id: Uuid = admin
            .query_one(
                "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
                 VALUES ($1,'m18-accept',$2,'ACTIVE') RETURNING reasoning_domain_id",
                &[&tenant_id, &user_id],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        let gateway_dsn = dsn_as_role(&dsn, "role_gateway");
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let gateway = rt
            .block_on(RuntimeDbPool::connect_with(
                &gateway_dsn,
                &PoolSettings {
                    max_connections: 2,
                    min_connections: 0,
                    acquire_timeout: Duration::from_secs(10),
                    idle_timeout: Duration::from_secs(60),
                    max_lifetime: Duration::from_secs(600),
                    statement_timeout: Duration::from_secs(30),
                    idle_in_transaction_timeout: Duration::from_secs(30),
                    application_name: "coord_acceptance_gateway".to_owned(),
                },
            ))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        Ok(Handle {
            rt,
            gateway,
            admin,
            tenant_id,
            workspace_id,
            user_id,
            domain_id,
        })
    }
}

fn scope(h: &Handle) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(h.tenant_id),
        PrincipalId::new(),
        Some(UserId(h.user_id)),
        BoundedSet::new([WorkspaceId(h.workspace_id)]).expect("one workspace"),
    )
}

fn seed(h: &mut Handle, origin: &str, sealed: bool) -> World {
    let project = Uuid::now_v7();
    let task = Uuid::now_v7();
    let run = Uuid::now_v7();
    let revision = Uuid::now_v7();
    let candidate = Uuid::now_v7();
    let contributor = Uuid::now_v7();
    let child = Uuid::now_v7();
    let reviewer = Uuid::now_v7();
    h.admin
        .execute(
            "INSERT INTO private.continuity_projects(tenant_id,workspace_id,project_id,title) \
             VALUES ($1,$2,$3,'m18')",
            &[&h.tenant_id, &h.workspace_id, &project],
        )
        .expect("project");
    h.admin
        .execute(
            "INSERT INTO coord.tasks(tenant_id,task_id,title,project_id) VALUES ($1,$2,'accept',$3)",
            &[&h.tenant_id, &task, &project],
        )
        .expect("task");
    h.admin
        .execute(
            "INSERT INTO coord.task_runs(tenant_id,task_run_id,task_id) VALUES ($1,$2,$3)",
            &[&h.tenant_id, &run, &task],
        )
        .expect("run");
    let evidence: Uuid = h
        .admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE',$3,'TENANT_SHARED',$4) \
             RETURNING evidence_id",
            &[&h.tenant_id, &task.to_string(), &origin, &h.domain_id],
        )
        .expect("evidence")
        .get(0);
    h.admin
        .execute(
            "INSERT INTO coord.task_plan_revisions(tenant_id,plan_revision_id,task_id,revision,gate_policy) \
             VALUES ($1,$2,$3,1,'{\"gates\":[\"STRUCTURE\",\"INDEPENDENT_REVIEW\",\"ACCEPTANCE\"]}'::jsonb)",
            &[&h.tenant_id, &revision, &task],
        )
        .expect("plan");
    h.admin
        .execute(
            "INSERT INTO coord.candidates(tenant_id,candidate_id,task_id,plan_revision_id,head_sha) \
             VALUES ($1,$2,$3,$4,$5)",
            &[&h.tenant_id, &candidate, &task, &revision, &HEAD],
        )
        .expect("candidate");
    h.admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id) \
             VALUES ($1,$2,'CONTRIBUTOR',$3)",
            &[&h.tenant_id, &candidate, &contributor],
        )
        .expect("contributor");
    h.admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id) \
             VALUES ($1,$2,'CONTRIBUTOR',$3)",
            &[&h.tenant_id, &candidate, &run],
        )
        .expect("run contributor");
    h.admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id,parent_instance_id) \
             VALUES ($1,$2,'CHILD',$3,$4)",
            &[&h.tenant_id, &candidate, &child, &contributor],
        )
        .expect("child");
    if sealed {
        h.admin
            .execute(
                "UPDATE coord.candidates SET sealed_at = now(), members_digest = $3 \
                 WHERE tenant_id = $1 AND candidate_id = $2",
                &[&h.tenant_id, &candidate, &DIGEST],
            )
            .expect("seal");
    }
    World {
        task,
        run,
        evidence,
        candidate,
        contributor,
        child,
        reviewer,
    }
}

fn body(world: &World, gate: &str, result: &str, reviewer: Uuid) -> Value {
    json!({
        "action": "record_acceptance",
        "task_id": world.task.to_string(),
        "candidate_id": world.candidate.to_string(),
        "task_run_id": world.run.to_string(),
        "gate_kind": gate,
        "evidence_id": world.evidence.to_string(),
        "receipt_head_sha": HEAD,
        "receipt_environment": "ci",
        "receipt_attempt": 1,
        "criterion_id": "structure",
        "criterion_version": "1",
        "result": result,
        "reviewer_instance_id": reviewer.to_string()
    })
}

fn admit(h: &Handle, scope: &AuthorizationScope, value: &Value) -> Result<Value, ErrorCode> {
    h.rt.block_on(record_acceptance(&h.gateway, scope, value))
}

fn count_acceptances(h: &mut Handle, candidate: Uuid) -> i64 {
    h.admin
        .query_one(
            "SELECT count(*) FROM private.run_acceptances WHERE tenant_id = $1 AND candidate_id = $2",
            &[&h.tenant_id, &candidate],
        )
        .expect("count acceptances")
        .get(0)
}

fn count_jobs(h: &mut Handle, key: &str) -> i64 {
    h.admin
        .query_one(
            "SELECT count(*) FROM ops.jobs WHERE tenant_id = $1 AND idempotency_key = $2 AND job_type = 'M15_CANDIDATE_HANDOFF'",
            &[&h.tenant_id, &key],
        )
        .expect("count jobs")
        .get(0)
}

#[test]
fn sealed_candidate_writes_once_and_replays_the_same_receipt() {
    run_db_fixture::<AcceptFixture, _>(
        "sealed_candidate_writes_once_and_replays_the_same_receipt",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "DirectUserInput", true);
            let request = body(&world, "STRUCTURE", "PASS", world.reviewer);
            let first = admit(&h, &scope, &request).expect("first write");
            let second = admit(&h, &scope, &request).expect("idempotent retry");
            assert_eq!(first, second);
            assert_eq!(first["result"], json!("PASS"));
            assert_eq!(first["verifier_kind"], json!("USER"));
            assert_eq!(count_acceptances(&mut h, world.candidate), 1);
            let key = first["job_idempotency_key"].as_str().expect("job key");
            assert_eq!(count_jobs(&mut h, key), 1);
        },
    );
}

#[test]
fn different_intent_same_key_is_conflict() {
    run_db_fixture::<AcceptFixture, _>("different_intent_same_key_is_conflict", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        let first = body(&world, "STRUCTURE", "PASS", world.reviewer);
        admit(&h, &scope, &first).expect("first write");
        let mut other = first.clone();
        other["receipt_environment"] = json!("prod");
        assert_eq!(admit(&h, &scope, &other), Err(ErrorCode::Conflict));
        assert_eq!(count_acceptances(&mut h, world.candidate), 1);
        let key = format!("m18-accept:{}:{}:STRUCTURE:1", h.tenant_id, world.candidate);
        assert_eq!(count_jobs(&mut h, &key), 1);
    });
}

#[test]
fn automated_test_without_ci_readback_stays_pending() {
    run_db_fixture::<AcceptFixture, _>(
        "automated_test_without_ci_readback_stays_pending",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "AuthenticatedAgent", true);
            let receipt = admit(
                &h,
                &scope,
                &body(&world, "AUTOMATED_TEST", "PASS", world.reviewer),
            )
            .expect("agent automated test");
            assert_eq!(receipt["verifier_kind"], json!("AGENT_CHECK"));
            assert_eq!(receipt["result"], json!("PENDING"));
            let stored: String = h
                .admin
                .query_one(
                    "SELECT result FROM private.run_acceptances WHERE tenant_id = $1 AND candidate_id = $2",
                    &[&h.tenant_id, &world.candidate],
                )
                .expect("stored result")
                .get(0);
            assert_eq!(stored, "PENDING");
        },
    );
}

#[test]
fn contributor_or_descendant_cannot_pass_independent_review() {
    run_db_fixture::<AcceptFixture, _>(
        "contributor_or_descendant_cannot_pass_independent_review",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "DirectUserInput", true);
            assert_eq!(
                admit(
                    &h,
                    &scope,
                    &body(&world, "INDEPENDENT_REVIEW", "PASS", world.contributor),
                ),
                Err(ErrorCode::InvalidInput)
            );
            assert_eq!(
                admit(
                    &h,
                    &scope,
                    &body(&world, "INDEPENDENT_REVIEW", "PASS", world.child),
                ),
                Err(ErrorCode::InvalidInput)
            );
            assert_eq!(
                admit(
                    &h,
                    &scope,
                    &body(&world, "INDEPENDENT_REVIEW", "PASS", world.run),
                ),
                Err(ErrorCode::InvalidInput)
            );
            assert_eq!(count_acceptances(&mut h, world.candidate), 0);
            let receipt = admit(
                &h,
                &scope,
                &body(&world, "INDEPENDENT_REVIEW", "PASS", world.reviewer),
            )
            .expect("independent reviewer");
            assert_eq!(receipt["result"], json!("PASS"));
        },
    );
}

#[test]
fn late_fail_blocks_later_pass() {
    run_db_fixture::<AcceptFixture, _>("late_fail_blocks_later_pass", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        let fail = admit(
            &h,
            &scope,
            &body(&world, "STRUCTURE", "FAIL", world.reviewer),
        )
        .expect("structure fail");
        assert_eq!(fail["result"], json!("FAIL"));
        assert_eq!(count_acceptances(&mut h, world.candidate), 1);
        assert_eq!(
            admit(
                &h,
                &scope,
                &body(&world, "INDEPENDENT_REVIEW", "PASS", world.reviewer),
            ),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(count_acceptances(&mut h, world.candidate), 1);
        let stored: String = h
            .admin
            .query_one(
                "SELECT result FROM private.run_acceptances WHERE tenant_id = $1 AND candidate_id = $2 AND gate_kind = 'STRUCTURE'",
                &[&h.tenant_id, &world.candidate],
            )
            .expect("stored fail")
            .get(0);
        assert_eq!(stored, "FAIL");
    });
}

#[test]
fn cross_tenant_record_is_rejected() {
    run_db_fixture::<AcceptFixture, _>("cross_tenant_record_is_rejected", |mut h| {
        let world = seed(&mut h, "DirectUserInput", true);
        let other = AcceptFixture::isolate().expect("second tenant");
        let foreign = scope(&other);
        assert_eq!(
            admit(
                &other,
                &foreign,
                &body(&world, "STRUCTURE", "PASS", world.reviewer),
            ),
            Err(ErrorCode::NotFound)
        );
        assert_eq!(count_acceptances(&mut h, world.candidate), 0);
        let jobs: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM ops.jobs WHERE tenant_id = $1 AND job_type = 'M15_CANDIDATE_HANDOFF'",
                &[&h.tenant_id],
            )
            .expect("count jobs")
            .get(0);
        assert_eq!(jobs, 0);
    });
}
