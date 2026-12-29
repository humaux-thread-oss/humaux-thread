//! `adapters::tests::coord_accept` — M18-ACCEPT-1 red/green checks for `record_acceptance` against a disposable PG19 database.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, sqlx, tokio]; services=[PostgreSQL(owner) r=[ops.jobs, private.run_acceptances] w=[control.private_reasoning_domains, control.tenants, control.users, control.workspaces, coord.candidate_members, coord.candidates, coord.task_plan_revisions, coord.task_runs, coord.tasks, private.continuity_projects, private.evidence_objects], PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, application::coordination, domain::acceptance, domain::error, domain::identity, domain::ids, humaux-testkit, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses humaux_thread_dev; each test keeps one live Tokio Runtime for its pool; enqueue failure rolls the acceptance write back]
//! Spec: ADR-0106 D-C; ADR-0106 D-D; ADR-0106 D-E; ADR-0080 D-C; G-M18-14; G-M18-15

use std::time::Duration;

use humaux_adapters::postgres::{PoolSettings, RuntimeDbPool};
use humaux_application::coordination::record_acceptance;
use humaux_domain::acceptance::{
    AcceptanceResult, GateKind, RecordAcceptanceCommand, VerifierKind,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TaskId, TenantId, WorkspaceId};
use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use sqlx::types::Uuid;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_HEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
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
        "coord_accept must run on a disposable database"
    );
}

struct Handle {
    rt: tokio::runtime::Runtime,
    gateway: RuntimeDbPool,
    admin: Client,
    tenant_id: Uuid,
    workspace_id: Uuid,
    domain_id: Uuid,
}

impl Drop for Handle {
    fn drop(&mut self) {
        let purged = purge_tenant_fixture_sql(&self.tenant_id.to_string())
            .and_then(|sql| self.admin.batch_execute(&sql).map_err(|e| e.to_string()));
        if let Err(error) = purged {
            eprintln!(
                "coord_accept cleanup failed for tenant {}: {error}",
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
                &[&"e2e-fixture coord_accept.rs throwaway tenant"],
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
                    application_name: "coord_accept".to_owned(),
                },
            ))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        Ok(Handle {
            rt,
            gateway,
            admin,
            tenant_id,
            workspace_id,
            domain_id,
        })
    }
}

fn scope(h: &Handle) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(h.tenant_id),
        PrincipalId::new(),
        None,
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

fn command(world: &World, gate: GateKind, result: AcceptanceResult) -> RecordAcceptanceCommand {
    RecordAcceptanceCommand {
        task_id: TaskId(world.task),
        candidate_id: world.candidate,
        task_run_id: world.run,
        gate_kind: gate,
        evidence_id: world.evidence,
        receipt_head_sha: HEAD.into(),
        receipt_environment: "ci".into(),
        receipt_attempt: 1,
        criterion_id: "structure".into(),
        criterion_version: "1".into(),
        client_result: Some(result),
        client_verifier: None,
        reviewer_instance_id: Some(world.reviewer),
    }
}

fn record(
    h: &Handle,
    scope: &AuthorizationScope,
    command: &RecordAcceptanceCommand,
) -> Result<humaux_domain::acceptance::AcceptanceReceipt, ErrorCode> {
    h.rt.block_on(record_acceptance(&h.gateway, scope, command))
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
            "SELECT count(*) FROM ops.jobs WHERE tenant_id = $1 AND idempotency_key = $2",
            &[&h.tenant_id, &key],
        )
        .expect("count jobs")
        .get(0)
}

#[test]
fn unsealed_or_missing_candidate_is_rejected() {
    run_db_fixture::<AcceptFixture, _>("unsealed_or_missing_candidate_is_rejected", |mut h| {
        let scope = scope(&h);
        let unsealed = seed(&mut h, "DirectUserInput", false);
        assert_eq!(
            record(
                &h,
                &scope,
                &command(&unsealed, GateKind::Structure, AcceptanceResult::Pass)
            ),
            Err(ErrorCode::InvalidInput)
        );
        let mut missing = command(&unsealed, GateKind::Structure, AcceptanceResult::Pass);
        missing.candidate_id = Uuid::now_v7();
        assert_eq!(record(&h, &scope, &missing), Err(ErrorCode::NotFound));
        assert_eq!(count_acceptances(&mut h, unsealed.candidate), 0);
    });
}

#[test]
fn wrong_sha_or_forged_receipt_is_rejected() {
    run_db_fixture::<AcceptFixture, _>("wrong_sha_or_forged_receipt_is_rejected", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        let mut cmd = command(&world, GateKind::Structure, AcceptanceResult::Pass);
        cmd.receipt_head_sha = OTHER_HEAD.into();
        assert_eq!(record(&h, &scope, &cmd), Err(ErrorCode::InvalidInput));
        cmd.receipt_head_sha = "not-a-sha".into();
        assert_eq!(record(&h, &scope, &cmd), Err(ErrorCode::InvalidInput));
        assert_eq!(count_acceptances(&mut h, world.candidate), 0);
    });
}

#[test]
fn contributor_or_descendant_cannot_pass_independent_review() {
    run_db_fixture::<AcceptFixture, _>(
        "contributor_or_descendant_cannot_pass_independent_review",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "DirectUserInput", true);
            let mut cmd = command(&world, GateKind::IndependentReview, AcceptanceResult::Pass);
            cmd.reviewer_instance_id = Some(world.contributor);
            assert_eq!(record(&h, &scope, &cmd), Err(ErrorCode::InvalidInput));
            cmd.reviewer_instance_id = Some(world.child);
            assert_eq!(record(&h, &scope, &cmd), Err(ErrorCode::InvalidInput));
            cmd.reviewer_instance_id = Some(world.reviewer);
            let receipt = record(&h, &scope, &cmd).expect("independent reviewer");
            assert_eq!(receipt.result, AcceptanceResult::Pass);
        },
    );
}

#[test]
fn agent_automated_test_pass_is_stored_as_pending() {
    run_db_fixture::<AcceptFixture, _>(
        "agent_automated_test_pass_is_stored_as_pending",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "AuthenticatedAgent", true);
            let receipt = record(
                &h,
                &scope,
                &command(&world, GateKind::AutomatedTest, AcceptanceResult::Pass),
            )
            .expect("agent automated test");
            assert_eq!(receipt.verifier_kind, VerifierKind::AgentCheck);
            assert_eq!(receipt.result, AcceptanceResult::Pending);
        },
    );
}

#[test]
fn late_fail_blocks_later_pass() {
    run_db_fixture::<AcceptFixture, _>("late_fail_blocks_later_pass", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        record(
            &h,
            &scope,
            &command(&world, GateKind::Structure, AcceptanceResult::Fail),
        )
        .expect("structure fail");
        let mut pass = command(&world, GateKind::IndependentReview, AcceptanceResult::Pass);
        pass.receipt_attempt = 1;
        assert_eq!(record(&h, &scope, &pass), Err(ErrorCode::Conflict));
    });
}

#[test]
fn cross_tenant_record_is_rejected() {
    run_db_fixture::<AcceptFixture, _>("cross_tenant_record_is_rejected", |mut h| {
        let world = seed(&mut h, "DirectUserInput", true);
        let other = AcceptFixture::isolate().expect("second tenant");
        let foreign = scope(&other);
        assert_eq!(
            record(
                &other,
                &foreign,
                &command(&world, GateKind::Structure, AcceptanceResult::Pass)
            ),
            Err(ErrorCode::NotFound)
        );
        assert_eq!(count_acceptances(&mut h, world.candidate), 0);
    });
}

#[test]
fn enqueue_failure_rolls_back_the_acceptance() {
    run_db_fixture::<AcceptFixture, _>("enqueue_failure_rolls_back_the_acceptance", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        h.admin
            .batch_execute("REVOKE INSERT ON ops.jobs FROM role_gateway")
            .expect("revoke enqueue");
        let result = record(
            &h,
            &scope,
            &command(&world, GateKind::Structure, AcceptanceResult::Pass),
        );
        let restored = h
            .admin
            .batch_execute("GRANT SELECT, INSERT, UPDATE ON ops.jobs TO role_gateway");
        restored.expect("restore enqueue");
        assert_eq!(result, Err(ErrorCode::DependencyUnavailable));
        assert_eq!(count_acceptances(&mut h, world.candidate), 0);
    });
}

#[test]
fn sealed_candidate_writes_once_and_replays_the_same_receipt() {
    run_db_fixture::<AcceptFixture, _>(
        "sealed_candidate_writes_once_and_replays_the_same_receipt",
        |mut h| {
            let scope = scope(&h);
            let world = seed(&mut h, "DirectUserInput", true);
            let cmd = command(&world, GateKind::Structure, AcceptanceResult::Pass);
            let first = record(&h, &scope, &cmd).expect("first write");
            let second = record(&h, &scope, &cmd).expect("idempotent retry");
            assert_eq!(first, second);
            assert_eq!(first.result, AcceptanceResult::Pass);
            assert_eq!(count_acceptances(&mut h, world.candidate), 1);
            assert_eq!(count_jobs(&mut h, &first.job_idempotency_key), 1);
        },
    );
}

#[test]
fn client_supplied_verifier_is_rejected() {
    run_db_fixture::<AcceptFixture, _>("client_supplied_verifier_is_rejected", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "AuthenticatedAgent", true);
        let mut cmd = command(&world, GateKind::Structure, AcceptanceResult::Pass);
        cmd.client_verifier = Some(VerifierKind::Ci);
        assert_eq!(record(&h, &scope, &cmd), Err(ErrorCode::InvalidInput));
        assert_eq!(count_acceptances(&mut h, world.candidate), 0);
    });
}

#[test]
fn acceptance_pass_requires_policy_gates() {
    run_db_fixture::<AcceptFixture, _>("acceptance_pass_requires_policy_gates", |mut h| {
        let scope = scope(&h);
        let world = seed(&mut h, "DirectUserInput", true);
        assert_eq!(
            record(
                &h,
                &scope,
                &command(&world, GateKind::Acceptance, AcceptanceResult::Pass)
            ),
            Err(ErrorCode::Conflict)
        );
        record(
            &h,
            &scope,
            &command(&world, GateKind::Structure, AcceptanceResult::Pass),
        )
        .expect("structure");
        record(
            &h,
            &scope,
            &command(&world, GateKind::IndependentReview, AcceptanceResult::Pass),
        )
        .expect("review");
        let receipt = record(
            &h,
            &scope,
            &command(&world, GateKind::Acceptance, AcceptanceResult::Pass),
        )
        .expect("acceptance");
        assert_eq!(receipt.result, AcceptanceResult::Pass);
    });
}
