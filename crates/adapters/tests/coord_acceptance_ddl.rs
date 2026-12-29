//! `adapters::tests::coord_acceptance_ddl` — M18-ACCEPT-0 checks migration 0370 sealed candidates, closed acceptance sets, tenant RLS, and immutable acceptance rows.
//! Depends-on: crates=[postgres, uuid]; services=[PostgreSQL(owner) w=[control.private_reasoning_domains, control.tenants, control.users, control.workspaces, coord.candidate_members, coord.candidates, coord.outputs, coord.run_inputs, coord.task_plan_revisions, coord.task_runs, coord.tasks, private.continuity_projects, private.evidence_objects, private.run_acceptances], PostgreSQL(role_gateway) r=[coord.candidates, private.run_acceptances] w=[coord.candidate_members, coord.candidates, coord.outputs, coord.run_inputs, coord.task_plan_revisions, private.run_acceptances]]; env=[HUMAUX_TEST_PG_DSN]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [the fixture refuses the shared humaux_thread_dev database; each case uses its own tenant; an output candidate must belong to the same task; WAIVED is not an acceptance result]
//! Spec: ADR-0106 D-A; ADR-0106 D-B; ADR-0106 D-D; ADR-0080 D-C; Baseline §6.2.2; §78.2

use postgres::{Client, NoTls, error::SqlState};
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberRole {
    Input,
    Contributor,
    Output,
    Child,
}

impl MemberRole {
    const ALL: [Self; 4] = [Self::Input, Self::Contributor, Self::Output, Self::Child];

    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Input => "INPUT",
            Self::Contributor => "CONTRIBUTOR",
            Self::Output => "OUTPUT",
            Self::Child => "CHILD",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateKind {
    Structure,
    Usability,
    AutomatedTest,
    IndependentReview,
    Acceptance,
}

impl GateKind {
    const ALL: [Self; 5] = [
        Self::Structure,
        Self::Usability,
        Self::AutomatedTest,
        Self::IndependentReview,
        Self::Acceptance,
    ];

    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Structure => "STRUCTURE",
            Self::Usability => "USABILITY",
            Self::AutomatedTest => "AUTOMATED_TEST",
            Self::IndependentReview => "INDEPENDENT_REVIEW",
            Self::Acceptance => "ACCEPTANCE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifierKind {
    Ci,
    User,
    AgentCheck,
    ExternalMetric,
}

impl VerifierKind {
    const ALL: [Self; 4] = [Self::Ci, Self::User, Self::AgentCheck, Self::ExternalMetric];

    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Ci => "CI",
            Self::User => "USER",
            Self::AgentCheck => "AGENT_CHECK",
            Self::ExternalMetric => "EXTERNAL_METRIC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvidenceOrigin {
    DirectUserInput,
    UserConfirmed,
    TenantAdmin,
    AuthenticatedAgent,
    TrustedConnector,
    ToolResult,
    UploadedArtifact,
    ExternalContent,
    SystemMigration,
}

impl EvidenceOrigin {
    const ALL: [Self; 9] = [
        Self::DirectUserInput,
        Self::UserConfirmed,
        Self::TenantAdmin,
        Self::AuthenticatedAgent,
        Self::TrustedConnector,
        Self::ToolResult,
        Self::UploadedArtifact,
        Self::ExternalContent,
        Self::SystemMigration,
    ];

    const fn as_db_str(self) -> &'static str {
        match self {
            Self::DirectUserInput => "DirectUserInput",
            Self::UserConfirmed => "UserConfirmed",
            Self::TenantAdmin => "TenantAdmin",
            Self::AuthenticatedAgent => "AuthenticatedAgent",
            Self::TrustedConnector => "TrustedConnector",
            Self::ToolResult => "ToolResult",
            Self::UploadedArtifact => "UploadedArtifact",
            Self::ExternalContent => "ExternalContent",
            Self::SystemMigration => "SystemMigration",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptanceResult {
    Pass,
    Fail,
    Pending,
    Unknown,
}

impl AcceptanceResult {
    const ALL: [Self; 4] = [Self::Pass, Self::Fail, Self::Pending, Self::Unknown];

    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Pending => "PENDING",
            Self::Unknown => "UNKNOWN",
        }
    }
}

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct World {
    tenant: Uuid,
    task: Uuid,
    run: Uuid,
    evidence: Uuid,
}

fn dsn() -> Option<String> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
    let db = dsn.rsplit('/').next().unwrap_or("");
    let db = db.split('?').next().unwrap_or(db);
    assert_ne!(
        db, "humaux_thread_dev",
        "coord_acceptance_ddl must run on a disposable database"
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
    let workspace = Uuid::now_v7();
    let project = Uuid::now_v7();
    let task = Uuid::now_v7();
    let run = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO control.tenants(tenant_id,name,state) VALUES ($1,'m18-accept','ACTIVE')",
            &[&tenant],
        )
        .expect("tenant");
    let user: Uuid = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("user")
        .get(0);
    admin
        .execute(
            "INSERT INTO control.workspaces(tenant_id,workspace_id,name) VALUES ($1,$2,'m18')",
            &[&tenant, &workspace],
        )
        .expect("workspace");
    let domain: Uuid = admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,name,owner_user_id,status) \
             VALUES ($1,'m18-accept',$2,'ACTIVE') RETURNING reasoning_domain_id",
            &[&tenant, &user],
        )
        .expect("domain")
        .get(0);
    admin
        .execute(
            "INSERT INTO private.continuity_projects(tenant_id,workspace_id,project_id,title) \
             VALUES ($1,$2,$3,'m18')",
            &[&tenant, &workspace, &project],
        )
        .expect("project");
    admin
        .execute(
            "INSERT INTO coord.tasks(tenant_id,task_id,title,project_id) VALUES ($1,$2,'accept',$3)",
            &[&tenant, &task, &project],
        )
        .expect("task");
    admin
        .execute(
            "INSERT INTO coord.task_runs(tenant_id,task_run_id,task_id) VALUES ($1,$2,$3)",
            &[&tenant, &run, &task],
        )
        .expect("run");
    let evidence: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects(tenant_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id) \
             VALUES ($1,'EVENT',sha256(convert_to($2,'UTF8')),'PRIVATE','DirectUserInput','TENANT_SHARED',$3) \
             RETURNING evidence_id",
            &[&tenant, &task.to_string(), &domain],
        )
        .expect("evidence")
        .get(0);
    World {
        tenant,
        task,
        run,
        evidence,
    }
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

fn sqlstate(err: &postgres::Error) -> Option<&SqlState> {
    err.code()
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

fn write_plan(admin: &mut Client, world: &World) -> Uuid {
    let revision = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.task_plan_revisions(tenant_id,plan_revision_id,task_id,revision,gate_policy) \
             VALUES ($1,$2,$3,1,'{\"gates\":[\"STRUCTURE\"]}'::jsonb)",
            &[&world.tenant, &revision, &world.task],
        )
        .expect("plan revision");
    revision
}

fn write_candidate(admin: &mut Client, world: &World, revision: Uuid) -> Uuid {
    let candidate = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.candidates(tenant_id,candidate_id,task_id,plan_revision_id,head_sha) \
             VALUES ($1,$2,$3,$4,$5)",
            &[&world.tenant, &candidate, &world.task, &revision, &HEAD],
        )
        .expect("candidate");
    candidate
}

fn seal(admin: &mut Client, world: &World, candidate: Uuid) {
    admin
        .execute(
            "UPDATE coord.candidates SET sealed_at = now(), members_digest = $3 \
             WHERE tenant_id = $1 AND candidate_id = $2",
            &[&world.tenant, &candidate, &DIGEST],
        )
        .expect("seal");
}

#[test]
fn acceptance_closed_sets_match_db() {
    let Some(mut admin) = connect() else {
        return;
    };
    let cases = [
        (
            "coord.candidate_members",
            "candidate_members_role_check",
            MemberRole::ALL
                .into_iter()
                .map(MemberRole::as_db_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.run_acceptances",
            "run_acceptances_gate_kind_check",
            GateKind::ALL
                .into_iter()
                .map(GateKind::as_db_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.run_acceptances",
            "run_acceptances_verifier_kind_check",
            VerifierKind::ALL
                .into_iter()
                .map(VerifierKind::as_db_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.run_acceptances",
            "run_acceptances_evidence_origin_check",
            EvidenceOrigin::ALL
                .into_iter()
                .map(EvidenceOrigin::as_db_str)
                .collect::<BTreeSet<_>>(),
        ),
        (
            "private.run_acceptances",
            "run_acceptances_result_check",
            AcceptanceResult::ALL
                .into_iter()
                .map(AcceptanceResult::as_db_str)
                .collect::<BTreeSet<_>>(),
        ),
    ];
    for (table, constraint, rust) in cases {
        let db = check_labels(&mut admin, table, constraint);
        let rust: BTreeSet<String> = rust.into_iter().map(str::to_owned).collect();
        assert_eq!(db, rust, "{constraint}");
    }
    let result = check_labels(
        &mut admin,
        "private.run_acceptances",
        "run_acceptances_result_check",
    );
    assert!(!result.contains("WAIVED"));
    assert!(
        AcceptanceResult::ALL
            .into_iter()
            .all(|value| value.as_db_str() != "WAIVED")
    );
}

#[test]
fn legal_tenant_writes_plan_sealed_candidate_and_acceptance() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    as_gateway(&mut admin, world.tenant);
    let revision = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.task_plan_revisions(tenant_id,plan_revision_id,task_id,revision,gate_policy) \
             VALUES ($1,$2,$3,1,'{\"gates\":[\"ACCEPTANCE\"]}'::jsonb)",
            &[&world.tenant, &revision, &world.task],
        )
        .expect("gateway plan");
    let candidate = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.candidates(tenant_id,candidate_id,task_id,plan_revision_id,head_sha) \
             VALUES ($1,$2,$3,$4,$5)",
            &[&world.tenant, &candidate, &world.task, &revision, &HEAD],
        )
        .expect("gateway candidate");
    admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id,task_run_id,lineage_digest) \
             VALUES ($1,$2,$3,$4,$5,$6)",
            &[
                &world.tenant,
                &candidate,
                &MemberRole::Output.as_db_str(),
                &Uuid::now_v7(),
                &world.run,
                &DIGEST,
            ],
        )
        .expect("gateway member");
    admin
        .execute(
            "INSERT INTO coord.outputs(tenant_id,task_id,candidate_id,task_run_id,head_sha) \
             VALUES ($1,$2,$3,$4,$5)",
            &[&world.tenant, &world.task, &candidate, &world.run, &HEAD],
        )
        .expect("gateway output");
    admin
        .execute(
            "INSERT INTO coord.run_inputs(tenant_id,task_id,task_run_id,input_ref) \
             VALUES ($1,$2,$3,'brief')",
            &[&world.tenant, &world.task, &world.run],
        )
        .expect("gateway input");
    admin
        .execute(
            "UPDATE coord.candidates SET sealed_at = now(), members_digest = $3 \
             WHERE tenant_id = $1 AND candidate_id = $2",
            &[&world.tenant, &candidate, &DIGEST],
        )
        .expect("gateway seal");
    admin
        .execute(
            "INSERT INTO private.run_acceptances(\
                tenant_id,task_id,candidate_id,task_run_id,gate_kind,verifier_kind,evidence_origin,\
                evidence_id,criterion_id,criterion_version,receipt_head_sha,receipt_environment,\
                receipt_attempt,result,job_idempotency_key) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'gate','1',$9,'ci',1,$10,'accept-1')",
            &[
                &world.tenant,
                &world.task,
                &candidate,
                &world.run,
                &GateKind::Acceptance.as_db_str(),
                &VerifierKind::Ci.as_db_str(),
                &EvidenceOrigin::DirectUserInput.as_db_str(),
                &world.evidence,
                &HEAD,
                &AcceptanceResult::Pass.as_db_str(),
            ],
        )
        .expect("gateway acceptance");
    let stored: String = admin
        .query_one(
            "SELECT result FROM private.run_acceptances WHERE tenant_id = $1 AND candidate_id = $2",
            &[&world.tenant, &candidate],
        )
        .expect("read acceptance")
        .get(0);
    assert_eq!(stored, "PASS");
    reset_role(&mut admin);
}

#[test]
fn cross_tenant_foreign_keys_are_rejected() {
    let Some(mut admin) = connect() else {
        return;
    };
    let owner = seed(&mut admin);
    let foreign = seed(&mut admin);
    let revision = write_plan(&mut admin, &owner);
    let err = admin
        .execute(
            "INSERT INTO coord.task_plan_revisions(tenant_id,plan_revision_id,task_id,revision,gate_policy) \
             VALUES ($1,$2,$3,1,'{}'::jsonb)",
            &[&foreign.tenant, &Uuid::now_v7(), &owner.task],
        )
        .expect_err("foreign task");
    assert_eq!(sqlstate(&err), Some(&SqlState::FOREIGN_KEY_VIOLATION));
    let candidate = write_candidate(&mut admin, &owner, revision);
    let err = admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id) \
             VALUES ($1,$2,'INPUT',$3)",
            &[&foreign.tenant, &candidate, &Uuid::now_v7()],
        )
        .expect_err("foreign candidate");
    assert_eq!(sqlstate(&err), Some(&SqlState::FOREIGN_KEY_VIOLATION));
}

#[test]
fn rls_hides_foreign_tenant_rows() {
    let Some(mut admin) = connect() else {
        return;
    };
    let owner = seed(&mut admin);
    let foreign = seed(&mut admin);
    let revision = write_plan(&mut admin, &owner);
    let candidate = write_candidate(&mut admin, &owner, revision);
    seal(&mut admin, &owner, candidate);
    as_gateway(&mut admin, foreign.tenant);
    let visible: i64 = admin
        .query_one(
            "SELECT count(*) FROM coord.candidates WHERE candidate_id = $1",
            &[&candidate],
        )
        .expect("foreign read")
        .get(0);
    assert_eq!(visible, 0);
    let err = admin
        .execute(
            "INSERT INTO coord.task_plan_revisions(tenant_id,task_id,revision,gate_policy) \
             VALUES ($1,$2,1,'{}'::jsonb)",
            &[&owner.tenant, &owner.task],
        )
        .expect_err("foreign write");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reset_role(&mut admin);
}

#[test]
fn ordinary_role_cannot_mutate_sealed_members_or_acceptances() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let revision = write_plan(&mut admin, &world);
    let candidate = write_candidate(&mut admin, &world, revision);
    let member = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,member_id,candidate_id,member_role,instance_id) \
             VALUES ($1,$2,$3,'CONTRIBUTOR',$4)",
            &[&world.tenant, &member, &candidate, &Uuid::now_v7()],
        )
        .expect("member");
    seal(&mut admin, &world, candidate);
    admin
        .execute(
            "INSERT INTO private.run_acceptances(\
                tenant_id,task_id,candidate_id,task_run_id,gate_kind,verifier_kind,evidence_origin,\
                evidence_id,criterion_id,criterion_version,receipt_head_sha,receipt_environment,\
                receipt_attempt,result,job_idempotency_key) \
             VALUES ($1,$2,$3,$4,'STRUCTURE','USER','UserConfirmed',$5,'gate','1',$6,'local',1,'PENDING','k1')",
            &[
                &world.tenant,
                &world.task,
                &candidate,
                &world.run,
                &world.evidence,
                &HEAD,
            ],
        )
        .expect("acceptance");
    as_gateway(&mut admin, world.tenant);
    let err = admin
        .execute(
            "UPDATE coord.candidate_members SET member_role = 'OUTPUT' WHERE member_id = $1",
            &[&member],
        )
        .expect_err("member update");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "DELETE FROM coord.candidate_members WHERE member_id = $1",
            &[&member],
        )
        .expect_err("member delete");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "UPDATE private.run_acceptances SET result = 'PASS' WHERE candidate_id = $1",
            &[&candidate],
        )
        .expect_err("acceptance update");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    let err = admin
        .execute(
            "DELETE FROM private.run_acceptances WHERE candidate_id = $1",
            &[&candidate],
        )
        .expect_err("acceptance delete");
    assert_eq!(sqlstate(&err), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reset_role(&mut admin);
    let err = admin
        .execute(
            "UPDATE coord.candidate_members SET member_role = 'CHILD' WHERE member_id = $1",
            &[&member],
        )
        .expect_err("owner trigger");
    assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
}

#[test]
fn duplicate_candidate_head_is_rejected() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let revision = write_plan(&mut admin, &world);
    write_candidate(&mut admin, &world, revision);
    let err = admin
        .execute(
            "INSERT INTO coord.candidates(tenant_id,task_id,plan_revision_id,head_sha) \
             VALUES ($1,$2,$3,$4)",
            &[&world.tenant, &world.task, &revision, &HEAD],
        )
        .expect_err("duplicate candidate");
    assert_eq!(sqlstate(&err), Some(&SqlState::UNIQUE_VIOLATION));
}

#[test]
fn output_cannot_reference_another_tasks_candidate() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let project: Uuid = admin
        .query_one(
            "SELECT project_id FROM coord.tasks WHERE tenant_id = $1 AND task_id = $2",
            &[&world.tenant, &world.task],
        )
        .expect("project")
        .get(0);
    let other_task = Uuid::now_v7();
    admin
        .execute(
            "INSERT INTO coord.tasks(tenant_id,task_id,title,project_id) VALUES ($1,$2,'other',$3)",
            &[&world.tenant, &other_task, &project],
        )
        .expect("other task");
    let other = World {
        tenant: world.tenant,
        task: other_task,
        run: Uuid::now_v7(),
        evidence: world.evidence,
    };
    let revision = write_plan(&mut admin, &other);
    let foreign_candidate = write_candidate(&mut admin, &other, revision);
    let err = admin
        .execute(
            "INSERT INTO coord.outputs(tenant_id,task_id,candidate_id,task_run_id,head_sha) \
             VALUES ($1,$2,$3,$4,$5)",
            &[
                &world.tenant,
                &world.task,
                &foreign_candidate,
                &world.run,
                &HEAD,
            ],
        )
        .expect_err("cross-task candidate");
    assert_eq!(sqlstate(&err), Some(&SqlState::FOREIGN_KEY_VIOLATION));
    admin
        .execute(
            "INSERT INTO coord.outputs(tenant_id,task_id,candidate_id,task_run_id,head_sha) \
             VALUES ($1,$2,NULL,$3,$4)",
            &[&world.tenant, &world.task, &world.run, &HEAD],
        )
        .expect("null candidate output");
}

#[test]
fn illegal_closed_set_values_are_rejected() {
    let Some(mut admin) = connect() else {
        return;
    };
    let world = seed(&mut admin);
    let revision = write_plan(&mut admin, &world);
    let candidate = write_candidate(&mut admin, &world, revision);
    let err = admin
        .execute(
            "INSERT INTO coord.candidate_members(tenant_id,candidate_id,member_role,instance_id) \
             VALUES ($1,$2,'REVIEWER',$3)",
            &[&world.tenant, &candidate, &Uuid::now_v7()],
        )
        .expect_err("illegal member role");
    assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
    seal(&mut admin, &world, candidate);
    let err = admin
        .execute(
            "INSERT INTO private.run_acceptances(\
                tenant_id,task_id,candidate_id,task_run_id,gate_kind,verifier_kind,evidence_origin,\
                evidence_id,criterion_id,criterion_version,receipt_head_sha,receipt_environment,\
                receipt_attempt,result,job_idempotency_key) \
             VALUES ($1,$2,$3,$4,'STYLE','CI','DirectUserInput',$5,'gate','1',$6,'ci',1,'PASS','bad-gate')",
            &[
                &world.tenant,
                &world.task,
                &candidate,
                &world.run,
                &world.evidence,
                &HEAD,
            ],
        )
        .expect_err("illegal gate");
    assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
    let err = admin
        .execute(
            "INSERT INTO private.run_acceptances(\
                tenant_id,task_id,candidate_id,task_run_id,gate_kind,verifier_kind,evidence_origin,\
                evidence_id,criterion_id,criterion_version,receipt_head_sha,receipt_environment,\
                receipt_attempt,result,job_idempotency_key) \
             VALUES ($1,$2,$3,$4,'ACCEPTANCE','CI','DirectUserInput',$5,'gate','1',$6,'ci',1,'WAIVED','waived')",
            &[
                &world.tenant,
                &world.task,
                &candidate,
                &world.run,
                &world.evidence,
                &HEAD,
            ],
        )
        .expect_err("WAIVED is not a result");
    assert_eq!(sqlstate(&err), Some(&SqlState::CHECK_VIOLATION));
}
