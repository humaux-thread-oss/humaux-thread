//! `adapters::coord_acceptance_repo` — ADR-0106 D-D single `record_acceptance` transaction over a sealed candidate.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, serde_json, sqlx]; services=[PostgreSQL(role_gateway) r=[coord.candidate_members, coord.candidates, coord.task_plan_revisions, coord.task_runs, coord.tasks, private.evidence_objects, private.run_acceptances] w=[ops.jobs, private.run_acceptances] x=[private.declared_project_visible]]; env=[]; modules=[adapters::context_repo, adapters::postgres, application::coordination, domain::acceptance, domain::error, domain::identity, domain::ids]
//! Called-by: []
//! Invariants: [the adapter owns the transaction; verifier is derived from Evidence origin and never from the caller;
//!   a sealed candidate, exact receipt SHA, independent reviewer lineage, and late FAIL/revocation are checked before
//!   the unique private.run_acceptances write; the M15 ops.jobs enqueue shares that transaction; Canonical Memory is
//!   never written here; an idempotent retry returns the same receipt]
//! Spec: Baseline §52; ADR-0106 D-A; ADR-0106 D-C; ADR-0106 D-D; ADR-0106 D-E; ADR-0080 D-C; ADR-0143 §3
//!
//! Rejections (§52, no new variant):
//! - malformed command, unsealed candidate, wrong SHA, forged receipt, client verifier, or non-independent reviewer:
//!   [`ErrorCode::InvalidInput`];
//! - missing task, candidate, run, evidence, or another tenant: [`ErrorCode::NotFound`];
//! - a later FAIL or revoked row blocking PASS, or a conflicting retry: [`ErrorCode::Conflict`];
//! - PG failure, including M15 enqueue failure: [`ErrorCode::DependencyUnavailable`].

use humaux_application::coordination::RecordAcceptancePort;
use humaux_domain::acceptance::{
    AcceptanceReceipt, AcceptanceResult, CandidateMember, GateKind, MemberRole,
    RecordAcceptanceCommand, candidate_blocks_pass, evidence_origin_as_db, evidence_origin_from_db,
    resolve_acceptance, reviewer_is_independent,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::TaskId;
use sqlx::Row;
use sqlx::types::Uuid;

use crate::context_repo::set_authorization_local;
use crate::postgres::RuntimeDbPool;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

const JOB_TYPE: &str = "M15_CANDIDATE_HANDOFF";

fn db(_: sqlx::Error) -> ErrorCode {
    ErrorCode::DependencyUnavailable
}

fn job_key(tenant: Uuid, candidate: Uuid, gate: GateKind, attempt: i32) -> String {
    format!(
        "m18-accept:{tenant}:{candidate}:{}:{attempt}",
        gate.as_db_str()
    )
}

async fn begin(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
) -> Result<Txn<'static>, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db)?;
    set_authorization_local(&mut txn, scope).await?;
    Ok(txn)
}

async fn require_visible_task_project(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    project: Uuid,
) -> Result<(), ErrorCode> {
    let workspaces: Vec<Uuid> = scope
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect();
    // dep: PostgreSQL(role_gateway) — checks the task project is visible to the caller workspace set.
    let visible = sqlx::query_scalar("SELECT private.declared_project_visible($1, $2, $3)")
        .bind(scope.tenant_id().0)
        .bind(project)
        .bind(&workspaces)
        .fetch_one(&mut **txn)
        .await
        .map_err(db)?;
    if visible {
        Ok(())
    } else {
        Err(ErrorCode::NotFound)
    }
}

fn receipt_from_row(row: &sqlx::postgres::PgRow) -> Result<AcceptanceReceipt, ErrorCode> {
    let gate = GateKind::from_db_str(row.try_get::<String, _>("gate_kind").map_err(db)?.as_str())
        .ok_or(ErrorCode::Internal)?;
    let verifier = humaux_domain::acceptance::VerifierKind::from_db_str(
        row.try_get::<String, _>("verifier_kind")
            .map_err(db)?
            .as_str(),
    )
    .ok_or(ErrorCode::Internal)?;
    let origin = evidence_origin_from_db(
        row.try_get::<String, _>("evidence_origin")
            .map_err(db)?
            .as_str(),
    )
    .ok_or(ErrorCode::Internal)?;
    let result =
        AcceptanceResult::from_db_str(row.try_get::<String, _>("result").map_err(db)?.as_str())
            .ok_or(ErrorCode::Internal)?;
    Ok(AcceptanceReceipt {
        acceptance_id: row.try_get("acceptance_id").map_err(db)?,
        task_id: TaskId(row.try_get("task_id").map_err(db)?),
        candidate_id: row.try_get("candidate_id").map_err(db)?,
        gate_kind: gate,
        verifier_kind: verifier,
        evidence_origin: origin,
        result,
        receipt_head_sha: row.try_get("receipt_head_sha").map_err(db)?,
        receipt_environment: row.try_get("receipt_environment").map_err(db)?,
        receipt_attempt: row.try_get("receipt_attempt").map_err(db)?,
        job_idempotency_key: row.try_get("job_idempotency_key").map_err(db)?,
    })
}

fn same_binding(receipt: &AcceptanceReceipt, command: &RecordAcceptanceCommand) -> bool {
    receipt.task_id == command.task_id
        && receipt.candidate_id == command.candidate_id
        && receipt.gate_kind == command.gate_kind
        && receipt.receipt_head_sha == command.receipt_head_sha
        && receipt.receipt_environment == command.receipt_environment
        && receipt.receipt_attempt == command.receipt_attempt
}

async fn load_existing(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    command: &RecordAcceptanceCommand,
) -> Result<Option<AcceptanceReceipt>, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — loads an existing acceptance for the idempotent retry key.
    let row = sqlx::query(
        "SELECT acceptance_id, task_id, candidate_id, gate_kind, verifier_kind, evidence_origin, \
                result, receipt_head_sha, receipt_environment, receipt_attempt, job_idempotency_key \
           FROM private.run_acceptances \
          WHERE tenant_id = $1 AND candidate_id = $2 AND gate_kind = $3 AND receipt_attempt = $4",
    )
    .bind(tenant)
    .bind(command.candidate_id)
    .bind(command.gate_kind.as_db_str())
    .bind(command.receipt_attempt)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?;
    row.as_ref().map(receipt_from_row).transpose()
}

async fn lock_task_and_candidate(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    command: &RecordAcceptanceCommand,
) -> Result<serde_json::Value, ErrorCode> {
    let tenant = scope.tenant_id().0;
    // dep: PostgreSQL(role_gateway) — locks the task row and reads its project.
    let project: Uuid = sqlx::query_scalar(
        "SELECT project_id FROM coord.tasks WHERE tenant_id = $1 AND task_id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(command.task_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    require_visible_task_project(txn, scope, project).await?;

    // dep: PostgreSQL(role_gateway) — binds the receipt run to the locked task.
    let run_ok: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM coord.task_runs WHERE tenant_id = $1 AND task_run_id = $2 AND task_id = $3",
    )
    .bind(tenant)
    .bind(command.task_run_id)
    .bind(command.task_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?;
    if run_ok.is_none() {
        return Err(ErrorCode::NotFound);
    }

    // dep: PostgreSQL(role_gateway) — locks the sealed candidate and binds the receipt SHA.
    let candidate = sqlx::query(
        "SELECT plan_revision_id, head_sha, sealed_at IS NOT NULL AS sealed \
           FROM coord.candidates \
          WHERE tenant_id = $1 AND candidate_id = $2 AND task_id = $3 \
          FOR UPDATE",
    )
    .bind(tenant)
    .bind(command.candidate_id)
    .bind(command.task_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)?;
    let sealed: bool = candidate.try_get("sealed").map_err(db)?;
    if !sealed {
        return Err(ErrorCode::InvalidInput);
    }
    let plan_revision_id: Uuid = candidate.try_get("plan_revision_id").map_err(db)?;
    let head_sha: Option<String> = candidate.try_get("head_sha").map_err(db)?;
    if head_sha.as_deref() != Some(command.receipt_head_sha.as_str()) {
        return Err(ErrorCode::InvalidInput);
    }

    // dep: PostgreSQL(role_gateway) — loads the frozen gate policy for this candidate.
    sqlx::query_scalar(
        "SELECT gate_policy FROM coord.task_plan_revisions \
          WHERE tenant_id = $1 AND plan_revision_id = $2 AND task_id = $3",
    )
    .bind(tenant)
    .bind(plan_revision_id)
    .bind(command.task_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?
    .ok_or(ErrorCode::NotFound)
}

async fn load_members(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    candidate_id: Uuid,
) -> Result<Vec<CandidateMember>, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — loads sealed members for the independence lineage check.
    let member_rows = sqlx::query(
        "SELECT member_role, instance_id, parent_instance_id \
           FROM coord.candidate_members \
          WHERE tenant_id = $1 AND candidate_id = $2",
    )
    .bind(tenant)
    .bind(candidate_id)
    .fetch_all(&mut **txn)
    .await
    .map_err(db)?;
    let mut members = Vec::with_capacity(member_rows.len());
    for row in member_rows {
        let role = MemberRole::from_db_str(
            row.try_get::<String, _>("member_role")
                .map_err(db)?
                .as_str(),
        )
        .ok_or(ErrorCode::Internal)?;
        members.push(CandidateMember {
            role,
            instance_id: row.try_get("instance_id").map_err(db)?,
            parent_instance_id: row.try_get("parent_instance_id").map_err(db)?,
        });
    }
    Ok(members)
}

async fn load_origin(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    evidence_id: Uuid,
) -> Result<humaux_domain::acceptance::EvidenceOrigin, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — loads Evidence origin so the verifier is server-derived.
    let origin_label: Option<String> = sqlx::query_scalar(
        "SELECT origin_class FROM private.evidence_objects WHERE tenant_id = $1 AND evidence_id = $2",
    )
    .bind(tenant)
    .bind(evidence_id)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db)?;
    origin_label
        .as_deref()
        .and_then(evidence_origin_from_db)
        .ok_or(ErrorCode::NotFound)
}

async fn prior_gate_state(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    candidate_id: Uuid,
) -> Result<(Vec<(AcceptanceResult, bool)>, Vec<GateKind>), ErrorCode> {
    // dep: PostgreSQL(role_gateway) — reads prior gate results for late FAIL and policy PASS.
    let prior = sqlx::query(
        "SELECT result, revoked_at IS NOT NULL AS revoked, gate_kind \
           FROM private.run_acceptances \
          WHERE tenant_id = $1 AND candidate_id = $2",
    )
    .bind(tenant)
    .bind(candidate_id)
    .fetch_all(&mut **txn)
    .await
    .map_err(db)?;
    let mut prior_results = Vec::with_capacity(prior.len());
    let mut passed = Vec::new();
    for row in prior {
        let result =
            AcceptanceResult::from_db_str(row.try_get::<String, _>("result").map_err(db)?.as_str())
                .ok_or(ErrorCode::Internal)?;
        let revoked: bool = row.try_get("revoked").map_err(db)?;
        prior_results.push((result, revoked));
        if result == AcceptanceResult::Pass && !revoked {
            let gate =
                GateKind::from_db_str(row.try_get::<String, _>("gate_kind").map_err(db)?.as_str())
                    .ok_or(ErrorCode::Internal)?;
            passed.push(gate);
        }
    }
    Ok((prior_results, passed))
}

fn require_policy_gates(policy: &serde_json::Value, passed: &[GateKind]) -> Result<(), ErrorCode> {
    let Some(gates) = policy.get("gates").and_then(|value| value.as_array()) else {
        return Ok(());
    };
    for gate in gates {
        let Some(label) = gate.as_str() else {
            return Err(ErrorCode::InvalidInput);
        };
        let Some(kind) = GateKind::from_db_str(label) else {
            return Err(ErrorCode::InvalidInput);
        };
        if kind != GateKind::Acceptance && !passed.contains(&kind) {
            return Err(ErrorCode::Conflict);
        }
    }
    Ok(())
}

async fn record_in_txn(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    command: &RecordAcceptanceCommand,
) -> Result<AcceptanceReceipt, ErrorCode> {
    let tenant = scope.tenant_id().0;
    let policy = lock_task_and_candidate(txn, scope, command).await?;

    if let Some(existing) = load_existing(txn, tenant, command).await? {
        if same_binding(&existing, command) {
            return Ok(existing);
        }
        return Err(ErrorCode::Conflict);
    }

    let members = load_members(txn, tenant, command.candidate_id).await?;
    let origin = load_origin(txn, tenant, command.evidence_id).await?;
    let resolved = resolve_acceptance(command, origin)?;

    if command.gate_kind == GateKind::IndependentReview {
        let reviewer = command
            .reviewer_instance_id
            .ok_or(ErrorCode::InvalidInput)?;
        if !reviewer_is_independent(reviewer, &members) {
            return Err(ErrorCode::InvalidInput);
        }
    }

    let (prior_results, passed) = prior_gate_state(txn, tenant, command.candidate_id).await?;
    if resolved.result == AcceptanceResult::Pass && candidate_blocks_pass(&prior_results) {
        return Err(ErrorCode::Conflict);
    }
    if command.gate_kind == GateKind::Acceptance && resolved.result == AcceptanceResult::Pass {
        require_policy_gates(&policy, &passed)?;
    }

    let key = job_key(
        tenant,
        command.candidate_id,
        command.gate_kind,
        command.receipt_attempt,
    );
    // dep: PostgreSQL(role_gateway) — writes the unique authoritative acceptance row.
    let inserted = sqlx::query(
        "INSERT INTO private.run_acceptances ( \
            tenant_id, task_id, candidate_id, task_run_id, gate_kind, verifier_kind, evidence_origin, \
            evidence_id, criterion_id, criterion_version, receipt_head_sha, receipt_environment, \
            receipt_attempt, result, job_idempotency_key) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
         RETURNING acceptance_id, task_id, candidate_id, gate_kind, verifier_kind, evidence_origin, \
                   result, receipt_head_sha, receipt_environment, receipt_attempt, job_idempotency_key",
    )
    .bind(tenant)
    .bind(command.task_id.0)
    .bind(command.candidate_id)
    .bind(command.task_run_id)
    .bind(command.gate_kind.as_db_str())
    .bind(resolved.verifier.as_db_str())
    .bind(evidence_origin_as_db(origin))
    .bind(command.evidence_id)
    .bind(&resolved.criterion_id)
    .bind(&resolved.criterion_version)
    .bind(&command.receipt_head_sha)
    .bind(&command.receipt_environment)
    .bind(command.receipt_attempt)
    .bind(resolved.result.as_db_str())
    .bind(&key)
    .fetch_one(&mut **txn)
    .await
    .map_err(|error| match error {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            ErrorCode::Conflict
        }
        other => db(other),
    })?;
    let receipt = receipt_from_row(&inserted)?;

    let payload = serde_json::json!({
        "task_id": command.task_id.0,
        "candidate_id": command.candidate_id,
        "acceptance_id": receipt.acceptance_id,
        "gate_kind": command.gate_kind.as_db_str(),
    });
    // dep: PostgreSQL(role_gateway) — enqueues the M15 candidate hand-off in the same transaction.
    sqlx::query(
        "INSERT INTO ops.jobs (tenant_id, job_type, idempotency_key, payload, next_retry_at) \
         VALUES ($1, $2, $3, $4, clock_timestamp())",
    )
    .bind(tenant)
    .bind(JOB_TYPE)
    .bind(&key)
    .bind(payload)
    .execute(&mut **txn)
    .await
    .map_err(db)?;

    Ok(receipt)
}

#[async_trait::async_trait]
impl RecordAcceptancePort for RuntimeDbPool {
    async fn record_acceptance(
        &self,
        scope: &AuthorizationScope,
        command: &RecordAcceptanceCommand,
    ) -> Result<AcceptanceReceipt, ErrorCode> {
        let mut txn = begin(self, scope).await?;
        match record_in_txn(&mut txn, scope, command).await {
            Ok(receipt) => {
                txn.commit().await.map_err(db)?;
                Ok(receipt)
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(error)
            }
        }
    }
}
