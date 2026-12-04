//! `adapters::applicability_repo` — formal reuse eligibility and evidenced applicability decisions.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, serde_json, sqlx, uuid]; services=[PostgreSQL(any) r=[private.memory_applicability, private.memory_records, private.project_subject_relations, private.subjects] x=[private.decide_memory_applicability, private.memory_in_project, private.project_ancestors, private.propose_memory_applicability, private.read_project_rollup]]; env=[]; modules=[adapters::postgres, adapters::read_gate, adapters::read_materialize, application::continuity, domain::applicability, domain::authority, domain::continuity, domain::error, domain::ids]
//! Called-by: [adapters::continuity_authorization, adapters::continuity_read, tests]
//! Invariants: [writes authenticate through 0188 inside the SQL door; proposals never approve; console is fail-closed]
//! Spec: Baseline §6.1.1; §78.2; ADR-0096 D-A/D-B.1

use std::collections::HashSet;

use humaux_application::continuity::ReuseEligibility;
use humaux_domain::{
    applicability::{
        ApplicabilityProjectScope, ApplicabilityScope, ApplicabilityStatus, AssignmentMethod,
    },
    authority::MemoryId,
    continuity::ProjectId,
    error::ErrorCode,
    ids::WorkspaceId,
};
use sqlx::types::time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    postgres::RuntimeDbPool,
    read_gate::{ReadAuthorization, safe_reuse_memory_ids},
    read_materialize::final_memory_ids_in_txn,
};

const MAX_ELIGIBLE_IDS: usize = 1_024;

pub(crate) async fn read_eligibility(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    auth: &impl ReadAuthorization,
    target: ProjectId,
    implementation_language: Option<&str>,
) -> Result<ReuseEligibility, ErrorCode> {
    let db_unavailable = |_| ErrorCode::DependencyUnavailable;
    let scope = auth.read_gate_scope();
    let tenant = scope.tenant_id().0;
    let workspaces: Vec<_> = scope
        .allowed_workspace_ids()
        .iter()
        .map(|id| id.0)
        .collect();
    let channel: Option<String> = sqlx::query_scalar(
        "SELECT project #>> '{children,0,channel_key}' \
         FROM (SELECT private.read_project_rollup($1,$2,'PROJECT',$3) AS project) target \
         WHERE project @> '{\"visible_count\":1}'",
    )
    .bind(tenant)
    .bind(target.0)
    .bind(&workspaces)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_unavailable)?
    .ok_or(ErrorCode::NotFound)?;

    type Candidate = (Uuid, OffsetDateTime, Vec<String>, Vec<String>);
    let candidates = sqlx::query_as::<_, Candidate>(
        r#"
        WITH target_subjects AS (
            SELECT DISTINCT ON (r.relation_id) r.relation_kind, r.dst_id, r.valid
            FROM private.project_subject_relations r
            WHERE r.tenant_id = $1 AND r.src_id = $2
            ORDER BY r.relation_id, r.revision DESC
        ), ancestors AS MATERIALIZED (
            SELECT project_id FROM private.project_ancestors($1,$2,$3)
        )
        SELECT a.memory_id, m.asserted_at,
               ARRAY(SELECT jsonb_array_elements_text(a.qualifiers->'implementation_languages')),
               ARRAY(SELECT jsonb_array_elements_text(a.qualifiers->'exclusions'))
        FROM private.memory_applicability a
        JOIN private.memory_records m ON m.tenant_id = a.tenant_id AND m.memory_id = a.memory_id
        WHERE a.tenant_id = $1 AND a.status = 'APPROVED'
          AND (a.scope = 'UNIVERSAL'
            OR (a.scope = 'CHANNEL_GENERIC' AND a.channel_key = $4)
            OR (a.scope = 'PRODUCT_SPECIFIC' AND EXISTS (
                SELECT 1 FROM target_subjects r JOIN private.subjects s
                  ON s.tenant_id = $1 AND s.subject_id = r.dst_id
                WHERE r.dst_id = a.product_subject_id AND r.valid @> now()
                  AND s.merged_into IS NULL AND s.kind IN ('PRODUCT', 'BRAND')
                  AND r.relation_kind IN ('TARGETS', 'SERVES')
            )))
          AND (a.project_scope = $5
            OR (a.project_scope = $6 AND EXISTS (
                SELECT 1 FROM ancestors p WHERE private.memory_in_project($1,a.memory_id,p.project_id)
            )))
        "#,
    )
    .bind(tenant)
    .bind(target.0)
    .bind(&workspaces)
    .bind(channel)
    .bind(ApplicabilityProjectScope::Exact.wire())
    .bind(ApplicabilityProjectScope::Subtree.wire())
    .fetch_all(&mut **tx)
    .await
    .map_err(db_unavailable)?;

    let ids: Vec<_> = candidates.iter().map(|candidate| candidate.0).collect();
    let readable = final_memory_ids_in_txn(tx, auth, &ids).await?;
    let safe = safe_reuse_memory_ids(tx, auth, &readable).await?;

    Ok(classify_candidates(
        candidates,
        &safe,
        implementation_language,
    ))
}

fn classify_candidates(
    candidates: Vec<(Uuid, OffsetDateTime, Vec<String>, Vec<String>)>,
    safe: &HashSet<Uuid>,
    implementation_language: Option<&str>,
) -> ReuseEligibility {
    let mut result = ReuseEligibility::default();
    let mut eligible = Vec::new();
    for (id, asserted_at, languages, exclusions) in candidates {
        if !safe.contains(&id) {
            continue;
        }
        let language_match = if languages.is_empty() {
            Some(true)
        } else {
            implementation_language.map(|language| languages.iter().any(|value| value == language))
        };
        match language_match {
            Some(false) => {}
            Some(true) if exclusions.is_empty() => eligible.push((asserted_at, id)),
            _ => result.needs_revalidation.push(MemoryId(id)),
        }
    }
    result.needs_revalidation.sort_unstable_by_key(|id| id.0);
    result.needs_more_specific_target = eligible.len() > MAX_ELIGIBLE_IDS;
    if !result.needs_more_specific_target {
        eligible.sort_unstable_by(|a, b| b.cmp(a));
        result.eligible = eligible.into_iter().map(|(_, id)| MemoryId(id)).collect();
    }
    result
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// The authenticated scope used by the proposal and decision SQL doors.
#[async_trait::async_trait]
pub trait ApplicabilityAuthorization: sealed::Sealed + Sync {
    /// The one workspace permitted for this write (§6.1.1).
    fn sole_workspace(&self) -> Result<WorkspaceId, ErrorCode>;
    /// The authenticated principal bound to the SQL door.
    fn principal_id(&self) -> Uuid;
    /// Installs the original tenant and user scope in the caller's write transaction.
    async fn install_in_txn(
        &self,
        txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), ErrorCode>;
}

/// §52: an existing terminal ErrorCode plus a stable SQL sub-reason, never another error enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicabilityFailure {
    /// Existing terminal vocabulary (§52).
    pub code: ErrorCode,
    /// Stable refusal detail; no SQL text or credential material.
    pub reason: &'static str,
}

/// ADR-0096 D-A: proposal payload; the SQL CHECK owns closed qualifier validation.
#[derive(Clone)]
pub struct Proposal {
    /// Memory version whose applicability is proposed.
    pub memory_id: Uuid,
    /// Closed applicability scope (§78.2).
    pub scope: ApplicabilityScope,
    /// Required only for PRODUCT_SPECIFIC.
    pub product_subject_id: Option<Uuid>,
    /// Required only for CHANNEL_GENERIC.
    pub channel_key: Option<String>,
    /// Closed v1 language qualifiers; empty means language independent.
    pub implementation_languages: Vec<String>,
    /// Closed v1 exclusions.
    pub exclusions: Vec<String>,
}

/// ADR-0096 D-B.1: a requested decision; the SQL door proves its provenance.
pub struct Decision {
    /// Exact owner-reviewed proposal; compared under the SQL row lock (ADR-0096 D-B.1).
    pub expected: Proposal,
    /// Missing Evidence must be refused by the same SQL door.
    pub decision_evidence_id: Option<Uuid>,
    /// Provenance method, never caller-supplied credential kind.
    pub assignment_method: AssignmentMethod,
    /// Only APPROVED or REJECTED is accepted by the decision door.
    pub status: ApplicabilityStatus,
}

fn failure(code: ErrorCode, reason: &'static str) -> ApplicabilityFailure {
    ApplicabilityFailure { code, reason }
}

fn db_error(error: sqlx::Error) -> ApplicabilityFailure {
    let sqlx::Error::Database(db) = error else {
        return failure(ErrorCode::DependencyUnavailable, "applicability_dependency");
    };
    let code = match db.code().as_deref() {
        Some("42501") => ErrorCode::Forbidden,
        Some("28000") => ErrorCode::Unauthorized,
        Some("22023" | "22P02" | "23514" | "23502") => ErrorCode::InvalidInput,
        Some("23503") => ErrorCode::TenantBoundary,
        Some("40001" | "40P01") => ErrorCode::Conflict,
        _ => ErrorCode::Internal,
    };
    let reason = match db.message() {
        "applicability_proposal_changed" => "applicability_proposal_changed",
        "applicability_approved_requires_revoke" => "applicability_approved_requires_revoke",
        "applicability_console_unavailable" => "applicability_console_unavailable",
        "applicability_owner_required" => "applicability_owner_required",
        "applicability_evidence_required" => "applicability_evidence_required",
        "applicability_proposal_required" => "applicability_proposal_required",
        "applicability_console_precedence" => "applicability_console_precedence",
        "applicability_memory_unavailable" => "applicability_memory_unavailable",
        "applicability_decision_invalid" => "applicability_decision_invalid",
        "applicability_product_invalid" => "applicability_product_invalid",
        _ => "applicability_refused",
    };
    failure(code, reason)
}

/// ADR-0096 D-B: every authorised writer can propose; SQL always stores PROPOSED.
pub async fn propose(
    pool: &RuntimeDbPool,
    auth: &impl ApplicabilityAuthorization,
    proposal: &Proposal,
) -> Result<ApplicabilityStatus, ApplicabilityFailure> {
    let workspace = auth
        .sole_workspace()
        .map_err(|code| failure(code, "applicability_workspace_required"))?;
    // dep: PostgreSQL(any) — one proposal transaction; SQL reuses control.assert_write_scope
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    auth.install_in_txn(&mut txn)
        .await
        .map_err(|code| failure(code, "applicability_authorization"))?;
    let qualifiers = serde_json::json!({
        "implementation_languages": proposal.implementation_languages,
        "exclusions": proposal.exclusions,
    });
    let status: String =
        sqlx::query_scalar("SELECT private.propose_memory_applicability($1,$2,$3,$4,$5,$6,$7)")
            .bind(auth.principal_id())
            .bind(workspace.0)
            .bind(proposal.memory_id)
            .bind(proposal.scope.wire())
            .bind(proposal.product_subject_id)
            .bind(&proposal.channel_key)
            .bind(qualifiers)
            .fetch_one(&mut *txn)
            .await
            .map_err(db_error)?;
    let status = ApplicabilityStatus::parse_wire(&status)
        .ok_or_else(|| failure(ErrorCode::Internal, "applicability_status_invalid"))?;
    txn.commit().await.map_err(db_error)?;
    Ok(status)
}

/// ADR-0096 D-B.1: approve or reject only through the evidenced OWNER agent door.
pub async fn decide(
    pool: &RuntimeDbPool,
    auth: &impl ApplicabilityAuthorization,
    decision: &Decision,
) -> Result<ApplicabilityStatus, ApplicabilityFailure> {
    let workspace = auth
        .sole_workspace()
        .map_err(|code| failure(code, "applicability_workspace_required"))?;
    // dep: PostgreSQL(any) — one decision transaction; refusal leaves the row unchanged
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    auth.install_in_txn(&mut txn)
        .await
        .map_err(|code| failure(code, "applicability_authorization"))?;
    let status: String = sqlx::query_scalar(
        "SELECT private.decide_memory_applicability($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(auth.principal_id())
    .bind(workspace.0)
    .bind(decision.expected.memory_id)
    .bind(decision.decision_evidence_id)
    .bind(decision.assignment_method.wire())
    .bind(decision.status.wire())
    .bind(decision.expected.scope.wire())
    .bind(decision.expected.product_subject_id)
    .bind(&decision.expected.channel_key)
    .bind(serde_json::json!({
        "implementation_languages": decision.expected.implementation_languages,
        "exclusions": decision.expected.exclusions,
    }))
    .fetch_one(&mut *txn)
    .await
    .map_err(db_error)?;
    let status = ApplicabilityStatus::parse_wire(&status)
        .ok_or_else(|| failure(ErrorCode::Internal, "applicability_status_invalid"))?;
    txn.commit().await.map_err(db_error)?;
    Ok(status)
}
