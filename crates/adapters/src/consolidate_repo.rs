//! `adapters::consolidate_repo` — §11.6/§11.7 Private Memory Consolidation SQL, through [`ConsolidationDbPool`] only.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, humaux-projection, humaux-testkit, postgres, serde_json, sha2, sqlx]; services=[PostgreSQL(any) r=[control.memory_automation_policies, private.memory_consolidation_runs] w=[control.private_reasoning_domains, control.tenants, ops.jobs, private.context_bindings, private.events, private.evidence_objects, private.memory_consolidation_inputs, private.memory_consolidation_runs, private.memory_evidence, private.memory_records, private.memory_rollup_sources, private.memory_rollups] x=[control.current_reasoning_route_binding, private.lock_publish_source]]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::consolidation_reasoner, adapters::derived_job_lease, adapters::memory_governance_repo, adapters::memory_repo, adapters::postgres, adapters::remember, adapters::stream_repo, adapters::subject_repo, application::consolidate, application::consolidation_execution, domain::authority, domain::consolidate, domain::error, domain::ids, domain::ticket_family, projection::stream]
//! Called-by: [adapters::consolidation_reasoner, adapters::distill_reasoner, adapters::distill_repo, tests]
//! Invariants: [input selection and materialization happen in ONE REPEATABLE READ READ WRITE transaction (§11.7), so
//!   no concurrent insert can leak into a run; a lost lease is LostRace and an unknown source UnknownSource, never a
//!   partial publish; the rollup ticket lands on the source memory's home stream (ADR-0057 D-M)]
//! Spec: Baseline §3; §78.3; §11.7; ADR-0057
//!
//! §11.7: selection and writes share one snapshot; migration 0011 grants this role only SELECT on true sources.

use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use humaux_application::consolidate::{
    ContentSha256, PrivateReasoningError, PrivateReasoningResult, ReasoningRouteBindingId,
    ReasoningRouteBindingVersion, RollupAuthorityViolation, SourceAuthority,
    validate_rollup_before_publish,
};
use humaux_application::consolidation_execution::{
    ConsolidationDispatchRoute, ConsolidationStore, RollupParts, RollupWire, RunOnceError,
};
pub use humaux_application::consolidation_execution::{MaterializedInput, PublishOutcome};
use humaux_domain::authority::{AuthorityClass, EvidenceId, MemoryId};
use humaux_domain::consolidate::{AutoMutableMemoryId, ClassifiedMemoryId, classify};
use humaux_domain::error::ErrorCode;
use humaux_domain::ids::TenantId;
use humaux_domain::ticket_family::TicketFamily;
use humaux_projection::stream::StreamKey;

use crate::derived_job_lease::{DerivedJobLeaseSettlementPort, DerivedLease};
use crate::memory_repo::authority_class_to_db_str;
use crate::postgres::ConsolidationDbPool;
use crate::remember;
use crate::stream_repo;

/// §78.2: decode the exact CHECK literals from migration 0004.
pub(crate) fn authority_class_from_db_str(s: &str) -> Option<AuthorityClass> {
    Some(match s {
        "PublicKnowledge" => AuthorityClass::PublicKnowledge,
        "PrivateKnowledge" => AuthorityClass::PrivateKnowledge,
        "UserPreference" => AuthorityClass::UserPreference,
        "ProjectDecision" => AuthorityClass::ProjectDecision,
        "UserCorrection" => AuthorityClass::UserCorrection,
        "ProjectConstraint" => AuthorityClass::ProjectConstraint,
        "ExplicitTaskContext" => AuthorityClass::ExplicitTaskContext,
        _ => return None,
    })
}

#[derive(Debug)]
pub enum ConsolidateRepoError {
    Db(sqlx::Error),
    LostRace {
        run_id: Uuid,
        expected_status: &'static str,
    },
    /// §11.8: typestate does not prove a source belongs to this run's materialized input set.
    UnknownSource(Uuid),
    AuthorityCeiling(RollupAuthorityViolation),
    Jobs(sqlx::Error),
    /// ADR-0057 D-M: an unavailable home stream leaves publication retryable.
    HomeStream(ErrorCode),
}

impl From<sqlx::Error> for ConsolidateRepoError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl std::fmt::Display for ConsolidateRepoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "consolidate_repo DB error: {e}"),
            Self::LostRace {
                run_id,
                expected_status,
            } => write!(
                f,
                "consolidate_repo: run {run_id} was not in status '{expected_status}' when \
                 expected — another caller already transitioned it (lost race or re-driven \
                 terminal run)"
            ),
            Self::UnknownSource(memory_id) => write!(
                f,
                "consolidate_repo: publish_rollup source {memory_id} is not a recorded input \
                 of this run"
            ),
            Self::AuthorityCeiling(violation) => {
                write!(
                    f,
                    "consolidate_repo: §11.9 authority ceiling violated: {violation:?}"
                )
            }
            Self::Jobs(e) => write!(
                f,
                "consolidate_repo job lease settle failed: ops.jobs DB error: {e}"
            ),
            Self::HomeStream(code) => write!(
                f,
                "consolidate_repo: the rollup ticket's home stream is unavailable: {code:?}"
            ),
        }
    }
}

impl std::error::Error for ConsolidateRepoError {}

async fn set_tenant_local(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<(), ConsolidateRepoError> {
    sqlx::query(&format!("SET LOCAL humaux.tenant_id = '{tenant_id}'"))
        .execute(&mut **txn)
        .await?;
    Ok(())
}

struct OwnerAutomationPolicy {
    consolidation_enabled: bool,
    has_budget: bool,
}

/// Distill has its own enable switch. Only the budget predicate is shared.
pub(crate) async fn owner_has_byok_budget(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    owner_user_id: Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(owner_automation_policy(txn, tenant_id, owner_user_id)
        .await?
        .is_some_and(|policy| policy.has_budget))
}

/// §11.5.1 reads the switch and budget together under the verified domain owner's RLS identity.
async fn owner_automation_policy(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    owner_user_id: Uuid,
) -> Result<Option<OwnerAutomationPolicy>, sqlx::Error> {
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(tenant_id.to_string())
    .bind(owner_user_id.to_string())
    .execute(&mut **txn)
    .await?;
    sqlx::query(
        "SELECT auto_consolidate_enabled, COALESCE(max_byok_tokens_per_period > 0, false) AS has_budget \
         FROM control.memory_automation_policies WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id)
    .bind(owner_user_id)
    .try_map(|row: sqlx::postgres::PgRow| {
        Ok(OwnerAutomationPolicy {
            consolidation_enabled: row.try_get("auto_consolidate_enabled")?,
            has_budget: row.try_get("has_budget")?,
        })
    })
    .fetch_optional(&mut **txn)
    .await
}

/// ADR-0036 binding lookup with the domain owner's §11.5.1 policy check.
pub async fn resolve_consolidate_binding(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    reasoning_domain_id: Uuid,
) -> Result<ConsolidationDispatchRoute, RunOnceError<ConsolidateRepoError>> {
    let db = |error| RunOnceError::Repo(ConsolidateRepoError::Db(error));
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db)?;
    set_tenant_local(&mut txn, tenant_id)
        .await
        .map_err(RunOnceError::Repo)?;
    let row = sqlx::query(
        "SELECT binding_id, binding_version \
         FROM control.current_reasoning_route_binding($1, 'PRIVATE_CONSOLIDATE')",
    )
    .bind(reasoning_domain_id)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db)?;
    let Some(row) = row else {
        txn.commit().await.map_err(db)?;
        return Ok(ConsolidationDispatchRoute::Missing);
    };
    let owner =
        crate::consolidation_reasoner::domain_owner(&mut txn, tenant_id, reasoning_domain_id)
            .await?;
    let policy = owner_automation_policy(&mut txn, tenant_id, owner)
        .await
        .map_err(db)?;
    txn.commit().await.map_err(db)?;
    match policy {
        Some(policy) if !policy.consolidation_enabled => {
            Ok(ConsolidationDispatchRoute::SkipDisabled)
        }
        Some(policy) if policy.has_budget => Ok(ConsolidationDispatchRoute::Bound(
            ReasoningRouteBindingId(row.try_get("binding_id").map_err(db)?),
            ReasoningRouteBindingVersion(row.try_get("binding_version").map_err(db)?),
        )),
        _ => Ok(ConsolidationDispatchRoute::SkipBudget),
    }
}

/// §11.7: hash mutable input fields separately from `updated_at`, which is the input version.
pub(crate) fn row_fingerprint(
    content: &serde_json::Value,
    authority_class: &str,
    confidence: f32,
    status: &str,
    superseded_by: Option<Uuid>,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(content.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(authority_class.as_bytes());
    hasher.update(b"\0");
    hasher.update(confidence.to_bits().to_be_bytes());
    hasher.update(b"\0");
    hasher.update(status.as_bytes());
    hasher.update(b"\0");
    hasher.update(
        superseded_by
            .map(|u| u.to_string())
            .unwrap_or_default()
            .as_bytes(),
    );
    hasher.finalize().to_vec()
}

struct Candidate {
    memory_id: Uuid,
    input_version: i64,
    fingerprint: Vec<u8>,
    has_active_binding: bool,
}

// outbox `event_type` 必须是 §15.1 publish_rollup 闭集字面量（§14/§15.1）
pub const ROLLUP_TICKET_EVENT_TYPE: &str = remember::MEMORY_PUBLISHED;

fn row_to_candidate(row: &sqlx::postgres::PgRow) -> Result<Candidate, ConsolidateRepoError> {
    let memory_id: Uuid = row.try_get("memory_id")?;
    let updated_at: OffsetDateTime = row.try_get("updated_at")?;
    let content: serde_json::Value = row.try_get("content")?;
    let authority_class: String = row.try_get("authority_class")?;
    let confidence: f32 = row.try_get("confidence")?;
    let status: String = row.try_get("status")?;
    let superseded_by: Option<Uuid> = row.try_get("superseded_by")?;
    let has_active_binding: bool = row.try_get("has_binding")?;
    Ok(Candidate {
        memory_id,
        input_version: (updated_at.unix_timestamp_nanos() / 1_000) as i64,
        fingerprint: row_fingerprint(
            &content,
            &authority_class,
            confidence,
            &status,
            superseded_by,
        ),
        has_active_binding,
    })
}

/// §11.7: the caller's §31 job lease protects this run before selection opens its snapshot.
pub async fn create_run(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    reasoning_domain_id: Uuid,
    workspace_id: Option<Uuid>,
) -> Result<Uuid, ConsolidateRepoError> {
    // §6.1: `SET LOCAL` must expire with the transaction to keep pooled connections tenant-safe.
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await?;
    set_tenant_local(&mut txn, tenant_id).await?;
    // 列级授权把运行起点固定在 INSERT，禁止本角色事后 UPDATE started_at（§6.2.2）
    // Migration 0011 allows `started_at` at INSERT but omits it from the role's column-level UPDATE grant.
    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO private.memory_consolidation_runs \
           (tenant_id, reasoning_domain_id, workspace_id, status, started_at) \
         VALUES ($1, $2, $3, 'PENDING', now()) \
         RETURNING run_id",
    )
    .bind(tenant_id)
    .bind(reasoning_domain_id)
    .bind(workspace_id)
    .fetch_one(&mut *txn)
    .await?;
    txn.commit().await?;
    Ok(run_id)
}

// §11.8 / §25.4: share the projection and filter predicate so only active MANDATORY/PINNED bindings freeze inputs.
pub(crate) const ACTIVE_NO_AUTO_MUTATE_BINDING: &str = "SELECT 1 FROM private.context_bindings cb \
     WHERE cb.memory_id = m.memory_id \
       AND cb.revoked_at IS NULL \
       AND cb.mode IN ('MANDATORY','PINNED')";

/// §11.8: use the run's reasoning domain, which is recorded on linked Evidence rather than the Memory row.
pub async fn select_and_materialize_inputs(
    pool: &ConsolidationDbPool,
    run_id: Uuid,
    tenant_id: Uuid,
    reasoning_domain_id: Uuid,
    workspace_id: Option<Uuid>,
    max_inputs: i64,
) -> Result<Vec<MaterializedInput>, ConsolidateRepoError> {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await?;
    // §11.7: set READ WRITE before the snapshot so the materialization INSERT cannot fail with SQLSTATE 25006.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ WRITE")
        .execute(&mut *txn)
        .await?;
    set_tenant_local(&mut txn, tenant_id).await?;

    let selecting = sqlx::query(
        "UPDATE private.memory_consolidation_runs SET status = 'SELECTING' \
         WHERE run_id = $1 AND status = 'PENDING'",
    )
    .bind(run_id)
    .execute(&mut *txn)
    .await?;
    if selecting.rows_affected() == 0 {
        return Err(ConsolidateRepoError::LostRace {
            run_id,
            expected_status: "PENDING",
        });
    }

    // ORDER BY memory_id DESC 为 G11-1/G80-29 注错锚点所需稳定序（§11.9）
    // §11.7: descending UUIDv7 IDs give the snapshot test a stable newest-first order under concurrent inserts.
    // §11.8: filter before LIMIT so out-of-domain and bound rows do not consume the input budget.
    // §11.6 / §11.9: keep inputs within the rollup's visibility so tenant publication cannot expose workspace or user content.

    let rows = sqlx::query(&format!(
        "SELECT m.memory_id, m.updated_at, m.content, m.authority_class, m.confidence, \
                m.status, m.superseded_by, \
                EXISTS ( {ACTIVE_NO_AUTO_MUTATE_BINDING} ) AS has_binding, \
                ( SELECT me.evidence_id FROM private.memory_evidence me \
                  JOIN private.evidence_objects eo ON eo.evidence_id = me.evidence_id \
                  WHERE me.memory_id = m.memory_id AND eo.reasoning_domain_id = $2 \
                  ORDER BY (me.role = 'PRIMARY') DESC, me.ordinal, me.evidence_id \
                  LIMIT 1 ) AS evidence_id \
         FROM private.memory_records m \
         WHERE m.tenant_id = $1 \
           AND m.status = 'active' \
           AND m.visibility_class <> 'USER_PRIVATE' \
           AND CASE WHEN $3::uuid IS NULL THEN m.visibility_class = 'TENANT_SHARED' ELSE m.visibility_workspace_id = $3 END \
           AND EXISTS ( \
             SELECT 1 FROM private.memory_evidence me \
             JOIN private.evidence_objects eo ON eo.evidence_id = me.evidence_id \
             WHERE me.memory_id = m.memory_id AND eo.reasoning_domain_id = $2 \
           ) \
           AND NOT EXISTS ( {ACTIVE_NO_AUTO_MUTATE_BINDING} ) \
         ORDER BY m.memory_id DESC \
         LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(reasoning_domain_id)
    .bind(workspace_id)
    .bind(max_inputs)
    .fetch_all(&mut *txn)
    .await?;

    let mut accepted = Vec::with_capacity(rows.len());
    let mut ordinal: i32 = 0;
    for row in &rows {
        let candidate = row_to_candidate(row)?;
        let evidence_id: Uuid = row.try_get("evidence_id")?;
        let classified = classify(MemoryId(candidate.memory_id), candidate.has_active_binding);
        let ClassifiedMemoryId::Unbound(unbound) = classified else {
            continue; // §11.8: Bound (Pinned/Mandatory-equivalent) never becomes an input.
        };
        sqlx::query(
            "INSERT INTO private.memory_consolidation_inputs \
               (run_id, memory_id, input_version, source_hash, ordinal) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(run_id)
        .bind(candidate.memory_id)
        .bind(candidate.input_version)
        .bind(&candidate.fingerprint)
        .bind(ordinal)
        .execute(&mut *txn)
        .await?;
        accepted.push(MaterializedInput {
            memory_id: AutoMutableMemoryId::from(unbound),
            input_version: candidate.input_version,
            source_hash: candidate.fingerprint,
            ordinal,
            evidence_id: EvidenceId(evidence_id),
        });
        ordinal += 1;
    }

    // §11.7: take `xmin` inside the selection snapshot; PostgreSQL `xid8` reaches the `bigint` column via text.
    let snapshot_seq: i64 =
        sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint")
            .fetch_one(&mut *txn)
            .await?;

    // §11.7: empty selection remains RUNNING so only publication records SUCCEEDED_NO_OUTPUT.
    let running = sqlx::query(
        "UPDATE private.memory_consolidation_runs \
         SET status = 'RUNNING', input_snapshot_seq = $2 \
         WHERE run_id = $1 AND status = 'SELECTING'",
    )
    .bind(run_id)
    .bind(snapshot_seq)
    .execute(&mut *txn)
    .await?;
    if running.rows_affected() == 0 {
        return Err(ConsolidateRepoError::LostRace {
            run_id,
            expected_status: "SELECTING",
        });
    }

    txn.commit().await?;
    Ok(accepted)
}

/// §11.7: recheck every input in one snapshot so concurrent corrections cannot split the staleness verdict.
/// ADR-0092 D-C: a concurrent tombstone can invalidate the snapshot with 40001, which becomes STALE_INPUT after rollback.
#[allow(clippy::too_many_arguments)]
async fn resolve_current_authority_or_stale(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    recorded_inputs: &[sqlx::postgres::PgRow],
) -> Result<Option<std::collections::HashMap<Uuid, AuthorityClass>>, ConsolidateRepoError> {
    let mut current_authority = std::collections::HashMap::with_capacity(recorded_inputs.len());

    for recorded in recorded_inputs {
        let memory_id: Uuid = recorded.try_get("memory_id")?;
        let recorded_version: i64 = recorded.try_get("input_version")?;
        let recorded_hash: Vec<u8> = recorded.try_get("source_hash")?;

        let current = sqlx::query(
            "SELECT updated_at, content, authority_class, confidence, status, superseded_by \
             FROM private.memory_records AS m WHERE memory_id = $1 \
             AND private.lock_publish_source(m.tenant_id, NULL, m.memory_id)",
        )
        .bind(memory_id)
        .fetch_optional(&mut **txn)
        .await?;

        let is_stale = match &current {
            None => true, // Should not happen (memory_records rows are never deleted, only
            // superseded/revoked in place), but "vanished" is stale by definition either way.
            Some(row) => {
                let updated_at: OffsetDateTime = row.try_get("updated_at")?;
                let content: serde_json::Value = row.try_get("content")?;
                let authority_class: String = row.try_get("authority_class")?;
                let confidence: f32 = row.try_get("confidence")?;
                let status: String = row.try_get("status")?;
                let superseded_by: Option<Uuid> = row.try_get("superseded_by")?;
                let current_version = (updated_at.unix_timestamp_nanos() / 1_000) as i64;
                let current_hash = row_fingerprint(
                    &content,
                    &authority_class,
                    confidence,
                    &status,
                    superseded_by,
                );
                if let Some(class) = authority_class_from_db_str(&authority_class) {
                    current_authority.insert(memory_id, class);
                }
                current_version != recorded_version || current_hash != recorded_hash
            }
        };

        if is_stale {
            return Ok(None);
        }
    }

    Ok(Some(current_authority))
}

fn resolve_source_authorities(
    sources: &[(AutoMutableMemoryId, EvidenceId)],
    current_authority: &std::collections::HashMap<Uuid, AuthorityClass>,
) -> Result<Vec<SourceAuthority>, ConsolidateRepoError> {
    let mut source_authorities = Vec::with_capacity(sources.len());
    for (memory_id, evidence_id) in sources {
        let raw_memory_id = memory_id.into_inner().0;
        let Some(class) = current_authority.get(&raw_memory_id).copied() else {
            return Err(ConsolidateRepoError::UnknownSource(raw_memory_id));
        };
        source_authorities.push(SourceAuthority {
            memory_id: memory_id.into_inner(),
            evidence_id: *evidence_id,
            class,
        });
    }
    Ok(source_authorities)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
/// ADR-0036: settle the lease in the publish transaction so a reclaimed job cannot publish a duplicate.
pub async fn publish_rollup(
    pool: &ConsolidationDbPool,
    run_id: Uuid,
    tenant_id: Uuid,
    workspace_id: Option<Uuid>,
    content: serde_json::Value,
    rollup_class: AuthorityClass,
    manifest_hash: Option<&[u8]>,
    sources: &[(AutoMutableMemoryId, EvidenceId)],
    fence: Option<&DerivedLease<'_>>,
) -> Result<PublishOutcome, ConsolidateRepoError> {
    let result = async {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ WRITE")
        .execute(&mut *txn)
        .await?;
    set_tenant_local(&mut txn, tenant_id).await?;

    let recorded_inputs = sqlx::query(
        "SELECT memory_id, input_version, source_hash FROM private.memory_consolidation_inputs AS i WHERE run_id = $1 ORDER BY (SELECT me.evidence_id FROM private.memory_evidence me WHERE me.memory_id = i.memory_id ORDER BY me.evidence_id LIMIT 1), memory_id",
    )
    .bind(run_id)
    .fetch_all(&mut *txn)
    .await?;

    let Some(current_authority) =
        resolve_current_authority_or_stale(&mut txn, &recorded_inputs).await?
    else {
        txn.rollback().await?;
        return Ok(PublishOutcome::StaleInput);
    };

    if sources.is_empty() {
        sqlx::query(
            "UPDATE private.memory_consolidation_runs \
             SET status = 'SUCCEEDED_NO_OUTPUT', manifest_hash = $2, finished_at = now() \
             WHERE run_id = $1",
        )
        .bind(run_id)
        .bind(manifest_hash)
        .execute(&mut *txn)
        .await?;
        if let Some(lease) = fence
            && !pool.settle_in_txn(&mut txn, lease).await.map_err(ConsolidateRepoError::Jobs)?
        {
            txn.rollback().await?;
            return Ok(PublishOutcome::LostLease);
        }
        txn.commit().await?;
        return Ok(PublishOutcome::NoOutput);
    }

    let source_authorities = resolve_source_authorities(sources, &current_authority)?;
    validate_rollup_before_publish(rollup_class, &source_authorities)
        .map_err(ConsolidateRepoError::AuthorityCeiling)?;

    let output_digest = {
        let mut hasher = Sha256::new();
        hasher.update(content.to_string().as_bytes());
        hasher.finalize().to_vec()
    };

    let (visibility_class, visibility_workspace_id): (&str, Option<Uuid>) = match workspace_id {
        Some(w) => ("WORKSPACE_SHARED", Some(w)),
        None => ("TENANT_SHARED", None),
    };

    let rollup_id: Uuid = sqlx::query_scalar(
        "INSERT INTO private.memory_rollups \
           (tenant_id, run_id, content, authority_class, visibility_class, visibility_workspace_id) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING rollup_id",
    )
    .bind(tenant_id)
    .bind(run_id)
    .bind(&content)
    .bind(authority_class_to_db_str(rollup_class))
    .bind(visibility_class)
    .bind(visibility_workspace_id)
    .fetch_one(&mut *txn)
    .await?;

    for source in &source_authorities {
        sqlx::query(
            "INSERT INTO private.memory_rollup_sources (rollup_id, memory_id, evidence_id) VALUES ($1, $2, $3)",
        )
        .bind(rollup_id)
        .bind(source.memory_id.0)
        .bind(source.evidence_id.0)
        .execute(&mut *txn)
        .await?;
    }
    // ADR-0028 / §6.1.3: populate the closure before linking subjects because the inheritance hook reads those rows.
    crate::subject_repo::link_rollup_in_txn(&mut txn, tenant_id, rollup_id).await?;

    // §15.1: re-signal the first source's PRIMARY evidence because the projection resolver reads Memory records.
    let evidence_id_for_ticket = source_authorities[0].evidence_id.0;
    let scope = match workspace_id {
        Some(w) => ("workspace".to_owned(), w),
        None => ("tenant".to_owned(), tenant_id),
    };
    let family = TicketFamily::PrivateMemory;
    let run_key = StreamKey::new(
        TenantId(tenant_id),
        scope.0,
        scope.1,
        family.domain(),
        family.projection_kind(),
        family.projection_version(),
    );
    // ADR-0057 D-M: reproject on the original home stream so its eventual retirement reaches the point.
    let key =
        crate::memory_governance_repo::home_stream(&mut txn, &run_key, evidence_id_for_ticket)
            .await
            .map_err(ConsolidateRepoError::HomeStream)?;
    stream_repo::issue_ticket_in_txn(
        &mut txn,
        &key,
        evidence_id_for_ticket,
        remember::MEMORY_PUBLISHED,
        None,
    )
    .await?;

    sqlx::query(
        "UPDATE private.memory_consolidation_runs \
         SET status = 'SUCCEEDED', output_digest = $2, manifest_hash = $3, finished_at = now() \
         WHERE run_id = $1",
    )
    .bind(run_id)
    .bind(&output_digest)
    .bind(manifest_hash)
    .execute(&mut *txn)
    .await?;

    if let Some(lease) = fence
        && !pool.settle_in_txn(&mut txn, lease).await.map_err(ConsolidateRepoError::Jobs)?
    {
        txn.rollback().await?;
        return Ok(PublishOutcome::LostLease);
    }

    txn.commit().await?;
    Ok(PublishOutcome::Published { rollup_id })
    }.await;
    retry_stale_input(pool, tenant_id, run_id, manifest_hash, result).await
}
/// §37 / ADR-0092 D-C: normalize serialization at transaction boundaries, after rollback.
pub async fn retry_stale_input(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    run_id: Uuid,
    manifest_hash: Option<&[u8]>,
    result: Result<PublishOutcome, ConsolidateRepoError>,
) -> Result<PublishOutcome, ConsolidateRepoError> {
    match result {
        Ok(PublishOutcome::StaleInput) => {}
        Err(
            ConsolidateRepoError::Db(sqlx::Error::Database(ref e))
            | ConsolidateRepoError::Jobs(sqlx::Error::Database(ref e)),
        ) if stale_publish_sqlstate(e.code().as_deref()) => {}
        other => return other,
    }
    // dep: PostgreSQL(any) — §37 persist retry outcome outside the aborted snapshot
    let mut txn = pool.pool().begin().await?;
    set_tenant_local(&mut txn, tenant_id).await?;
    sqlx::query("UPDATE private.memory_consolidation_runs SET status='STALE_INPUT', manifest_hash=$2, finished_at=now() WHERE run_id=$1")
        .bind(run_id).bind(manifest_hash).execute(&mut *txn).await?;
    txn.commit().await?;
    Ok(PublishOutcome::StaleInput)
}

fn stale_publish_sqlstate(code: Option<&str>) -> bool {
    matches!(code, Some("40001" | "40P01"))
}

pub fn build_rollup(
    inputs: &[MaterializedInput],
    result: &PrivateReasoningResult,
) -> Result<RollupParts, PrivateReasoningError> {
    let allowed: Vec<(AutoMutableMemoryId, EvidenceId)> = inputs
        .iter()
        .map(|input| (input.memory_id, input.evidence_id))
        .collect();
    let (content, class, sources) =
        crate::consolidation_reasoner::parse_rollup_output(&result.output_bytes, &allowed)
            .map_err(|code| {
                PrivateReasoningError::new(format!("ROLLUP_OUTPUT_REJECTED:{code:?}"))
            })?;
    Ok((serde_json::json!({ "content": content }), class, sources))
}

#[async_trait::async_trait]
impl ConsolidationStore for ConsolidationDbPool {
    type Error = ConsolidateRepoError;
    type Lease<'a> = DerivedLease<'a>;

    async fn create_run(
        &self,
        tenant_id: Uuid,
        domain_id: Uuid,
        workspace_id: Option<Uuid>,
    ) -> Result<Uuid, Self::Error> {
        create_run(self, tenant_id, domain_id, workspace_id).await
    }

    async fn select_inputs(
        &self,
        run_id: Uuid,
        tenant_id: Uuid,
        domain_id: Uuid,
        workspace_id: Option<Uuid>,
        max_inputs: i64,
    ) -> Result<Vec<MaterializedInput>, Self::Error> {
        select_and_materialize_inputs(self, run_id, tenant_id, domain_id, workspace_id, max_inputs)
            .await
    }

    async fn latest_manifest_matches(
        &self,
        tenant_id: Uuid,
        domain_id: Uuid,
        workspace_id: Option<Uuid>,
        manifest_hash: ContentSha256,
    ) -> Result<bool, Self::Error> {
        // dep: PostgreSQL(any) — opens a PostgreSQL transaction
        let mut txn = self.pool().begin().await?;
        set_tenant_local(&mut txn, tenant_id).await?;
        let matches: Option<bool> = sqlx::query_scalar(
            "SELECT COALESCE(manifest_hash = $4, false) \
             FROM private.memory_consolidation_runs \
             WHERE tenant_id = $1 AND reasoning_domain_id = $2 \
               AND workspace_id IS NOT DISTINCT FROM $3 AND status = 'SUCCEEDED' \
             ORDER BY finished_at DESC NULLS LAST, run_id DESC LIMIT 1",
        )
        .bind(tenant_id)
        .bind(domain_id)
        .bind(workspace_id)
        .bind(manifest_hash.0.as_slice())
        .fetch_optional(&mut *txn)
        .await?;
        txn.commit().await?;
        Ok(matches.unwrap_or(false))
    }

    async fn recover_input_error(
        &self,
        tenant_id: Uuid,
        run_id: Uuid,
        error: Self::Error,
    ) -> Result<PublishOutcome, Self::Error> {
        retry_stale_input(self, tenant_id, run_id, None, Err(error)).await
    }

    async fn publish_rollup(
        &self,
        run_id: Uuid,
        tenant_id: Uuid,
        workspace_id: Option<Uuid>,
        content: serde_json::Value,
        rollup_class: AuthorityClass,
        manifest_hash: Option<&[u8]>,
        sources: &[(AutoMutableMemoryId, EvidenceId)],
        fence: Option<&Self::Lease<'_>>,
    ) -> Result<PublishOutcome, Self::Error> {
        publish_rollup(
            self,
            run_id,
            tenant_id,
            workspace_id,
            content,
            rollup_class,
            manifest_hash,
            sources,
            fence,
        )
        .await
    }

    async fn resolve_binding(
        &self,
        tenant_id: Uuid,
        domain_id: Uuid,
    ) -> Result<ConsolidationDispatchRoute, RunOnceError<Self::Error>> {
        resolve_consolidate_binding(self, tenant_id, domain_id).await
    }

    fn error_class(error: &Self::Error) -> ErrorCode {
        match error {
            ConsolidateRepoError::HomeStream(code) => *code,
            ConsolidateRepoError::Db(_) | ConsolidateRepoError::Jobs(_) => {
                ErrorCode::DependencyUnavailable
            }
            _ => ErrorCode::InvalidInput,
        }
    }
}

impl RollupWire for ConsolidationDbPool {
    fn manifest_hash(&self, inputs: &[MaterializedInput]) -> ContentSha256 {
        crate::consolidation_reasoner::compute_input_manifest_hash(inputs)
    }

    fn decode_rollup(
        &self,
        inputs: &[MaterializedInput],
        result: &PrivateReasoningResult,
    ) -> Result<RollupParts, PrivateReasoningError> {
        build_rollup(inputs, result)
    }
}

#[cfg(test)]
#[test]
fn publish_transaction_sqlstates_are_exact() {
    assert_eq!(
        [Some("40001"), Some("40P01"), Some("23505"), None].map(stale_publish_sqlstate),
        [true, true, false, false]
    );
}

#[cfg(test)]
mod binding_predicate_tests {
    //! §11.8 × §25.4：`ACTIVE_NO_AUTO_MUTATE_BINDING` 的真值表。

    use super::ACTIVE_NO_AUTO_MUTATE_BINDING;
    use humaux_testkit::{ExternalDep, skip_or_fail};
    use postgres::{Client, NoTls};
    use sqlx::types::Uuid;

    /// §8.6: seed the Memory and its Evidence link together because the deferred constraint checks at COMMIT.
    fn seed(admin: &mut Client) -> (Uuid, Uuid) {
        let tenant_id: Uuid = admin
            .query_one(
                "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
                &[&"binding_predicate_tests throwaway tenant"],
            )
            .expect("insert tenant")
            .get(0);
        let reasoning_domain_id: Uuid = admin
            .query_one(
                "INSERT INTO control.private_reasoning_domains (tenant_id, name) \
                 VALUES ($1, 'binding_predicate_tests domain') RETURNING reasoning_domain_id",
                &[&tenant_id],
            )
            .expect("insert reasoning domain")
            .get(0);
        let evidence_id: Uuid = admin
            .query_one(
                "INSERT INTO private.evidence_objects \
                   (tenant_id, evidence_kind, payload_sha256, data_class, origin_class, \
                    visibility_class, reasoning_domain_id) \
                 VALUES ($1, 'EVENT', $2, 'INTERNAL', 'DirectUserInput', 'TENANT_SHARED', $3) \
                 RETURNING evidence_id",
                &[&tenant_id, &vec![0u8; 32], &reasoning_domain_id],
            )
            .expect("insert evidence")
            .get(0);
        admin
            .execute(
                "INSERT INTO private.events (event_id, event_kind, payload) \
                 VALUES ($1, 'USER_MESSAGE', '{}'::jsonb)",
                &[&evidence_id],
            )
            .expect("insert event");

        let confidence: f32 = 0.9;
        let mut txn = admin.transaction().expect("begin seed txn");
        let memory_id: Uuid = txn
            .query_one(
                "INSERT INTO private.memory_records \
                   (tenant_id, memory_type, content, visibility_class, \
                    authority_class, confidence, status, asserted_at) \
                 VALUES ($1, 'NOTE', $2, 'TENANT_SHARED', 'PrivateKnowledge', $3, 'active', now()) \
                 RETURNING memory_id",
                &[
                    &tenant_id,
                    &serde_json::json!({"fixture": "binding_predicate_tests"}),
                    &confidence,
                ],
            )
            .expect("insert memory")
            .get(0);
        txn.execute(
            "INSERT INTO private.memory_evidence (memory_id, evidence_id, role) \
             VALUES ($1, $2, 'PRIMARY')",
            &[&memory_id, &evidence_id],
        )
        .expect("link memory to evidence (§8.6)");
        txn.commit().expect("commit seed txn");

        (tenant_id, memory_id)
    }

    fn predicate_holds(admin: &mut Client, memory_id: &Uuid) -> bool {
        admin
            .query_one(
                &format!(
                    "SELECT EXISTS ( {ACTIVE_NO_AUTO_MUTATE_BINDING} ) \
                     FROM private.memory_records m WHERE m.memory_id = $1"
                ),
                &[memory_id],
            )
            .expect("run the real §11.8 predicate")
            .get(0)
    }

    #[test]
    fn only_active_mandatory_or_pinned_bindings_freeze_a_memory() {
        let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
            skip_or_fail(
                "only_active_mandatory_or_pinned_bindings_freeze_a_memory",
                "missing object: Postgres DSN (HUMAUX_TEST_PG_DSN not set)",
                ExternalDep::Postgres,
            );
            return;
        };
        // dep: PostgreSQL(any) — connects to PostgreSQL
        let Ok(mut admin) = Client::connect(&dsn, NoTls) else {
            skip_or_fail(
                "only_active_mandatory_or_pinned_bindings_freeze_a_memory",
                "missing object: live Postgres",
                ExternalDep::Postgres,
            );
            return;
        };
        let migrated: bool = admin
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema='private' AND table_name='context_bindings'
                     AND column_name='mode')",
                &[],
            )
            .expect("probe 0102")
            .get(0);
        if !migrated {
            skip_or_fail(
                "only_active_mandatory_or_pinned_bindings_freeze_a_memory",
                "missing object: private.context_bindings.mode — run `cargo xtask migrate` \
                 (migrations/0102_context_bindings_mode_scope.sql)",
                ExternalDep::Postgres,
            );
            return;
        }

        let (tenant_id, memory_id) = seed(&mut admin);

        assert!(
            !predicate_holds(&mut admin, &memory_id),
            "没有任何 binding 的 memory 不该被判为冻结"
        );

        // §11.8: isolate each binding mode so one frozen row cannot mask a false negative in another mode.
        for (mode, revoked, expect_frozen, why) in [
            ("MANDATORY", false, true, "MANDATORY 未撤销 ⇒ 冻结（§11.8）"),
            ("PINNED", false, true, "PINNED 未撤销 ⇒ 冻结（§11.8）"),
            (
                "SUPPLEMENTAL",
                false,
                false,
                "SUPPLEMENTAL 是普通补充位，**不**构成冻结——判据写成「存在即冻结」时这条会红",
            ),
            (
                "MANDATORY",
                true,
                false,
                "已撤销的 binding 不再冻结——判据漏掉 revoked_at IS NULL 时这条会红",
            ),
        ] {
            admin
                .execute(
                    "DELETE FROM private.context_bindings WHERE memory_id = $1",
                    &[&memory_id],
                )
                .expect("clear bindings between cases");
            admin
                .execute(
                    "INSERT INTO private.context_bindings
                       (tenant_id, memory_id, mode, created_by, revoked_at)
                     VALUES ($1, $2, $3, $1, CASE WHEN $4 THEN now() ELSE NULL END)",
                    &[&tenant_id, &memory_id, &mode, &revoked],
                )
                .expect("insert binding case");
            assert_eq!(
                predicate_holds(&mut admin, &memory_id),
                expect_frozen,
                "{why}（mode={mode} revoked={revoked}）"
            );
        }

        // Migration 0164 enqueues a job from the PRIMARY link, so remove it with the seeded rows.
        if let Err(error) = admin.batch_execute(&format!(
            "DELETE FROM ops.jobs WHERE tenant_id = '{tenant_id}'; \
             DELETE FROM private.context_bindings WHERE memory_id = '{memory_id}'; \
             DELETE FROM private.memory_evidence WHERE memory_id = '{memory_id}'; \
             DELETE FROM private.memory_records WHERE memory_id = '{memory_id}'; \
             DELETE FROM private.events WHERE event_id IN \
               (SELECT evidence_id FROM private.evidence_objects WHERE tenant_id = '{tenant_id}'); \
             DELETE FROM private.evidence_objects WHERE tenant_id = '{tenant_id}'; \
             DELETE FROM control.private_reasoning_domains WHERE tenant_id = '{tenant_id}';"
        )) {
            eprintln!("binding_predicate_tests cleanup failed for tenant {tenant_id}: {error}");
        }
        let _ = admin.execute(
            "DELETE FROM control.tenants WHERE tenant_id = $1",
            &[&tenant_id],
        );
    }
}
