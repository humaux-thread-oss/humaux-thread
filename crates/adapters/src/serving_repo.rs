//! `adapters::serving_repo` — §16.2 换代期读路由 SQL + §16.3 无裁量切换事务(T5.2/T5.3).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, humaux-projection, humaux-retrieval, sqlx]; services=[PostgreSQL(any) r=[projection.processing_gaps] w=[projection.stream_checkpoints], PostgreSQL(role_gateway) x=[projection.sparse_coverage_identity], PostgreSQL(role_maintenance)]; env=[]; modules=[adapters::context_repo, adapters::postgres, adapters::stream_repo, application::projection_maintenance, application::recall_read, domain::error, domain::identity, projection::serving, projection::stream, retrieval::completeness]
//! Called-by: [adapters::retrieve, tests]
//! Invariants: [only fetches the numbers and performs the atomic serving switch UPDATE; the switch decision is
//!   humaux_projection::serving's pure arithmetic; cross-tenant or unauthenticated calls are typed errors;
//!   family_read_state reads initialised/serving (and, with `UnservedLedger::Read` on an unserved key, the real
//!   ledger) in one RR READ ONLY snapshot; `UnservedLedger::Skip` never touches `stream_log` or
//!   `stream_point_ledger` (ADR-0110 D-A)]
//! Spec: Baseline §23.1; §69; §17; §55; §16.3; §16.2; §57.1; ADR-0006; ADR-0053; ADR-0110 D-A

use humaux_domain::identity::AuthorizationScope;
use humaux_projection::serving::{
    ActivationEvidence, ContinuationVerdict, StreamFamily, SwitchCriteria, SwitchRejection,
    evaluate_switch,
};
use humaux_projection::stream::StreamKey;
use humaux_retrieval::completeness::LedgerClosure;
use sqlx::Row;
use sqlx::types::Uuid;

use crate::context_repo;
use crate::postgres::{MaintenanceDbPool, RuntimeDbPool};
use crate::stream_repo;
use humaux_application::recall_read::StreamPipelineCounts;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// Adapter-local serving failure (§52).
#[derive(Debug)]
pub enum ServingRepoError {
    Db(sqlx::Error),
    CrossTenant,
    MissingAuthenticatedUser,
    Pipeline(humaux_domain::error::ErrorCode),
}

impl From<sqlx::Error> for ServingRepoError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl std::fmt::Display for ServingRepoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "serving_repo DB error: {e}"),
            Self::CrossTenant => write!(f, "serving family is outside the authenticated tenant"),
            Self::MissingAuthenticatedUser => {
                write!(f, "serving read requires an authenticated user")
            }
            Self::Pipeline(code) => write!(f, "pipeline count read failed: {code:?}"),
        }
    }
}

impl std::error::Error for ServingRepoError {}

pub use humaux_application::projection_maintenance::SwitchOutcome;

async fn set_tenant_local(txn: &mut Txn<'_>, tenant_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(&format!("SET LOCAL humaux.tenant_id = '{tenant_id}'"))
        .execute(&mut **txn)
        .await?;
    Ok(())
}

async fn set_authorization_local(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
) -> Result<(), ServingRepoError> {
    let Some(user_id) = authorization.user_id() else {
        return Err(ServingRepoError::MissingAuthenticatedUser);
    };
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(authorization.tenant_id().0.to_string())
    .bind(user_id.0.to_string())
    .execute(&mut **txn)
    .await?;
    Ok(())
}

const FAMILY_WHERE: &str =
    "tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 AND domain = $4 AND projection_kind = $5";

type PgQuery<'q> = sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>;

fn bind_family<'q>(query: PgQuery<'q>, family: &'q StreamFamily) -> PgQuery<'q> {
    query
        .bind(family.tenant_id.0)
        .bind(&family.scope_kind)
        .bind(family.scope_id)
        .bind(&family.domain)
        .bind(&family.projection_kind)
}

// 供 recall_with_overlay；typed pool 是闭集，禁止隐式转换（§6.2.3）
/// The family's active version or `None` before activation; recall routes through this lookup (§16.2, G80-4).
pub async fn serving_version(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    family: &StreamFamily,
) -> Result<Option<String>, ServingRepoError> {
    // dep: PostgreSQL(role_gateway) — transaction entry for `serving_version`
    let mut txn = pool.pool().begin().await?;
    set_authorization_local(&mut txn, authorization).await?;
    let version = serving_version_in_txn(&mut txn, authorization, family).await?;
    txn.commit().await?;
    Ok(version)
}

pub(crate) async fn serving_version_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    family: &StreamFamily,
) -> Result<Option<String>, ServingRepoError> {
    if authorization.tenant_id() != family.tenant_id {
        return Err(ServingRepoError::CrossTenant);
    }
    if authorization.user_id().is_none() {
        return Err(ServingRepoError::MissingAuthenticatedUser);
    }
    bind_family(
        sqlx::query(&format!(
            "SELECT projection_version FROM projection.stream_checkpoints \
             WHERE {FAMILY_WHERE} AND serving"
        )),
        family,
    )
    .fetch_optional(&mut **txn)
    .await?
    .map(|row| row.try_get::<String, _>("projection_version"))
    .transpose()
    .map_err(ServingRepoError::Db)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseCoverageIdentity(Vec<u8>);

/// ADR-0140 1u requires the caller's authorized serving/hydrate snapshot.
pub async fn sparse_coverage_identity_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    key: &StreamKey,
    collection: &str,
    shard_key: Option<&str>,
    embedding_version: &str,
) -> Result<Option<SparseCoverageIdentity>, ServingRepoError> {
    if authorization.tenant_id() != key.tenant_id
        || authorization.user_id().is_none()
        || key.scope_kind != "workspace"
        || !authorization
            .allowed_workspace_ids()
            .iter()
            .any(|workspace| workspace.0 == key.scope_id)
    {
        return Ok(None);
    }
    sqlx::query("SELECT set_config('humaux.workspace_id', $1, true)")
        .bind(key.scope_id.to_string())
        .execute(&mut **txn)
        .await?;

    let identity: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT projection.sparse_coverage_identity($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(key.tenant_id.0)
    .bind(&key.scope_kind)
    .bind(key.scope_id)
    .bind(&key.domain)
    .bind(&key.projection_kind)
    .bind(&key.projection_version)
    .bind(collection)
    .bind(shard_key)
    .bind(embedding_version)
    .fetch_one(&mut **txn)
    .await?;
    Ok(identity.map(SparseCoverageIdentity))
}

#[derive(Debug, Clone)]
pub struct FamilyReadState {
    /// A missing checkpoint keeps the route unavailable, even though the ledger can read as zero (ADR-0053 D-E, §15.4).
    pub initialized: bool,
    pub serving: Option<String>,
    /// Real ledger and pipeline counts for an initialized, unserved key when requested (ADR-0110 D-A).
    pub unserved: Option<(LedgerClosure, StreamPipelineCounts)>,
}

pub use humaux_application::recall_read::UnservedLedger;

/// Reads initialization, serving and any requested ledger counts from one snapshot (ADR-0053 D-E, ADR-0110 D-A).
pub async fn family_read_state(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    key: &StreamKey,
    unserved_ledger: UnservedLedger,
) -> Result<FamilyReadState, ServingRepoError> {
    let family = StreamFamily::new(
        key.tenant_id,
        key.scope_kind.clone(),
        key.scope_id,
        key.domain.clone(),
        key.projection_kind.clone(),
    );
    if authorization.tenant_id() != family.tenant_id {
        return Err(ServingRepoError::CrossTenant);
    }
    // dep: PostgreSQL(role_gateway) — transaction entry for `family_read_state`
    let mut txn = pool.pool().begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *txn)
        .await?;
    set_authorization_local(&mut txn, authorization).await?;
    let initialized: bool = bind_family(
        sqlx::query(&format!(
            "SELECT EXISTS (SELECT 1 FROM projection.stream_checkpoints \
             WHERE {FAMILY_WHERE} AND projection_version = $6) AS initialized"
        )),
        &family,
    )
    .bind(&key.projection_version)
    .fetch_one(&mut *txn)
    .await?
    .try_get("initialized")?;
    let serving = serving_version_in_txn(&mut txn, authorization, &family).await?;
    let unserved = if unserved_ledger == UnservedLedger::Read && initialized && serving.is_none() {
        let ledger = stream_repo::close_ledger_in_txn(&mut txn, key, authorization).await?;
        let pipeline = context_repo::stream_pipeline_counts_in_txn(&mut txn, key)
            .await
            .map_err(ServingRepoError::Pipeline)?;
        Some((ledger, pipeline))
    } else {
        None
    };
    txn.commit().await?;
    Ok(FamilyReadState {
        initialized,
        serving,
        unserved,
    })
}

// scope_kind/domain/projection_kind 只取闭集标识，保持锁键字段边界（§78.1 / §78.2）
/// Delimit validated identity components so distinct family tuples cannot alias before hashing (§78.2).
fn family_lock_key(family: &StreamFamily) -> String {
    format!(
        "serving_repo:{}|{}|{}|{}|{}",
        family.tenant_id.0,
        family.scope_kind,
        family.scope_id,
        family.domain,
        family.projection_kind
    )
}

/// ADR-0140 / §16.3: returns how many issued tickets remain ahead of `projection_highwater` on
/// `version`, or `0` if the checkpoint row is absent or caught up.
async fn shadow_watermark_lag_in_txn(
    txn: &mut Txn<'_>,
    family: &StreamFamily,
    version: &str,
) -> Result<u64, sqlx::Error> {
    let watermarks: Option<(i64, i64)> = bind_family(
        sqlx::query(&format!(
            "SELECT issued_highwater, projection_highwater FROM projection.stream_checkpoints \
             WHERE {FAMILY_WHERE} AND projection_version = $6"
        )),
        family,
    )
    .bind(version)
    .fetch_optional(&mut **txn)
    .await?
    .map(|row| -> Result<(i64, i64), sqlx::Error> {
        Ok((
            row.try_get::<i64, _>("issued_highwater")?,
            row.try_get::<i64, _>("projection_highwater")?,
        ))
    })
    .transpose()?;
    Ok(watermarks
        .and_then(|(issued, projected)| (projected < issued).then(|| (issued - projected) as u64))
        .unwrap_or(0))
}

/// Switches serving versions atomically after the §16.3 criteria pass, under the maintenance-only grant (§6.2.2).
pub async fn switch_projection_version(
    pool: &MaintenanceDbPool,
    family: &StreamFamily,
    new_version: &str,
    visible_shadow: Option<(String, u64)>,
    visible_serving: Option<(String, u64)>,
    continuation: ContinuationVerdict,
) -> Result<SwitchOutcome, ServingRepoError> {
    // dep: PostgreSQL(role_maintenance) — transaction entry for `switch_projection_version`
    let mut txn = pool.pool().begin().await?;
    set_tenant_local(&mut txn, family.tenant_id.0).await?;

    // Lock the family before reading its serving version so concurrent switches cannot invalidate the criteria (§16.3).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(family_lock_key(family))
        .execute(&mut *txn)
        .await?;

    let current_serving_version: Option<String> = bind_family(
        sqlx::query(&format!(
            "SELECT projection_version FROM projection.stream_checkpoints \
             WHERE {FAMILY_WHERE} AND serving"
        )),
        family,
    )
    .fetch_optional(&mut *txn)
    .await?
    .map(|row| row.try_get::<String, _>("projection_version"))
    .transpose()?;

    let shadow_key = family.with_version(new_version);
    let shadow_open_gaps: i64 = sqlx::query(
        "SELECT count(*) AS n FROM projection.processing_gaps \
         WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 AND domain = $4 \
           AND projection_kind = $5 AND projection_version = $6",
    )
    .bind(shadow_key.tenant_id.0)
    .bind(&shadow_key.scope_kind)
    .bind(shadow_key.scope_id)
    .bind(&shadow_key.domain)
    .bind(&shadow_key.projection_kind)
    .bind(&shadow_key.projection_version)
    .fetch_one(&mut *txn)
    .await?
    .try_get("n")?;

    let shadow_watermark_lag = shadow_watermark_lag_in_txn(&mut txn, family, new_version).await?;

    // Validate the count tags against the compared database versions before passing counts to the switch gate (§16.3).
    let mut rejections = Vec::new();
    let checked_shadow = match visible_shadow {
        Some((v, n)) if v == new_version => Some((v, n)),
        Some(_) => {
            rejections.push(SwitchRejection::VisibleVersionMismatch);
            None
        }
        None => None,
    };
    let checked_serving = match (visible_serving, &current_serving_version) {
        (Some((v, n)), Some(cv)) if &v == cv => Some((v, n)),
        (Some(_), _) => {
            rejections.push(SwitchRejection::VisibleVersionMismatch);
            None
        }
        (None, _) => None,
    };

    let criteria = SwitchCriteria {
        shadow: ActivationEvidence::VisibleThrough(checked_shadow),
        visible_serving: checked_serving,
        // ADR-0017: no serving row for this family ⇒ first activation of a projection version.
        first_activation: current_serving_version.is_none(),
        shadow_open_gaps: (shadow_open_gaps as u64).saturating_add(shadow_watermark_lag),
        continuation,
    };
    if let Err(mut criteria_rejections) = evaluate_switch(&criteria) {
        rejections.append(&mut criteria_rejections);
    }

    if !rejections.is_empty() {
        return Ok(SwitchOutcome::Rejected(rejections));
    }

    bind_family(
        sqlx::query(&format!(
            "UPDATE projection.stream_checkpoints SET serving = false \
             WHERE {FAMILY_WHERE} AND serving"
        )),
        family,
    )
    .execute(&mut *txn)
    .await?;

    let set_result = sqlx::query(
        "UPDATE projection.stream_checkpoints SET serving = true, shadow = false \
         WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 AND domain = $4 \
           AND projection_kind = $5 AND projection_version = $6",
    )
    .bind(family.tenant_id.0)
    .bind(&family.scope_kind)
    .bind(family.scope_id)
    .bind(&family.domain)
    .bind(&family.projection_kind)
    .bind(new_version)
    .execute(&mut *txn)
    .await?;

    // Leave the transaction uncommitted on a missing target so the old serving row survives (§16.3).
    if set_result.rows_affected() != 1 {
        return Ok(SwitchOutcome::TargetVersionMissing);
    }

    txn.commit().await?;
    Ok(SwitchOutcome::Switched)
}

#[async_trait::async_trait]
impl humaux_application::projection_maintenance::ProjectionServePort for MaintenanceDbPool {
    type Error = ServingRepoError;

    async fn retire_failed(&self, key: &StreamKey, error_class: &str) -> Result<Vec<i64>, String> {
        stream_repo::retire_failed(self, key, error_class)
            .await
            .map_err(|e| e.to_string())
    }

    async fn switch_projection_version(
        &self,
        family: &StreamFamily,
        new_version: &str,
        visible_shadow: Option<(String, u64)>,
        visible_serving: Option<(String, u64)>,
        continuation: ContinuationVerdict,
    ) -> Result<SwitchOutcome, Self::Error> {
        switch_projection_version(
            self,
            family,
            new_version,
            visible_shadow,
            visible_serving,
            continuation,
        )
        .await
    }
}
