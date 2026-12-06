//! `adapters::placement_repo` — §17.3 `projection.tenant_placements` access: the gateway's read-only lookup and the
//!   projection worker's point-counter writer (migration 0068).
//! Depends-on: crates=[humaux-domain, sqlx]; services=[PostgreSQL(any) r=[projection.tenant_placements] w=[projection.tenant_placements]]; env=[]; modules=[adapters::postgres, adapters::qdrant, domain::error, domain::ids]
//! Called-by: [adapters::private_projection_registry, adapters::retrieve, adapters::stream_repo]
//! Invariants: [the gateway read is SELECT-only under role_gateway and a missing row means not indexed yet, never a
//!   fallback to another tenant's placement; the one counter writer moves point_count/bytes_estimate only inside the
//!   caller's binding transaction, only by a delta that caller's own point write produced, and never below zero]
//! Spec: Baseline §6.2.1; §17.3

use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};

use humaux_domain::error::ErrorCode;
use humaux_domain::ids::TenantId;

use crate::postgres::RuntimeDbPool;
use crate::qdrant::{PlacementClass, PromotionState, RetrievalFamily, TenantPlacementRow};

/// A missing tenant/family placement means indexing is unavailable for that tenant (§6.2.1, §17.3).
pub async fn tenant_placement(
    pool: &RuntimeDbPool,
    tenant_id: TenantId,
    family: RetrievalFamily,
) -> Result<Option<TenantPlacementRow>, ErrorCode> {
    // Set the tenant in the SELECT's transaction because the RLS binding is transaction-local (§62).
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant_id.0.to_string())
        .execute(&mut *txn)
        .await
        .map_err(db_error)?;
    let row = sqlx::query(
        "SELECT tenant_id, projection_family, collection_name, shard_key, placement_class, \
                point_count, bytes_estimate, promotion_state \
         FROM projection.tenant_placements \
         WHERE tenant_id = $1 AND projection_family = $2",
    )
    .bind(tenant_id.0)
    .bind(family.as_db_str())
    .fetch_optional(&mut *txn)
    .await
    .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    row.as_ref().map(from_row).transpose()
}

pub(crate) const PRIVATE_PROJECTION_FAMILY: RetrievalFamily = RetrievalFamily::PrivateMemoryV1;

/// Estimates only the dense vector bytes; payload and HNSW overhead are measured separately (M10 D5, §17.3).
pub(crate) const fn point_vector_bytes(dimension: i64) -> i64 {
    dimension.saturating_mul(4)
}

/// Count committed bindings once by applying each delta in the binding transaction (§17.3).
/// A placement reset can precede retirement, so counters floor at zero and serving follows the binding (§17.3).
pub(crate) async fn add_point_counters(
    txn: &mut Transaction<'_, Postgres>,
    tenant_id: TenantId,
    family: RetrievalFamily,
    point_delta: i64,
    byte_delta: i64,
) -> Result<u64, sqlx::Error> {
    // dep: PostgreSQL(any) — the caller's transaction, RLS-bound to `tenant_id`
    Ok(sqlx::query(
        "UPDATE projection.tenant_placements \
            SET point_count = GREATEST(point_count + $3, 0), \
                bytes_estimate = GREATEST(bytes_estimate + $4, 0) \
          WHERE tenant_id = $1 AND projection_family = $2",
    )
    .bind(tenant_id.0)
    .bind(family.as_db_str())
    .bind(point_delta)
    .bind(byte_delta)
    .execute(&mut **txn)
    .await?
    .rows_affected())
}

pub(crate) fn from_row(row: &PgRow) -> Result<TenantPlacementRow, ErrorCode> {
    let projection_family: String = row
        .try_get("projection_family")
        .map_err(|_| ErrorCode::Internal)?;
    let placement_class: String = row
        .try_get("placement_class")
        .map_err(|_| ErrorCode::Internal)?;
    let promotion_state: String = row
        .try_get("promotion_state")
        .map_err(|_| ErrorCode::Internal)?;
    Ok(TenantPlacementRow {
        tenant_id: TenantId(row.try_get("tenant_id").map_err(|_| ErrorCode::Internal)?),
        projection_family: parse_family(&projection_family)?,
        collection_name: row
            .try_get("collection_name")
            .map_err(|_| ErrorCode::Internal)?,
        shard_key: row.try_get("shard_key").map_err(|_| ErrorCode::Internal)?,
        placement_class: parse_placement_class(&placement_class)?,
        point_count: row
            .try_get("point_count")
            .map_err(|_| ErrorCode::Internal)?,
        bytes_estimate: row
            .try_get("bytes_estimate")
            .map_err(|_| ErrorCode::Internal)?,
        promotion_state: parse_promotion_state(&promotion_state)?,
    })
}

fn parse_family(value: &str) -> Result<RetrievalFamily, ErrorCode> {
    RetrievalFamily::ALL
        .into_iter()
        .find(|family| family.as_db_str() == value)
        .ok_or(ErrorCode::Internal)
}

fn parse_placement_class(value: &str) -> Result<PlacementClass, ErrorCode> {
    PlacementClass::ALL
        .into_iter()
        .find(|class| class.as_db_str() == value)
        .ok_or(ErrorCode::Internal)
}

fn parse_promotion_state(value: &str) -> Result<PromotionState, ErrorCode> {
    PromotionState::ALL
        .into_iter()
        .find(|state| state.as_db_str() == value)
        .ok_or(ErrorCode::Internal)
}

fn db_error(error: sqlx::Error) -> ErrorCode {
    match error {
        sqlx::Error::RowNotFound => ErrorCode::NotFound,
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("42501") => ErrorCode::Forbidden,
            Some("23505" | "40001" | "40P01" | "55P03") => ErrorCode::Conflict,
            Some("22023" | "22P02" | "22003" | "23514") => ErrorCode::InvalidInput,
            Some("23503") => ErrorCode::TenantBoundary,
            _ => ErrorCode::Internal,
        },
        _ => ErrorCode::DependencyUnavailable,
    }
}
