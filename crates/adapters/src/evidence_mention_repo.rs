//! `adapters::evidence_mention_repo` — ADR-0145 D4 evidence-mention writer: one
//!   `INSERT INTO private.evidence_mentions` in the caller's transaction.
//! Depends-on: crates=[humaux-domain, sqlx]; services=[PostgreSQL(role_gateway) w=[private.evidence_mentions]]; env=[];
//!   modules=[domain::error, domain::subject]
//! Called-by: [tests]
//! Invariants: [mentions never write relation facts; the insert runs under the caller's tenant GUC and RLS]
//! Spec: ADR-0145 D4

use humaux_domain::error::ErrorCode;
use humaux_domain::subject::EvidenceMentionInput;
use sqlx::types::Uuid;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

fn db_error(error: sqlx::Error) -> ErrorCode {
    match error {
        sqlx::Error::RowNotFound => ErrorCode::NotFound,
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("42501") => ErrorCode::Forbidden,
            Some("23503") => ErrorCode::TenantBoundary,
            Some("23505" | "40001" | "40P01" | "55P03" | "23514") => ErrorCode::Conflict,
            Some("22023" | "22P02" | "22003") => ErrorCode::InvalidInput,
            _ => ErrorCode::Internal,
        },
        _ => ErrorCode::DependencyUnavailable,
    }
}

async fn set_tenant_local(txn: &mut Txn<'_>, tenant_id: Uuid) -> Result<(), ErrorCode> {
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    Ok(())
}

/// Inserts one evidence mention. Mentions never write relation facts (ADR-0145 D4).
pub async fn record_evidence_mention_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    input: &EvidenceMentionInput,
) -> Result<Uuid, ErrorCode> {
    set_tenant_local(txn, tenant_id).await?;
    sqlx::query_scalar(
        "INSERT INTO private.evidence_mentions \
           (tenant_id, evidence_id, payload_sha256, byte_start, byte_end, normalized_surface, \
            subject_id, rule_version, resolution_status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING mention_id",
    )
    .bind(tenant_id)
    .bind(input.evidence_id.0)
    .bind(&input.payload_sha256[..])
    .bind(input.byte_start)
    .bind(input.byte_end)
    .bind(&input.normalized_surface)
    .bind(input.subject_id.map(|id| id.0))
    .bind(&input.rule_version)
    .bind(input.resolution_status.as_str())
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)
}
