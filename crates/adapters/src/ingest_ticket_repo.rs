//! `adapters::ingest_ticket_repo` — M07 batch ticket issuance and redemption (§15.6.1 / §34.2 / §60 transactions A and B).
//! Depends-on: crates=[sqlx]; services=[PostgreSQL(any) w=[private.ingest_tickets]]; env=[]; modules=[adapters::postgres]
//! Called-by: [adapters::remember]
//! Invariants: [the only writer of private.ingest_tickets batch rows, on BatchIssuerDbPool (role_batch_issuer) only,
//!   declared_count is taken as given (§15.6.1); redemption uses the caller's transaction and never commits]
//! Spec: Baseline §34.2; §60.1; §15.6.1; §15.6; §15.2
//!
//! Separate issuer credentials prevent one role from both minting tickets and writing Evidence (§34.2, §60.1).
//! Issuance freezes the caller's denominator before any Evidence exists (§15.6.1, §60.1).

use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::postgres::BatchIssuerDbPool;

/// Batch issuance failure (§34.2, §52).
pub enum BatchError {
    Conflict,
    Db(sqlx::Error),
}

impl std::fmt::Debug for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => f.write_str("Conflict"),
            Self::Db(e) => f.debug_tuple("Db").field(e).finish(),
        }
    }
}

impl From<sqlx::Error> for BatchError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => f.write_str("declared count conflicts with the issued batch"),
            Self::Db(e) => write!(f, "begin_batch DB error: {e}"),
        }
    }
}

impl std::error::Error for BatchError {}

#[derive(Debug, Clone)]
pub struct BeginBatchCommand {
    pub tenant_id: Uuid,
    pub scope_kind: String,
    pub scope_id: Uuid,
    /// Idempotency key scoped to the tenant (§15.6.1).
    pub client_batch_id: String,
    pub declared_count: u32,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy)]
pub struct BatchIssued {
    pub batch_id: Uuid,
    /// Persisted ticket count, including on replay (§34.2).
    pub issued: u32,
    /// Expiry fixed on first issuance and returned unchanged on replay (§34.2).
    pub expires_at: OffsetDateTime,
}

/// Issues a batch idempotently by tenant and client batch ID (§15.6.1, §60 transaction A).
pub async fn begin_batch(
    pool: &BatchIssuerDbPool,
    cmd: BeginBatchCommand,
) -> Result<BatchIssued, BatchError> {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await?;

    // 应用层租户校验不替代 DB ingest ticket 租户隔离（§6.1.1）
    // Bind the tenant before inserting: forced RLS applies to role_batch_issuer (§48.2, §62).
    sqlx::query(&format!("SET LOCAL humaux.tenant_id = '{}'", cmd.tenant_id))
        .execute(&mut *txn)
        .await?;

    // Lock the replay key before lookup so concurrent first calls cannot mint different batch IDs (§34.2).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{}:{}", cmd.tenant_id, cmd.client_batch_id))
        .execute(&mut *txn)
        .await?;

    let read_batch = || {
        sqlx::query_as::<_, (Uuid, i64, OffsetDateTime)>(
            "SELECT batch_id, count(*) OVER (), expires_at FROM private.ingest_tickets \
             WHERE tenant_id = $1 AND client_batch_id = $2 \
             ORDER BY ordinal LIMIT 1",
        )
        .bind(cmd.tenant_id)
        .bind(&cmd.client_batch_id)
    };
    let (batch_id, issued, expires_at) = match read_batch().fetch_optional(&mut *txn).await? {
        Some((_, issued, _)) if issued != i64::from(cmd.declared_count) => {
            return Err(BatchError::Conflict);
        }
        Some(batch) => batch,
        None => {
            let batch_id: Uuid = sqlx::query("SELECT uuidv7() AS batch_id")
                .fetch_one(&mut *txn)
                .await?
                .try_get("batch_id")?;

            sqlx::query(
                "INSERT INTO private.ingest_tickets \
                   (tenant_id, scope_kind, scope_id, batch_id, client_batch_id, ordinal, expires_at) \
                 SELECT $1, $2, $3, $4, $5, gs, $6 \
                 FROM generate_series(1, $7::int) AS gs \
                 ON CONFLICT (tenant_id, client_batch_id, ordinal) DO NOTHING",
            )
            .bind(cmd.tenant_id)
            .bind(&cmd.scope_kind)
            .bind(cmd.scope_id)
            .bind(batch_id)
            .bind(&cmd.client_batch_id)
            .bind(cmd.expires_at)
            .bind(cmd.declared_count as i32)
            .execute(&mut *txn)
            .await?;

            read_batch().fetch_one(&mut *txn).await?
        }
    };
    let out = BatchIssued {
        batch_id,
        issued: issued as u32,
        expires_at,
    };

    txn.commit().await?;
    Ok(out)
}

pub(crate) struct RedeemedTicket {
    pub(crate) ordinal: i32,
    pub(crate) remaining: i64,
}

/// Redemption only consumes existing tickets so Evidence writers cannot raise the denominator (§34.1, §60).
pub(crate) async fn redeem_ticket(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    batch_id: Uuid,
    event_id: Uuid,
) -> Result<Option<RedeemedTicket>, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE private.ingest_tickets \
            SET redeemed_event_id = $2, state = 'REDEEMED' \
          WHERE ticket_id = ( \
                  SELECT ticket_id FROM private.ingest_tickets \
                   WHERE batch_id = $1 AND state = 'ISSUED' \
                   ORDER BY ordinal ASC \
                   FOR UPDATE SKIP LOCKED \
                   LIMIT 1 \
                ) \
          RETURNING ordinal",
    )
    .bind(batch_id)
    .bind(event_id)
    .fetch_optional(&mut **txn)
    .await?;

    let Some(row) = updated else {
        return Ok(None);
    };
    let ordinal: i32 = row.try_get("ordinal")?;

    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private.ingest_tickets WHERE batch_id = $1 AND state = 'ISSUED'",
    )
    .bind(batch_id)
    .fetch_one(&mut **txn)
    .await?;

    Ok(Some(RedeemedTicket { ordinal, remaining }))
}
