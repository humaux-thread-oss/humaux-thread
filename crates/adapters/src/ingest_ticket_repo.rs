//! `adapters::ingest_ticket_repo` — M07 batch ticket issuance and redemption (§15.6.1 / §34.2 / §60 transactions A and B).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx, tokio]; services=[PostgreSQL(any) w=[private.ingest_tickets],
//!   PostgreSQL(role_batch_issuer), PostgreSQL(role_gateway) r=[private.ingest_tickets]]; env=[HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::postgres, application::remember, domain::error, domain::identity]
//! Called-by: [adapters::remember]
//! Invariants: [the only writer of private.ingest_tickets batch rows, on BatchIssuerDbPool (role_batch_issuer) only,
//!   declared_count is taken as given (§15.6.1); redemption uses the caller's transaction and never commits;
//!   begin_batch never falls back to RuntimeDbPool; batch_status is a read-only SELECT;
//!   put_batch lookup is tenant- and workspace-scoped and never inserts tickets (§34.2)]
//! Spec: Baseline §34.2; §60.1; §15.6.1; §15.6; §15.2
//!
//! Separate issuer credentials prevent one role from both minting tickets and writing Evidence (§34.2, §60.1).
//! Issuance freezes the caller's denominator before any Evidence exists (§15.6.1, §60.1).

use std::sync::Arc;

use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use humaux_application::remember::{
    BatchIssuerPort, BatchStatus, BatchStatusReadPort, BeginBatchIssued, BeginBatchRequest,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;

use crate::postgres::{BatchIssuerDbPool, RuntimeDbPool};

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
                     AND expires_at > clock_timestamp() \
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

/// [`BatchIssuerPort`] bound to [`BatchIssuerDbPool`]. Construction takes the issuer pool only.
pub struct PostgresBatchIssuer {
    pool: Arc<BatchIssuerDbPool>,
}

impl PostgresBatchIssuer {
    /// Bind the dedicated `role_batch_issuer` pool. A runtime pool cannot be substituted (§6.2.3).
    pub fn new(pool: BatchIssuerDbPool) -> Self {
        Self {
            pool: Arc::new(pool),
        }
    }

    /// Share a bootstrap-owned issuer pool. The runtime pool is not accepted here.
    pub fn from_shared(pool: Arc<BatchIssuerDbPool>) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl BatchIssuerPort for PostgresBatchIssuer {
    async fn issue(&self, request: &BeginBatchRequest) -> Result<BeginBatchIssued, ErrorCode> {
        let issued = begin_batch(
            self.pool.as_ref(),
            BeginBatchCommand {
                tenant_id: request.authorization.tenant_id().0,
                scope_kind: request.scope_kind.clone(),
                scope_id: request.scope_id,
                client_batch_id: request.client_batch_id.clone(),
                declared_count: request.declared_count,
                expires_at: request.expires_at,
            },
        )
        .await
        .map_err(|err| match err {
            BatchError::Conflict => ErrorCode::Conflict,
            BatchError::Db(_) => ErrorCode::DependencyUnavailable,
        })?;
        Ok(BeginBatchIssued {
            batch_id: issued.batch_id,
            issued: issued.issued,
            expires_at: issued.expires_at,
        })
    }
}

/// Read-only [`BatchStatusReadPort`] on [`RuntimeDbPool`]. `role_gateway` holds `SELECT` only for this query.
pub struct PostgresBatchStatus {
    pool: Arc<RuntimeDbPool>,
}

impl PostgresBatchStatus {
    /// Bind the runtime pool used for ticket reads. This type never inserts tickets.
    pub fn new(pool: RuntimeDbPool) -> Self {
        Self {
            pool: Arc::new(pool),
        }
    }

    /// Share the gateway runtime pool used for read-only ticket aggregates.
    pub fn from_shared(pool: Arc<RuntimeDbPool>) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl BatchStatusReadPort for PostgresBatchStatus {
    async fn status(
        &self,
        authorization: &AuthorizationScope,
        batch_id: Uuid,
    ) -> Result<BatchStatus, ErrorCode> {
        batch_status(self.pool.as_ref(), authorization, batch_id).await
    }
}

/// Authorized batch locator used by `remember.put_batch` before the Evidence write (§34.2).
#[derive(Debug, Clone, Copy)]
pub struct AuthorizedBatch {
    /// Workspace that owns the issued tickets.
    pub scope_id: Uuid,
    /// Tickets still `ISSUED`.
    pub remaining: i64,
    /// Batch window from the issued rows.
    pub expires_at: OffsetDateTime,
}

/// Load one authorized workspace batch inside the caller's runtime transaction (§34.2 / §60).
pub(crate) async fn authorized_batch_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    batch_id: Uuid,
) -> Result<AuthorizedBatch, ErrorCode> {
    let allowed_workspaces = allowed_batch_workspace_ids(authorization);
    if allowed_workspaces.is_empty() {
        return Err(ErrorCode::NotFound);
    }
    let tenant_id = authorization.tenant_id().0;
    sqlx::query(&format!("SET LOCAL humaux.tenant_id = '{tenant_id}'"))
        .execute(&mut **txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let row = sqlx::query(
        "SELECT min(scope_id::text) AS scope_id, \
                count(*)::bigint AS expected, \
                count(*) FILTER (WHERE state = 'ISSUED')::bigint AS remaining, \
                min(expires_at) AS expires_at \
           FROM private.ingest_tickets \
          WHERE tenant_id = $1 AND batch_id = $2 \
            AND scope_kind = 'workspace' AND scope_id = ANY($3)",
    )
    .bind(tenant_id)
    .bind(batch_id)
    .bind(&allowed_workspaces)
    .fetch_one(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let expected: i64 = row
        .try_get("expected")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    if expected == 0 {
        return Err(ErrorCode::NotFound);
    }
    let scope_id = row
        .try_get::<String, _>("scope_id")
        .ok()
        .and_then(|value| Uuid::parse_str(&value).ok())
        .ok_or(ErrorCode::NotFound)?;
    let remaining: i64 = row
        .try_get("remaining")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let expires_at: OffsetDateTime = row
        .try_get("expires_at")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(AuthorizedBatch {
        scope_id,
        remaining,
        expires_at,
    })
}

/// Workspace ids the caller may read. Empty means `batch_status` must refuse without querying.
fn allowed_batch_workspace_ids(authorization: &AuthorizationScope) -> Vec<Uuid> {
    authorization
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect()
}

/// Aggregate ticket state for one authorized batch. SELECT only; `expected` is the frozen row count (§15.6.1).
pub async fn batch_status(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    batch_id: Uuid,
) -> Result<BatchStatus, ErrorCode> {
    let allowed_workspaces = allowed_batch_workspace_ids(authorization);
    if allowed_workspaces.is_empty() {
        return Err(ErrorCode::NotFound);
    }

    let tenant_id = authorization.tenant_id().0;
    // dep: PostgreSQL(role_gateway) — opens a read-only PostgreSQL transaction
    let mut txn = pool
        .pool()
        .begin()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    sqlx::query(&format!("SET LOCAL humaux.tenant_id = '{tenant_id}'"))
        .execute(&mut *txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let row = sqlx::query(
        "SELECT count(*)::bigint AS expected, \
                count(*) FILTER (WHERE state = 'REDEEMED')::bigint AS redeemed, \
                count(*) FILTER (WHERE state = 'ISSUED')::bigint AS remaining, \
                count(*) FILTER (WHERE state = 'EXPIRED')::bigint AS expired, \
                min(expires_at) AS expires_at \
           FROM private.ingest_tickets \
          WHERE tenant_id = $1 AND batch_id = $2 \
            AND scope_kind = 'workspace' AND scope_id = ANY($3)",
    )
    .bind(tenant_id)
    .bind(batch_id)
    .bind(&allowed_workspaces)
    .fetch_one(&mut *txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;

    txn.commit()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let expected: i64 = row
        .try_get("expected")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    if expected == 0 {
        return Err(ErrorCode::NotFound);
    }

    let redeemed: i64 = row
        .try_get("redeemed")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let remaining: i64 = row
        .try_get("remaining")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let expired: i64 = row
        .try_get("expired")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let expires_at: OffsetDateTime = row
        .try_get("expires_at")
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    Ok(BatchStatus {
        expected: u32::try_from(expected).map_err(|_| ErrorCode::DependencyUnavailable)?,
        redeemed: u32::try_from(redeemed).map_err(|_| ErrorCode::DependencyUnavailable)?,
        remaining: u32::try_from(remaining).map_err(|_| ErrorCode::DependencyUnavailable)?,
        expired: u32::try_from(expired).map_err(|_| ErrorCode::DependencyUnavailable)?,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, WorkspaceId};

    fn scope_with(workspaces: &[Uuid]) -> AuthorizationScope {
        AuthorizationScope::new(
            TenantId::new(),
            PrincipalId::new(),
            None,
            BoundedSet::new(workspaces.iter().copied().map(WorkspaceId)).unwrap(),
        )
    }

    #[test]
    fn empty_allowed_workspaces_are_rejected_before_any_query() {
        assert!(allowed_batch_workspace_ids(&scope_with(&[])).is_empty());
        let workspace = Uuid::now_v7();
        assert_eq!(
            allowed_batch_workspace_ids(&scope_with(&[workspace])),
            vec![workspace]
        );
    }

    fn gateway_dsn() -> Option<String> {
        let admin = std::env::var("HUMAUX_TEST_PG_DSN").ok()?;
        let sep = if admin.contains('?') { '&' } else { '?' };
        Some(format!("{admin}{sep}options=-c%20role%3Drole_gateway"))
    }

    /// A closed pool turns any real query into `DependencyUnavailable`. Empty allow-list
    /// must still return `NotFound`, which is only possible if no query ran.
    #[test]
    fn batch_status_empty_allowlist_returns_not_found_without_querying() {
        let Some(dsn) = gateway_dsn() else {
            eprintln!(
                "SKIP batch_status_empty_allowlist_returns_not_found_without_querying: no HUMAUX_TEST_PG_DSN"
            );
            return;
        };
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            // dep: PostgreSQL(role_gateway) — open a role-scoped PG connection/pool for this test
            let pool = match RuntimeDbPool::connect(&dsn).await {
                Ok(pool) => pool,
                Err(error) => {
                    eprintln!(
                        "SKIP batch_status_empty_allowlist_returns_not_found_without_querying: {error}"
                    );
                    return;
                }
            };
            pool.pool().close().await;
            let empty = batch_status(&pool, &scope_with(&[]), Uuid::now_v7()).await;
            assert_eq!(empty, Err(ErrorCode::NotFound));
            let nonempty =
                batch_status(&pool, &scope_with(&[Uuid::now_v7()]), Uuid::now_v7()).await;
            assert_eq!(nonempty, Err(ErrorCode::DependencyUnavailable));
        });
    }
}
