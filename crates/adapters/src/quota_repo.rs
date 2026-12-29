//! `adapters::quota_repo` — §72.2.1: durable, tenant-bound quota reservations.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx, time, uuid]; services=[PostgreSQL(any) r=[control.operation_receipts, control.recovered_usage_keys] w=[control.quota_windows,
//!   control.usage_reservations] x=[control.issue_quota_window,
//!   control.reap_quota_reservations, control.reap_quota_leases, control.renew_quota_period], PostgreSQL(role_gateway),
//!   PostgreSQL(role_maintenance)]; env=[];
//!   modules=[adapters::postgres, application::read_quota, application::remember, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::audited_read_quota, adapters::context_repo, adapters::distill_repo, adapters::meter,
//!   adapters::postgres, gateway::bootstrap,
//!   maintenance::bootstrap, tests, xtask::e2e_seed]
//! Invariants: [the gateway only consumes existing quota windows; only role_maintenance can issue, renew or reap them;
//!   exhaustion is QuotaExhausted and a PG error DependencyUnavailable, never an allow;
//!   `quota_window_horizon_seconds` has one
//!   `.set()` ([`record_quota_window_horizon`]) and its sample is computed at render time, never cached;
//!   trusted usage-key redispatch authorizes the current tenant, principal, workspace and original operation
//!   before any ledger or quota lookup, and HTTP cannot supply that stable key;
//!   remember.begin_batch reserves declared_count BMO units on RuntimeDbPool only]
//! Spec: Baseline §41.2; §72.2.1; ADR-0072; ADR-0092 D-C
//!
//! The gateway consumes existing windows; only maintenance can invoke their issuer.

use std::sync::Arc;
use std::time::Duration;

use humaux_application::remember::{BATCH_DECLARED_COUNT_MAX, BatchQuotaClaim, BatchQuotaPort};
use humaux_domain::{
    error::ErrorCode,
    identity::{AuthorizationScope, PrincipalId},
    ids::{TenantId, WorkspaceId},
};
use sqlx::{Row, postgres::PgRow, types::time::OffsetDateTime};
use uuid::Uuid;

use crate::postgres::{MaintenanceDbPool, RuntimeDbPool};

pub use humaux_application::read_quota::BMO_ENTITLEMENT;
use humaux_application::read_quota::QuotaSweepPort;
type Txn<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaWindow {
    pub window_start: OffsetDateTime,
    pub window_end: OffsetDateTime,
    pub hard_limit: i64,
    pub reserved: i64,
    pub consumed: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationStatus {
    Reserved,
    Consumed,
    Released,
    FingerprintRetired,
}

impl ReservationStatus {
    fn parse(value: &str) -> Result<Self, ErrorCode> {
        match value {
            "RESERVED" => Ok(Self::Reserved),
            "CONSUMED" => Ok(Self::Consumed),
            "RELEASED" => Ok(Self::Released),
            _ => Err(ErrorCode::Internal),
        }
    }
}

/// Only a successfully committed new reservation permits dispatch. Never deserialize
/// this from tool arguments or treat an idempotent replay as permission to run again.
#[derive(Debug)]
pub struct QuotaReservation {
    reservation_id: Uuid,
    request_id: Uuid,
    tenant_id: TenantId,
    principal_id: Uuid,
    expires_at: OffsetDateTime,
    valid_for: Duration,
}

impl QuotaReservation {
    pub fn id(&self) -> Uuid {
        self.reservation_id
    }
    pub fn request_id(&self) -> Uuid {
        self.request_id
    }
    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }
    /// Database-computed lease duration, capped at the current period boundary.
    /// A caller subtracts the reservation round-trip with its monotonic clock.
    pub fn valid_for(&self) -> Duration {
        self.valid_for
    }
}

#[derive(Debug)]
pub enum ReserveResult {
    Created(QuotaReservation),
    /// This adapter does not retain business responses. The caller must return an
    /// explicit conflict/in-progress result, not execute or bill a replay again.
    Existing(ReservationStatus),
}

pub(crate) fn db_error(error: sqlx::Error) -> ErrorCode {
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

pub(crate) fn field<T>(row: &PgRow, name: &str) -> Result<T, ErrorCode>
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(name).map_err(|_| ErrorCode::Internal)
}

pub(crate) async fn bind_tenant(
    txn: &mut Txn<'_>,
    tenant: TenantId,
    user: Option<Uuid>,
) -> Result<(), ErrorCode> {
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(tenant.0.to_string())
    .bind(user.unwrap_or_else(Uuid::nil).to_string())
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(())
}

pub(crate) fn validate_auth(auth: &AuthorizationScope) -> Result<(), ErrorCode> {
    if auth.tenant_id().0.is_nil() || auth.principal().0.is_nil() {
        return Err(ErrorCode::Unauthorized);
    }
    Ok(())
}

fn valid_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=96).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'.')
}

fn window(row: &PgRow) -> Result<QuotaWindow, ErrorCode> {
    Ok(QuotaWindow {
        window_start: field(row, "window_start")?,
        window_end: field(row, "window_end")?,
        hard_limit: field(row, "hard_limit")?,
        reserved: field(row, "reserved")?,
        consumed: field(row, "consumed")?,
    })
}

/// Baseline §72.2.1 limits issuance to the current projected entitlement period.
pub async fn issue_window(
    pool: &MaintenanceDbPool,
    tenant: TenantId,
) -> Result<QuotaWindow, ErrorCode> {
    if tenant.0.is_nil() {
        return Err(ErrorCode::InvalidInput);
    }
    // dep: PostgreSQL(role_maintenance) — transaction entry for `issue_window`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, tenant, None).await?;
    let row = sqlx::query("SELECT * FROM control.issue_quota_window($1, $2)")
        .bind(tenant.0)
        .bind(BMO_ENTITLEMENT)
        .fetch_one(&mut *txn)
        .await
        .map_err(db_error)?;
    let result = window(&row)?;
    txn.commit().await.map_err(db_error)?;
    Ok(result)
}

impl humaux_application::read_quota::OnboardingQuotaIssuer for MaintenanceDbPool {
    async fn issue_onboarding_quota(&self, tenant: TenantId) -> Result<(), ErrorCode> {
        issue_window(self, tenant).await.map(|_| ())
    }
}

/// Server-held original usage-key dispatch. Fields are private; HTTP cannot construct this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUsageDispatch {
    request_id: Uuid,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    workspace_id: Option<WorkspaceId>,
    operation: String,
}

impl ServerUsageDispatch {
    pub fn request_id(&self) -> Uuid {
        self.request_id
    }
    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }
    pub fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }
    pub fn workspace_id(&self) -> Option<WorkspaceId> {
        self.workspace_id
    }
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Issue a new server-held usage key. The caller cannot supply `request_id`.
    pub fn mint(
        origin: &AuthorizationScope,
        workspace_id: Option<WorkspaceId>,
        operation: impl Into<String>,
    ) -> Result<Self, ErrorCode> {
        let operation = operation.into();
        validate_dispatch_issue(origin, workspace_id, &operation)?;
        Ok(Self::issue(Uuid::now_v7(), origin, workspace_id, operation))
    }

    /// Recover a server-held key from a reservation the adapter already issued.
    pub fn from_reservation(
        origin: &AuthorizationScope,
        reservation: &QuotaReservation,
        workspace_id: Option<WorkspaceId>,
        operation: impl Into<String>,
    ) -> Result<Self, ErrorCode> {
        let operation = operation.into();
        validate_dispatch_issue(origin, workspace_id, &operation)?;
        if origin.tenant_id() != reservation.tenant_id {
            return Err(ErrorCode::TenantBoundary);
        }
        if origin.principal().0 != reservation.principal_id {
            return Err(ErrorCode::Forbidden);
        }
        Ok(Self::issue(
            reservation.request_id,
            origin,
            workspace_id,
            operation,
        ))
    }

    /// Recover a stable server-held key from persisted recovered-key or reservation rows.
    /// Workspace and operation come only from those rows, never from the caller.
    pub async fn recover(
        pool: &RuntimeDbPool,
        origin: &AuthorizationScope,
        request_id: Uuid,
    ) -> Result<Self, ErrorCode> {
        validate_auth(origin)?;
        if request_id.is_nil() {
            return Err(ErrorCode::InvalidInput);
        }
        // dep: PostgreSQL(role_gateway) — recover a server-held usage key after origin authorization
        let mut txn = pool.pool().begin().await.map_err(db_error)?;
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *txn)
            .await
            .map_err(db_error)?;
        bind_tenant(
            &mut txn,
            origin.tenant_id(),
            origin.user_id().map(|id| id.0),
        )
        .await?;
        let recovered = sqlx::query(
            "SELECT principal_id, operation, scope_kind, scope_id
             FROM control.recovered_usage_keys WHERE tenant_id=$1 AND request_id=$2",
        )
        .bind(origin.tenant_id().0)
        .bind(request_id)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db_error)?;
        let (workspace_id, operation) = if let Some(row) = recovered {
            persisted_dispatch_metadata(
                origin,
                field(&row, "principal_id")?,
                field(&row, "operation")?,
                Some((field(&row, "scope_kind")?, field(&row, "scope_id")?)),
            )?
        } else {
            let row = sqlx::query(
                "SELECT reservation_id, principal_id, operation
                 FROM control.usage_reservations WHERE tenant_id=$1 AND request_id=$2",
            )
            .bind(origin.tenant_id().0)
            .bind(request_id)
            .fetch_optional(&mut *txn)
            .await
            .map_err(db_error)?
            .ok_or(ErrorCode::NotFound)?;
            let reservation_id: Uuid = field(&row, "reservation_id")?;
            // role_gateway cannot SELECT control.erasure_retirement_proofs; recovered_usage_keys
            // already persists that proof scope, and live keys keep scope on the receipt.
            let scope = sqlx::query(
                "SELECT scope_kind, scope_id FROM control.operation_receipts
                 WHERE tenant_id=$1 AND reservation_id=$2",
            )
            .bind(origin.tenant_id().0)
            .bind(reservation_id)
            .fetch_optional(&mut *txn)
            .await
            .map_err(db_error)?
            .map(|scope| {
                Ok::<_, ErrorCode>((field(&scope, "scope_kind")?, field(&scope, "scope_id")?))
            })
            .transpose()?;
            persisted_dispatch_metadata(
                origin,
                field(&row, "principal_id")?,
                field(&row, "operation")?,
                scope,
            )?
        };
        txn.commit().await.map_err(db_error)?;
        Ok(Self::issue(request_id, origin, workspace_id, operation))
    }

    fn issue(
        request_id: Uuid,
        origin: &AuthorizationScope,
        workspace_id: Option<WorkspaceId>,
        operation: String,
    ) -> Self {
        Self {
            request_id,
            tenant_id: origin.tenant_id(),
            principal_id: origin.principal(),
            workspace_id,
            operation,
        }
    }
}

fn persisted_dispatch_metadata(
    origin: &AuthorizationScope,
    principal_id: Uuid,
    operation: String,
    scope: Option<(String, Uuid)>,
) -> Result<(Option<WorkspaceId>, String), ErrorCode> {
    if principal_id != origin.principal().0 {
        return Err(ErrorCode::Forbidden);
    }
    if operation.is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    let workspace_id = match scope {
        Some((scope_kind, scope_id)) => {
            workspace_from_persisted_scope(origin, &scope_kind, scope_id)?
        }
        None => None,
    };
    Ok((workspace_id, operation))
}

fn workspace_from_persisted_scope(
    origin: &AuthorizationScope,
    scope_kind: &str,
    scope_id: Uuid,
) -> Result<Option<WorkspaceId>, ErrorCode> {
    match scope_kind {
        "workspace" => {
            let workspace = WorkspaceId(scope_id);
            if !origin.allowed_workspace_ids().contains(&workspace) {
                return Err(ErrorCode::Forbidden);
            }
            Ok(Some(workspace))
        }
        "tenant" => {
            if scope_id != origin.tenant_id().0 {
                return Err(ErrorCode::TenantBoundary);
            }
            Ok(None)
        }
        _ => Err(ErrorCode::InvalidInput),
    }
}

fn validate_dispatch_issue(
    origin: &AuthorizationScope,
    workspace_id: Option<WorkspaceId>,
    operation: &str,
) -> Result<(), ErrorCode> {
    validate_auth(origin)?;
    if let Some(workspace) = workspace_id
        && !origin.allowed_workspace_ids().contains(&workspace)
    {
        return Err(ErrorCode::Forbidden);
    }
    if operation.is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

/// Outcome of trusted internal usage-key redispatch. [`Self::Retired`] is non-retryable.
#[derive(Debug)]
pub enum UsageRedispatch {
    Created(QuotaReservation),
    Existing(ReservationStatus),
    Retired,
}

/// ADR-0092 G-M19-6: authorize the current scope against the server-held original dispatch
/// before any ledger or quota lookup.
pub fn authorize_usage_redispatch(
    current: &AuthorizationScope,
    original: &ServerUsageDispatch,
) -> Result<(), ErrorCode> {
    validate_auth(current)?;
    if current.tenant_id() != original.tenant_id() {
        return Err(ErrorCode::TenantBoundary);
    }
    if current.principal() != original.principal_id() {
        return Err(ErrorCode::Forbidden);
    }
    if let Some(workspace) = original.workspace_id()
        && !current.allowed_workspace_ids().contains(&workspace)
    {
        return Err(ErrorCode::Forbidden);
    }
    Ok(())
}

/// Trusted internal-only redispatch of a stable server-issued usage key (ADR-0092 D-C).
///
/// Callers must pass the original server-held `request_id` and identity. This entry is not
/// reachable from HTTP fields. Authorization runs before [`reserve_bmo`].
pub async fn redispatch_usage_key(
    pool: &RuntimeDbPool,
    current: &AuthorizationScope,
    original: &ServerUsageDispatch,
    request_fingerprint: &str,
    ttl: Duration,
) -> Result<UsageRedispatch, ErrorCode> {
    authorize_usage_redispatch(current, original)?;
    match reserve_bmo(
        pool,
        current,
        original.request_id(),
        original.operation(),
        request_fingerprint,
        ttl,
    )
    .await?
    {
        ReserveResult::Created(lease) => Ok(UsageRedispatch::Created(lease)),
        ReserveResult::Existing(ReservationStatus::FingerprintRetired) => {
            Ok(UsageRedispatch::Retired)
        }
        ReserveResult::Existing(status) => Ok(UsageRedispatch::Existing(status)),
    }
}

/// Claims one BMO atomically. Retries are bound to principal, operation, and the exact
/// request fingerprint; a different request cannot borrow the original reservation.
pub async fn reserve_bmo(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    request_id: Uuid,
    operation: &str,
    request_fingerprint: &str,
    ttl: Duration,
) -> Result<ReserveResult, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — transaction entry for `reserve_bmo`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    let result = reserve_bmo_in_txn(
        &mut txn,
        auth,
        request_id,
        operation,
        request_fingerprint,
        ttl,
    )
    .await?;
    txn.commit().await.map_err(db_error)?;
    Ok(result)
}

fn validate_reservation_request(
    request_id: Uuid,
    operation: &str,
    request_fingerprint: &str,
    ttl: Duration,
) -> Result<i64, ErrorCode> {
    let ttl_micros = i64::try_from(ttl.as_micros()).map_err(|_| ErrorCode::InvalidInput)?;
    if request_id.is_nil()
        || !valid_key(operation)
        || ttl_micros <= 0
        || request_fingerprint.len() != 64
        || !request_fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(ttl_micros)
}

async fn existing_reservation(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    request_id: Uuid,
    operation: &str,
    request_fingerprint: &str,
) -> Result<Option<ReservationStatus>, ErrorCode> {
    let workspaces: Vec<_> = auth
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect();
    let recovered = sqlx::query_scalar::<_, bool>(
        "SELECT principal_id=$3 AND operation=$4
                  AND (scope_kind='tenant' AND scope_id=$1 OR scope_kind='workspace' AND scope_id=ANY($5))
         FROM control.recovered_usage_keys WHERE tenant_id=$1 AND request_id=$2",
    )
    .bind(auth.tenant_id().0)
    .bind(request_id)
    .bind(auth.principal().0)
    .bind(operation)
    .bind(workspaces)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    if let Some(authorized) = recovered {
        return if authorized {
            Ok(Some(ReservationStatus::FingerprintRetired))
        } else {
            Err(ErrorCode::Conflict)
        };
    }
    if let Some(row) = sqlx::query(
        "SELECT fingerprint_retired_by IS NOT NULL AS retired, status FROM control.usage_reservations \
         WHERE tenant_id = $1 AND request_id = $2 AND principal_id = $3 AND operation = $4 FOR UPDATE")
        .bind(auth.tenant_id().0).bind(request_id).bind(auth.principal().0).bind(operation)
        .fetch_optional(&mut **txn).await.map_err(db_error)? {
        if field::<bool>(&row, "retired")? {
            return Ok(Some(ReservationStatus::FingerprintRetired));
        }
        let fingerprint_matches: bool = sqlx::query_scalar(
            "SELECT request_fingerprint = $5 FROM control.usage_reservations \
             WHERE tenant_id = $1 AND request_id = $2 AND principal_id = $3 AND operation = $4",
        )
        .bind(auth.tenant_id().0).bind(request_id).bind(auth.principal().0).bind(operation)
        .bind(request_fingerprint).fetch_one(&mut **txn).await.map_err(db_error)?;
        if !fingerprint_matches {
            return Err(ErrorCode::Conflict);
        }
        let status = ReservationStatus::parse(&field::<String>(&row, "status")?)?;
        return Ok(Some(status));
    }
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM control.usage_reservations WHERE tenant_id = $1 AND request_id = $2)",
    )
    .bind(auth.tenant_id().0)
    .bind(request_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(None)
}

/// Same reservation SQL for a local business transaction; never commits the caller's work.
pub async fn reserve_bmo_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    request_id: Uuid,
    operation: &str,
    request_fingerprint: &str,
    ttl: Duration,
) -> Result<ReserveResult, ErrorCode> {
    validate_auth(auth)?;
    let ttl_micros = validate_reservation_request(request_id, operation, request_fingerprint, ttl)?;
    bind_tenant(txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("quota-request:{}:{request_id}", auth.tenant_id().0))
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    if let Some(status) =
        existing_reservation(txn, auth, request_id, operation, request_fingerprint).await?
    {
        return Ok(ReserveResult::Existing(status));
    }
    let rows = sqlx::query(
        "SELECT window_start FROM control.quota_windows WHERE tenant_id = $1 AND entitlement_key = $2 \
         AND window_start <= clock_timestamp() AND window_end > clock_timestamp() \
         ORDER BY window_start LIMIT 2 FOR UPDATE")
        .bind(auth.tenant_id().0).bind(BMO_ENTITLEMENT)
        .fetch_all(&mut **txn).await.map_err(db_error)?;
    let start: OffsetDateTime = match rows.as_slice() {
        [row] => field(row, "window_start")?,
        [] => return Err(ErrorCode::QuotaExhausted),
        _ => return Err(ErrorCode::Conflict),
    };
    // Recheck the database clock after any row-lock wait. Numeric arithmetic cannot wrap
    // a corrupt/near-i64-limit counter into an apparent positive allowance.
    let row = sqlx::query(
        "UPDATE control.quota_windows SET reserved = reserved + 1 \
         WHERE tenant_id = $1 AND entitlement_key = $2 AND window_start = $3 \
         AND window_end > clock_timestamp() \
         AND hard_limit::numeric - reserved::numeric - consumed::numeric >= 1 \
         RETURNING window_end, clock_timestamp() AS reserved_at",
    )
    .bind(auth.tenant_id().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::QuotaExhausted)?;
    let reserved_at: OffsetDateTime = field(&row, "reserved_at")?;
    let end: OffsetDateTime = field(&row, "window_end")?;
    let expires_at = reserved_at
        .checked_add(time::Duration::microseconds(ttl_micros))
        .ok_or(ErrorCode::InvalidInput)?
        .min(end);
    let reservation_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO control.usage_reservations \
         (reservation_id, request_id, tenant_id, principal_id, entitlement_key, window_start, \
          operation, request_fingerprint, units, status, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 'RESERVED', $9, $10)",
    )
    .bind(reservation_id)
    .bind(request_id)
    .bind(auth.tenant_id().0)
    .bind(auth.principal().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .bind(operation)
    .bind(request_fingerprint)
    .bind(reserved_at)
    .bind(expires_at)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    if !sqlx::query_scalar::<_, bool>("SELECT clock_timestamp() < $1")
        .bind(expires_at)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)?
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(ReserveResult::Created(QuotaReservation {
        reservation_id,
        request_id,
        tenant_id: auth.tenant_id(),
        principal_id: auth.principal().0,
        expires_at,
        valid_for: (expires_at - reserved_at)
            .try_into()
            .map_err(|_| ErrorCode::Internal)?,
    }))
}

/// Finalization and window counters commit together. Terminal transitions are idempotent
/// and never reopened. An expired reservation is released, not charged after its lease.
pub async fn finish_reservation(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    reservation: &QuotaReservation,
    consume: bool,
) -> Result<ReservationStatus, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — transaction entry for `finish_reservation`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    let status = finish_reservation_in_txn(&mut txn, auth, reservation, consume).await?;
    txn.commit().await.map_err(db_error)?;
    if consume && status != ReservationStatus::Consumed {
        return Err(ErrorCode::Conflict);
    }
    Ok(status)
}

/// Returns the actual terminal status without committing. A caller coupling a business
/// write to quota must require Consumed and roll the entire transaction back otherwise.
pub async fn finish_reservation_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    reservation: &QuotaReservation,
    consume: bool,
) -> Result<ReservationStatus, ErrorCode> {
    validate_auth(auth)?;
    if auth.tenant_id() != reservation.tenant_id || auth.principal().0 != reservation.principal_id {
        return Err(ErrorCode::Forbidden);
    }
    bind_tenant(txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    let row = sqlx::query(
        "SELECT principal_id, request_id, window_start, units, status, expires_at \
         FROM control.usage_reservations WHERE tenant_id = $1 AND reservation_id = $2 FOR UPDATE",
    )
    .bind(auth.tenant_id().0)
    .bind(reservation.reservation_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    if field::<Uuid>(&row, "principal_id")? != auth.principal().0
        || field::<Uuid>(&row, "request_id")? != reservation.request_id
    {
        return Err(ErrorCode::Forbidden);
    }
    let status = ReservationStatus::parse(&field::<String>(&row, "status")?)?;
    let desired = if consume {
        ReservationStatus::Consumed
    } else {
        ReservationStatus::Released
    };
    if status != ReservationStatus::Reserved {
        if status != desired {
            return Err(ErrorCode::Conflict);
        }
        return Ok(status);
    }
    let start: OffsetDateTime = field(&row, "window_start")?;
    let units: i64 = field(&row, "units")?;
    // Serialize with reservation/reaper and window writers before checking lease time.
    sqlx::query("SELECT 1 FROM control.quota_windows WHERE tenant_id = $1 AND entitlement_key = $2 AND window_start = $3 FOR UPDATE")
        .bind(auth.tenant_id().0).bind(BMO_ENTITLEMENT).bind(start)
        .fetch_one(&mut **txn).await.map_err(db_error)?;
    let alive: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(field::<OffsetDateTime>(&row, "expires_at")?)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)?;
    let charge = consume && alive;
    sqlx::query("UPDATE control.quota_windows SET reserved = reserved - $4, consumed = consumed + $5 WHERE tenant_id = $1 AND entitlement_key = $2 AND window_start = $3")
        .bind(auth.tenant_id().0).bind(BMO_ENTITLEMENT).bind(start).bind(units).bind(if charge { units } else { 0 })
        .execute(&mut **txn).await.map_err(db_error)?;
    let finalized = sqlx::query("UPDATE control.usage_reservations SET status = $3, finished_at = clock_timestamp() WHERE tenant_id = $1 AND reservation_id = $2 AND (NOT $4 OR expires_at > clock_timestamp())")
        .bind(auth.tenant_id().0).bind(reservation.reservation_id).bind(if charge { "CONSUMED" } else { "RELEASED" })
        .bind(charge)
        .execute(&mut **txn).await.map_err(db_error)?;
    if finalized.rows_affected() != 1 {
        return Err(ErrorCode::Conflict); // Roll back both counters; the reaper releases it.
    }
    Ok(if charge {
        ReservationStatus::Consumed
    } else {
        ReservationStatus::Released
    })
}

pub struct PgQuotaSweep<'a>(pub &'a MaintenanceDbPool);

impl QuotaSweepPort for PgQuotaSweep<'_> {
    fn horizon_seconds(&self, now_unix: i64) -> Option<i64> {
        quota_window_horizon_seconds(now_unix)
    }

    async fn reap_expired(&self, tenant: TenantId, limit: i32) -> Result<i64, ErrorCode> {
        let reservations = reap_expired(self.0, tenant, limit).await?;
        let remaining =
            i32::try_from(i64::from(limit) - reservations).map_err(|_| ErrorCode::Internal)?;
        // dep: PostgreSQL(role_maintenance) — release the legacy window locks before reaping leases.
        let mut txn = self.0.pool().begin().await.map_err(db_error)?;
        bind_tenant(&mut txn, tenant, None).await?;
        let leases: i64 = sqlx::query_scalar("SELECT control.reap_quota_leases($1, $2)")
            .bind(tenant.0)
            .bind(remaining)
            .fetch_one(&mut *txn)
            .await
            .map_err(db_error)?;
        txn.commit().await.map_err(db_error)?;
        Ok(reservations + leases)
    }

    async fn renew_period(
        &self,
        tenant: TenantId,
        lead: Duration,
        subscription_months: i32,
        limit: i32,
    ) -> Result<i32, ErrorCode> {
        renew_period(self.0, tenant, lead, subscription_months, limit)
            .await
            .map(|renewal| renewal.staged)
    }
}

pub async fn reap_expired(
    pool: &MaintenanceDbPool,
    tenant: TenantId,
    limit: i32,
) -> Result<i64, ErrorCode> {
    if tenant.0.is_nil() || limit <= 0 {
        return Err(ErrorCode::InvalidInput);
    }
    // dep: PostgreSQL(role_maintenance) — transaction entry for `reap_expired`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, tenant, None).await?;
    let reaped = sqlx::query_scalar("SELECT control.reap_quota_reservations($1, $2)")
        .bind(tenant.0)
        .bind(limit)
        .fetch_one(&mut *txn)
        .await
        .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    Ok(reaped)
}

/// What one tenant's renewal call did (Baseline §72.2.1; ADR-0072 D-C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Renewal {
    /// Successor periods this call staged: 0 on a rerun, while one is pending, or for a tenant that does not renew.
    pub staged: i32,
    /// The end of the tenant's latest BMO window; `None` when the tenant does not renew (ADR-0072 D-B). Also recorded
    /// as this tenant's `quota_window_horizon_seconds` input (§41.2, ADR-0072 D-D).
    pub horizon: Option<OffsetDateTime>,
}

/// §72.2.1 / ADR-0072: one tenant's renewal step through the owner door `control.renew_quota_period` (0245). Within
/// `lead` of the current period's end it stages the contiguous next period on the snapshot and issues its window
/// with the snapshot's limit; a `subscription_period` lasts `subscription_months`. Idempotent and serialized with
/// the issuer per tenant; at most `limit` periods per call. A committed call records the tenant's horizon for
/// `quota_window_horizon_seconds` (§41.2, ADR-0072 D-D).
pub async fn renew_period(
    pool: &MaintenanceDbPool,
    tenant: TenantId,
    lead: Duration,
    subscription_months: i32,
    limit: i32,
) -> Result<Renewal, ErrorCode> {
    if tenant.0.is_nil() || subscription_months <= 0 || limit <= 0 {
        return Err(ErrorCode::InvalidInput);
    }
    // dep: PostgreSQL(role_maintenance) — transaction entry for `renew_period`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, tenant, None).await?;
    let row = sqlx::query(
        "SELECT staged, horizon FROM control.renew_quota_period( \
         $1, $2, make_interval(secs => $3), make_interval(months => $4), $5)",
    )
    .bind(tenant.0)
    .bind(BMO_ENTITLEMENT)
    .bind(lead.as_secs_f64())
    .bind(subscription_months)
    .bind(limit)
    .fetch_one(&mut *txn)
    .await
    .map_err(db_error)?;
    let renewal = Renewal {
        staged: field(&row, "staged")?,
        horizon: field(&row, "horizon")?,
    };
    txn.commit().await.map_err(db_error)?;
    record_quota_window_horizon(tenant, renewal.horizon.map(OffsetDateTime::unix_timestamp));
    Ok(renewal)
}

/// `quota_window_horizon_seconds` (§41.2, ADR-0072 D-D): the latest window end (unix seconds) of every renewing
/// tenant the daemon visited. The sample is computed at render time, so a tenant whose renewal stops being
/// visited drifts toward the alert instead of holding a stale value.
struct HorizonByTenant(std::sync::Mutex<std::collections::BTreeMap<Uuid, i64>>);

impl HorizonByTenant {
    fn slot(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<Uuid, i64>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, tenant: Uuid, horizon_unix: Option<i64>) {
        let mut horizons = self.slot();
        match horizon_unix {
            Some(end) => horizons.insert(tenant, end),
            None => horizons.remove(&tenant),
        };
    }
}

static QUOTA_WINDOW_HORIZON_SECONDS: HorizonByTenant =
    HorizonByTenant(std::sync::Mutex::new(std::collections::BTreeMap::new()));

/// Baseline §41.2 `quota_window_horizon_seconds` / §72.2.1, ADR-0072 D-D: records one renewal call's horizon for
/// `tenant` (`None` drops a tenant that no longer renews). The family's only `.set()`; public so the G80-6 witness
/// drives it without a database; the one production caller is [`renew_period`] (`EMIT_HELPERS`, D5).
pub fn record_quota_window_horizon(tenant: TenantId, horizon_unix: Option<i64>) {
    // labels: -
    QUOTA_WINDOW_HORIZON_SECONDS.set(tenant.0, horizon_unix);
}

/// This process's `quota_window_horizon_seconds` at `now_unix`: the smallest recorded horizon minus now; `None`
/// (no sample) until a renewing tenant was visited.
pub fn quota_window_horizon_seconds(now_unix: i64) -> Option<i64> {
    QUOTA_WINDOW_HORIZON_SECONDS
        .slot()
        .values()
        .min()
        .map(|end| end.saturating_sub(now_unix))
}

/// Runtime-pool quota reservation for `remember.begin_batch`. The issuer pool never writes quota.
pub struct PostgresBatchQuota {
    pool: Arc<RuntimeDbPool>,
}

impl PostgresBatchQuota {
    /// Bind the `role_gateway` pool that owns quota windows and usage reservations.
    pub fn new(pool: RuntimeDbPool) -> Self {
        Self {
            pool: Arc::new(pool),
        }
    }

    /// Share the gateway runtime pool. This type never opens the issuer pool.
    pub fn from_shared(pool: Arc<RuntimeDbPool>) -> Self {
        Self { pool }
    }
}

fn batch_fingerprint_ok(fingerprint: &str) -> bool {
    fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn existing_batch_claim(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    request_id: Uuid,
    fingerprint: &str,
) -> Result<Option<BatchQuotaClaim>, ErrorCode> {
    if let Some(row) = sqlx::query(
        "SELECT reservation_id, request_fingerprint, status, expires_at \
         FROM control.usage_reservations \
         WHERE tenant_id = $1 AND request_id = $2 AND principal_id = $3 \
           AND operation = 'remember.begin_batch' FOR UPDATE",
    )
    .bind(auth.tenant_id().0)
    .bind(request_id)
    .bind(auth.principal().0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    {
        let stored: String = row
            .try_get("request_fingerprint")
            .map_err(|_| ErrorCode::Internal)?;
        if stored != fingerprint {
            return Err(ErrorCode::Conflict);
        }
        let status: String = row.try_get("status").map_err(|_| ErrorCode::Internal)?;
        let reservation_id: Uuid = row
            .try_get("reservation_id")
            .map_err(|_| ErrorCode::Internal)?;
        return match status.as_str() {
            "CONSUMED" => Ok(Some(BatchQuotaClaim::AlreadyCharged)),
            "RESERVED" => {
                let expires_at: OffsetDateTime =
                    row.try_get("expires_at").map_err(|_| ErrorCode::Internal)?;
                let alive: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
                    .bind(expires_at)
                    .fetch_one(&mut **txn)
                    .await
                    .map_err(db_error)?;
                if alive {
                    Ok(Some(BatchQuotaClaim::Resume {
                        reservation_id,
                        request_id,
                    }))
                } else {
                    Err(ErrorCode::Conflict)
                }
            }
            _ => Err(ErrorCode::Conflict),
        };
    }
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM control.usage_reservations WHERE tenant_id = $1 AND request_id = $2)",
    )
    .bind(auth.tenant_id().0)
    .bind(request_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(None)
}

async fn finish_batch_reservation(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    reservation_id: Uuid,
    request_id: Uuid,
    consume: bool,
) -> Result<(), ErrorCode> {
    validate_auth(auth)?;
    // dep: PostgreSQL(role_gateway) — transaction entry for batch quota settlement
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    let row = sqlx::query(
        "SELECT principal_id, request_id, window_start, units, status, expires_at \
         FROM control.usage_reservations WHERE tenant_id = $1 AND reservation_id = $2 FOR UPDATE",
    )
    .bind(auth.tenant_id().0)
    .bind(reservation_id)
    .fetch_one(&mut *txn)
    .await
    .map_err(db_error)?;
    if row
        .try_get::<Uuid, _>("principal_id")
        .map_err(|_| ErrorCode::Internal)?
        != auth.principal().0
        || row
            .try_get::<Uuid, _>("request_id")
            .map_err(|_| ErrorCode::Internal)?
            != request_id
    {
        return Err(ErrorCode::Forbidden);
    }
    let status: String = row.try_get("status").map_err(|_| ErrorCode::Internal)?;
    let desired = if consume { "CONSUMED" } else { "RELEASED" };
    if status != "RESERVED" {
        if status != desired {
            return Err(ErrorCode::Conflict);
        }
        txn.commit().await.map_err(db_error)?;
        return Ok(());
    }
    let start: OffsetDateTime = row
        .try_get("window_start")
        .map_err(|_| ErrorCode::Internal)?;
    let units: i64 = row.try_get("units").map_err(|_| ErrorCode::Internal)?;
    sqlx::query(
        "SELECT 1 FROM control.quota_windows WHERE tenant_id = $1 AND entitlement_key = $2 \
         AND window_start = $3 FOR UPDATE",
    )
    .bind(auth.tenant_id().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .fetch_one(&mut *txn)
    .await
    .map_err(db_error)?;
    let expires_at: OffsetDateTime = row.try_get("expires_at").map_err(|_| ErrorCode::Internal)?;
    let alive: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(expires_at)
        .fetch_one(&mut *txn)
        .await
        .map_err(db_error)?;
    let charge = consume && alive;
    sqlx::query(
        "UPDATE control.quota_windows SET reserved = reserved - $4, consumed = consumed + $5 \
         WHERE tenant_id = $1 AND entitlement_key = $2 AND window_start = $3",
    )
    .bind(auth.tenant_id().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .bind(units)
    .bind(if charge { units } else { 0 })
    .execute(&mut *txn)
    .await
    .map_err(db_error)?;
    let finalized = sqlx::query(
        "UPDATE control.usage_reservations SET status = $3, finished_at = clock_timestamp() \
         WHERE tenant_id = $1 AND reservation_id = $2 AND (NOT $4 OR expires_at > clock_timestamp())",
    )
    .bind(auth.tenant_id().0)
    .bind(reservation_id)
    .bind(if charge { "CONSUMED" } else { "RELEASED" })
    .bind(charge)
    .execute(&mut *txn)
    .await
    .map_err(db_error)?;
    if finalized.rows_affected() != 1 {
        return Err(ErrorCode::Conflict);
    }
    txn.commit().await.map_err(db_error)?;
    if consume && !charge {
        return Err(ErrorCode::Conflict);
    }
    Ok(())
}

async fn insert_fresh_batch_reservation(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    request_id: Uuid,
    fingerprint: &str,
    units: i64,
    ttl_micros: i64,
) -> Result<BatchQuotaClaim, ErrorCode> {
    let rows = sqlx::query(
        "SELECT window_start FROM control.quota_windows WHERE tenant_id = $1 AND entitlement_key = $2 \
         AND window_start <= clock_timestamp() AND window_end > clock_timestamp() \
         ORDER BY window_start LIMIT 2 FOR UPDATE",
    )
    .bind(authorization.tenant_id().0)
    .bind(BMO_ENTITLEMENT)
    .fetch_all(&mut **txn)
    .await
    .map_err(db_error)?;
    let start: OffsetDateTime = match rows.as_slice() {
        [row] => row
            .try_get("window_start")
            .map_err(|_| ErrorCode::Internal)?,
        [] => return Err(ErrorCode::QuotaExhausted),
        _ => return Err(ErrorCode::Conflict),
    };
    let row = sqlx::query(
        "UPDATE control.quota_windows SET reserved = reserved + $4 \
         WHERE tenant_id = $1 AND entitlement_key = $2 AND window_start = $3 \
         AND window_end > clock_timestamp() \
         AND hard_limit::numeric - reserved::numeric - consumed::numeric >= $4 \
         RETURNING window_end, clock_timestamp() AS reserved_at",
    )
    .bind(authorization.tenant_id().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .bind(units)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::QuotaExhausted)?;
    let reserved_at: OffsetDateTime = row
        .try_get("reserved_at")
        .map_err(|_| ErrorCode::Internal)?;
    let end: OffsetDateTime = row.try_get("window_end").map_err(|_| ErrorCode::Internal)?;
    let expires_at = reserved_at
        .checked_add(time::Duration::microseconds(ttl_micros))
        .ok_or(ErrorCode::InvalidInput)?
        .min(end);
    let reservation_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO control.usage_reservations \
         (reservation_id, request_id, tenant_id, principal_id, entitlement_key, window_start, \
          operation, request_fingerprint, units, status, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'remember.begin_batch', $7, $8, 'RESERVED', $9, $10)",
    )
    .bind(reservation_id)
    .bind(request_id)
    .bind(authorization.tenant_id().0)
    .bind(authorization.principal().0)
    .bind(BMO_ENTITLEMENT)
    .bind(start)
    .bind(fingerprint)
    .bind(units)
    .bind(reserved_at)
    .bind(expires_at)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    if !sqlx::query_scalar::<_, bool>("SELECT clock_timestamp() < $1")
        .bind(expires_at)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)?
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(BatchQuotaClaim::Fresh {
        reservation_id,
        request_id,
    })
}

#[async_trait::async_trait]
impl BatchQuotaPort for PostgresBatchQuota {
    async fn reserve(
        &self,
        authorization: &AuthorizationScope,
        request_id: Uuid,
        declared_count: u32,
        fingerprint: &str,
        ttl: Duration,
    ) -> Result<BatchQuotaClaim, ErrorCode> {
        validate_auth(authorization)?;
        let ttl_micros = i64::try_from(ttl.as_micros()).map_err(|_| ErrorCode::InvalidInput)?;
        if request_id.is_nil()
            || declared_count == 0
            || declared_count > BATCH_DECLARED_COUNT_MAX
            || ttl_micros <= 0
            || !batch_fingerprint_ok(fingerprint)
        {
            return Err(ErrorCode::InvalidInput);
        }
        let units = i64::from(declared_count);
        // dep: PostgreSQL(role_gateway) — transaction entry for batch quota reservation
        let mut txn = self.pool.pool().begin().await.map_err(db_error)?;
        bind_tenant(
            &mut txn,
            authorization.tenant_id(),
            authorization.user_id().map(|id| id.0),
        )
        .await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!(
                "quota-request:{}:{request_id}",
                authorization.tenant_id().0
            ))
            .execute(&mut *txn)
            .await
            .map_err(db_error)?;
        if let Some(claim) =
            existing_batch_claim(&mut txn, authorization, request_id, fingerprint).await?
        {
            txn.commit().await.map_err(db_error)?;
            return Ok(claim);
        }
        let claim = insert_fresh_batch_reservation(
            &mut txn,
            authorization,
            request_id,
            fingerprint,
            units,
            ttl_micros,
        )
        .await?;
        txn.commit().await.map_err(db_error)?;
        Ok(claim)
    }

    async fn consume(
        &self,
        authorization: &AuthorizationScope,
        reservation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), ErrorCode> {
        finish_batch_reservation(
            self.pool.as_ref(),
            authorization,
            reservation_id,
            request_id,
            true,
        )
        .await
    }

    async fn release(
        &self,
        authorization: &AuthorizationScope,
        reservation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), ErrorCode> {
        finish_batch_reservation(
            self.pool.as_ref(),
            authorization,
            reservation_id,
            request_id,
            false,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::{
        identity::BoundedSet,
        ids::{UserId, WorkspaceId},
    };

    fn dispatch(
        tenant: u128,
        principal: u128,
        workspace: Option<u128>,
    ) -> (AuthorizationScope, ServerUsageDispatch) {
        let tenant_id = TenantId(Uuid::from_u128(tenant));
        let principal_id = PrincipalId(Uuid::from_u128(principal));
        let workspace_id = workspace.map(|id| WorkspaceId(Uuid::from_u128(id)));
        let allowed = match workspace_id {
            Some(id) => BoundedSet::new([id]).unwrap(),
            None => BoundedSet::new([]).unwrap(),
        };
        let auth = AuthorizationScope::new(
            tenant_id,
            principal_id,
            Some(UserId(Uuid::from_u128(principal))),
            allowed,
        );
        let original = ServerUsageDispatch::mint(&auth, workspace_id, "remember.put").unwrap();
        (auth, original)
    }

    fn reservation_for(auth: &AuthorizationScope, request_id: Uuid) -> QuotaReservation {
        QuotaReservation {
            reservation_id: Uuid::from_u128(0x74),
            request_id,
            tenant_id: auth.tenant_id(),
            principal_id: auth.principal().0,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            valid_for: Duration::from_secs(60),
        }
    }

    #[test]
    fn authorize_usage_redispatch_accepts_matching_scope() {
        let (auth, original) = dispatch(1, 2, Some(3));
        assert_eq!(authorize_usage_redispatch(&auth, &original), Ok(()));
    }

    #[test]
    fn authorize_usage_redispatch_rejects_foreign_tenant_before_lookup() {
        let (_, original) = dispatch(1, 2, Some(3));
        let (auth, _) = dispatch(9, 2, Some(3));
        assert_eq!(
            authorize_usage_redispatch(&auth, &original),
            Err(ErrorCode::TenantBoundary)
        );
    }

    #[test]
    fn authorize_usage_redispatch_rejects_foreign_principal_before_lookup() {
        let (_, original) = dispatch(1, 2, Some(3));
        let (auth, _) = dispatch(1, 8, Some(3));
        assert_eq!(
            authorize_usage_redispatch(&auth, &original),
            Err(ErrorCode::Forbidden)
        );
    }

    #[test]
    fn authorize_usage_redispatch_rejects_revoked_workspace_before_lookup() {
        let (_, original) = dispatch(1, 2, Some(3));
        let auth = AuthorizationScope::new(
            original.tenant_id(),
            original.principal_id(),
            Some(UserId(Uuid::from_u128(2))),
            BoundedSet::new([]).unwrap(),
        );
        assert_eq!(
            authorize_usage_redispatch(&auth, &original),
            Err(ErrorCode::Forbidden)
        );
    }

    #[test]
    fn server_usage_dispatch_mint_rejects_invalid_origin_workspace_and_operation() {
        let (auth, _) = dispatch(1, 2, Some(3));
        let nil = AuthorizationScope::new(
            TenantId(Uuid::nil()),
            PrincipalId(Uuid::from_u128(2)),
            None,
            BoundedSet::new([]).unwrap(),
        );
        assert_eq!(
            ServerUsageDispatch::mint(&nil, None, "remember.put").unwrap_err(),
            ErrorCode::Unauthorized
        );
        assert_eq!(
            ServerUsageDispatch::mint(&auth, Some(WorkspaceId(Uuid::from_u128(4))), "remember.put")
                .unwrap_err(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            ServerUsageDispatch::mint(&auth, Some(WorkspaceId(Uuid::from_u128(3))), "")
                .unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn server_usage_dispatch_mint_seals_origin_identity_and_issues_request_id() {
        let (auth, original) = dispatch(1, 2, Some(3));
        assert!(!original.request_id().is_nil());
        assert_eq!(original.tenant_id(), auth.tenant_id());
        assert_eq!(original.principal_id(), auth.principal());
        assert_eq!(
            original.workspace_id(),
            Some(WorkspaceId(Uuid::from_u128(3)))
        );
        assert_eq!(original.operation(), "remember.put");
        let again =
            ServerUsageDispatch::mint(&auth, original.workspace_id(), "remember.put").unwrap();
        assert_ne!(again.request_id(), original.request_id());
    }

    #[test]
    fn server_usage_dispatch_from_reservation_recovers_server_request_id() {
        let (auth, _) = dispatch(1, 2, Some(3));
        let request_id = Uuid::from_u128(0x73);
        let reservation = reservation_for(&auth, request_id);
        let recovered = ServerUsageDispatch::from_reservation(
            &auth,
            &reservation,
            Some(WorkspaceId(Uuid::from_u128(3))),
            "remember.put",
        )
        .unwrap();
        assert_eq!(recovered.request_id(), request_id);
        let (foreign, _) = dispatch(9, 2, Some(3));
        assert_eq!(
            ServerUsageDispatch::from_reservation(
                &foreign,
                &reservation,
                Some(WorkspaceId(Uuid::from_u128(3))),
                "remember.put",
            )
            .unwrap_err(),
            ErrorCode::TenantBoundary
        );
    }

    #[test]
    fn authorize_usage_redispatch_rejects_nil_current_identity() {
        let (_, original) = dispatch(1, 2, Some(3));
        let auth = AuthorizationScope::new(
            TenantId(Uuid::nil()),
            PrincipalId(Uuid::from_u128(2)),
            None,
            BoundedSet::new([]).unwrap(),
        );
        assert_eq!(
            authorize_usage_redispatch(&auth, &original),
            Err(ErrorCode::Unauthorized)
        );
    }
}
