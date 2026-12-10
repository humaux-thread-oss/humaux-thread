//! `adapters::meter` — caller-transaction metering for boot-fenced quota slots.
//! Depends-on: crates=[humaux-domain, sqlx, time, uuid]; services=[PostgreSQL(role_gateway) x=[control.claim_quota_lease, control.spend_quota_lease]]; env=[]; modules=[adapters::postgres, adapters::quota_repo, domain::error, domain::identity]
//! Called-by: [tests]
//! Invariants: [the spend door joins the caller's transaction; a replay does not authorize work]
//! Spec: Baseline §72.2.1

use std::time::Duration;

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    postgres::RuntimeDbPool,
    quota_repo::{bind_tenant, db_error, field, validate_auth},
};

type Txn<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    id: Uuid,
    boot: Uuid,
    pub window_start: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub granted_slots: i32,
    fence: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct Slot {
    lease: Lease,
    index: i32,
}

impl Lease {
    pub fn slot(self, index: i32) -> Result<Slot, ErrorCode> {
        if !(0..self.granted_slots).contains(&index) {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Slot { lease: self, index })
    }
}

pub struct OperationIdentity<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub fingerprint: &'a str,
    pub authorization_epoch: i64,
}

pub enum ChargeClass {
    Ordinary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendResult {
    Inserted(Uuid),
    /// A replay never permits re-executing the business operation.
    Existing(Uuid),
}

pub async fn claim(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    claim_id: Uuid,
    boot: Uuid,
    plan_version: Uuid,
    ttl: Duration,
) -> Result<Lease, ErrorCode> {
    validate_auth(auth)?;
    if claim_id.is_nil() || boot.is_nil() || plan_version.is_nil() {
        return Err(ErrorCode::InvalidInput);
    }
    let ttl = i32::try_from(ttl.as_millis()).map_err(|_| ErrorCode::InvalidInput)?;
    // dep: PostgreSQL(role_gateway) — claim commits the reserved block before its slots are used.
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    let row = sqlx::query(
        "SELECT lease_id, gateway_boot_id, window_start, expires_at, granted_slots, fence_generation \
         FROM control.claim_quota_lease($1,$2,$3,$4,$5)",
    )
    .bind(auth.tenant_id().0)
    .bind(claim_id)
    .bind(boot)
    .bind(ttl)
    .bind(plan_version)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::QuotaExhausted)?;
    let lease = Lease {
        id: field(&row, "lease_id")?,
        boot: field(&row, "gateway_boot_id")?,
        window_start: field(&row, "window_start")?,
        expires_at: field(&row, "expires_at")?,
        granted_slots: field(&row, "granted_slots")?,
        fence: field(&row, "fence_generation")?,
    };
    txn.commit().await.map_err(db_error)?;
    Ok(lease)
}

/// Requires the business transaction's existing tenant scope. The caller commits the
/// business effect and journal together, and treats Existing as a replay.
pub async fn spend_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    slot: &Slot,
    identity: OperationIdentity<'_>,
    ChargeClass::Ordinary: ChargeClass,
) -> Result<SpendResult, ErrorCode> {
    validate_auth(auth)?;
    if identity.id.is_nil() {
        return Err(ErrorCode::InvalidInput);
    }
    let row = sqlx::query(
        "SELECT event_id, inserted FROM control.spend_quota_lease($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(auth.tenant_id().0)
    .bind(slot.lease.id)
    .bind(slot.lease.boot)
    .bind(slot.lease.fence)
    .bind(slot.lease.window_start)
    .bind(slot.index)
    .bind(identity.id)
    .bind(identity.name)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    let id = field(&row, "event_id")?;
    Ok(if field(&row, "inserted")? {
        SpendResult::Inserted(id)
    } else {
        SpendResult::Existing(id)
    })
}
