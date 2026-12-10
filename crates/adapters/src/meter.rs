//! `adapters::meter` — caller-transaction metering for boot-fenced quota slots.
//! Depends-on: crates=[humaux-domain, sqlx, time, tokio, uuid]; services=[PostgreSQL(role_gateway) x=[control.claim_quota_lease, control.pin_lease_plan, control.route_pin_charge, control.spend_quota_lease]]; env=[]; modules=[adapters::postgres, adapters::quota_repo, domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::context_repo, tests]
//! Invariants: [the spend door joins the caller's transaction; a replay does not authorize work]
//! Spec: Baseline §72.2.1

use std::{collections::HashMap, sync::LazyLock, time::Duration};

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope, ids::TenantId};
use time::OffsetDateTime;
use tokio::sync::Mutex;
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

const CACHE_SHARDS: usize = 32;
const MAX_LEASES_PER_SHARD: usize = 256;

struct CachedLease {
    plan_version: Uuid,
    lease: Lease,
    next_slot: i32,
}

pub(crate) struct PinSlot {
    plan_version: Uuid,
    slot: Slot,
}

impl PinSlot {
    pub(crate) fn expires_at(&self) -> OffsetDateTime {
        self.slot.lease.expires_at
    }
}

struct LeaseCache {
    boot: Uuid,
    tenants: [Mutex<HashMap<TenantId, CachedLease>>; CACHE_SHARDS],
}

static PIN_LEASES: LazyLock<LeaseCache> = LazyLock::new(|| LeaseCache {
    boot: Uuid::now_v7(),
    tenants: std::array::from_fn(|_| Mutex::new(HashMap::new())),
});

/// Fetch version and window from the owner projection. A historical tenant without
/// proven provenance stays on the existing reservation path.
pub(crate) async fn pin_slot(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    ttl: Duration,
) -> Result<Option<PinSlot>, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — projected facts for the already-issued window.
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    let row = sqlx::query(
        "SELECT plan_version_id, window_start, clock_timestamp() AS observed_at \
         FROM control.pin_lease_plan($1)",
    )
    .bind(auth.tenant_id().0)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    let Some(row) = row else { return Ok(None) };
    let plan_version = field(&row, "plan_version_id")?;
    let window_start = field(&row, "window_start")?;
    let observed_at = field(&row, "observed_at")?;
    PIN_LEASES
        .slot(pool, auth, plan_version, window_start, observed_at, ttl)
        .await
        .map(Some)
}

impl LeaseCache {
    async fn slot(
        &self,
        pool: &RuntimeDbPool,
        auth: &AuthorizationScope,
        plan_version: Uuid,
        window_start: OffsetDateTime,
        observed_at: OffsetDateTime,
        ttl: Duration,
    ) -> Result<PinSlot, ErrorCode> {
        let tenant = auth.tenant_id();
        let shard = (tenant.0.as_u128() % CACHE_SHARDS as u128) as usize;
        let mut cache = self.tenants[shard].lock().await;
        if let Some(entry) = cache.get_mut(&tenant)
            && entry.plan_version == plan_version
            && entry.lease.window_start == window_start
            && entry.lease.expires_at > observed_at
            && entry.next_slot < entry.lease.granted_slots
        {
            let slot = entry.lease.slot(entry.next_slot)?;
            entry.next_slot += 1;
            return Ok(PinSlot { plan_version, slot });
        }
        cache.remove(&tenant);
        if cache.len() == MAX_LEASES_PER_SHARD {
            cache.retain(|_, entry| entry.lease.expires_at > observed_at);
            if cache.len() == MAX_LEASES_PER_SHARD {
                return Err(ErrorCode::DependencyUnavailable);
            }
        }
        let lease = claim(pool, auth, Uuid::now_v7(), self.boot, plan_version, ttl).await?;
        if lease.window_start != window_start {
            return Err(ErrorCode::Conflict);
        }
        let slot = lease.slot(0)?;
        cache.insert(
            tenant,
            CachedLease {
                plan_version,
                lease,
                next_slot: 1,
            },
        );
        Ok(PinSlot { plan_version, slot })
    }
}

/// Coordinate with the legacy ledger under its original request key; once a lease
/// charge exists, retry cannot enter either ledger or the business mutation.
pub(crate) async fn spend_pin_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    lease: Option<&PinSlot>,
    identity: OperationIdentity<'_>,
) -> Result<bool, ErrorCode> {
    let use_lease: bool = sqlx::query_scalar("SELECT control.route_pin_charge($1,$2,$3,$4)")
        .bind(auth.tenant_id().0)
        .bind(identity.id)
        .bind(lease.map(|pin| pin.plan_version))
        .bind(lease.map(|pin| pin.slot.lease.window_start))
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)?;
    if !use_lease {
        return Ok(false);
    }
    let pin = lease.ok_or(ErrorCode::Internal)?;
    match spend_in_txn(txn, auth, &pin.slot, identity, ChargeClass::Ordinary).await? {
        SpendResult::Inserted(_) => Ok(true),
        SpendResult::Existing(_) => Err(ErrorCode::Conflict),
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
