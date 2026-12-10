//! `adapters::meter` — caller-transaction metering for boot-fenced quota slots.
//! Depends-on: crates=[humaux-domain, sqlx, time, tokio, uuid]; services=[PostgreSQL(role_gateway) x=[control.binding_lease_plan, control.claim_quota_lease, control.finish_memory_get_slot, control.hold_memory_get_slot, control.read_memory_get_slot, control.route_pin_charge, control.spend_quota_lease]]; env=[]; modules=[adapters::postgres, adapters::quota_repo, domain::error, domain::identity]
//! Called-by: [adapters::audited_read_quota, adapters::context_repo, adapters::distill_repo, adapters::postgres::governance_meter, tests]
//! Invariants: [the spend door joins the caller's transaction; a replay does not authorize work]
//! Spec: Baseline §72.2.1

use std::{
    collections::HashMap,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};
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

#[derive(Clone, Copy)]
struct LeaseTerms {
    plan_version: Uuid,
    window_start: OffsetDateTime,
    observed_at: OffsetDateTime,
}

impl CachedLease {
    fn available(&self, terms: LeaseTerms) -> bool {
        self.plan_version == terms.plan_version
            && self.lease.window_start == terms.window_start
            && self.lease.expires_at > terms.observed_at
            && self.next_slot < self.lease.granted_slots
    }

    fn take(&mut self, terms: LeaseTerms) -> Option<Slot> {
        if !self.available(terms) {
            return None;
        }
        let slot = self.lease.slot(self.next_slot).ok()?;
        self.next_slot += 1;
        Some(slot)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BindingSlot {
    plan_version: Uuid,
    slot: Slot,
}

impl BindingSlot {
    pub(crate) fn expires_at(&self) -> OffsetDateTime {
        self.slot.lease.expires_at
    }
}

struct LeaseCache {
    boot: Uuid,
    tenants: [Mutex<HashMap<Uuid, CachedLease>>; CACHE_SHARDS],
    released_reads: [Mutex<Vec<(Uuid, BindingSlot)>>; CACHE_SHARDS],
}

static BINDING_LEASES: LazyLock<LeaseCache> = LazyLock::new(|| LeaseCache {
    boot: Uuid::now_v7(),
    tenants: std::array::from_fn(|_| Mutex::new(HashMap::new())),
    released_reads: std::array::from_fn(|_| Mutex::new(Vec::new())),
});

/// Fetch the owner-projected lease terms only for a fresh operation. Historical plans
/// and prior reservation keys stay on the reservation path.
pub(crate) async fn binding_slot(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    request_id: Uuid,
    ttl: Duration,
) -> Result<Option<BindingSlot>, ErrorCode> {
    let Some(terms) = projected_lease_terms(pool, auth, request_id).await? else {
        return Ok(None);
    };
    BINDING_LEASES.slot(pool, auth, terms, ttl).await.map(Some)
}

pub(crate) async fn read_slot(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    request_id: Uuid,
    ttl: Duration,
) -> Result<Option<BindingSlot>, ErrorCode> {
    let Some(terms) = projected_lease_terms(pool, auth, request_id).await? else {
        return Ok(None);
    };
    let tenant = auth.tenant_id().0;
    {
        let mut released = BINDING_LEASES.released_reads[lease_shard(tenant)]
            .lock()
            .await;
        released.retain(|(_, binding)| binding.expires_at() > terms.observed_at);
        if let Some(index) = released.iter().position(|(id, binding)| {
            *id == tenant
                && binding.plan_version == terms.plan_version
                && binding.slot.lease.window_start == terms.window_start
        }) {
            return Ok(Some(released.swap_remove(index).1));
        }
    }
    BINDING_LEASES.slot(pool, auth, terms, ttl).await.map(Some)
}

pub(crate) async fn return_read_slot(
    auth: &AuthorizationScope,
    binding: BindingSlot,
    returned: &AtomicBool,
) {
    let tenant = auth.tenant_id().0;
    let mut released = BINDING_LEASES.released_reads[lease_shard(tenant)]
        .lock()
        .await;
    if !returned.swap(true, Ordering::Relaxed) {
        released.push((tenant, binding));
    }
}

fn lease_shard(tenant: Uuid) -> usize {
    (tenant.as_u128() % CACHE_SHARDS as u128) as usize
}

async fn projected_lease_terms(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    request_id: Uuid,
) -> Result<Option<LeaseTerms>, ErrorCode> {
    // dep: PostgreSQL(role_gateway) — projected facts for the already-issued window.
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
    let terms = lease_terms(&mut txn, auth, request_id).await?;
    txn.commit().await.map_err(db_error)?;
    Ok(terms)
}

async fn lease_terms(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    request_id: Uuid,
) -> Result<Option<LeaseTerms>, ErrorCode> {
    let row = sqlx::query(
        "SELECT plan_version_id, window_start, clock_timestamp() AS observed_at \
         FROM control.binding_lease_plan($1,$2)",
    )
    .bind(auth.tenant_id().0)
    .bind(request_id)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    row.map(|row| {
        Ok(LeaseTerms {
            plan_version: field(&row, "plan_version_id")?,
            window_start: field(&row, "window_start")?,
            observed_at: field(&row, "observed_at")?,
        })
    })
    .transpose()
}

impl LeaseCache {
    fn shard(&self, tenant: Uuid) -> &Mutex<HashMap<Uuid, CachedLease>> {
        &self.tenants[lease_shard(tenant)]
    }

    async fn slot(
        &self,
        pool: &RuntimeDbPool,
        auth: &AuthorizationScope,
        terms: LeaseTerms,
        ttl: Duration,
    ) -> Result<BindingSlot, ErrorCode> {
        let tenant = auth.tenant_id().0;
        let mut cache = self.shard(tenant).lock().await;
        let plan_version = terms.plan_version;
        if let Some(slot) = cache.get_mut(&tenant).and_then(|entry| entry.take(terms)) {
            return Ok(BindingSlot { plan_version, slot });
        }
        cache.remove(&tenant);
        if cache.len() == MAX_LEASES_PER_SHARD {
            cache.retain(|_, entry| entry.lease.expires_at > terms.observed_at);
            if cache.len() == MAX_LEASES_PER_SHARD {
                return Err(ErrorCode::DependencyUnavailable);
            }
        }
        let lease = claim(pool, auth, Uuid::now_v7(), self.boot, plan_version, ttl).await?;
        if lease.window_start != terms.window_start {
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
        Ok(BindingSlot { plan_version, slot })
    }
}

pub(crate) struct CandidateLeaseSpend {
    pub(crate) event_id: Uuid,
    pub(crate) expires_at: OffsetDateTime,
    new_block: Option<(LeaseTerms, Lease)>,
}

impl CandidateLeaseSpend {
    pub(crate) fn cache_after_commit(self, auth: &AuthorizationScope) {
        let Some((terms, lease)) = self.new_block else {
            return;
        };
        let tenant = auth.tenant_id().0;
        let Ok(mut cache) = BINDING_LEASES.shard(tenant).try_lock() else {
            return;
        };
        if cache
            .get(&tenant)
            .is_some_and(|entry| entry.available(terms))
        {
            return;
        }
        if cache.len() < MAX_LEASES_PER_SHARD || cache.contains_key(&tenant) {
            cache.insert(
                tenant,
                CachedLease {
                    plan_version: terms.plan_version,
                    lease,
                    next_slot: 1,
                },
            );
        }
    }
}

/// The caller already holds the candidate row and has consumed its token. A cold claim
/// joins the same transaction; the unused block becomes visible to the cache only on commit.
pub(crate) async fn spend_candidate_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    identity: OperationIdentity<'_>,
    ttl: Duration,
) -> Result<Option<CandidateLeaseSpend>, ErrorCode> {
    let terms = lease_terms(txn, auth, identity.id).await?;
    if !route_lease_in_txn(
        txn,
        auth,
        identity.id,
        terms.map(|t| (t.plan_version, t.window_start)),
    )
    .await?
    {
        return Ok(None);
    }
    let terms = terms.ok_or(ErrorCode::Internal)?;
    // Never wait on a cache lock while holding a DB connection. The binding path can
    // hold the shard lock while it obtains a connection for its separately committed claim.
    let cached = BINDING_LEASES
        .shard(auth.tenant_id().0)
        .try_lock()
        .ok()
        .and_then(|mut cache| {
            cache
                .get_mut(&auth.tenant_id().0)
                .and_then(|entry| entry.take(terms))
        });
    let (slot, new_block) = if let Some(slot) = cached {
        (slot, None)
    } else {
        let lease = claim_in_txn(
            txn,
            auth,
            Uuid::now_v7(),
            BINDING_LEASES.boot,
            terms.plan_version,
            i32::try_from(ttl.as_millis()).map_err(|_| ErrorCode::InvalidInput)?,
        )
        .await?;
        if lease.window_start != terms.window_start {
            return Err(ErrorCode::Conflict);
        }
        (lease.slot(0)?, Some((terms, lease)))
    };
    let event_id = charge_slot(txn, auth, &slot, identity).await?;
    Ok(Some(CandidateLeaseSpend {
        event_id,
        expires_at: slot.lease.expires_at,
        new_block,
    }))
}

async fn route_lease_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    request_id: Uuid,
    terms: Option<(Uuid, OffsetDateTime)>,
) -> Result<bool, ErrorCode> {
    sqlx::query_scalar("SELECT control.route_pin_charge($1,$2,$3,$4)")
        .bind(auth.tenant_id().0)
        .bind(request_id)
        .bind(terms.map(|(plan, _)| plan))
        .bind(terms.map(|(_, start)| start))
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)
}

async fn charge_slot(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    slot: &Slot,
    identity: OperationIdentity<'_>,
) -> Result<Uuid, ErrorCode> {
    match spend_in_txn(txn, auth, slot, identity, ChargeClass::Ordinary).await? {
        SpendResult::Inserted(event_id) => Ok(event_id),
        SpendResult::Existing(_) => Err(ErrorCode::Conflict),
    }
}

/// Coordinate with the legacy ledger under its original request key; once a lease
/// charge exists, retry cannot enter either ledger or the business mutation.
pub(crate) async fn spend_binding_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    lease: Option<&BindingSlot>,
    identity: OperationIdentity<'_>,
) -> Result<bool, ErrorCode> {
    let terms = lease.map(|binding| (binding.plan_version, binding.slot.lease.window_start));
    if !route_lease_in_txn(txn, auth, identity.id, terms).await? {
        return Ok(false);
    }
    let binding = lease.ok_or(ErrorCode::Internal)?;
    charge_slot(txn, auth, &binding.slot, identity).await?;
    Ok(true)
}

pub struct OperationIdentity<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub fingerprint: &'a str,
    pub authorization_epoch: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryGetLeaseState {
    Held,
    Consumed,
    Released,
}

impl MemoryGetLeaseState {
    pub const ALL: [Self; 3] = [Self::Held, Self::Consumed, Self::Released];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Held => "HELD",
            Self::Consumed => "CONSUMED",
            Self::Released => "RELEASED",
        }
    }

    fn parse(row: &sqlx::postgres::PgRow) -> Result<Self, ErrorCode> {
        let state: String = field(row, "state")?;
        Self::ALL
            .into_iter()
            .find(|item| item.as_str() == state)
            .ok_or(ErrorCode::Internal)
    }
}

pub(crate) struct ReadSlotDecision {
    pub(crate) state: MemoryGetLeaseState,
    pub(crate) event: Option<Uuid>,
    pub(crate) transitioned: bool,
}

pub(crate) struct ReadSlotStatus {
    pub(crate) state: MemoryGetLeaseState,
    pub(crate) event: Option<Uuid>,
    pub(crate) reusable: bool,
}

pub(crate) async fn hold_read_slot(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    identity: OperationIdentity<'_>,
    binding: BindingSlot,
    audit: Uuid,
) -> Result<(Uuid, Duration), ErrorCode> {
    let slot = binding.slot;
    let row = sqlx::query(
        "SELECT plan_version_id,expires_at,observed_at FROM control.hold_memory_get_slot(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .bind(slot.lease.id)
    .bind(slot.lease.boot)
    .bind(slot.lease.fence)
    .bind(slot.lease.window_start)
    .bind(slot.index)
    .bind(audit)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    let plan = field(&row, "plan_version_id")?;
    let expires: OffsetDateTime = field(&row, "expires_at")?;
    let observed: OffsetDateTime = field(&row, "observed_at")?;
    if plan != binding.plan_version || expires != binding.expires_at() {
        return Err(ErrorCode::Conflict);
    }
    Ok((
        plan,
        Duration::try_from(expires - observed).map_err(|_| ErrorCode::Conflict)?,
    ))
}

pub(crate) async fn finish_read_slot(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    identity: OperationIdentity<'_>,
    binding: BindingSlot,
    consume: bool,
    audit: Uuid,
) -> Result<ReadSlotDecision, ErrorCode> {
    let slot = binding.slot;
    let row = sqlx::query(
        "SELECT state,event_id,transitioned FROM control.finish_memory_get_slot(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .bind(slot.lease.id)
    .bind(slot.lease.boot)
    .bind(slot.lease.fence)
    .bind(slot.lease.window_start)
    .bind(slot.index)
    .bind(consume)
    .bind(audit)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(ReadSlotDecision {
        state: MemoryGetLeaseState::parse(&row)?,
        event: field(&row, "event_id")?,
        transitioned: field(&row, "transitioned")?,
    })
}

pub(crate) async fn read_slot_status(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    identity: OperationIdentity<'_>,
    expected: BindingSlot,
) -> Result<Option<ReadSlotStatus>, ErrorCode> {
    let row = sqlx::query(
        "SELECT state,event_id,reusable,lease_id,gateway_boot_id,fence_generation,window_start,slot
           FROM control.read_memory_get_slot($1,$2,$3,$4,$5)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    let Some(row) = row else { return Ok(None) };
    let slot = expected.slot;
    let actual: (Uuid, Uuid, i64, OffsetDateTime, i32) = (
        field(&row, "lease_id")?,
        field(&row, "gateway_boot_id")?,
        field(&row, "fence_generation")?,
        field(&row, "window_start")?,
        field(&row, "slot")?,
    );
    if actual
        != (
            slot.lease.id,
            slot.lease.boot,
            slot.lease.fence,
            slot.lease.window_start,
            slot.index,
        )
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(Some(ReadSlotStatus {
        state: MemoryGetLeaseState::parse(&row)?,
        event: field(&row, "event_id")?,
        reusable: field(&row, "reusable")?,
    }))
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
    let lease = claim_in_txn(&mut txn, auth, claim_id, boot, plan_version, ttl).await?;
    txn.commit().await.map_err(db_error)?;
    Ok(lease)
}

async fn claim_in_txn(
    txn: &mut Txn<'_>,
    auth: &AuthorizationScope,
    claim_id: Uuid,
    boot: Uuid,
    plan_version: Uuid,
    ttl_ms: i32,
) -> Result<Lease, ErrorCode> {
    let row = sqlx::query(
        "SELECT lease_id, gateway_boot_id, window_start, expires_at, granted_slots, fence_generation \
         FROM control.claim_quota_lease($1,$2,$3,$4,$5)",
    )
    .bind(auth.tenant_id().0)
    .bind(claim_id)
    .bind(boot)
    .bind(ttl_ms)
    .bind(plan_version)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::QuotaExhausted)?;
    Ok(Lease {
        id: field(&row, "lease_id")?,
        boot: field(&row, "gateway_boot_id")?,
        window_start: field(&row, "window_start")?,
        expires_at: field(&row, "expires_at")?,
        granted_slots: field(&row, "granted_slots")?,
        fence: field(&row, "fence_generation")?,
    })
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
