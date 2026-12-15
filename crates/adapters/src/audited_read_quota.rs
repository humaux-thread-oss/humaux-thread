//! `adapters::audited_read_quota` — PG binding for the commercial read port and its §77 audit envelope.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx, tokio]; services=[PostgreSQL(role_gateway) x=[control.finish_memory_read_slot, control.hold_memory_read_slot, control.lookup_memory_read_slot]]; env=[]; modules=[adapters::meter, adapters::postgres, adapters::quota_repo, adapters::request_guard_repo, application::read_quota, domain::audit, domain::error, domain::identity]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [commits each quota transition and its quota audit in one transaction]
//! Spec: Baseline §72.2.1; §77; ADR-0130 D2/D5

use crate::{
    meter::{self, BindingSlot, OperationIdentity},
    postgres::RuntimeDbPool,
    quota_repo::{self, QuotaReservation, ReservationStatus, ReserveResult, field},
    request_guard_repo::{self, AuditTenant, audit_event_insert_in_txn, db_error},
};
use humaux_application::read_quota::{
    QuotaPolicyFacts, ReadQuotaStore, ReadReservationRequest, ReservationLease,
};
use humaux_domain::{
    audit::{AuditEvent, AuditEventId, McpAuditAction},
    error::ErrorCode,
    identity::AuthorizationScope,
};
use sqlx::{
    Postgres, Transaction,
    types::{Uuid, time::OffsetDateTime},
};
use std::{sync::atomic::AtomicBool, time::Duration};
use tokio::time::{Instant, timeout, timeout_at};

/// Server-resolved operations eligible for a projected read lease (§72.2.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryReadOperation {
    Get,
    Enumerate,
    Grep,
    ContextAssemble,
    ContinuityGet,
    ExperienceLookup,
    RecallSearch,
    ArtifactGet,
}

impl MemoryReadOperation {
    pub const ALL: [Self; 8] = [
        Self::Get,
        Self::Enumerate,
        Self::Grep,
        Self::ContextAssemble,
        Self::ContinuityGet,
        Self::ExperienceLookup,
        Self::RecallSearch,
        Self::ArtifactGet,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "memory.get",
            Self::Enumerate => "memory.enumerate",
            Self::Grep => "memory.grep",
            Self::ContextAssemble => "context.assemble",
            Self::ContinuityGet => "continuity.get",
            Self::ExperienceLookup => "experience_lookup.lookup",
            Self::RecallSearch => "recall.search",
            Self::ArtifactGet => "artifact.get",
        }
    }
}

/// Request-scoped access to the existing runtime pool.
pub struct PostgresReadQuota<'a> {
    pool: &'a RuntimeDbPool,
    use_memory_read_leases: bool,
}

impl<'a> PostgresReadQuota<'a> {
    /// Wire the runtime pool at bootstrap.
    pub fn new(pool: &'a RuntimeDbPool, use_memory_read_leases: bool) -> Self {
        Self {
            pool,
            use_memory_read_leases,
        }
    }

    /// Reserve on the projected plan. An unprojected legacy window stays on its existing path.
    pub async fn reserve_memory_get(
        &self,
        auth: &AuthorizationScope,
        request: &ReadReservationRequest<'_>,
        audit: &AuditEvent,
    ) -> Result<Option<ReadLeaseHold>, ErrorCode> {
        self.reserve_memory_read(auth, request, audit, MemoryReadOperation::Get)
            .await
    }

    async fn reserve_memory_read(
        &self,
        auth: &AuthorizationScope,
        request: &ReadReservationRequest<'_>,
        audit: &AuditEvent,
        operation: MemoryReadOperation,
    ) -> Result<Option<ReadLeaseHold>, ErrorCode> {
        let id = validate_request_audit(auth, audit, McpAuditAction::McpQuotaReserved)?;
        if request.operation != operation.as_str()
            || audit.resource_id != request.operation
            || audit.result != "OK"
            || request.authorization_epoch < 0
            || request.fingerprint.len() != 64
            || !request
                .fingerprint
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ErrorCode::InvalidInput);
        }
        let deadline = Instant::now() + request.timeout;
        let identity = OperationIdentity {
            id,
            name: operation.as_str(),
            fingerprint: request.fingerprint,
            authorization_epoch: request.authorization_epoch,
        };
        // A retry for an existing hold must not take a slot released for another request.
        if self
            .read_back(auth, &identity, None, deadline)
            .await?
            .is_some()
        {
            return Err(ErrorCode::Conflict);
        }
        let binding = timeout_at(deadline, meter::read_slot(self.pool, auth, id, request.ttl))
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)??;
        let Some(binding) = binding else {
            return Ok(None);
        };
        let (txn, hold) = timeout_at(
            deadline,
            self.prepare_hold(auth, &identity, audit, operation, binding),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)??;
        if !matches!(timeout_at(deadline, txn.commit()).await, Ok(Ok(()))) {
            let status = self
                .read_back(auth, &hold.identity(), Some(hold.binding), deadline)
                .await?;
            if !matches!(status, Some(s) if s.state == MemoryGetLeaseState::Held) {
                return Err(ErrorCode::DependencyUnavailable);
            }
        }
        Ok(Some(hold))
    }

    async fn prepare_hold(
        &self,
        auth: &AuthorizationScope,
        identity: &OperationIdentity<'_>,
        audit: &AuditEvent,
        operation: MemoryReadOperation,
        binding: BindingSlot,
    ) -> Result<(Transaction<'_, Postgres>, ReadLeaseHold), ErrorCode> {
        // dep: PostgreSQL(role_gateway) — the held slot and its RESERVED audit share one commit.
        let mut txn = self.pool.pool().begin().await.map_err(db_error)?;
        quota_repo::bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
        let (plan, valid_for) =
            hold_read_slot(&mut txn, auth, identity, binding, audit.event_id.0).await?;
        let mut audit = audit.clone();
        audit.metadata.insert("plan", plan.to_string())?;
        audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), &audit).await?;
        Ok((
            txn,
            ReadLeaseHold {
                id: identity.id,
                operation,
                plan,
                binding,
                valid_for,
                fingerprint: identity.fingerprint.to_owned(),
                authorization_epoch: identity.authorization_epoch,
                returned: AtomicBool::new(false),
            },
        ))
    }

    /// Read by trusted request identity and require the exact slot when reconciling a COMMIT.
    async fn read_back(
        &self,
        auth: &AuthorizationScope,
        identity: &OperationIdentity<'_>,
        expected: Option<BindingSlot>,
        deadline: Instant,
    ) -> Result<Option<ReadSlotStatus>, ErrorCode> {
        if Instant::now() >= deadline {
            return Err(ErrorCode::DependencyUnavailable);
        }
        timeout_at(deadline, async {
            // dep: PostgreSQL(role_gateway) — a fresh transaction waits for the original request decision.
            let mut txn = self.pool.pool().begin().await.map_err(db_error)?;
            quota_repo::bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0))
                .await?;
            let status = read_slot_status(&mut txn, auth, identity, expected).await?;
            txn.commit().await.map_err(db_error)?;
            Ok(status)
        })
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
    }

    /// Settle once, preserving the existing immediate/deferred finished-audit boundary.
    pub async fn settle_memory_get(
        &self,
        auth: &AuthorizationScope,
        hold: &ReadLeaseHold,
        consume: bool,
        audit: &AuditEvent,
        duration: Duration,
    ) -> Result<bool, ErrorCode> {
        if hold.operation != MemoryReadOperation::Get {
            return Err(ErrorCode::Conflict);
        }
        self.settle_memory_read(auth, hold, consume, audit, duration)
            .await
    }

    async fn settle_memory_read(
        &self,
        auth: &AuthorizationScope,
        hold: &ReadLeaseHold,
        consume: bool,
        audit: &AuditEvent,
        duration: Duration,
    ) -> Result<bool, ErrorCode> {
        let (finish_now, action) = settlement_action(audit, consume)?;
        let id = validate_request_audit(auth, audit, action)?;
        if id != hold.id || audit.resource_id != hold.operation.as_str() {
            return Err(ErrorCode::Conflict);
        }
        let deadline = Instant::now() + duration;
        let (txn, decision, reusable_on_commit) = timeout_at(
            deadline,
            self.prepare_settlement(auth, hold, consume, audit, finish_now),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)??;
        let reusable = if matches!(timeout_at(deadline, txn.commit()).await, Ok(Ok(()))) {
            reusable_on_commit
        } else {
            self.read_back(auth, &hold.identity(), Some(hold.binding), deadline)
                .await
                .ok()
                .flatten()
                .filter(|status| status.state == decision.state && status.event == decision.event)
                .ok_or(ErrorCode::DependencyUnavailable)?
                .reusable
        };
        if !consume && reusable {
            // Cache publication is best-effort once the database release is proven.
            let _ = timeout_at(
                deadline,
                meter::return_read_slot(auth, hold.binding, &hold.returned),
            )
            .await;
        }
        Ok(consume)
    }

    async fn prepare_settlement(
        &self,
        auth: &AuthorizationScope,
        hold: &ReadLeaseHold,
        consume: bool,
        audit: &AuditEvent,
        finish_now: bool,
    ) -> Result<(Transaction<'_, Postgres>, ReadSlotDecision, bool), ErrorCode> {
        // dep: PostgreSQL(role_gateway) — settlement, journal and quota audit must share one commit.
        let mut txn = self.pool.pool().begin().await.map_err(db_error)?;
        quota_repo::bind_tenant(&mut txn, auth.tenant_id(), auth.user_id().map(|id| id.0)).await?;
        let mut quota_audit = audit.clone();
        quota_audit.event_id = AuditEventId::new();
        quota_audit.action = if consume {
            McpAuditAction::McpQuotaConsumed
        } else {
            McpAuditAction::McpQuotaReleased
        }
        .as_str()
        .to_owned();
        quota_audit.metadata.insert("plan", hold.plan.to_string())?;
        let decision = finish_read_slot(
            &mut txn,
            auth,
            &hold.identity(),
            hold.binding,
            consume,
            quota_audit.event_id.0,
        )
        .await?;
        let expected = if consume {
            MemoryGetLeaseState::Consumed
        } else {
            MemoryGetLeaseState::Released
        };
        if !decision.transitioned
            || decision.state != expected
            || decision.event.is_some() != consume
        {
            return Err(ErrorCode::Conflict);
        }
        audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), &quota_audit).await?;
        if finish_now {
            audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), audit).await?;
        }
        let reusable_on_commit = if consume {
            let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *txn)
                .await
                .map_err(db_error)?;
            if now >= hold.binding.expires_at() {
                return Err(ErrorCode::Conflict);
            }
            false
        } else {
            // Read the release proof in its own transaction before a late COMMIT acknowledgement.
            read_slot_status(&mut txn, auth, &hold.identity(), Some(hold.binding))
                .await?
                .is_some_and(|status| {
                    status.reusable
                        && status.state == decision.state
                        && status.event == decision.event
                })
        };
        Ok((txn, decision, reusable_on_commit))
    }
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

struct ReadSlotDecision {
    state: MemoryGetLeaseState,
    event: Option<Uuid>,
    transitioned: bool,
}

struct ReadSlotStatus {
    state: MemoryGetLeaseState,
    event: Option<Uuid>,
    reusable: bool,
}

async fn hold_read_slot(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
    identity: &OperationIdentity<'_>,
    binding: BindingSlot,
    audit: Uuid,
) -> Result<(Uuid, Duration), ErrorCode> {
    let slot = binding.read_identity();
    let row = sqlx::query(
        "SELECT plan_version_id,expires_at,observed_at FROM control.hold_memory_read_slot(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .bind(slot.lease_id)
    .bind(slot.boot_id)
    .bind(slot.fence)
    .bind(slot.window_start)
    .bind(slot.index)
    .bind(audit)
    .bind(identity.name)
    .fetch_one(&mut **txn)
    .await
    .map_err(quota_repo::db_error)?;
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

async fn finish_read_slot(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
    identity: &OperationIdentity<'_>,
    binding: BindingSlot,
    consume: bool,
    audit: Uuid,
) -> Result<ReadSlotDecision, ErrorCode> {
    let slot = binding.read_identity();
    let row = sqlx::query(
        "SELECT state,event_id,transitioned FROM control.finish_memory_read_slot(
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .bind(slot.lease_id)
    .bind(slot.boot_id)
    .bind(slot.fence)
    .bind(slot.window_start)
    .bind(slot.index)
    .bind(consume)
    .bind(audit)
    .bind(identity.name)
    .fetch_one(&mut **txn)
    .await
    .map_err(quota_repo::db_error)?;
    Ok(ReadSlotDecision {
        state: MemoryGetLeaseState::parse(&row)?,
        event: field(&row, "event_id")?,
        transitioned: field(&row, "transitioned")?,
    })
}

async fn read_slot_status(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
    identity: &OperationIdentity<'_>,
    expected: Option<BindingSlot>,
) -> Result<Option<ReadSlotStatus>, ErrorCode> {
    let row = sqlx::query(
        "SELECT state,event_id,reusable,lease_id,gateway_boot_id,fence_generation,window_start,slot
           FROM control.lookup_memory_read_slot($1,$2,$3,$4,$5,$6)",
    )
    .bind(auth.tenant_id().0)
    .bind(identity.id)
    .bind(auth.principal().0)
    .bind(identity.authorization_epoch)
    .bind(identity.fingerprint)
    .bind(identity.name)
    .fetch_optional(&mut **txn)
    .await
    .map_err(quota_repo::db_error)?;
    let Some(row) = row else { return Ok(None) };
    if let Some(expected) = expected {
        let slot = expected.read_identity();
        let actual: (Uuid, Uuid, i64, OffsetDateTime, i32) = (
            field(&row, "lease_id")?,
            field(&row, "gateway_boot_id")?,
            field(&row, "fence_generation")?,
            field(&row, "window_start")?,
            field(&row, "slot")?,
        );
        if actual
            != (
                slot.lease_id,
                slot.boot_id,
                slot.fence,
                slot.window_start,
                slot.index,
            )
        {
            return Err(ErrorCode::Conflict);
        }
    }
    Ok(Some(ReadSlotStatus {
        state: MemoryGetLeaseState::parse(&row)?,
        event: field(&row, "event_id")?,
        reusable: field(&row, "reusable")?,
    }))
}

pub struct ReadLeaseHold {
    id: Uuid,
    operation: MemoryReadOperation,
    plan: Uuid,
    binding: BindingSlot,
    valid_for: Duration,
    fingerprint: String,
    authorization_epoch: i64,
    returned: AtomicBool,
}

impl ReadLeaseHold {
    fn identity(&self) -> OperationIdentity<'_> {
        OperationIdentity {
            id: self.id,
            name: self.operation.as_str(),
            fingerprint: &self.fingerprint,
            authorization_epoch: self.authorization_epoch,
        }
    }
}

impl ReservationLease for ReadLeaseHold {
    fn valid_for(&self) -> Duration {
        self.valid_for
    }
}

impl ReservationLease for QuotaReservation {
    fn valid_for(&self) -> Duration {
        self.valid_for()
    }
}

pub enum PostgresReadReservation {
    Legacy(QuotaReservation),
    Leased {
        hold: ReadLeaseHold,
        valid_for: Duration,
    },
}

impl ReservationLease for PostgresReadReservation {
    fn valid_for(&self) -> Duration {
        match self {
            Self::Legacy(reservation) => reservation.valid_for(),
            Self::Leased { valid_for, .. } => *valid_for,
        }
    }
}

#[async_trait::async_trait]
impl ReadQuotaStore for PostgresReadQuota<'_> {
    type Audit = AuditEvent;
    type Reservation = PostgresReadReservation;

    async fn policy_facts(&self, auth: &AuthorizationScope) -> Result<QuotaPolicyFacts, ErrorCode> {
        let facts = request_guard_repo::read_effective_entitlements(self.pool, auth).await?;
        Ok(QuotaPolicyFacts {
            effective: facts.effective,
            computed_at: facts.computed_at,
            observed_at: facts.observed_at,
        })
    }

    async fn reserve(
        &self,
        auth: &AuthorizationScope,
        request: ReadReservationRequest<'_>,
        audit: &AuditEvent,
    ) -> Result<PostgresReadReservation, ErrorCode> {
        if self.use_memory_read_leases
            && let Some(operation) = MemoryReadOperation::ALL
                .into_iter()
                .find(|op| op.as_str() == request.operation)
            && let Some(hold) = self
                .reserve_memory_read(auth, &request, audit, operation)
                .await?
        {
            return Ok(PostgresReadReservation::Leased {
                valid_for: hold.valid_for,
                hold,
            });
        }
        timeout(
            request.timeout,
            reserve_read_with_audit(
                self.pool,
                auth,
                request.operation,
                request.fingerprint,
                request.ttl,
                audit,
            ),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
        .map(PostgresReadReservation::Legacy)
    }

    async fn settle(
        &self,
        auth: &AuthorizationScope,
        reservation: Option<&PostgresReadReservation>,
        consume: bool,
        audit: &AuditEvent,
        duration: Duration,
    ) -> Result<bool, ErrorCode> {
        let reservation = match reservation {
            Some(PostgresReadReservation::Leased { hold, .. }) => {
                return self
                    .settle_memory_read(auth, hold, consume, audit, duration)
                    .await;
            }
            Some(PostgresReadReservation::Legacy(reservation)) => Some(reservation),
            None => None,
        };
        timeout(
            duration,
            settle_read_with_audit(self.pool, auth, reservation, consume, audit),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
    }
}

fn validate_request_audit(
    auth: &AuthorizationScope,
    event: &AuditEvent,
    action: McpAuditAction,
) -> Result<Uuid, ErrorCode> {
    if event.tenant_id != auth.tenant_id() || event.actor_id != auth.principal().0.to_string() {
        return Err(ErrorCode::TenantBoundary);
    }
    let request_id = Uuid::parse_str(&event.request_id).map_err(|_| ErrorCode::InvalidInput)?;
    if request_id.is_nil()
        || event.action != action.as_str()
        || event.resource_type != "MCP_OPERATION"
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(request_id)
}

/// Reserve one read BMO and its audit atomically; a failed audit leaves no reservation.
async fn reserve_read_with_audit(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    operation: &str,
    request_fingerprint: &str,
    ttl: std::time::Duration,
    reserved_audit: &AuditEvent,
) -> Result<QuotaReservation, ErrorCode> {
    let request_id =
        validate_request_audit(auth, reserved_audit, McpAuditAction::McpQuotaReserved)?;
    if reserved_audit.resource_id != operation || reserved_audit.result != "OK" {
        return Err(ErrorCode::InvalidInput);
    }
    // dep: PostgreSQL(role_gateway) — transaction entry for `reserve_read_with_audit`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    let reservation = match quota_repo::reserve_bmo_in_txn(
        &mut txn,
        auth,
        request_id,
        operation,
        request_fingerprint,
        ttl,
    )
    .await?
    {
        ReserveResult::Created(reservation) => reservation,
        ReserveResult::Existing(_) => return Err(ErrorCode::Conflict),
    };
    audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), reserved_audit).await?;
    txn.commit().await.map_err(db_error)?;
    Ok(reservation)
}

/// Settle a local read with its quota audit. ADR-0142 H2 defers the finished
/// audit when publication still requires a live authorization decision.
/// False means the read did not consume a BMO; the caller must withhold a success when
/// consumption was requested but its lease expired. A failed audit rolls back settlement.
async fn settle_read_with_audit(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    reservation: Option<&QuotaReservation>,
    consume: bool,
    finished_audit: &AuditEvent,
) -> Result<bool, ErrorCode> {
    let (finish_now, action) = settlement_action(finished_audit, consume)?;
    let request_id = validate_request_audit(auth, finished_audit, action)?;
    if reservation.is_some_and(|r| r.request_id() != request_id) {
        return Err(ErrorCode::Conflict);
    }
    // dep: PostgreSQL(role_gateway) — transaction entry for `settle_read_with_audit`
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    let mut consumed = false;
    if let Some(reservation) = reservation {
        let status =
            quota_repo::finish_reservation_in_txn(&mut txn, auth, reservation, consume).await?;
        consumed = status == ReservationStatus::Consumed;
        let mut quota_audit = finished_audit.clone();
        quota_audit.event_id = AuditEventId::new();
        quota_audit.action = if consumed {
            McpAuditAction::McpQuotaConsumed
        } else {
            McpAuditAction::McpQuotaReleased
        }
        .as_str()
        .to_owned();
        audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), &quota_audit).await?;
    }
    if finish_now {
        let mut finished = finished_audit.clone();
        if consume && reservation.is_some() && !consumed {
            finished.result = ErrorCode::Conflict.as_str().to_owned();
        }
        audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(auth), &finished).await?;
    }
    if let Some(reservation) = reservation.filter(|_| consumed) {
        let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *txn)
            .await
            .map_err(db_error)?;
        if now >= reservation.expires_at() {
            return Err(ErrorCode::Conflict);
        }
    }
    txn.commit().await.map_err(db_error)?;
    Ok(consumed || reservation.is_none())
}

fn settlement_action(
    audit: &AuditEvent,
    consume: bool,
) -> Result<(bool, McpAuditAction), ErrorCode> {
    if audit.action == McpAuditAction::McpRequestFinished.as_str() {
        Ok((true, McpAuditAction::McpRequestFinished))
    } else if consume {
        Ok((false, McpAuditAction::McpQuotaConsumed))
    } else {
        Err(ErrorCode::InvalidInput)
    }
}
