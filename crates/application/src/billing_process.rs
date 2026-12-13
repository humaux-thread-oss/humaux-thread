//! `application::billing_process` — process one verified billing inbox event (§71.3).
//! Depends-on: crates=[async-trait, humaux-domain, time, uuid]; services=[]; env=[]; modules=[application::billing, domain::billing, domain::error, domain::ids, domain::plan]
//! Called-by: [adapters::billing_processor_repo, billing-worker::normalize, billing-worker::process, tests]
//! Invariants: [claim through settlement is atomic; fetched state wins; dependency failure leaves RECEIVED]
//! Spec: Baseline §71.3; §76; ADR-0130 D2

use crate::billing::{ExternalSubscriptionRef, ProviderSubscription, VerifiedBillingEvent};
use async_trait::async_trait;
use humaux_domain::{
    billing::{BillingProviderId, InboxStatus, ObservedStatus, PaymentKind, SubscriptionState},
    error::ErrorCode,
    ids::TenantId,
    plan::Currency,
};
use std::{collections::BTreeMap, time::Duration};
use time::OffsetDateTime;
use uuid::Uuid;

/// §78.1: provider products map to pinned plan versions supplied by the caller.
pub struct ProcessorConfig {
    /// §71: no tier names or prices in processor logic.
    pub plans: BTreeMap<String, Uuid>,
    /// D13h: configured Free template, never inferred from its name.
    pub free_plan_version: Uuid,
    /// §71.3: one budget shared by acquisition, processing and settlement.
    pub budget: ProcessorBudget,
}

/// §71.3: local limits for one attempt. A lost commit acknowledgement remains ambiguous.
#[derive(Clone, Copy)]
pub struct ProcessorBudget {
    pub invocation: Duration,
    pub acquire: Duration,
    pub provider: Duration,
    pub lock: Duration,
    pub statement: Duration,
    pub transaction: Duration,
}

impl Default for ProcessorBudget {
    fn default() -> Self {
        Self {
            invocation: Duration::from_secs(120),
            acquire: Duration::from_secs(5),
            provider: Duration::from_secs(20),
            lock: Duration::from_secs(5),
            statement: Duration::from_secs(15),
            transaction: Duration::from_secs(115),
        }
    }
}

impl ProcessorBudget {
    /// Leave positive time for SQL after up to five provider waits. Zero disables PG limits.
    pub fn validate(self) -> Result<(), ErrorCode> {
        let limits = [
            self.invocation,
            self.acquire,
            self.provider,
            self.lock,
            self.statement,
            self.transaction,
        ];
        if limits.iter().any(|d| {
            !(1..=i32::MAX as u128).contains(&d.as_millis())
                || !d.subsec_nanos().is_multiple_of(1_000_000)
        }) || self.lock >= self.statement
            || self.statement >= self.transaction
            || self
                .acquire
                .checked_add(self.transaction)
                .is_none_or(|d| d > self.invocation)
            || self
                .provider
                .checked_mul(5)
                .is_none_or(|d| d >= self.transaction)
        {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(())
    }
}

/// §71.3: non-payment events carry no invented payment facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// §71.3: append-only payment direction.
    Payment(PaymentKind),
    /// §71.3: requires an authoritative subscription re-fetch.
    SubscriptionChanged,
    /// §71.3: retained by the inbox, without billing effects.
    Ignored,
}

/// §71.3: integer cents and millisecond period bounds from payload/fetch only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Money {
    /// §71.3: M04-11 stores the explicitly named amount for each direction.
    pub amount: PaymentAmount,
    /// §78.2: the existing USD-only vocabulary.
    pub currency: Currency,
    /// §71.3: absent tax stays unknown.
    pub tax_amount: Option<i64>,
    /// §71.3: transaction period start in epoch milliseconds.
    pub period_start: i64,
    /// §71.3: transaction period end in epoch milliseconds.
    pub period_end: i64,
}

/// §71.3: M04-11 writes charged_amount, refund_amount or disputed_amount respectively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentAmount {
    /// §71.3: CHARGE stores gross tax-inclusive amount_paid (lead ruling 2026-10-29).
    Charge {
        /// §71.3: charged cents, never defaulted.
        charged_amount: i64,
    },
    /// §71.3: REFUND stores refund_amount, never original_transaction_amount.
    Refund {
        /// §71.3: event-specific reversal, not aggregate refunded_amount.
        refund_amount: i64,
        /// §71.3: original charge retained separately.
        original_transaction_amount: i64,
    },
    /// §71.3: CHARGEBACK stores disputed_amount from the dispute object.
    Chargeback {
        /// §71.3: disputed cents, independent of the original transaction amount.
        disputed_amount: i64,
    },
}

/// §71.3: normalization does not confer signature verification or deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent {
    /// §71.3: inbox deduplication key.
    pub id: String,
    /// §71.3: retained even for ignored events.
    pub event_type: String,
    /// §71.3: envelope epoch milliseconds, not a replay check.
    pub created_at: i64,
    /// §71.3: effect category independent of subscription status.
    pub kind: EventKind,
    /// §71.3: present exactly for payment events.
    pub money: Option<Money>,
    /// §71.3: M04-11 stores CHARGE transaction id, REFUND refund id, CHARGEBACK dispute id
    /// in the ledger UNIQUE key; absent on non-payments (M04 ledger-ref ruling).
    pub provider_txn_ref: Option<String>,
    /// §71.3: original transaction id for REFUND/CHARGEBACK linking only, never their ledger key.
    /// Absent on CHARGE and non-payments (M04 ledger-ref ruling).
    pub original_txn_ref: Option<String>,
}

/// §71.3: verified provider facts only; amounts are unsigned cents and refs identify each movement kind.
pub struct PaymentFacts<'a> {
    /// D13b: movement direction, independent of subscription state.
    pub kind: PaymentKind,
    /// §71.3: transaction, refund or dispute id (never the original charge id for reversals).
    pub reference: &'a str,
    /// D13a/b: charged, refunded or disputed cents respectively.
    pub amount: i64,
    /// §78.2: the closed USD-only currency set.
    pub currency: Currency,
    /// §71.3: provider period boundaries.
    pub period: [OffsetDateTime; 2],
    /// D13b: event creation time, not processing time.
    pub occurred_at: OffsetDateTime,
}

/// Provider envelope decoded in stages without exposing its wire format to the use case.
pub trait BillingEventPayload: Send + Sync {
    /// Check the verified inbox identity and extract the tenant before scoping the claim.
    fn tenant(&self, event: &VerifiedBillingEvent) -> Result<TenantId, ErrorCode>;

    /// Resolve the subscription to lock before fetching authoritative state.
    fn subscription_ref(&self, event: &VerifiedBillingEvent) -> Result<&str, ErrorCode>;

    /// Normalize using the authoritative observation already fetched under the subscription lock.
    fn normalize(
        &self,
        event: &VerifiedBillingEvent,
        fetched: &ProviderSubscription,
    ) -> Result<NormalizedEvent, ErrorCode>;
}

/// Durable inbox access backed by a claim that retains its lock through settlement.
#[async_trait]
pub trait BillingInbox: Sync {
    /// Adapter-owned handle for the claimed inbox row.
    type Claim<'a>: BillingClaim
    where
        Self: 'a;
    /// Opaque stored provider envelope.
    type Payload: BillingEventPayload;

    /// Claim the oldest available verified event, or return an empty inbox.
    async fn claim(
        &self,
    ) -> Result<Option<(Self::Claim<'_>, VerifiedBillingEvent, Self::Payload)>, ErrorCode>;
}

/// An inbox claim whose settlement and effects share one outer commit.
#[async_trait]
pub trait BillingClaim: Send {
    /// Handle for the effects that may roll back while the outer claim stays locked.
    type Effects<'a>: BillingEffects
    where
        Self: 'a;

    /// Scope the effects to a savepoint inside this claim.
    async fn begin_effects(&mut self) -> Result<Self::Effects<'_>, ErrorCode>;

    /// Settle the inbox and commit the claim together with any released effects.
    async fn settle(
        self,
        event: &VerifiedBillingEvent,
        status: InboxStatus,
        error: Option<ErrorCode>,
    ) -> Result<(), ErrorCode>;
}

/// The tenant's occupied slot, as observed in the effects transaction.
pub struct SlotOccupant {
    pub id: Uuid,
    pub provider: BillingProviderId,
    pub reference: ExternalSubscriptionRef,
    pub state: SubscriptionState,
}

/// Durable event and reversal facts used before a provider cancellation.
pub struct SlotObservation {
    pub replay: bool,
    pub old: Option<SlotOccupant>,
    pub reversed_b: bool,
}

/// The business effects of a claimed billing event, scoped to its savepoint.
#[async_trait]
pub trait BillingEffects: Send {
    /// Scope the event to an existing tenant.
    async fn scope_tenant(&mut self, tenant: TenantId) -> Result<(), ErrorCode>;
    /// Serialize authoritative observations until the claim commits.
    async fn lock_subscription(
        &mut self,
        tenant: TenantId,
        event: &VerifiedBillingEvent,
        reference: &str,
    ) -> Result<(), ErrorCode>;
    /// Inspect the event, reversal and current occupant while the tenant quota lock is held.
    async fn observe_slot(
        &mut self,
        tenant: TenantId,
        event: &VerifiedBillingEvent,
        reference: &ExternalSubscriptionRef,
        period: [OffsetDateTime; 2],
    ) -> Result<SlotObservation, ErrorCode>;
    /// Retire the confirmed predecessor and apply the active successor atomically.
    async fn handover_subscription(
        &mut self,
        tenant: TenantId,
        event: &VerifiedBillingEvent,
        old: &SlotOccupant,
        fetched: &ProviderSubscription,
        plan: Uuid,
        free_plan: Uuid,
    ) -> Result<bool, ErrorCode>;
    /// Append one verified payment movement, returning whether it is new.
    #[allow(clippy::too_many_arguments)] // Keep the owner door's inputs explicit.
    async fn append_payment(
        &mut self,
        tenant: TenantId,
        event: &VerifiedBillingEvent,
        fetched: &ProviderSubscription,
        plan: Uuid,
        free_plan: Uuid,
        payment: &PaymentFacts<'_>,
    ) -> Result<bool, ErrorCode>;
    /// Apply the current subscription and plan, returning whether the event is new.
    #[allow(clippy::too_many_arguments)] // Keep the owner door's inputs explicit.
    async fn apply_subscription(
        &mut self,
        tenant: TenantId,
        event: &VerifiedBillingEvent,
        fetched: &ProviderSubscription,
        plan: Uuid,
        free_plan: Uuid,
        state: SubscriptionState,
    ) -> Result<bool, ErrorCode>;
    /// Recompute C2 from the effects in the same claim.
    async fn recompute_entitlements(&mut self, tenant: TenantId) -> Result<(), ErrorCode>;
    /// Release the savepoint. Effects become durable only when the claim commits.
    async fn release(self) -> Result<(), ErrorCode>;
    /// Discard effects while retaining the claim for terminal failure settlement.
    async fn rollback(self) -> Result<(), ErrorCode>;
}

/// §71.3: returns false only for an empty inbox; unavailable dependencies roll back for the next poll.
pub async fn process_one(
    inbox: &impl BillingInbox,
    fetch: impl AsyncFn(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
    cancel: impl AsyncFnOnce(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
    config: &ProcessorConfig,
) -> Result<bool, ErrorCode> {
    let Some((mut claim, event, payload)) = inbox.claim().await? else {
        return Ok(false);
    };
    // §71.3: failed apply/recompute leaves no partial effects while retaining the outer claim lock.
    let mut effect = claim.begin_effects().await?;
    let result = apply(&mut effect, fetch, cancel, config, &event, &payload).await;
    let error = match result {
        Ok(()) => {
            effect.release().await?;
            None
        }
        Err(
            ErrorCode::DependencyUnavailable
            | ErrorCode::ProviderTransient
            | ErrorCode::ProviderRateLimited,
        ) => return Err(ErrorCode::DependencyUnavailable),
        Err(error) => {
            effect.rollback().await?;
            Some(error)
        }
    };
    claim
        .settle(
            &event,
            if error.is_some() {
                InboxStatus::Failed
            } else {
                InboxStatus::Processed
            },
            error,
        )
        .await?;
    Ok(true)
}

async fn apply(
    effect: &mut impl BillingEffects,
    fetch: impl AsyncFn(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
    cancel: impl AsyncFnOnce(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
    config: &ProcessorConfig,
    event: &VerifiedBillingEvent,
    payload: &impl BillingEventPayload,
) -> Result<(), ErrorCode> {
    let tenant = payload.tenant(event)?;
    effect.scope_tenant(tenant).await?;
    let reference = ExternalSubscriptionRef(payload.subscription_ref(event)?.into());
    // §71.3: another event cannot fetch until this observation and its projection commit.
    effect
        .lock_subscription(tenant, event, &reference.0)
        .await?;
    let fetched = fetch(&reference).await?;
    let period = [fetched.current_period_start, fetched.current_period_end];
    if fetched.reference != reference || period[0] >= period[1] {
        return Err(ErrorCode::InvalidInput);
    }
    let normalized = payload.normalize(event, &fetched)?;
    if normalized.kind == EventKind::Ignored {
        return Err(ErrorCode::InvalidInput);
    }
    let &plan = config
        .plans
        .get(&fetched.product)
        .ok_or(ErrorCode::NotFound)?;
    let free_plan = config.free_plan_version;
    let payment = payment_facts(&normalized)?;
    let reversal = matches!(
        normalized.kind,
        EventKind::Payment(PaymentKind::Refund | PaymentKind::Chargeback)
    );

    let mut handed_over = false;
    if !reversal && fetched.status == ObservedStatus::Active {
        let slot = effect
            .observe_slot(tenant, event, &reference, period)
            .await?;
        if slot.replay {
            return Ok(());
        }
        if let Some(old) = slot.old.filter(|_| !slot.reversed_b) {
            if old.provider != event.provider
                || !matches!(
                    old.state,
                    SubscriptionState::PastDue | SubscriptionState::CancelAtPeriodEnd
                )
            {
                return Err(ErrorCode::Conflict);
            }
            if fetched.customer.0.is_empty()
                || plan.is_nil()
                || free_plan.is_nil()
                || period[1] <= OffsetDateTime::now_utc()
            {
                return Err(ErrorCode::InvalidInput);
            }
            if payment.as_ref().is_some_and(|p| {
                p.period
                    .map(|t| t.unix_timestamp_nanos().div_euclid(1_000_000))
                    != period.map(|t| t.unix_timestamp_nanos().div_euclid(1_000_000))
            }) {
                return Err(ErrorCode::DependencyUnavailable);
            }
            effect
                .lock_subscription(tenant, event, &old.reference.0)
                .await?;
            confirm_predecessor(&old.reference, &fetched, &fetch, cancel).await?;
            let current = fetch(&reference).await?;
            verify_current_successor(&current, &reference, &fetched, period)?;
            // 0307 rechecks replay, reversal and the expected slot before retiring A.
            handed_over = effect
                .handover_subscription(tenant, event, &old, &current, plan, free_plan)
                .await?;
            if !handed_over {
                return Ok(());
            }
        }
    }

    let payment_changed = if let Some(payment) = payment {
        effect
            .append_payment(tenant, event, &fetched, plan, free_plan, &payment)
            .await?
    } else {
        false
    };
    let subscription_changed = if handed_over || reversal {
        handed_over
    } else {
        effect
            .apply_subscription(
                tenant,
                event,
                &fetched,
                plan,
                free_plan,
                subscription_state(fetched.status),
            )
            .await?
    };
    if subscription_changed || payment_changed {
        effect.recompute_entitlements(tenant).await?;
    }
    Ok(())
}

fn payment_facts(normalized: &NormalizedEvent) -> Result<Option<PaymentFacts<'_>>, ErrorCode> {
    Ok(if let EventKind::Payment(kind) = normalized.kind {
        let money = normalized.money.as_ref().ok_or(ErrorCode::InvalidInput)?;
        let amount = match money.amount {
            PaymentAmount::Charge { charged_amount } => charged_amount,
            PaymentAmount::Refund { refund_amount, .. } => refund_amount,
            PaymentAmount::Chargeback { disputed_amount } => disputed_amount,
        };
        let millis = |n| {
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(n) * 1_000_000)
                .map_err(|_| ErrorCode::InvalidInput)
        };
        Some(PaymentFacts {
            kind,
            reference: normalized
                .provider_txn_ref
                .as_deref()
                .ok_or(ErrorCode::InvalidInput)?,
            amount,
            currency: money.currency,
            period: [millis(money.period_start)?, millis(money.period_end)?],
            occurred_at: millis(normalized.created_at)?,
        })
    } else {
        None
    })
}

fn verify_current_successor(
    current: &ProviderSubscription,
    reference: &ExternalSubscriptionRef,
    fetched: &ProviderSubscription,
    period: [OffsetDateTime; 2],
) -> Result<(), ErrorCode> {
    verify_identity(current, reference, fetched)?;
    if current.status != ObservedStatus::Active
        || current.product != fetched.product
        || [current.current_period_start, current.current_period_end] != period
        || current.current_period_end <= OffsetDateTime::now_utc()
    {
        return Err(ErrorCode::DependencyUnavailable);
    }
    Ok(())
}

fn subscription_state(status: ObservedStatus) -> SubscriptionState {
    // §71.3 / D13h: the apply door overlays recorded reversal facts on every fetched observation.
    match status {
        ObservedStatus::Incomplete => SubscriptionState::Incomplete,
        ObservedStatus::Trialing => SubscriptionState::Trialing,
        ObservedStatus::Active => SubscriptionState::Active,
        ObservedStatus::PastDue | ObservedStatus::Unpaid => SubscriptionState::PastDue,
        ObservedStatus::Paused => SubscriptionState::Paused,
        ObservedStatus::ScheduledCancel => SubscriptionState::CancelAtPeriodEnd,
        ObservedStatus::Canceled | ObservedStatus::Expired => SubscriptionState::Canceled,
    }
}

fn verify_identity(
    observed: &ProviderSubscription,
    reference: &ExternalSubscriptionRef,
    successor: &ProviderSubscription,
) -> Result<(), ErrorCode> {
    if observed.reference != *reference {
        return Err(ErrorCode::InvalidInput);
    }
    if observed.customer != successor.customer {
        return Err(ErrorCode::TenantBoundary);
    }
    Ok(())
}

async fn confirm_predecessor(
    reference: &ExternalSubscriptionRef,
    successor: &ProviderSubscription,
    fetch: impl AsyncFn(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
    cancel: impl AsyncFnOnce(&ExternalSubscriptionRef) -> Result<ProviderSubscription, ErrorCode>,
) -> Result<(), ErrorCode> {
    use ObservedStatus::{Active, Canceled, Expired, PastDue, ScheduledCancel, Unpaid};

    let predecessor = fetch(reference).await?;
    verify_identity(&predecessor, reference, successor)?;
    match predecessor.status {
        Canceled | Expired | ScheduledCancel => return Ok(()),
        PastDue | Unpaid => {}
        _ => return Err(ErrorCode::Conflict),
    }

    let cancel_error = match cancel(reference).await {
        Ok(observed) => match verify_identity(&observed, reference, successor) {
            Ok(()) if matches!(observed.status, Canceled | Expired) => return Ok(()),
            checked => checked.err(),
        },
        Err(error) => Some(error),
    };
    let permanent = cancel_error.filter(|error| {
        matches!(
            error,
            ErrorCode::Unauthorized
                | ErrorCode::Forbidden
                | ErrorCode::ProviderPermanent
                | ErrorCode::InvalidInput
                | ErrorCode::TenantBoundary
        )
    });
    if let Ok(observed) = fetch(reference).await {
        verify_identity(&observed, reference, successor)
            .map_err(|error| permanent.unwrap_or(error))?;
        if matches!(observed.status, Canceled | Expired) {
            return Ok(());
        }
        if permanent.is_none() {
            match observed.status {
                Active => return Err(ErrorCode::Conflict),
                ScheduledCancel => return Ok(()),
                _ => {}
            }
        }
    }
    Err(permanent.unwrap_or(ErrorCode::DependencyUnavailable))
}
