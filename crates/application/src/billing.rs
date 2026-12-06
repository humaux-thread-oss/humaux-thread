//! `application::billing` — provider and verified webhook inbox ports (Baseline §71.2–3, M04 D7).
//! Depends-on: crates=[async-trait, humaux-domain, serde_json, time, uuid]; services=[]; env=[];
//!   modules=[domain::billing, domain::error]
//! Called-by: [adapters::billing_processor_repo, adapters::billing_repo, application::billing_process, billing-worker::creem, billing-worker::normalize, billing-worker::process, gateway::billing_webhook, gateway::bootstrap, tests]
//! Invariants: [provider- and HTTP-neutral DTOs; headers are string pairs; failures use ErrorCode (§52.1); BillingProvider is object-safe; implementations and provider fixtures live outside Application]
//! Spec: Baseline §71.2; §71.3; §52.1; §78.3

use async_trait::async_trait;
use humaux_domain::billing::{BillingProviderId, ObservedStatus};
use humaux_domain::error::ErrorCode;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

/// Match checkout to its tenant by this opaque metadata reference, independent of the buyer's email (§71.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TenantRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExternalCustomerRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExternalSubscriptionRef(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutRequest {
    pub tenant_ref: TenantRef,
    pub plan_version_id: Uuid,
    /// Checkout redirects are display-only; a processed webhook grants entitlements (§71.3).
    pub success_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutSession {
    pub url: String,
    pub provider_checkout_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalSession {
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSubscription {
    pub reference: ExternalSubscriptionRef,
    pub customer: ExternalCustomerRef,
    /// §71.3: the fetched provider product pins the plan; webhook product state may be stale.
    pub product: String,
    pub status: ObservedStatus,
    pub current_period_start: OffsetDateTime,
    pub current_period_end: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBillingEvent {
    pub provider: BillingProviderId,
    pub event_id: String,
    pub event_type: String,
    pub object_id: Option<String>,
}

#[async_trait]
pub trait BillingWebhookInbox: Send + Sync {
    /// Keep the first payload when `(provider, event_id)` is delivered again (§71.3).
    async fn record_verified_delivery(
        &self,
        provider: BillingProviderId,
        event_id: &str,
        event_type: &str,
        payload: &Value,
    ) -> Result<(), ErrorCode>;
}

#[async_trait]
pub trait BillingProvider: Send + Sync {
    async fn create_checkout(&self, request: CheckoutRequest)
    -> Result<CheckoutSession, ErrorCode>;

    async fn create_portal(
        &self,
        customer: &ExternalCustomerRef,
    ) -> Result<PortalSession, ErrorCode>;

    async fn fetch_subscription(
        &self,
        subscription: &ExternalSubscriptionRef,
    ) -> Result<ProviderSubscription, ErrorCode>;

    /// Send once, re-fetch on transport failure before retrying, and confirm identity and terminal status (§71.3 slot handover).
    async fn cancel_subscription_now(
        &self,
        subscription: &ExternalSubscriptionRef,
    ) -> Result<ProviderSubscription, ErrorCode>;

    /// Verify the exact received body; Creem signs no timestamp, so replay protection uses the inbox (§71.3).
    async fn verify_webhook(
        &self,
        headers: &[(&str, &str)],
        raw_body: &[u8],
    ) -> Result<VerifiedBillingEvent, ErrorCode>;
}

const _: Option<&dyn BillingProvider> = None;
