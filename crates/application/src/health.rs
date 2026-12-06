//! `application::health` — read-only operations health sampling boundary (ADR-0130 D2/D5).
//! Depends-on: crates=[async-trait, humaux-domain, time]; services=[]; env=[]; modules=[domain::error, domain::ticket_family]
//! Called-by: [adapters::health, adapters::postgres, admin::probe, gateway::retrieval_embedding_client, gateway::status, maintenance::bootstrap, maintenance::health_serve, retrieval-worker::rpc, tests]
//! Invariants: [one aggregate read; database watermark preserved; no job claim, lease or restore writes]
//! Spec: §41.2; §78.2; ADR-0061 D-D; ADR-0130 D2/D5

use std::time::Duration;

use humaux_domain::{error::ErrorCode, ticket_family::TicketFamily};
use time::OffsetDateTime;

#[async_trait::async_trait]
pub trait GatewayPostgresProbe: Send + Sync {
    async fn probe(&self) -> Result<(), String>;
}

#[async_trait::async_trait]
pub trait RetrievalWorkerReadinessProbe: Send + Sync {
    /// ADR-0061 D-F: verify the worker role on a fresh session and close it before returning.
    async fn probe(&self) -> Result<(), String>;
}

#[async_trait::async_trait]
pub trait GatewayRetrievalRpcProbe: Send + Sync {
    async fn probe(&self, deadline: Duration) -> Result<(), (String, ErrorCode)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizedOutcome {
    Success,
    Failed,
    Denied,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObservedHealth {
    /// Use the database clock as the next sample's watermark to keep finalized windows contiguous (ADR-0061 D-D).
    pub as_of: OffsetDateTime,
    pub jobs_pending: u64,
    pub jobs_processing: u64,
    pub jobs_waiting_key: u64,
    pub jobs_dead: u64,
    /// Zero when there are no pending jobs (ADR-0061 D-D).
    pub oldest_pending_age_seconds: f64,
    /// Sum of issued minus projected watermarks across all streams (ADR-0061 D-D).
    pub projection_lag_events: u64,
    /// Families without a processing gap are omitted (ADR-0061 D-D).
    pub processing_gaps: Vec<(TicketFamily, u64)>,
    pub reserved_le_10s: u64,
    /// Counts only reservations older than 10 s in this bucket (§53.5 INV-3).
    pub reserved_le_60s: u64,
    pub reserved_gt_60s: u64,
    /// Count only `since < finalized_at <= as_of` and omit absent outcomes (ADR-0061 D-D).
    pub finalized_since: Vec<(FinalizedOutcome, u64)>,
    /// Count each active tenant with recent key use once (M22-2).
    pub tenants_active_1d: u64,
    pub tenants_active_7d: u64,
}

#[async_trait::async_trait]
pub trait HealthSnapshotPort: Send + Sync {
    async fn read_health(&self, since: OffsetDateTime) -> Result<ObservedHealth, String>;
}

/// The resident entry owns timeout, publication and freshness; adapter errors pass through (ADR-0061 D-D).
pub async fn sample(
    port: &dyn HealthSnapshotPort,
    since: OffsetDateTime,
) -> Result<ObservedHealth, String> {
    port.read_health(since).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFamilyLag {
    pub family: TicketFamily,
    pub streams: u64,
    pub lagging: u64,
    pub lag_total: u64,
    pub lag_max: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdminProbeSample {
    pub as_of: OffsetDateTime,
    /// Families without checkpoints are omitted (§4.4).
    pub streams: Vec<StreamFamilyLag>,
    pub outbox_total: u64,
    pub outbox_undelivered: u64,
    pub outbox_oldest_undelivered_age_seconds: Option<f64>,
    pub jobs_total: u64,
    pub jobs_stuck: u64,
    pub jobs_in_lease: u64,
    /// Include the deployed snapshot definition so a SQL redefinition changes the scope hash (§4.4; ADR-0061 F3).
    pub definition: String,
}

#[async_trait::async_trait]
pub trait AdminProbeSnapshotPort: Send + Sync {
    async fn admin_probe_snapshot(&self) -> Result<AdminProbeSample, String>;
}
