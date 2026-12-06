//! `application::projection_maintenance` — projection rebuild/verification and serving-switch boundary (ADR-0130 step 7).
//! Depends-on: crates=[async-trait, humaux-domain, humaux-projection, serde_json, uuid]; services=[]; env=[]; modules=[domain::error, domain::ids, projection::serving, projection::stream]
//! Called-by: [adapters::rebuild, adapters::retrieve, adapters::serving_repo, adapters::stream_repo, maintenance::bootstrap, maintenance::projection_serve, maintenance::projection_serve::bootstrap, maintenance::rebuild_cli, maintenance::serve, maintenance::switch_visible, tests]
//! Invariants: [adapter retains generation and serving-switch transactions; no serving switch or job lease changes]
//! Spec: §15.2; §16.3; ADR-0057 D-C; ADR-0064 D-E/D-F; ADR-0068

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use humaux_domain::error::ErrorCode;
use humaux_domain::ids::{TenantId, WorkspaceId};
use humaux_projection::serving::{ContinuationVerdict, StreamFamily, SwitchRejection};
use humaux_projection::stream::StreamKey;
use serde_json::Value;
use uuid::Uuid;

#[async_trait::async_trait]
pub trait TicketSweepPort: Send + Sync {
    async fn sweep_lost(
        &self,
        tenant: Uuid,
        lost_after: Duration,
        limit: i64,
    ) -> Result<u64, (ErrorCode, String)>;

    async fn expire_ingest_tickets(
        &self,
        tenant: Uuid,
        limit: i64,
    ) -> Result<u64, (ErrorCode, String)>;
}

pub enum Scope {
    One {
        tenant: Uuid,
        workspace: Option<Uuid>,
    },
    All,
}

pub struct Stream {
    pub key: StreamKey,
    pub collection: String,
}

/// Matches the rebuild receipt CHECK in migration 0233 (ADR-0064 D-F).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Equivalent,
    NotEquivalent,
    ReEmbedRequired,
    CannotEstablish,
}

pub struct StreamOutcome {
    pub verdict: Verdict,
    pub refused: bool,
    pub receipt: Value,
}

pub type Pump<'a> = dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> + Sync + 'a;

/// Explicit operator bounds, without defaults (§78.1).
pub struct RebuildOptions<'p, 'a> {
    pub batch: i32,
    pub wait: Duration,
    /// Explicit legacy re-embedding consent.
    pub allow_reembed: Option<u64>,
    pub require_stored_vector: bool,
    pub pump: &'p Pump<'a>,
}

pub struct BackfillReport {
    pub json: Value,
    /// Points without a registration are left untouched (ADR-0068 D-I).
    pub strays: u64,
}

/// §16.3 requires every criterion to hold before the serving switch can commit.
#[must_use = "Rejected/TargetVersionMissing mean the switch did NOT happen — silently \
              discarding this hides a real switch failure behind an apparent success"]
#[derive(Debug, PartialEq, Eq)]
pub enum SwitchOutcome {
    /// The retired serving row is retained for rollback (§16.3).
    Switched,
    /// Returns every failed switch criterion (§16.3).
    Rejected(Vec<SwitchRejection>),
    /// A missing target rolls back the switch to preserve the existing serving row (§16.3).
    TargetVersionMissing,
}

pub struct VisibleStreamCandidate<'a> {
    pub tenant: TenantId,
    /// The workspace is the `scope_id` stamped on Qdrant points (ADR-0057 D-C).
    pub workspace: WorkspaceId,
    /// Both counts use the collection registered for this tenant's placement (§17.3).
    pub collection: &'a str,
    pub candidate_version: &'a str,
    pub candidate_tombstoned: &'a [i64],
    /// `None` permits first activation using the candidate read-back alone (ADR-0017, §16.3).
    pub serving_version: Option<&'a str>,
    pub serving_tombstoned: &'a [i64],
}

/// §16.3 compares candidate and serving counts against their respective version tags.
pub type VisiblePair = (Option<(String, u64)>, Option<(String, u64)>);

/// Visibility-free counts are restricted to operator checks (ADR-0057 D-C).
#[async_trait::async_trait]
pub trait VisibleStreamCountPort: Send + Sync {
    /// Counts non-tombstoned Qdrant points, with `None` for an unavailable or empty version (ADR-0057 D-C).
    async fn count_stream_version(
        &self,
        collection: &str,
        tenant: TenantId,
        workspace: WorkspaceId,
        version: &str,
        tombstoned_seqs: &[i64],
    ) -> Option<u64>;
}

pub trait VisibleStreamCountFactory {
    fn connect(&self, host: &str, port: u16) -> Result<Box<dyn VisibleStreamCountPort>, String>;
}

pub async fn visible_pair<P: VisibleStreamCountPort + ?Sized>(
    port: &P,
    c: &VisibleStreamCandidate<'_>,
) -> VisiblePair {
    let shadow = port
        .count_stream_version(
            c.collection,
            c.tenant,
            c.workspace,
            c.candidate_version,
            c.candidate_tombstoned,
        )
        .await
        .map(|n| (c.candidate_version.to_string(), n));
    let serving = match c.serving_version {
        Some(v) => port
            .count_stream_version(c.collection, c.tenant, c.workspace, v, c.serving_tombstoned)
            .await
            .map(|n| (v.to_string(), n)),
        None => None,
    };
    (shadow, serving)
}

#[async_trait::async_trait]
pub trait ProjectionServePort: Send + Sync {
    type Error: fmt::Display + fmt::Debug + Send;

    /// §15.2 requires audit on `FAILED -> RETIRED_FAILED`.
    async fn retire_failed(&self, key: &StreamKey, error_class: &str) -> Result<Vec<i64>, String>;

    async fn switch_projection_version(
        &self,
        family: &StreamFamily,
        new_version: &str,
        visible_shadow: Option<(String, u64)>,
        visible_serving: Option<(String, u64)>,
        continuation: ContinuationVerdict,
    ) -> Result<SwitchOutcome, Self::Error>;
}

pub async fn retire_failed<P: ProjectionServePort>(
    port: &P,
    key: &StreamKey,
    error_class: &str,
) -> Result<Vec<i64>, String> {
    port.retire_failed(key, error_class).await
}

pub async fn switch_projection_version<P: ProjectionServePort>(
    port: &P,
    family: &StreamFamily,
    new_version: &str,
    visible_shadow: Option<(String, u64)>,
    visible_serving: Option<(String, u64)>,
    continuation: ContinuationVerdict,
) -> Result<SwitchOutcome, P::Error> {
    port.switch_projection_version(
        family,
        new_version,
        visible_shadow,
        visible_serving,
        continuation,
    )
    .await
}

/// The adapter owns rebuild SQL and generation transactions (ADR-0064 D-E/D-F).
#[async_trait::async_trait]
pub trait ProjectionMaintenancePort: Send + Sync {
    type Error: Send;
    async fn streams(&self, scope: &Scope) -> Result<Vec<Stream>, Self::Error>;
    async fn rebuild(
        &self,
        stream: &Stream,
        options: &RebuildOptions<'_, '_>,
    ) -> Result<StreamOutcome, Self::Error>;
    /// Verification compares PostgreSQL and the projection without writing (ADR-0064 D-F).
    async fn verify(&self, stream: &Stream) -> Result<StreamOutcome, Self::Error>;
    async fn backfill(&self, stream: &Stream) -> Result<BackfillReport, Self::Error>;
}

pub trait ProjectionRecoveryFactory {
    type Constructor;
}

#[async_trait::async_trait(?Send)]
pub trait ProjectionRecoveryPort {
    type Error;
    type Stream;
    type Run;
    type Report;

    async fn streams(&self, tenant: Uuid) -> Result<Vec<Self::Stream>, Self::Error>;
    async fn precheck(&self, stream: &Self::Stream) -> Result<Result<i64, Value>, Self::Error>;
    async fn open(&self, stream: &Self::Stream) -> Result<Self::Run, Self::Error>;
    async fn ensure_collection(&self, stream: &Self::Stream) -> Result<(), Self::Error>;
    async fn issue(&self, stream: &Self::Stream, run: &Self::Run) -> Result<i64, Self::Error>;
    async fn wait(
        &self,
        stream: &Self::Stream,
        run: &Self::Run,
        timeout: Duration,
    ) -> Result<bool, Self::Error>;
    async fn verify_run(
        &self,
        stream: &Self::Stream,
        run: &Self::Run,
    ) -> Result<(Self::Report, u64), Self::Error>;
    async fn verify_stream(
        &self,
        stream: &Self::Stream,
        run: &Self::Run,
    ) -> Result<Self::Report, Self::Error>;
    async fn close(
        &self,
        stream: &Self::Stream,
        run: &Self::Run,
        report: &Self::Report,
    ) -> Result<(), Self::Error>;
}

pub async fn streams<P: ProjectionMaintenancePort>(
    port: &P,
    scope: &Scope,
) -> Result<Vec<Stream>, P::Error> {
    port.streams(scope).await
}

pub async fn rebuild<P: ProjectionMaintenancePort>(
    port: &P,
    stream: &Stream,
    options: &RebuildOptions<'_, '_>,
) -> Result<StreamOutcome, P::Error> {
    port.rebuild(stream, options).await
}

pub async fn verify<P: ProjectionMaintenancePort>(
    port: &P,
    stream: &Stream,
) -> Result<StreamOutcome, P::Error> {
    port.verify(stream).await
}

pub async fn backfill<P: ProjectionMaintenancePort>(
    port: &P,
    stream: &Stream,
) -> Result<BackfillReport, P::Error> {
    port.backfill(stream).await
}
