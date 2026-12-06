//! `application::partition_retention` — operator use cases for partition lifecycle and retention.
//! Depends-on: crates=[async-trait, serde, time, uuid]; services=[]; env=[]; modules=[application::scheduler]
//! Called-by: [adapters::maintenance_repo, maintenance::bootstrap, maintenance::retention, tests]
//! Invariants: [the authorized adapter owns cutoff, lock, export, drop and audit transaction semantics]
//! Spec: §48.1; §77; ADR-0063 D-F/D-I

use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::scheduler::PartitionTable;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApproveReceipt {
    pub policy_id: Uuid,
    /// The next revision for this `table_key` (ADR-0063 D-C).
    pub policy_revision: i32,
    /// The `RETENTION_POLICY_APPROVED` §77 row.
    pub audit_event_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreatedLeaf {
    pub table_key: &'static str,
    /// UTC month start in RFC 3339 (ADR-0063 D-E).
    pub month_start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreatePartitionsReceipt {
    /// An already closed horizon produces neither new leaves nor an audit row (ADR-0063 D-F).
    pub created: Vec<CreatedLeaf>,
    /// `PARTITIONS_CREATED` audit row (§77).
    pub audit_event_id: Option<Uuid>,
}

/// Only policy and registry IDs may select what to drop (ADR-0063 D-I).
#[derive(Debug, Clone)]
pub struct DropRequest<'a> {
    /// The latest effective policy revision for the table must allow dropping (ADR-0063 D-I).
    pub policy_id: Uuid,
    /// Omission is allowed only for the dry-run listing (ADR-0063 D-I).
    pub registry_id: Option<Uuid>,
    /// Required destination for the pre-drop COPY (ADR-0063 D-I).
    pub export_dir: &'a Path,
    /// Transaction-wide PostgreSQL `lock_timeout` (ADR-0063 D-I).
    pub lock_timeout: Duration,
    /// Preview and roll back (ADR-0063 D-I).
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckedLeaf {
    pub registry_id: Uuid,
    /// Its schema-qualified name.
    pub leaf: String,
    /// RFC 3339 UTC lower bound, with `None` for PostgreSQL `MINVALUE` (ADR-0063 D-C).
    pub lower_bound: Option<String>,
    /// RFC 3339 UTC.
    pub upper_bound: String,
    pub row_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DueLeaf {
    #[serde(flatten)]
    pub leaf: CheckedLeaf,
    /// `ok` or the refusal code.
    pub verdict: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DropReceipt {
    #[serde(flatten)]
    pub leaf: CheckedLeaf,
    pub policy_id: Uuid,
    pub policy_revision: i32,
    pub export_path: String,
    /// Its sha256 (lowercase hex).
    pub export_sha256: String,
    /// Replay omits statements because the registry stores only the drop receipt fields (ADR-0063 D-I).
    pub statements: Vec<String>,
    /// `PARTITION_DROPPED` audit row (§77), omitted when replaying the stored receipt (ADR-0063 D-I).
    pub audit_event_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropOutcome {
    /// Per-leaf savepoints isolate refusals, and the listing omits `not_due` leaves (ADR-0063 D-I).
    Listed(Vec<DueLeaf>),
    DryRun {
        leaf: CheckedLeaf,
        /// The statement builder is shared with `control.partition_drop` (ADR-0063 D-I).
        statements: Vec<String>,
        export_path: String,
    },
    /// The drop and its receipt and audit share the adapter transaction (ADR-0063 D-I).
    Dropped(DropReceipt),
    /// Replaying a dropped registry ID returns its stored receipt (ADR-0063 D-I).
    AlreadyDropped(DropReceipt),
}

pub struct RetentionAdmin<'a> {
    pub actor: &'a str,
    pub reason: &'a str,
    pub ticket: &'a str,
    pub trace_id: &'a str,
    pub step_up_auth_context: &'a str,
}

/// The adapter owns the operator authorization check and transaction (ADR-0063 D-H/D-I).
#[async_trait::async_trait(?Send)]
pub trait PartitionRetentionPort {
    type Error;

    async fn approve_policy(
        &self,
        table: PartitionTable,
        months: Option<i32>,
        effective_at: OffsetDateTime,
        timeout: Duration,
        admin: RetentionAdmin<'_>,
    ) -> Result<ApproveReceipt, Self::Error>;

    async fn extend_horizon(
        &self,
        months_ahead: i32,
        timeout: Duration,
        admin: RetentionAdmin<'_>,
    ) -> Result<CreatePartitionsReceipt, Self::Error>;

    async fn execute_retention(
        &self,
        request: &DropRequest<'_>,
        admin: RetentionAdmin<'_>,
    ) -> Result<DropOutcome, Self::Error>;
}

pub async fn approve<P: PartitionRetentionPort>(
    port: &P,
    table: PartitionTable,
    months: Option<i32>,
    effective_at: OffsetDateTime,
    timeout: Duration,
    admin: RetentionAdmin<'_>,
) -> Result<ApproveReceipt, P::Error> {
    port.approve_policy(table, months, effective_at, timeout, admin)
        .await
}

pub async fn create_partitions<P: PartitionRetentionPort>(
    port: &P,
    months_ahead: i32,
    timeout: Duration,
    admin: RetentionAdmin<'_>,
) -> Result<CreatePartitionsReceipt, P::Error> {
    port.extend_horizon(months_ahead, timeout, admin).await
}

pub async fn execute<P: PartitionRetentionPort>(
    port: &P,
    request: &DropRequest<'_>,
    admin: RetentionAdmin<'_>,
) -> Result<DropOutcome, P::Error> {
    port.execute_retention(request, admin).await
}
