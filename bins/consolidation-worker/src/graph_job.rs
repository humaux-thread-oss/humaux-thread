//! `consolidation-worker::graph_job` — ADR-0147 cloud-host graph snapshot job and C-M28-6 rollup snapshot pin.
//! Depends-on: crates=[humaux-adapters, humaux-domain, uuid]; services=[]; env=[]; modules=[adapters::graph_snapshot_repo, adapters::postgres, domain::error, domain::lifecycle_types]
//! Called-by: []
//! Invariants: [composition uses ConsolidationDbPool only; pressure yield writes no snapshot and claims no completeness; a rollup pin accepts only a READY snapshot whose completeness is not INCOMPLETE and whose watermark matches the current M09 frontier]
//! Spec: ADR-0147

use humaux_adapters::graph_snapshot_repo::{
    default_graph_job_budget_fields, default_graph_pressure_limit, pin_snapshot_for_rollup_on_pool,
    run_graph_snapshot_job_on_pool,
};
use humaux_adapters::postgres::ConsolidationDbPool;
use humaux_domain::GraphSnapshotScopeKind;
use humaux_domain::error::ErrorCode;
use uuid::Uuid;

/// Caller-configured analysis bounds for one cloud-host graph job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphJobBudget {
    /// Maximum estimated bytes.
    pub max_bytes: u64,
    /// Maximum node count.
    pub max_nodes: usize,
    /// Maximum edge count.
    pub max_edges: usize,
    /// Maximum BFS depth for bounded reachability.
    pub max_path_depth: usize,
}

impl Default for GraphJobBudget {
    fn default() -> Self {
        let (max_bytes, max_nodes, max_edges, max_path_depth) = default_graph_job_budget_fields();
        Self {
            max_bytes,
            max_nodes,
            max_edges,
            max_path_depth,
        }
    }
}

/// Caller-configured PostgreSQL active-backend pressure bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphJobPressure {
    /// Maximum active backends allowed before the job yields.
    pub max_active_backends: i64,
}

impl Default for GraphJobPressure {
    fn default() -> Self {
        Self {
            max_active_backends: default_graph_pressure_limit(),
        }
    }
}

/// Why a cloud-host snapshot job stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphJobOutcome {
    /// Another session holds the single graph-analysis advisory lock.
    SkippedBusy,
    /// Pre-load budget refused the input; the snapshot is not READY.
    CapacityRefused {
        /// Snapshot written as INCOMPLETE/STALE.
        snapshot_id: Uuid,
    },
    /// Snapshot reached READY.
    Ready {
        /// New snapshot id.
        snapshot_id: Uuid,
        /// Deterministic manifest digest.
        manifest_sha256: String,
    },
    /// PostgreSQL active-backend pressure reached the configured bound.
    YieldedBackpressure {
        /// Active backends observed on the current database.
        active_backends: i64,
        /// Configured active-backend bound.
        limit: i64,
    },
}

/// C-M28-6 pin that binds an authorized READY graph snapshot into an M15 rollup manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphJobRollupPin {
    /// Tenant that owns the snapshot.
    pub tenant_id: Uuid,
    /// READY snapshot id.
    pub snapshot_id: Uuid,
    /// USER or WORKSPACE scope kind.
    pub scope_kind: GraphSnapshotScopeKind,
    /// Scope id matching the snapshot row.
    pub scope_id: Uuid,
    /// Snapshot input watermark at pin time.
    pub input_watermark: i64,
    /// Snapshot manifest digest.
    pub manifest_sha256: String,
}

/// Run one bounded graph snapshot job on the consolidation-worker pool.
pub async fn run_graph_snapshot_job_once(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphJobBudget,
    pressure: GraphJobPressure,
    fixed_seed: i64,
) -> Result<GraphJobOutcome, ErrorCode> {
    let (kind, snapshot_id, manifest_sha256, active_backends, limit) =
        run_graph_snapshot_job_on_pool(
            pool,
            tenant_id,
            (scope_kind, scope_id),
            (
                budget.max_bytes,
                budget.max_nodes,
                budget.max_edges,
                budget.max_path_depth,
            ),
            pressure.max_active_backends,
            fixed_seed,
        )
        .await?;
    match kind {
        0 => Ok(GraphJobOutcome::SkippedBusy),
        1 => Ok(GraphJobOutcome::CapacityRefused {
            snapshot_id: snapshot_id.ok_or(ErrorCode::Internal)?,
        }),
        2 => Ok(GraphJobOutcome::Ready {
            snapshot_id: snapshot_id.ok_or(ErrorCode::Internal)?,
            manifest_sha256: manifest_sha256.ok_or(ErrorCode::Internal)?,
        }),
        3 => Ok(GraphJobOutcome::YieldedBackpressure {
            active_backends,
            limit,
        }),
        _ => Err(ErrorCode::Internal),
    }
}

/// Validate and return a C-M28-6 rollup snapshot pin on the consolidation-worker pool.
pub async fn pin_snapshot_for_rollup(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<GraphJobRollupPin, ErrorCode> {
    let (tenant_id, snapshot_id, scope_kind, scope_id, input_watermark, manifest_sha256) =
        pin_snapshot_for_rollup_on_pool(pool, tenant_id, scope_kind, scope_id, snapshot_id).await?;
    Ok(GraphJobRollupPin {
        tenant_id,
        snapshot_id,
        scope_kind,
        scope_id,
        input_watermark,
        manifest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_adapters::graph_snapshot_repo::{
        GraphSnapshotRollupPin, rollup_manifest_hash_with_snapshot_pin,
    };

    #[test]
    fn graph_job_composition_stays_off_sqlx_byok_and_openbao() {
        let cargo = include_str!("../Cargo.toml");
        for line in cargo.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let key = trimmed.split(['=', ' ', '{']).next().unwrap_or(trimmed);
            assert_ne!(key, "sqlx");
            assert_ne!(key, "byok");
            assert_ne!(key, "openbao");
            assert_ne!(key, "humaux-byok");
            assert_ne!(key, "humaux-openbao");
        }
        let _ = run_graph_snapshot_job_once;
        let _ = pin_snapshot_for_rollup;
        let pin = GraphSnapshotRollupPin {
            tenant_id: Uuid::from_u128(1),
            snapshot_id: Uuid::from_u128(2),
            scope_kind: GraphSnapshotScopeKind::User,
            scope_id: Uuid::from_u128(3),
            input_watermark: 4,
            manifest_sha256: "aa".repeat(32),
        };
        let base = [9u8; 32];
        let first = rollup_manifest_hash_with_snapshot_pin(&base, &pin);
        let second = rollup_manifest_hash_with_snapshot_pin(&base, &pin);
        assert_eq!(first, second);
        let mut other_snapshot = pin.clone();
        other_snapshot.snapshot_id = Uuid::from_u128(8);
        assert_ne!(
            first,
            rollup_manifest_hash_with_snapshot_pin(&base, &other_snapshot)
        );
        let mut other_watermark = pin.clone();
        other_watermark.input_watermark = 5;
        assert_ne!(
            first,
            rollup_manifest_hash_with_snapshot_pin(&base, &other_watermark)
        );
    }
}
