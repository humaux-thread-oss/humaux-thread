//! `consolidation-worker::graph_job` — ADR-0147 cloud-host graph snapshot job and C-M28-6 rollup snapshot pin.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, uuid]; services=[]; env=[]; modules=[adapters::postgres, application::graph_snapshot_job, domain::error, domain::lifecycle_types]
//! Called-by: []
//! Invariants: [composition uses ConsolidationDbPool only; pressure yield writes no snapshot and claims no completeness; a rollup pin accepts only a READY snapshot whose completeness is not INCOMPLETE and whose watermark matches the current M09 frontier]
//! Spec: ADR-0147

use humaux_adapters::postgres::ConsolidationDbPool;
use humaux_application::graph_snapshot_job;
pub use humaux_application::graph_snapshot_job::{
    GraphJobBudget, GraphJobOutcome, GraphJobPressure, GraphJobRollupPin,
};
use humaux_domain::GraphSnapshotScopeKind;
use humaux_domain::error::ErrorCode;
use uuid::Uuid;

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
    graph_snapshot_job::run_graph_snapshot_job_once(
        pool, tenant_id, scope_kind, scope_id, budget, pressure, fixed_seed,
    )
    .await
}

/// Validate and return a C-M28-6 rollup snapshot pin on the consolidation-worker pool.
pub async fn pin_snapshot_for_rollup(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<GraphJobRollupPin, ErrorCode> {
    graph_snapshot_job::pin_snapshot_for_rollup(pool, tenant_id, scope_kind, scope_id, snapshot_id)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_adapters::graph_snapshot_repo::{
        GraphSnapshotRollupPin, rollup_manifest_hash_with_snapshot_pin,
    };

    #[test]
    fn graph_job_runtime_does_not_call_adapter_repo_functions() {
        let production = include_str!("graph_job.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("production graph job source");
        for direct_call in [
            "default_graph_job_budget_fields",
            "default_graph_pressure_limit",
            "run_graph_snapshot_job_on_pool",
            "pin_snapshot_for_rollup_on_pool",
        ] {
            assert!(
                !production.contains(direct_call),
                "direct adapter call: {direct_call}"
            );
        }
    }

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
