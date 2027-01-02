//! `application::graph_snapshot_job` — ADR-0139 port for ADR-0147 graph jobs and C-M28-6 pins.
//! Depends-on: crates=[async-trait, humaux-domain, tokio, uuid]; services=[]; env=[]; modules=[domain::error, domain::lifecycle_types]
//! Called-by: [adapters::graph_snapshot_repo, consolidation-worker::graph_job]
//! Invariants: [adapter owns the PostgreSQL transaction, pressure yield writes no snapshot, rollup pin requires a current READY snapshot]
//! Spec: ADR-0139; ADR-0147

use humaux_domain::GraphSnapshotScopeKind;
use humaux_domain::error::ErrorCode;
use uuid::Uuid;

/// Bounds for one cloud-host graph analysis job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphJobBudget {
    pub max_bytes: u64,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_path_depth: usize,
}

impl Default for GraphJobBudget {
    fn default() -> Self {
        Self {
            max_bytes: 512 * 1024 * 1024,
            max_nodes: 100_000,
            max_edges: 400_000,
            max_path_depth: 8,
        }
    }
}

/// PostgreSQL active-backend pressure bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphJobPressure {
    pub max_active_backends: i64,
}

impl Default for GraphJobPressure {
    fn default() -> Self {
        Self {
            max_active_backends: 16,
        }
    }
}

/// Why a cloud-host snapshot job stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphJobOutcome {
    SkippedBusy,
    CapacityRefused {
        snapshot_id: Uuid,
    },
    Ready {
        snapshot_id: Uuid,
        manifest_sha256: String,
    },
    YieldedBackpressure {
        active_backends: i64,
        limit: i64,
    },
}

/// C-M28-6 pin bound to a READY graph snapshot and current M09 frontier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphJobRollupPin {
    pub tenant_id: Uuid,
    pub snapshot_id: Uuid,
    pub scope_kind: GraphSnapshotScopeKind,
    pub scope_id: Uuid,
    pub input_watermark: i64,
    pub manifest_sha256: String,
}

/// Narrow I/O boundary; the implementation retains lock, pressure and transaction ownership.
#[async_trait::async_trait]
pub trait GraphSnapshotJobPort: Send + Sync {
    async fn run_job(
        &self,
        tenant_id: Uuid,
        scope_kind: GraphSnapshotScopeKind,
        scope_id: Uuid,
        budget: GraphJobBudget,
        pressure: GraphJobPressure,
        fixed_seed: i64,
    ) -> Result<GraphJobOutcome, ErrorCode>;

    async fn pin_for_rollup(
        &self,
        tenant_id: Uuid,
        scope_kind: GraphSnapshotScopeKind,
        scope_id: Uuid,
        snapshot_id: Uuid,
    ) -> Result<GraphJobRollupPin, ErrorCode>;
}

pub async fn run_graph_snapshot_job_once(
    port: &impl GraphSnapshotJobPort,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphJobBudget,
    pressure: GraphJobPressure,
    fixed_seed: i64,
) -> Result<GraphJobOutcome, ErrorCode> {
    port.run_job(
        tenant_id, scope_kind, scope_id, budget, pressure, fixed_seed,
    )
    .await
}

pub async fn pin_snapshot_for_rollup(
    port: &impl GraphSnapshotJobPort,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<GraphJobRollupPin, ErrorCode> {
    port.pin_for_rollup(tenant_id, scope_kind, scope_id, snapshot_id)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RecordedJobCall {
        tenant_id: Uuid,
        scope_kind: GraphSnapshotScopeKind,
        scope_id: Uuid,
        budget: GraphJobBudget,
        pressure: GraphJobPressure,
        fixed_seed: i64,
    }

    #[derive(Default)]
    struct RecordingPort {
        call: Mutex<Option<RecordedJobCall>>,
    }

    #[async_trait::async_trait]
    impl GraphSnapshotJobPort for RecordingPort {
        async fn run_job(
            &self,
            tenant_id: Uuid,
            scope_kind: GraphSnapshotScopeKind,
            scope_id: Uuid,
            budget: GraphJobBudget,
            pressure: GraphJobPressure,
            fixed_seed: i64,
        ) -> Result<GraphJobOutcome, ErrorCode> {
            *self.call.lock().unwrap() = Some(RecordedJobCall {
                tenant_id,
                scope_kind,
                scope_id,
                budget,
                pressure,
                fixed_seed,
            });
            Ok(GraphJobOutcome::YieldedBackpressure {
                active_backends: 17,
                limit: pressure.max_active_backends,
            })
        }

        async fn pin_for_rollup(
            &self,
            _: Uuid,
            _: GraphSnapshotScopeKind,
            _: Uuid,
            _: Uuid,
        ) -> Result<GraphJobRollupPin, ErrorCode> {
            Err(ErrorCode::Conflict)
        }
    }

    #[test]
    fn job_port_preserves_budget_pressure_and_fail_closed_pin() {
        let port = RecordingPort::default();
        let tenant = Uuid::from_u128(1);
        let scope = Uuid::from_u128(2);
        let snapshot = Uuid::from_u128(3);
        let budget = GraphJobBudget::default();
        let pressure = GraphJobPressure::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let outcome = runtime.block_on(run_graph_snapshot_job_once(
            &port,
            tenant,
            GraphSnapshotScopeKind::User,
            scope,
            budget,
            pressure,
            29,
        ));
        assert_eq!(
            outcome,
            Ok(GraphJobOutcome::YieldedBackpressure {
                active_backends: 17,
                limit: 16
            })
        );
        assert_eq!(
            *port.call.lock().unwrap(),
            Some(RecordedJobCall {
                tenant_id: tenant,
                scope_kind: GraphSnapshotScopeKind::User,
                scope_id: scope,
                budget,
                pressure,
                fixed_seed: 29,
            })
        );
        assert_eq!(
            runtime.block_on(pin_snapshot_for_rollup(
                &port,
                tenant,
                GraphSnapshotScopeKind::User,
                scope,
                snapshot,
            )),
            Err(ErrorCode::Conflict)
        );
    }
}
