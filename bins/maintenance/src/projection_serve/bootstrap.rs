//! `maintenance::projection_serve::bootstrap` — Binds the library CLI's projection serve port (ADR-0139 U3).
//! Depends-on: crates=[humaux-adapters, humaux-application]; services=[PostgreSQL(role_maintenance)]; env=[]; modules=[adapters::postgres, application::projection_maintenance]
//! Called-by: [maintenance::projection_serve]
//! Invariants: [uses the caller's maintenance DSN and the role-checked pool]
//! Spec: Baseline §6.2.2; ADR-0139 U3

use humaux_adapters::postgres::MaintenanceDbPool;
use humaux_application::projection_maintenance::ProjectionServePort;

pub(super) async fn connect(dsn: &str) -> Result<impl ProjectionServePort, String> {
    // dep: PostgreSQL(role_maintenance) — §6.2.2 grants the serving switch to this role.
    MaintenanceDbPool::connect(dsn)
        .await
        .map_err(|e| format!("maintenance pool: {e:?}"))
}
