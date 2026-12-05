//! `maintenance::projection_serve::bootstrap` — Binds the library CLI's projection serve port (ADR-0139 U3).
//! Depends-on: crates=[humaux-adapters, humaux-application, tokio]; services=[PostgreSQL(role_maintenance)]; env=[]; modules=[adapters::postgres, application::projection_maintenance]
//! Called-by: [maintenance::projection_serve]
//! Invariants: [uses the caller's maintenance DSN and the role-checked pool]
//! Spec: Baseline §6.2.2; ADR-0139 U3

use humaux_adapters::postgres::ConnectMaintenancePool;
use humaux_application::projection_maintenance::ProjectionServePort;

pub(super) async fn connect(
    dsn: &str,
    connector: &impl ConnectMaintenancePool,
) -> Result<impl ProjectionServePort, String> {
    // dep: PostgreSQL(role_maintenance) — §6.2.2 serving switch identity
    connector
        .projection_serve(dsn)
        .await
        .map_err(|e| match e {
            humaux_adapters::postgres::PoolInitError::Connect(_) => format!("projection connector: {e:?}"),
            _ => format!("maintenance pool: {e:?}"),
        })
}

#[cfg(test)]
mod tests {
    use super::connect;
    use humaux_adapters::postgres::MaintenancePoolConnector;

    #[tokio::test]
    async fn projection_serve_maps_malformed_pool_dsn() {
        let result = connect(
            "postgres://role_maintenance@127.0.0.1:bad/test",
            &MaintenancePoolConnector {},
        )
        .await;
        let error = result.err().expect("malformed DSN");
        assert_eq!(
            error,
            "maintenance pool: Connect(Configuration(InvalidPort))"
        );
    }

    #[tokio::test]
    async fn projection_serve_rejects_wrong_pool_role() {
        let Some(dsn) = crate::throwaway::base_dsn("projection_serve_rejects_wrong_pool_role")
        else {
            return;
        };
        let error = connect(&dsn, &MaintenancePoolConnector {})
            .await
            .err()
            .expect("owner DSN must be rejected");
        assert!(
            error.starts_with("maintenance pool: RoleMismatch { expected: \"role_maintenance\","),
            "{error}"
        );
    }
}
