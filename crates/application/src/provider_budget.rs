//! `application::provider_budget` — Provider reservation reconciliation (§19.2).
//! Depends-on: crates=[humaux-domain]; services=[]; env=[]; modules=[domain::error, domain::ids]
//! Called-by: [adapters::provider_budget, maintenance::bootstrap, maintenance::serve]
//! Invariants: []
//! Spec: §19.2; ADR-0062 D-C

use humaux_domain::{error::ErrorCode, ids::TenantId};

pub trait ProviderBudgetSweepPort {
    fn reap_expired(
        &self,
        tenant: TenantId,
        limit: i32,
    ) -> impl Future<Output = Result<i32, ErrorCode>> + Send;
}
