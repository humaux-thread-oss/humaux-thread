//! `billing-worker::process` — assembly for the durable billing inbox use case (§71.3).
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, tokio]; services=[]; env=[]; modules=[adapters::billing_processor_repo, adapters::postgres, application::billing, application::billing_process, billing-worker::normalize, domain::error]
//! Called-by: [tests]
//! Invariants: [maintenance identity; processing policy and persistence live behind application ports]
//! Spec: Baseline §71.3; ADR-0130 D2

use crate::normalize::StoredEnvelope;
use humaux_adapters::{billing_processor_repo, postgres::MaintenanceDbPool};
use humaux_application::{billing::BillingProvider, billing_process};
use humaux_domain::error::ErrorCode;
use tokio::time::{Instant, timeout_at};

/// §78.1: caller-provided provider product to plan mapping.
pub use humaux_application::billing_process::{ProcessorBudget, ProcessorConfig};

fn provider_deadline(
    now: Instant,
    deadline: Instant,
    budget: ProcessorBudget,
) -> Result<Instant, ErrorCode> {
    if now >= deadline {
        return Err(ErrorCode::DependencyUnavailable);
    }
    Ok(deadline.min(now + budget.provider))
}

/// Bind the private envelope decoder to a validated claim budget and its absolute deadline.
pub fn processor_inbox(
    pool: &MaintenanceDbPool,
    budget: ProcessorBudget,
    deadline: Instant,
) -> Result<impl billing_process::BillingInbox + '_, ErrorCode> {
    budget.validate()?;
    Ok(billing_processor_repo::processor_inbox(
        pool,
        StoredEnvelope,
        budget,
        deadline,
    ))
}

/// §71.3: assemble the inbox adapter and process one verified event.
pub async fn process_one(
    pool: &MaintenanceDbPool,
    provider: &dyn BillingProvider,
    config: &ProcessorConfig,
) -> Result<bool, ErrorCode> {
    let budget = config.budget;
    let deadline = Instant::now()
        .checked_add(budget.invocation)
        .ok_or(ErrorCode::InvalidInput)?;
    let inbox = processor_inbox(pool, budget, deadline)?;
    let attempt = billing_process::process_one(
        &inbox,
        async |reference| {
            let until = provider_deadline(Instant::now(), deadline, budget)?;
            timeout_at(until, provider.fetch_subscription(reference))
                .await
                .map_err(|_| ErrorCode::DependencyUnavailable)?
        },
        config,
    );
    timeout_at(deadline, attempt)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
}

#[test]
fn processor_deadline_never_restarts_at_fetch() {
    let budget = ProcessorBudget::default();
    let start = Instant::now();
    let deadline = start + budget.invocation;
    let late = deadline - budget.lock;
    assert_eq!(
        provider_deadline(start, deadline, budget),
        Ok(start + budget.provider)
    );
    assert_eq!(provider_deadline(late, deadline, budget), Ok(deadline));
    assert_eq!(
        provider_deadline(deadline, deadline, budget),
        Err(ErrorCode::DependencyUnavailable)
    );
}
