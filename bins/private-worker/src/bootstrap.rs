//! `private-worker::bootstrap` — Adapter construction and direct delegation for consumer ports (ADR-0130 D2).
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-domain, humaux-telemetry, humaux-testkit, tokio, uuid]; services=[PostgreSQL(role_consolidation_worker), PostgreSQL(role_private_worker)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::attribution_repo, adapters::byok::ssrf, adapters::consolidation_reasoner, adapters::contribution_execution_repo, adapters::contribution_reasoner, adapters::contribution_scan, adapters::disclosure, adapters::distill_repo, adapters::jobs, adapters::postgres, adapters::private_inference_rpc, adapters::structured_reasoning, application::consolidate, application::contribution_execution, application::distill_execution, application::private_inference, application::private_reasoning, domain::authority, domain::error, humaux-private-worker, private-worker::route_providers, telemetry::metrics]
//! Called-by: [private-worker::inference_rpc, private-worker::main, private-worker::route_providers, tests]
//! Invariants: [no processing loop or business decisions; health observation is best effort and never changes settlement]
//! Spec: ADR-0130 D2; ADR-0060 E3

use std::{
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use humaux_adapters::{
    byok::ssrf,
    consolidation_reasoner::{ClaimedConsolidationAdapter, consolidation_prompt_contract},
    contribution_execution_repo::ContributionExecutionRepoError,
    contribution_reasoner::{self, ClaimedContributionAdapter, ContributionReasoner},
    contribution_scan::ContributionScanner,
    disclosure::DeletionCapability,
    jobs::JobsError,
    postgres::PrivateWorkerDbPool,
    private_inference_rpc::PrivateWorkerInferenceCalls,
    structured_reasoning::{ContributionReasonerConfig, ProviderFor, ReasoningAdmissionLocator},
};
use humaux_application::consolidate::{
    ClaimedConsolidationPort, ClaimedReasoningPort, ConsolidationInference, PrivateReasoningError,
    PrivateReasoningResult, SealedPrivateReasoningRequest,
};
use humaux_application::contribution_execution::{
    ContributionExecutionFailure, ContributionExecutionRunnerConfig, ContributionExecutionUseCase,
    ContributionRouteHealth, ContributionRunOnceReport,
};
use humaux_application::distill_execution::DistillDispatchConfig;
use humaux_application::private_inference::PrivateInferenceCallsPort;
use humaux_application::private_reasoning::{
    ClaimedContributionPort, PrivateWorkerMetrics, RouteHealthObserver, bind_private_worker_metrics,
};
use humaux_domain::{authority::AuthorityClass, error::ErrorCode};
use humaux_telemetry::metrics::private_worker_counters;

use crate::route_providers::{self, RouteProviders};
use uuid::Uuid;

/// Failure of a bounded contribution run, preserving the claim and execution error classes.
#[derive(Debug)]
pub enum ContributionExecutionRunnerError {
    Jobs(JobsError),
    Repository(ContributionExecutionRepoError),
    Domain(ErrorCode),
    InvalidClaim(&'static str),
    Invariant(&'static str),
}

impl std::fmt::Display for ContributionExecutionRunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Jobs(error) => write!(f, "contribution claim failed: {error}"),
            Self::Repository(error) => write!(f, "contribution repository failed: {error}"),
            Self::Domain(error) => write!(f, "contribution contract failed: {error}"),
            Self::InvalidClaim(message) => write!(f, "invalid contribution claim: {message}"),
            Self::Invariant(message) => write!(f, "contribution invariant failed: {message}"),
        }
    }
}

impl std::error::Error for ContributionExecutionRunnerError {}

impl From<JobsError> for ContributionExecutionRunnerError {
    fn from(value: JobsError) -> Self {
        Self::Jobs(value)
    }
}

impl From<ContributionExecutionRepoError> for ContributionExecutionRunnerError {
    fn from(value: ContributionExecutionRepoError) -> Self {
        Self::Repository(value)
    }
}

impl From<ErrorCode> for ContributionExecutionRunnerError {
    fn from(value: ErrorCode) -> Self {
        Self::Domain(value)
    }
}

impl From<ContributionExecutionFailure<ContributionExecutionRepoError>>
    for ContributionExecutionRunnerError
{
    fn from(failure: ContributionExecutionFailure<ContributionExecutionRepoError>) -> Self {
        match failure {
            ContributionExecutionFailure::Port(error) => Self::Repository(error),
            ContributionExecutionFailure::Domain(error) => Self::Domain(error),
            ContributionExecutionFailure::InvalidClaim(message) => Self::InvalidClaim(message),
            ContributionExecutionFailure::Invariant(message) => Self::Invariant(message),
        }
    }
}

/// Process-owned claim and adapter assembly; the application runs the claimed contribution.
pub struct ContributionExecutionRunner<'a, 'provider> {
    pool: &'a PrivateWorkerDbPool,
    reasoner: &'a ContributionReasoner<'provider>,
    scanner: &'a ContributionScanner,
    config: ContributionExecutionRunnerConfig,
}
impl<'a, 'provider> ContributionExecutionRunner<'a, 'provider> {
    /// Assemble the worker capabilities for the bounded contribution use case.
    pub fn new(
        pool: &'a PrivateWorkerDbPool,
        reasoner: &'a ContributionReasoner<'provider>,
        scanner: &'a ContributionScanner,
        config: ContributionExecutionRunnerConfig,
    ) -> Result<Self, ErrorCode> {
        config.validate()?;
        Ok(Self {
            pool,
            reasoner,
            scanner,
            config,
        })
    }
    /// Run one exact contribution job through the application use case.
    pub async fn run_once(
        &self,
        tenant_id: Uuid,
    ) -> Result<ContributionRunOnceReport, ContributionExecutionRunnerError> {
        let io = contribution_reasoner::contribution_execution_io(
            self.pool,
            self.reasoner,
            self.scanner,
        );
        ContributionExecutionUseCase::new(&io, self, self.config.clone())?
            .run_once(self.pool, tenant_id)
            .await
    }
}

/// Ruling E3 (b): records the route health one routed call observed through the owner definer —
/// after a SUCCEEDED call a renewal (rate-limited by the definer), after a provider-refused key
/// (`credential_rejected`) one INVALID account row. Best effort: a failure is logged with a static
/// class and changes no settle — the next admission then sees the older observation (§11.2.5:
/// stale health parks, it never admits). The one call shape for distill, the consolidation RPC and the
/// contribution runner.
pub async fn observe_route_health(
    observer: &impl RouteHealthObserver,
    tenant_id: Uuid,
    model_call_id: Uuid,
    credential_rejected: bool,
    valid_for_seconds: i64,
) {
    let observation = observer
        .observe_route_health(
            tenant_id,
            model_call_id,
            credential_rejected,
            valid_for_seconds,
        )
        .await;
    crate::log_route_health(tenant_id, model_call_id, credential_rejected, observation);
}

impl ContributionRouteHealth for ContributionExecutionRunner<'_, '_> {
    async fn observe_route_health(&self, tenant: Uuid, call: Uuid, rejected: bool, seconds: i64) {
        observe_route_health(self.pool, tenant, call, rejected, seconds).await;
    }
}

/// Parse startup DNS pins and assemble the resolver shared by provider instances (§11.4).
pub fn dns_resolver(raw: &str) -> Result<(Arc<dyn ssrf::DnsResolver>, bool), String> {
    let pins = ssrf::PinnedDnsResolver::parse(raw)
        .map_err(|e| format!("invalid configuration: HUMAUX_PRIVATE_WORKER_DNS_PINS ({e:?})"))?;
    let dns_pins_configured = !pins.is_empty();
    Ok((Arc::new(pins), dns_pins_configured))
}

/// Assemble and validate the shared private reasoning config (ADR-0015 D2).
pub fn reasoner_config(permit_ttl: Duration) -> Result<ContributionReasonerConfig, String> {
    // Consolidate takes prompt/schema/budget from its own contract. These values must
    // satisfy ContributionReasonerConfig::validate (ADR-0058 D-O).
    let contract = consolidation_prompt_contract(AuthorityClass::ProjectConstraint);
    let config = ContributionReasonerConfig {
        permit_ttl,
        // ponytail: deletion semantics are unknown until a provider promises deletion;
        // move to per-recipient configuration when one is onboarded (ADR-0060 L7).
        deletion_capability: DeletionCapability::Unknown,
        system_prompt: contract.system_prompt,
        json_schema: contract.json_schema,
        max_output_tokens: contract.max_output_tokens,
    };
    config
        .validate()
        .map_err(|code| format!("invalid configuration: {code:?}"))?;
    Ok(config)
}

/// Bind each admitted locator to its provider instance (ADR-0060 D-B).
pub fn admitted_providers(routes: RouteProviders) -> Box<ProviderFor> {
    let routes = Arc::new(routes);
    Box::new(move |route: &ReasoningAdmissionLocator| routes.provider_for(route))
}

/// Shared private inference resources for the RPC and Distill modes.
pub struct InferenceRuntime {
    calls: Arc<PrivateWorkerDbPool>,
    config: Arc<ContributionReasonerConfig>,
    /// ADR-0060 D-E: resolve the admitted route without any provider identity from the wire.
    pub providers: Arc<ProviderFor>,
    health_renew_seconds: i64,
    consolidate_claim: Box<dyn ClaimedConsolidationPort>,
    contribution_claim: Box<dyn ClaimedContributionPort>,
}

impl InferenceRuntime {
    /// Bind the worker's already validated startup resources.
    pub fn new(
        calls: PrivateWorkerDbPool,
        config: ContributionReasonerConfig,
        providers: Box<ProviderFor>,
        health_renew_seconds: i64,
    ) -> Self {
        let calls = Arc::new(calls);
        let config = Arc::new(config);
        let providers: Arc<ProviderFor> = Arc::from(providers);
        let consolidate_claim = Box::new(ClaimedConsolidationAdapter {
            pool: Arc::clone(&calls),
            config: Arc::clone(&config),
            providers: Arc::clone(&providers),
        });
        let contribution_claim = Box::new(ClaimedContributionAdapter {
            pool: Arc::clone(&calls),
            config: Arc::clone(&config),
            providers: Arc::clone(&providers),
        });
        Self {
            calls,
            config,
            providers,
            health_renew_seconds,
            consolidate_claim,
            contribution_claim,
        }
    }

    /// Claim and finish through the application lifecycle port.
    pub(crate) fn calls(&self) -> impl PrivateInferenceCallsPort + '_ {
        PrivateWorkerInferenceCalls::new(&self.calls)
    }

    /// Bind the Distill process to its outbound capabilities.
    pub fn distill_runtime<'a>(
        &'a self,
        dispatch: &'a DistillDispatchConfig,
    ) -> Result<
        humaux_adapters::distill_repo::DistillRuntime<
            'a,
            humaux_adapters::attribution_repo::AttributionLadder,
        >,
        ErrorCode,
    > {
        route_providers::distill_runtime(
            &self.calls,
            &*self.providers,
            clone_config(&self.config),
            dispatch,
        )
    }
}

impl ClaimedReasoningPort for InferenceRuntime {
    async fn consolidate(
        &self,
        tenant_id: Uuid,
        consolidation_run_id: Uuid,
        sealed: SealedPrivateReasoningRequest,
    ) -> Result<ConsolidationInference, &'static str> {
        self.consolidate_claim
            .execute(tenant_id, consolidation_run_id, sealed)
            .await
    }

    async fn contribution(
        &self,
        sealed: SealedPrivateReasoningRequest,
    ) -> Result<Result<PrivateReasoningResult, PrivateReasoningError>, &'static str> {
        self.contribution_claim.execute(sealed).await
    }

    async fn observe_health(
        &self,
        tenant_id: Uuid,
        model_call_id: Uuid,
        credential_rejected: bool,
    ) {
        observe_route_health(
            self.calls.as_ref(),
            tenant_id,
            model_call_id,
            credential_rejected,
            self.health_renew_seconds,
        )
        .await;
    }
}

// The configuration is fixed for the process lifetime (ADR-0016).
fn clone_config(config: &ContributionReasonerConfig) -> ContributionReasonerConfig {
    ContributionReasonerConfig {
        permit_ttl: config.permit_ttl,
        deletion_capability: match config.deletion_capability {
            DeletionCapability::Supported => DeletionCapability::Supported,
            DeletionCapability::Unsupported => DeletionCapability::Unsupported,
            DeletionCapability::Unknown => DeletionCapability::Unknown,
        },
        system_prompt: config.system_prompt.clone(),
        json_schema: config.json_schema.clone(),
        max_output_tokens: config.max_output_tokens,
    }
}

struct TelemetryCounters;

impl PrivateWorkerMetrics for TelemetryCounters {
    fn distill_runs(&self) -> &AtomicU64 {
        private_worker_counters().distill_runs
    }

    fn distill_outputs(&self) -> &AtomicU64 {
        private_worker_counters().distill_outputs
    }

    fn reasoning_usage(&self) -> &AtomicU64 {
        private_worker_counters().reasoning_usage
    }
}

pub fn configure_private_worker_metrics() {
    static COUNTERS: TelemetryCounters = TelemetryCounters;
    bind_private_worker_metrics(&COUNTERS);
}

#[cfg(test)]
mod tests {
    use std::sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    };

    use humaux_adapters::{
        postgres::ConsolidationDbPool,
        private_inference_rpc::{ConsolidationRegistrations, RegisterCall, purpose_db_str},
    };
    use humaux_application::{
        consolidate::{
            ContentSha256, PrivateReasoningDomainId, PrivateReasoningPurpose,
            ReasoningRouteBindingId, ReasoningRouteBindingVersion, infer_claimed,
        },
        private_inference::ClaimOutcome,
    };

    use super::*;

    struct RecordContribution {
        inner: Box<dyn ClaimedContributionPort>,
        forwarded: Arc<OnceLock<SealedPrivateReasoningRequest>>,
    }

    #[async_trait::async_trait]
    impl ClaimedContributionPort for RecordContribution {
        async fn execute(
            &self,
            sealed: SealedPrivateReasoningRequest,
        ) -> Result<Result<PrivateReasoningResult, PrivateReasoningError>, &'static str> {
            self.forwarded
                .set(sealed)
                .expect("the claimed RPC reaches the port once");
            self.inner.execute(sealed).await
        }
    }

    #[tokio::test]
    #[ignore = "lane(a:shared_db) requires disposable migrated PostgreSQL"]
    async fn d17_contribution_claim_forwards_sealed_and_refuses_legacy_inference() {
        let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
            humaux_testkit::skip_or_fail(
                "d17_contribution_claim_forwards_sealed_and_refuses_legacy_inference",
                "HUMAUX_TEST_PG_DSN",
                humaux_testkit::ExternalDep::Postgres,
            );
            return;
        };
        let role_dsn = |role: &str| {
            humaux_testkit::role_login_dsn(&dsn, role, |name| std::env::var(name).ok())
                .expect("fixture role DSN")
        };
        // dep: PostgreSQL(role_consolidation_worker) — role-scoped pool call
        let registrations = ConsolidationDbPool::connect(&role_dsn("role_consolidation_worker"))
            .await
            .expect("registration pool");
        // dep: PostgreSQL(role_private_worker) — role-scoped pool call
        let pool = PrivateWorkerDbPool::connect(&role_dsn("role_private_worker"))
            .await
            .expect("claim pool");
        let call_id = Uuid::now_v7();
        let tenant_id = Uuid::now_v7();
        let expected = SealedPrivateReasoningRequest {
            reasoning_domain_id: PrivateReasoningDomainId(Uuid::now_v7()),
            binding_id: ReasoningRouteBindingId(Uuid::now_v7()),
            binding_version: ReasoningRouteBindingVersion(3),
            input_manifest_hash: ContentSha256([0x59; 32]),
            purpose: PrivateReasoningPurpose::ContributionDeidentify,
            contribution_attempt: None,
        };
        ConsolidationRegistrations::new(&registrations)
            .register(&RegisterCall {
                call_id,
                tenant_id,
                reasoning_domain_id: expected.reasoning_domain_id.0,
                binding_id: expected.binding_id.0,
                binding_version: expected.binding_version.0,
                purpose: purpose_db_str(expected.purpose),
                input_manifest_hash: expected.input_manifest_hash.0,
                consolidation_run_id: None,
                ttl: Duration::from_secs(30),
            })
            .await
            .expect("register sealed identifiers in PostgreSQL");

        let resolutions = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&resolutions);
        let providers: Box<ProviderFor> = Box::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Err("legacy contribution must refuse before provider resolution")
        });
        let mut runtime = InferenceRuntime::new(
            pool,
            reasoner_config(Duration::from_secs(30)).expect("fixture config"),
            providers,
            1800,
        );
        let forwarded = Arc::new(OnceLock::new());
        runtime.contribution_claim = Box::new(RecordContribution {
            inner: runtime.contribution_claim,
            forwarded: Arc::clone(&forwarded),
        });
        let ClaimOutcome::Claimed(registration) = runtime
            .calls()
            .claim(call_id, tenant_id)
            .await
            .expect("claim the PostgreSQL registration")
        else {
            panic!("expected a fresh claimed registration");
        };
        let (result, route) = infer_claimed(&runtime, &registration)
            .await
            .expect("claim configuration is valid");
        assert_eq!(
            forwarded.get(),
            Some(&expected),
            "sealed request at the contribution callback"
        );
        assert_eq!(
            result.expect_err("legacy inference is refused").class(),
            Some("legacy contribution inference lacks canonical public coverage")
        );
        assert!(route.is_none());
        assert_eq!(
            resolutions.load(Ordering::SeqCst),
            0,
            "no provider resolution or call"
        );
    }
}
