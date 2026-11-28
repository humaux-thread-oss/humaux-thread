//! `private-worker::tests::support::claimed_registration` — PostgreSQL claim and sealed-request forwarding witness.
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-testkit, tokio]; services=[PostgreSQL(role_consolidation_worker), PostgreSQL(role_private_worker)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, adapters::private_inference_rpc, application::consolidate, application::private_inference, humaux-testkit, private-worker::bootstrap]
//! Called-by: [private-worker::bootstrap]
//! Invariants: [register and claim through their typed PostgreSQL roles; use the real contribution adapter without provider dispatch]
//! Spec: Baseline §11.8; ADR-0139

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
        ContentSha256, PrivateReasoningDomainId, PrivateReasoningPurpose, ReasoningRouteBindingId,
        ReasoningRouteBindingVersion, infer_claimed,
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
