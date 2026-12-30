//! `testkit::tests::fault::embed_provider_timeout` — §53.4 fault record for `DegradeCode::EmbedProviderTimeout`
//!   (§53.3 rule 2 counts one fault file per variant).
//! Depends-on: crates=[humaux-retrieval, humaux-telemetry]; services=[]; env=[]; modules=[humaux-testkit, retrieval::envelope, telemetry::degrade]
//! Called-by: [testkit::tests::fault_main]
//! Invariants: [the code is emitted by retrieval::envelope::embed_provider_timeout_degradation for a proven provider
//!   timeout; a successful or non-timeout embedding moves nothing; this file never names the exit point (M01 D4 / G-M01-4)]
//! Spec: Baseline §53.4; §53.1; ADR-0077; ADR-0140
//!
//! Real path: `application::recall_read` and `gateway::recall` call
//! `retrieval::envelope::embed_provider_timeout_degradation` on the production query-embedding path.
//! This file drives that same production function, so a deleted emit leaves this test red. A
//! successful embedding and a non-timeout failure are the negative controls.

use humaux_retrieval::envelope::{QueryEmbedOutcome, embed_provider_timeout_degradation};
use humaux_telemetry::degrade::{DegradeCode, degrade_total_count};
use humaux_testkit::{FaultObservation, assert_fault_observed};

fn assert_non_timeout_does_not_degrade(expected_count: u64) {
    for outcome in [QueryEmbedOutcome::Embedded, QueryEmbedOutcome::OtherFailure] {
        let codes = embed_provider_timeout_degradation(outcome);
        assert!(
            codes.is_empty(),
            "a successful or non-timeout embedding must not emit EmbedProviderTimeout"
        );
    }
    assert_eq!(
        degrade_total_count(DegradeCode::EmbedProviderTimeout),
        expected_count,
        "a successful or non-timeout embedding must not move degrade_total"
    );
}

#[test]
fn embed_provider_timeout_increments_counter_and_reports_both_forms() {
    let code = DegradeCode::EmbedProviderTimeout;
    let before = degrade_total_count(code);
    let codes = embed_provider_timeout_degradation(QueryEmbedOutcome::ProviderTimedOut);
    let after = degrade_total_count(code);

    let degradations_wire: Vec<String> = codes.iter().map(|c| c.line_format()).collect();
    assert_eq!(degradations_wire, ["EMBED_PROVIDER_TIMEOUT"]);
    assert_fault_observed(&FaultObservation {
        degrade_variant: code.as_str(),
        degrade_total_before: before,
        degrade_total_after: after,
        completeness_degradations: &degradations_wire,
    });

    assert_non_timeout_does_not_degrade(after);
}
