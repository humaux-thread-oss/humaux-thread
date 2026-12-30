//! `testkit::tests::fault::egress_denied` — §53.4 fault record for `DegradeCode::EgressDenied`
//!   (§53.3 rule 2 counts one fault file per variant).
//! Depends-on: crates=[humaux-domain, humaux-retrieval, humaux-telemetry]; services=[]; env=[]; modules=[domain::error, humaux-testkit, retrieval::envelope, telemetry::degrade]
//! Called-by: [testkit::tests::fault_main]
//! Invariants: [the code is emitted by retrieval::envelope::egress_denied_degradation when egress or disclosure policy
//!   returns Forbidden; permitted egress moves nothing; this file never names the exit point (M01 D4 / G-M01-4)]
//! Spec: Baseline §53.4; §53.1; §7; ADR-0077
//!
//! Real path: `application::recall_read` and `gateway::recall` call
//! `retrieval::envelope::egress_denied_degradation` when query embedding returns `FORBIDDEN` from
//! egress or disclosure policy. This file drives that same production function, so a deleted emit
//! leaves this test red. Permitted egress is the negative control.

use humaux_domain::error::ErrorCode;
use humaux_retrieval::envelope::egress_denied_degradation;
use humaux_telemetry::degrade::{DegradeCode, degrade_total_count};
use humaux_testkit::{FaultObservation, assert_fault_observed};

fn assert_permitted_egress_does_not_degrade(expected_count: u64) {
    let codes = egress_denied_degradation(Ok(()));
    assert!(
        codes.is_empty(),
        "permitted egress must not emit EgressDenied"
    );
    assert_eq!(
        degrade_total_count(DegradeCode::EgressDenied),
        expected_count,
        "permitted egress must not move degrade_total"
    );
}

#[test]
fn egress_denied_increments_counter_and_reports_both_forms() {
    let code = DegradeCode::EgressDenied;
    let before = degrade_total_count(code);
    let codes = egress_denied_degradation(Err(ErrorCode::Forbidden));
    let after = degrade_total_count(code);

    let degradations_wire: Vec<String> = codes.iter().map(|c| c.line_format()).collect();
    assert_eq!(degradations_wire, ["EGRESS_DENIED"]);
    assert_fault_observed(&FaultObservation {
        degrade_variant: code.as_str(),
        degrade_total_before: before,
        degrade_total_after: after,
        completeness_degradations: &degradations_wire,
    });

    assert_permitted_egress_does_not_degrade(after);
}
