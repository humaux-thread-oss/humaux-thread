//! `testkit::tests::fault::graph_expand_capped` — §53.4 fault record for `DegradeCode::GraphExpandCapped`
//!   (§53.3 rule 2 counts one fault file per variant).
//! Depends-on: crates=[humaux-domain, humaux-retrieval, humaux-telemetry]; services=[]; env=[]; modules=[domain::authority, humaux-testkit, retrieval::envelope, retrieval::graph, telemetry::degrade]
//! Called-by: [testkit::tests::fault_main]
//! Invariants: [the code is emitted by retrieval::envelope::graph_expand_capped_degradation for a bounded graph-leg
//!   cap; complete, empty, skipped, and timed-out legs move nothing; this file never names the exit point (M01 D4 / G-M01-4)]
//! Spec: Baseline §53.4; §53.1; ADR-0077; ADR-0146
//!
//! Real path: `adapters::graph_expansion_repo` calls
//! `retrieval::envelope::graph_expand_capped_degradation` after a production graph expansion.
//! This file drives that same production function, so a deleted emit leaves this test red.
//! Complete, empty, and skipped legs are the negative controls.

use humaux_domain::authority::MemoryId;
use humaux_retrieval::envelope::graph_expand_capped_degradation;
use humaux_retrieval::graph::{GraphItem, GraphLeg, GraphLegStatus, GraphTruncationReason};
use humaux_telemetry::degrade::{DegradeCode, degrade_total_count};
use humaux_testkit::{FaultObservation, assert_fault_observed};

fn memory(n: u8) -> MemoryId {
    MemoryId::parse(&format!("00000000-0000-7000-8000-0000000000{n:02x}")).unwrap()
}

fn completed_leg() -> GraphLeg {
    GraphLeg::try_new(
        GraphLegStatus::Completed,
        vec![GraphItem::new(memory(2), Vec::new()).unwrap()],
        GraphTruncationReason::None,
        1,
    )
    .unwrap()
}

fn capped_leg() -> GraphLeg {
    GraphLeg::try_new(
        GraphLegStatus::Truncated,
        vec![GraphItem::new(memory(2), Vec::new()).unwrap()],
        GraphTruncationReason::NeighborCap,
        2,
    )
    .unwrap()
}

fn seed_capped_leg() -> GraphLeg {
    GraphLeg::try_new(
        GraphLegStatus::Truncated,
        vec![GraphItem::new(memory(2), Vec::new()).unwrap()],
        GraphTruncationReason::SeedCap,
        1,
    )
    .unwrap()
}

fn assert_non_cap_legs_do_not_degrade(expected_count: u64) {
    for leg in [
        completed_leg(),
        GraphLeg::empty(1),
        GraphLeg::skipped_no_slot(),
        GraphLeg::timed_out(1),
    ] {
        let codes = graph_expand_capped_degradation(&leg);
        assert!(
            codes.is_empty(),
            "complete, empty, skipped, and timed-out legs must not emit GraphExpandCapped"
        );
    }
    assert_eq!(
        degrade_total_count(DegradeCode::GraphExpandCapped),
        expected_count,
        "complete, empty, skipped, and timed-out legs must not move degrade_total"
    );
}

#[test]
fn graph_expand_capped_increments_counter_and_reports_both_forms() {
    let code = DegradeCode::GraphExpandCapped;
    let before = degrade_total_count(code);
    let codes = graph_expand_capped_degradation(&capped_leg());
    let after = degrade_total_count(code);

    let degradations_wire: Vec<String> = codes.iter().map(|c| c.line_format()).collect();
    assert_eq!(degradations_wire, ["GRAPH_EXPAND_CAPPED"]);
    assert_fault_observed(&FaultObservation {
        degrade_variant: code.as_str(),
        degrade_total_before: before,
        degrade_total_after: after,
        completeness_degradations: &degradations_wire,
    });

    assert_non_cap_legs_do_not_degrade(after);

    let seed_before = degrade_total_count(code);
    let seed_codes = graph_expand_capped_degradation(&seed_capped_leg());
    assert_eq!(
        seed_codes
            .iter()
            .map(|item| item.line_format())
            .collect::<Vec<_>>(),
        ["GRAPH_EXPAND_CAPPED"]
    );
    assert!(!seed_capped_leg().complete);
    assert_eq!(
        degrade_total_count(code),
        seed_before + 1,
        "a SeedCap leg must emit GraphExpandCapped"
    );
}
