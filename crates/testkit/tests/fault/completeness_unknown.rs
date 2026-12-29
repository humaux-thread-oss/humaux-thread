//! `testkit::tests::fault::completeness_unknown` — §53.4 fault record for `DegradeCode::CompletenessUnknown`
//!   (§53.3 rule 2 counts one fault file per variant).
//! Depends-on: crates=[humaux-domain, humaux-retrieval, humaux-telemetry]; services=[]; env=[]; modules=[domain::error, domain::selection, humaux-testkit, retrieval::completeness, retrieval::envelope, retrieval::request, telemetry::degrade, telemetry::metrics]
//! Called-by: [testkit::tests::fault_main]
//! Invariants: [the code is emitted by retrieval::envelope::completeness_unknown_degradation for a cannot_establish
//!   envelope returned without required completeness; an exact envelope moves nothing; this file never names the exit
//!   point (M01 D4 / G-M01-4)]
//! Spec: Baseline §52.2; §53.4; §53.1; ADR-0077
//!
//! Real path: an enumeration envelope with a broken A1 ledger classifies as `cannot_establish / ledger_not_closed`.
//! Returning that result on the degraded side of the §52.2 concept pair drives
//! `retrieval::envelope::completeness_unknown_degradation`, which emits `CompletenessUnknown` and reports
//! `COMPLETENESS_UNKNOWN` in `completeness.degradations`. Requiring completeness terminates with
//! `ErrorCode::CannotEstablishCompleteness` without moving the counter, and an `EXACT` envelope emits nothing.

use std::collections::BTreeMap;
use std::time::Duration;

use humaux_domain::{error::ErrorCode, selection::AUTHORIZED_MEMORY_ENUMERATION_V1};
use humaux_retrieval::completeness::{
    CensusResult, ExactEnumeration, LedgerClosure,
    ledger::{self, LedgerReads, ProjectionReads},
};
use humaux_retrieval::envelope::{
    CannotEstablishReasonWire, CompletenessClassWire, CompletenessInputs, CountScope,
    EvidenceBlock, KnowledgeBlock, LaneStatus, PipelineBlock, ProfileBlock, ProvenanceBlock,
    ProvenanceValue, build_projection_block, completeness_unknown_degradation,
    envelope_outcome_block,
};
use humaux_retrieval::request::{
    RetrievalIntent, RetrievalRequest, build_request, resolve_registered_retrieval_profile,
};
use humaux_telemetry::{
    degrade::{DegradeCode, degrade_total_count},
    metrics::render_degrade,
};
use humaux_testkit::{FaultObservation, assert_fault_observed};

const THRESHOLD: Duration = Duration::from_secs(30);

fn enumerate_request() -> (RetrievalRequest, ProvenanceBlock) {
    let profile = resolve_registered_retrieval_profile(&BTreeMap::new()).expect("profile");
    let request =
        build_request(RetrievalIntent::trusted_memory_enumerate(), &profile).expect("request");
    let provenance = ProvenanceBlock {
        binary_build: "fault-fixture".to_owned(),
        projection_version: ProvenanceValue::NotApplicable {},
        embedding_model_id: ProvenanceValue::NotApplicable {},
        rerank_model_id: ProvenanceValue::NotApplicable {},
        card_builder_version: ProvenanceValue::NotApplicable {},
        profile_fingerprint: request.profile_fingerprint_identity().clone(),
        profile: ProfileBlock {
            top_k: request.top_k(),
            cand_k: request.cand_k(),
            cand_k_formula: request.cand_k_formula(),
            lanes: vec!["literal".to_owned()],
        },
    };
    (request, provenance)
}

fn stream_pipeline(ledger: &LedgerClosure, total: u64, visible: u64) -> PipelineBlock {
    PipelineBlock {
        evidence: EvidenceBlock::no_batch(Some(total), CountScope::StreamLedger),
        knowledge: KnowledgeBlock {
            eligible: Some(total),
            processed: Some(total),
            waiting_key: Some(0),
            failed: Some(0),
            count_scope: CountScope::StreamLedger,
        },
        projection: build_projection_block(ledger, Some(visible), THRESHOLD).value,
    }
}

fn assert_exact_control_does_not_degrade(
    request: &RetrievalRequest,
    provenance: &ProvenanceBlock,
    expected_count: u64,
) {
    let closed_ledger = ledger::close(
        LedgerReads {
            expected: 2,
            done: 2,
            ..LedgerReads::default()
        },
        ProjectionReads {
            points_expected: 2,
            points_settled: 2,
            ..ProjectionReads::default()
        },
    );
    assert!(closed_ledger.is_closed(), "control fixture must close A1");
    let closed_pipeline = stream_pipeline(&closed_ledger, 2, 2);
    let exact_census = CensusResult::enumerated(
        ExactEnumeration::new(AUTHORIZED_MEMORY_ENUMERATION_V1, 2, 2, 0).expect("exact census"),
    );

    let exact_degradations = envelope_outcome_block(
        request,
        CompletenessInputs {
            lane_status: &LaneStatus::Ok,
            census: &exact_census,
            ledger: &closed_ledger,
            pipeline: &closed_pipeline,
            provenance,
            visible: Some(2),
            context: None,
            mandatory_missing: 0,
            lag_threshold: THRESHOLD,
        },
        |outcome| {
            assert_eq!(outcome.class, CompletenessClassWire::Exact);
            assert!(outcome.exact.is_some());
            assert!(completeness_unknown_degradation(&outcome, true)?.is_empty());
            completeness_unknown_degradation(&outcome, false)
        },
    )
    .expect("exact envelope")
    .finish(|_, class, reason| {
        assert_eq!((class, reason), ("exact", "none"));
    });
    assert!(
        exact_degradations.is_empty(),
        "an EXACT completeness envelope must not emit CompletenessUnknown"
    );
    assert_eq!(
        degrade_total_count(DegradeCode::CompletenessUnknown),
        expected_count,
        "an EXACT completeness envelope must not move degrade_total"
    );
}

#[test]
fn completeness_unknown_increments_counter_and_reports_both_forms() {
    let (request, provenance) = enumerate_request();

    // Real cannot_establish scenario: A1 ledger closure is broken (expected 2 != done 1 + gaps 0 + pending 0).
    let broken_ledger = ledger::close(
        LedgerReads {
            expected: 2,
            done: 1,
            ..LedgerReads::default()
        },
        ProjectionReads {
            points_expected: 2,
            points_settled: 1,
            ..ProjectionReads::default()
        },
    );
    assert!(!broken_ledger.is_closed(), "fixture must break A1");
    let broken_pipeline = stream_pipeline(&broken_ledger, 2, 1);
    let broken_census = CensusResult::enumerated(
        ExactEnumeration::new(AUTHORIZED_MEMORY_ENUMERATION_V1, 2, 1, 0).expect("census"),
    );

    let code = DegradeCode::CompletenessUnknown;
    let before = degrade_total_count(code);
    let (degradations_wire, degraded_outcome) = envelope_outcome_block(
        &request,
        CompletenessInputs {
            lane_status: &LaneStatus::Ok,
            census: &broken_census,
            ledger: &broken_ledger,
            pipeline: &broken_pipeline,
            provenance: &provenance,
            visible: Some(1),
            context: None,
            mandatory_missing: 0,
            lag_threshold: THRESHOLD,
        },
        |outcome| {
            assert_eq!(outcome.class, CompletenessClassWire::CannotEstablish);
            assert_eq!(
                outcome.reason,
                Some(CannotEstablishReasonWire::LedgerNotClosed)
            );
            assert!(outcome.exact.is_none());
            let codes = completeness_unknown_degradation(&outcome, false)?;
            let wire: Vec<String> = codes.into_iter().map(DegradeCode::line_format).collect();
            Ok((wire, outcome))
        },
    )
    .expect("cannot_establish degraded envelope")
    .finish(|_, class, reason| {
        assert_eq!((class, reason), ("cannot_establish", "ledger_not_closed"));
    });
    let after = degrade_total_count(code);

    assert_eq!(degradations_wire, ["COMPLETENESS_UNKNOWN"]);
    assert_fault_observed(&FaultObservation {
        degrade_variant: code.as_str(),
        degrade_total_before: before,
        degrade_total_after: after,
        completeness_degradations: &degradations_wire,
    });

    let mut metrics = String::new();
    render_degrade(&mut metrics);
    let expected = format!("degrade_total{{code=\"CompletenessUnknown\"}} {after}");
    assert!(metrics.lines().any(|line| line == expected), "{metrics}");

    // §52.2 terminal half (G52-4 mutual exclusion): required completeness terminates without moving degrade_total.
    assert_eq!(
        completeness_unknown_degradation(&degraded_outcome, true),
        Err(ErrorCode::CannotEstablishCompleteness)
    );
    assert_eq!(
        degrade_total_count(code),
        after,
        "terminal CannotEstablishCompleteness must not move degrade_total"
    );

    // Negative control: an EXACT completeness envelope must not emit CompletenessUnknown.
    assert_exact_control_does_not_degrade(&request, &provenance, after);
}
