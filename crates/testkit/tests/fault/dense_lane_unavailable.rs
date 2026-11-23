//! `testkit::tests::fault::dense_lane_unavailable` — ADR-0140 G8c and §53.4.
//! Depends-on: crates=[humaux-domain, humaux-retrieval, humaux-telemetry]; services=[]; env=[]; modules=[domain::error, humaux-testkit, retrieval::completeness, retrieval::envelope, retrieval::request, telemetry::degrade, telemetry::metrics]
//! Called-by: [testkit::tests::fault_main]
//! Invariants: []
//! Spec: ADR-0140 D-G; Baseline §53.4

use std::time::Duration;

use humaux_domain::error::ErrorCode;
use humaux_retrieval::completeness::{
    CensusResult,
    ledger::{self, LedgerReads, ProjectionReads},
};
use humaux_retrieval::envelope::{
    CannotEstablishReasonWire, CompletenessClassWire, CompletenessInputs, CountScope,
    EvidenceBlock, KnowledgeBlock, LaneStatus, PipelineBlock, ProfileBlock, ProvenanceBlock,
    ProvenanceValue, build_projection_block, sparse_only_outcome_block,
};
use humaux_retrieval::request::{
    RetrievalIntent, RetrievalRequest, build_request, resolve_registered_retrieval_profile,
};
use humaux_telemetry::{
    degrade::{DegradeCode, degrade_total_count},
    metrics::render_degrade,
};
use humaux_testkit::{FaultObservation, assert_fault_observed};

#[test]
fn dense_lane_unavailable_counts_only_an_accepted_sparse_answer() {
    let profile = resolve_registered_retrieval_profile(&Default::default()).unwrap();
    let intent = RetrievalIntent::new(
        "ordinary query".to_owned(),
        vec![],
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let request = build_request(intent, &profile).unwrap();
    let ledger = ledger::close(LedgerReads::default(), ProjectionReads::default());
    let threshold = Duration::from_secs(30);
    let pipeline = PipelineBlock {
        evidence: EvidenceBlock::no_batch(Some(0), CountScope::StreamLedger),
        knowledge: KnowledgeBlock {
            eligible: Some(0),
            processed: Some(0),
            waiting_key: Some(0),
            failed: Some(0),
            count_scope: CountScope::StreamLedger,
        },
        projection: build_projection_block(&ledger, Some(0), threshold).value,
    };
    let serving = ProvenanceValue::Used {
        id: "serving-generation".to_owned(),
    };
    let provenance = ProvenanceBlock {
        binary_build: "fixture".to_owned(),
        projection_version: serving.clone(),
        embedding_model_id: ProvenanceValue::Used {
            id: "dense-fixture-model".to_owned(),
        },
        rerank_model_id: ProvenanceValue::NotApplicable {},
        card_builder_version: ProvenanceValue::NotApplicable {},
        profile_fingerprint: request.profile_fingerprint_identity().clone(),
        profile: ProfileBlock {
            top_k: request.top_k(),
            cand_k: request.cand_k(),
            cand_k_formula: request.cand_k_formula(),
            lanes: Vec::new(),
        },
    };
    let census = CensusResult::ok_without_enumeration();
    let inputs = || CompletenessInputs {
        lane_status: &LaneStatus::Ok,
        census: &census,
        ledger: &ledger,
        pipeline: &pipeline,
        provenance: &provenance,
        visible: Some(0),
        context: None,
        mandatory_missing: 0,
        lag_threshold: threshold,
    };

    let code = DegradeCode::DenseLaneUnavailable;
    assert_eq!(code.as_str(), "DenseLaneUnavailable", "metric label");
    assert_unaccepted_responses_do_not_count(&request, inputs);

    let before = degrade_total_count(code);
    let pending =
        sparse_only_outcome_block(&request, inputs(), |outcome, lanes, provenance, wire| {
            assert_eq!(lanes["dense"], LaneStatus::Failed, "dense lane");
            assert_eq!(lanes["sparse"], LaneStatus::Ok, "sparse lane");
            assert_eq!(
                outcome.class,
                CompletenessClassWire::CannotEstablish,
                "completeness class"
            );
            assert_eq!(outcome.reason, Some(CannotEstablishReasonWire::LaneFailed));
            assert!(outcome.exact.is_none());
            assert_eq!(provenance.projection_version, serving);
            assert_eq!(
                provenance.embedding_model_id,
                ProvenanceValue::CannotEstablish {},
                "dense embedding identity must be cleared"
            );
            assert_eq!(wire, "DENSE_LANE_UNAVAILABLE", "degradation wire format");
            Ok([wire])
        })
        .unwrap();
    assert_eq!(degrade_total_count(code), before, "pending response");
    let degradations = pending.finish(|_, class, reason| {
        assert_eq!((class, reason), ("cannot_establish", "lane_failed"));
    });
    let after = degrade_total_count(code);
    assert_fault_observed(&FaultObservation {
        degrade_variant: code.as_str(),
        degrade_total_before: before,
        degrade_total_after: after,
        completeness_degradations: &degradations,
    });
    let mut metrics = String::new();
    render_degrade(&mut metrics);
    let expected = format!("degrade_total{{code=\"DenseLaneUnavailable\"}} {after}");
    assert!(metrics.lines().any(|line| line == expected), "{metrics}");
}

fn assert_unaccepted_responses_do_not_count<'a>(
    request: &RetrievalRequest,
    inputs: impl Fn() -> CompletenessInputs<'a>,
) {
    let code = DegradeCode::DenseLaneUnavailable;
    let before = degrade_total_count(code);
    let unestablished = ProvenanceBlock {
        projection_version: ProvenanceValue::CannotEstablish {},
        ..inputs().provenance.clone()
    };
    let without_serving = sparse_only_outcome_block::<()>(
        request,
        CompletenessInputs {
            provenance: &unestablished,
            ..inputs()
        },
        |_, _, _, _| panic!("unestablished projection must not reach acceptance"),
    );
    assert!(
        matches!(without_serving, Err(ErrorCode::Internal)),
        "unestablished projection must be rejected"
    );
    assert_eq!(
        degrade_total_count(code),
        before,
        "unestablished projection must not increment the counter"
    );

    let rejected =
        sparse_only_outcome_block::<()>(request, inputs(), |_, _, _, _| Err(ErrorCode::Internal));
    assert!(matches!(rejected, Err(ErrorCode::Internal)));
    assert_eq!(degrade_total_count(code), before, "rejected response");
    drop(sparse_only_outcome_block(request, inputs(), |_, _, _, _| Ok(())).unwrap());
    assert_eq!(
        degrade_total_count(code),
        before,
        "dropped pending response"
    );
}
