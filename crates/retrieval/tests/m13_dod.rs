//! `retrieval::tests::m13_dod` — DOD-008 / DOD-014 / DOD-019 executable verifiers and fault controls.
//! Depends-on: crates=[humaux-domain, humaux-telemetry, serde_json]; services=[]; env=[];
//!   modules=[domain::selection, retrieval::completeness, retrieval::envelope, retrieval::planner, retrieval::request, telemetry::degrade]
//! Called-by: [cargo-test]
//! Invariants: [four completeness layers stay independently measurable; processing gap, WAITING_KEY and projection lag never emit exact; degraded lane, excluded secret and truncation stay on the wire]
//! Spec: Baseline §22.1; §22.4; §23.1; §23.3; §69; ADR-0057

use humaux_retrieval::{
    completeness::{CensusResult, ExactEnumeration, FreshnessClass, classify_for_witness, ledger},
    envelope::*,
    planner::PlannerDecision,
    request::{RetrievalIntent, build_request, resolve_registered_retrieval_profile},
};
use humaux_telemetry::degrade::DegradeCode;
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

const LAG: Duration = Duration::from_secs(60);
const PREDICATE: &str = humaux_domain::selection::AUTHORIZED_MEMORY_ENUMERATION_V1;

struct Scene {
    reads: ledger::LedgerReads,
    projection: ledger::ProjectionReads,
    evidence: EvidenceBlock,
    knowledge: KnowledgeBlock,
    visible: u64,
    census: CensusResult,
    lane: LaneStatus,
    lanes: BTreeMap<String, LaneStatus>,
    degradations: Vec<String>,
    truncated: bool,
    returned: u32,
}

fn enumerate() -> (humaux_retrieval::request::RetrievalRequest, ProvenanceBlock) {
    let profile = resolve_registered_retrieval_profile(&BTreeMap::new()).expect("profile");
    let request =
        build_request(RetrievalIntent::trusted_memory_enumerate(), &profile).expect("request");
    let provenance = ProvenanceBlock {
        binary_build: "m13-dod".to_owned(),
        projection_version: ProvenanceValue::NotApplicable {},
        embedding_model_id: ProvenanceValue::NotApplicable {},
        rerank_model_id: ProvenanceValue::NotApplicable {},
        card_builder_version: ProvenanceValue::NotApplicable {},
        profile_fingerprint: request.profile_fingerprint_identity().clone(),
        profile: ProfileBlock {
            top_k: request.top_k(),
            cand_k: request.cand_k(),
            cand_k_formula: request.cand_k_formula(),
            lanes: vec![],
        },
    };
    (request, provenance)
}

fn healthy() -> Scene {
    Scene {
        reads: ledger::LedgerReads {
            expected: 1,
            done: 1,
            deleted: 0,
            skipped: 0,
            open_gaps: 0,
            pending: 0,
        },
        projection: ledger::ProjectionReads {
            points_expected: 1,
            points_settled: 1,
            ..Default::default()
        },
        evidence: EvidenceBlock::no_batch(Some(1), CountScope::StreamLedger),
        knowledge: KnowledgeBlock {
            eligible: Some(1),
            processed: Some(1),
            waiting_key: Some(0),
            failed: Some(0),
            count_scope: CountScope::StreamLedger,
        },
        visible: 1,
        census: CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 1, 1, 0).unwrap()),
        lane: LaneStatus::Ok,
        lanes: BTreeMap::from([("literal".to_owned(), LaneStatus::Ok)]),
        degradations: vec![],
        truncated: false,
        returned: 1,
    }
}

fn finish_scene(scene: &Scene) -> (Value, LedgerClosureView) {
    let (request, provenance) = enumerate();
    let ledger = ledger::close(scene.reads, scene.projection);
    let built = build_projection_block(&ledger, Some(scene.visible), LAG);
    let pipeline = PipelineBlock {
        evidence: scene.evidence.clone(),
        knowledge: scene.knowledge,
        projection: built.value,
    };
    let envelope = envelope_outcome_block(
        &request,
        CompletenessInputs {
            lane_status: &scene.lane,
            census: &scene.census,
            ledger: &ledger,
            pipeline: &pipeline,
            provenance: &provenance,
            visible: Some(scene.visible),
            context: None,
            mandatory_missing: 0,
            lag_threshold: LAG,
        },
        |outcome| {
            Ok(Envelope {
                items: Vec::<FreshnessClass>::new(),
                pipeline: pipeline.clone(),
                provenance: provenance.clone(),
                completeness: CompletenessBlock {
                    class: outcome.class,
                    reason: outcome.reason,
                    exact: outcome.exact,
                    known_lower_bound: outcome.known_lower_bound,
                    lanes: scene.lanes.clone(),
                    candidate_count: 1,
                    reranked_count: 1,
                    returned: scene.returned,
                    truncated: scene.truncated,
                    degradations: scene.degradations.clone(),
                },
                freshness: FreshnessBlock {
                    class: FreshnessClass::Fresh,
                    latest_evidence_at: None,
                    state_age_seconds: Some(0),
                },
                grounding: GroundingBlock::tally([]),
                mandatory: MandatoryReport::NotRun,
                pinned: PinnedReport::NotRun,
            })
        },
    )
    .expect("envelope outcome")
    .finish(|_, _, _| {});
    let json = serde_json::to_value(&envelope).expect("wire json");
    (
        json,
        LedgerClosureView {
            lagging: ledger.lagging(LAG),
            degradations: built.degradations.iter().copied().collect(),
        },
    )
}

struct LedgerClosureView {
    lagging: bool,
    degradations: Vec<DegradeCode>,
}

fn class_of(json: &Value) -> &str {
    json["completeness"]["class"].as_str().unwrap_or("")
}

fn healthy_layers(json: &Value) -> bool {
    json["pipeline"]["evidence"]["persisted"] == json!(1)
        && json["pipeline"]["knowledge"]["processed"] == json!(1)
        && json["pipeline"]["knowledge"]["waiting_key"] == json!(0)
        && json["pipeline"]["knowledge"]["failed"] == json!(0)
        && json["pipeline"]["projection"]["open_gaps"] == json!(0)
        && json["pipeline"]["projection"]["current"] == json!(true)
        && json["completeness"]["class"] == json!("exact")
        && json["completeness"]["truncated"] == json!(false)
}

fn evidence_fault_visible(json: &Value) -> bool {
    json["pipeline"]["evidence"]["expected"] == json!(2)
        && json["pipeline"]["evidence"]["persisted"] == json!(1)
        && json["pipeline"]["knowledge"]["waiting_key"] == json!(0)
        && json["pipeline"]["knowledge"]["failed"] == json!(0)
        && json["pipeline"]["projection"]["open_gaps"] == json!(0)
        && json["pipeline"]["projection"]["current"] == json!(true)
        && json["completeness"]["class"] == json!("exact")
}

fn knowledge_fault_visible(json: &Value) -> bool {
    json["pipeline"]["knowledge"]["waiting_key"] == json!(1)
        && json["pipeline"]["knowledge"]["processed"] == json!(1)
        && json["pipeline"]["knowledge"]["failed"] == json!(0)
        && json["pipeline"]["evidence"]["persisted"] == json!(2)
        && json["pipeline"]["projection"]["open_gaps"] == json!(0)
        && json["pipeline"]["projection"]["current"] == json!(true)
}

fn projection_fault_visible(json: &Value) -> bool {
    json["pipeline"]["projection"]["open_gaps"] == json!(1)
        && json["pipeline"]["projection"]["current"] == json!(false)
        && json["pipeline"]["evidence"]["persisted"] == json!(2)
        && json["pipeline"]["knowledge"]["waiting_key"] == json!(0)
        && json["pipeline"]["knowledge"]["failed"] == json!(0)
        && json["pipeline"]["knowledge"]["processed"] == json!(2)
}

fn retrieval_fault_visible(json: &Value) -> bool {
    json["completeness"]["lanes"]["dense"] == json!("failed")
        && json["completeness"]["class"] != json!("exact")
        && json["pipeline"]["evidence"]["persisted"] == json!(1)
        && json["pipeline"]["knowledge"]["waiting_key"] == json!(0)
        && json["pipeline"]["knowledge"]["failed"] == json!(0)
        && json["pipeline"]["projection"]["open_gaps"] == json!(0)
        && json["pipeline"]["projection"]["current"] == json!(true)
}

#[test]
fn dod_008_four_layer_completeness_independently_measurable() {
    let (healthy_json, _) = finish_scene(&healthy());
    assert!(healthy_layers(&healthy_json), "{healthy_json}");

    let mut evidence = healthy();
    evidence.evidence = EvidenceBlock::ticket(2, Some(1), CountScope::StreamLedger);
    let (evidence_json, _) = finish_scene(&evidence);
    assert!(evidence_fault_visible(&evidence_json), "{evidence_json}");

    let mut knowledge = healthy();
    knowledge.reads.expected = 2;
    knowledge.reads.done = 2;
    knowledge.projection.points_expected = 2;
    knowledge.projection.points_settled = 2;
    knowledge.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    knowledge.knowledge = KnowledgeBlock {
        eligible: Some(2),
        processed: Some(1),
        waiting_key: Some(1),
        failed: Some(0),
        count_scope: CountScope::StreamLedger,
    };
    knowledge.visible = 2;
    knowledge.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 2, 2, 0).unwrap());
    knowledge.returned = 2;
    let (knowledge_json, _) = finish_scene(&knowledge);
    assert!(knowledge_fault_visible(&knowledge_json), "{knowledge_json}");

    let mut projection = healthy();
    projection.reads.expected = 2;
    projection.reads.done = 1;
    projection.reads.open_gaps = 1;
    projection.projection.points_expected = 2;
    projection.projection.points_settled = 1;
    projection.projection.points_unsettled = 1;
    projection.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    projection.knowledge = KnowledgeBlock {
        eligible: Some(2),
        processed: Some(2),
        waiting_key: Some(0),
        failed: Some(0),
        count_scope: CountScope::StreamLedger,
    };
    projection.visible = 1;
    projection.census =
        CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 2, 1, 0).unwrap());
    let (projection_json, _) = finish_scene(&projection);
    assert!(
        projection_fault_visible(&projection_json),
        "{projection_json}"
    );

    let mut retrieval = healthy();
    retrieval.lane = LaneStatus::Failed;
    retrieval.lanes = BTreeMap::from([("dense".to_owned(), LaneStatus::Failed)]);
    retrieval.degradations = vec![DegradeCode::LaneSubstituted.line_format()];
    let (retrieval_json, _) = finish_scene(&retrieval);
    assert!(retrieval_fault_visible(&retrieval_json), "{retrieval_json}");
}

#[test]
fn dod_008_fault_single_layer_collapse_breaks_orthogonality() {
    let mut evidence = healthy();
    evidence.evidence = EvidenceBlock::ticket(2, Some(1), CountScope::StreamLedger);
    let (mut json, _) = finish_scene(&evidence);
    json["pipeline"]["evidence"]["expected"] = json!(1);
    json["pipeline"]["evidence"]["persisted"] = json!(1);
    assert!(
        !evidence_fault_visible(&json),
        "collapsing the evidence fault must fail the layer measurement"
    );

    let mut knowledge = healthy();
    knowledge.reads.expected = 2;
    knowledge.reads.done = 2;
    knowledge.projection.points_expected = 2;
    knowledge.projection.points_settled = 2;
    knowledge.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    knowledge.knowledge = KnowledgeBlock {
        eligible: Some(2),
        processed: Some(1),
        waiting_key: Some(1),
        failed: Some(0),
        count_scope: CountScope::StreamLedger,
    };
    knowledge.visible = 2;
    knowledge.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 2, 2, 0).unwrap());
    knowledge.returned = 2;
    let (mut json, _) = finish_scene(&knowledge);
    json["pipeline"]["knowledge"]["waiting_key"] = json!(0);
    json["pipeline"]["knowledge"]["processed"] = json!(2);
    assert!(
        !knowledge_fault_visible(&json),
        "collapsing the knowledge fault must fail the layer measurement"
    );

    let mut projection = healthy();
    projection.reads.expected = 2;
    projection.reads.done = 1;
    projection.reads.open_gaps = 1;
    projection.projection.points_expected = 2;
    projection.projection.points_settled = 1;
    projection.projection.points_unsettled = 1;
    projection.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    projection.knowledge = KnowledgeBlock {
        eligible: Some(2),
        processed: Some(2),
        waiting_key: Some(0),
        failed: Some(0),
        count_scope: CountScope::StreamLedger,
    };
    projection.visible = 1;
    projection.census =
        CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 2, 1, 0).unwrap());
    let (mut json, _) = finish_scene(&projection);
    json["pipeline"]["projection"]["open_gaps"] = json!(0);
    json["pipeline"]["projection"]["current"] = json!(true);
    assert!(
        !projection_fault_visible(&json),
        "collapsing the projection fault must fail the layer measurement"
    );

    let mut retrieval = healthy();
    retrieval.lane = LaneStatus::Failed;
    retrieval.lanes = BTreeMap::from([("dense".to_owned(), LaneStatus::Failed)]);
    retrieval.degradations = vec![DegradeCode::LaneSubstituted.line_format()];
    let (mut json, _) = finish_scene(&retrieval);
    json["completeness"]["lanes"]["dense"] = json!("ok");
    json["completeness"]["class"] = json!("exact");
    assert!(
        !retrieval_fault_visible(&json),
        "collapsing the retrieval fault must fail the layer measurement"
    );
}

fn gap_scene() -> Scene {
    let mut scene = healthy();
    scene.reads.expected = 2;
    scene.reads.open_gaps = 1;
    scene.projection.points_expected = 2;
    scene.projection.points_unsettled = 1;
    scene.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    scene.knowledge.eligible = Some(2);
    scene.knowledge.failed = Some(1);
    scene
}

fn waiting_key_scene() -> Scene {
    let mut scene = healthy();
    scene.reads.expected = 2;
    scene.reads.done = 1;
    scene.reads.pending = 1;
    scene.projection.points_expected = 2;
    scene.projection.points_settled = 1;
    scene.projection.points_in_flight = 1;
    scene.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    scene.knowledge = KnowledgeBlock {
        eligible: Some(2),
        processed: Some(1),
        waiting_key: Some(1),
        failed: Some(0),
        count_scope: CountScope::StreamLedger,
    };
    scene.visible = 1;
    scene.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 2, 1, 0).unwrap());
    scene.returned = 1;
    scene
}

fn waiting_key_counts_consistent(json: &Value) -> bool {
    let processed = json["pipeline"]["knowledge"]["processed"].as_u64();
    let waiting_key = json["pipeline"]["knowledge"]["waiting_key"].as_u64();
    let failed = json["pipeline"]["knowledge"]["failed"].as_u64();
    json["pipeline"]["evidence"]["persisted"] == json!(2)
        && json["pipeline"]["knowledge"]["eligible"] == json!(2)
        && json["pipeline"]["projection"]["expected"] == json!(2)
        && json["pipeline"]["projection"]["points_expected"] == json!(2)
        && json["pipeline"]["evidence"]["count_scope"] == json!("stream_ledger")
        && json["pipeline"]["knowledge"]["count_scope"] == json!("stream_ledger")
        && processed
            .zip(waiting_key)
            .zip(failed)
            .is_some_and(|((processed, waiting_key), failed)| processed + waiting_key + failed == 2)
        && json["pipeline"]["projection"]["completeness_ratio"].is_number()
}

fn waiting_key_guard_refused(json: &Value) -> bool {
    waiting_key_counts_consistent(json)
        && json["pipeline"]["knowledge"]["waiting_key"] == json!(1)
        && json["completeness"]["class"] == json!("cannot_establish")
        && json["completeness"]["reason"] == json!("pipeline_count_mismatch")
        && json["completeness"]["exact"].is_null()
}

fn lag_scene() -> Scene {
    let mut scene = healthy();
    scene.reads.expected = 2;
    scene.reads.pending = 1;
    scene.projection.points_expected = 2;
    scene.projection.points_in_flight = 1;
    scene.projection.oldest_pending_age_secs = Some(120);
    scene.evidence = EvidenceBlock::no_batch(Some(2), CountScope::StreamLedger);
    scene.knowledge.eligible = Some(2);
    scene
}

fn never_exact(json: &Value) -> bool {
    class_of(json) != "exact" && json["completeness"]["exact"].is_null()
}

#[test]
fn dod_014_gap_waiting_key_and_projection_lag_never_false_green() {
    let gap = gap_scene();
    let gap_ledger = ledger::close(gap.reads, gap.projection);
    assert_eq!(
        classify_for_witness(
            &PlannerDecision::Enumerate {
                predicate_id: PREDICATE.to_owned(),
            },
            LaneStatus::Ok,
            &gap.census,
            &gap_ledger,
            0,
            LAG,
        )
        .0,
        "cannot_establish"
    );
    let (gap_json, _) = finish_scene(&gap);
    assert!(
        never_exact(&gap_json),
        "processing gap false-greened: {gap_json}"
    );
    assert_eq!(gap_json["pipeline"]["projection"]["open_gaps"], json!(1));
    assert_eq!(gap_json["pipeline"]["projection"]["current"], json!(false));

    let (wait_json, wait_view) = finish_scene(&waiting_key_scene());
    assert!(
        waiting_key_counts_consistent(&wait_json),
        "WAITING_KEY scene must keep count_inconsistency_reason None: {wait_json}"
    );
    assert!(
        waiting_key_guard_refused(&wait_json),
        "WAITING_KEY must be refused by the waiting_key guard: {wait_json}"
    );
    assert!(!wait_view.lagging);
    assert!(!wait_view.degradations.contains(&DegradeCode::ProjectionLag));
    assert_ne!(wait_json["completeness"]["reason"], json!("projection_lag"));

    let lag = lag_scene();
    let ledger = ledger::close(lag.reads, lag.projection);
    assert_eq!(
        classify_for_witness(
            &PlannerDecision::Enumerate {
                predicate_id: PREDICATE.to_owned(),
            },
            LaneStatus::Ok,
            &lag.census,
            &ledger,
            0,
            LAG,
        ),
        ("cannot_establish", "projection_lag")
    );
    let (lag_json, lag_view) = finish_scene(&lag);
    assert!(
        never_exact(&lag_json),
        "projection lag false-greened: {lag_json}"
    );
    assert_eq!(lag_json["completeness"]["class"], json!("cannot_establish"));
    assert_eq!(lag_json["completeness"]["reason"], json!("projection_lag"));
    assert!(lag_view.degradations.contains(&DegradeCode::ProjectionLag));
}

#[test]
fn dod_014_fault_hiding_gap_waiting_key_or_lag_is_caught() {
    let (mut gap, _) = finish_scene(&gap_scene());
    gap["pipeline"]["projection"]["open_gaps"] = json!(0);
    gap["pipeline"]["projection"]["current"] = json!(true);
    gap["completeness"]["class"] = json!("exact");
    gap["completeness"]["exact"] = json!({"predicate_id": PREDICATE});
    assert!(
        !(never_exact(&gap) && gap["pipeline"]["projection"]["open_gaps"] == json!(1)),
        "hiding a processing gap must fail the DOD-014 check"
    );

    let (mut wait, _) = finish_scene(&waiting_key_scene());
    assert!(
        waiting_key_guard_refused(&wait),
        "WAITING_KEY fault fixture must start from the guard refusal: {wait}"
    );
    wait["pipeline"]["knowledge"]["waiting_key"] = json!(0);
    wait["completeness"]["class"] = json!("exact");
    wait["completeness"]["reason"] = json!(null);
    wait["completeness"]["exact"] = json!({"predicate_id": PREDICATE});
    assert!(
        !waiting_key_guard_refused(&wait),
        "hiding WAITING_KEY must fail the DOD-014 check"
    );

    let (mut lag, _) = finish_scene(&lag_scene());
    lag["completeness"]["class"] = json!("exact");
    lag["completeness"]["reason"] = json!(null);
    lag["completeness"]["exact"] = json!({"predicate_id": PREDICATE});
    assert!(
        !(never_exact(&lag) && lag["completeness"]["reason"] == json!("projection_lag")),
        "hiding projection lag must fail the DOD-014 check"
    );
}

fn degraded_visible(json: &Value) -> bool {
    json["completeness"]["lanes"]["dense"] == json!("failed")
        && json["completeness"]["degradations"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
        && json["completeness"]["class"] != json!("exact")
}

fn secret_visible(json: &Value) -> bool {
    json["completeness"]["exact"]["excluded_secret"]
        .as_u64()
        .is_some_and(|n| n > 0)
}

fn truncation_visible(json: &Value) -> bool {
    json["completeness"]["truncated"] == json!(true)
        && json["completeness"]["exact"]["returned"]
            .as_u64()
            .zip(json["completeness"]["exact"]["total"].as_u64())
            .is_some_and(|(returned, total)| returned < total)
}

#[test]
fn dod_019_degraded_lane_excluded_secret_and_truncation_wire_visible() {
    let mut degraded = healthy();
    degraded.lane = LaneStatus::Failed;
    degraded.lanes = BTreeMap::from([("dense".to_owned(), LaneStatus::Failed)]);
    degraded.degradations = vec![DegradeCode::LaneSubstituted.line_format()];
    let (degraded_json, _) = finish_scene(&degraded);
    assert!(degraded_visible(&degraded_json), "{degraded_json}");

    let mut secret = healthy();
    secret.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 3, 1, 2).unwrap());
    secret.returned = 1;
    let (secret_json, _) = finish_scene(&secret);
    assert_eq!(class_of(&secret_json), "exact");
    assert!(secret_visible(&secret_json), "{secret_json}");

    let mut truncated = healthy();
    truncated.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 3, 1, 0).unwrap());
    truncated.truncated = true;
    truncated.returned = 1;
    let (truncated_json, _) = finish_scene(&truncated);
    assert!(truncation_visible(&truncated_json), "{truncated_json}");
}

#[test]
fn dod_019_fault_dropping_wire_fields_fails_the_check() {
    let mut degraded = healthy();
    degraded.lane = LaneStatus::Failed;
    degraded.lanes = BTreeMap::from([("dense".to_owned(), LaneStatus::Failed)]);
    degraded.degradations = vec![DegradeCode::LaneSubstituted.line_format()];
    let (mut json, _) = finish_scene(&degraded);
    json["completeness"]["lanes"] = json!({});
    json["completeness"]["degradations"] = json!([]);
    json["completeness"]["class"] = json!("exact");
    assert!(
        !degraded_visible(&json),
        "dropping degraded-lane wire fields must fail the check"
    );

    let mut secret = healthy();
    secret.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 3, 1, 2).unwrap());
    let (mut json, _) = finish_scene(&secret);
    json["completeness"]["exact"]
        .as_object_mut()
        .expect("exact block")
        .remove("excluded_secret");
    assert!(
        !secret_visible(&json),
        "dropping excluded_secret must fail the check"
    );

    let mut truncated = healthy();
    truncated.census = CensusResult::enumerated(ExactEnumeration::new(PREDICATE, 3, 1, 0).unwrap());
    truncated.truncated = true;
    truncated.returned = 1;
    let (mut json, _) = finish_scene(&truncated);
    json["completeness"]["truncated"] = json!(false);
    json["completeness"]["exact"]["returned"] = json!(3);
    assert!(
        !truncation_visible(&json),
        "dropping truncation must fail the check"
    );
}
