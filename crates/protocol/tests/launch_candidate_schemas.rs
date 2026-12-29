//! `protocol::tests::launch_candidate_schemas` — M26-K1 launch-candidate JSON Schemas for `artifact.status`,
//!   `coordinate.handoff`, and `coordinate.record_acceptance` compile with format assertion and reject the
//!   red controls the Gateway wire parsers already refuse.
//! Depends-on: crates=[jsonschema, serde_json]; services=[]; env=[]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [all five `contracts/mcp/launch-candidate` schemas compile under `should_validate_formats(true)`;
//!   valid launch payloads pass; unknown fields, WAIVED, client verifier spoof, malformed UUID/SHA/date-time,
//!   `fencing_token` above `i64::MAX`, `receipt_attempt` above `i32::MAX`, and multibyte UTF-8 in ASCII-bounded
//!   acceptance strings fail; `x-humaux-operation` on both new input schemas names the launch operation,
//!   `coordination:manage`, `mcp.billable_operations.per_period`, and `ordinary1`]
//! Spec: ADR-0143 §1; ADR-0106 D-C; ADR-0106 D-D; ADR-0109; §33.1

use jsonschema::Validator;
use serde_json::{Value, json};

const ARTIFACT_STATUS: &str =
    include_str!("../../../contracts/mcp/launch-candidate/artifact-status.schema.json");
const HANDOFF: &str =
    include_str!("../../../contracts/mcp/launch-candidate/coordinate-handoff.schema.json");
const HANDOFF_OUTPUT: &str =
    include_str!("../../../contracts/mcp/launch-candidate/coordinate-handoff.output.schema.json");
const RECORD_ACCEPTANCE: &str = include_str!(
    "../../../contracts/mcp/launch-candidate/coordinate-record-acceptance.schema.json"
);
const RECORD_ACCEPTANCE_OUTPUT: &str = include_str!(
    "../../../contracts/mcp/launch-candidate/coordinate-record-acceptance.output.schema.json"
);

const UUID: &str = "018f0000-0000-7000-8000-000000000001";
const UUID_B: &str = "018f0000-0000-7000-8000-000000000002";
const UUID_C: &str = "018f0000-0000-7000-8000-000000000003";
const UUID_D: &str = "018f0000-0000-7000-8000-000000000004";
const SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const I64_MAX: u64 = 9_223_372_036_854_775_807;
const I64_MAX_PLUS_ONE: u64 = 9_223_372_036_854_775_808;
const I32_MAX: u64 = 2_147_483_647;
const I32_MAX_PLUS_ONE: u64 = 2_147_483_648;

fn compile(source: &str) -> Validator {
    let schema: Value = serde_json::from_str(source).expect("schema JSON");
    jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("schema compiles")
}

fn document(source: &str) -> Value {
    serde_json::from_str(source).expect("schema JSON")
}

fn accept(validator: &Validator, instance: &Value) {
    assert!(
        validator.is_valid(instance),
        "expected valid instance: {instance}"
    );
}

fn reject(validator: &Validator, instance: &Value) {
    assert!(
        !validator.is_valid(instance),
        "expected rejection: {instance}"
    );
}

fn handoff_facet() -> Value {
    json!({
        "facet_kind": "continuity",
        "body": {"note": "sealed"},
        "memories": [{"memory_id": UUID_B, "content_sha256": SHA256}],
        "evidence": [{"evidence_id": UUID_C, "payload_sha256": SHA256}],
        "removals": ["slot-a"],
        "list_merge_attempts": 1
    })
}

fn handoff_input() -> Value {
    json!({
        "action": "handoff",
        "task_id": UUID,
        "project_id": UUID_B,
        "task_run_id": UUID_C,
        "fencing_token": 1,
        "idempotency_key": "handoff-1",
        "summary": "seal the run",
        "remaining_items": [{"id": "item-1"}],
        "original_receipts": [{"receipt": "r1"}],
        "artifact_pointers": [{"artifact_id": UUID_D}],
        "facet": handoff_facet()
    })
}

fn handoff_output() -> Value {
    json!({
        "handoff_id": UUID,
        "task_id": UUID,
        "project_id": UUID_B,
        "task_run_id": UUID_C,
        "fencing_token": 1,
        "idempotency_key": "handoff-1",
        "intent_sha256": SHA256,
        "created_at": "2026-12-29T07:00:00Z"
    })
}

fn record_acceptance_input() -> Value {
    json!({
        "action": "record_acceptance",
        "task_id": UUID,
        "candidate_id": UUID_B,
        "task_run_id": UUID_C,
        "gate_kind": "STRUCTURE",
        "evidence_id": UUID_D,
        "receipt_head_sha": HEAD_SHA,
        "receipt_environment": "ci",
        "receipt_attempt": 1,
        "criterion_id": "structure.schema",
        "criterion_version": "1"
    })
}

fn record_acceptance_output() -> Value {
    json!({
        "acceptance_id": UUID,
        "task_id": UUID,
        "candidate_id": UUID_B,
        "gate_kind": "STRUCTURE",
        "verifier_kind": "AGENT_CHECK",
        "evidence_origin": "AuthenticatedAgent",
        "result": "PASS",
        "receipt_head_sha": HEAD_SHA,
        "receipt_environment": "ci",
        "receipt_attempt": 1,
        "job_idempotency_key": "accept-1"
    })
}

fn with_field(mut instance: Value, key: &str, value: Value) -> Value {
    instance
        .as_object_mut()
        .expect("object")
        .insert(key.to_owned(), value);
    instance
}

fn without_field(mut instance: Value, key: &str) -> Value {
    instance.as_object_mut().expect("object").remove(key);
    instance
}

fn with_facet_field(mut instance: Value, key: &str, value: Value) -> Value {
    instance["facet"]
        .as_object_mut()
        .expect("facet")
        .insert(key.to_owned(), value);
    instance
}

#[test]
fn five_launch_candidate_schemas_compile_with_format_assertion() {
    for source in [
        ARTIFACT_STATUS,
        HANDOFF,
        HANDOFF_OUTPUT,
        RECORD_ACCEPTANCE,
        RECORD_ACCEPTANCE_OUTPUT,
    ] {
        let _ = compile(source);
    }
}

#[test]
fn artifact_status_accepts_session_id_with_optional_workspace() {
    let validator = compile(ARTIFACT_STATUS);
    accept(&validator, &json!({"action": "status", "session_id": UUID}));
    accept(
        &validator,
        &json!({"action": "status", "session_id": UUID, "workspace_id": UUID_B}),
    );
    reject(
        &validator,
        &json!({"action": "status", "session_id": "not-a-uuid"}),
    );
}

#[test]
fn handoff_input_accepts_optional_facet_scope_and_nonempty_lists() {
    let validator = compile(HANDOFF);
    accept(&validator, &handoff_input());

    let mut with_scope = handoff_input();
    with_scope["facet"]["workspace_id"] = json!(UUID_D);
    with_scope["facet"]["project_id"] = json!(UUID_B);
    accept(&validator, &with_scope);

    let mut empty_lists = handoff_input();
    empty_lists["remaining_items"] = json!([]);
    empty_lists["original_receipts"] = json!([]);
    empty_lists["artifact_pointers"] = json!([]);
    empty_lists["facet"]["memories"] = json!([]);
    empty_lists["facet"]["evidence"] = json!([]);
    empty_lists["facet"]["removals"] = json!([]);
    accept(&validator, &empty_lists);

    accept(
        &validator,
        &with_field(handoff_input(), "fencing_token", json!(I64_MAX)),
    );
}

#[test]
fn handoff_output_accepts_receipt_json_shape() {
    let validator = compile(HANDOFF_OUTPUT);
    accept(&validator, &handoff_output());
    accept(
        &validator,
        &with_field(handoff_output(), "fencing_token", json!(I64_MAX)),
    );
}

#[test]
fn record_acceptance_input_accepts_standard_and_independent_review_gates() {
    let validator = compile(RECORD_ACCEPTANCE);
    accept(&validator, &record_acceptance_input());

    let mut with_workspace = record_acceptance_input();
    with_workspace["workspace_id"] = json!(UUID_D);
    accept(&validator, &with_workspace);

    let mut review = record_acceptance_input();
    review["gate_kind"] = json!("INDEPENDENT_REVIEW");
    review["reviewer_instance_id"] = json!(UUID_D);
    accept(&validator, &review);

    accept(
        &validator,
        &with_field(record_acceptance_input(), "receipt_attempt", json!(I32_MAX)),
    );
}

#[test]
fn record_acceptance_output_accepts_receipt_json_shape() {
    let validator = compile(RECORD_ACCEPTANCE_OUTPUT);
    accept(&validator, &record_acceptance_output());
    accept(
        &validator,
        &with_field(
            record_acceptance_output(),
            "receipt_attempt",
            json!(I32_MAX),
        ),
    );
}

#[test]
fn input_schemas_publish_launch_operation_metadata() {
    let handoff = document(HANDOFF);
    assert_eq!(
        handoff["x-humaux-operation"],
        json!({
            "operation_key": "coordinate.handoff",
            "required_scope": "coordination:manage",
            "feature_key": "mcp.billable_operations.per_period",
            "meter_kind": "ordinary1"
        })
    );
    let acceptance = document(RECORD_ACCEPTANCE);
    assert_eq!(
        acceptance["x-humaux-operation"],
        json!({
            "operation_key": "coordinate.record_acceptance",
            "required_scope": "coordination:manage",
            "feature_key": "mcp.billable_operations.per_period",
            "meter_kind": "ordinary1"
        })
    );
}

#[test]
fn handoff_rejects_unknown_fields_and_action_errors() {
    let validator = compile(HANDOFF);
    reject(
        &validator,
        &with_field(handoff_input(), "extra", json!(true)),
    );
    reject(
        &validator,
        &with_facet_field(handoff_input(), "extra", json!(true)),
    );
    reject(&validator, &without_field(handoff_input(), "action"));
    reject(
        &validator,
        &with_field(handoff_input(), "action", json!("record_acceptance")),
    );
}

#[test]
fn handoff_rejects_token_key_uuid_and_digest_faults() {
    let validator = compile(HANDOFF);
    reject(
        &validator,
        &with_field(handoff_input(), "fencing_token", json!(0)),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "fencing_token", json!(-1)),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "fencing_token", json!(I64_MAX_PLUS_ONE)),
    );
    reject(
        &validator,
        &with_facet_field(handoff_input(), "list_merge_attempts", json!(0)),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "idempotency_key", json!("")),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "idempotency_key", json!("has space")),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "idempotency_key", json!("k".repeat(129))),
    );
    reject(
        &validator,
        &with_field(handoff_input(), "task_id", json!("not-a-uuid")),
    );
    let mut bad_memory = handoff_input();
    bad_memory["facet"]["memories"][0]["content_sha256"] = json!("not-a-digest");
    reject(&validator, &bad_memory);
    let mut short_digest = handoff_input();
    short_digest["facet"]["evidence"][0]["payload_sha256"] = json!("aa");
    reject(&validator, &short_digest);
}

#[test]
fn record_acceptance_rejects_waived_spoof_and_gate_faults() {
    let validator = compile(RECORD_ACCEPTANCE);
    reject(
        &validator,
        &with_field(record_acceptance_input(), "result", json!("WAIVED")),
    );
    reject(
        &validator,
        &with_field(record_acceptance_input(), "verifier", json!("CI")),
    );
    reject(
        &validator,
        &with_field(record_acceptance_input(), "verifier_kind", json!("CI")),
    );
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "gate_kind",
            json!("UNKNOWN_GATE"),
        ),
    );
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "receipt_head_sha",
            json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        ),
    );
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "receipt_head_sha",
            json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ),
    );
    reject(
        &validator,
        &with_field(record_acceptance_input(), "receipt_attempt", json!(0)),
    );
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "receipt_attempt",
            json!(I32_MAX_PLUS_ONE),
        ),
    );
    let cjk64 = "汉".repeat(64);
    assert_eq!(cjk64.chars().count(), 64);
    assert_eq!(cjk64.len(), 192);
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "criterion_version",
            json!(cjk64.clone()),
        ),
    );
    reject(
        &validator,
        &with_field(
            record_acceptance_input(),
            "receipt_environment",
            json!(cjk64.clone()),
        ),
    );
    reject(
        &validator,
        &with_field(record_acceptance_input(), "criterion_id", json!(cjk64)),
    );
    let mut review = record_acceptance_input();
    review["gate_kind"] = json!("INDEPENDENT_REVIEW");
    reject(&validator, &review);
    reject(
        &validator,
        &without_field(record_acceptance_input(), "action"),
    );
    reject(
        &validator,
        &with_field(record_acceptance_input(), "action", json!("handoff")),
    );
}

#[test]
fn output_schemas_reject_missing_extra_and_closed_set_faults() {
    let handoff = compile(HANDOFF_OUTPUT);
    reject(&handoff, &without_field(handoff_output(), "created_at"));
    reject(
        &handoff,
        &with_field(handoff_output(), "extra", json!(true)),
    );
    reject(
        &handoff,
        &with_field(handoff_output(), "created_at", json!("yesterday")),
    );
    reject(
        &handoff,
        &with_field(handoff_output(), "created_at", json!("2026-12-29")),
    );
    reject(
        &handoff,
        &with_field(handoff_output(), "fencing_token", json!(I64_MAX_PLUS_ONE)),
    );

    let acceptance = compile(RECORD_ACCEPTANCE_OUTPUT);
    reject(
        &acceptance,
        &without_field(record_acceptance_output(), "job_idempotency_key"),
    );
    reject(
        &acceptance,
        &with_field(record_acceptance_output(), "extra", json!(true)),
    );
    reject(
        &acceptance,
        &with_field(record_acceptance_output(), "result", json!("WAIVED")),
    );
    reject(
        &acceptance,
        &with_field(
            record_acceptance_output(),
            "evidence_origin",
            json!("NotAnOrigin"),
        ),
    );
    reject(
        &acceptance,
        &with_field(
            record_acceptance_output(),
            "receipt_attempt",
            json!(I32_MAX_PLUS_ONE),
        ),
    );
    let cjk64 = "汉".repeat(64);
    reject(
        &acceptance,
        &with_field(
            record_acceptance_output(),
            "receipt_environment",
            json!(cjk64),
        ),
    );
}
