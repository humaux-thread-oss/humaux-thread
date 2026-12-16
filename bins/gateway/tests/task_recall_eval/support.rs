//! `gateway::tests::task_recall_eval::support` — Workspace Context and manual correction reads.
//! Depends-on: crates=[serde_json, time, tokio]; services=[]; env=[];
//!   modules=[gateway::tests::mcp_gateway, gateway::tests::task_recall_eval::model_stub]
//! Called-by: [gateway::tests::mcp_gateway]
//! Invariants: [the correction receipt stays outside the model input; no host delivery is asserted]
//! Spec: Baseline §69; ADR-0067; ADR-0142

use super::*;

#[path = "model_stub.rs"]
mod model_stub;

async fn lookup(wire: ContextWire<'_>, workspace: Uuid, prompt: &str) -> Vec<Value> {
    let args = json!({"action":"grep", "workspace_id":workspace,
        "pattern":model_stub::subject(prompt).unwrap(), "statuses":["active","superseded"]});
    let (status, found) = memory_call(wire.address, wire.bearer, 4, args).await;
    assert_eq!(status, 200);
    let page = assert_tool_response(&found, ToolName::Memory);
    assert_eq!(page["total_memories"], 3);
    assert_eq!(page["has_more"], false);
    let ids: BTreeSet<_> = memory_items(page)
        .iter()
        .map(|hit| hit["memory_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 3);
    let mut reads = Vec::new();
    for (n, id) in ids.into_iter().enumerate() {
        let get = json!({"action":"get", "workspace_id":workspace,
            "memory_id":id, "include_history":true});
        let (status, reply) = memory_call(wire.address, wire.bearer, 5 + n as u64, get).await;
        assert_eq!(status, 200);
        let [row] = memory_items(assert_tool_response(&reply, ToolName::Memory)).as_slice() else {
            panic!("expected one readable version per grep id");
        };
        assert_eq!(row["memory_id"], id);
        reads.push(row.clone());
    }
    reads
}

// Write replies contain confirmation or consistency tokens. Keep them out of panic output.
fn write_receipt((status, reply): &(u16, Value)) -> &Value {
    assert_eq!(*status, 200);
    assert_ne!(reply["result"]["isError"], true);
    &reply["result"]["structuredContent"]
}

fn asserted_at(row: &Value) -> time::OffsetDateTime {
    time::OffsetDateTime::parse(
        row["provenance"]["asserted_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
}

#[test]
fn correction_context_and_manual_delivery() {
    const OLD: &str = "叶泊|首发|终端";
    const NEW: &str = "叶泊|首发|终端、桌面";
    let case: Value = serde_json::from_str(
        include_str!("../../../../evals/task_recall/correction.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(case["id"], "F1");
    let prompt = case["prompt"].as_str().unwrap();
    let _metrics = CONTEXT_METRIC_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    with_context_diagnostics_fixture("task_recall_correction", async |handle, wire| {
        let workspace = handle.workspace_id;
        let (old, writer) = tokio::task::block_in_place(|| {
            handle.assert_gateway_login();
            let old = handle.seed_workspace_visible_context_record_with_content(&json!(OLD));
            let writer =
                wiring_remember_credential(handle, SyntheticCredentialScopes::RememberWrite);
            (old, writer)
        });
        let challenge = correct_call(wire.address, wire.bearer, 1, old.memory_id, NEW, None).await;
        let request = write_receipt(&challenge);
        assert_eq!(request["confirmation_required"], true);
        assert_eq!(request["operation"], "memory.correct");
        assert_eq!(request["target"]["memory_id"], json!(old.memory_id));
        let token = request["confirm_token"].as_str().unwrap();
        let done = correct_call(
            wire.address,
            wire.bearer,
            2,
            old.memory_id,
            NEW,
            Some(token),
        )
        .await;
        let corrected = write_receipt(&done);
        assert_eq!(corrected["superseded"], json!(old.memory_id));
        let id = &corrected["memory_id"];
        let args = json!({"action":"note_put", "workspace_id":workspace, "note_kind":"decision",
            "content":OLD, "idempotency_key":format!("agent-{}", Uuid::now_v7())});
        let put = memory_call(wire.address, &writer.bearer, 3, args).await;
        let agent = write_receipt(&put);
        assert_eq!(agent["status"], "stored");

        for include_context in [false, true] {
            let initial = if include_context {
                let receipt = corrected["consistency_token"].as_str().unwrap();
                let (status, reply) = wire.context(workspace, Some(json!(receipt))).await;
                assert_eq!(status, 200);
                assert_tool_response(&reply, ToolName::Context)["content"]["items"].clone()
            } else {
                json!([])
            };
            let reads = lookup(wire, workspace, prompt).await;
            let row = |key: &Value| reads.iter().find(|v| v["memory_id"] == *key).unwrap();
            let prior = row(&json!(old.memory_id));
            let current = row(id);
            let note = row(&agent["memory_id"]);
            assert_eq!(prior["content"], OLD);
            assert_eq!(prior["superseded_by"], *id);
            assert_eq!(current["content"], NEW);
            assert_eq!(note["status"], "active");
            assert_eq!(note["content"]["key_claim"], OLD);
            assert_eq!(note["provenance"]["origin"], "AuthenticatedAgent");
            assert_eq!(note["provenance"]["event_kind"], "MANUAL_NOTE");
            assert_eq!(note["provenance"]["authority_class"], "PrivateKnowledge");
            assert!(asserted_at(note) > asserted_at(current));
            for (version, evidence) in [
                (prior, &json!(old.evidence_id)),
                (current, &corrected["evidence_id"]),
                (note, &agent["evidence_id"]),
            ] {
                assert!(evidence.is_string());
                assert_eq!(version["provenance"]["primary_evidence_id"], *evidence);
                eprintln!(
                    "memory={} evidence={} origin={} status={}",
                    version["memory_id"],
                    evidence,
                    version["provenance"]["origin"],
                    version["status"]
                );
            }
            check_initial(&initial, include_context, current, note);
            let input = json!({"prompt":prompt,"initial":initial,"reads":reads});
            check_delivery(input, include_context, id);
        }
    });
}

fn check_initial(initial: &Value, enabled: bool, current: &Value, note: &Value) {
    let items = initial.as_array().expect("context_delivery");
    let hits = |row: &Value| {
        let by_id = items
            .iter()
            .filter(|item| item["memory_id"] == row["memory_id"]);
        let exact = by_id
            .clone()
            .filter(|item| item["content"] == row["content"]);
        (by_id.count(), exact.count())
    };
    let observed = (items.len(), hits(current), hits(note));
    eprintln!("context_delivery enabled={enabled} len_current_agent={observed:?}");
    let expected = if enabled {
        (2, (1, 1), (1, 1))
    } else {
        (0, (0, 0), (0, 0))
    };
    assert_eq!(observed, expected, "context_delivery");
}

fn check_delivery(input: Value, include_context: bool, id: &Value) {
    let bytes = serde_json::to_vec(&input).unwrap();
    let output = model_stub::deliver(&bytes).expect("readable correction");
    let [claim] = output["claims"].as_array().unwrap().as_slice() else {
        panic!("expected one decision");
    };
    assert_eq!(claim["subject"], "叶泊");
    assert_eq!(claim["value"], json!(["终端", "桌面"]), "current_scope");
    assert_eq!(claim["evidence_ids"], json!([id]), "current_source");
    eprintln!(
        "workspace_context={include_context} current={id} input_sha256={:x} output_sha256={:x}",
        Sha256::digest(&bytes),
        Sha256::digest(serde_json::to_vec(&output).unwrap())
    );

    for status in ["active", "superseded"] {
        let mut missing = input.clone();
        missing["reads"]
            .as_array_mut()
            .unwrap()
            .retain(|r| r["status"] != status || r["provenance"]["origin"] != "DirectUserInput");
        let fault = serde_json::to_vec(&missing).unwrap();
        assert!(model_stub::deliver(&fault).is_none(), "missing {status}");
        eprintln!(
            "missing_direct_user={status} input_sha256={:x} abstained",
            Sha256::digest(&fault)
        );
    }
    if include_context {
        let mut stale = input;
        stale["initial"]
            .as_array_mut()
            .unwrap()
            .retain(|item| item["memory_id"] != *id);
        let fault = serde_json::to_vec(&stale).unwrap();
        assert!(model_stub::deliver(&fault).is_none(), "agent-only initial");
        eprintln!("agent_only_initial=true abstained");
    }
}
