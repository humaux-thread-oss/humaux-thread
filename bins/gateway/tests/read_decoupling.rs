//! `gateway::tests::read_decoupling` — ADR-0053 D-E wire tests: PG-authoritative reads without a serving version, the
//!   B-shaped read, and the PROVISIONING write gate.
//! Depends-on: crates=[humaux-protocol, humaux-testkit, serde_json, uuid]; services=[PostgreSQL(owner) r=[ops.commit_seq_seq, ops.outbox, private.evidence_objects, projection.stream_log] w=[control.workspaces, ops.outbox, projection.stream_checkpoints, projection.stream_log]]; env=[]; modules=[adapters::tests::support::operation_receipt_fixture, gateway::tests::support::read_fixture, humaux-testkit, protocol::mcp]
//! Called-by: [cargo-test]
//! Invariants: [each test runs against the isolated operation-receipt fixture tenant (torn down by the fixture); the
//!   embedding port is a counting double, so "no embedding call on B" is observed; the READY test deletes its own
//!   Qdrant collection on drop]
//! Spec: Baseline §16.2; §22.4; §23.1; §52.3; ADR-0031; ADR-0053
//!
//! Every test drives ONE in-process gateway over real loopback MCP against the isolated
//! operation-receipt PostgreSQL fixture (its own tenant, torn down by the fixture). The
//! semantic lane is wired with a counting embedding port (no provider, no retrieval worker), so
//! "no embedding call on the B path" is an observed count, not an inference; the one test that
//! needs a real index face creates and deletes its own Qdrant collection.

use humaux_protocol::mcp::ToolName;
use humaux_testkit::run_db_fixture;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../../crates/adapters/tests/support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;
#[path = "support/read_fixture.rs"]
mod read_fixture;

use operation_receipt_fixture::{Fixture, Handle};
use read_fixture::{
    CollectionCleanup, Family, context_args, enumerate_args, gateway, get_args, ok_content,
    qdrant_collection, recall_args, seed_pair, seed_placement, start, tool_call,
};

fn tool_error_code(response: &Value) -> &str {
    assert_eq!(
        response["result"]["isError"], true,
        "expected tool error: {response}"
    );
    response["result"]["structuredContent"]["code"]
        .as_str()
        .expect("error code")
}

fn assert_b_shape(content: &Value, label: &str) {
    assert_eq!(content["items"], json!([]), "{label}: {content}");
    let completeness = &content["completeness"];
    assert_eq!(
        completeness["class"], "cannot_establish",
        "{label}: {content}"
    );
    assert_eq!(
        completeness["reason"], "no_serving_projection",
        "{label}: {content}"
    );
    assert_eq!(completeness["exact"], Value::Null, "{label}");
    assert_eq!(completeness["known_lower_bound"], Value::Null, "{label}");
    assert_eq!(
        completeness["lanes"],
        json!({"semantic": "failed"}),
        "{label}"
    );
    let projection = &content["pipeline"]["projection"];
    assert_eq!(projection["visible"], Value::Null, "{label}");
    assert_eq!(projection["completeness_ratio"], Value::Null, "{label}");
    assert_eq!(projection["current"], false, "{label}");
    assert_eq!(
        content["provenance"]["projection_version"],
        json!({"status": "cannot_establish"}),
        "{label}"
    );
    assert_eq!(
        content["provenance"]["embedding_model_id"],
        json!({"status": "not_applicable"}),
        "{label}"
    );
    assert_eq!(content["freshness"]["class"], "unknown", "{label}");
}

// ----------------------------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------------------------

#[test]
fn memory_get_on_initialized_unserved_family_is_pg_served() {
    run_db_fixture::<Fixture, _>(
        "memory_get_on_initialized_unserved_family_is_pg_served",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let pair = seed_pair(&mut handle, "g", Family::Unserved, true);
            let gw = gateway(&handle);
            handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let memory_id = pair.memory_id.expect("seeded memory");
                let response =
                    tool_call(address, "memory", &pair.bearer, get_args(&pair, memory_id)).await;
                let content = ok_content(&response, ToolName::Memory);
                assert_eq!(
                    content["items"][0]["memory_id"],
                    memory_id.to_string(),
                    "{content}"
                );
                // The index was not counted (no serving version): honest, never `exact`.
                assert_eq!(content["pipeline"]["projection"]["visible"], Value::Null);
                assert_ne!(content["completeness"]["class"], "exact");
                server.abort();
            });
        },
    );
}

#[test]
fn memory_enumerate_on_initialized_unserved_family_reports_index_count_unavailable_not_complete() {
    run_db_fixture::<Fixture, _>(
        "memory_enumerate_on_initialized_unserved_family_reports_index_count_unavailable_not_complete",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let pair = seed_pair(&mut handle, "e", Family::Unserved, true);
            let gw = gateway(&handle);
            handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let response =
                    tool_call(address, "memory", &pair.bearer, enumerate_args(&pair)).await;
                let content = ok_content(&response, ToolName::Memory);
                let items = content["content"]["items"].as_array().expect("items");
                assert_eq!(items.len(), 1, "PG-served: the memory is listed: {content}");
                let completeness = &content["content"]["completeness"];
                assert_eq!(completeness["class"], "cannot_establish", "{content}");
                assert_eq!(
                    completeness["reason"], "index_count_unavailable",
                    "{content}"
                );
                assert_eq!(
                    completeness["exact"],
                    Value::Null,
                    "never a complete census: {content}"
                );
                server.abort();
            });
        },
    );
}

#[test]
fn memory_get_on_uninitialized_pair_stays_dependency_unavailable() {
    run_db_fixture::<Fixture, _>(
        "memory_get_on_uninitialized_pair_stays_dependency_unavailable",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let pair = seed_pair(&mut handle, "u", Family::Uninitialized, true);
            let gw = gateway(&handle);
            handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let memory_id = pair.memory_id.expect("seeded memory");
                for (tool, args) in [
                    ("memory", get_args(&pair, memory_id)),
                    ("memory", enumerate_args(&pair)),
                    ("context", context_args(&pair)),
                    ("recall", recall_args(&pair)),
                ] {
                    let response = tool_call(address, tool, &pair.bearer, args).await;
                    assert_eq!(
                        tool_error_code(&response),
                        "DEPENDENCY_UNAVAILABLE",
                        "{tool}: {response}"
                    );
                }
                server.abort();
            });
        },
    );
}

#[test]
fn recall_on_unactivated_family_returns_b_shape_without_embedding_call() {
    run_db_fixture::<Fixture, _>(
        "recall_on_unactivated_family_returns_b_shape_without_embedding_call",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            seed_placement(&mut handle, "read_decoupling_never_dialled");
            let pair = seed_pair(&mut handle, "r", Family::Unserved, true);
            let gw = gateway(&handle);
            let port = gw.port.clone();
            handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let response = tool_call(address, "recall", &pair.bearer, recall_args(&pair)).await;
                let content = ok_content(&response, ToolName::Recall);
                assert_b_shape(&content, "recall");
                assert_eq!(content["completeness"]["candidate_count"], 0);
                assert_eq!(
                    port.calls.load(Ordering::SeqCst),
                    0,
                    "no provider egress on B"
                );
                server.abort();
            });
        },
    );
}

#[test]
fn context_on_unactivated_family_returns_b_shape() {
    run_db_fixture::<Fixture, _>(
        "context_on_unactivated_family_returns_b_shape",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let pair = seed_pair(&mut handle, "c", Family::Unserved, true);
            let gw = gateway(&handle);
            handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let response =
                    tool_call(address, "context", &pair.bearer, context_args(&pair)).await;
                let value = ok_content(&response, ToolName::Context);
                assert_b_shape(&value["content"], "context");
                assert!(
                    value["handoff"]["snapshot_token_sha256"].is_string(),
                    "{value}"
                );
                server.abort();
            });
        },
    );
}

/// The B shape is a protocol state for optional lanes: whatever the ledger says, it never
/// claims `exact` or `current`. Pinned over a non-empty ledger (one issued, settled ticket) so
/// a B built from invented zeros would not pass either.
#[test]
fn b_shape_is_never_exact_or_current() {
    run_db_fixture::<Fixture, _>("b_shape_is_never_exact_or_current", |mut handle| {
        handle.seed_current_entitlement_and_window(100);
        seed_placement(&mut handle, "read_decoupling_never_dialled");
        let pair = seed_pair(&mut handle, "b", Family::Unserved, true);
        let commit_seq: i64 = handle
            .admin
            .query_one("SELECT nextval('ops.commit_seq_seq')", &[])
            .unwrap()
            .get(0);
        handle
            .admin
            .execute(
                "INSERT INTO projection.stream_log \
                   (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version, \
                    stream_seq,commit_seq,state,settled_at) \
                 VALUES($1,'workspace',$2,'knowledge','ingest','v1',1,$3,'DONE',clock_timestamp())",
                &[&handle.tenant_id, &pair.workspace_id, &commit_seq],
            )
            .unwrap();
        assert_eq!(
            handle.admin.execute(
                "INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id,status)
                 SELECT tenant_id,$3,1,'EVIDENCE_ACCEPTED',evidence_id,'DONE'
                 FROM private.evidence_objects WHERE tenant_id=$1 AND visibility_workspace_id=$2",
                &[&handle.tenant_id, &pair.workspace_id, &commit_seq],
            ).expect("anchor the settled ticket to the fixture's neutral Evidence"),
            1,
        );
        handle
            .admin
            .execute(
                "UPDATE projection.stream_checkpoints SET issued_highwater=1, projection_highwater=1 \
                 WHERE tenant_id=$1 AND scope_id=$2",
                &[&handle.tenant_id, &pair.workspace_id],
            )
            .unwrap();
        let gw = gateway(&handle);
        handle.rt.block_on(async {
            let (address, server) = start(gw.app).await;
            let recall = ok_content(
                &tool_call(address, "recall", &pair.bearer, recall_args(&pair)).await,
                ToolName::Recall,
            );
            let context = ok_content(
                &tool_call(address, "context", &pair.bearer, context_args(&pair)).await,
                ToolName::Context,
            )["content"]
                .clone();
            for (label, content) in [("recall", recall), ("context", context)] {
                assert_b_shape(&content, label);
                assert_eq!(
                    content["pipeline"]["projection"]["expected"], 1,
                    "real ledger: {content}"
                );
                assert_eq!(
                    content["pipeline"]["projection"]["done"], 1,
                    "real ledger: {content}"
                );
                assert_ne!(content["completeness"]["class"], "exact");
                assert_ne!(content["pipeline"]["projection"]["current"], true);
            }
            server.abort();
        });
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one READY workspace across the four read routes"
)]
fn empty_ready_workspace_answers_not_found_exact_current_and_empty_context() {
    run_db_fixture::<Fixture, _>(
        "empty_ready_workspace_answers_not_found_exact_current_and_empty_context",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let collection = format!("read_decoupling_{}", Uuid::now_v7().simple());
            seed_placement(&mut handle, &collection);
            let pair = seed_pair(&mut handle, "y", Family::Serving, false);
            let gw = gateway(&handle);
            let (transport, registry, port) =
                (gw.transport.clone(), gw.registry.clone(), gw.port.clone());
            handle.rt.block_on(async {
                qdrant_collection(&transport, &registry, &collection).await;
                let _cleanup = CollectionCleanup(collection.clone());
                let (address, server) = start(gw.app).await;
                let get = tool_call(
                    address,
                    "memory",
                    &pair.bearer,
                    get_args(&pair, Uuid::now_v7()),
                )
                .await;
                assert_eq!(tool_error_code(&get), "NOT_FOUND", "{get}");
                let enumerate = ok_content(
                    &tool_call(address, "memory", &pair.bearer, enumerate_args(&pair)).await,
                    ToolName::Memory,
                );
                assert_eq!(
                    enumerate["content"]["completeness"]["class"], "exact",
                    "{enumerate}"
                );
                assert_eq!(
                    enumerate["content"]["completeness"]["exact"]["total"], 0,
                    "{enumerate}"
                );
                let recall = ok_content(
                    &tool_call(address, "recall", &pair.bearer, recall_args(&pair)).await,
                    ToolName::Recall,
                );
                assert_eq!(recall["items"], json!([]), "{recall}");
                assert_eq!(
                    recall["pipeline"]["projection"]["current"], true,
                    "{recall}"
                );
                assert_eq!(recall["pipeline"]["projection"]["visible"], 0, "{recall}");
                assert_eq!(
                    port.calls.load(Ordering::SeqCst),
                    1,
                    "a READY family embeds"
                );
                let context = ok_content(
                    &tool_call(address, "context", &pair.bearer, context_args(&pair)).await,
                    ToolName::Context,
                );
                assert_eq!(context["content"]["items"], json!([]), "{context}");
                assert_ne!(
                    context["content"]["completeness"]["reason"],
                    "no_serving_projection"
                );
                server.abort();
            });
        },
    );
}

/// ADR-0053 D-B: `remember.put` on a PROVISIONING workspace is a definite, rolled-back refusal —
/// the §52 `CONFLICT` (never `DEPENDENCY_UNAVAILABLE`, which the guard reads as outcome unknown),
/// and no Evidence/outbox/stream row commits.
#[test]
fn remember_put_on_provisioning_workspace_is_tool_error_conflict() {
    run_db_fixture::<Fixture, _>(
        "remember_put_on_provisioning_workspace_is_tool_error_conflict",
        |mut handle| {
            handle.seed_current_entitlement_and_window(100);
            let pair = seed_pair(&mut handle, "w", Family::Unserved, false);
            handle
                .admin
                .execute(
                    "UPDATE control.workspaces SET lifecycle='PROVISIONING' WHERE workspace_id=$1",
                    &[&pair.workspace_id],
                )
                .unwrap();
            let counts = |handle: &mut Handle| -> (i64, i64, i64) {
                let row = handle
                .admin
                .query_one(
                    "SELECT (SELECT count(*) FROM private.evidence_objects WHERE tenant_id=$1), \
                            (SELECT count(*) FROM ops.outbox WHERE tenant_id=$1), \
                            (SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1)",
                    &[&handle.tenant_id],
                )
                .unwrap();
                (row.get(0), row.get(1), row.get(2))
            };
            let before = counts(&mut handle);
            let gw = gateway(&handle);
            let response = handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let response = tool_call(
                    address,
                    "remember",
                    &pair.bearer,
                    json!({"action":"put","content":"written while provisioning",
                       "idempotency_key": format!("c28-{}", Uuid::now_v7()),
                       "workspace_id": pair.workspace_id}),
                )
                .await;
                server.abort();
                response
            });
            assert_eq!(tool_error_code(&response), "CONFLICT", "{response}");
            assert_eq!(counts(&mut handle), before, "nothing commits");
            // …and after READY the same write lands (the gate is the lifecycle, nothing else).
            handle
                .admin
                .execute(
                    "UPDATE control.workspaces SET lifecycle='READY' WHERE workspace_id=$1",
                    &[&pair.workspace_id],
                )
                .unwrap();
            let gw = gateway(&handle);
            let response = handle.rt.block_on(async {
                let (address, server) = start(gw.app).await;
                let response = tool_call(
                    address,
                    "remember",
                    &pair.bearer,
                    json!({"action":"put","content":"written when ready",
                       "idempotency_key": format!("c28-{}", Uuid::now_v7()),
                       "workspace_id": pair.workspace_id}),
                )
                .await;
                server.abort();
                response
            });
            assert_ne!(response["result"]["isError"], true, "{response}");
            assert_eq!(counts(&mut handle).2, before.2 + 1);
        },
    );
}
