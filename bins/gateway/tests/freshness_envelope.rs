//! `gateway::tests::freshness_envelope` — G-M15-4 on the three MCP read entry points.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-infra-cell, humaux-projection, humaux-protocol, humaux-testkit, serde_json, time, uuid]; services=[PostgreSQL(owner) r=[ops.commit_seq_seq, private.memory_evidence, private.memory_records] w=[ops.outbox, private.evidence_objects, projection.private_memory_points, projection.stream_checkpoints, projection.stream_log], Qdrant(*)]; env=[]; modules=[adapters::qdrant, adapters::tests::support::operation_receipt_fixture, domain::authority, domain::dataclass, domain::identity, domain::ids, domain::memory, gateway::tests::support::read_fixture, humaux-testkit, infra-cell::permit, infra-cell::resource, projection::card, protocol::mcp]
//! Called-by: [cargo-test]
//! Invariants: [assert freshness on the returned Memory backed by dated Evidence in the isolated fixture tenant]
//! Spec: Baseline §21.5; §23.3; ADR-0111; G-M15-4

use std::time::Duration;

use humaux_adapters::qdrant::{
    PointId, QdrantOperation, QdrantPointPayload, ha_profile_for, upsert,
};
use humaux_domain::{
    authority::{AuthorityClass, AuthorityStatus, MemoryId},
    dataclass::DataClass,
    identity::VisibilityClass,
    ids::{TenantId, WorkspaceId},
    memory::MemoryType,
};
use humaux_infra_cell::{IntraCellResource, authorize_cell_access};
use humaux_projection::card::EgressDisposition;
use humaux_protocol::mcp::ToolName;
use humaux_testkit::run_db_fixture;
use serde_json::{Value, json};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../../crates/adapters/tests/support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;
#[allow(dead_code)]
#[path = "support/read_fixture.rs"]
mod read_fixture;

use operation_receipt_fixture::{Fixture, Handle};
use read_fixture::{
    CollectionCleanup, Family, Gateway, Pair, context_args, gateway, get_args, ok_content,
    qdrant_collection, recall_args, seed_pair, seed_placement, start, tool_call,
};

const OCCURRED_AT: &str = "2000-01-01T00:00:00Z";

fn seed_dated_projection(handle: &mut Handle, pair: &Pair, memory_id: Uuid) -> Uuid {
    let tenant = handle.tenant_id;
    let workspace = pair.workspace_id;
    let point = Uuid::new_v4();
    let mut txn = handle.admin.transaction().expect("fixture transaction");
    let evidence_id: Uuid = txn
        .query_one(
            "UPDATE private.evidence_objects AS e SET occurred_at=$4::text::timestamptz
             FROM private.memory_evidence AS me, private.memory_records AS m
             WHERE m.tenant_id=$1 AND m.visibility_workspace_id=$2 AND m.memory_id=$3
               AND m.memory_type='NOTE' AND me.memory_id=m.memory_id AND me.role='PRIMARY'
               AND e.tenant_id=m.tenant_id AND e.evidence_id=me.evidence_id
             RETURNING e.evidence_id",
            &[&tenant, &workspace, &memory_id, &OCCURRED_AT],
        )
        .expect("date exactly one backing Evidence for the policy-covered NOTE")
        .get(0);
    let commit_seq: i64 = txn
        .query_one("SELECT nextval('ops.commit_seq_seq')", &[])
        .expect("fixture commit sequence")
        .get(0);
    txn.execute(
        "INSERT INTO projection.stream_log
           (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,
            stream_seq,commit_seq,state,settled_at)
         VALUES($1,'workspace',$2,'knowledge','ingest','v1',1,$3,'DONE',clock_timestamp())",
        &[&tenant, &workspace, &commit_seq],
    )
    .expect("one settled projection ticket");
    txn.execute(
        "INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id,status)
         VALUES($1,$2,1,'EVIDENCE_ACCEPTED',$3,'DONE')",
        &[&tenant, &commit_seq, &evidence_id],
    )
    .expect("link the ticket to the returned Memory's Evidence");
    assert_eq!(
        txn.execute(
            "UPDATE projection.stream_checkpoints SET issued_highwater=1, evidence_highwater=1,
               knowledge_highwater=1, projection_highwater=1
             WHERE tenant_id=$1 AND scope_kind='workspace' AND scope_id=$2
               AND domain='knowledge' AND projection_kind='ingest' AND projection_version='v1'",
            &[&tenant, &workspace],
        )
        .expect("mark the ticket projected"),
        1
    );
    assert_eq!(
        txn.execute(
            "INSERT INTO projection.private_memory_points
               (point_id,tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,
                embedding_version,memory_id,source_updated_at,body_sha256)
             SELECT $1,$2,'workspace',$3,'knowledge','ingest','v1','embed-v1',memory_id,
                    updated_at,sha256(convert_to(content::text,'UTF8'))
             FROM private.memory_records WHERE tenant_id=$2 AND memory_id=$4",
            &[&point, &tenant, &workspace, &memory_id],
        )
        .expect("register the index point against the PostgreSQL Memory"),
        1
    );
    txn.commit().expect("commit the dated Memory fixture");
    point
}

async fn index_memory(
    gw: &Gateway,
    collection: &str,
    tenant: Uuid,
    workspace: Uuid,
    memory: Uuid,
    point: Uuid,
) {
    let permit = authorize_cell_access(
        &gw.registry,
        IntraCellResource::QDRANT_REST,
        Duration::from_secs(60),
    )
    .expect("Qdrant permit");
    let now = time::OffsetDateTime::now_utc();
    let payload = QdrantPointPayload {
        memory_id: MemoryId(memory),
        tenant_id: TenantId(tenant),
        workspace_id: WorkspaceId(workspace),
        visibility_class: VisibilityClass::WorkspaceShared,
        visibility_user_id: None,
        visibility_workspace_id: Some(WorkspaceId(workspace)),
        object_type: "memory_record".to_owned(),
        memory_type: MemoryType::Note,
        status: AuthorityStatus::Active,
        authority: AuthorityClass::ProjectConstraint,
        created_at: now,
        effective_at: now,
        embedding_version: "embed-v1".to_owned(),
        projection_version: "v1".to_owned(),
        source_stream_seq: 1,
        data_class: DataClass::Internal,
        egress_disposition: EgressDisposition::Allowed,
    }
    .into_indexable()
    .expect("synthetic index payload");
    upsert(
        gw.transport.as_ref(),
        &permit,
        collection,
        &[(PointId::Uuid(point), &payload, vec![0.5; 4])],
        ha_profile_for(QdrantOperation::NormalImmutableUpsert),
    )
    .await
    .expect("index the fixture Memory");
}

fn assert_freshness(envelope: &Value, memory_id: Uuid, route: &str) {
    let items = envelope["items"].as_array().expect("returned items");
    assert_eq!(items.len(), 1, "{route}: {envelope}");
    assert_eq!(items[0]["memory_id"], memory_id.to_string(), "{route}");
    let item = &items[0]["freshness"];
    let summary = &envelope["freshness"];
    assert_eq!(
        [&item["class"], &summary["class"]],
        [&json!("fresh"), &json!("fresh")],
        "G-M15-4 {route}: dated NOTE item and summary freshness classes"
    );
    assert_eq!(item["policy_id"], "evidence-per-type", "{route}");
    assert_eq!(item["policy_version"], 1, "{route}");
    assert_eq!(item["latest_evidence_at"], OCCURRED_AT, "{route}");
    assert_eq!(summary["latest_evidence_at"], OCCURRED_AT, "{route}");
    assert!(
        item["state_age_seconds"]
            .as_u64()
            .is_some_and(|age| age > 0),
        "{route}"
    );
    assert_eq!(
        summary["state_age_seconds"], item["state_age_seconds"],
        "{route}"
    );
}

fn check_route(route: &str, tool: ToolName) {
    run_db_fixture::<Fixture, _>(route, |mut handle| {
        handle.assert_gateway_login();
        handle.seed_current_entitlement_and_window(100);
        let collection = format!("freshness_{}", Uuid::new_v4().simple());
        seed_placement(&mut handle, &collection);
        let pair = seed_pair(&mut handle, "f", Family::Serving, true);
        let memory = pair.memory_id.expect("seeded Memory");
        let point = seed_dated_projection(&mut handle, &pair, memory);
        let gw = gateway(&handle);
        handle.rt.block_on(async {
            let _cleanup = CollectionCleanup(collection.clone());
            qdrant_collection(&gw.transport, &gw.registry, &collection).await;
            index_memory(
                &gw,
                &collection,
                handle.tenant_id,
                pair.workspace_id,
                memory,
                point,
            )
            .await;
            let (address, server) = start(gw.app).await;
            let (name, args) = match tool {
                ToolName::Recall => ("recall", recall_args(&pair)),
                ToolName::Context => ("context", context_args(&pair)),
                ToolName::Memory => ("memory", get_args(&pair, memory)),
                _ => unreachable!("G-M15-4 covers three read tools"),
            };
            let response = tool_call(address, name, &pair.bearer, args).await;
            server.abort();
            let content = ok_content(&response, tool);
            if tool == ToolName::Recall {
                assert_eq!(content["items"][0]["kind"], "memory", "{content}");
                let projection = &content["pipeline"]["projection"];
                assert_eq!(projection["expected"], 1, "{content}");
                assert_eq!(projection["done"], 1, "{content}");
                assert_eq!(projection["visible"], 1, "{content}");
            }
            let envelope = if tool == ToolName::Context {
                &content["content"]
            } else {
                &content
            };
            assert_freshness(envelope, memory, route);
        });
    });
}

#[test]
fn g_m15_4_recall_search_returns_freshness() {
    check_route("recall.search", ToolName::Recall);
}

#[test]
fn g_m15_4_context_assemble_returns_freshness() {
    check_route("context.assemble", ToolName::Context);
}

#[test]
fn g_m15_4_memory_get_returns_freshness() {
    check_route("memory.get", ToolName::Memory);
}
