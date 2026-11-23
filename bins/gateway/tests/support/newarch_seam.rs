//! CI-only product seam from a real MCP write through the projector to recall.
use super::*;
use humaux_adapters::postgres::RetrievalWorkerDbPool;
use humaux_adapters::projection_worker::{CardEmbedder, ProjectionWorkerDeps, run_once};
use humaux_adapters::qdrant::{
    PlacementClass, PromotionState, RetrievalFamily, TenantPlacementRow,
};
use humaux_domain::egress::ProcessorId;
use humaux_domain::error::ErrorCode;
use humaux_local_secret_scan::SealedRetrievalCard;
use humaux_retrieval_provider::contract::EmbeddingProvider;

#[path = "newarch_onnx.rs"]
mod onnx;
use humaux_projection::serving::StreamFamily;
use onnx::LocalModel;

struct FixtureEmbedding(Vec<f32>);

#[async_trait::async_trait]
impl CardEmbedder for FixtureEmbedding {
    async fn embed_cards(
        &self,
        _tenant_id: humaux_domain::ids::TenantId,
        dimension: u32,
        cards: &[SealedRetrievalCard],
        _memory_ids: &[Uuid],
    ) -> Result<Vec<Vec<f32>>, ErrorCode> {
        assert_eq!(dimension as usize, self.0.len());
        Ok(vec![self.0.clone(); cards.len()])
    }
}

async fn put_note(
    address: SocketAddr,
    bearer: &str,
    workspace: Uuid,
    subject: Uuid,
    label: &str,
) -> String {
    let (status, response) = raw_request(
        address,
        &tool_call_headers("memory", bearer),
        &rpc(1, "tools/call", call_params("memory", json!({
            "action": "note_put",
            "workspace_id": workspace,
            "content": format!("The island greenhouse inspects its frost valve each Monday. Shift {label}."),
            "note_kind": "decision",
            "subject_ids": [subject],
            "idempotency_key": format!("newarch-{label}")
        }))),
    )
    .await;
    assert_eq!(status, 200);
    let stored = assert_tool_response(&response, ToolName::Memory);
    assert_eq!(stored["status"], "stored");
    assert_eq!(stored["indexing"], "scheduled");
    stored["memory_id"]
        .as_str()
        .expect("note memory_id")
        .to_owned()
}

async fn project(
    handle: &Handle,
    harness: &RecallHarness,
    dimension: u32,
    embedder: Arc<dyn CardEmbedder>,
) {
    let pool = RetrievalWorkerDbPool::connect(
        &std::env::var("HUMAUX_RETRIEVAL_WORKER_PG_DSN").expect("retrieval role DSN"),
    )
    .await
    .expect("retrieval DB");
    let permit = authorize_cell_access(
        &harness.registry,
        IntraCellResource::QDRANT_REST,
        Duration::from_secs(60),
    )
    .expect("Qdrant seam permit");
    let tenant = humaux_domain::ids::TenantId(handle.tenant_id);
    let deps = ProjectionWorkerDeps {
        read_affects: humaux_adapters::affect_repo::read_projection_affects,
        pool,
        embedder,
        scanner: semantic_scanner(),
        transport: harness.transport.clone(),
        permit,
        placement: TenantPlacementRow {
            tenant_id: tenant,
            projection_family: RetrievalFamily::PrivateMemoryV1,
            collection_name: harness.collection.clone(),
            shard_key: None,
            placement_class: PlacementClass::SharedFallback,
            point_count: 0,
            bytes_estimate: 0,
            promotion_state: PromotionState::Stable,
        },
        family: StreamFamily::new(
            tenant,
            "workspace",
            handle.workspace_id,
            "knowledge",
            "ingest",
        ),
        embedding_version: "embed-v1".to_owned(),
        projection_version: "v1".to_owned(),
        dimension,
        processor_id: ProcessorId(Uuid::from_u128(0x0171_0001)),
    };
    let receipt = run_once(&deps, 16).await.expect("project new MCP writes");
    assert_eq!(
        (receipt.done, receipt.failed, receipt.pending),
        (2, 0, 0),
        "{receipt:?}"
    );
}

fn exercise_note_to_recall(project_note: bool, model: Option<Arc<LocalModel>>) {
    let name = "newarch_note_put_through_projection_recall";
    run_db_fixture::<Fixture, _>(name, |mut handle| {
        handle.assert_gateway_login();
        let _cleanup = SemanticProjectionCleanup {
            owner: handle.owner_client().expect("semantic cleanup owner"),
            tenant_id: handle.tenant_id,
        };
        let subject_a = seed_subject_row(&mut handle, "Fictional Frost Valve A");
        let subject_b = seed_subject_row(&mut handle, "Fictional Frost Valve B");
        let dimension = if model.is_some() { 384 } else { 4 };
        let mut harness = if let Some(model) = &model {
            let provider: Arc<dyn EmbeddingProvider> = model.clone();
            recall_harness_with(&mut handle, "newarch", dimension, |uid| {
                spawn_semantic_worker_with(uid, provider, dimension)
            })
        } else {
            recall_harness(&mut handle, "newarch")
        };
        let workspace = handle.workspace_id;
        let query = "When does the crew inspect the island greenhouse frost valve?";
        let runtime = handle.rt.handle().clone();
        runtime.block_on(async {
            create_semantic_collection_with(
                &harness.transport,
                &harness.registry,
                &harness.collection,
                dimension,
            )
            .await;
            let (address, server) = start(harness.app.take().expect("gateway app")).await;
            let a = put_note(address, &harness.bearer, workspace, subject_a, "dawn").await;
            let b = put_note(address, &harness.bearer, workspace, subject_b, "dusk").await;
            if project_note {
                let embedder: Arc<dyn CardEmbedder> = match model {
                    Some(model) => model,
                    None => Arc::new(FixtureEmbedding(semantic_vector(query))),
                };
                project(&handle, &harness, dimension, embedder).await;
            }
            let (status, result) = recall_call(
                address,
                Some(&harness.bearer),
                json!({"query": query, "workspace_id": workspace, "subject_ids": [subject_a]}),
            )
            .await;
            assert_eq!(status, 200, "NEWARCH_PROJECTED_NOTE_REQUIRED");
            assert!(
                result["result"]["structuredContent"]["items"].is_array(),
                "NEWARCH_PROJECTED_NOTE_REQUIRED"
            );
            let output = assert_tool_response(&result, ToolName::Recall);
            let ids = recalled_memory_ids(output);
            assert!(ids.contains(&a), "NEWARCH_PROJECTED_NOTE_REQUIRED");
            assert!(!ids.contains(&b), "subject mismatch must not reach recall");
            assert_eq!(ids.len(), 1);
            assert_ne!(output["completeness"]["class"], "exact");
            server.abort();
            delete_semantic_collection(&harness.transport, &harness.registry, &harness.collection)
                .await;
        });
    });
}

#[test]
fn note_put_through_projection_recall_preserves_subject_scope() {
    exercise_note_to_recall(true, None);
}

#[test]
#[ignore = "intentional CI fault: run explicitly to prove the recall test fails without projection"]
fn note_put_retained_red_without_projection() {
    exercise_note_to_recall(false, None);
}

#[test]
#[ignore = "native CI smoke only: requires pinned public CPU model and Python runtime"]
fn note_and_recall_with_local_candidate() {
    exercise_note_to_recall(true, Some(Arc::new(LocalModel::start())));
}
