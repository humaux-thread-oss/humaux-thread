//! `gateway::tests::recall_provenance` — D11 Recall through real MCP credentials and PostgreSQL text originals.
//! Depends-on: crates=[async-trait, axum, humaux-adapters, humaux-application, humaux-contracts, humaux-domain,
//!   humaux-infra-cell, humaux-projection, humaux-protocol, humaux-testkit, serde_json, tokio, uuid];
//!   services=[HTTP(gateway), PostgreSQL(owner) w=[control.api_keys, control.private_reasoning_domains, private.evidence_edges, private.events,
//!   private.memory_evidence, projection.stream_checkpoints, projection.tenant_placements], PostgreSQL(role_gateway),
//!   PostgreSQL(role_maintenance)]; env=[]; modules=[adapters::forget_repo, adapters::postgres, adapters::retrieve,
//!   adapters::tests::support::operation_receipt_fixture, application::retrieval_embedding_port, contracts::retrieval_config,
//!   domain::context, domain::dataclass, domain::error, domain::identity, domain::ids, gateway::bootstrap, gateway::context,
//!   gateway::guard, gateway::limiter, gateway::mcp_application, gateway::recall, gateway::remember, humaux-testkit,
//!   infra-cell::permit, infra-cell::resource, infra-cell::transport, projection::stream, protocol::edge, protocol::mcp,
//!   protocol::mcp_catalog]
//! Called-by: [cargo-test]
//! Invariants: [strict Recall runs over real gateway and maintenance roles with no serving version;
//!   each original is identified by its own write receipt and re-read under the caller's current authorization]
//! Spec: ADR-0134; ADR-0092 D-A; CORE D11

use humaux_gateway::limiter::RatePolicy;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use humaux_adapters::{forget_repo, postgres::RuntimeDbPool, retrieve::decode_consistency_token};
use humaux_application::retrieval_embedding_port::{
    RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
};
use humaux_domain::ids::TenantId;
use humaux_domain::{
    context::ContextBudget, dataclass::DataClass, error::ErrorCode, identity::VisibilityClass,
};
use humaux_gateway::{
    bootstrap::build_gateway_guard,
    context::ContextBootstrap,
    guard::{GatewayGuard, GuardRatePolicies, GuardSettings},
    mcp_application::GatewayMcpApplication,
    recall::{SemanticRecallRuntime, SemanticRecallVersions},
    remember::{ProcessFamily, RememberEventKind, RememberPolicy},
};
use humaux_infra_cell::{
    CallerId, CellId, DEFAULT_MAX_RESPONSE_BYTES, HttpIntraCellTransport, IntraCellResourceRegistry,
};
use humaux_projection::stream::StreamKey;
use humaux_protocol::{
    edge::{TrustedProxyConfig, compute_api_key_hash},
    mcp::{McpAdapter, McpHttpConfig, ToolName},
    mcp_catalog::CanonicalCatalog,
};
use humaux_testkit::{DbIntegrationFixture, run_db_fixture};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../../crates/adapters/tests/support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

use operation_receipt_fixture::{
    Fixture, Handle, SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes,
};

const HOST: &str = "mcp.test";
const ORIGIN: &str = "https://mcp.test";
const DIMENSION: u32 = 4;

fn rate() -> RatePolicy {
    RatePolicy::new(100, 100).expect("explicit fixture rate")
}

fn guard(runtime: Arc<RuntimeDbPool>) -> Arc<GatewayGuard> {
    Arc::new(
        build_gateway_guard(
            runtime,
            GuardSettings {
                credential_pepper: SYNTHETIC_CREDENTIAL_PEPPER.to_vec(),
                credential_pepper_previous: None,
                trusted_proxies: TrustedProxyConfig {
                    trusted_proxy_cidrs: vec![],
                    max_forwarded_hops: 1,
                },
                global_denylist: vec![],
                global_emergency_allowlist: vec![],
                tenant_network: BTreeMap::new(),
                rate_max_subjects: [50_000; 5],
                rates: GuardRatePolicies {
                    preauth_ip: rate(),
                    credential: rate(),
                    user: rate(),
                    tenant: rate(),
                    operation: rate(),
                    lock_timeout: Duration::from_secs(2),
                    preauth_ipv6_prefix_bits: 64,
                },
                reservation_ttl: Duration::from_secs(30),
                handler_timeout: Duration::from_secs(5),
                finalize_timeout: Duration::from_secs(2),
                replay_ttl: Duration::from_secs(60),
            },
        )
        .expect("explicit guard settings"),
    )
}

struct UnexpectedEmbedding;

#[async_trait::async_trait]
impl RetrievalEmbeddingPort for UnexpectedEmbedding {
    async fn embed_query(
        &self,
        _input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        panic!("PG-only Recall must not call the embedding port")
    }
}

fn gateway(handle: &Handle) -> GatewayMcpApplication {
    let policy = RememberPolicy::new(
        // ADR-0054 D-D: the family only — no default (tenant, workspace) pair.
        ProcessFamily::new("workspace", "knowledge", "ingest", "v1").expect("trusted family"),
        handle.reasoning_domain_id,
        Duration::from_secs(60),
        DataClass::Internal,
        VisibilityClass::WorkspaceShared,
    )
    .expect("trusted fixture remember policy");
    let bootstrap = ContextBootstrap::new(
        ContextBudget::new(2_048, 1_024).expect("trusted budget"),
        humaux_contracts::retrieval_config::resolve_registered_retrieval_profile(
            &Default::default(),
        )
        .expect("registered profile"),
        &policy,
        std::time::Duration::from_secs(60),
    )
    .expect("actual executable identity");
    let runtime = handle
        .rt
        .block_on(handle.fresh_runtime())
        .expect("fresh Gateway runtime");
    let registry = IntraCellResourceRegistry::new(
        BTreeMap::new(),
        CellId(Uuid::new_v4()),
        CallerId("recall-provenance".to_owned()),
    );
    let transport = Arc::new(
        HttpIntraCellTransport::new(
            registry.clone(),
            Duration::from_secs(10),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .expect("Qdrant transport"),
    );
    let semantic = SemanticRecallRuntime::new(
        Arc::new(UnexpectedEmbedding),
        transport,
        registry,
        SemanticRecallVersions {
            embedding_version: "embed-v1".to_owned(),
            dimension: DIMENSION,
        },
        Duration::from_secs(10),
        None,
    )
    .expect("semantic runtime");
    let runtime = Arc::new(runtime);
    GatewayMcpApplication::new(
        CanonicalCatalog::load().expect("closed canonical MCP catalog"),
        guard(Arc::clone(&runtime)),
        runtime,
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
    .with_semantic_recall(semantic)
}

async fn start(application: GatewayMcpApplication) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let catalog = CanonicalCatalog::load()
        .expect("catalog")
        .trusted_catalog()
        .expect("trusted catalog");
    let adapter = McpAdapter::new(
        Arc::new(application),
        catalog,
        McpHttpConfig::new(vec![HOST.into()], vec![ORIGIN.into()], 64 * 1024)
            .expect("explicit listener configuration"),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let address = listener.local_addr().expect("loopback address");
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            adapter
                .router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve loopback MCP");
    });
    (address, server)
}

async fn tool_call(address: SocketAddr, tool: &str, bearer: &str, arguments: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name": tool, "arguments": arguments, "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "recall-provenance", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }}})
    .to_string();
    // dep: HTTP(gateway) — the test dials the in-process gateway's loopback listener
    let mut stream = TcpStream::connect(address).await.expect("connect gateway");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: {tool}\r\n\
         Authorization: {bearer}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    let response = String::from_utf8(response).expect("utf8");
    let (head, body) = response.split_once("\r\n\r\n").expect("http body");
    assert!(head.starts_with("HTTP/1.1 "), "{head}\n{body}");
    serde_json::from_str(body).expect("json-rpc body")
}

/// The tool succeeded; its structured content satisfies the advertised schema.
fn ok_content(response: &Value, tool: ToolName) -> Value {
    let result = &response["result"];
    assert_ne!(
        result["isError"], true,
        "expected {tool:?} success: {response}"
    );
    let value = result["structuredContent"].clone();
    CanonicalCatalog::load()
        .expect("catalog")
        .validate_output(tool, &value)
        .expect("response satisfies its advertised schema");
    value
}

fn provision(handle: &mut Handle) -> String {
    let prefix = format!("prov{}", &Uuid::new_v4().simple().to_string()[..12]);
    let wire = format!("{prefix}.{}", "d".repeat(32));
    let credential = handle.seed_synthetic_service_credential_and_window(
        SyntheticCredentialScopes::RememberWriteAndContextRead,
        &prefix,
        &wire,
        &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
        100,
    );
    handle
        .admin
        .execute(
            "INSERT INTO projection.stream_checkpoints
            (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,serving)
         VALUES ($1,'workspace',$2,'knowledge','ingest','v1',false)",
            &[&handle.tenant_id, &handle.workspace_id],
        )
        .unwrap();
    handle.admin.execute(
        "INSERT INTO projection.tenant_placements
            (tenant_id,projection_family,collection_name,placement_class,point_count,bytes_estimate,promotion_state)
         VALUES ($1,'private_memory_v1','provenance_never_dialled','SHARED_FALLBACK',0,0,'STABLE')",
        &[&handle.tenant_id],
    ).unwrap();
    credential.bearer
}

async fn put(address: SocketAddr, bearer: &str, workspace: Uuid, text: &str) -> Value {
    let wire = tool_call(address, "remember", bearer, json!({
        "action":"put", "workspace_id":workspace, "content":text, "idempotency_key":Uuid::new_v4()
    })).await;
    ok_content(&wire, ToolName::Remember)
}

async fn recall(address: SocketAddr, bearer: &str, workspace: Uuid, receipt: &Value) -> Value {
    tool_call(
        address,
        "recall",
        bearer,
        json!({
            "action":"search", "workspace_id":workspace, "mode":"semantic",
            "query":"text provenance fixture", "consistency_token":receipt["consistency_token"]
        }),
    )
    .await
}

fn receipt_id(receipt: &Value) -> Uuid {
    Uuid::parse_str(receipt["evidence_id"].as_str().unwrap()).unwrap()
}

fn contains_id(content: &Value, id: Uuid) -> bool {
    content["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["evidence_id"] == json!(id))
}

fn assert_refusal(reply: &Value, codes: &[&str]) {
    let code = reply["error"]["data"]["code"].as_str().or_else(|| {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        reply["result"]["structuredContent"]["code"].as_str()
    });
    assert!(code.is_some_and(|code| codes.contains(&code)), "{reply}");
    assert!(
        reply["result"]["structuredContent"].get("items").is_none(),
        "{reply}"
    );
}

fn seed_derivation(owner: &mut Handle, [root, middle, child]: [Uuid; 3]) -> Uuid {
    let memory = owner.seed_workspace_visible_context_record_with_content(&json!("Derived Memory"));
    let mut txn = owner.admin.transaction().unwrap();
    for (derived, parent) in [(child, middle), (middle, root)] {
        txn.execute(
            "INSERT INTO private.evidence_edges(child_evidence_id,parent_evidence_id,relation)
             VALUES ($1,$2,'DERIVED_FROM')",
            &[&derived, &parent],
        )
        .unwrap();
    }
    assert_eq!(
        txn.execute(
            "UPDATE private.memory_evidence SET evidence_id=$2 WHERE memory_id=$1",
            &[&memory.memory_id, &child],
        )
        .unwrap(),
        1
    );
    txn.commit().unwrap();
    memory.memory_id
}

#[test]
fn text_provenance_requires_the_live_authorized_original() {
    run_db_fixture::<Fixture, _>(
        "text_provenance_requires_the_live_authorized_original",
        |mut owner| {
            let mut other = Fixture::isolate().expect("second real fixture tenant");
            assert_eq!(
                other
                    .admin
                    .execute(
                        "UPDATE control.private_reasoning_domains SET owner_user_id=$1
                 WHERE reasoning_domain_id=$2 AND tenant_id=$3",
                        &[&other.user_id, &other.reasoning_domain_id, &other.tenant_id],
                    )
                    .unwrap(),
                1
            );
            let bearer = provision(&mut owner);
            let other_bearer = provision(&mut other);
            let app = gateway(&owner);
            let workspace = owner.workspace_id;
            let rt = owner.rt.handle().clone();
            rt.block_on(async {
            const ORIGINAL: &str = "Root original text, with its exact punctuation.";
            const DERIVED: &str = "D11 derived text";
            let (address, server) = start(app).await;
            // The child's prefix ends before either parent. This isolates the lineage read
            // from the direct materializer's behavior when a root payload is missing.
            let child = put(address, &bearer, workspace, DERIVED).await;
            let intermediate = put(address, &bearer, workspace, "D11 intermediate").await;
            let root = put(address, &bearer, workspace, ORIGINAL).await;
            let own_other = put(address, &other_bearer, other.workspace_id, "independent tenant").await;
            let (root_id, middle_id, child_id) = (receipt_id(&root), receipt_id(&intermediate), receipt_id(&child));
            let memory_id = tokio::task::block_in_place(|| seed_derivation(&mut owner, [root_id, middle_id, child_id]));
            let positive = recall(address, &bearer, workspace, &child).await;
            let positive = ok_content(&positive, ToolName::Recall);
            assert_eq!(positive["completeness"]["candidate_count"], 0, "{positive}");
            assert!(contains_id(&positive, child_id), "{positive}");
            let recalled = positive["items"].as_array().unwrap().iter()
                .find(|item| item["memory_id"] == json!(memory_id)).expect("returned derived Memory ID");
            let detail = tool_call(address, "memory", &bearer, json!({
                "action":"get", "workspace_id":workspace,
                "memory_id":recalled["memory_id"], "include_history":true
            })).await;
            let detail = ok_content(&detail, ToolName::Memory);
            assert_eq!(detail["items"][0]["provenance"]["primary_evidence_id"], json!(child_id), "{detail}");
            let original = recall(address, &bearer, workspace, &root).await;
            let original = ok_content(&original, ToolName::Recall);
            let item = original["items"].as_array().unwrap().iter()
                .find(|item| item["evidence_id"] == json!(root_id)).expect("authorized original");
            assert_eq!(item["evidence_id"], json!(root_id), "{original}");
            assert_eq!(item["kind"], "temporary_evidence", "{original}");
            assert_eq!(item["payload"], json!(ORIGINAL), "{original}");

            let other_control = recall(address, &other_bearer, other.workspace_id, &own_other).await;
            assert!(contains_id(&ok_content(&other_control, ToolName::Recall), receipt_id(&own_other)));
            let cross = recall(address, &other_bearer, other.workspace_id, &root).await;
            assert_refusal(&cross, &["FORBIDDEN"]);

            let unreachable = tokio::task::block_in_place(|| {
                owner.admin.query_one(
                    "DELETE FROM private.events WHERE event_id=$1 RETURNING payload",
                    &[&root_id],
                ).unwrap().get::<_, Value>(0)
            });
            let missing = recall(address, &bearer, workspace, &child).await;
            tokio::task::block_in_place(|| {
                assert_eq!(owner.admin.execute(
                    "INSERT INTO private.events(event_id,event_kind,payload) VALUES($1,'USER_MESSAGE',$2)",
                    &[&root_id, &unreachable],
                ).unwrap(), 1);
            });

            let token = decode_consistency_token(root["consistency_token"].as_str().unwrap()).unwrap();
            let key = StreamKey::new(TenantId(owner.tenant_id), "workspace", workspace, "knowledge", "ingest", "v1");
            assert!(forget_repo::tombstone(&owner.maintenance, &key, token.stream_seq.try_into().unwrap()).await.unwrap());
            let erased = recall(address, &bearer, workspace, &child).await;
            let erased = ok_content(&erased, ToolName::Recall);

            tokio::task::block_in_place(|| {
                owner.admin.execute(
                    "UPDATE control.api_keys SET status='REVOKED',revoked_at=clock_timestamp() WHERE tenant_id=$1",
                    &[&owner.tenant_id],
                ).unwrap();
            });
            let revoked = recall(address, &bearer, workspace, &root).await;
            assert_refusal(&revoked, &["UNAUTHORIZED", "FORBIDDEN"]);

            let missing = ok_content(&missing, ToolName::Recall);
            assert_eq!([&missing["items"], &erased["items"]], [&json!([]), &json!([])],
                "original missing: {missing}; original erased: {erased}");
            server.abort();
        });
        },
    );
}
