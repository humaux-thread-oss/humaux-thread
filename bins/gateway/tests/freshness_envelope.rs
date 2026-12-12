//! `gateway::tests::freshness_envelope` — G-M15-4 on the three MCP read entry points.
//! Depends-on: crates=[async-trait, axum, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-infra-cell, humaux-projection, humaux-protocol, humaux-testkit, serde_json, time, tokio, uuid];
//!   services=[HTTP(gateway), PostgreSQL(owner) r=[ops.commit_seq_seq, private.memory_evidence, private.memory_records]
//!   w=[ops.outbox, private.evidence_objects, projection.private_memory_points, projection.stream_checkpoints, projection.stream_log, projection.tenant_placements], Qdrant(*)];
//!   env=[HUMAUX_TEST_QDRANT_PORT]; modules=[adapters::postgres, adapters::qdrant, adapters::tests::support::operation_receipt_fixture, application::retrieval_embedding_port,
//!   contracts::retrieval_config, domain::authority, domain::context, domain::dataclass, domain::error, domain::identity, domain::ids, domain::memory, gateway::bootstrap, gateway::context,
//!   gateway::guard, gateway::limiter, gateway::mcp_application, gateway::recall, gateway::remember, humaux-testkit, infra-cell::permit, infra-cell::resource, infra-cell::transport,
//!   projection::card, protocol::edge, protocol::mcp, protocol::mcp_catalog]
//! Called-by: [cargo-test]
//! Invariants: [assert freshness on the returned Memory backed by dated Evidence in the isolated fixture tenant]
//! Spec: Baseline §21.5; §23.3; ADR-0111; G-M15-4

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use humaux_adapters::{
    postgres::RuntimeDbPool,
    qdrant::{
        Distance, PointId, QdrantOperation, QdrantPointPayload, ShardingMethod,
        create_collection_body, ha_profile_for, subject_index_body, tenant_index_body, upsert,
    },
};
use humaux_application::retrieval_embedding_port::{
    RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
};
use humaux_domain::{
    authority::{AuthorityClass, AuthorityStatus, MemoryId},
    context::ContextBudget,
    dataclass::DataClass,
    error::ErrorCode,
    identity::VisibilityClass,
    ids::{TenantId, WorkspaceId},
    memory::MemoryType,
};
use humaux_gateway::{
    bootstrap::build_gateway_guard,
    context::ContextBootstrap,
    guard::{GatewayGuard, GuardRatePolicies, GuardSettings},
    limiter::RatePolicy,
    mcp_application::GatewayMcpApplication,
    recall::{SemanticRecallRuntime, SemanticRecallVersions},
    remember::{ProcessFamily, RememberEventKind, RememberPolicy},
};
use humaux_infra_cell::{
    CallerId, CellId, DEFAULT_MAX_RESPONSE_BYTES, HttpIntraCellTransport, IntraCellHttpTransport,
    IntraCellMethod, IntraCellRequest, IntraCellResource, IntraCellResourceRegistry, ResourceEntry,
    authorize_cell_access,
};
use humaux_projection::card::EgressDisposition;
use humaux_protocol::{
    edge::{TrustedProxyConfig, compute_api_key_hash},
    mcp::{McpAdapter, McpHttpConfig, ToolName},
    mcp_catalog::CanonicalCatalog,
};
use humaux_testkit::run_db_fixture;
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

const OCCURRED_AT: &str = "2000-01-01T00:00:00Z";

fn seed_dated_projection(handle: &mut Handle, memory_id: Uuid) -> Uuid {
    let tenant = handle.tenant_id;
    let workspace = handle.workspace_id;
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
            "INSERT INTO projection.stream_checkpoints
               (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,
                issued_highwater,evidence_highwater,knowledge_highwater,projection_highwater,serving)
             VALUES($1,'workspace',$2,'knowledge','ingest','v1',1,1,1,1,true)",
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
        &[(
            PointId::Uuid(point),
            &payload,
            vec![0.5; DIMENSION as usize],
        )],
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
        let bearer = seed_bearer(&mut handle);
        let memory = handle.seed_workspace_visible_context_record().memory_id;
        let workspace = handle.workspace_id;
        let point = seed_dated_projection(&mut handle, memory);
        let gw = gateway(&handle);
        handle.rt.block_on(async {
            let _cleanup = CollectionCleanup(collection.clone());
            qdrant_collection(&gw.transport, &gw.registry, &collection).await;
            index_memory(
                &gw,
                &collection,
                handle.tenant_id,
                workspace,
                memory,
                point,
            )
            .await;
            let (address, server) = start(gw.app).await;
            let (name, args) = match tool {
                ToolName::Recall => ("recall", json!({"action":"search","query":QUERY,"workspace_id":workspace,"mode":"semantic"})),
                ToolName::Context => ("context", json!({"action":"assemble","workspace_id":workspace})),
                ToolName::Memory => ("memory", json!({"action":"get","memory_id":memory,"workspace_id":workspace})),
                _ => unreachable!("G-M15-4 covers three read tools"),
            };
            let response = tool_call(address, name, &bearer, args).await;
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

const HOST: &str = "mcp.test";
const ORIGIN: &str = "https://mcp.test";
const DIMENSION: u32 = 4;
const QUERY: &str = "operation receipt scoped context";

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

struct FixedEmbedding;

#[async_trait::async_trait]
impl RetrievalEmbeddingPort for FixedEmbedding {
    async fn embed_query(
        &self,
        _input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        Ok(RetrievalEmbeddingOutcome::Embedded {
            vector: vec![0.5; DIMENSION as usize],
            provider_id: "freshness-envelope-test".to_owned(),
            model_id: "fixed-embedding".to_owned(),
            model_revision: "v1".to_owned(),
            dimension: DIMENSION,
        })
    }
}

fn qdrant_registry() -> IntraCellResourceRegistry {
    let cell = CellId(Uuid::now_v7());
    let caller = CallerId("gateway-freshness-envelope".to_owned());
    let port = std::env::var("HUMAUX_TEST_QDRANT_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6333);
    let mut entries = BTreeMap::new();
    entries.insert(
        IntraCellResource::QDRANT_REST,
        ResourceEntry::new(
            "127.0.0.1",
            port,
            cell,
            vec!["127.0.0.1/32".parse().expect("loopback CIDR")],
            BTreeSet::from([caller.clone()]),
            false,
        )
        .expect("loopback Qdrant resource"),
    );
    IntraCellResourceRegistry::new(entries, cell, caller)
}

struct Gateway {
    transport: Arc<HttpIntraCellTransport>,
    registry: IntraCellResourceRegistry,
    app: GatewayMcpApplication,
}

fn gateway(handle: &Handle) -> Gateway {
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
    let registry = qdrant_registry();
    let transport = Arc::new(
        HttpIntraCellTransport::new(
            registry.clone(),
            Duration::from_secs(10),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .expect("Qdrant transport"),
    );
    let semantic = SemanticRecallRuntime::new(
        Arc::new(FixedEmbedding),
        transport.clone(),
        registry.clone(),
        SemanticRecallVersions {
            embedding_version: "embed-v1".to_owned(),
            dimension: DIMENSION,
        },
        Duration::from_secs(10),
        None,
    )
    .expect("semantic runtime");
    let runtime = Arc::new(runtime);
    let app = GatewayMcpApplication::new(
        CanonicalCatalog::load().expect("closed canonical MCP catalog"),
        guard(Arc::clone(&runtime)),
        runtime,
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
    .with_semantic_recall(semantic);
    Gateway {
        transport,
        registry,
        app,
    }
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
        "io.modelcontextprotocol/clientInfo": {"name": "freshness-envelope", "version": "1"},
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
    assert!(head.starts_with("HTTP/1.1 200"), "{head}\n{body}");
    serde_json::from_str(body).expect("json-rpc body")
}

/// The tool succeeded; its structured content satisfies the advertised schema.
fn ok_content(response: &Value, tool: ToolName) -> Value {
    let result = &response["result"];
    assert_ne!(result["isError"], true, "expected success: {response}");
    let value = result["structuredContent"].clone();
    CanonicalCatalog::load()
        .expect("catalog")
        .validate_output(tool, &value)
        .expect("response satisfies its advertised schema");
    value
}

fn seed_bearer(handle: &mut Handle) -> String {
    let prefix = format!("f{}", &Uuid::new_v4().simple().to_string()[..12]);
    let wire = format!("{prefix}.{}", "f".repeat(32));
    handle
        .seed_synthetic_service_credential(
            SyntheticCredentialScopes::ContextRead,
            &prefix,
            &wire,
            &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
        )
        .bearer
}

fn seed_placement(handle: &mut Handle, collection: &str) {
    handle
        .admin
        .execute(
            "INSERT INTO projection.tenant_placements \
               (tenant_id,projection_family,collection_name,shard_key,placement_class, \
                point_count,bytes_estimate,promotion_state) \
             VALUES ($1,'private_memory_v1',$2,NULL,'SHARED_FALLBACK',0,0,'STABLE')",
            &[&handle.tenant_id, &collection],
        )
        .expect("owner seeds the tenant placement");
}

/// Deletes this test's own collection on drop (also on a failed assertion), over a plain
/// loopback HTTP/1.0 request so it needs no runtime.
struct CollectionCleanup(String);

impl Drop for CollectionCleanup {
    fn drop(&mut self) {
        use std::io::Write as _;
        let port: u16 = std::env::var("HUMAUX_TEST_QDRANT_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(6333);
        // dep: Qdrant(*) — delete this test's own collection
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = write!(
                stream,
                "DELETE /collections/{} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
                self.0
            );
            let _ = std::io::Read::read_to_end(&mut stream, &mut Vec::new());
        }
    }
}

/// Creates this test's own collection (dimension 4, both payload indexes).
async fn qdrant_collection(
    transport: &HttpIntraCellTransport,
    registry: &IntraCellResourceRegistry,
    collection: &str,
) {
    let permit = authorize_cell_access(
        registry,
        IntraCellResource::QDRANT_REST,
        Duration::from_secs(60),
    )
    .expect("Qdrant permit");
    let requests = vec![
        (
            IntraCellMethod::Put,
            format!("/collections/{collection}"),
            Some(create_collection_body(
                u64::from(DIMENSION),
                Distance::Cosine,
                1,
                1,
                1,
                ShardingMethod::Auto,
            )),
        ),
        (
            IntraCellMethod::Put,
            format!("/collections/{collection}/index?wait=true"),
            Some(tenant_index_body()),
        ),
        (
            IntraCellMethod::Put,
            format!("/collections/{collection}/index?wait=true"),
            Some(subject_index_body()),
        ),
    ];
    for (method, path, json_body) in requests {
        let response = transport
            .execute(
                &permit,
                // dep: Qdrant(*) — this test's own collection
                IntraCellRequest {
                    method,
                    path,
                    json_body,
                    headers: Vec::new(),
                },
            )
            .await
            .expect("Qdrant request");
        assert!(
            (200..300).contains(&response.status),
            "Qdrant returned {}",
            response.status
        );
    }
}
