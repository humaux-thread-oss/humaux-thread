//! `gateway::tests::support::read_fixture` — Loopback MCP and isolated PostgreSQL/Qdrant setup for gateway read tests.
//! Depends-on: crates=[async-trait, axum, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-infra-cell, humaux-protocol, serde_json, tokio, uuid]; services=[HTTP(gateway), PostgreSQL(owner) w=[projection.stream_checkpoints, projection.tenant_placements], Qdrant(*)]; env=[HUMAUX_TEST_QDRANT_PORT]; modules=[adapters::postgres, adapters::qdrant, adapters::tests::support::operation_receipt_fixture, application::retrieval_embedding_port, contracts::retrieval_config, domain::context, domain::dataclass, domain::error, domain::identity, gateway::bootstrap, gateway::context, gateway::guard, gateway::limiter, gateway::mcp_application, gateway::recall, gateway::remember, infra-cell::permit, infra-cell::resource, infra-cell::transport, protocol::edge, protocol::mcp, protocol::mcp_catalog]
//! Called-by: [gateway::tests::freshness_envelope, gateway::tests::read_decoupling]
//! Invariants: [one isolated fixture tenant per test; embedding is synthetic; Qdrant collections are disposable]
//! Spec: Baseline §23.1; §52.3; ADR-0053; ADR-0111

use humaux_gateway::limiter::RatePolicy;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use humaux_adapters::{
    postgres::RuntimeDbPool,
    qdrant::{
        Distance, ShardingMethod, create_collection_body, subject_index_body, tenant_index_body,
    },
};
use humaux_application::retrieval_embedding_port::{
    RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
};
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
    CallerId, CellId, DEFAULT_MAX_RESPONSE_BYTES, HttpIntraCellTransport, IntraCellHttpTransport,
    IntraCellMethod, IntraCellRequest, IntraCellResource, IntraCellResourceRegistry, ResourceEntry,
    authorize_cell_access,
};
use humaux_protocol::{
    edge::{TrustedProxyConfig, compute_api_key_hash},
    mcp::{McpAdapter, McpHttpConfig, ToolName},
    mcp_catalog::CanonicalCatalog,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

use super::operation_receipt_fixture::{
    Handle, SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes,
};

const HOST: &str = "mcp.test";
const ORIGIN: &str = "https://mcp.test";
const DIMENSION: u32 = 4;
const QUERY: &str = "operation receipt scoped context";

// ----------------------------------------------------------------------------------------------
// One in-process gateway
// ----------------------------------------------------------------------------------------------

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

/// The embedding seam, counted: the B path must never call it.
pub(super) struct CountingPort {
    pub(super) calls: AtomicUsize,
}

#[async_trait::async_trait]
impl RetrievalEmbeddingPort for CountingPort {
    async fn embed_query(
        &self,
        _input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RetrievalEmbeddingOutcome::Embedded {
            vector: vec![0.5; DIMENSION as usize],
            provider_id: "read-decoupling-test".to_owned(),
            model_id: "counting-port".to_owned(),
            model_revision: "v1".to_owned(),
            dimension: DIMENSION,
        })
    }
}

fn qdrant_registry() -> IntraCellResourceRegistry {
    let cell = CellId(Uuid::now_v7());
    let caller = CallerId("gateway-read-decoupling".to_owned());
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

pub(super) struct Gateway {
    pub(super) port: Arc<CountingPort>,
    pub(super) transport: Arc<HttpIntraCellTransport>,
    pub(super) registry: IntraCellResourceRegistry,
    pub(super) app: GatewayMcpApplication,
}

pub(super) fn gateway(handle: &Handle) -> Gateway {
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
    let port = Arc::new(CountingPort {
        calls: AtomicUsize::new(0),
    });
    let semantic = SemanticRecallRuntime::new(
        port.clone(),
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
    .with_confirm_token_ttl(Duration::from_secs(300))
    .expect("positive confirm-token TTL")
    .with_undo_window(Duration::from_secs(86_400))
    .expect("positive undo window")
    .with_mood_half_life(Duration::from_secs(21_600))
    .expect("positive mood half-life")
    .with_enumeration(Duration::from_secs(900), 1000)
    .expect("positive enumeration policy")
    .with_semantic_recall(semantic);
    Gateway {
        port,
        transport,
        registry,
        app,
    }
}

pub(super) async fn start(
    application: GatewayMcpApplication,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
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

pub(super) async fn tool_call(
    address: SocketAddr,
    tool: &str,
    bearer: &str,
    arguments: Value,
) -> Value {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name": tool, "arguments": arguments, "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "read-decoupling", "version": "1"},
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
pub(super) fn ok_content(response: &Value, tool: ToolName) -> Value {
    let result = &response["result"];
    assert_ne!(result["isError"], true, "expected success: {response}");
    let value = result["structuredContent"].clone();
    CanonicalCatalog::load()
        .expect("catalog")
        .validate_output(tool, &value)
        .expect("response satisfies its advertised schema");
    value
}

// ----------------------------------------------------------------------------------------------
// Fixture pairs
// ----------------------------------------------------------------------------------------------

/// How a seeded workspace's `(knowledge, ingest)` family looks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    /// No checkpoint row: never provisioned.
    Uninitialized,
    /// Checkpoint row, no serving version (the onboarding PROVISIONING window / a LEGACY pair
    /// never activated).
    Unserved,
    /// Checkpoint row serving `v1` (a READY family).
    Serving,
}

pub(super) struct Pair {
    pub(super) workspace_id: Uuid,
    pub(super) bearer: String,
    pub(super) memory_id: Option<Uuid>,
}

/// A second workspace of the fixture tenant with its own credential, the family in `family`'s
/// state and, when `with_memory`, one WORKSPACE_SHARED memory with its mandatory binding.
pub(super) fn seed_pair(handle: &mut Handle, tag: &str, family: Family, with_memory: bool) -> Pair {
    let workspace_id = handle.seed_workspace();
    let own = std::mem::replace(&mut handle.workspace_id, workspace_id);
    let prefix = format!("{tag}{}", &Uuid::new_v4().simple().to_string()[..12]);
    let wire = format!("{prefix}.{}", tag.repeat(32));
    let credential = handle.seed_synthetic_service_credential(
        SyntheticCredentialScopes::RememberWriteAndContextRead,
        &prefix,
        &wire,
        &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
    );
    let memory_id = with_memory.then(|| handle.seed_workspace_visible_context_record().memory_id);
    if family != Family::Uninitialized {
        handle
            .admin
            .execute(
                "INSERT INTO projection.stream_checkpoints \
                   (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,serving) \
                 VALUES($1,'workspace',$2,'knowledge','ingest','v1',$3)",
                &[
                    &handle.tenant_id,
                    &workspace_id,
                    &(family == Family::Serving),
                ],
            )
            .expect("owner seeds the family checkpoint");
    }
    handle.workspace_id = own;
    Pair {
        workspace_id,
        bearer: credential.bearer,
        memory_id,
    }
}

pub(super) fn seed_placement(handle: &mut Handle, collection: &str) {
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

pub(super) fn get_args(pair: &Pair, memory_id: Uuid) -> Value {
    json!({"action":"get","memory_id":memory_id,"workspace_id":pair.workspace_id})
}

pub(super) fn enumerate_args(pair: &Pair) -> Value {
    json!({"action":"enumerate","workspace_id":pair.workspace_id,"limit":100})
}

pub(super) fn recall_args(pair: &Pair) -> Value {
    json!({"action":"search","query":QUERY,"workspace_id":pair.workspace_id,"mode":"semantic"})
}

pub(super) fn context_args(pair: &Pair) -> Value {
    json!({"action":"assemble","workspace_id":pair.workspace_id})
}

/// Deletes this test's own collection on drop (also on a failed assertion), over a plain
/// loopback HTTP/1.0 request so it needs no runtime.
pub(super) struct CollectionCleanup(pub(super) String);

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
pub(super) async fn qdrant_collection(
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
