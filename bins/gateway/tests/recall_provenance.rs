//! `gateway::tests::recall_provenance` — D11 Recall through real MCP credentials and PostgreSQL text originals.
//! Depends-on: crates=[async-trait, axum, hex, humaux-adapters, humaux-application, humaux-contracts, humaux-domain,
//!   humaux-infra-cell, humaux-projection, humaux-protocol, humaux-testkit, postgres, serde_json, sha2, tokio, uuid];
//!   services=[HTTP(gateway), PostgreSQL(owner) r=[control.audit_events, control.entitlement_snapshots, control.memory_get_lease_slots, control.quota_leases, control.quota_windows,
//!   control.tenants, control.usage_reservations, ops.usage_journal, ops.commit_seq_seq, ops.jobs, private.document_nodes, private.upload_sessions, private.evidence_edges, private.evidence_objects, private.memory_evidence, private.observations, private.processing_runs]
//!   w=[control.api_keys, control.private_reasoning_domains, ops.outbox, private.artifacts, private.document_extractions,
//!   private.document_nodes, private.document_receipts, private.document_versions, private.evidence_edges, private.evidence_objects, private.events,
//!   private.memory_evidence, private.memory_records, private.observations, private.processing_runs, private.subjects, private.upload_sessions, projection.stream_checkpoints, projection.stream_log, projection.tenant_placements], PostgreSQL(role_gateway),
//!   PostgreSQL(role_maintenance)]; env=[]; modules=[adapters::forget_repo, adapters::postgres, adapters::retrieve,
//!   adapters::tests::support::operation_receipt_fixture, application::retrieval_embedding_port, contracts::retrieval_config,
//!   domain::context, domain::dataclass, domain::error, domain::identity, domain::ids, gateway::admission, gateway::bootstrap, gateway::context,
//!   gateway::guard, gateway::limiter, gateway::mcp_application, gateway::recall, gateway::remember, gateway::tests::support::commit_ack_proxy, humaux-testkit,
//!   infra-cell::permit, infra-cell::resource, infra-cell::transport, projection::stream, protocol::edge, protocol::mcp,
//!   protocol::mcp_catalog]
//! Called-by: [cargo-test]
//! Invariants: [strict Recall runs over real gateway and maintenance roles with no serving version;
//!   each original is identified by its own write receipt and re-read under the caller's current authorization]
//! Spec: ADR-0134; ADR-0092 D-A; CORE D11; Baseline §8.3.1; ADR-0115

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
use sha2::{Digest, Sha256};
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

#[allow(
    dead_code,
    reason = "shared proxy variants are exercised by mcp_gateway tests"
)]
#[path = "support/commit_ack_proxy.rs"]
mod commit_ack_proxy;
use commit_ack_proxy::{CommitAckFault, start_commit_ack_proxy};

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
    gateway_with_upload_root(handle, None)
}

fn gateway_with_upload_root(
    handle: &Handle,
    root: Option<std::path::PathBuf>,
) -> GatewayMcpApplication {
    gateway_with_upload_root_and_runtime(handle, root, None)
}

fn gateway_with_upload_root_and_runtime(
    handle: &Handle,
    root: Option<std::path::PathBuf>,
    runtime_override: Option<RuntimeDbPool>,
) -> GatewayMcpApplication {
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
    let runtime = runtime_override.unwrap_or_else(|| {
        handle
            .rt
            .block_on(handle.fresh_runtime())
            .expect("fresh Gateway runtime")
    });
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
    let mut application = GatewayMcpApplication::new(
        CanonicalCatalog::load().expect("closed canonical MCP catalog"),
        guard(Arc::clone(&runtime)),
        Arc::clone(&runtime),
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
    .with_semantic_recall(semantic);
    humaux_gateway::bootstrap::configure_artifact_upload(&mut application, root)
        .expect("configure the fixture upload volume");
    application
}

async fn start(application: GatewayMcpApplication) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let catalog = CanonicalCatalog::load()
        .expect("catalog")
        .trusted_catalog()
        .expect("trusted catalog");
    let max_body = 128 * 1024;
    let mut config = McpHttpConfig::new(vec![HOST.into()], vec![ORIGIN.into()], max_body)
        .expect("explicit listener configuration");
    let upload = application.artifact_upload_router();
    if let Some(router) = upload.clone() {
        config = config.with_artifact_upload(router, 64 * 1024);
    }
    let adapter = McpAdapter::new(Arc::new(application), catalog, config);
    let mut router = adapter.router();
    if upload.is_some() {
        use humaux_gateway::admission::{Admission, AdmissionSettings, wrap};
        let admission = Admission::new(AdmissionSettings {
            concurrency: 4,
            queue_depth: 4,
            max_wait: Duration::from_secs(1),
            per_key_limit: 2,
            body_read_timeout: Duration::from_secs(2),
            max_request_body_bytes: max_body,
        });
        router = wrap(router, axum::Router::new(), Arc::new(admission));
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let address = listener.local_addr().expect("loopback address");
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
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

fn provision_artifact(
    handle: &mut Handle,
) -> operation_receipt_fixture::SyntheticServiceCredential {
    let prefix = format!("doc{}", &Uuid::new_v4().simple().to_string()[..12]);
    let wire = format!("{prefix}.{}", "d".repeat(32));
    let credential = handle.seed_synthetic_service_credential(
        SyntheticCredentialScopes::ContextRead,
        &prefix,
        &wire,
        &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
    );
    assert_eq!(
        handle
            .admin
            .execute(
                "UPDATE control.api_keys SET scopes=ARRAY['artifact:manage'] WHERE api_key_id=$1",
                &[&credential.api_key_id],
            )
            .unwrap(),
        1
    );
    credential
}

struct UploadVolume(std::path::PathBuf);

impl UploadVolume {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("humaux-upload-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).expect("empty disposable upload volume");
        Self(path)
    }

    fn gateway(&self, owner: &Handle) -> GatewayMcpApplication {
        gateway_with_upload_root(owner, Some(self.0.clone()))
    }
}

impl Drop for UploadVolume {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn create_upload(
    address: SocketAddr,
    bearer: &str,
    filename: &str,
    content_type: &str,
    size: usize,
    shared: bool,
    review: bool,
) -> Value {
    let response = tool_call(
        address,
        "artifact",
        bearer,
        json!({
            "action": "create_upload", "filename": filename, "content_type": content_type,
            "size_bytes": size, "review_window": review,
            "visibility_class": if shared { "WORKSPACE_SHARED" } else { "USER_PRIVATE" },
        }),
    )
    .await;
    let value = ok_content(&response, ToolName::Artifact);
    assert_eq!(value["state"], "PENDING", "{response}");
    value
}

async fn upload_request(
    address: SocketAddr,
    bearer: &str,
    method: &str,
    path: &str,
    mime: &str,
    bytes: &[u8],
) -> (u16, Vec<u8>) {
    // dep: HTTP(gateway) — binary requests use the same bound loopback adapter as MCP.
    let mut stream = TcpStream::connect(address)
        .await
        .expect("connect upload gateway");
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         Authorization: {bearer}\r\nContent-Type: {mime}\r\nConnection: close\r\n\
         Transfer-Encoding: chunked\r\n\r\n"
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    for frame in bytes.chunks(8192) {
        stream
            .write_all(format!("{:x}\r\n", frame.len()).as_bytes())
            .await
            .unwrap();
        stream.write_all(frame).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    let delimiter = reply
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("HTTP response");
    let head = std::str::from_utf8(&reply[..delimiter]).expect("HTTP headers");
    let status = head
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .unwrap();
    (status, reply[delimiter + 4..].to_vec())
}

async fn put_upload(
    address: SocketAddr,
    bearer: &str,
    session: &Value,
    index: usize,
    chunk: &[u8],
) -> u16 {
    let path = format!("{}chunks/{index}", session["upload_path"].as_str().unwrap());
    upload_request(
        address,
        bearer,
        "PUT",
        &path,
        "application/octet-stream",
        chunk,
    )
    .await
    .0
}

async fn commit_upload(
    address: SocketAddr,
    bearer: &str,
    session: &Value,
    digest: &[u8],
) -> (u16, Value) {
    let path = format!("{}commit", session["upload_path"].as_str().unwrap());
    let value = json!({"sha256": hex::encode(digest)}).to_string();
    let (status, bytes) = upload_request(
        address,
        bearer,
        "POST",
        &path,
        "application/json",
        value.as_bytes(),
    )
    .await;
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| panic!("{status}: {error}: {bytes:?}")),
    )
}

fn upload_row(owner: &mut Handle, session: &Value) -> postgres::Row {
    let id = Uuid::parse_str(session["session_id"].as_str().unwrap()).unwrap();
    // dep: PostgreSQL(owner) — read authoritative state and absence of downstream writes.
    owner
        .admin
        .query_one(
            "SELECT state, content_sha256, media_kind, visibility_class,
             extract(epoch FROM deadline_at - received_at)::int,
             NOT EXISTS (SELECT 1 FROM ops.jobs WHERE tenant_id=$1),
             NOT EXISTS (SELECT 1 FROM private.evidence_objects WHERE tenant_id=$1),
             NOT EXISTS (SELECT 1 FROM private.document_nodes WHERE tenant_id=$1)
         FROM private.upload_sessions WHERE tenant_id=$1 AND owner_user_id=$2 AND session_id=$3",
            &[&owner.tenant_id, &owner.user_id, &id],
        )
        .expect("persisted owner upload row")
}

fn remove_upload_fixtures(owner: &mut Handle) {
    // dep: PostgreSQL(owner) — disposable rows must precede the fixture's membership teardown.
    owner
        .admin
        .execute(
            "DELETE FROM private.upload_sessions WHERE tenant_id=$1",
            &[&owner.tenant_id],
        )
        .expect("remove isolated upload fixtures");
}

#[test]
fn m17_upload_create_keeps_bytes_in_quarantine() {
    run_db_fixture::<Fixture, _>(
        "m17_upload_create_keeps_bytes_in_quarantine",
        |mut owner| {
            owner.seed_current_entitlement_and_window(100);
            let bearer = provision_artifact(&mut owner).bearer;
            let volume = UploadVolume::new();
            let app = volume.gateway(&owner);
            let response = owner.rt.block_on(async {
                let (address, server) = start(app).await;
                let response = tool_call(
                    address,
                    "artifact",
                    &bearer,
                    json!({
                        "action": "create_upload", "filename": "fixture.txt",
                        "content_type": "text/plain", "size_bytes": 15,
                    }),
                )
                .await;
                server.abort();
                response
            });
            let value = ok_content(&response, ToolName::Artifact);
            let session = value["session_id"]
                .as_str()
                .unwrap_or_else(|| panic!("upload session missing: {response}"));
            let session = Uuid::parse_str(session).expect("server upload session id");
            assert_eq!(value["state"], "PENDING");
            assert!(value["deadline_at"].is_string(), "{value}");
            // dep: PostgreSQL(owner) — read back quarantine before any chunk arrives.
            let row = owner.admin.query_one(
            "SELECT state = 'PENDING' AND media_kind IS NULL AND content_sha256 IS NULL
                 AND visibility_class = 'USER_PRIVATE'
                 AND deadline_at = received_at + interval '24 hours',
                 NOT EXISTS (SELECT 1 FROM ops.jobs WHERE tenant_id=$1),
                 NOT EXISTS (SELECT 1 FROM private.evidence_objects WHERE tenant_id=$1),
                 NOT EXISTS (SELECT 1 FROM private.document_nodes WHERE tenant_id=$1)
             FROM private.upload_sessions WHERE tenant_id=$1 AND owner_user_id=$2 AND session_id=$3",
            &[&owner.tenant_id, &owner.user_id, &session],
        ).expect("persisted upload belongs to the credential owner");
            assert!(row.get::<_, bool>(0));
            assert!(row.get::<_, bool>(1));
            assert!(row.get::<_, bool>(2));
            assert!(row.get::<_, bool>(3));
            owner
                .admin
                .execute(
                    "DELETE FROM private.upload_sessions WHERE tenant_id=$1 AND session_id=$2",
                    &[&owner.tenant_id, &session],
                )
                .expect("remove disposable upload row before fixture membership cleanup");
        },
    );
}

#[test]
fn m17_upload_resumes_chunks_and_commits_server_digest() {
    run_db_fixture::<Fixture, _>(
        "m17_upload_resumes_chunks_and_commits_server_digest",
        |mut owner| {
            owner.seed_current_entitlement_and_window(100);
            let credential = provision_artifact(&mut owner);
            let volume = UploadVolume::new();
            let app = volume.gateway(&owner);
            let mut original = vec![b'a'; 65535];
            original.extend_from_slice("📎\n".as_bytes());
            let expected = Sha256::digest(&original).to_vec();
            let runtime = owner.rt.handle().clone();
            let session = runtime.block_on(async {
                let (address, server) = start(app).await;
                let bearer = &credential.bearer;
                let session = create_upload(
                    address,
                    bearer,
                    "fixture.txt",
                    "text/plain",
                    original.len(),
                    false,
                    true,
                )
                .await;
                let cut = session["chunk_size_bytes"].as_u64().unwrap() as usize;
                assert_eq!(cut, 65536);
                assert_eq!(
                    put_upload(address, bearer, &session, 1, &original[cut..]).await,
                    204
                );
                assert_eq!(
                    commit_upload(address, bearer, &session, &expected).await.0,
                    409
                );
                assert_eq!(
                    put_upload(address, bearer, &session, 1, &original[cut..]).await,
                    204
                );
                assert_eq!(put_upload(address, bearer, &session, 1, b"nope").await, 409);
                assert_eq!(put_upload(address, bearer, &session, 2, b"x").await, 400);
                assert_eq!(
                    put_upload(address, bearer, &session, 0, &vec![b'x'; cut + 1]).await,
                    413
                );
                assert_eq!(
                    put_upload(address, bearer, &session, 0, &original[..cut]).await,
                    204
                );
                let (status, accepted) = commit_upload(address, bearer, &session, &expected).await;
                assert_eq!(status, 200, "{accepted}");
                assert_eq!(accepted["state"], "ACCEPTED");
                assert_eq!(accepted["deadline_at"], session["deadline_at"]);
                assert!(accepted.get("sha256").is_none(), "{accepted}");
                assert_eq!(
                    commit_upload(address, bearer, &session, &expected).await,
                    (200, accepted)
                );
                assert_eq!(
                    put_upload(address, bearer, &session, 0, &original[..cut]).await,
                    409
                );
                let reply = get_artifact(
                    address,
                    bearer,
                    Uuid::parse_str(session["session_id"].as_str().unwrap()).unwrap(),
                )
                .await;
                assert_refusal(&reply, &["NOT_FOUND"]);
                let hash_lookup = tool_call(
                    address,
                    "artifact",
                    bearer,
                    json!({
                        "action": "get",
                        "artifact_id": session["session_id"],
                        "sha256": hex::encode(&expected),
                    }),
                )
                .await;
                assert_refusal(&hash_lookup, &["INVALID_INPUT"]);
                server.abort();
                session
            });
            assert_uploaded_text(&mut owner, &volume, &session, &original, &expected);
            remove_upload_fixtures(&mut owner);
        },
    );
}

fn assert_uploaded_text(
    owner: &mut Handle,
    volume: &UploadVolume,
    session: &Value,
    original: &[u8],
    expected: &[u8],
) {
    let row = upload_row(owner, session);
    assert_eq!(row.get::<_, String>(0), "ACCEPTED");
    assert_eq!(row.get::<_, Vec<u8>>(1), expected);
    assert_eq!(row.get::<_, String>(2), "TEXT");
    assert_eq!(row.get::<_, i32>(4), 72 * 60 * 60);
    let root = volume
        .0
        .join("tmp")
        .join(owner.tenant_id.to_string())
        .join(session["session_id"].as_str().unwrap())
        .join("chunks");
    let uploaded = [
        std::fs::read(root.join("0")).unwrap(),
        std::fs::read(root.join("1")).unwrap(),
    ]
    .concat();
    assert_eq!(uploaded, original);
}

#[test]
fn m17_upload_rejects_hash_type_pixels_and_shared_images_before_processing() {
    run_db_fixture::<Fixture, _>(
        "m17_upload_rejects_hash_type_pixels_and_shared_images_before_processing",
        |mut owner| {
            owner.seed_current_entitlement_and_window(100);
            let credential = provision_artifact(&mut owner);
            let volume = UploadVolume::new();
            let app = volume.gateway(&owner);
            let tiny_png = hex::decode("89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c020000000b4944415478da6364f80f00010501012718e3660000000049454e44ae426082").unwrap();
            let mut oversize = tiny_png.clone();
            oversize[16..20].copy_from_slice(&50_000_u32.to_be_bytes());
            oversize[20..24].copy_from_slice(&50_000_u32.to_be_bytes());
            let mut trailing = tiny_png.clone();
            trailing.extend_from_slice(b"fixture after end marker");
            let sessions = owner.rt.block_on(async {
                let (address, server) = start(app).await;
                let bearer = &credential.bearer;
                let mut sessions = Vec::new();
                for (name, mime, binary, shared, good_hash) in [
                    (
                        "hash.txt",
                        "text/plain",
                        b"plain fixture".as_slice(),
                        false,
                        false,
                    ),
                    (
                        "spoof.png",
                        "image/png",
                        b"%PDF-1.7\nsynthetic type mismatch",
                        false,
                        true,
                    ),
                    ("size.png", "image/png", oversize.as_slice(), false, true),
                    (
                        "trailing.png",
                        "image/png",
                        trailing.as_slice(),
                        false,
                        true,
                    ),
                    ("sharing.png", "image/png", tiny_png.as_slice(), true, true),
                    (
                        "private-image.png",
                        "image/png",
                        tiny_png.as_slice(),
                        false,
                        true,
                    ),
                ] {
                    let session =
                        create_upload(address, bearer, name, mime, binary.len(), shared, false)
                            .await;
                    assert_eq!(
                        put_upload(address, bearer, &session, 0, binary).await,
                        204,
                        "{name}"
                    );
                    let digest = if good_hash {
                        Sha256::digest(binary).into()
                    } else {
                        [0; 32]
                    };
                    let response = commit_upload(address, bearer, &session, &digest).await;
                    if name == "private-image.png" {
                        assert_eq!(response.0, 200, "{name}: {response:?}");
                    } else {
                        assert_eq!(response, (400, json!({"code": "INVALID_INPUT"})), "{name}");
                    }
                    sessions.push((name, session));
                }
                server.abort();
                sessions
            });
            for (name, session) in sessions {
                let row = upload_row(&mut owner, &session);
                if name == "private-image.png" {
                    assert_eq!(row.get::<_, String>(0), "ACCEPTED");
                    assert_eq!(row.get::<_, String>(2), "IMAGE");
                    assert_eq!(row.get::<_, String>(3), "USER_PRIVATE");
                } else {
                    assert_eq!(row.get::<_, String>(0), "REJECTED", "{name}");
                    assert_eq!(row.get::<_, Option<Vec<u8>>>(1), None, "{name}");
                }
                assert_eq!(row.get::<_, i32>(4), 24 * 60 * 60, "{name}");
                for column in 5..=7 {
                    assert!(row.get::<_, bool>(column), "{name} column {column}");
                }
            }
            remove_upload_fixtures(&mut owner);
        },
    );
}

#[test]
fn m17_upload_refuses_cross_tenant_revoked_and_expired_transfers() {
    run_db_fixture::<Fixture, _>(
        "m17_upload_refuses_cross_tenant_revoked_and_expired_transfers",
        |mut owner| {
            let mut foreign = Fixture::isolate().expect("independent isolated tenant");
            owner.seed_current_entitlement_and_window(100);
            foreign.seed_current_entitlement_and_window(100);
            let credential = provision_artifact(&mut owner);
            let foreign_credential = provision_artifact(&mut foreign);
            let expired_session: Uuid = owner
                .admin
                .query_one(
                    "INSERT INTO private.upload_sessions
                (tenant_id, owner_user_id, received_at, deadline_at, nonce, visibility_class)
             VALUES ($1,$2,statement_timestamp()-interval '25 hours',
                 statement_timestamp()-interval '1 hour',gen_random_uuid(),'USER_PRIVATE')
             RETURNING session_id",
                    &[&owner.tenant_id, &owner.user_id],
                )
                .unwrap()
                .get(0);
            let volume = UploadVolume::new();
            let app = volume.gateway(&owner);
            let runtime = owner.rt.handle().clone();
            let session = runtime.block_on(async {
            let (address, server) = start(app).await;
            let bearer = &credential.bearer;
            let bytes = b"synthetic expiry and tenant fixture";
            let digest = Sha256::digest(bytes);
            let session = create_upload(address, bearer, "fixture.txt", "text/plain", bytes.len(), false, false).await;
            let mut expired = session.clone();
            expired["upload_path"] = json!(format!("/artifacts/uploads/{}/{expired_session}/", owner.workspace_id));
            assert_eq!(put_upload(address, bearer, &expired, 0, bytes).await, 404);
            assert_eq!(commit_upload(address, bearer, &expired, &digest).await.0, 404);
            let mut cross_tenant = session.clone();
            cross_tenant["upload_path"] = json!(format!(
                "/artifacts/uploads/{}/{}/", foreign.workspace_id, session["session_id"].as_str().unwrap()
            ));
            assert_eq!(put_upload(address, &foreign_credential.bearer, &cross_tenant, 0, bytes).await, 404);
            assert_eq!(commit_upload(address, &foreign_credential.bearer, &cross_tenant, &digest).await.0, 404);
            assert_eq!(put_upload(address, bearer, &session, 0, bytes).await, 204);
            tokio::task::block_in_place(|| {
                owner.admin.execute(
                    "UPDATE control.api_keys SET status='REVOKED',revoked_at=clock_timestamp() WHERE api_key_id=$1",
                    &[&credential.api_key_id],
                ).unwrap();
            });
            let rejected = commit_upload(address, bearer, &session, &digest).await;
            assert!(matches!(rejected.0, 401 | 403), "{rejected:?}");
            server.abort();
            session
        });
            let row = upload_row(&mut owner, &session);
            assert_eq!(row.get::<_, String>(0), "PENDING");
            assert_eq!(row.get::<_, Option<Vec<u8>>>(1), None);
            assert_eq!(row.get::<_, i32>(4), 86400);
            remove_upload_fixtures(&mut owner);
        },
    );
}

#[test]
fn m17_artifact_get_missing_receipt_is_not_found() {
    run_db_fixture::<Fixture, _>(
        "m17_artifact_get_missing_receipt_is_not_found",
        |mut owner| {
            owner.seed_current_entitlement_and_window(100);
            let bearer = provision_artifact(&mut owner).bearer;
            let app = gateway(&owner);
            owner.rt.block_on(async {
                let (address, server) = start(app).await;
                let response = get_artifact(address, &bearer, Uuid::new_v4()).await;
                assert_refusal(&response, &["NOT_FOUND"]);
                server.abort();
            });
        },
    );
}

async fn get_artifact(address: SocketAddr, bearer: &str, id: Uuid) -> Value {
    tool_call(
        address,
        "artifact",
        bearer,
        json!({"action": "get", "artifact_id": id}),
    )
    .await
}

struct DocumentVersionFixture {
    artifact: Uuid,
    version: Uuid,
    extraction: Uuid,
}

fn seed_document_subject(owner: &mut Handle) -> Uuid {
    owner
        .admin
        .query_one(
            "INSERT INTO private.subjects (tenant_id, kind, display_name)
         VALUES ($1, 'DOCUMENT', 'DOCUMENT') RETURNING subject_id",
            &[&owner.tenant_id],
        )
        .unwrap()
        .get(0)
}

fn seed_document_version(
    owner: &mut Handle,
    document: Uuid,
    stream_seq: i64,
    blocks: &[&str],
) -> DocumentVersionFixture {
    let hash = Sha256::digest(blocks.concat().as_bytes()).to_vec();
    let mut txn = owner.admin.transaction().unwrap();
    let artifact: Uuid = txn
        .query_one(
            "INSERT INTO private.evidence_objects
            (tenant_id, evidence_kind, payload_sha256, data_class, origin_class,
             visibility_class, visibility_workspace_id, reasoning_domain_id)
         VALUES ($1, 'ARTIFACT', $2, 'PRIVATE', 'UploadedArtifact', 'WORKSPACE_SHARED', $3, $4)
         RETURNING evidence_id",
            &[
                &owner.tenant_id,
                &hash,
                &owner.workspace_id,
                &owner.reasoning_domain_id,
            ],
        )
        .unwrap()
        .get(0);
    txn.execute(
        "INSERT INTO private.artifacts (artifact_id, artifact_kind) VALUES ($1, 'TEXT')",
        &[&artifact],
    )
    .unwrap();
    let version: Uuid = txn.query_one(
        "INSERT INTO private.document_versions (tenant_id, document_id, receipt_evidence_id, title)
         VALUES ($1, $2, $3, 'contract fixture') RETURNING version_id",
        &[&owner.tenant_id, &document, &artifact],
    ).unwrap().get(0);
    txn.execute(
        "INSERT INTO private.document_receipts
            (tenant_id, evidence_id, ingest_channel, received_payload_kind,
             original_bytes_verified, coverage, attribution_mode)
         VALUES ($1, $2, 'UPLOAD_API', 'ORIGINAL_BYTES', true, 'FULL', 'WHOLE')",
        &[&owner.tenant_id, &artifact],
    )
    .unwrap();
    let extraction: Uuid = txn.query_one(
        "WITH run AS (
           INSERT INTO private.processing_runs
             (tenant_id, evidence_id, processor_kind, processor_version, model_provider, model_id,
              model_revision, prompt_version, prompt_hash, parser_version, evidence_payload_sha256,
              source_hash, context_snapshot_seq)
           VALUES ($1,$2,'parse','1','synthetic','fixture','1','1','fixture','1',ARRAY[$3::bytea],sha256($3),0)
           RETURNING processing_run_id
         ), observation AS (
           INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
           SELECT $1,$2,processing_run_id,'parse','fixture','{}' FROM run
           RETURNING observation_id
         )
         INSERT INTO private.document_extractions
           (tenant_id, receipt_evidence_id, observation_id, processor, processor_version, config_sha256)
         SELECT $1,$2,observation_id,'parse','1',sha256(''::bytea) FROM observation
         RETURNING extraction_id",
        &[&owner.tenant_id, &artifact, &hash],
    ).unwrap().get(0);
    for (ordinal, body) in blocks.iter().enumerate().rev() {
        txn.execute(
            "INSERT INTO private.document_nodes (tenant_id, extraction_id, ordinal, body)
             VALUES ($1,$2,$3,$4)",
            &[
                &owner.tenant_id,
                &extraction,
                &i32::try_from(ordinal).unwrap(),
                body,
            ],
        )
        .unwrap();
    }
    txn.execute(
        "WITH ticket AS (
           INSERT INTO projection.stream_log
             (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq)
           VALUES ($1,'workspace',$2,'knowledge','ingest','v1',$3,nextval('ops.commit_seq_seq'))
           RETURNING commit_seq
         )
         INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id)
         SELECT $1,commit_seq,$3,'EVIDENCE_ACCEPTED',$4 FROM ticket",
        &[&owner.tenant_id, &owner.workspace_id, &stream_seq, &artifact],
    ).unwrap();
    txn.commit().unwrap();
    DocumentVersionFixture {
        artifact,
        version,
        extraction,
    }
}

fn assert_document_read(
    response: &Value,
    document: Uuid,
    version: &DocumentVersionFixture,
    text: &str,
) {
    let value = ok_content(response, ToolName::Artifact);
    assert_eq!(
        value,
        json!({
            "document_id": document,
            "version_id": version.version,
            "artifact_id": version.artifact,
            "extraction_id": version.extraction,
            "text": text,
            "payload_sha256": hex::encode(Sha256::digest(text.as_bytes())),
            "original_retained": false,
        })
    );
}

fn change_document_fixture_block(owner: &mut Handle, extraction: Uuid, body: &str) {
    assert_eq!(
        owner
            .admin
            .execute(
                "UPDATE private.document_nodes SET body=$3
             WHERE tenant_id=$1 AND extraction_id=$2 AND ordinal=1",
                &[&owner.tenant_id, &extraction, &body],
            )
            .unwrap(),
        1
    );
}

#[test]
fn read_quota_local_artifact_get_charges_its_own_lease_once() {
    assert_artifact_read_with_commit_fault(None);
}

#[test]
fn artifact_get_recovers_one_leased_charge_after_lost_commit_ack() {
    for fault in [CommitAckFault::ReadHold, CommitAckFault::ReadSettlement] {
        assert_artifact_read_with_commit_fault(Some(fault));
    }
}

fn assert_artifact_read_with_commit_fault(fault: Option<CommitAckFault>) {
    run_db_fixture::<Fixture, _>("artifact_get_commit_ack", |owner| {
        let mut fixture = ProvenanceFixture(owner);
        let handle = &mut fixture.0;
        handle.seed_current_entitlement_and_window(1);
        let credential = provision_artifact(handle);
        let document = seed_document_subject(handle);
        let version = seed_document_version(handle, document, 1, &["leased document"]);
        let tenant = handle.tenant_id;
        let actor = credential.api_key_id;
        let plan = operation_receipt_fixture::seed_receipt_lease_plan(handle, 1);
        let window = handle.admin.query_one(
                "SELECT w.window_start::text, t.routing_revoke_epoch
                   FROM control.quota_windows w JOIN control.tenants t USING (tenant_id)
                   JOIN control.entitlement_snapshots s USING (tenant_id)
                  WHERE w.tenant_id=$1 AND s.bmo_plan_version_id=$2
                    AND w.entitlement_key='mcp.billable_operations.per_period'
                    AND w.window_start=(s.effective->w.entitlement_key->>'period_start')::timestamptz
                    AND w.window_end=(s.effective->w.entitlement_key->>'period_end')::timestamptz
                    AND w.window_start <= clock_timestamp() AND w.window_end > clock_timestamp()
                    AND (w.hard_limit,w.reserved,w.consumed)=(1,0,0)",
                &[&tenant, &plan],
            ).expect("projected plan with one unused slot");
        let start_at: String = window.get(0);
        let epoch: i64 = window.get(1);
        let runtime = handle.rt.handle().clone();
        let proxy = fault.map(|fault| {
            runtime
                .block_on(start_commit_ack_proxy(fault))
                .expect("isolated commit proxy")
        });
        let runtime_override = proxy.as_ref().map(|proxy| {
            runtime
                .block_on(handle.runtime_via_loopback_proxy(proxy.port()))
                .expect("checked artifact runtime through the loopback proxy")
        });
        let app = gateway_with_upload_root_and_runtime(handle, None, runtime_override);
        let response = runtime.block_on(async {
            let (address, server) = start(app).await;
            let value = get_artifact(address, &credential.bearer, version.artifact).await;
            server.abort();
            value
        });
        if let Some(proxy) = proxy {
            let observations = runtime
                .block_on(proxy.shutdown())
                .expect("join commit proxy");
            assert_eq!(
                observations,
                (true, true, true, false),
                "{fault:?}: observed the intended statement, dropped its response and saw a status read"
            );
        }
        assert_document_read(&response, document, &version, "leased document");

        assert_artifact_read_charge(handle, actor, plan, epoch, &start_at);
    });
}

fn assert_artifact_read_charge(
    handle: &mut Handle,
    actor: Uuid,
    plan: Uuid,
    epoch: i64,
    start_at: &str,
) {
    let operation = "artifact.get";
    let tenant = handle.tenant_id;
    let audit = handle
        .admin
        .query_one(
            "SELECT request_id::uuid, array_agg(audit_event_id ORDER BY audit_seq),
                        count(*) FILTER (WHERE action IN ('MCP_QUOTA_RESERVED','MCP_QUOTA_CONSUMED')
                                           AND metadata->>'plan'=$4),
                        bool_and(actor_id=$3 AND actor_type='SERVICE_CREDENTIAL' AND result='OK')
                        AND array_agg(action ORDER BY audit_seq)=
                            ARRAY['MCP_QUOTA_RESERVED','MCP_QUOTA_CONSUMED','MCP_REQUEST_FINISHED']
                   FROM control.audit_events
                  WHERE tenant_id=$1 AND resource_type='MCP_OPERATION' AND resource_id=$2
                  GROUP BY request_id",
            &[&tenant, &operation, &actor.to_string(), &plan.to_string()],
        )
        .expect("one successful read with matching credential and ordered audits");
    let request: Uuid = audit.get(0);
    assert!(
        !request.is_nil() && audit.get::<_, bool>(3),
        "{operation} identity and audit order"
    );

    let ids: Vec<Uuid> = audit.get(1);
    assert_eq!(ids.len(), 3);
    let counts = handle.admin.query_one(
                "SELECT count(*),
                        count(*) FILTER (WHERE j.operation_id=$2 AND j.operation=$3 AND j.principal_id=$4
                          AND j.authorization_epoch=$5 AND j.charge_class='ORDINARY'
                          AND j.window_start::text=$6 AND l.plan_version_id=$7 AND l.kind='PERIOD'
                          AND l.entitlement_key='mcp.billable_operations.per_period'
                          AND l.granted_slots=1 AND j.slot=0
                          AND (h.operation,h.principal_id,h.authorization_epoch,h.request_fingerprint)
                              =(j.operation,j.principal_id,j.authorization_epoch,j.request_fingerprint)
                          AND (h.lease_id,h.window_start,h.slot,h.journal_event_id)
                              =(j.lease_id,j.window_start,j.slot,j.event_id)
                          AND (h.plan_version_id,h.gateway_boot_id,h.fence_generation)
                              =(l.plan_version_id,l.gateway_boot_id,l.fence_generation)
                          AND h.reserved_audit_id=$8 AND h.terminal_audit_id=$9),
                        (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1)
                   FROM ops.usage_journal j LEFT JOIN control.quota_leases l
                     USING (tenant_id,lease_id,window_start)
                   LEFT JOIN control.memory_get_lease_slots h
                     ON h.tenant_id=j.tenant_id AND h.request_id=j.operation_id
                    AND h.state='CONSUMED'
                  WHERE j.tenant_id=$1",
                &[&tenant, &request, &operation, &actor, &epoch, &start_at, &plan,
                    &ids[0], &ids[1]],
            ).expect("local read journal and legacy reservations");
    let actual: (i64, i64, i64) = (counts.get(0), counts.get(1), counts.get(2));
    assert_eq!(
        actual,
        (1, 1, 0),
        "{operation} {request}: total journal, matching lease charge, legacy reservations"
    );
    assert_eq!(audit.get::<_, i64>(2), 2, "both quota audits bind the plan");
    let final_window = handle.admin.query_one(
                "SELECT reserved,consumed FROM control.quota_windows WHERE tenant_id=$1
                  AND entitlement_key='mcp.billable_operations.per_period' AND window_start::text=$2",
                &[&tenant, &start_at],
            ).expect("original artifact read window");
    assert_eq!(
        (final_window.get::<_, i64>(0), final_window.get::<_, i64>(1)),
        (1, 0)
    );
}

#[test]
fn m17_artifact_get_reads_fixed_versions_with_live_authorization() {
    run_db_fixture::<Fixture, _>(
        "m17_artifact_get_reads_fixed_versions_with_live_authorization",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let mut other = ProvenanceFixture(Fixture::isolate().expect("independent tenant"));
            let other = &mut other.0;
            owner.seed_current_entitlement_and_window(100);
            other.seed_current_entitlement_and_window(100);
            let credential = provision_artifact(owner);
            let other_credential = provision_artifact(other);
            let document = seed_document_subject(owner);
            let other_document = seed_document_subject(other);
            let first = seed_document_version(owner, document, 1, &["e\u{301}\r\n", "📎 first"]);
            let unrelated =
                seed_document_version(other, other_document, 1, &["foreign private material"]);
            let app = gateway(owner);
            let runtime = owner.rt.handle().clone();

            runtime.block_on(async {
                let (address, server) = start(app).await;
                let bearer = &credential.bearer;
                let other_bearer = &other_credential.bearer;
                let first_text = "e\u{301}\r\n📎 first";
                let value = get_artifact(address, bearer, first.artifact).await;
                assert_document_read(&value, document, &first, first_text);
                let second = tokio::task::block_in_place(|| {
                    seed_document_version(owner, document, 2, &["new version"])
                });
                let value = get_artifact(address, bearer, second.artifact).await;
                assert_document_read(&value, document, &second, "new version");
                assert_ne!(first.version, second.version);
                let value = get_artifact(address, bearer, first.artifact).await;
                assert_document_read(&value, document, &first, first_text);
                let value = get_artifact(address, other_bearer, unrelated.artifact).await;
                assert_document_read(
                    &value,
                    other_document,
                    &unrelated,
                    "foreign private material",
                );

                let absent = get_artifact(address, bearer, Uuid::new_v4()).await;
                assert_refusal(&absent, &["NOT_FOUND"]);
                let crossing_to_other = get_artifact(address, bearer, unrelated.artifact).await;
                let crossing_to_owner = get_artifact(address, other_bearer, first.artifact).await;
                assert_eq!(
                    crossing_to_other["result"], absent["result"],
                    "{crossing_to_other}"
                );
                assert_eq!(
                    crossing_to_owner["result"], absent["result"],
                    "{crossing_to_owner}"
                );

                tokio::task::block_in_place(|| {
                    change_document_fixture_block(owner, first.extraction, "corrupt fixture")
                });
                let mismatched = get_artifact(address, bearer, first.artifact).await;
                assert_refusal(&mismatched, &["CANNOT_ESTABLISH_COMPLETENESS"]);
                assert!(
                    !mismatched.to_string().contains("corrupt fixture"),
                    "{mismatched}"
                );
                tokio::task::block_in_place(|| {
                    change_document_fixture_block(owner, first.extraction, "📎 first")
                });
                let value = get_artifact(address, bearer, first.artifact).await;
                assert_document_read(&value, document, &first, first_text);

                let stream = StreamKey::new(
                    TenantId(owner.tenant_id),
                    "workspace",
                    owner.workspace_id,
                    "knowledge",
                    "ingest",
                    "v1",
                );
                assert!(
                    forget_repo::tombstone(&owner.maintenance, &stream, 1)
                        .await
                        .unwrap()
                );
                let erased = get_artifact(address, bearer, first.artifact).await;
                assert_eq!(erased["result"], absent["result"], "{erased}");
                let value = get_artifact(address, bearer, second.artifact).await;
                assert_document_read(&value, document, &second, "new version");

                tokio::task::block_in_place(|| owner.revoke_service_credential(&credential));
                let revoked = get_artifact(address, bearer, second.artifact).await;
                assert_refusal(&revoked, &["UNAUTHORIZED"]);
                assert!(!revoked.to_string().contains("new version"), "{revoked}");
                let value = get_artifact(address, other_bearer, unrelated.artifact).await;
                assert_document_read(
                    &value,
                    other_document,
                    &unrelated,
                    "foreign private material",
                );
                server.abort();
            });
        },
    );
}

async fn put(address: SocketAddr, bearer: &str, workspace: Uuid, text: &str) -> Value {
    let wire = tool_call(address, "remember", bearer, json!({
        "action":"put", "workspace_id":workspace, "content":text, "idempotency_key":Uuid::new_v4()
    })).await;
    ok_content(&wire, ToolName::Remember)
}

const DOCUMENT_CLAIM: &str = "D11 claim grounded in the first document version";
const OLD_DOCUMENT: &str = "D11 v1: e\u{301}\r\n📎 archived";
const NEW_DOCUMENT: &str = "D11 v2: current policy";

struct DocumentJourney {
    address: SocketAddr,
    bearer: String,
    artifact_bearer: String,
    workspace: Uuid,
    document: Uuid,
    source: Value,
    middle: Uuid,
    neighbor: Uuid,
    memory: Uuid,
    old: DocumentVersionFixture,
    new: DocumentVersionFixture,
    old_seq: i64,
}

impl DocumentJourney {
    async fn seed(owner: &mut Handle, address: SocketAddr, bearer: String) -> Self {
        let workspace = owner.workspace_id;
        let neighbor = put(address, &bearer, workspace, NEIGHBOR).await;
        let source = put(address, &bearer, workspace, "D11 document-derived input").await;
        let middle = put(address, &bearer, workspace, "D11 document intermediate").await;
        let prefix =
            decode_consistency_token(middle["consistency_token"].as_str().unwrap()).unwrap();
        let old_seq = prefix.stream_seq + 1;
        tokio::task::block_in_place(|| {
            let artifact_bearer = provision_artifact(owner).bearer;
            let document = seed_document_subject(owner);
            let old = seed_document_version(
                owner,
                document,
                old_seq,
                &["D11 v1: e\u{301}\r\n", "📎 archived"],
            );
            let new = seed_document_version(owner, document, old_seq + 1, &[NEW_DOCUMENT]);
            assert_eq!(
                owner
                    .admin
                    .execute(
                        "UPDATE projection.stream_checkpoints SET issued_highwater=$3
                 WHERE tenant_id=$1 AND scope_kind='workspace' AND scope_id=$2
                   AND domain='knowledge' AND projection_kind='ingest' AND projection_version='v1'
                   AND issued_highwater=$3::bigint-2",
                        &[&owner.tenant_id, &workspace, &(old_seq + 1)],
                    )
                    .expect("advance the synthetic stream through both document tickets"),
                1
            );
            let memory = seed_derivation(
                owner,
                [old.artifact, receipt_id(&middle), receipt_id(&source)],
                &json!({"key_claim": DOCUMENT_CLAIM}),
            );
            assert_eq!(owner.admin.execute(
                "UPDATE private.memory_records SET memory_type='FACT', authority_class='PrivateKnowledge'
                 WHERE tenant_id=$1 AND memory_id=$2",
                &[&owner.tenant_id, &memory],
            ).unwrap(), 1);
            assert_eq!(
                owner
                    .admin
                    .execute(
                        "UPDATE private.memory_evidence SET role='SUPPORTING' WHERE memory_id=$1",
                        &[&memory],
                    )
                    .unwrap(),
                1
            );
            assert_eq!(owner.admin.execute(
                "INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode,recorded_version)
                 VALUES ($1,$2,'PRIMARY','SNAPSHOT',$3)",
                &[&memory, &old.artifact, &old.version.to_string()],
            ).unwrap(), 1);
            Self {
                address,
                bearer,
                artifact_bearer,
                workspace,
                document,
                source,
                middle: receipt_id(&middle),
                neighbor: receipt_id(&neighbor),
                memory,
                old,
                new,
                old_seq,
            }
        })
    }

    async fn recalled(&self) -> Value {
        let response = recall(self.address, &self.bearer, self.workspace, &self.source).await;
        let content = ok_content(&response, ToolName::Recall);
        assert_text_evidence(&content, self.neighbor, NEIGHBOR);
        content
    }

    async fn get_memory(&self, memory: &Value) -> Value {
        tool_call(self.address, "memory", &self.bearer, json!({
            "action":"get", "workspace_id":self.workspace, "memory_id":memory, "include_history":true
        })).await
    }

    async fn assert_pinned_root(&self) {
        let recall = self.recalled().await;
        let item = recall["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["memory_id"] == json!(self.memory))
            .expect("D11 snapshot Memory recalled");
        let detail = ok_content(&self.get_memory(&item["memory_id"]).await, ToolName::Memory);
        let item = &detail["items"][0];
        assert_eq!(item["memory_id"], json!(self.memory), "{detail}");
        assert_eq!(item["content"]["key_claim"], DOCUMENT_CLAIM, "{detail}");
        assert_eq!(item["provenance"]["origin"], "UploadedArtifact", "{detail}");
        assert_eq!(
            item["provenance"]["authority_class"], "PrivateKnowledge",
            "{detail}"
        );
        let receipt = item["provenance"]["primary_evidence_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(receipt, self.old.artifact);
        let root = get_artifact(self.address, &self.artifact_bearer, receipt).await;
        assert_document_read(&root, self.document, &self.old, OLD_DOCUMENT);
        self.assert_neighbor_version().await;
    }

    async fn assert_neighbor_version(&self) {
        assert_ne!(self.old.version, self.new.version);
        let root = get_artifact(self.address, &self.artifact_bearer, self.new.artifact).await;
        assert_document_read(&root, self.document, &self.new, NEW_DOCUMENT);
    }

    fn assert_no_derived_disclosure(&self, response: &Value, case: &str) {
        let wire = response.to_string();
        for id in [
            self.memory,
            self.document,
            self.old.artifact,
            self.old.version,
            self.old.extraction,
            self.middle,
        ] {
            assert!(
                !wire.contains(&id.to_string()),
                "D11 {case} exposed {id}: {wire}"
            );
        }
        for body in [DOCUMENT_CLAIM, "📎 archived", "D11 document intermediate"] {
            assert!(!wire.contains(body), "D11 {case} exposed body: {wire}");
        }
    }
}

#[test]
fn d11_document_memory_get_rechecks_a_known_id() {
    run_db_fixture::<Fixture, _>("d11_document_memory_get_rechecks_a_known_id", |owner| {
        let mut fixture = ProvenanceFixture(owner);
        let owner = &mut fixture.0;
        let bearer = provision(owner);
        let app = gateway(owner);
        owner.rt.handle().clone().block_on(async {
            let (address, server) = start(app).await;
            let journey = DocumentJourney::seed(owner, address, bearer).await;
            journey.assert_pinned_root().await;
            let known_id = json!(journey.memory);
            tokio::task::block_in_place(|| {
                assert_eq!(owner.admin.execute(
                    "UPDATE private.memory_evidence SET recorded_version=$3 WHERE memory_id=$1 AND evidence_id=$2",
                    &[&journey.memory, &journey.old.artifact, &journey.new.version.to_string()],
                ).unwrap(), 1);
            });
            let response = journey.get_memory(&known_id).await;
            journey.assert_no_derived_disclosure(&response, "known ID with wrong version");
            assert_refusal(&response, &["NOT_FOUND"]);
            journey.assert_neighbor_version().await;
            tokio::task::block_in_place(|| {
                assert_eq!(owner.admin.execute(
                    "UPDATE private.memory_evidence SET recorded_version=$3 WHERE memory_id=$1 AND evidence_id=$2",
                    &[&journey.memory, &journey.old.artifact, &journey.old.version.to_string()],
                ).unwrap(), 1);
            });
            journey.assert_pinned_root().await;
            server.abort();
        });
    });
}

#[test]
fn d11_document_recall_refuses_a_wrong_fixed_revision() {
    run_db_fixture::<Fixture, _>(
        "d11_document_recall_refuses_a_wrong_fixed_revision",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let bearer = provision(owner);
            let app = gateway(owner);
            owner.rt.handle().clone().block_on(async {
            let (address, server) = start(app).await;
            let journey = DocumentJourney::seed(owner, address, bearer).await;
            journey.assert_pinned_root().await;
            for (version, valid) in [(journey.new.version, false), (journey.old.version, true)] {
                tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                    "UPDATE private.memory_evidence SET recorded_version=$3 WHERE memory_id=$1 AND evidence_id=$2",
                    &[&journey.memory, &journey.old.artifact, &version.to_string()],
                ).unwrap(), 1));
                if valid {
                    journey.assert_pinned_root().await;
                } else {
                    journey.assert_no_derived_disclosure(&journey.recalled().await, "wrong fixed revision");
                    journey.assert_neighbor_version().await;
                }
            }
            server.abort();
        });
        },
    );
}

#[test]
fn d11_document_recall_requires_authorized_hops_and_canonical_root() {
    run_db_fixture::<Fixture, _>(
        "d11_document_recall_requires_authorized_hops_and_canonical_root",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let peer = owner.seed_peer_user();
            let bearer = provision(owner);
            let app = gateway(owner);
            owner.rt.handle().clone().block_on(async {
            let (address, server) = start(app).await;
            let journey = DocumentJourney::seed(owner, address, bearer).await;
            journey.assert_pinned_root().await;
            tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                "UPDATE private.evidence_objects SET visibility_class='USER_PRIVATE',
                         visibility_user_id=$2, visibility_workspace_id=NULL WHERE evidence_id=$1",
                &[&journey.middle, &peer],
            ).unwrap(), 1));
            journey.assert_no_derived_disclosure(&journey.recalled().await, "intermediate revoked");
            tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                "UPDATE private.evidence_objects SET visibility_class='WORKSPACE_SHARED',
                         visibility_user_id=NULL, visibility_workspace_id=$2 WHERE evidence_id=$1",
                &[&journey.middle, &journey.workspace],
            ).unwrap(), 1));
            journey.assert_pinned_root().await;

            let original = tokio::task::block_in_place(|| owner.admin.query(
                "DELETE FROM private.document_nodes WHERE tenant_id=$1 AND extraction_id=$2 RETURNING ordinal,body",
                &[&owner.tenant_id, &journey.old.extraction],
            ).unwrap());
            assert_eq!(original.len(), 2);
            journey.assert_no_derived_disclosure(&journey.recalled().await, "canonical root missing");
            let root = get_artifact(address, &journey.artifact_bearer, journey.old.artifact).await;
            assert_refusal(&root, &["NOT_FOUND"]);
            journey.assert_no_derived_disclosure(&root, "artifact root missing");
            tokio::task::block_in_place(|| for node in original {
                owner.admin.execute(
                    "INSERT INTO private.document_nodes (tenant_id,extraction_id,ordinal,body) VALUES ($1,$2,$3,$4)",
                    &[&owner.tenant_id, &journey.old.extraction, &node.get::<_, i32>(0), &node.get::<_, String>(1)],
                ).unwrap();
            });
            journey.assert_pinned_root().await;

            let stream = StreamKey::new(TenantId(owner.tenant_id), "workspace", journey.workspace, "knowledge", "ingest", "v1");
            assert!(forget_repo::tombstone(&owner.maintenance, &stream, journey.old_seq.try_into().unwrap()).await.unwrap());
            journey.assert_no_derived_disclosure(&journey.recalled().await, "root tombstoned");
            let root = get_artifact(address, &journey.artifact_bearer, journey.old.artifact).await;
            assert_refusal(&root, &["NOT_FOUND"]);
            journey.assert_no_derived_disclosure(&root, "artifact tombstoned");
            journey.assert_neighbor_version().await;
            server.abort();
        });
        },
    );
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

fn seed_derivation(owner: &mut Handle, [root, middle, child]: [Uuid; 3], content: &Value) -> Uuid {
    let memory = owner.seed_workspace_visible_context_record_with_content(content);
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
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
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
            let bearer = provision(owner);
            let other_bearer = provision(&mut other);
            let app = gateway(owner);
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
            let memory_id = tokio::task::block_in_place(|| seed_derivation(owner, [root_id, middle_id, child_id], &json!("Derived Memory")));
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

const OBSERVATION: &str = r#"{ "confidence":9.0e-1, "content":"D11 frozen Observation claim", "memory_type":"Fact", "class":"PrivateKnowledge" }"#;
const CLAIM: &str = "D11 frozen Observation claim";
const SOURCE: &str = "D11 text submitted for Observation";
const INTERMEDIATE: &str = "D11 intermediate source";
const ROOT: &str = "D11 root original: café, shelf 7.";
const NEIGHBOR: &str = "D11 independent authorized neighbor";

fn wire_sha(text: &str) -> Vec<u8> {
    Sha256::digest(serde_json::to_vec(text).unwrap()).to_vec()
}

struct ProvenanceFixture(Handle);

impl Drop for ProvenanceFixture {
    fn drop(&mut self) {
        let owner = &mut self.0;
        for sql in [
            "DELETE FROM private.evidence_edges WHERE child_evidence_id IN
             (SELECT evidence_id FROM private.evidence_objects WHERE tenant_id=$1)",
            "DELETE FROM private.observations WHERE tenant_id=$1",
            "DELETE FROM private.processing_runs WHERE tenant_id=$1",
            "DELETE FROM private.artifacts WHERE artifact_id IN
             (SELECT evidence_id FROM private.evidence_objects WHERE tenant_id=$1)",
        ] {
            if let Err(error) = owner.admin.execute(sql, &[&owner.tenant_id]) {
                eprintln!("D11 Observation fixture cleanup failed: {error}");
            }
        }
    }
}

fn seed_observation(owner: &mut Handle, source: Uuid, memory: Uuid) -> Uuid {
    let revision = wire_sha(SOURCE);
    let mut txn = owner.admin.transaction().unwrap();
    assert_eq!(
        txn.execute(
            "UPDATE private.memory_evidence SET grounding_mode='IMMUTABLE', recorded_version=$2
         WHERE memory_id=$1 AND evidence_id=$3 AND role='PRIMARY'",
            &[&memory, &hex::encode(&revision), &source],
        )
        .unwrap(),
        1
    );
    let observation = txn.query_one(
        "WITH run AS (
             INSERT INTO private.processing_runs
                 (tenant_id, evidence_id, processor_kind, processor_version, model_provider, model_id,
                  model_revision, prompt_version, prompt_hash, parser_version, evidence_payload_sha256,
                  source_hash, context_snapshot_seq, completed_at, output_count, output_digest)
             VALUES ($1,$2,'distill','1','synthetic','fixture','1','1','fixture','1',ARRAY[$3::bytea],
                     sha256($3),0,clock_timestamp(),1,$7)
             RETURNING processing_run_id
         )
         INSERT INTO private.observations
             (tenant_id,evidence_id,processing_run_id,source_revision,processor,model,content,raw_payload,memory_id)
         SELECT $1,$2,processing_run_id,$3,'distill','fixture',$4,$5,$6 FROM run
         RETURNING observation_id",
        &[&owner.tenant_id, &source, &revision, &serde_json::from_str::<Value>(OBSERVATION).unwrap(),
          &OBSERVATION.as_bytes(), &memory,
          &Sha256::digest(format!(r#"{{"memories":[{OBSERVATION}]}}"#)).to_vec()],
    ).unwrap().get(0);
    txn.commit().unwrap();
    observation
}

struct TextJourney {
    address: SocketAddr,
    bearer: String,
    workspace: Uuid,
    source: Value,
    root: Value,
    middle: Uuid,
    neighbor: Uuid,
    memory: Uuid,
    observation: Uuid,
    root_text: &'static str,
    neighbor_text: &'static str,
}

impl TextJourney {
    async fn recall_source(&self) -> Value {
        let reply = recall(self.address, &self.bearer, self.workspace, &self.source).await;
        ok_content(&reply, ToolName::Recall)
    }

    async fn verify(&self, owner: &mut Handle) -> Value {
        let content = self.recall_source().await;
        let neighbor = assert_text_evidence(&content, self.neighbor, self.neighbor_text);
        let memory = content["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["memory_id"] == json!(self.memory))
            .expect("D11 Recall returns the exact observed Memory version");
        let detail = tool_call(
            self.address,
            "memory",
            &self.bearer,
            json!({
                "action":"get", "workspace_id":self.workspace,
                "memory_id":memory["memory_id"], "include_history":true
            }),
        )
        .await;
        let detail = ok_content(&detail, ToolName::Memory);
        let item = &detail["items"][0];
        let source = receipt_id(&self.source);
        let root = receipt_id(&self.root);
        assert_eq!(
            item["memory_id"],
            json!(self.memory),
            "D11 memory.get exact version"
        );
        assert_eq!(
            item["content"]["key_claim"], CLAIM,
            "D11 memory.get observed claim"
        );
        assert_eq!(
            item["provenance"]["primary_evidence_id"],
            json!(source),
            "D11 memory.get primary source"
        );
        let persisted = tokio::task::block_in_place(|| self.observe_storage(owner));
        assert_eq!(
            persisted,
            (
                source,
                self.middle,
                root,
                wire_sha(SOURCE),
                wire_sha(self.root_text)
            ),
            "D11 exact source and multi-hop root basis"
        );
        let root_content = recall(self.address, &self.bearer, self.workspace, &self.root).await;
        let root_content = ok_content(&root_content, ToolName::Recall);
        let original = assert_text_evidence(&root_content, root, self.root_text);
        assert_eq!(
            wire_sha(original["payload"].as_str().unwrap()),
            persisted.4,
            "D11 exact root original SHA from the wire"
        );
        json!({
            "recent": hex::encode(persisted.4),
            "neighbor": hex::encode(wire_sha(neighbor["payload"].as_str().unwrap()))
        })
    }

    fn observe_storage(&self, owner: &mut Handle) -> (Uuid, Uuid, Uuid, Vec<u8>, Vec<u8>) {
        let row = owner.admin.query_one(
            "SELECT o.evidence_id, first.parent_evidence_id, second.parent_evidence_id,
                    o.source_revision, root.payload_sha256, l.recorded_version, o.raw_payload,
                    o.payload_sha256, r.evidence_payload_sha256, e.payload_sha256
             FROM private.observations o
             JOIN private.memory_evidence l USING (memory_id, evidence_id)
             JOIN private.evidence_objects e USING (tenant_id, evidence_id)
             JOIN private.processing_runs r USING (tenant_id, evidence_id, processing_run_id)
             JOIN private.evidence_edges first ON first.child_evidence_id=o.evidence_id AND first.relation='DERIVED_FROM'
             JOIN private.evidence_edges second ON second.child_evidence_id=first.parent_evidence_id AND second.relation='DERIVED_FROM'
             JOIN private.evidence_objects root ON root.tenant_id=o.tenant_id AND root.evidence_id=second.parent_evidence_id
             WHERE o.tenant_id=$1 AND o.observation_id=$2 AND o.memory_id=$3
               AND l.role='PRIMARY' AND l.grounding_mode='IMMUTABLE'",
            &[&owner.tenant_id, &self.observation, &self.memory],
        ).unwrap();
        let revision = wire_sha(SOURCE);
        assert_eq!(
            row.get::<_, String>(5),
            hex::encode(&revision),
            "D11 recorded Memory version"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(6),
            OBSERVATION.as_bytes(),
            "D11 exact Observation bytes"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(7),
            Sha256::digest(OBSERVATION).to_vec(),
            "D11 exact Observation SHA"
        );
        assert_eq!(
            row.get::<_, Vec<Vec<u8>>>(8),
            std::slice::from_ref(&revision),
            "D11 processing run revision"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(9),
            revision,
            "D11 original source SHA"
        );
        (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
    }

    fn set_observation_revision(&self, owner: &mut Handle, revision: &[u8]) {
        assert_eq!(
            owner
                .admin
                .execute(
                    "WITH observed AS (
                         UPDATE private.observations SET source_revision=$2 WHERE observation_id=$1
                         RETURNING memory_id, evidence_id
                     )
                     UPDATE private.memory_evidence link SET recorded_version=encode($2, 'hex')
                     FROM observed WHERE link.memory_id=observed.memory_id
                       AND link.evidence_id=observed.evidence_id AND link.role='PRIMARY'",
                    &[&self.observation, &revision],
                )
                .unwrap(),
            1
        );
    }

    fn assert_no_derived_reference(&self, reply: &Value, scenario: &str) {
        let wire = reply.to_string();
        for withheld in [self.memory.to_string(), CLAIM.to_owned()] {
            assert!(
                !wire.contains(&withheld),
                "D11 {scenario}: leaked derived reference {withheld}: {reply}"
            );
        }
    }

    fn assert_no_lineage_reference(&self, reply: &Value, scenario: &str) {
        let wire = reply.to_string();
        for withheld in [
            receipt_id(&self.source).to_string(),
            self.middle.to_string(),
            receipt_id(&self.root).to_string(),
            SOURCE.to_owned(),
            INTERMEDIATE.to_owned(),
            self.root_text.to_owned(),
        ] {
            assert!(
                !wire.contains(&withheld),
                "D11 {scenario}: leaked lineage reference {withheld}: {reply}"
            );
        }
        self.assert_no_derived_reference(reply, scenario);
        assert_text_evidence(reply, self.neighbor, self.neighbor_text);
    }

    async fn r06_withheld_receipts(&self, earlier: &str, scenario: &str) -> Value {
        let content = self.recall_source().await;
        self.assert_no_lineage_reference(&content, scenario);
        let counts = &content["completeness"];
        assert_eq!(
            [
                &counts["candidate_count"],
                &counts["reranked_count"],
                &counts["returned"]
            ],
            [&json!(0), &json!(0), &json!(1)],
            "R06 {scenario}: only the authorized neighbor contributes to the result"
        );
        let neighbor = assert_text_evidence(&content, self.neighbor, self.neighbor_text);
        json!({
            "earlier": earlier,
            "neighbor": hex::encode(wire_sha(neighbor["payload"].as_str().unwrap()))
        })
    }
}

fn assert_text_evidence<'a>(content: &'a Value, id: Uuid, text: &str) -> &'a Value {
    let item = content["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["evidence_id"] == json!(id))
        .unwrap_or_else(|| panic!("D11 text Evidence {id} missing from {content}"));
    assert_eq!(item["kind"], "temporary_evidence", "{item}");
    assert_eq!(item["payload"], text, "{item}");
    item
}

async fn start_observation(
    owner: &mut Handle,
    address: SocketAddr,
    workspace: Uuid,
    bearer: String,
    [root_text, neighbor_text]: [&'static str; 2],
) -> TextJourney {
    let neighbor = put(address, &bearer, workspace, neighbor_text).await;
    let source = put(address, &bearer, workspace, SOURCE).await;
    let middle = put(address, &bearer, workspace, INTERMEDIATE).await;
    let root = put(address, &bearer, workspace, root_text).await;
    let (neighbor, source_id, middle, root_id) = (
        receipt_id(&neighbor),
        receipt_id(&source),
        receipt_id(&middle),
        receipt_id(&root),
    );
    let (memory, observation) = tokio::task::block_in_place(|| {
        let memory = seed_derivation(
            owner,
            [root_id, middle, source_id],
            &json!({"key_claim":CLAIM}),
        );
        (memory, seed_observation(owner, source_id, memory))
    });
    TextJourney {
        address,
        bearer,
        workspace,
        source,
        root,
        middle,
        neighbor,
        memory,
        observation,
        root_text,
        neighbor_text,
    }
}

#[test]
fn d11_text_observation_refuses_the_wrong_source_revision() {
    run_db_fixture::<Fixture, _>(
        "d11_text_observation_refuses_the_wrong_source_revision",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let bearer = provision(owner);
            let app = gateway(owner);
            let workspace = owner.workspace_id;
            let rt = owner.rt.handle().clone();
            rt.block_on(async {
                let (address, server) = start(app).await;
                let journey =
                    start_observation(owner, address, workspace, bearer, [ROOT, NEIGHBOR]).await;
                journey.verify(owner).await;

                tokio::task::block_in_place(|| {
                    journey.set_observation_revision(owner, &wire_sha(INTERMEDIATE))
                });
                let stale = journey.recall_source().await;
                journey.assert_no_derived_reference(&stale, "wrong source revision");
                assert_text_evidence(&stale, journey.neighbor, NEIGHBOR);
                assert_text_evidence(&stale, receipt_id(&journey.source), SOURCE);

                tokio::task::block_in_place(|| {
                    journey.set_observation_revision(owner, &wire_sha(SOURCE))
                });
                journey.verify(owner).await;
                server.abort();
            });
        },
    );
}

#[test]
fn d11_text_observation_requires_each_authorized_hop_and_live_root() {
    run_db_fixture::<Fixture, _>(
        "d11_text_observation_requires_each_authorized_hop_and_live_root",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let peer = owner.seed_peer_user();
            let bearer = provision(owner);
            let app = gateway(owner);
            let workspace = owner.workspace_id;
            let rt = owner.rt.handle().clone();
            rt.block_on(async {
            let (address, server) = start(app).await;
            let journey = start_observation(owner, address, workspace, bearer, [ROOT, NEIGHBOR]).await;
            journey.verify(owner).await;

            tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                "UPDATE private.evidence_objects SET visibility_class='USER_PRIVATE',
                    visibility_user_id=$2, visibility_workspace_id=NULL WHERE evidence_id=$1",
                &[&journey.middle, &peer],
            ).unwrap(), 1));
            journey.assert_no_lineage_reference(&journey.recall_source().await, "intermediate authorization withdrawn");
            tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                "UPDATE private.evidence_objects SET visibility_class='WORKSPACE_SHARED',
                    visibility_user_id=NULL, visibility_workspace_id=$2 WHERE evidence_id=$1",
                &[&journey.middle, &workspace],
            ).unwrap(), 1));
            journey.verify(owner).await;

            let root_id = receipt_id(&journey.root);
            let original = tokio::task::block_in_place(|| owner.admin.query_one(
                "DELETE FROM private.events WHERE event_id=$1 RETURNING payload", &[&root_id],
            ).unwrap().get::<_, Value>(0));
            journey.assert_no_lineage_reference(&journey.recall_source().await, "root original missing");
            tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                "INSERT INTO private.events(event_id,event_kind,payload) VALUES($1,'USER_MESSAGE',$2)",
                &[&root_id, &original],
            ).unwrap(), 1));
            journey.verify(owner).await;

            let token = decode_consistency_token(journey.root["consistency_token"].as_str().unwrap()).unwrap();
            let key = StreamKey::new(TenantId(owner.tenant_id), "workspace", workspace, "knowledge", "ingest", "v1");
            assert!(forget_repo::tombstone(&owner.maintenance, &key, token.stream_seq.try_into().unwrap()).await.unwrap());
            journey.assert_no_lineage_reference(&journey.recall_source().await, "root erased");
            server.abort();
        });
        },
    );
}

#[test]
fn r06_text_shadow_inputs_match_real_scoped_recall_receipts() {
    run_db_fixture::<Fixture, _>(
        "r06_text_shadow_inputs_match_real_scoped_recall_receipts",
        |owner| {
            let mut fixture = ProvenanceFixture(owner);
            let owner = &mut fixture.0;
            let other_workspace = owner.seed_workspace();
            let bearer = provision(owner);
            let app = gateway(owner);
            let workspace = owner.workspace_id;
            let rt = owner.rt.handle().clone();
            rt.block_on(async {
                const RECENT: &str = "R06 target: packed café order at tick 90.";
                const EARLIER: &str = "R06 target: received café order at tick 60.";
                const NEIGHBOR_ACTIVITY: &str = "R06 neighbor: replenished stock at tick 95.";
                let (address, server) = start(app).await;
                let journey = start_observation(owner, address, workspace, bearer, [RECENT, NEIGHBOR_ACTIVITY]).await;
                let earlier = put(address, &journey.bearer, workspace, EARLIER).await;
                let wire = recall(address, &journey.bearer, workspace, &earlier).await;
                let content = ok_content(&wire, ToolName::Recall);
                let original = assert_text_evidence(&content, receipt_id(&earlier), EARLIER);
                let earlier = hex::encode(wire_sha(original["payload"].as_str().unwrap()));
                let mut live = journey.verify(owner).await;
                live["earlier"] = json!(earlier);

                let root = receipt_id(&journey.root);
                let move_root = |owner: &mut Handle, scope| {
                    tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                        "UPDATE private.evidence_objects SET visibility_workspace_id=$2 WHERE evidence_id=$1",
                        &[&root, &scope],
                    ).unwrap(), 1));
                };
                move_root(owner, other_workspace);
                let wrong_scope = journey.r06_withheld_receipts(&earlier, "wrong workspace root").await;
                move_root(owner, workspace);
                journey.verify(owner).await;

                let original = tokio::task::block_in_place(|| owner.admin.query_one(
                    "DELETE FROM private.events WHERE event_id=$1 RETURNING payload", &[&root],
                ).unwrap().get::<_, Value>(0));
                let missing = journey.r06_withheld_receipts(&earlier, "missing original").await;
                tokio::task::block_in_place(|| assert_eq!(owner.admin.execute(
                    "INSERT INTO private.events(event_id,event_kind,payload) VALUES($1,'USER_MESSAGE',$2)",
                    &[&root, &original],
                ).unwrap(), 1));
                journey.verify(owner).await;

                let token = decode_consistency_token(journey.root["consistency_token"].as_str().unwrap()).unwrap();
                let key = StreamKey::new(TenantId(owner.tenant_id), "workspace", workspace, "knowledge", "ingest", "v1");
                assert!(forget_repo::tombstone(&owner.maintenance, &key, token.stream_seq.try_into().unwrap()).await.unwrap());
                let erased = journey.r06_withheld_receipts(&earlier, "erased original").await;

                let frozen: Value = serde_json::from_str(include_str!("../../../evals/reuse-f-exp/r06_text.json")).unwrap();
                assert_eq!(
                    json!({"live":live, "wrong_scope":wrong_scope, "missing":missing, "erased":erased}),
                    frozen["receipts"],
                    "R06 frozen shadow input must equal the digest receipts from real Recall"
                );
                server.abort();
            });
        },
    );
}
