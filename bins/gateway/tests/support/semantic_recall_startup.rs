//! `gateway::tests::support::semantic_recall_startup` — ADR-0139 D25 witness through the gateway process entry.
//! Depends-on: crates=[axum, hex, humaux-protocol, humaux-testkit, serde_json, tokio, uuid]; services=[HTTP(gateway), HTTP(loopback), PostgreSQL(owner), UDS(serve), subprocess(humaux-gateway)]; env=[CARGO_BIN_EXE_humaux-gateway]; modules=[adapters::tests::support::operation_receipt_fixture, gateway::tests::semantic_recall_wiring, gateway::tests::support::singleton_env, protocol::edge, testkit::disposable]
//! Called-by: [gateway::tests::semantic_recall_wiring]
//! Invariants: [the production executable gets only fixture configuration, PostgreSQL is disposable, and the worker identity and responses are controlled over a private socket]
//! Spec: ADR-0012; ADR-0084; ADR-0139

use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axum::{
    Json, Router,
    routing::{get, post},
};
use humaux_protocol::edge::compute_api_key_hash;
use humaux_testkit::disposable::is_disposable;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener};
use uuid::Uuid;

use super::{
    Fixture, HYBRID_QUERY, Handle, HybridEnv, has_degradation,
    operation_receipt_fixture::{SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes},
    own_uid, qdrant_port, run_db_fixture, temp_socket_path,
};

#[path = "singleton_env.rs"]
mod singleton_env;

const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Default)]
struct Calls {
    embedding: AtomicUsize,
    rerank: AtomicUsize,
}

struct Worker {
    calls: Arc<Calls>,
    socket: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Worker {
    async fn start() -> Self {
        let calls = Arc::new(Calls::default());
        let embedding = Arc::clone(&calls);
        let rerank = Arc::clone(&calls);
        let socket = temp_socket_path("d25");
        // dep: UDS(serve) — the fixture owns the private worker socket.
        let listener = UnixListener::bind(&socket).expect("bind fixture worker");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
            .expect("set worker socket mode");
        let app = Router::new()
            .route("/internal/v1/retrieval/readyz", get(|| async { "ready" }))
            .route("/internal/v1/retrieval/query-embedding", post(move |Json(body): Json<Value>| async move {
                embedding.embedding.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "schema_version": 1, "call_id": body["call_id"], "outcome": "EMBEDDED",
                    "vector": [1.0, 0.0, 0.0, 0.0], "provider_id": "d25-provider",
                    "model_id": "d25-embedding", "model_revision": "v1", "dimension": 4,
                }))
            }))
            .route("/v1/rerank", post(move |Json(body): Json<Value>| async move {
                let revision = if rerank.rerank.fetch_add(1, Ordering::SeqCst) == 0 { "rev1" } else { "rev2" };
                let documents = body["documents"].as_array().expect("documents from gateway");
                Json(json!({
                    "call_id": body["call_id"], "outcome": "scored", "scores": vec![0.0; documents.len()],
                    "model": { "repo": "org/model", "revision": revision, "recipe": "recipe-v1",
                        "onnx_sha256": "a".repeat(64), "tokenizer_sha256": "b".repeat(64) },
                }))
            }));
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve worker socket");
        });
        Self {
            calls,
            socket,
            task,
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.socket);
    }
}

struct Gateway(Child);

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_address() -> SocketAddr {
    // dep: HTTP(loopback) — reserve a process listener address.
    TcpListener::bind("127.0.0.1:0")
        .expect("reserve address")
        .local_addr()
        .expect("address")
}

async fn launch_gateway(
    handle: &Handle,
    worker: &Worker,
    bind: SocketAddr,
    fixture: &HybridEnv,
) -> Gateway {
    let mut env = singleton_env::base_env(handle.gateway_dsn_for_process(), bind, free_address());
    for (key, value) in [
        (
            "CREDENTIAL_PEPPER_HEX",
            hex::encode(SYNTHETIC_CREDENTIAL_PEPPER),
        ),
        (
            "REMEMBER_REASONING_DOMAIN_ID",
            handle.reasoning_domain_id.to_string(),
        ),
        ("REMEMBER_DOMAIN", super::HYBRID_FAMILY.0.into()),
        ("REMEMBER_PROJECTION_KIND", super::HYBRID_FAMILY.1.into()),
        (
            "RETRIEVAL_RPC_SOCKET_PATH",
            worker
                .socket
                .to_str()
                .expect("fixture socket path")
                .to_owned(),
        ),
        ("RETRIEVAL_RPC_SERVER_UID", own_uid().await.to_string()),
        ("RETRIEVAL_RPC_PERMIT_TTL_SECONDS", "30".into()),
        ("EMBEDDING_VERSION", fixture.embedding_version.clone()),
        ("EMBEDDING_DIMENSION", "4".into()),
        ("EMBEDDING_PROVIDER_ID", "d25-provider".into()),
        ("EMBEDDING_MODEL_ID", "d25-embedding".into()),
        ("EMBEDDING_MODEL_REVISION", "v1".into()),
        ("QDRANT_HOST", "127.0.0.1".into()),
        ("QDRANT_PORT", qdrant_port().to_string()),
        ("QDRANT_CIDR", "127.0.0.1/32".into()),
        ("QDRANT_TLS", "false".into()),
        ("CELL_ID", Uuid::now_v7().to_string()),
        ("CALLER_ID", "gateway".into()),
        ("RETRIEVAL_PROFILE_RERANK_ENABLED", "true".into()),
        ("RERANK_REPO", "org/model".into()),
        ("RERANK_REVISION", "rev1".into()),
        ("RERANK_RECIPE", "recipe-v1".into()),
        ("RERANK_MODEL_SHA256", "a".repeat(64)),
        ("RERANK_TOKENIZER_SHA256", "b".repeat(64)),
    ] {
        env.insert(format!("HUMAUX_GATEWAY_{key}"), value);
    }
    // dep: subprocess(humaux-gateway) — zero CLI arguments select the production serve entry.
    let mut gateway = Gateway(
        Command::new(env!("CARGO_BIN_EXE_humaux-gateway"))
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .spawn()
            .expect("launch gateway"),
    );
    tokio::time::timeout(TIMEOUT, async {
        loop {
            // dep: HTTP(gateway) — wait for the subprocess listener.
            if TcpStream::connect(bind).await.is_ok() {
                break;
            }
            assert!(
                gateway.0.try_wait().expect("inspect gateway").is_none(),
                "gateway exited before listening"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("gateway listener deadline");
    gateway
}

async fn recall(bind: SocketAddr, bearer: &str, workspace: Uuid, id: u64) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
            "name": "recall", "arguments": { "action": "search", "mode": "semantic", "query": HYBRID_QUERY, "workspace_id": workspace },
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": { "name": "D25 fixture", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {} }
        }
    }).to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {bind}\r\nOrigin: http://{bind}\r\nConnection: close\r\n\
         Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\n\
         MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: recall\r\n\
         Authorization: {bearer}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = tokio::time::timeout(TIMEOUT, async {
        // dep: HTTP(gateway) — use the real native MCP endpoint and a fixture bearer.
        let mut stream = TcpStream::connect(bind).await.expect("connect gateway");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("send recall");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("read recall");
        response
    })
    .await
    .expect("recall deadline");
    let (head, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}: {body}");
    serde_json::from_str::<Value>(body).expect("native MCP JSON")["result"]["structuredContent"]
        .clone()
}

#[test]
fn d25_semantic_recall_startup() {
    run_db_fixture::<Fixture, _>("d25_semantic_recall_startup", |mut handle| {
        handle.assert_gateway_login();
        // dep: PostgreSQL(owner) — require the same isolated database as the scoped fixture.
        let database: String = handle
            .admin
            .query_one("SELECT current_database()::text", &[])
            .expect("fixture database")
            .get(0);
        assert!(is_disposable(&database), "D25 needs disposable PostgreSQL");
        let prefix = format!("d25{}", &Uuid::new_v4().simple().to_string()[..12]);
        let wire = format!("{prefix}.{}", "d".repeat(32));
        let credential = handle.seed_synthetic_service_credential_and_window(
            SyntheticCredentialScopes::ContextRead,
            &prefix,
            &wire,
            &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
            8,
        );
        let fixture = HybridEnv::seed(&mut handle, "d25");
        let (first, second, first_calls, embedding, rerank) = handle.rt.block_on(async {
            let worker = Worker::start().await;
            let bind = free_address();
            let _gateway = launch_gateway(&handle, &worker, bind, &fixture).await;
            let first = recall(bind, &credential.bearer, handle.workspace_id, 1).await;
            let first_calls = worker.calls.embedding.load(Ordering::SeqCst);
            let second = recall(bind, &credential.bearer, handle.workspace_id, 2).await;
            (
                first,
                second,
                first_calls,
                worker.calls.embedding.load(Ordering::SeqCst),
                worker.calls.rerank.load(Ordering::SeqCst),
            )
        });
        fixture.teardown(&handle);
        assert_eq!(first_calls, 1, "D25 embedding socket: {first}");
        assert_eq!(embedding, 1, "D25 cache hit: {second}");
        assert!(
            has_degradation(&second, "RERANK_MODEL_MISMATCH"),
            "D25 rerank pin rejection: calls={rerank} {second}"
        );
        assert_eq!(rerank, 2);
        assert_eq!(
            first["provenance"]["rerank_model_id"]["status"], "used",
            "{first}"
        );
        assert_eq!(
            second["provenance"]["rerank_model_id"]["status"], "cannot_establish",
            "{second}"
        );
        assert!(
            second["items"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
            "{second}"
        );
        eprintln!(
            "D25 startup receipt: embedding_first={first_calls} embedding_after_repeat={embedding} rerank_calls={rerank} wrong_pin=RERANK_MODEL_MISMATCH"
        );
    });
}
