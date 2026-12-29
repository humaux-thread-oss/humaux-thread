//! `gateway::tests::mcp_forget` — G-M19-2/G-M19-3 over real loopback MCP (§33.10; §37.2).
//! Depends-on: crates=[axum, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-protocol,
//!   humaux-testkit, postgres, serde_json, tokio, uuid]; services=[HTTP(gateway), PostgreSQL(owner)
//!   r=[control.audit_events, control.confirm_tokens, control.deletion_requests, control.deletion_targets, control.entitlement_snapshots, control.erasure_ledger, control.erasure_retirement_proofs, control.operation_receipts, control.quota_windows, control.recovered_usage_keys, control.usage_reservations, ops.deletion_plan_steps, ops.memory_lifecycle_events, ops.outbox, ops.usage_journal, private.evidence_objects, private.events, private.identity_note_materializations, private.memory_evidence, private.memory_records, private.memory_version_anchors, private.note_heads, projection.stream_log]
//!   w=[control.api_keys, control.confirm_tokens, control.deletion_requests, control.deletion_targets, control.erasure_ledger, control.operation_receipts, control.recovered_operation_keys, control.recovered_usage_keys, control.usage_reservations, ops.deletion_plan_steps, ops.maintenance_receipts, ops.memory_lifecycle_events, private.artifacts, private.context_bindings, private.event_identity, private.evidence_objects, private.evidence_sources, private.memory_consolidation_runs, private.memory_evidence, private.memory_records, private.memory_rollup_sources, private.memory_rollups, private.memory_version_anchors, private.note_heads, projection.private_memory_points, projection.stream_checkpoints] x=[private.distill_output_identity, private.guard_erased_evidence_anchor, private.purge_evidence_closure, private.refuse_note_anchor_purge], PostgreSQL(role_gateway) w=[control.confirm_tokens] x=[control.deletion_request_freeze], PostgreSQL(role_maintenance) r=[control.deletion_requests, ops.deletion_plan_steps] x=[control.purge_deletion_request, control.sweep_confirm_tokens, ops.record_deletion_plan_step], PostgreSQL(role_migration_owner)]; env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_MAINTENANCE_PG_DSN, HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::postgres, adapters::quota_repo, adapters::tests::support::operation_receipt_fixture, application::forget, contracts::retrieval_config,
//!   domain::confirm, domain::context, domain::dataclass, domain::error, domain::evidence, domain::identity, domain::ids, gateway::context, gateway::bootstrap, gateway::guard, gateway::limiter,
//!   gateway::mcp_application, gateway::remember, humaux-testkit, protocol::edge, protocol::mcp, protocol::mcp_catalog, testkit::disposable]
//! Called-by: [cargo-test]
//! Invariants: [only disposable CI databases; each refusal asserts its wire code and unchanged deletion footprint;
//!   round one never consumes or revokes; no path mints and accepts in one call]
//! Spec: Baseline §33.10; §37.2; §52.1; §80.1; ADR-0092 D-B/D-C

use humaux_gateway::limiter::RatePolicy;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use humaux_adapters::postgres::RuntimeDbPool;
use humaux_domain::{context::ContextBudget, dataclass::DataClass, identity::VisibilityClass};
use humaux_gateway::{
    bootstrap::build_gateway_guard,
    context::ContextBootstrap,
    guard::{GatewayGuard, GuardRatePolicies, GuardSettings},
    mcp_application::GatewayMcpApplication,
    remember::{ProcessFamily, RememberEventKind, RememberPolicy},
};
use humaux_protocol::{
    edge::{TrustedProxyConfig, compute_api_key_hash},
    mcp::{McpAdapter, McpHttpConfig},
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

use operation_receipt_fixture::{Handle, SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes};

const HOST: &str = "mcp.test";
const ORIGIN: &str = "https://mcp.test";

// ----------------------------------------------------------------------------------------------
// One in-process gateway
// ----------------------------------------------------------------------------------------------

fn rate() -> RatePolicy {
    RatePolicy::new(100, 100).expect("explicit fixture rate")
}

fn guard(
    runtime: Arc<RuntimeDbPool>,
    preauth_ip: RatePolicy,
    operation: RatePolicy,
) -> Arc<GatewayGuard> {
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
                    preauth_ip,
                    credential: rate(),
                    user: rate(),
                    tenant: rate(),
                    operation,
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

fn application(
    handle: &Handle,
    preauth_ip: RatePolicy,
    operation: RatePolicy,
) -> GatewayMcpApplication {
    let policy = RememberPolicy::new(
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
        Duration::from_secs(60),
    )
    .expect("actual executable identity");
    let runtime = handle
        .rt
        .block_on(handle.fresh_runtime())
        .expect("fresh Gateway runtime");
    let runtime = Arc::new(runtime);
    GatewayMcpApplication::new(
        CanonicalCatalog::load().expect("closed canonical MCP catalog"),
        guard(Arc::clone(&runtime), preauth_ip, operation),
        runtime,
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
    .with_confirm_token_ttl(Duration::from_secs(300))
    .expect("positive confirmation TTL")
    .with_undo_window(Duration::from_secs(300))
    .expect("positive undo window")
    .with_enumeration(Duration::from_secs(300), 100)
    .expect("bounded enumeration")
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

/// §33.10: exercise the Memory tool through its HTTP wire contract.
async fn call_memory(address: SocketAddr, bearer: &str, arguments: Value) -> (u16, Value) {
    call_tool(address, bearer, "memory", arguments).await
}

async fn call_tool(
    address: SocketAddr,
    bearer: &str,
    tool: &str,
    arguments: Value,
) -> (u16, Value) {
    let (status, body, _) = call_tool_wire(address, bearer, tool, arguments, None).await;
    (status, body)
}

async fn call_tool_wire(
    address: SocketAddr,
    bearer: &str,
    tool: &str,
    arguments: Value,
    supplied_request_id: Option<Uuid>,
) -> (u16, Value, Vec<String>) {
    let response = call_tool_http(address, bearer, tool, arguments, supplied_request_id).await;
    parse_tool_wire(&response)
}

async fn call_tool_http(
    address: SocketAddr,
    bearer: &str,
    tool: &str,
    arguments: Value,
    supplied_request_id: Option<Uuid>,
) -> String {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name": tool, "arguments": arguments, "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "mcp-forget", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }}})
    .to_string();
    // dep: HTTP(gateway) — the test dials the in-process gateway's loopback listener
    let mut stream = TcpStream::connect(address).await.expect("connect gateway");
    let request_id_header =
        supplied_request_id.map_or_else(String::new, |id| format!("X-Request-Id: {id}\r\n"));
    let request = format!(
        "POST /mcp HTTP/1.1\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: {tool}\r\n\
         Authorization: {bearer}\r\n{request_id_header}\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    String::from_utf8(response).expect("utf8")
}

fn parse_tool_wire(response: &str) -> (u16, Value, Vec<String>) {
    let (head, body) = response.split_once("\r\n\r\n").expect("http body");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("HTTP status line");
    let body = if body.starts_with("event:") {
        body.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap_or(body)
    } else {
        body
    };
    (
        status,
        serde_json::from_str(body).unwrap_or_else(|_| json!({"raw": body})),
        head.lines()
            .skip(1)
            .filter(|line| !line.starts_with("date:"))
            .map(str::to_owned)
            .collect(),
    )
}

/// The gateway under test plus the credential that reaches it.
struct Rig {
    address: SocketAddr,
    bearer: String,
    principal_id: Uuid,
    _server: tokio::task::JoinHandle<()>,
}

impl Rig {
    fn new(handle: &mut Handle) -> Self {
        let prefix = format!("ct{}", &Uuid::new_v4().simple().to_string()[..12]);
        let wire = format!("{prefix}.{}", "c".repeat(32));
        let credential = handle.seed_synthetic_service_credential_and_window(
            SyntheticCredentialScopes::RememberWrite,
            &prefix,
            &wire,
            &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
            400,
        );
        let updated = handle.admin.execute(
            "UPDATE control.api_keys SET scopes = ARRAY['memory:write','context:read'] WHERE api_key_id = $1",
            &[&credential.api_key_id],
        ).expect("owner grants fixture scopes");
        assert_eq!(updated, 1);
        // ADR-0031 / ADR-0054 D-A: governance writes admit a (tenant, workspace) pair only through its serving `v1`
        // checkpoint, so the fixture pair is provisioned the way ops does (mcp_gateway.rs `provision_stream_pair`);
        // unprovisioned, every round reads DEPENDENCY_UNAVAILABLE. The fixture teardown deletes these rows.
        for statement in [
            "INSERT INTO projection.stream_checkpoints \
               (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version) \
             VALUES($1,'workspace',$2,'knowledge','ingest','v1') ON CONFLICT DO NOTHING",
            "UPDATE projection.stream_checkpoints SET serving=true \
             WHERE tenant_id=$1 AND scope_kind='workspace' AND scope_id=$2 \
               AND domain='knowledge' AND projection_kind='ingest' AND projection_version='v1' \
               AND NOT EXISTS (SELECT 1 FROM projection.stream_checkpoints \
                               WHERE tenant_id=$1 AND scope_kind='workspace' AND scope_id=$2 \
                                 AND domain='knowledge' AND projection_kind='ingest' AND serving)",
        ] {
            handle
                .admin
                .execute(statement, &[&handle.tenant_id, &handle.workspace_id])
                .expect("owner provisions the fixture stream pair");
        }
        let application = application(handle, rate(), rate());
        let (address, server) = handle.rt.block_on(start(application));
        Self {
            address,
            bearer: credential.bearer,
            principal_id: credential.api_key_id,
            _server: server,
        }
    }

    fn call(&self, handle: &Handle, arguments: Value) -> (u16, Value) {
        handle
            .rt
            .block_on(call_memory(self.address, &self.bearer, arguments))
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self._server.abort();
    }
}

struct Fixture;
struct TestHandle(Handle);
impl std::ops::Deref for TestHandle {
    type Target = Handle;
    fn deref(&self) -> &Handle {
        &self.0
    }
}
impl std::ops::DerefMut for TestHandle {
    fn deref_mut(&mut self) -> &mut Handle {
        &mut self.0
    }
}
impl humaux_testkit::DbIntegrationFixture for Fixture {
    type Handle = TestHandle;
    fn isolate() -> Result<TestHandle, humaux_testkit::DbFixtureSkipReason> {
        let dsn = std::env::var("HUMAUX_TEST_PG_DSN")
            .map_err(|_| humaux_testkit::DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — §37 disposable check precedes fixture writes
        let mut client = postgres::Client::connect(&dsn, postgres::NoTls)
            .map_err(|e| humaux_testkit::DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        humaux_testkit::disposable::require_disposable(&mut client).expect("disposable database");
        Ok(TestHandle(operation_receipt_fixture::Fixture::isolate()?))
    }
}
impl Drop for TestHandle {
    fn drop(&mut self) {
        let tenant = self.tenant_id;
        for sql in [
            "DELETE FROM control.erasure_ledger l USING control.deletion_requests r \
              WHERE l.request_id=r.deletion_request_id AND r.tenant_id=$1",
            "DELETE FROM ops.deletion_plan_steps WHERE tenant_id=$1",
            "DELETE FROM ops.maintenance_receipts WHERE tenant_id=$1",
            "DELETE FROM control.deletion_targets WHERE tenant_id=$1",
            "DELETE FROM control.deletion_requests WHERE tenant_id=$1",
            "DELETE FROM control.confirm_tokens WHERE tenant_id=$1",
            "DELETE FROM ops.memory_lifecycle_events WHERE tenant_id=$1",
            "DELETE FROM private.memory_rollup_sources s USING private.memory_rollups r \
              WHERE r.rollup_id=s.rollup_id AND r.tenant_id=$1",
            "DELETE FROM private.memory_rollups WHERE tenant_id=$1",
            "DELETE FROM private.memory_consolidation_runs WHERE tenant_id=$1",
            "DELETE FROM private.event_identity i USING private.evidence_objects e \
              WHERE i.event_id=e.evidence_id AND e.tenant_id=$1 AND e.payload_sha256 IS NULL",
        ] {
            self.admin
                .execute(sql, &[&tenant])
                .expect("cleanup own deletion fixture");
        }
    }
}

#[track_caller]
fn structured(response: &(u16, Value)) -> &Value {
    assert_eq!(response.0, 200, "{}", response.1);
    assert_ne!(response.1["result"]["isError"], true, "{}", response.1);
    assert_eq!(response.1.get("error"), None, "{}", response.1);
    &response.1["result"]["structuredContent"]
}

#[track_caller]
fn refused(response: &(u16, Value), code: &str) {
    assert_eq!(response.1["result"]["isError"], true, "{}", response.1);
    assert_eq!(response.1["result"]["structuredContent"]["code"], code);
}

fn seed(h: &mut Handle, title: &str) -> Uuid {
    let content = json!({"title":title, "key_claim":title});
    h.seed_workspace_visible_context_record_with_content(&content)
        .memory_id
}

fn private_root(h: &mut Handle, rig: &Rig, memory: Uuid) -> Uuid {
    h.admin.query_one(
        "UPDATE private.evidence_objects e SET visibility_class='USER_PRIVATE', visibility_user_id=$2, visibility_workspace_id=NULL, origin_principal_id=$3
          FROM private.memory_evidence me WHERE me.memory_id=$1 AND me.role='PRIMARY' AND e.evidence_id=me.evidence_id RETURNING e.evidence_id",
        &[&memory, &h.user_id, &rig.principal_id],
    ).expect("fixture private root owned by the wire caller").get(0)
}

fn prepare(rig: &Rig, h: &Handle, roots: Value) -> (Uuid, String) {
    let response = rig.call(h, roots);
    let value = structured(&response);
    assert_eq!(value["confirmation_required"], true);
    assert_eq!(value["operation"], "memory.forget");
    assert_eq!(value["preview"]["restore_supported"], false);
    (
        Uuid::parse_str(
            value["target"]["deletion_request_id"]
                .as_str()
                .expect("request id"),
        )
        .expect("uuid"),
        value["confirm_token"].as_str().expect("token").to_owned(),
    )
}

fn accept(rig: &Rig, h: &Handle, request: Uuid, token: &str) -> (u16, Value) {
    rig.call(
        h,
        json!({"action":"forget", "request_id":request, "confirm_token":token}),
    )
}

fn footprint(h: &mut Handle) -> (i64, i64, i64, i64, i64) {
    let tenant = h.tenant_id;
    let row = h.admin.query_one(
        "SELECT (SELECT count(*) FROM control.confirm_tokens WHERE tenant_id=$1 AND consumed_at IS NOT NULL), \
         (SELECT count(*) FROM control.deletion_requests WHERE tenant_id=$1 AND logical_deleted_at IS NOT NULL), \
         (SELECT count(*) FROM ops.memory_lifecycle_events WHERE tenant_id=$1), \
         (SELECT count(*) FROM private.memory_records WHERE tenant_id=$1 AND status='revoked'), \
         (SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1 AND state='TOMBSTONED')", &[&tenant]
    ).expect("deletion footprint");
    (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
}

/// Every confirmation token and deletion request of the tenant, consumed or not: a refused call must mint neither.
fn counts(h: &mut Handle) -> (i64, i64) {
    let tenant = h.tenant_id;
    let row = h
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM control.confirm_tokens WHERE tenant_id=$1), \
             (SELECT count(*) FROM control.deletion_requests WHERE tenant_id=$1)",
            &[&tenant],
        )
        .expect("token and request counts");
    (row.get(0), row.get(1))
}

fn get(rig: &Rig, h: &Handle, memory: Uuid) -> (u16, Value) {
    rig.call(h, json!({"action":"get", "memory_id":memory}))
}

#[test]
fn g_m19_2_wire_round_one_previews_and_forgets_nothing() {
    run_db_fixture::<Fixture, _>(
        "g_m19_2_wire_round_one_previews_and_forgets_nothing",
        |mut h| {
            let memory = seed(&mut h, "m19wirepreview");
            let rig = Rig::new(&mut h);
            let response = rig.call(&h, json!({"action":"forget", "memory_id":memory}));
            let value = structured(&response);
            assert_eq!(
                value["preview"],
                json!({"scope":"memory", "memory_count":1, "evidence_count":0,
            "memory_titles":["m19wirepreview"], "memory_titles_omitted":0, "multi_person_evidence":[],
            "multi_person_evidence_omitted":0, "source_retained":true, "restore_supported":false})
            );
            assert_eq!(value["preview"].get("manifest_hash"), None);
            let request =
                Uuid::parse_str(value["target"]["deletion_request_id"].as_str().expect("id"))
                    .expect("uuid");
            let tenant = h.tenant_id;
            let rows = h.admin.query("SELECT state, logical_deleted_at IS NULL, manifest_hash FROM control.deletion_requests WHERE tenant_id=$1 AND deletion_request_id=$2", &[&tenant,&request]).expect("request");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].get::<_, String>(0), "REQUESTED");
            assert!(rows[0].get::<_, bool>(1));
            let manifest: Vec<u8> = rows[0].get(2);
            let intent = humaux_application::forget::confirmation_digest(
                humaux_application::forget::DeletionScopeKind::Memory,
                &manifest.try_into().expect("32-byte hash"),
            );
            let tokens = h.admin.query("SELECT request_sha256 FROM control.confirm_tokens WHERE tenant_id=$1 AND target_id=$2", &[&tenant,&request]).expect("tokens");
            assert_eq!(tokens.len(), 1);
            assert_eq!(tokens[0].get::<_, Vec<u8>>(0), intent);
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
            assert_eq!(
                structured(&get(&rig, &h, memory))["items"]
                    .as_array()
                    .expect("items")
                    .len(),
                1
            );
            let (again, _) = prepare(&rig, &h, json!({"action":"forget", "memory_id":memory}));
            assert_eq!(again, request);
            let count: i64 = h
                .admin
                .query_one(
                    "SELECT count(*) FROM control.deletion_requests WHERE tenant_id=$1",
                    &[&tenant],
                )
                .expect("count")
                .get(0);
            assert_eq!(count, 1);
        },
    );
}

#[test]
fn g_m19_2_wire_round_two_without_token_is_invalid_input() {
    run_db_fixture::<Fixture, _>(
        "g_m19_2_wire_round_two_without_token_is_invalid_input",
        |mut h| {
            let memory = seed(&mut h, "m19wirenotoken");
            let rig = Rig::new(&mut h);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget", "memory_id":memory}));
            let result = rig.call(&h, json!({"action":"forget", "request_id":request}));
            assert_eq!(result.1["error"]["code"], -32602);
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
            // rv-411 P2-1: a root plus a real token is a mixed shape. Only the mcp_application shape guard refuses it;
            // without the guard it would fall into round one and mint a second token.
            let before = counts(&mut h);
            let mixed = rig.call(
                &h,
                json!({"action":"forget", "memory_id":memory, "confirm_token":token}),
            );
            assert_eq!(mixed.1["error"]["code"], -32602, "{}", mixed.1);
            assert_eq!(counts(&mut h), before);
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        },
    );
}

#[test]
fn g_m19_2_wire_foreign_token_is_conflict() {
    run_db_fixture::<Fixture, _>("g_m19_2_wire_foreign_token_is_conflict", |mut h| {
        let memory = seed(&mut h, "m19wireforeign");
        let rig = Rig::new(&mut h);
        let (request, _) = prepare(&rig, &h, json!({"action":"forget", "memory_id":memory}));
        let pin = rig.call(&h, json!({"action":"pin", "memory_id":memory}));
        let token = structured(&pin)["confirm_token"]
            .as_str()
            .expect("pin token");
        refused(&accept(&rig, &h, request, token), "CONFLICT");
        assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
    });
}

#[test]
fn g_m19_2_wire_closure_grew_is_conflict() {
    run_db_fixture::<Fixture, _>("g_m19_2_wire_closure_grew_is_conflict", |mut h| {
        let memory = seed(&mut h, "m19wireclosure");
        let other = seed(&mut h, "m19wirelate");
        let rig = Rig::new(&mut h);
        let root = private_root(&mut h, &rig, memory);
        let (request, token) = prepare(&rig, &h, json!({"action":"forget", "evidence_ids":[root]}));
        h.admin.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')", &[&other,&root]).expect("closure grows");
        refused(&accept(&rig, &h, request, &token), "CONFLICT");
        assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        for id in [memory, other] {
            assert_eq!(
                structured(&get(&rig, &h, id))["items"]
                    .as_array()
                    .expect("items")
                    .len(),
                1
            );
        }
    });
}

#[test]
fn evidence_closure_unproved_private_root_refuses_without_writes() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_unproved_private_root_refuses_without_writes",
        |mut h| {
            pg19(&mut h);
            let memory = seed(&mut h, "private root with missing origin");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            h.admin.execute(
                "UPDATE private.evidence_objects SET origin_principal_id=NULL WHERE evidence_id=$1",
                &[&root],
            ).expect("private root without proved origin");
            let before = (counts(&mut h), footprint(&mut h));

            let result = rig.call(&h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(result.1["error"]["data"]["code"], "FORBIDDEN");
            assert_eq!((counts(&mut h), footprint(&mut h)), before);
        },
    );
}

#[test]
fn evidence_closure_origin_change_refuses_confirm_without_writes() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_origin_change_refuses_confirm_without_writes",
        |mut h| {
            pg19(&mut h);
            let memory = seed(&mut h, "private root authority revoked");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            let before = (counts(&mut h), footprint(&mut h));

            assert_eq!(
                h.admin.execute(
                    "UPDATE private.evidence_objects SET origin_principal_id=$2 WHERE evidence_id=$1",
                    &[&root, &Uuid::new_v4()],
                ).expect("change fixture origin before confirm"),
                1
            );
            let response = accept(&rig, &h, request, &token);
            refused(&response, "CONFLICT");
            assert_eq!((counts(&mut h), footprint(&mut h)), before);
            assert_eq!(
                structured(&get(&rig, &h, memory))["items"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        },
    );
}

#[test]
fn evidence_closure_rejects_a_token_frozen_by_a_different_principal() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_rejects_a_token_frozen_by_a_different_principal",
        |mut h| {
            pg19(&mut h);
            let memory = seed(&mut h, "private root transferred to another credential");
            let mut rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            let before = (counts(&mut h), footprint(&mut h));

            let prefix = format!("ct{}", &Uuid::new_v4().simple().to_string()[..12]);
            let wire = format!("{prefix}.{}", "d".repeat(32));
            let next = h.seed_synthetic_service_credential(
                SyntheticCredentialScopes::RememberWriteAndContextRead,
                &prefix,
                &wire,
                &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
            );
            rig.bearer = next.bearer;
            rig.principal_id = next.api_key_id;
            assert_eq!(private_root(&mut h, &rig, memory), root);
            let response = accept(&rig, &h, request, &token);
            refused(&response, "CONFLICT");
            assert_eq!((counts(&mut h), footprint(&mut h)), before);

            let args = json!({"action":"forget", "evidence_ids":[root]});
            let still_valid = rig.call(&h, args.clone());
            assert_eq!(still_valid.1["error"]["data"]["code"], "FORBIDDEN");
            assert_eq!((counts(&mut h), footprint(&mut h)), before);
            assert_eq!(
                h.admin.execute(
                    "UPDATE control.confirm_tokens SET consumed_at=clock_timestamp() WHERE target_id=$1",
                    &[&request],
                ).expect("invalidate the old credential's token"),
                1
            );

            let (fresh, fresh_token) = prepare(&rig, &h, args);
            assert_ne!(fresh, request);
            assert_eq!(
                request_state(&mut h, request),
                ("FAILED".into(), true, false)
            );
            assert_eq!(
                request_manifest(&mut h, fresh),
                request_manifest(&mut h, request)
            );
            let before_replay = (counts(&mut h), footprint(&mut h));
            refused(&accept(&rig, &h, request, &token), "CONFLICT");
            assert_eq!((counts(&mut h), footprint(&mut h)), before_replay);
            assert_eq!(
                structured(&accept(&rig, &h, fresh, &fresh_token))["forgotten"],
                true
            );
        },
    );
}

fn request_manifest(h: &mut Handle, request: Uuid) -> Vec<u8> {
    h.admin
        .query_one(
            "SELECT manifest_hash FROM control.deletion_requests WHERE deletion_request_id=$1",
            &[&request],
        )
        .expect("request manifest")
        .get(0)
}

fn request_state(h: &mut Handle, request: Uuid) -> (String, bool, bool) {
    let row = h.admin.query_one(
        "SELECT state, completed_at IS NOT NULL, logical_deleted_at IS NOT NULL FROM control.deletion_requests WHERE deletion_request_id=$1",
        &[&request],
    ).expect("request status");
    (row.get(0), row.get(1), row.get(2))
}

fn prior_evidence_request(
    h: &mut Handle,
    root: Uuid,
    memory: Uuid,
    principal: Option<Uuid>,
    expired: bool,
) -> (Uuid, String, [u8; 32]) {
    use humaux_application::forget::{
        DeletionScopeKind, DeletionTarget, DeletionTargetKind, confirmation_digest, manifest_hash,
    };
    use humaux_domain::confirm::ConfirmToken;

    let manifest = manifest_hash(&[
        DeletionTarget {
            kind: DeletionTargetKind::Memory,
            id: memory,
        },
        DeletionTarget {
            kind: DeletionTargetKind::Evidence,
            id: root,
        },
    ]);
    let intent = confirmation_digest(DeletionScopeKind::EvidenceClosure, &manifest);
    let request = Uuid::new_v4();
    let (tenant, user, workspace) = (h.tenant_id, h.user_id, h.workspace_id);
    let mut txn = h.admin.transaction().expect("fixture transaction");
    txn.query_one(
        "SELECT set_config('humaux.tenant_id',$1,true)",
        &[&tenant.to_string()],
    )
    .expect("bind the fixture transaction to the disposable tenant");
    txn.execute(
        "INSERT INTO control.deletion_requests (deletion_request_id,tenant_id,scope_kind,scope_id,requested_by,manifest_hash)
         VALUES($1,$2,'EVIDENCE_CLOSURE',$3,$4,$5)",
        &[&request,&tenant,&root,&user,&&manifest[..]],
    ).expect("seed an older open request");
    for (kind, id, proof) in [("MEMORY", memory, None), ("EVIDENCE", root, principal)] {
        txn.execute(
            "INSERT INTO control.deletion_targets (request_id,tenant_id,kind,id,erasure_principal_id) VALUES($1,$2,$3,$4,$5)",
            &[&request,&tenant,&kind,&id,&proof],
        ).expect("seed the old typed manifest and proof");
    }
    let mut nonce = [0; 32];
    nonce[..16].copy_from_slice(request.as_bytes());
    let token = ConfirmToken::from_bytes(nonce);
    txn.execute(
        "INSERT INTO control.confirm_tokens (tenant_id,user_id,operation,target_id,nonce_sha256,issued_at,expires_at,workspace_id,request_sha256)
         VALUES($1,$2,'memory.forget',$3,$4,clock_timestamp()-interval '2 minutes',
                clock_timestamp()+CASE WHEN $7 THEN interval '-1 minute' ELSE interval '5 minutes' END,$5,$6)",
        &[&tenant,&user,&request,&&token.sha256()[..],&workspace,&&intent[..],&expired],
    ).expect("seed an old bound token");
    txn.commit().expect("commit old request and token");
    (request, token.encode(), manifest)
}

#[test]
fn evidence_closure_refreezes_legacy_unproved_request() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_refreezes_legacy_unproved_request",
        |mut h| {
            pg19(&mut h);
            let memory = seed(&mut h, "legacy unproved private root");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (legacy, legacy_token, manifest) =
                prior_evidence_request(&mut h, root, memory, None, false);
            let before = (counts(&mut h), footprint(&mut h));
            refused(&accept(&rig, &h, legacy, &legacy_token), "CONFLICT");
            assert_eq!((counts(&mut h), footprint(&mut h)), before);

            let (fresh, fresh_token) =
                prepare(&rig, &h, json!({"action":"forget", "evidence_ids":[root]}));
            assert_ne!(fresh, legacy);
            assert_eq!(
                request_state(&mut h, legacy),
                ("FAILED".into(), true, false)
            );
            assert_eq!(request_manifest(&mut h, fresh), manifest);
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
            let before_replay = (counts(&mut h), footprint(&mut h));
            refused(&accept(&rig, &h, legacy, &legacy_token), "CONFLICT");
            assert_eq!((counts(&mut h), footprint(&mut h)), before_replay);
            assert_eq!(
                structured(&accept(&rig, &h, fresh, &fresh_token))["forgotten"],
                true
            );
        },
    );
}

#[test]
fn evidence_closure_refreezes_expired_confirmation_before_and_after_sweep() {
    for swept in [false, true] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_refreezes_expired_confirmation_before_and_after_sweep",
            |mut h| {
                pg19(&mut h);
                let memory = seed(&mut h, "expired private root confirmation");
                let rig = Rig::new(&mut h);
                let root = private_root(&mut h, &rig, memory);
                let (prior, prior_token, manifest) =
                    prior_evidence_request(&mut h, root, memory, Some(rig.principal_id), true);
                if swept {
                    // dep: PostgreSQL(role_maintenance) — the expiry sweep may erase the token's own row.
                    let mut connection = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
                    let mut txn = connection.transaction().expect("expiry sweep transaction");
                    txn.query_one(
                        "SELECT set_config('humaux.tenant_id',$1,true)",
                        &[&h.tenant_id.to_string()],
                    )
                    .expect("scope the expiry sweep");
                    let removed: i64 = txn
                        .query_one("SELECT control.sweep_confirm_tokens(interval '0', 1)", &[])
                        .expect("sweep expired token")
                        .get(0);
                    assert_eq!(removed, 1);
                    txn.commit().expect("commit real token sweep");
                }
                let (fresh, fresh_token) =
                    prepare(&rig, &h, json!({"action":"forget", "evidence_ids":[root]}));
                assert_ne!(fresh, prior);
                assert_eq!(request_manifest(&mut h, fresh), manifest);
                assert_eq!(request_state(&mut h, prior), ("FAILED".into(), true, false));
                let before = (counts(&mut h), footprint(&mut h));
                refused(&accept(&rig, &h, prior, &prior_token), "CONFLICT");
                assert_eq!((counts(&mut h), footprint(&mut h)), before);
                assert_eq!(
                    structured(&accept(&rig, &h, fresh, &fresh_token))["forgotten"],
                    true
                );
            },
        );
    }
}

#[test]
fn evidence_closure_rejects_mint_waiting_on_retirement() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_rejects_mint_waiting_on_retirement",
        |mut h| {
            pg19(&mut h);
            let memory = seed(&mut h, "late confirmation mint");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (prior, prior_token, manifest) =
                prior_evidence_request(&mut h, root, memory, Some(rig.principal_id), true);
            let old_audit = request_audit(&mut h, prior);
            assert_eq!(old_audit.0.as_array().expect("old targets").len(), 2);
            assert_eq!(old_audit.1.as_array().expect("unswept token").len(), 1);
            let (token_count, request_count) = counts(&mut h);
            let before = footprint(&mut h);

            let fresh = retire_while_mint_waits(&mut h, root, prior, rig.principal_id, manifest);

            assert_ne!(fresh, prior);
            assert_eq!(request_state(&mut h, prior), ("FAILED".into(), true, false));
            assert_eq!(request_audit(&mut h, prior), old_audit);
            assert_eq!(counts(&mut h), (token_count, request_count + 1));
            assert_eq!(footprint(&mut h), before);
            refused(&accept(&rig, &h, prior, &prior_token), "CONFLICT");
            assert_eq!(request_audit(&mut h, prior), old_audit);
            assert_eq!(counts(&mut h), (token_count, request_count + 1));
            assert_eq!(footprint(&mut h), before);

            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget", "evidence_ids":[root]}));
            assert_eq!(request, fresh);
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
        },
    );
}

fn request_audit(h: &mut Handle, request: Uuid) -> (Value, Value) {
    let row = h.admin.query_one(
        "SELECT
           (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.kind, t.id) FROM control.deletion_targets t WHERE t.request_id=$1),
           (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.confirm_token_id) FROM control.confirm_tokens t WHERE t.target_id=$1)",
        &[&request],
    ).expect("retained targets and tokens");
    (row.get(0), row.get(1))
}

fn retire_while_mint_waits(
    h: &mut Handle,
    root: Uuid,
    prior: Uuid,
    principal: Uuid,
    manifest: [u8; 32],
) -> Uuid {
    use humaux_application::forget::{DeletionScopeKind, confirmation_digest};

    let (tenant, user, workspace) = (h.tenant_id, h.user_id, h.workspace_id);
    let intent = confirmation_digest(DeletionScopeKind::EvidenceClosure, &manifest);
    let mut retire_connection = purge_connection("HUMAUX_GATEWAY_PG_DSN");
    let mut mint_connection = purge_connection("HUMAUX_GATEWAY_PG_DSN");
    let mint_pid: i32 = mint_connection
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let mut retire = retire_connection
        .transaction()
        .expect("retirement transaction");
    let retire_pid: i32 = retire.query_one(
        "SELECT pg_backend_pid(), set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true),
                set_config('humaux.principal_id',$3,true), set_config('humaux.erasure_workspace_ids',$4::uuid[]::text,true)",
        &[&tenant.to_string(),&user.to_string(),&principal.to_string(),&vec![workspace]],
    ).expect("bind retirement to the requester").get(0);
    let fresh = retire
        .query_one(
            "SELECT control.deletion_request_freeze($1,'EVIDENCE_CLOSURE',ARRAY[$2]::uuid[])",
            &[&tenant, &root],
        )
        .expect("freeze the replacement while holding the old request's row lock")
        .get(0);

    let (blocked, late_mint) = std::thread::scope(|scope| {
        let mint = scope.spawn(move || {
            let mut txn = mint_connection.transaction()?;
            txn.batch_execute("SET LOCAL lock_timeout='15s'")?;
            txn.query_one(
                "SELECT set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true)",
                &[&tenant.to_string(),&user.to_string()],
            )?;
            txn.execute(
                "INSERT INTO control.confirm_tokens (tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256)
                 VALUES($1,$2,'memory.forget',$3,sha256(uuid_send($4::uuid)),clock_timestamp()+interval '5 minutes',$5,$6)",
                &[&tenant,&user,&prior,&Uuid::new_v4(),&workspace,&&intent[..]],
            )?;
            txn.commit()
        });
        let blocked = mint_blocked_by_retirement(&mut h.admin, mint_pid, retire_pid);
        retire.commit().expect("commit retirement and replacement");
        (blocked, mint.join().expect("mint thread"))
    });
    assert!(blocked.expect("observe mint's PostgreSQL lock wait"));
    let error = late_mint.expect_err("late mint must refuse the retired request");
    assert_eq!(error.code().map(|code| code.code()), Some("40001"));
    fresh
}

fn mint_blocked_by_retirement(
    observer: &mut postgres::Client,
    mint: i32,
    retire: i32,
) -> Result<bool, postgres::Error> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if observer
            .query_one("SELECT $1 = ANY(pg_blocking_pids($2))", &[&retire, &mint])?
            .get(0)
        {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(false)
}

#[test]
fn evidence_closure_retained_visible_version_edges_refuse_confirm() {
    for outgoing in [false, true] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_retained_visible_version_edges_refuse_confirm",
            |mut h| {
                pg19(&mut h);
                let memory = seed(&mut h, "private root selected memory");
                let peer = seed(&mut h, "visible version peer");
                let rig = Rig::new(&mut h);
                let root = private_root(&mut h, &rig, memory);
                let (request, token) =
                    prepare(&rig, &h, json!({"action":"forget", "evidence_ids":[root]}));
                let (source, successor) = if outgoing {
                    (memory, peer)
                } else {
                    (peer, memory)
                };
                assert_eq!(h.admin.execute(
                    "UPDATE private.memory_records SET status='superseded', superseded_by=$2 WHERE memory_id=$1",
                    &[&source,&successor],
                ).expect("add visible version edge after freeze"), 1);
                let before = (
                    counts(&mut h),
                    footprint(&mut h),
                    request_state(&mut h, request),
                );
                refused(&accept(&rig, &h, request, &token), "CONFLICT");
                assert_eq!(
                    (
                        counts(&mut h),
                        footprint(&mut h),
                        request_state(&mut h, request)
                    ),
                    before
                );
                let edge = h.admin.query_one(
                    "SELECT status,superseded_by FROM private.memory_records WHERE memory_id=$1",
                    &[&source],
                ).expect("original version edge survives");
                assert_eq!(edge.get::<_, String>(0), "superseded");
                assert_eq!(edge.get::<_, Uuid>(1), successor);
            },
        );
    }
}

enum HiddenRow {
    Link,
    Memory,
}

fn confirm_with_hidden_row_locked(
    rig: &Rig,
    h: &Handle,
    request: Uuid,
    token: &str,
    hidden_row: Option<(HiddenRow, Uuid, Uuid)>,
) -> (u16, Value) {
    let mut connection = hidden_row.as_ref().map(|_| {
        // dep: PostgreSQL(owner) — hold a fixture row across the wire confirmation.
        postgres::Client::connect(
            &std::env::var("HUMAUX_TEST_PG_DSN").expect("disposable PG"),
            postgres::NoTls,
        )
        .expect("hidden dependency writer connection")
    });
    let _hidden_lock = connection.as_mut().zip(hidden_row).map(|(connection, (row, hidden, root))| {
        let mut txn = connection.transaction().expect("hidden writer transaction");
        match row {
            HiddenRow::Link => txn.query_one(
                "SELECT memory_id FROM private.memory_evidence WHERE memory_id=$1 AND evidence_id=$2 FOR UPDATE",
                &[&hidden,&root],
            ),
            HiddenRow::Memory => txn.query_one(
                "SELECT memory_id FROM private.memory_records WHERE memory_id=$1 FOR UPDATE",
                &[&hidden],
            ),
        }.expect("lock the hidden row");
        txn
    });
    h.rt.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(15),
            call_memory(
                rig.address,
                &rig.bearer,
                json!({"action":"forget", "request_id":request, "confirm_token":token}),
            ),
        )
        .await
        .expect("hidden row lock cannot delay confirmation")
    })
}

#[test]
fn evidence_closure_private_root_ignores_hidden_dependencies() {
    let mut baseline = None;
    for locked_row in [None, Some(HiddenRow::Link), Some(HiddenRow::Memory)] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_private_root_ignores_hidden_dependencies",
            |mut h| {
                let hidden_added = locked_row.is_some();
                pg19(&mut h);
                let memory = unbound_memory(&mut h, "private root control");
                let routed = h.workspace_id;
                h.workspace_id = h.seed_workspace_with_id(Uuid::new_v4());
                let hidden = seed(&mut h, "another workspace derivative");
                h.workspace_id = routed;
                let rig = Rig::new(&mut h);
                let root = private_root(&mut h, &rig, memory);
                attest_fixture_derivation(&mut h, memory, root);
                refused(&get(&rig, &h, hidden), "NOT_FOUND");

                let args = json!({"action":"forget", "evidence_ids":[root]});
                let first = rig.call(&h, args.clone());
                let first_wire = structured(&first);
                let request = first_wire["target"]["deletion_request_id"]
                    .as_str()
                    .expect("request id")
                    .parse::<Uuid>()
                    .expect("uuid");
                let token = first_wire["confirm_token"].as_str().expect("token");
                let manifest = request_manifest(&mut h, request);
                let pending = request_state(&mut h, request);
                if hidden_added {
                    assert_eq!(h.admin.execute(
                        "INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')",
                        &[&hidden,&root],
                    ).expect("add hidden dependent"), 1);
                    assert_eq!(h.admin.execute(
                        "UPDATE private.memory_records SET status='superseded', superseded_by=$2 WHERE memory_id=$1",
                        &[&hidden,&memory],
                    ).expect("add hidden incoming version edge"), 1);
                }
                let again = rig.call(&h, args);
                assert_eq!(first.0, again.0);
                assert_eq!(first.1.get("error"), again.1.get("error"));
                let again_wire = structured(&again);
                for field in ["confirmation_required", "operation", "target", "preview"] {
                    assert_eq!(again_wire[field], first_wire[field], "{field}");
                }
                let repeated = again_wire["target"]["deletion_request_id"]
                    .as_str()
                    .expect("repeated request id")
                    .parse::<Uuid>()
                    .expect("uuid");
                assert_eq!(request_manifest(&mut h, repeated), manifest);
                assert_eq!(request_state(&mut h, repeated), pending);
                assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));

                let accepted = confirm_with_hidden_row_locked(
                    &rig,
                    &h,
                    request,
                    token,
                    locked_row.map(|row| (row, hidden, root)),
                );
                let body = structured(&accepted);
                assert_eq!(body["deletion_request_id"], request.to_string());
                assert_eq!(body["forgotten"], true);
                assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
                refused(&get(&rig, &h, memory), "NOT_FOUND");
                record_journal(&h, request);
                let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
                let purge_outcome = purge(&mut conn, h.tenant_id, request).unwrap();
                assert_eq!(purge_outcome, "PG_PURGED");
                let second_purge = purge(&mut conn, h.tenant_id, request).unwrap();
                assert_eq!(second_purge, "PG_ALREADY_PURGED");
                let mut comparison = body.clone();
                comparison
                    .as_object_mut()
                    .expect("confirmation object")
                    .insert("deletion_request_id".to_owned(), json!("same as preview"));
                let witness = (
                    accepted.0,
                    accepted.1.get("error").cloned(),
                    comparison,
                    first_wire["preview"].clone(),
                    pending,
                    request_state(&mut h, request),
                    footprint(&mut h),
                    purge_outcome,
                    second_purge,
                );
                if let Some(control) = &baseline {
                    assert_eq!(&witness, control);
                } else {
                    baseline = Some(witness);
                }
                assert_hidden_derivation_retained(&mut h, hidden, root, memory, hidden_added);
            },
        );
    }
}

fn assert_hidden_derivation_retained(
    h: &mut Handle,
    hidden: Uuid,
    root: Uuid,
    memory: Uuid,
    hidden_added: bool,
) {
    let survivor = h
        .admin
        .query_one(
            "SELECT status,superseded_by FROM private.memory_records WHERE memory_id=$1",
            &[&hidden],
        )
        .expect("hidden derivative survives");
    assert_eq!(
        survivor.get::<_, String>(0),
        if hidden_added { "superseded" } else { "active" }
    );
    assert_eq!(
        survivor.get::<_, Option<Uuid>>(1),
        hidden_added.then_some(memory)
    );
    assert_eq!(
        h.admin.query_one(
            "SELECT EXISTS(SELECT FROM private.memory_evidence me JOIN private.evidence_objects e
                ON e.evidence_id=me.evidence_id WHERE me.memory_id=$1 AND me.evidence_id=$2
                AND e.payload_sha256 IS NULL)
                AND EXISTS(SELECT FROM private.memory_version_anchors
                 WHERE memory_id=$3 AND live_memory_id IS NULL AND erased_derivation_identity IS NOT NULL)",
            &[&hidden,&root,&memory],
        ).unwrap().get::<_, bool>(0),
        hidden_added, "an invisible derivative keeps both original identity references"
    );
}

#[test]
fn evidence_closure_shared_hold_is_independent_of_hidden_dependencies() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_shared_hold_is_independent_of_hidden_dependencies",
        |mut h| {
            pg19(&mut h);
            let root = h.seed_workspace_visible_context_record();
            let hidden_workspace = h.seed_workspace_with_id(Uuid::new_v4());
            let routed_workspace = h.workspace_id;
            h.workspace_id = hidden_workspace;
            let hidden = h.seed_workspace_visible_context_record();
            h.workspace_id = routed_workspace;

            let rig = Rig::new(&mut h);
            assert_eq!(
                h.admin.execute(
                    "UPDATE private.evidence_objects SET origin_principal_id=$2 WHERE evidence_id=$1",
                    &[&root.evidence_id, &rig.principal_id],
                ).expect("shared Evidence created by the current principal"),
                1
            );
            refused(&get(&rig, &h, hidden.memory_id), "NOT_FOUND");
            let before = (counts(&mut h), footprint(&mut h));
            let args = json!({"action":"forget", "evidence_ids":[root.evidence_id]});
            let without_dependency = rig.call(&h, args.clone());
            let after_without = (counts(&mut h), footprint(&mut h));

            assert_eq!(
                h.admin
                    .execute(
                        "INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')",
                        &[&hidden.memory_id, &root.evidence_id],
                    )
                    .expect("attach hidden dependent Memory"),
                1
            );
            let with_dependency = rig.call(&h, args.clone());
            assert_eq!(
                structured(&without_dependency)["status"],
                "HOLD",
                "a readable shared original must stop at the admission boundary"
            );
            assert_eq!(after_without, before);

            assert_eq!(with_dependency.0, without_dependency.0);
            assert_eq!(
                with_dependency.1.get("error"),
                without_dependency.1.get("error")
            );
            assert_eq!(
                structured(&with_dependency),
                structured(&without_dependency)
            );
            assert_eq!(
                structured(&with_dependency),
                &json!({"status":"HOLD", "scope":"evidence_closure"})
            );
            assert_eq!((counts(&mut h), footprint(&mut h)), before);
            assert_eq!(
                h.admin.execute(
                    "UPDATE private.evidence_objects SET origin_principal_id=NULL WHERE evidence_id=$1",
                    &[&root.evidence_id],
                ).expect("shared Evidence without a proved origin"),
                1
            );
            assert_eq!(
                structured(&rig.call(&h, args)),
                structured(&with_dependency)
            );
            assert_eq!((counts(&mut h), footprint(&mut h)), before);
        },
    );
}

#[test]
fn g_m19_2_wire_other_workspace_memory_is_not_found() {
    run_db_fixture::<Fixture, _>(
        "g_m19_2_wire_other_workspace_memory_is_not_found",
        |mut h| {
            let other_ws = Uuid::new_v4();
            let workspace = h.seed_workspace_with_id(other_ws);
            assert_eq!(workspace, other_ws);
            let original = h.workspace_id;
            h.workspace_id = other_ws;
            let memory = seed(&mut h, "m19wireotherworkspace");
            h.workspace_id = original;
            let rig = Rig::new(&mut h);
            refused(
                &rig.call(&h, json!({"action":"forget", "memory_id":memory})),
                "NOT_FOUND",
            );
            let tenant = h.tenant_id;
            let count: i64 = h
                .admin
                .query_one(
                    "SELECT count(*) FROM control.deletion_requests WHERE tenant_id=$1",
                    &[&tenant],
                )
                .expect("requests")
                .get(0);
            assert_eq!(count, 0);
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        },
    );
}

#[test]
fn g_m19_3_wire_accept_hides_memory_from_get_grep_enumerate() {
    run_db_fixture::<Fixture, _>(
        "g_m19_3_wire_accept_hides_memory_from_get_grep_enumerate",
        |mut h| {
            let memory = seed(&mut h, "m19wireuniquehidden");
            let rig = Rig::new(&mut h);
            // Positive controls (rv-411 P2): before accept, grep and enumerate both find the memory, so the empty
            // results after accept are the forget, not a read that never sees this credential's rows.
            let before = rig.call(
                &h,
                json!({"action":"grep", "pattern":"m19wireuniquehidden"}),
            );
            assert_eq!(structured(&before)["total_memories"], 1, "{}", before.1);
            let listed = rig.call(&h, json!({"action":"enumerate"}));
            assert!(
                structured(&listed)["content"]["items"]
                    .as_array()
                    .expect("enumerate items")
                    .iter()
                    .any(|item| item["memory_id"] == memory.to_string()),
                "{}",
                listed.1
            );
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget", "memory_id":memory}));
            let response = accept(&rig, &h, request, &token);
            assert_eq!(
                structured(&response),
                &json!({"forgotten":true,"deletion_request_id":request,"restore_supported":false})
            );
            refused(&get(&rig, &h, memory), "NOT_FOUND");
            let grep = rig.call(
                &h,
                json!({"action":"grep", "pattern":"m19wireuniquehidden"}),
            );
            assert_eq!(structured(&grep)["items"], json!([]));
            assert_eq!(structured(&grep)["total"], 0);
            let enumeration = rig.call(&h, json!({"action":"enumerate"}));
            assert_eq!(structured(&enumeration)["content"]["items"], json!([]));
            refused(&accept(&rig, &h, request, &token), "CONFLICT");
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
        },
    );
}

const PURGE_MEMORY: &str = "SELECT control.purge_deletion_request($1)";

fn pg19(h: &mut Handle) {
    let version: i32 = h
        .admin
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .unwrap()
        .get(0);
    assert_eq!(version / 10_000, 19, "SEC-02a requires PG19");
}

fn attest_fixture_derivation(h: &mut Handle, memory: Uuid, root: Uuid) {
    assert_eq!(h.admin.execute(
        "UPDATE private.memory_version_anchors a
           SET live_derivation_identity=private.distill_output_identity(m.tenant_id,$2,m.memory_type,m.content)
          FROM private.memory_records m WHERE (a.tenant_id,a.memory_id)=(m.tenant_id,m.memory_id)
           AND m.memory_id=$1",
        &[&memory,&root],
    ).unwrap(), 1);
}

fn unbound_memory(h: &mut Handle, title: &str) -> Uuid {
    let target = h.seed_workspace_visible_context_record_with_content(&json!({"title":title}));
    assert_eq!(
        h.admin
            .execute(
                "UPDATE private.memory_records SET epistemic_status='SOURCE_REPORTED' WHERE tenant_id=$1 AND memory_id=$2",
                &[&h.tenant_id, &target.memory_id],
            )
            .unwrap(),
        1
    );
    assert_eq!(
        h.admin
            .execute(
                "DELETE FROM private.context_bindings WHERE tenant_id=$1 AND context_binding_id=$2",
                &[&h.tenant_id, &target.binding_id],
            )
            .unwrap(),
        1
    );
    target.memory_id
}

fn confirmed_memory(rig: &Rig, h: &Handle, memory: Uuid) -> Uuid {
    let (request, token) = prepare(rig, h, json!({"action":"forget","memory_id":memory}));
    assert_eq!(
        structured(&accept(rig, h, request, &token))["forgotten"],
        true
    );
    request
}

fn record_journal(h: &Handle, request: Uuid) {
    use humaux_application::forget::ErasureJournalStore;
    h.rt.block_on(async {
        let records = h
            .maintenance
            .pending_erasure_records(h.tenant_id, 10)
            .await
            .unwrap();
        let exact = records
            .iter()
            .find(|r| r.request_id == request)
            .expect("unreceipted confirmation");
        h.maintenance
            .record_durable_erasure(h.tenant_id, exact)
            .await
            .unwrap();
    });
}

fn set_purge_tenant(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
) -> Result<(), postgres::Error> {
    txn.query_one(
        "SELECT set_config('humaux.tenant_id', $1, true)",
        &[&tenant.to_string()],
    )?;
    Ok(())
}

fn purge(
    conn: &mut postgres::Client,
    tenant: Uuid,
    request: Uuid,
) -> Result<String, postgres::Error> {
    // dep: PostgreSQL(role_maintenance) — the tenant pin lasts only for this call
    let mut txn = conn.transaction()?;
    set_purge_tenant(&mut txn, tenant)?;
    let response = txn.query_one(PURGE_MEMORY, &[&request])?.get(0);
    txn.commit()?;
    Ok(response)
}

fn purge_connection(env: &str) -> postgres::Client {
    // dep: PostgreSQL(any) — verify disposable database before any destructive fixture call
    let mut conn =
        postgres::Client::connect(&std::env::var(env).unwrap(), postgres::NoTls).unwrap();
    humaux_testkit::disposable::require_disposable(&mut conn).unwrap();
    conn
}

fn physical_memory(h: &mut Handle, tenant: Uuid) -> Vec<Uuid> {
    h.admin
        .query(
            "SELECT memory_id FROM private.memory_records WHERE tenant_id=$1 ORDER BY memory_id",
            &[&tenant],
        )
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

#[test]
fn sec02a_purge_exact_and_replay_under_shadow_path() {
    run_db_fixture::<Fixture, _>(
        "sec02a_purge_exact_and_replay_under_shadow_path",
        |mut h| {
            pg19(&mut h);
            let target = unbound_memory(&mut h, "purge target");
            let survivor = unbound_memory(&mut h, "purge same-tenant survivor");
            let mut other = Fixture::isolate().expect("second isolated tenant");
            let other_memory = seed(&mut other, "purge other-tenant survivor");
            let rig = Rig::new(&mut h);
            confirmed_memory(&rig, &h, survivor);
            let request = confirmed_memory(&rig, &h, target);
            record_journal(&h, request);
            let tenant = h.tenant_id;
            let other_tenant = other.tenant_id;
            let source: Uuid = h
                .admin
                .query_one(
                    "SELECT evidence_id FROM private.memory_evidence WHERE memory_id=$1",
                    &[&target],
                )
                .unwrap()
                .get(0);

            // dep: PostgreSQL(owner) — keep the same-name decoy local to one session and transaction
            let mut txn = h.admin.transaction().unwrap();
            txn.batch_execute(
                "CREATE TEMP TABLE deletion_requests (LIKE control.deletion_requests);
             GRANT SELECT ON pg_temp.deletion_requests TO role_migration_owner",
            )
            .unwrap();
            // dep: PostgreSQL(role_maintenance) — exercise the ambient caller search path
            txn.batch_execute("SET LOCAL ROLE role_maintenance; SET LOCAL search_path=pg_temp, public, control, pg_catalog").unwrap();
            set_purge_tenant(&mut txn, tenant).unwrap();
            let outcome = txn
                .query_one(PURGE_MEMORY, &[&request])
                .map(|row| row.get::<_, String>(0));
            assert_eq!(
                outcome.as_deref().map_err(|e| e.to_string()),
                Ok("PG_PURGED"),
                "real locked-path purge"
            );
            let marker: Option<String> = txn
                .query_one(
                    "SELECT NULLIF(current_setting('humaux.preserve_note_anchors',true),'')",
                    &[],
                )
                .unwrap()
                .get(0);
            assert_eq!(marker, None);
            txn.commit().unwrap();

            assert_eq!(physical_memory(&mut h, tenant), [survivor]);
            assert_eq!(physical_memory(&mut other, other_tenant), [other_memory]);
            let source_retained: bool = h
                .admin
                .query_one(
                    "SELECT EXISTS(SELECT FROM private.evidence_objects WHERE evidence_id=$1) \
               AND NOT EXISTS(SELECT FROM private.memory_evidence WHERE memory_id=$2)",
                    &[&source, &target],
                )
                .unwrap()
                .get(0);
            assert!(
                source_retained,
                "MEMORY keeps source Evidence and removes its link"
            );
            let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(
                purge(&mut conn, tenant, request).unwrap(),
                "PG_ALREADY_PURGED"
            );
            let steps: Vec<String> = h.admin.query(
            "SELECT step||':'||outcome FROM ops.deletion_plan_steps WHERE deletion_request_id=$1 ORDER BY step",
            &[&request],
        ).unwrap().into_iter().map(|row|row.get(0)).collect();
            assert_eq!(steps, ["AUTHORITY_ROWS:DONE"]);
        },
    );
}

#[test]
fn sec02a_purge_retained_reference_is_atomic() {
    run_db_fixture::<Fixture, _>("sec02a_purge_retained_reference_is_atomic", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let graph = legacy_version_graph(&mut h, &rig, LegacyLineage::MissingPredecessor, true);
        let (target, predecessor, request) = (graph.b, graph.a, graph.request);
        let tenant = h.tenant_id;
        let mut direct = h.admin.transaction().unwrap();
        // dep: PostgreSQL(role_migration_owner) — check the existing FK with no marker
        direct
            .batch_execute("SET LOCAL ROLE role_migration_owner")
            .unwrap();
        set_purge_tenant(&mut direct, tenant).unwrap();
        let error = direct
            .execute(
                "DELETE FROM private.memory_records WHERE memory_id=$1",
                &[&target],
            )
            .unwrap_err();
        assert_eq!(
            error.as_db_error().unwrap().constraint(),
            Some("memory_records_superseded_by_fkey")
        );
        direct.rollback().unwrap();
        let before = physical_memory(&mut h, tenant);
        let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        let outcome = purge(&mut conn, tenant, request);
        assert_eq!(
            outcome.as_deref().map_err(|e| e.to_string()),
            Ok("VERSION_HISTORY_HOLD"),
            "retained predecessor must refuse atomically"
        );
        assert_eq!(physical_memory(&mut h, tenant), before);
        // dep: PostgreSQL(role_maintenance) — pending is visible through the existing tenant-scoped reads
        let mut txn = conn.transaction().unwrap();
        set_purge_tenant(&mut txn, tenant).unwrap();
        let row = txn.query_one(
            "SELECT r.state, NOT EXISTS(SELECT FROM ops.deletion_plan_steps s \
              WHERE s.tenant_id=r.tenant_id AND s.deletion_request_id=r.deletion_request_id) \
             FROM control.deletion_requests r WHERE r.deletion_request_id=$1 AND r.logical_deleted_at IS NOT NULL",
            &[&request],
        ).unwrap();
        assert_eq!(row.get::<_, String>(0), "REQUESTED");
        assert!(
            row.get::<_, bool>(1),
            "blocked purge must leave the request pending with no step"
        );
        txn.rollback().unwrap();
        let row = h
            .admin
            .query_one(
                "SELECT (SELECT count(*) FROM private.memory_evidence WHERE memory_id=ANY($1)), \
                 (SELECT superseded_by FROM private.memory_records WHERE memory_id=$2), \
                 (SELECT status FROM private.memory_records WHERE memory_id=$3)",
                &[&&[target, predecessor][..], &predecessor, &target],
            )
            .unwrap();
        assert_eq!(
            (
                row.get::<_, i64>(0),
                row.get::<_, Uuid>(1),
                row.get::<_, String>(2)
            ),
            (2, target, "revoked".to_owned())
        );
    });
}

struct VersionGraph {
    a: Uuid,
    b: Uuid,
    c: Uuid,
    d: Uuid,
    source: Uuid,
    request: Uuid,
    body: Value,
}

#[derive(Clone, Copy)]
enum LegacyLineage {
    Complete,
    MissingPredecessor,
    OutgoingOnlyUnlogged,
}

fn legacy_version_graph(
    h: &mut Handle,
    rig: &Rig,
    lineage: LegacyLineage,
    identity: bool,
) -> VersionGraph {
    let a = seed(h, "predecessor A");
    let b = unbound_memory(h, "legacy distill output B");
    let c = seed(h, "independent successor C");
    let d = seed(h, "predecessor D");
    let independent_hash =
        humaux_domain::evidence::payload_sha256(b"independent successor C").to_hex();
    h.admin
        .execute(
            "UPDATE private.evidence_objects SET payload_sha256=decode($3,'hex')
           WHERE tenant_id=$1 AND evidence_id=(SELECT evidence_id FROM private.memory_evidence
                                                WHERE memory_id=$2 AND role='PRIMARY')",
            &[&h.tenant_id, &c, &independent_hash],
        )
        .unwrap();
    for (old, new) in [(a, b), (d, b), (b, c)] {
        if matches!(lineage, LegacyLineage::OutgoingOnlyUnlogged) && old != b {
            continue;
        }
        let mut txn = h.admin.transaction().unwrap();
        let mut head = None::<Uuid>;
        if matches!(lineage, LegacyLineage::Complete)
            || (matches!(lineage, LegacyLineage::MissingPredecessor) && old != a)
        {
            head = Some(txn.query_one(
                "INSERT INTO ops.memory_lifecycle_events
                 (tenant_id,target_kind,memory_id,op,reason_code,actor_principal_id,replacement_memory_id,
                  undo_deadline,idempotency_key,request_fingerprint)
                 VALUES ($1,'MEMORY',$2,'SUPERSEDE','EXPLICIT_SUPERSEDE',$3,$4,
                         clock_timestamp()+interval '1 hour',$2::uuid::text,'legacy-fixture')
                 RETURNING event_id",
                &[&h.tenant_id, &old, &h.principal_id, &new],
            ).unwrap().get(0));
        }
        txn.execute(
            "UPDATE private.memory_records SET status='superseded',superseded_by=$3,lifecycle_head_event_id=$4
              WHERE tenant_id=$1 AND memory_id=$2",
            &[&h.tenant_id, &old, &new, &head],
        ).unwrap();
        txn.commit().unwrap();
    }
    let (request, _) = prepare(rig, h, json!({"action":"forget","memory_id":b}));
    let row = h
        .admin
        .query_one(
            "SELECT me.evidence_id, m.content FROM private.memory_records m
          JOIN private.memory_evidence me USING (memory_id)
         WHERE m.tenant_id=$1 AND m.memory_id=$2 AND me.role='PRIMARY'",
            &[&h.tenant_id, &b],
        )
        .unwrap();
    let source: Uuid = row.get(0);
    let body: Value = row.get(1);

    // ADR-0092 D-A: recreate a request accepted before 0321 and 0331.
    let mut txn = h.admin.transaction().unwrap();
    let token: Uuid = txn.query_one(
        "UPDATE control.confirm_tokens SET consumed_at=clock_timestamp()
          WHERE tenant_id=$1 AND target_id=$2 AND operation='memory.forget' RETURNING confirm_token_id",
        &[&h.tenant_id, &request],
    ).unwrap().get(0);
    let tombstone: Uuid = txn.query_one(
        "INSERT INTO ops.memory_lifecycle_events
         (tenant_id,target_kind,memory_id,op,reason_code,actor_principal_id,idempotency_key,request_fingerprint)
         SELECT $1,'MEMORY',$2,'TOMBSTONE','USER_DELETE',$3,$4::uuid::text||':'||$2::uuid::text,
                encode(sha256(convert_to('humaux.deletion.confirm.v1' || chr(10) || 'MEMORY', 'UTF8')
                              || decode('00', 'hex') || manifest_hash), 'hex')
           FROM control.deletion_requests WHERE tenant_id=$1 AND deletion_request_id=$4
         RETURNING event_id", &[&h.tenant_id, &b, &h.principal_id, &request],
    ).unwrap().get(0);
    if identity {
        txn.execute(
            "UPDATE private.memory_version_anchors a
             SET live_derivation_identity=private.distill_output_identity($1,$3,m.memory_type,m.content)
             FROM private.memory_records m
             WHERE (a.tenant_id,a.memory_id)=(m.tenant_id,m.memory_id)
               AND a.tenant_id=$1 AND a.memory_id=$2",
            &[&h.tenant_id, &b, &source],
        ).unwrap();
    }
    txn.execute(
        "UPDATE private.memory_records SET status='revoked',superseded_by=NULL,lifecycle_head_event_id=$3
          WHERE tenant_id=$1 AND memory_id=$2",
        &[&h.tenant_id, &b, &tombstone],
    ).unwrap();
    mark_legacy_confirmed(&mut txn, h.tenant_id, request, token);
    txn.commit().unwrap();
    record_journal(h, request);
    VersionGraph {
        a,
        b,
        c,
        d,
        source,
        request,
        body,
    }
}

fn mark_legacy_confirmed(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
    request: Uuid,
    token: Uuid,
) {
    txn.batch_execute(
        "ALTER TABLE control.deletion_requests DISABLE TRIGGER deletion_confirmation_erasure_journal_v2",
    ).unwrap();
    txn.execute(
        "UPDATE control.deletion_requests SET confirm_token_id=$3,logical_deleted_at=clock_timestamp()
          WHERE tenant_id=$1 AND deletion_request_id=$2",
        &[&tenant, &request, &token],
    ).unwrap();
    txn.batch_execute(
        "ALTER TABLE control.deletion_requests ENABLE TRIGGER deletion_confirmation_erasure_journal_v2",
    ).unwrap();
}

fn version_survivors(h: &mut Handle, graph: &VersionGraph) -> Value {
    h.admin
        .query_one(
            "SELECT jsonb_agg(to_jsonb(m) ORDER BY memory_id) FROM private.memory_records m
          WHERE tenant_id=$1 AND memory_id=ANY($2)",
            &[&h.tenant_id, &&[graph.a, graph.c, graph.d][..]],
        )
        .unwrap()
        .get(0)
}

#[test]
fn g59_4b_purge_leaves_irreversible_version_gap() {
    run_db_fixture::<Fixture, _>("g59_4b_purge_leaves_irreversible_version_gap", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let graph = legacy_version_graph(&mut h, &rig, LegacyLineage::Complete, true);
        let tenant = h.tenant_id;
        let before = version_survivors(&mut h, &graph);
        let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        assert_eq!(
            purge(&mut conn, tenant, graph.request).unwrap(),
            "PG_PURGED"
        );
        assert_eq!(
            version_survivors(&mut h, &graph),
            before,
            "retained edges and independent C"
        );
        let state: Value = h.admin.query_one(
            "SELECT jsonb_build_array(
                EXISTS (SELECT FROM private.memory_records WHERE memory_id=$2),
                (SELECT original_successor_id FROM private.memory_version_anchors WHERE tenant_id=$1 AND memory_id=$2),
                (SELECT erased_derivation_identity IS NOT NULL AND live_derivation_identity IS NULL
                    AND live_memory_id IS NULL FROM private.memory_version_anchors WHERE tenant_id=$1 AND memory_id=$2),
                EXISTS (SELECT FROM private.evidence_objects WHERE tenant_id=$1 AND evidence_id=$3),
                EXISTS (SELECT FROM private.memory_evidence WHERE memory_id=$2),
                (SELECT op FROM ops.memory_lifecycle_events WHERE tenant_id=$1 AND memory_id=$2 ORDER BY event_seq DESC LIMIT 1),
                (SELECT jsonb_agg(id) FROM control.deletion_targets WHERE tenant_id=$1 AND request_id=$4)
            )", &[&tenant, &graph.b, &graph.source, &graph.request],
        ).unwrap().get(0);
        assert_eq!(
            state,
            json!([false, graph.c, true, true, false, "ERASE", [graph.b]]),
            "erasable payload, explicit B to C gap, retained source and exact scope"
        );
        assert_eq!(
            purge(&mut conn, h.tenant_id, graph.request).unwrap(),
            "PG_ALREADY_PURGED"
        );

        let arguments = json!({"action":"restore","memory_id":graph.a});
        let preview = rig.call(&h, arguments);
        let token = structured(&preview)["confirm_token"].as_str().unwrap();
        let answer = rig.call(
            &h,
            json!({
                "action":"restore","memory_id":graph.a,"confirm_token":token
            }),
        );
        assert_eq!(
            structured(&answer)["reason"],
            1004,
            "undo must refuse an erased successor"
        );
        assert_eq!(
            version_survivors(&mut h, &graph),
            before,
            "undo keeps predecessor superseded"
        );
    });
}

fn assert_version_hold(h: &mut Handle, graph: &VersionGraph, outcome: &str) {
    let before = version_survivors(h, graph);
    let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
    assert_eq!(
        purge(&mut conn, h.tenant_id, graph.request).unwrap(),
        outcome
    );
    let state: Value = h.admin.query_one(
        "SELECT jsonb_build_array(
            (SELECT state FROM control.deletion_requests WHERE tenant_id=$1 AND deletion_request_id=$2),
            (SELECT status FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$3),
            (SELECT content FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$3),
            (SELECT count(*) FROM ops.deletion_plan_steps WHERE tenant_id=$1 AND deletion_request_id=$2),
            (SELECT count(*) FROM ops.memory_lifecycle_events WHERE tenant_id=$1 AND memory_id=$3 AND op='ERASE')
        )", &[&h.tenant_id, &graph.request, &graph.b],
    ).unwrap().get(0);
    assert_eq!(
        state,
        json!(["REQUESTED", "revoked", graph.body, 0, 0]),
        "HOLD leaves no physical work"
    );
    assert_eq!(version_survivors(h, graph), before);
}

#[test]
fn g59_4b_holds_without_lineage_proof() {
    run_db_fixture::<Fixture, _>("g59_4b_holds_without_lineage_proof", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let graph = legacy_version_graph(&mut h, &rig, LegacyLineage::MissingPredecessor, true);
        assert_version_hold(&mut h, &graph, "VERSION_HISTORY_HOLD");
    });
}

#[test]
fn g59_4b_holds_without_derivation_identity() {
    run_db_fixture::<Fixture, _>("g59_4b_holds_without_derivation_identity", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let graph = legacy_version_graph(&mut h, &rig, LegacyLineage::Complete, false);
        assert_version_hold(&mut h, &graph, "DERIVATION_IDENTITY_HOLD");
    });
}

#[test]
fn r62_outgoing_only_legacy_target_without_history_stays_pending() {
    run_db_fixture::<Fixture, _>(
        "r62_outgoing_only_legacy_target_without_history_stays_pending",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let graph =
                legacy_version_graph(&mut h, &rig, LegacyLineage::OutgoingOnlyUnlogged, true);
            assert_version_hold(&mut h, &graph, "VERSION_HISTORY_HOLD");
        },
    );
}

#[test]
fn r62_projected_target_stays_pending() {
    run_db_fixture::<Fixture, _>("r62_projected_target_stays_pending", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let graph = legacy_version_graph(&mut h, &rig, LegacyLineage::Complete, true);
        let (tenant, workspace, point) = (h.tenant_id, h.workspace_id, Uuid::new_v4());
        h.admin.execute(
            "INSERT INTO projection.private_memory_points
                (point_id,tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,
                 embedding_version,memory_id,source_updated_at,body_sha256)
             SELECT $1,$2,'workspace',$3,'knowledge','ingest','v1','fixture',memory_id,updated_at,
                    decode(repeat('01',32),'hex') FROM private.memory_records WHERE tenant_id=$2 AND memory_id=$4",
            &[&point, &tenant, &workspace, &graph.b],
        ).unwrap();
        assert_version_hold(&mut h, &graph, "PROJECTION_HOLD");
        assert!(h.admin.query_one(
            "SELECT EXISTS(SELECT FROM projection.private_memory_points WHERE tenant_id=$1 AND point_id=$2)",
            &[&tenant, &point],
        ).unwrap().get::<_, bool>(0));
        h.admin
            .execute(
                "DELETE FROM projection.private_memory_points WHERE tenant_id=$1 AND point_id=$2",
                &[&tenant, &point],
            )
            .unwrap();
    });
}

#[test]
fn r62_foreign_anchor_presence_does_not_change_write_refusal() {
    run_db_fixture::<Fixture, _>(
        "r62_foreign_anchor_presence_does_not_change_write_refusal",
        |mut h| {
            pg19(&mut h);
            let foreign = Fixture::isolate().expect("foreign tenant");
            let (tenant, workspace) = (foreign.tenant_id, foreign.workspace_id);
            let anchored = Uuid::new_v4();
            h.admin.execute(
            "INSERT INTO private.memory_version_anchors(tenant_id,memory_id,erased_derivation_identity)
             VALUES($1,$2,decode(repeat('02',32),'hex'))",
            &[&tenant, &anchored],
        ).unwrap();
            let mut gateway = purge_connection("HUMAUX_GATEWAY_PG_DSN");
            let mut refusals = Vec::new();
            for id in [anchored, Uuid::new_v4()] {
                let mut attempt = gateway.transaction().unwrap();
                set_purge_tenant(&mut attempt, h.tenant_id).unwrap();
                let error = attempt.execute(
                "INSERT INTO private.memory_records(memory_id,tenant_id,memory_type,content,visibility_class,
                      visibility_workspace_id,authority_class,confidence,status,asserted_at)
                 VALUES($1,$2,'NOTE','{}','WORKSPACE_SHARED',$3,'PrivateKnowledge',1,'active',clock_timestamp())",
                &[&id, &tenant, &workspace],
            ).unwrap_err();
                let db = error.as_db_error().expect("database refusal");
                refusals.push((db.code().code().to_owned(), db.message().to_owned()));
                attempt.rollback().unwrap();
            }
            assert_eq!(
                refusals[0], refusals[1],
                "foreign anchor presence must be indistinguishable"
            );
            assert_eq!(refusals[0].0, "42501");
        },
    );
}

#[derive(PartialEq, Eq)]
enum PurgeRefusal {
    Unconfirmed,
    Unreceipted,
    Foreign,
    FrozenMismatch,
    ReceiptMismatch,
}

fn purge_refusal(name: &str, refusal: PurgeRefusal, expected: &str) {
    run_db_fixture::<Fixture, _>(name, |mut h| {
        pg19(&mut h);
        let memory = unbound_memory(&mut h, "refused purge target");
        let rig = Rig::new(&mut h);
        let (request, token) = prepare(&rig, &h, json!({"action":"forget","memory_id":memory}));
        let tenant = h.tenant_id;
        if refusal != PurgeRefusal::Unconfirmed {
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
        }
        if matches!(
            refusal,
            PurgeRefusal::Foreign | PurgeRefusal::FrozenMismatch | PurgeRefusal::ReceiptMismatch
        ) {
            record_journal(&h, request);
        }
        let other = (refusal == PurgeRefusal::Foreign)
            .then(|| Fixture::isolate().expect("second isolated tenant"));
        let caller = match refusal {
            PurgeRefusal::Foreign => other.as_ref().unwrap().tenant_id,
            PurgeRefusal::FrozenMismatch => {
                assert_eq!(h.admin.execute(
                    "INSERT INTO control.deletion_targets (request_id,tenant_id,kind,id) VALUES ($1,$2,'MEMORY',$3)",
                    &[&request, &tenant, &Uuid::new_v4()],
                ).unwrap(), 1);
                tenant
            }
            PurgeRefusal::ReceiptMismatch => {
                assert_eq!(h.admin.execute(
                    "UPDATE control.erasure_ledger SET target_sha256=ARRAY[repeat('0',64)] WHERE request_id=$1",
                    &[&request],
                ).unwrap(), 1);
                tenant
            }
            PurgeRefusal::Unconfirmed | PurgeRefusal::Unreceipted => tenant,
        };

        let footprint = |h: &mut Handle| -> Value {
            h.admin.query_one(
                "SELECT jsonb_build_array(\
                   (SELECT to_jsonb(r) FROM control.deletion_requests r WHERE r.deletion_request_id=$1),\
                   (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM control.deletion_targets t WHERE t.request_id=$1),\
                   (SELECT to_jsonb(l) FROM control.erasure_ledger l WHERE l.request_id=$1),\
                   (SELECT to_jsonb(m) FROM private.memory_records m WHERE m.memory_id=$2),\
                   (SELECT count(*) FROM private.memory_evidence WHERE memory_id=$2),\
                   (SELECT count(*) FROM ops.deletion_plan_steps WHERE deletion_request_id=$1))",
                &[&request, &memory],
            ).unwrap().get(0)
        };
        let before = footprint(&mut h);
        let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        let outcome = purge(&mut conn, caller, request).unwrap();
        assert_eq!(
            (outcome.as_str(), footprint(&mut h)),
            (expected, before),
            "{name}"
        );
    });
}

#[test]
fn sec02a_purge_refuses_unconfirmed_request() {
    purge_refusal(
        "sec02a_purge_refuses_unconfirmed_request",
        PurgeRefusal::Unconfirmed,
        "REQUEST_NOT_ELIGIBLE",
    );
}

#[test]
fn sec02a_purge_refuses_missing_receipt() {
    purge_refusal(
        "sec02a_purge_refuses_missing_receipt",
        PurgeRefusal::Unreceipted,
        "JOURNAL_RECEIPT_REQUIRED",
    );
}

#[test]
fn sec02a_purge_refuses_foreign_request() {
    purge_refusal(
        "sec02a_purge_refuses_foreign_request",
        PurgeRefusal::Foreign,
        "REQUEST_NOT_ELIGIBLE",
    );
}

#[test]
fn sec02a_purge_refuses_mismatched_frozen_set() {
    purge_refusal(
        "sec02a_purge_refuses_mismatched_frozen_set",
        PurgeRefusal::FrozenMismatch,
        "TARGET_NOT_ELIGIBLE",
    );
}

#[test]
fn sec02a_purge_refuses_mismatched_receipt() {
    purge_refusal(
        "sec02a_purge_refuses_mismatched_receipt",
        PurgeRefusal::ReceiptMismatch,
        "JOURNAL_RECEIPT_REQUIRED",
    );
}

#[test]
fn sec02a_purge_door_not_executable_by_gateway() {
    run_db_fixture::<Fixture, _>("sec02a_purge_door_not_executable_by_gateway", |mut h| {
        pg19(&mut h);
        let mut gateway = purge_connection("HUMAUX_GATEWAY_PG_DSN");
        let denied = gateway
            .query_one(PURGE_MEMORY, &[&Uuid::new_v4()])
            .expect_err("gateway EXECUTE must be denied");
        assert_eq!(
            denied.code(),
            Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        );
    });
}

#[test]
fn evidence_closure_purge_holds_missing_derivation_identity() {
    assert_evidence_closure_holds_unproved_derivation(
        "evidence_closure_purge_holds_missing_derivation_identity",
        false,
    );
}

#[test]
fn evidence_closure_purge_holds_mismatched_derivation_identity() {
    assert_evidence_closure_holds_unproved_derivation(
        "evidence_closure_purge_holds_mismatched_derivation_identity",
        true,
    );
}

fn assert_evidence_closure_holds_unproved_derivation(name: &str, mismatched: bool) {
    run_db_fixture::<Fixture, _>(name, |mut h| {
        pg19(&mut h);
        let memory = unbound_memory(&mut h, "held Evidence closure");
        let rig = Rig::new(&mut h);
        let source = private_root(&mut h, &rig, memory);
        if mismatched {
            attest_fixture_derivation(&mut h, memory, source);
            assert_eq!(
                h.admin
                    .execute(
                        "UPDATE private.memory_version_anchors
                        SET live_derivation_identity=set_byte(live_derivation_identity,0,
                            get_byte(live_derivation_identity,0) # 1)
                      WHERE memory_id=$1",
                        &[&memory],
                    )
                    .unwrap(),
                1
            );
        }
        let (request, token) =
            prepare(&rig, &h, json!({"action":"forget","evidence_ids":[source]}));
        let principal_proof = |h: &mut Handle| -> Option<Uuid> {
            h.admin.query_one(
                    "SELECT erasure_principal_id FROM control.deletion_targets WHERE request_id=$1 AND kind='EVIDENCE' AND id=$2",
                    &[&request, &source],
                ).expect("exact frozen Evidence target").get(0)
        };
        assert_eq!(principal_proof(&mut h), Some(rig.principal_id));
        assert_eq!(
            structured(&accept(&rig, &h, request, &token))["forgotten"],
            true
        );
        assert_eq!(principal_proof(&mut h), Some(rig.principal_id));
        record_journal(&h, request);
        let tenant = h.tenant_id;
        let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        let outcome = purge(&mut conn, tenant, request);
        assert_eq!(
            outcome.as_deref().map_err(|e| format!("{e:?}")),
            Ok("PG_HOLD"),
            "{name}"
        );
        assert_eq!(physical_memory(&mut h, tenant), [memory]);
        let held: bool = h
            .admin
            .query_one(
                "SELECT EXISTS(SELECT FROM private.evidence_objects WHERE evidence_id=$1) \
              AND NOT EXISTS(SELECT FROM ops.deletion_plan_steps WHERE deletion_request_id=$2)",
                &[&source, &request],
            )
            .unwrap()
            .get(0);
        assert!(held);
    });
}

#[test]
fn evidence_closure_purges_frozen_root_payload_on_pg19() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_purges_frozen_root_payload_on_pg19",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let put = json!({"action":"put", "content":"ec3 distinctive source payload",
                "visibility_class":"USER_PRIVATE", "workspace_id":h.workspace_id,
                "idempotency_key":Uuid::new_v4()});
            let rt = h.rt.handle().clone();
            let put_call =
                || rt.block_on(call_tool(rig.address, &rig.bearer, "remember", put.clone()));
            let accepted_put = put_call();
            let accepted = structured(&accepted_put);
            let root: Uuid = serde_json::from_value(accepted["evidence_id"].clone()).unwrap();
            let outbox_identity = "SELECT to_jsonb(o) FROM ops.outbox o WHERE evidence_id=$1";
            let original: Value = h.admin.query_one(outbox_identity, &[&root]).unwrap().get(0);
            let tenant = h.tenant_id;
            let user = h.user_id;
            assert_eq!(
                h.admin
                    .execute(
                        "INSERT INTO private.evidence_sources
                    (tenant_id,owner_user_id,source_kind,object_key_d16,evidence_id,payload_sha256)
                 SELECT $1,$2,2,decode(repeat('ab',16),'hex'),evidence_id,payload_sha256
                  FROM private.evidence_objects WHERE evidence_id=$3",
                        &[&tenant, &user, &root],
                    )
                    .unwrap(),
                1
            );
            let consistency = &accepted["consistency_token"];
            let context = json!({"action":"assemble", "workspace_id":h.workspace_id, "consistency_token":consistency});
            let before = h.rt.block_on(call_tool(
                rig.address,
                &rig.bearer,
                "context",
                context.clone(),
            ));
            assert_eq!(
                structured(&before)["recent_evidence"][0]["evidence_id"],
                json!(root)
            );
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(
                purge(&mut conn, h.tenant_id, request).unwrap(),
                "JOURNAL_RECEIPT_REQUIRED"
            );
            record_journal(&h, request);
            assert_eq!(purge(&mut conn, h.tenant_id, request).unwrap(), "PG_PURGED");
            assert_eq!(
                purge(&mut conn, h.tenant_id, request).unwrap(),
                "PG_ALREADY_PURGED"
            );
            let census: Value = h.admin.query_one(
                "SELECT jsonb_build_array(
                    (SELECT jsonb_strip_nulls(to_jsonb(e)) -
                       ARRAY['evidence_id','tenant_id','occurred_at','observed_at','created_at']
                       FROM private.evidence_objects e WHERE evidence_id=$1),
                    (SELECT count(*) FROM private.events WHERE event_id=$1),
                    (SELECT count(*) FROM ops.outbox WHERE evidence_id=$1),
                    (SELECT count(*) FROM control.operation_receipts WHERE evidence_id=$1),
                    (SELECT count(*) FROM private.evidence_sources WHERE evidence_id=$1),
                    (SELECT count(*) FROM control.deletion_targets WHERE request_id=$2 AND erasure_principal_id IS NOT NULL),
                    (SELECT state FROM control.deletion_requests WHERE deletion_request_id=$2),
                    (SELECT completed_at IS NULL FROM control.deletion_requests WHERE deletion_request_id=$2)
                )", &[&root,&request],
            ).unwrap().get(0);
            assert_eq!(census, json!([{}, 0, 1, 0, 0, 0, "REQUESTED", true]));
            let retained: Value = h.admin.query_one(outbox_identity, &[&root]).unwrap().get(0);
            assert_eq!(
                retained, original,
                "strict proof uses the original outbox row"
            );
            assert_retired_fingerprint_census(&mut h, root, request);
            let after =
                h.rt.block_on(call_tool(rig.address, &rig.bearer, "context", context));
            let after = structured(&after);
            assert!(after.get("recent_evidence").is_none(), "{after}");
            assert!(!after.to_string().contains(&root.to_string()), "{after}");
            refused(&put_call(), "CONFLICT");
        },
    );
}

#[test]
fn ledger_retire_clears_both_fingerprints_and_preserves_reserved_key() {
    run_db_fixture::<Fixture, _>(
        "ledger_retire_clears_both_fingerprints_and_preserves_reserved_key",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let put = json!({
                "action": "put",
                "content": "ledger-retire exact private evidence",
                "visibility_class": "USER_PRIVATE",
                "workspace_id": h.workspace_id,
                "idempotency_key": Uuid::new_v4()
            });
            let rt = h.rt.handle().clone();
            let call =
                |args: Value| rt.block_on(call_tool(rig.address, &rig.bearer, "remember", args));
            let root: Uuid =
                serde_json::from_value(structured(&call(put.clone()))["evidence_id"].clone())
                    .unwrap();
            let pair = h
                .admin
                .query_one(
                    "SELECT r.reservation_id, r.request_id, r.request_fingerprint
                   FROM control.operation_receipts r
                   JOIN control.usage_reservations u ON u.reservation_id = r.reservation_id
                  WHERE r.evidence_id = $1 AND r.status = 'COMMITTED' AND u.status = 'CONSUMED'",
                    &[&root],
                )
                .unwrap();
            let reservation: Uuid = pair.get(0);
            let request_key: Uuid = pair.get(1);
            let old_fingerprint: String = pair.get(2);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(
                purge(&mut maintenance, h.tenant_id, request).unwrap(),
                "REQUEST_NOT_ELIGIBLE"
            );
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            assert_eq!(
                purge(&mut maintenance, h.tenant_id, request).unwrap(),
                "JOURNAL_RECEIPT_REQUIRED"
            );
            record_journal(&h, request);
            let settlement = ledger_settlement(&mut h, reservation);
            assert_retirement_permission_and_rollback(&mut h, reservation, request);
            assert_eq!(
                purge(&mut maintenance, h.tenant_id, request).unwrap(),
                "PG_PURGED"
            );
            let cleared: Value = h.admin.query_one(
                "SELECT jsonb_build_array(r.request_fingerprint IS NULL, u.request_fingerprint IS NULL)
                   FROM control.operation_receipts r
                   JOIN control.usage_reservations u
                     ON (u.tenant_id, u.reservation_id, u.request_id) = (r.tenant_id, r.reservation_id, r.request_id)
                  WHERE r.reservation_id = $1 AND r.request_id = $2",
                &[&reservation, &request_key],
            ).unwrap().get(0);
            assert_eq!(
                cleared,
                json!([true, true]),
                "both settled fingerprints must retire"
            );
            assert_eq!(ledger_settlement(&mut h, reservation), settlement);
            let mut different = put.clone();
            different["content"] = json!("different wire arguments");
            let same = call(put.clone());
            let changed = call(different);
            assert_eq!(
                same, changed,
                "retired response ignores old argument binding"
            );
            assert_retired_wire(&same);
            assert_completion_fingerprint_faults(&mut h, request, reservation, &old_fingerprint);
            assert_closed_retirement_marker(&mut h, &mut maintenance, request);
            assert_retired_reserve(&mut h, &rig, request_key, &old_fingerprint);
            assert_internal_usage_redispatch(&mut h, &rig, request_key, &old_fingerprint);
            assert_eq!(ledger_settlement(&mut h, reservation), settlement);
            assert_active_usage_redispatch(&mut h, &rig);
            assert_http_retired_rate_order(&mut h, &rig, &put);
            assert_http_retired_admission(&mut h, &rig, &put, request_key);
        },
    );
}

fn prepare_retry_retirement(h: &mut Handle, rig: &Rig) -> (Value, Uuid, Uuid) {
    let args = json!({
        "action":"put", "content":"concurrent retry retirement", "visibility_class":"USER_PRIVATE",
        "workspace_id": h.workspace_id, "idempotency_key": Uuid::now_v7(),
    });
    let written = h.rt.block_on(call_tool(
        rig.address,
        &rig.bearer,
        "remember",
        args.clone(),
    ));
    let root: Uuid = serde_json::from_value(structured(&written)["evidence_id"].clone()).unwrap();
    let reservation = h.admin.query_one(
        "SELECT reservation_id FROM control.operation_receipts WHERE tenant_id=$1 AND evidence_id=$2",
        &[&h.tenant_id, &root],
    ).unwrap().get(0);
    let (request, token) = prepare(rig, h, json!({"action":"forget","evidence_ids":[root]}));
    assert_eq!(
        structured(&accept(rig, h, request, &token))["forgotten"],
        true
    );
    record_journal(h, request);
    (args, request, reservation)
}

fn ordinary_retry_footprint(h: &mut Handle, principal: Uuid) -> (i64, i64, i64) {
    let row = h.admin.query_one(
        "SELECT (SELECT count(*) FROM control.audit_events WHERE tenant_id=$1 AND actor_id=$2
                   AND action IN ('MCP_REQUEST_FINISHED','MCP_REQUEST_DENIED','MCP_REQUEST_OUTCOME_UNKNOWN')),
                (SELECT count(*) FROM control.operation_receipts WHERE tenant_id=$1),
                (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1)",
        &[&h.tenant_id, &principal.to_string()],
    ).unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[test]
fn retry_admitted_before_retirement_gets_fixed_terminal_response() {
    run_db_fixture::<Fixture, _>(
        "retry_admitted_before_retirement_gets_fixed_terminal_response",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let (args, request, reservation) = prepare_retry_retirement(&mut h, &rig);
            let settled = ledger_settlement(&mut h, reservation);
            let footprint = ordinary_retry_footprint(&mut h, rig.principal_id);
            let tenant = h.tenant_id;
            let rt = h.rt.handle().clone();
            let (address, server) = rt.block_on(start(application(
                &h,
                rate(),
                RatePolicy::per_minute(1, 1).unwrap(),
            )));
            let mut gate = h.admin.transaction().unwrap();
            // ADR-0092 D-C: this quota-policy read is after the debit and before the receipt write transaction.
            gate.batch_execute("LOCK control.entitlement_snapshots IN ACCESS EXCLUSIVE MODE")
                .unwrap();
            let (bearer, retry_args) = (rig.bearer.clone(), args.clone());
            let retry =
                rt.spawn(async move { call_tool(address, &bearer, "remember", retry_args).await });
            let until = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let waiting: bool = gate
                    .query_one(
                        "SELECT EXISTS (SELECT FROM pg_locks
                       WHERE relation='control.entitlement_snapshots'::regclass AND NOT granted
                         AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .unwrap()
                    .get(0);
                if waiting {
                    break;
                }
                assert!(
                    !retry.is_finished() && std::time::Instant::now() < until,
                    "retry must pause after admission debit"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            maintenance.batch_execute("SET lock_timeout='2s'").unwrap();
            assert_eq!(
                purge(&mut maintenance, tenant, request).unwrap(),
                "PG_PURGED"
            );
            gate.rollback().unwrap();
            let response = rt.block_on(retry).unwrap();
            assert_retired_wire(&response);
            assert_eq!(
                ordinary_retry_footprint(&mut h, rig.principal_id),
                footprint
            );
            assert_eq!(ledger_settlement(&mut h, reservation), settled);
            let mut next = args;
            next["idempotency_key"] = json!(Uuid::now_v7());
            let capped = rt.block_on(call_tool(address, &rig.bearer, "remember", next));
            assert_eq!(capped.0, 429, "the debit predates retirement");
            server.abort();
        },
    );
}

#[test]
fn concurrent_retired_retries_have_identical_wire_body() {
    run_db_fixture::<Fixture, _>(
        "concurrent_retired_retries_have_identical_wire_body",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let (args, request, reservation) = prepare_retry_retirement(&mut h, &rig);
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(
                purge(&mut maintenance, h.tenant_id, request).unwrap(),
                "PG_PURGED"
            );
            let settled = ledger_settlement(&mut h, reservation);
            let footprint = ordinary_retry_footprint(&mut h, rig.principal_id);
            let lock = format!(
                "operation-receipt:{}:{}:workspace:{}:remember.put:{}",
                h.tenant_id,
                rig.principal_id,
                h.workspace_id,
                args["idempotency_key"].as_str().unwrap()
            );
            let rt = h.rt.handle().clone();
            let mut holder = h.admin.transaction().unwrap();
            holder
                .query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    &[&lock],
                )
                .unwrap();
            let mut changed = args.clone();
            changed["content"] = json!("changed retry content");
            let (same, different) = rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(
                        call_tool_http(rig.address, &rig.bearer, "remember", args, None),
                        call_tool_http(rig.address, &rig.bearer, "remember", changed, None)
                    )
                })
                .await
                .expect("committed retirement is visible even while the receipt lock is contended")
            });
            holder.rollback().unwrap();
            let first = parse_tool_wire(&same);
            let second = parse_tool_wire(&different);
            assert_retired_wire(&(first.0, first.1.clone()));
            assert_retired_wire(&(second.0, second.1.clone()));
            assert_eq!(first.2, second.2);
            assert_eq!(
                same.split_once("\r\n\r\n").unwrap().1.as_bytes(),
                different.split_once("\r\n\r\n").unwrap().1.as_bytes()
            );
            assert_eq!(
                ordinary_retry_footprint(&mut h, rig.principal_id),
                footprint
            );
            assert_eq!(ledger_settlement(&mut h, reservation), settled);
        },
    );
}

#[test]
fn retirement_proof_is_atomic_and_recovered_keys_close_real_retry_entries() {
    run_db_fixture::<Fixture, _>(
        "retirement_proof_is_atomic_and_recovered_keys_close_real_retry_entries",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let (args, request, reservation) = prepare_retry_retirement(&mut h, &rig);
            let settled = ledger_settlement(&mut h, reservation);
            let tenant = h.tenant_id;
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            let mut rollback = maintenance.transaction().unwrap();
            set_purge_tenant(&mut rollback, tenant).unwrap();
            assert_eq!(
                rollback
                    .query_one("SELECT control.purge_deletion_request($1)", &[&request])
                    .unwrap()
                    .get::<_, String>(0),
                "PG_PURGED"
            );
            assert_eq!(retirement_proofs(&mut h, reservation), json!([]));
            rollback.rollback().unwrap();
            assert_eq!(retirement_proofs(&mut h, reservation), json!([]));
            assert_eq!(ledger_settlement(&mut h, reservation), settled);

            assert_eq!(
                purge(&mut maintenance, tenant, request).unwrap(),
                "PG_PURGED"
            );
            let proofs = retirement_proofs(&mut h, reservation);
            assert_eq!(proofs.as_array().unwrap().len(), 1);
            let proof = &proofs[0];
            assert_eq!(proof["deletion_request"], json!(request));
            assert_eq!(proof["principal_id"], json!(rig.principal_id));
            assert_eq!(proof["scope_id"], json!(h.workspace_id));
            assert_eq!(proof["idempotency_key"], args["idempotency_key"]);
            assert_eq!(proof["units"], settled[1]["units"]);
            assert_eq!(proof["finished_at"], settled[1]["finished_at"]);
            assert!(proof.get("request_fingerprint").is_none());
            assert_eq!(ledger_settlement(&mut h, reservation), settled);
            assert_eq!(
                purge(&mut maintenance, tenant, request).unwrap(),
                "PG_ALREADY_PURGED"
            );
            assert_eq!(retirement_proofs(&mut h, reservation), proofs);
            assert_recovered_retry(&mut h, &rig, args, reservation, proof);
        },
    );
}

fn retirement_proofs(h: &mut Handle, reservation: Uuid) -> Value {
    h.admin
        .query_one(
            "SELECT COALESCE(jsonb_agg(to_jsonb(p)), '[]'::jsonb)
             FROM control.erasure_retirement_proofs p WHERE reservation_id=$1",
            &[&reservation],
        )
        .unwrap()
        .get(0)
}

fn assert_recovered_retry(
    h: &mut Handle,
    rig: &Rig,
    mut args: Value,
    reservation: Uuid,
    proof: &Value,
) {
    let usage_key: Uuid = serde_json::from_value(proof["request_id"].clone()).unwrap();
    let mut fixture = h.admin.transaction().unwrap();
    fixture.execute(
        "INSERT INTO control.recovered_operation_keys
         SELECT tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key, retirement_event
           FROM control.erasure_retirement_proofs WHERE reservation_id=$1",
        &[&reservation],
    ).unwrap();
    fixture.execute(
        "INSERT INTO control.recovered_usage_keys
         SELECT tenant_id, request_id, principal_id, operation, scope_kind, scope_id, reservation_id, retirement_event
           FROM control.erasure_retirement_proofs WHERE reservation_id=$1",
        &[&reservation],
    ).unwrap();
    // ADR-0121 D-E.1: reproduce the absence of the C7-excluded tables for this test pair.
    assert_eq!(
        fixture
            .execute(
                "DELETE FROM control.operation_receipts WHERE reservation_id=$1",
                &[&reservation],
            )
            .unwrap(),
        1
    );
    assert_eq!(
        fixture
            .execute(
                "DELETE FROM control.usage_reservations WHERE reservation_id=$1",
                &[&reservation],
            )
            .unwrap(),
        1
    );
    fixture.commit().unwrap();

    let footprint = ordinary_retry_footprint(h, rig.principal_id);
    assert_retired_wire(&h.rt.block_on(call_tool(
        rig.address,
        &rig.bearer,
        "remember",
        args.clone(),
    )));
    assert_retired_reserve(h, rig, usage_key, &"c".repeat(64));
    assert_eq!(ordinary_retry_footprint(h, rig.principal_id), footprint);

    args["idempotency_key"] = json!(Uuid::now_v7());
    let next =
        h.rt.block_on(call_tool(rig.address, &rig.bearer, "remember", args));
    assert_eq!(next.0, 200);
    assert!(structured(&next).get("evidence_id").is_some());
}

fn assert_closed_retirement_marker(
    h: &mut Handle,
    maintenance: &mut postgres::Client,
    request: Uuid,
) {
    assert_eq!(
        h.admin
            .execute(
                "UPDATE ops.deletion_plan_steps SET detail='REQUEST_FINGERPRINT_PENDING'
         WHERE deletion_request_id=$1 AND step='AUTHORITY_ROWS' AND detail IS NULL",
                &[&request],
            )
            .unwrap(),
        1
    );
    assert_owner_completion_boundary(h, request, true);
    assert_eq!(
        purge(maintenance, h.tenant_id, request).unwrap(),
        "PG_ALREADY_PURGED"
    );
    assert_owner_completion_boundary(h, request, false);
    let tenant = h.tenant_id;
    let events: Value = h.admin.query_one(
        "SELECT jsonb_agg(jsonb_build_array(before_fingerprint,after_fingerprint,metadata))
           FROM control.audit_events WHERE tenant_id=$1 AND request_id=$2 AND action='REQUEST_FINGERPRINT_RETIRED'",
        &[&tenant,&request.to_string()],
    ).unwrap().get(0);
    assert_eq!(
        events,
        json!([[null, null, {}]]),
        "repeat emits no additional event or payload"
    );
}

fn assert_retired_wire(response: &(u16, Value)) {
    assert_eq!(response.0, 409, "{response:?}");
    refused(response, "CONFLICT");
    assert_eq!(
        response.1["result"]["structuredContent"]["message"],
        "Request key retired."
    );
}

fn ledger_settlement(h: &mut Handle, reservation: Uuid) -> Value {
    h.admin
        .query_one(
            "SELECT jsonb_build_array(
            to_jsonb(r) - ARRAY['request_fingerprint','fingerprint_retired_by','evidence_id'],
            to_jsonb(u) - ARRAY['request_fingerprint','fingerprint_retired_by'],
            (SELECT jsonb_agg(to_jsonb(w) ORDER BY w.window_start) FROM control.quota_windows w
              WHERE w.tenant_id=r.tenant_id))
         FROM control.operation_receipts r
         JOIN control.usage_reservations u ON u.reservation_id=r.reservation_id
         WHERE r.reservation_id=$1",
            &[&reservation],
        )
        .unwrap()
        .get(0)
}

fn assert_retirement_permission_and_rollback(h: &mut Handle, reservation: Uuid, request: Uuid) {
    let tenant = h.tenant_id;
    let mut gateway = purge_connection("HUMAUX_GATEWAY_PG_DSN");
    let error = purge(&mut gateway, tenant, request).unwrap_err();
    assert_eq!(error.code().unwrap().code(), "42501");
    let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
    assert_eq!(
        purge(&mut maintenance, Uuid::now_v7(), request).unwrap(),
        "REQUEST_NOT_ELIGIBLE"
    );
    let mut txn = maintenance.transaction().unwrap();
    set_purge_tenant(&mut txn, tenant).unwrap();
    let error = txn.execute(
        "UPDATE control.usage_reservations SET request_fingerprint=NULL WHERE reservation_id=$1",
        &[&reservation],
    ).unwrap_err();
    assert_eq!(error.code().unwrap().code(), "42501");
    txn.rollback().unwrap();

    let mut txn = h.admin.transaction().unwrap();
    // dep: PostgreSQL(role_maintenance) — call the public purge with its deployed privileges.
    txn.batch_execute(
        "REVOKE EXECUTE ON FUNCTION private.purge_evidence_closure(uuid) FROM role_migration_owner;
         SET LOCAL ROLE role_maintenance",
    )
    .unwrap();
    set_purge_tenant(&mut txn, tenant).unwrap();
    let error = txn.query_one(PURGE_MEMORY, &[&request]).unwrap_err();
    let denied = error.as_db_error().unwrap();
    assert_eq!(denied.code().code(), "42501");
    assert_eq!(
        denied.message(),
        "permission denied for function purge_evidence_closure"
    );
    eprintln!(
        "revoked owner EXECUTE: {} {}",
        denied.code().code(),
        denied.message()
    );
    txn.rollback().unwrap();

    assert_unproved_retirement_pairs(h, reservation, request);

    // ADR-0092 D-C: a fault between the writes must roll back the first update and the event.
    let mut txn = h.admin.transaction().unwrap();
    txn.batch_execute(
        "CREATE FUNCTION pg_temp.reject_retirement_second_write() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN
            IF NEW.fingerprint_retired_by IS NOT NULL THEN RAISE SQLSTATE 'P0325'; END IF;
            RETURN NEW;
          END $$;
         CREATE TRIGGER ledger_retire_second_write_fault BEFORE UPDATE ON control.usage_reservations
           FOR EACH ROW EXECUTE FUNCTION pg_temp.reject_retirement_second_write()",
    ).unwrap();
    set_purge_tenant(&mut txn, tenant).unwrap();
    // dep: PostgreSQL(role_maintenance) — execute with the deployed maintenance privilege.
    txn.batch_execute("SET LOCAL ROLE role_maintenance")
        .unwrap();
    let outcome: String = txn.query_one(PURGE_MEMORY, &[&request]).unwrap().get(0);
    assert_eq!(outcome, "PG_HOLD");
    // dep: PostgreSQL(owner) — inspect the rolled-back rows and event.
    txn.batch_execute("RESET ROLE").unwrap();
    let state: Value = txn.query_one(
        "SELECT jsonb_build_array(r.request_fingerprint IS NOT NULL,u.request_fingerprint IS NOT NULL,
            (SELECT count(*) FROM control.audit_events
              WHERE tenant_id=r.tenant_id AND request_id=$2 AND action='REQUEST_FINGERPRINT_RETIRED'))
         FROM control.operation_receipts r JOIN control.usage_reservations u USING (reservation_id)
         WHERE reservation_id=$1",
        &[&reservation,&request.to_string()],
    ).unwrap().get(0);
    assert_eq!(
        state,
        json!([true, true, 0]),
        "failed second update leaves both hashes and zero events"
    );
    txn.rollback().unwrap();
}

fn assert_unproved_retirement_pairs(h: &mut Handle, reservation: Uuid, request: Uuid) {
    let tenant = h.tenant_id;
    for (fault, statement) in [
        (
            "principal",
            "UPDATE control.usage_reservations SET principal_id=uuidv7() WHERE reservation_id=$1",
        ),
        (
            "operation",
            "UPDATE control.usage_reservations SET operation='memory.note_put' WHERE reservation_id=$1",
        ),
        (
            "request binding",
            "UPDATE control.usage_reservations SET request_id=uuidv7() WHERE reservation_id=$1",
        ),
        (
            "scope",
            "UPDATE control.operation_receipts SET scope_kind='tenant',scope_id=tenant_id,workspace_id=NULL WHERE reservation_id=$1",
        ),
        (
            "settlement",
            "UPDATE control.usage_reservations SET status='RELEASED' WHERE reservation_id=$1",
        ),
        (
            "legacy evidence binding",
            "UPDATE control.operation_receipts SET evidence_id=NULL WHERE reservation_id=$1",
        ),
        (
            "shared association",
            "WITH another AS (
                INSERT INTO control.usage_reservations
                SELECT (jsonb_populate_record(NULL::control.usage_reservations,to_jsonb(u) ||
                        jsonb_build_object('reservation_id',uuidv7(),'request_id',uuidv7()))).*
                  FROM control.usage_reservations u WHERE u.reservation_id=$1
                RETURNING reservation_id,request_id
             )
             INSERT INTO control.operation_receipts
             SELECT (jsonb_populate_record(NULL::control.operation_receipts,to_jsonb(r) ||
                     jsonb_build_object('reservation_id',a.reservation_id,'request_id',a.request_id,
                                        'idempotency_key',uuidv7()::text))).*
               FROM control.operation_receipts r CROSS JOIN another a WHERE r.reservation_id=$1",
        ),
    ] {
        let mut txn = h.admin.transaction().unwrap();
        txn.batch_execute("SET LOCAL session_replication_role = replica")
            .unwrap();
        assert_eq!(txn.execute(statement, &[&reservation]).unwrap(), 1);
        txn.batch_execute("SET LOCAL session_replication_role = origin")
            .unwrap();
        set_purge_tenant(&mut txn, tenant).unwrap();
        // dep: PostgreSQL(role_maintenance) — use the production door on the invalid pair.
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .unwrap();
        let outcome: String = txn.query_one(PURGE_MEMORY, &[&request]).unwrap().get(0);
        assert_eq!(
            outcome, "PG_HOLD",
            "{fault} does not establish retirement authority"
        );
        let unchanged: bool = txn.query_one(
            "SELECT r.request_fingerprint IS NOT NULL AND u.request_fingerprint IS NOT NULL
               FROM control.operation_receipts r JOIN control.usage_reservations u USING (reservation_id)
              WHERE reservation_id=$1",
            &[&reservation],
        ).unwrap().get(0);
        assert!(unchanged, "{fault} must leave both fingerprints");
        txn.rollback().unwrap();
    }
}

fn assert_completion_fingerprint_faults(
    h: &mut Handle,
    request: Uuid,
    reservation: Uuid,
    old: &str,
) {
    let tenant = h.tenant_id;
    for fault in ["half-retired", "unproved"] {
        let mut txn = h.admin.transaction().unwrap();
        txn.batch_execute("SET LOCAL session_replication_role = replica")
            .unwrap();
        match fault {
            "half-retired" => {
                assert_eq!(txn.execute(
                    "UPDATE control.usage_reservations
                     SET request_fingerprint=$2,fingerprint_retired_by=NULL WHERE reservation_id=$1",
                    &[&reservation,&old],
                ).unwrap(), 1);
            }
            _ => {
                let unknown = Uuid::now_v7();
                for statement in [
                    "UPDATE control.operation_receipts SET fingerprint_retired_by=$2 WHERE reservation_id=$1",
                    "UPDATE control.usage_reservations SET fingerprint_retired_by=$2 WHERE reservation_id=$1",
                ] {
                    assert_eq!(
                        txn.execute(statement, &[&reservation, &unknown]).unwrap(),
                        1
                    );
                }
            }
        }
        txn.batch_execute("SET LOCAL session_replication_role = origin")
            .unwrap();
        set_purge_tenant(&mut txn, tenant).unwrap();
        // dep: PostgreSQL(role_migration_owner) — exercise the original completion trigger.
        txn.batch_execute("SET LOCAL ROLE role_migration_owner")
            .unwrap();
        let rejected = txn.execute(
            "UPDATE control.deletion_requests SET state='COMPLETED',completed_at=clock_timestamp() WHERE deletion_request_id=$1",
            &[&request],
        ).unwrap_err();
        assert_eq!(rejected.code().unwrap().code(), "23514", "{fault}");
        txn.rollback().unwrap();
    }
    assert_owner_completion_boundary(h, request, false);
    for statement in [
        "UPDATE control.operation_receipts
         SET request_fingerprint=repeat('0',64), fingerprint_retired_by=NULL WHERE reservation_id=$1",
        "UPDATE control.usage_reservations
         SET request_fingerprint=repeat('0',64), fingerprint_retired_by=NULL WHERE reservation_id=$1",
        "UPDATE control.usage_reservations SET units=units+1 WHERE reservation_id=$1",
    ] {
        let mut txn = h.admin.transaction().unwrap();
        set_purge_tenant(&mut txn, tenant).unwrap();
        // dep: PostgreSQL(role_migration_owner) — exercise the immutable settled row guard.
        txn.batch_execute("SET LOCAL ROLE role_migration_owner")
            .unwrap();
        let refused = txn.execute(statement, &[&reservation]).unwrap_err();
        assert_eq!(refused.code().unwrap().code(), "23514", "{statement}");
        txn.rollback().unwrap();
    }
}

fn usage_workspace(h: &Handle) -> Option<humaux_domain::ids::WorkspaceId> {
    Some(humaux_domain::ids::WorkspaceId(h.workspace_id))
}

fn minted_usage_dispatch(
    h: &Handle,
    rig: &Rig,
    operation: &str,
) -> humaux_adapters::quota_repo::ServerUsageDispatch {
    humaux_adapters::quota_repo::ServerUsageDispatch::mint(
        &matching_usage_scope(h, rig),
        usage_workspace(h),
        operation,
    )
    .unwrap()
}

fn recovered_usage_dispatch(
    h: &Handle,
    rig: &Rig,
    request: Uuid,
) -> humaux_adapters::quota_repo::ServerUsageDispatch {
    h.rt.block_on(humaux_adapters::quota_repo::ServerUsageDispatch::recover(
        &h.runtime,
        &matching_usage_scope(h, rig),
        request,
    ))
    .unwrap()
}

fn persisted_usage_metadata(
    h: &mut Handle,
    request: Uuid,
) -> (String, Option<humaux_domain::ids::WorkspaceId>) {
    if let Some(row) = h
        .admin
        .query_opt(
            "SELECT operation, scope_kind, scope_id
               FROM control.recovered_usage_keys WHERE tenant_id=$1 AND request_id=$2",
            &[&h.tenant_id, &request],
        )
        .unwrap()
    {
        return persisted_scope_metadata(row.get(0), row.get(1), row.get(2));
    }
    let row = h
        .admin
        .query_one(
            "SELECT u.operation, r.scope_kind, r.scope_id
               FROM control.usage_reservations u
               LEFT JOIN control.operation_receipts r
                 ON (r.tenant_id, r.reservation_id) = (u.tenant_id, u.reservation_id)
              WHERE u.tenant_id=$1 AND u.request_id=$2",
            &[&h.tenant_id, &request],
        )
        .unwrap();
    match (
        row.get::<_, Option<String>>(1),
        row.get::<_, Option<Uuid>>(2),
    ) {
        (Some(scope_kind), Some(scope_id)) => {
            persisted_scope_metadata(row.get(0), scope_kind, scope_id)
        }
        _ => (row.get(0), None),
    }
}

fn persisted_scope_metadata(
    operation: String,
    scope_kind: String,
    scope_id: Uuid,
) -> (String, Option<humaux_domain::ids::WorkspaceId>) {
    let workspace_id = match scope_kind.as_str() {
        "workspace" => Some(humaux_domain::ids::WorkspaceId(scope_id)),
        "tenant" => None,
        other => panic!("unexpected persisted usage scope_kind {other}"),
    };
    (operation, workspace_id)
}

fn matching_usage_scope(h: &Handle, rig: &Rig) -> humaux_domain::identity::AuthorizationScope {
    humaux_domain::identity::AuthorizationScope::new(
        h.auth.tenant_id(),
        humaux_domain::identity::PrincipalId(rig.principal_id),
        h.auth.user_id(),
        h.auth.allowed_workspace_ids().clone(),
    )
}

fn redispatch_usage(
    h: &Handle,
    auth: &humaux_domain::identity::AuthorizationScope,
    original: &humaux_adapters::quota_repo::ServerUsageDispatch,
    digest: &str,
) -> Result<humaux_adapters::quota_repo::UsageRedispatch, humaux_domain::error::ErrorCode> {
    h.rt.block_on(humaux_adapters::quota_repo::redispatch_usage_key(
        &h.runtime,
        auth,
        original,
        digest,
        Duration::from_secs(60),
    ))
}

fn usage_ledger_counts(h: &mut Handle) -> (i64, i64, i64, i64) {
    let row = h
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1),
                    (SELECT count(*) FROM control.operation_receipts WHERE tenant_id=$1),
                    (SELECT COALESCE(sum(reserved+consumed),0)::bigint FROM control.quota_windows WHERE tenant_id=$1),
                    (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1 AND status='RESERVED')",
            &[&h.tenant_id],
        )
        .unwrap();
    (row.get(0), row.get(1), row.get(2), row.get(3))
}

fn assert_retired_reserve(h: &mut Handle, rig: &Rig, request: Uuid, fingerprint: &str) {
    use humaux_adapters::quota_repo::UsageRedispatch;
    use humaux_domain::{
        error::ErrorCode,
        identity::{AuthorizationScope, BoundedSet},
    };
    let matching = matching_usage_scope(h, rig);
    let original = recovered_usage_dispatch(h, rig, request);
    let (operation, workspace_id) = persisted_usage_metadata(h, request);
    assert_eq!(original.operation(), operation);
    assert_eq!(original.workspace_id(), workspace_id);
    let different = "b".repeat(64);
    let before = usage_ledger_counts(h);
    for digest in [fingerprint, &different] {
        assert!(matches!(
            redispatch_usage(h, &matching, &original, digest),
            Ok(UsageRedispatch::Retired)
        ));
    }
    let foreign_principal = recovered_usage_dispatch(h, rig, request);
    assert_eq!(
        redispatch_usage(h, &h.auth, &foreign_principal, fingerprint).unwrap_err(),
        ErrorCode::Forbidden
    );
    let revoked_workspace = AuthorizationScope::new(
        matching.tenant_id(),
        matching.principal(),
        matching.user_id(),
        BoundedSet::new([]).unwrap(),
    );
    assert_eq!(
        h.rt.block_on(humaux_adapters::quota_repo::ServerUsageDispatch::recover(
            &h.runtime,
            &revoked_workspace,
            request,
        ))
        .unwrap_err(),
        ErrorCode::Forbidden
    );
    assert_eq!(usage_ledger_counts(h), before);
}

fn assert_internal_usage_redispatch(h: &mut Handle, rig: &Rig, retired: Uuid, fingerprint: &str) {
    use humaux_domain::{
        error::ErrorCode,
        identity::{AuthorizationScope, BoundedSet},
        ids::TenantId,
    };
    let matching = matching_usage_scope(h, rig);
    let occupied = recovered_usage_dispatch(h, rig, retired);
    let unoccupied = minted_usage_dispatch(h, rig, "remember.put");
    let before = usage_ledger_counts(h);

    let foreign_tenant = AuthorizationScope::new(
        TenantId(Uuid::now_v7()),
        matching.principal(),
        matching.user_id(),
        matching.allowed_workspace_ids().clone(),
    );
    let revoked_workspace = AuthorizationScope::new(
        matching.tenant_id(),
        matching.principal(),
        matching.user_id(),
        BoundedSet::new([]).unwrap(),
    );
    let unauthorized = [
        (&h.auth, ErrorCode::Forbidden),
        (&foreign_tenant, ErrorCode::TenantBoundary),
        (&revoked_workspace, ErrorCode::Forbidden),
    ];

    let mut locked = h.admin.transaction().unwrap();
    locked
        .batch_execute(
            "LOCK control.usage_reservations, control.recovered_usage_keys, control.quota_windows
             IN ACCESS EXCLUSIVE MODE",
        )
        .unwrap();
    for (auth, expected) in unauthorized {
        for original in [&occupied, &unoccupied] {
            let denied = h.rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(2),
                    humaux_adapters::quota_repo::redispatch_usage_key(
                        &h.runtime,
                        auth,
                        original,
                        fingerprint,
                        Duration::from_secs(60),
                    ),
                )
                .await
                .expect("unauthorized redispatch must not wait for ledger lookup")
            });
            assert_eq!(denied.unwrap_err(), expected);
        }
    }
    locked.rollback().unwrap();
    assert_eq!(usage_ledger_counts(h), before);

    assert_gateway_src_cannot_redispatch();
}

fn assert_gateway_src_cannot_redispatch() {
    let root = std::path::Path::new(file!())
        .parent()
        .and_then(|tests| tests.parent())
        .map(|pkg| pkg.join("src"))
        .filter(|path| path.is_dir())
        .unwrap_or_else(|| std::path::PathBuf::from("src"));
    let mut stack = vec![root];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            scanned += 1;
            assert!(
                !src.contains("redispatch_usage_key") && !src.contains("ServerUsageDispatch"),
                "HTTP/gateway production code must not call redispatch_usage_key or construct ServerUsageDispatch: {}",
                path.display()
            );
        }
    }
    assert!(scanned > 0, "gateway src scan found no Rust files");
}

fn assert_active_usage_redispatch(h: &mut Handle, rig: &Rig) {
    use humaux_adapters::quota_repo::{UsageRedispatch, finish_reservation};
    let matching = matching_usage_scope(h, rig);
    let active = minted_usage_dispatch(h, rig, "remember.put");
    let created = redispatch_usage(h, &matching, &active, &"a".repeat(64)).unwrap();
    let UsageRedispatch::Created(lease) = created else {
        panic!("active usage key must reserve once: {created:?}");
    };
    let recovered = humaux_adapters::quota_repo::ServerUsageDispatch::from_reservation(
        &matching,
        &lease,
        usage_workspace(h),
        "remember.put",
    )
    .unwrap();
    assert_eq!(recovered.request_id(), active.request_id());
    assert!(matches!(
        redispatch_usage(h, &matching, &recovered, &"a".repeat(64)),
        Ok(UsageRedispatch::Existing(_))
    ));
    h.rt.block_on(finish_reservation(&h.runtime, &matching, &lease, false))
        .unwrap();
}

fn assert_http_retired_rate_order(h: &mut Handle, rig: &Rig, put: &Value) {
    let rt = h.rt.handle().clone();
    let one = RatePolicy::per_minute(1, 1).unwrap();
    let (address, server) = rt.block_on(start(application(h, one, rate())));
    let (status, body, headers) = rt.block_on(call_tool_wire(
        address,
        &rig.bearer,
        "remember",
        put.clone(),
        None,
    ));
    assert_retired_wire(&(status, body));
    assert!(
        headers
            .iter()
            .all(|header| !header.starts_with("retry-after:"))
    );
    let mut blocked = h.admin.transaction().unwrap();
    blocked
        .batch_execute("LOCK control.operation_receipts IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    let exhausted = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(2),
            call_tool(address, &rig.bearer, "remember", put.clone()),
        )
        .await
        .expect("IP denial precedes every receipt lookup")
    });
    blocked.rollback().unwrap();
    assert_eq!(exhausted.0, 429, "{exhausted:?}");
    assert_eq!(exhausted.1["raw"], "RATE_LIMITED");
    server.abort();

    let (address, server) = rt.block_on(start(application(h, rate(), one)));
    let retired = rt.block_on(call_tool(address, &rig.bearer, "remember", put.clone()));
    assert_retired_wire(&retired);
    let mut fresh = put.clone();
    fresh["idempotency_key"] = json!(Uuid::now_v7());
    let admitted = rt.block_on(call_tool(address, &rig.bearer, "remember", fresh));
    assert!(structured(&admitted).get("evidence_id").is_some());
    server.abort();
}

fn assert_http_retired_admission(h: &mut Handle, rig: &Rig, put: &Value, usage_key: Uuid) {
    let rt = h.rt.handle().clone();
    let unoccupied = Uuid::now_v7();
    let operation_keys = [Uuid::now_v7(), Uuid::now_v7()];
    for (operation_key, supplied) in operation_keys.into_iter().zip([usage_key, unoccupied]) {
        let mut fresh = put.clone();
        fresh["idempotency_key"] = json!(operation_key);
        let (status, body, _) = rt.block_on(call_tool_wire(
            rig.address,
            &rig.bearer,
            "remember",
            fresh,
            Some(supplied),
        ));
        assert!(structured(&(status, body)).get("evidence_id").is_some());
    }
    let keys: Vec<Uuid> = h.admin.query(
        "SELECT request_id FROM control.operation_receipts WHERE tenant_id=$1 AND idempotency_key=ANY($2)",
        &[&h.tenant_id,&operation_keys.map(|key| key.to_string()).to_vec()],
    ).unwrap().into_iter().map(|row| row.get(0)).collect();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    assert!(
        !keys.contains(&usage_key) && !keys.contains(&unoccupied),
        "HTTP must mint fresh usage keys"
    );

    let mut unoccupied_receipt = put.clone();
    unoccupied_receipt["idempotency_key"] = json!(Uuid::now_v7());
    let mut foreign_handle = Fixture::isolate().unwrap();
    let foreign = Rig::new(&mut foreign_handle);
    let mut wrong_scope = put.clone();
    wrong_scope["workspace_id"] = json!(Uuid::now_v7());
    let mut wrong_scope_control = wrong_scope.clone();
    wrong_scope_control["idempotency_key"] = unoccupied_receipt["idempotency_key"].clone();
    let mut txn = h.admin.transaction().unwrap();
    // dep: PostgreSQL(owner) — deny lookup even when the receipt table cannot be read.
    txn.batch_execute("LOCK control.operation_receipts IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    for (bearer, args, control) in [
        ("Bearer invalid", put.clone(), unoccupied_receipt.clone()),
        (&foreign.bearer, put.clone(), unoccupied_receipt.clone()),
        (&rig.bearer, wrong_scope, wrong_scope_control),
    ] {
        let denied = |args| {
            rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(2),
                    call_tool_wire(rig.address, bearer, "remember", args, None),
                )
                .await
                .expect("denial must not wait for receipt lookup")
            })
        };
        let retired_denial = denied(args);
        assert_eq!(retired_denial, denied(control));
        assert!(matches!(retired_denial.0, 401 | 403), "{retired_denial:?}");
    }
    txn.rollback().unwrap();
}

fn assert_retired_fingerprint_census(h: &mut Handle, root: Uuid, request: Uuid) {
    let remaining: Value = h.admin.query_one(
        "SELECT jsonb_build_array(
            (SELECT detail FROM ops.deletion_plan_steps WHERE deletion_request_id=$2 AND step='AUTHORITY_ROWS'),
            EXISTS (SELECT FROM control.operation_receipts r
              JOIN ops.outbox o USING (tenant_id,commit_seq)
              JOIN control.usage_reservations u
                ON (u.tenant_id,u.reservation_id)=(r.tenant_id,r.reservation_id)
             WHERE o.evidence_id=$1 AND r.evidence_id IS NULL
               AND r.request_fingerprint IS NULL AND u.request_fingerprint IS NULL AND u.status='CONSUMED'
               AND r.fingerprint_retired_by IS NOT NULL AND r.fingerprint_retired_by=u.fingerprint_retired_by),
            EXISTS (SELECT FROM private.event_identity WHERE event_id=$1)
        )", &[&root,&request],
    ).unwrap().get(0);
    assert_eq!(remaining, json!([null, true, true]));
}

#[test]
fn evidence_closure_pending_fingerprint_blocks_owner_completion() {
    for pending in [true, false] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_pending_fingerprint_blocks_owner_completion",
            |mut h| {
                pg19(&mut h);
                let rig = Rig::new(&mut h);
                let root = if pending {
                    let put = json!({"action":"put", "content":"r70 completion guard fixture",
                        "visibility_class":"USER_PRIVATE", "workspace_id":h.workspace_id,
                        "idempotency_key":Uuid::new_v4()});
                    let accepted =
                        h.rt.block_on(call_tool(rig.address, &rig.bearer, "remember", put));
                    serde_json::from_value(structured(&accepted)["evidence_id"].clone()).unwrap()
                } else {
                    let memory = unbound_memory(&mut h, "r70 completion control");
                    let root = private_root(&mut h, &rig, memory);
                    attest_fixture_derivation(&mut h, memory, root);
                    root
                };
                let (request, token) =
                    prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
                assert_eq!(
                    structured(&accept(&rig, &h, request, &token))["forgotten"],
                    true
                );
                assert_owner_completion_boundary(&mut h, request, pending);
                record_journal(&h, request);
                let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
                assert_eq!(
                    purge(&mut maintenance, h.tenant_id, request).unwrap(),
                    "PG_PURGED"
                );
                let detail: Option<String> = h.admin.query_one(
                    "SELECT detail FROM ops.deletion_plan_steps WHERE deletion_request_id=$1 AND step='AUTHORITY_ROWS'",
                    &[&request],
                ).unwrap().get(0);
                assert_eq!(detail, None);
                assert_owner_completion_boundary(&mut h, request, false);
            },
        );
    }
}

#[track_caller]
fn assert_owner_completion_boundary(h: &mut Handle, request: Uuid, pending: bool) {
    let before = request_state(h, request);
    let tenant = h.tenant_id;
    let mut txn = h.admin.transaction().unwrap();
    set_purge_tenant(&mut txn, tenant).unwrap();
    // dep: PostgreSQL(role_migration_owner) — production identity in a rollback-only completion fixture.
    txn.batch_execute("SET LOCAL ROLE role_migration_owner")
        .unwrap();
    txn.query_one(
        "SELECT set_config('humaux.evidence_purge_request',$1,true)",
        &[&Uuid::new_v4().to_string()],
    )
    .unwrap();
    for state in ["COMPLETED", "PARTIAL_CANNOT_ERASE", "FAILED"] {
        let mut attempt = txn.transaction().unwrap();
        let outcome = attempt.execute(
            "UPDATE control.deletion_requests SET state=$2,completed_at=clock_timestamp() WHERE deletion_request_id=$1",
            &[&request,&state],
        );
        if pending || state == "COMPLETED" {
            let denial = outcome
                .as_ref()
                .err()
                .and_then(postgres::Error::as_db_error);
            let detail = (!pending).then_some("SECOND_RECEIPT_PROOF_MISSING");
            assert_eq!(
                denial.map(|e| (e.code().code(), e.message(), e.detail())),
                Some(("23514", "deletion request cannot be completed", detail)),
                "owner UPDATE to {state} must honor fingerprint and second-receipt proofs"
            );
        } else {
            assert_eq!(
                outcome.unwrap(),
                1,
                "the no-pending control reaches {state}"
            );
        }
        attempt.rollback().unwrap();
    }
    txn.rollback().unwrap();
    assert_eq!(request_state(h, request), before);
}

#[test]
fn evidence_closure_purge_refuses_withdrawn_root_proof() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_purge_refuses_withdrawn_root_proof",
        |mut h| {
            pg19(&mut h);
            let memory = unbound_memory(&mut h, "ec3 withdrawn root proof");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            attest_fixture_derivation(&mut h, memory, root);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            record_journal(&h, request);
            assert_eq!(h.admin.execute(
            "UPDATE private.evidence_objects SET origin_principal_id=NULL WHERE evidence_id=$1",
            &[&root],
        ).unwrap(), 1);
            let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(purge(&mut conn, h.tenant_id, request).unwrap(), "PG_HOLD");
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
            let pending: bool = h.admin.query_one(
            "SELECT EXISTS(SELECT FROM private.evidence_objects WHERE evidence_id=$1 AND payload_sha256 IS NOT NULL)
              AND EXISTS(SELECT FROM private.memory_records WHERE memory_id=$2 AND status='revoked')",
            &[&root,&memory],
        ).unwrap().get(0);
            assert!(
                pending,
                "withdrawn root authority leaves the entire frozen payload pending"
            );
        },
    );
}

#[test]
fn evidence_closure_purge_checks_live_census_on_replay() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_purge_checks_live_census_on_replay",
        |mut h| {
            pg19(&mut h);
            let memory = unbound_memory(&mut h, "ec3 stale authority step");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            record_journal(&h, request);
            let tenant = h.tenant_id;
            let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            let mut txn = conn.transaction().unwrap();
            set_purge_tenant(&mut txn, tenant).unwrap();
            let recorded: bool = txn.query_one(
            "SELECT ops.record_deletion_plan_step($1,$2,'AUTHORITY_ROWS',2::smallint,'DONE',NULL)",
            &[&request,&tenant],
        ).unwrap().get(0);
            assert!(recorded);
            let attempted: String = txn.query_one(PURGE_MEMORY, &[&request]).unwrap().get(0);
            assert_eq!(
                attempted, "PG_HOLD",
                "a step receipt cannot stand in for live census"
            );
            txn.rollback().unwrap();
            assert_eq!(physical_memory(&mut h, tenant), [memory]);
        },
    );
}

#[test]
fn evidence_closure_purge_marker_confers_no_runtime_write() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_purge_marker_confers_no_runtime_write",
        |mut h| {
            pg19(&mut h);
            let memory = unbound_memory(&mut h, "ec3 marker");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            let (request, _) = prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            for role_dsn in ["HUMAUX_GATEWAY_PG_DSN", "HUMAUX_MAINTENANCE_PG_DSN"] {
                let mut conn = purge_connection(role_dsn);
                let mut txn = conn.transaction().unwrap();
                set_purge_tenant(&mut txn, h.tenant_id).unwrap();
                txn.query_one(
                    "SELECT set_config('humaux.evidence_purge_request',$1,true)",
                    &[&request.to_string()],
                )
                .unwrap();
                assert_eq!(
                    txn.execute(
                        "DELETE FROM private.evidence_objects WHERE evidence_id=$1",
                        &[&root]
                    )
                    .unwrap_err()
                    .code(),
                    Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
                );
                txn.rollback().unwrap();
            }
            let mut conn = purge_connection("HUMAUX_GATEWAY_PG_DSN");
            let mut txn = conn.transaction().unwrap();
            set_purge_tenant(&mut txn, h.tenant_id).unwrap();
            txn.query_one(
                "SELECT set_config('humaux.evidence_purge_request',$1,true)",
                &[&request.to_string()],
            )
            .unwrap();
            let denial = txn
                .execute(
                    "INSERT INTO private.evidence_objects (tenant_id) VALUES ($1)",
                    &[&h.tenant_id],
                )
                .unwrap_err();
            assert_eq!(
                denial.code(),
                Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
            );
            assert_eq!(
                denial.as_db_error().unwrap().message(),
                "Evidence erasure requires the purge owner"
            );
            txn.rollback().unwrap();
            assert_anchor_guard_rejects_runtime_update(&mut h, root, request);
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(
                purge(&mut maintenance, h.tenant_id, request).unwrap(),
                "REQUEST_NOT_ELIGIBLE"
            );
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        },
    );
}

fn assert_anchor_guard_rejects_runtime_update(h: &mut Handle, root: Uuid, request: Uuid) {
    // dep: PostgreSQL(owner) — the throwaway table isolates the production trigger from relation ACLs.
    let mut probe = h.admin.transaction().unwrap();
    probe.batch_execute(
        "CREATE TEMP TABLE ec3_anchor_probe AS SELECT * FROM private.evidence_objects WITH NO DATA;
         CREATE TRIGGER ec3_anchor_guard BEFORE UPDATE ON pg_temp.ec3_anchor_probe
           FOR EACH ROW EXECUTE FUNCTION private.guard_erased_evidence_anchor();
         GRANT UPDATE ON pg_temp.ec3_anchor_probe TO role_gateway;",
    ).unwrap();
    assert_eq!(probe.execute(
        "INSERT INTO pg_temp.ec3_anchor_probe SELECT * FROM private.evidence_objects WHERE evidence_id=$1",
        &[&root],
    ).unwrap(), 1);
    // dep: PostgreSQL(role_gateway) — the temp grant allows UPDATE to reach the invoker trigger.
    probe.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
    probe
        .query_one(
            "SELECT set_config('humaux.evidence_purge_request',$1,true)",
            &[&request.to_string()],
        )
        .unwrap();
    let denial = probe
        .execute(
            "UPDATE pg_temp.ec3_anchor_probe SET payload_sha256=NULL",
            &[],
        )
        .unwrap_err();
    let denial = denial.as_db_error().unwrap();
    assert_eq!(
        (denial.code().code(), denial.message()),
        ("42501", "Evidence erasure requires the purge owner")
    );
    probe.rollback().unwrap();
}

#[test]
fn evidence_closure_artifact_locator_waits_for_object_bytes_receipt() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_artifact_locator_waits_for_object_bytes_receipt",
        |mut h| {
            pg19(&mut h);
            let memory = unbound_memory(&mut h, "ec3 artifact");
            let rig = Rig::new(&mut h);
            let root = private_root(&mut h, &rig, memory);
            attest_fixture_derivation(&mut h, memory, root);
            h.admin.execute("UPDATE private.evidence_objects SET evidence_kind='ARTIFACT' WHERE evidence_id=$1", &[&root]).unwrap();
            h.admin
                .execute(
                    "INSERT INTO private.artifacts (artifact_id,artifact_kind,object_locator)
             VALUES($1,'TEXT','fixture/erased-artifact')",
                    &[&root],
                )
                .unwrap();
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            record_journal(&h, request);
            let tenant = h.tenant_id;
            let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            assert_eq!(purge(&mut conn, tenant, request).unwrap(), "PG_HOLD");
            let locator: String = h
                .admin
                .query_one(
                    "SELECT object_locator FROM private.artifacts WHERE artifact_id=$1",
                    &[&root],
                )
                .unwrap()
                .get(0);
            assert_eq!(locator, "fixture/erased-artifact");
            let mut txn = conn.transaction().unwrap();
            set_purge_tenant(&mut txn, tenant).unwrap();
            let recorded: bool = txn.query_one(
            "SELECT ops.record_deletion_plan_step($1,$2,'OBJECT_BYTES',6::smallint,'DONE',NULL)",
            &[&request,&tenant],
        ).unwrap().get(0);
            assert!(recorded);
            txn.commit().unwrap();
            assert_eq!(purge(&mut conn, tenant, request).unwrap(), "PG_PURGED");
            assert!(
                h.admin
                    .query_opt(
                        "SELECT object_locator FROM private.artifacts WHERE artifact_id=$1",
                        &[&root],
                    )
                    .unwrap()
                    .is_none()
            );
        },
    );
}

#[test]
fn evidence_closure_protected_rollup_keeps_public_request_pending() {
    let mut control = None;
    for protected in [false, true] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_protected_rollup_keeps_public_request_pending",
            |mut h| {
                pg19(&mut h);
                let memory = unbound_memory(&mut h, "ec3 protected rollup source");
                let rig = Rig::new(&mut h);
                let root = private_root(&mut h, &rig, memory);
                attest_fixture_derivation(&mut h, memory, root);
                let tenant = h.tenant_id;
                let domain = h.reasoning_domain_id;
                let rollup = Uuid::new_v4();
                if protected {
                    let hidden_workspace = h.seed_workspace_with_id(Uuid::new_v4());
                    h.admin.execute(
                    "WITH run AS (
                      INSERT INTO private.memory_consolidation_runs (tenant_id,reasoning_domain_id,workspace_id)
                       VALUES($1,$2,$3) RETURNING run_id
                    ) INSERT INTO private.memory_rollups (
                       tenant_id,rollup_id,run_id,content,authority_class,visibility_class,visibility_workspace_id
                    ) SELECT $1,$4,run_id,'{}'::jsonb,'ProjectConstraint','WORKSPACE_SHARED',$3 FROM run",
                    &[&tenant,&domain,&hidden_workspace,&rollup],
                ).unwrap();
                    h.admin.execute(
                    "INSERT INTO private.memory_rollup_sources (rollup_id,memory_id,evidence_id)
                     VALUES($1,$2,$3)",
                    &[&rollup,&memory,&root],
                ).unwrap();
                }
                let (request, token) =
                    prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
                let accepted = accept(&rig, &h, request, &token);
                assert_eq!(structured(&accepted)["forgotten"], true);
                record_journal(&h, request);
                if protected {
                    let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
                    assert_eq!(purge(&mut conn, tenant, request).unwrap(), "PG_HOLD");
                }
                let state: Value = h.admin.query_one(
                "SELECT jsonb_build_array(
                    (SELECT payload_sha256 IS NOT NULL FROM private.evidence_objects WHERE evidence_id=$1),
                    (SELECT status FROM private.memory_records WHERE memory_id=$2),
                    (SELECT count(*) FROM ops.memory_lifecycle_events WHERE memory_id=$2 AND op='ERASE'),
                    (SELECT count(*) FROM ops.deletion_plan_steps WHERE deletion_request_id=$3),
                    (SELECT count(*) FROM private.memory_rollup_sources WHERE rollup_id=$4 AND memory_id=$2 AND evidence_id=$1)
                )", &[&root,&memory,&request,&rollup],
            ).unwrap().get(0);
                assert_eq!(state, json!([true, "revoked", 0, 0, u32::from(protected)]));
                refused(&get(&rig, &h, memory), "NOT_FOUND");
                let retry = accept(&rig, &h, request, &token);
                let mut receipt = structured(&accepted).clone();
                receipt["deletion_request_id"] = json!("matches request");
                let observed = (receipt, retry, request_state(&mut h, request));
                if let Some(expected) = &control {
                    assert_eq!(&observed, expected);
                } else {
                    control = Some(observed);
                }
            },
        );
    }
}

#[test]
fn evidence_closure_hidden_duplicate_derivation_keeps_public_request_pending() {
    let mut control = None;
    for duplicate in [false, true] {
        run_db_fixture::<Fixture, _>(
            "evidence_closure_hidden_duplicate_derivation_keeps_public_request_pending",
            |mut h| {
                pg19(&mut h);
                let tenant = h.tenant_id;
                let allowed = h.workspace_id;
                let memory = unbound_memory(&mut h, "identical derivation");
                h.workspace_id = h.seed_workspace_with_id(Uuid::new_v4());
                let hidden = unbound_memory(&mut h, "identical derivation");
                h.workspace_id = allowed;
                let rig = Rig::new(&mut h);
                let root = private_root(&mut h, &rig, memory);
                attest_fixture_derivation(&mut h, memory, root);
                if duplicate {
                    assert_eq!(h.admin.execute(
                        "UPDATE private.memory_evidence SET evidence_id=$1 WHERE memory_id=$2 AND role='PRIMARY'",
                        &[&root,&hidden],
                    ).unwrap(), 1);
                    attest_fixture_derivation(&mut h, hidden, root);
                }
                refused(&get(&rig, &h, hidden), "NOT_FOUND");
                let (request, token) =
                    prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
                let accepted = accept(&rig, &h, request, &token);
                assert_eq!(structured(&accepted)["forgotten"], true);
                assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
                record_journal(&h, request);
                let before = duplicate_derivation_state(&mut h, memory, hidden);
                assert_eq!(before[0][0], before[1][0], "both payloads are identical");
                assert_eq!(before[0][1], before[1][1], "both types are identical");
                if duplicate {
                    assert_eq!(before[0][2], before[1][2], "both use the same source");
                    assert_ne!(before[0][3], Value::Null, "live identity is attested");
                    assert_eq!(before[0][3], before[1][3], "both derive the same identity");
                    let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
                    assert_eq!(purge(&mut conn, tenant, request).unwrap(), "PG_HOLD");
                }
                assert_eq!(
                    duplicate_derivation_state(&mut h, memory, hidden),
                    before,
                    "both payloads, derivation identities and source references survive",
                );
                assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
                let root_live: bool = h.admin.query_one(
                    "SELECT payload_sha256 IS NOT NULL
                           AND NOT EXISTS (SELECT FROM ops.deletion_plan_steps WHERE deletion_request_id=$2)
                      FROM private.evidence_objects WHERE evidence_id=$1",
                    &[&root,&request],
                ).unwrap().get(0);
                assert!(
                    root_live,
                    "root payload stays live and no physical step is recorded"
                );
                let mut receipt = structured(&accepted).clone();
                receipt["deletion_request_id"] = json!("matches request");
                let observed = (
                    receipt,
                    get(&rig, &h, hidden),
                    accept(&rig, &h, request, &token),
                    request_state(&mut h, request),
                );
                if let Some(expected) = &control {
                    assert_eq!(&observed, expected);
                } else {
                    control = Some(observed);
                }
            },
        );
    }
}

fn duplicate_derivation_state(h: &mut Handle, memory: Uuid, hidden: Uuid) -> Value {
    h.admin.query_one(
        "SELECT jsonb_agg(jsonb_build_array(m.content,m.memory_type,me.evidence_id,
                    encode(a.live_derivation_identity,'hex'), m.status, a.erased_derivation_identity)
                    ORDER BY m.memory_id)
           FROM private.memory_records m
           JOIN private.memory_version_anchors a USING (tenant_id,memory_id)
           JOIN private.memory_evidence me USING (memory_id)
          WHERE m.memory_id IN ($1,$2) AND me.role='PRIMARY'",
        &[&memory,&hidden],
    ).unwrap().get(0)
}

fn seed_note(h: &mut Handle, rig: &Rig) -> (Uuid, Uuid) {
    let response = rig.call(
        h,
        json!({
            "action":"note_put", "content":"R51 retained note",
            "note_kind":"note", "idempotency_key":Uuid::new_v4().to_string(),
            "workspace_id":h.workspace_id,
        }),
    );
    let note = structured(&response);
    assert_eq!(note["status"], "stored");
    let memory = Uuid::parse_str(note["memory_id"].as_str().unwrap()).unwrap();
    let source: Uuid = h.admin.query_one(
        "SELECT c.evidence_id FROM private.identity_note_materializations c \
          JOIN private.note_heads n ON n.tenant_id=c.tenant_id AND n.head_memory_id=c.output_memory_id \
         WHERE c.tenant_id=$1 AND c.output_memory_id=$2 AND n.note_id=$2",
        &[&h.tenant_id, &memory],
    ).expect("real note has both retained anchors").get(0);
    (memory, source)
}

#[test]
fn sec02a_purge_refuses_retained_note_anchors() {
    run_db_fixture::<Fixture, _>("sec02a_purge_refuses_retained_note_anchors", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let (memory, source) = seed_note(&mut h, &rig);
        let tenant = h.tenant_id;
        let request = confirmed_memory(&rig, &h, memory);
        record_journal(&h, request);
        let mut conn = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        // dep: PostgreSQL(role_maintenance) — ADR-0092 D-C
        let mut txn = conn.transaction().unwrap();
        set_purge_tenant(&mut txn, tenant).unwrap();
        txn.query_one(
            "SELECT set_config('humaux.preserve_note_anchors','caller-value',true)",
            &[],
        )
        .unwrap();
        let outcome: String = txn.query_one(PURGE_MEMORY, &[&request]).unwrap().get(0);
        let marker: String = txn
            .query_one(
                "SELECT current_setting('humaux.preserve_note_anchors')",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(marker, "caller-value");
        txn.commit().unwrap();
        let state: Value = h.admin.query_one(
            "SELECT jsonb_build_array(\
               EXISTS(SELECT FROM private.memory_records WHERE memory_id=$2 AND status='revoked'),\
               EXISTS(SELECT FROM private.evidence_objects WHERE evidence_id=$3),\
               EXISTS(SELECT FROM private.identity_note_materializations WHERE tenant_id=$1 AND evidence_id=$3 AND output_memory_id=$2),\
               EXISTS(SELECT FROM private.note_heads WHERE tenant_id=$1 AND note_id=$2 AND head_memory_id=$2),\
               (SELECT state FROM control.deletion_requests WHERE deletion_request_id=$4),\
               (SELECT count(*) FROM ops.deletion_plan_steps WHERE deletion_request_id=$4))",
            &[&tenant, &memory, &source, &request],
        ).unwrap().get(0);
        assert_eq!(
            (outcome.as_str(), state),
            (
                "RETAINED_REFERENCE",
                json!([true, true, true, true, "REQUESTED", 0])
            ),
        );
    });
}

#[test]
fn sec02a_note_anchor_guard_preserves_other_paths() {
    run_db_fixture::<Fixture, _>("sec02a_note_anchor_guard_preserves_other_paths", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        let (memory, source) = seed_note(&mut h, &rig);
        let tenant = h.tenant_id;
        for marker in [None, Some("caller-value")] {
            // dep: PostgreSQL(owner) — exercise the legacy cascade in a rollback-only fixture
            let mut txn = h.admin.transaction().unwrap();
            // dep: PostgreSQL(role_migration_owner) — FORCE RLS also applies on the ordinary path
            txn.batch_execute("SET LOCAL ROLE role_migration_owner")
                .unwrap();
            set_purge_tenant(&mut txn, tenant).unwrap();
            if let Some(value) = marker {
                txn.query_one(
                    "SELECT set_config('humaux.preserve_note_anchors',$1,true)",
                    &[&value],
                )
                .unwrap();
            }
            assert_eq!(
                txn.execute(
                    "DELETE FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$2",
                    &[&tenant, &memory],
                )
                .unwrap(),
                1
            );
            txn.batch_execute("RESET ROLE").unwrap();
            let ordinary: bool = txn.query_one(
                "SELECT NOT EXISTS(SELECT FROM private.note_heads WHERE tenant_id=$1 AND head_memory_id=$2)
                   AND NOT EXISTS(SELECT FROM private.identity_note_materializations WHERE tenant_id=$1 AND output_memory_id=$2)
                   AND EXISTS(SELECT FROM private.evidence_objects WHERE evidence_id=$3)",
                &[&tenant, &memory, &source],
            ).unwrap().get(0);
            assert!(ordinary, "standard owner cascade with {marker:?}");
            txn.rollback().unwrap();
        }

        let foreign = Fixture::isolate().expect("second isolated tenant");
        let mut gateway = purge_connection("HUMAUX_GATEWAY_PG_DSN");
        // dep: PostgreSQL(role_gateway) — arbitrary client settings must confer no authority
        let mut txn = gateway.transaction().unwrap();
        set_purge_tenant(&mut txn, foreign.tenant_id).unwrap();
        let visible: i64 = txn
            .query_one(
                "SELECT count(*) FROM private.note_heads WHERE tenant_id=$1 AND head_memory_id=$2",
                &[&tenant, &memory],
            )
            .unwrap()
            .get(0);
        assert_eq!(visible, 0, "existing RLS with the marker unset");
        txn.query_one(
            "SELECT set_config('humaux.preserve_note_anchors','on',true)",
            &[],
        )
        .unwrap();
        let visible: i64 = txn
            .query_one(
                "SELECT count(*) FROM private.note_heads WHERE tenant_id=$1 AND head_memory_id=$2",
                &[&tenant, &memory],
            )
            .unwrap()
            .get(0);
        assert_eq!(visible, 0, "the forged marker must not affect RLS");
        let denied = txn
            .execute(
                "DELETE FROM private.memory_records WHERE memory_id=$1",
                &[&memory],
            )
            .unwrap_err();
        assert_eq!(
            denied.code(),
            Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        );
        txn.rollback().unwrap();
    });
}

#[test]
fn sec02a_note_anchor_guard_rejects_runtime_marker() {
    run_db_fixture::<Fixture, _>(
        "sec02a_note_anchor_guard_rejects_runtime_marker",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let (memory, _) = seed_note(&mut h, &rig);
            const MARKER: &str = "SET LOCAL humaux.preserve_note_anchors = 'on'";
            for env in ["HUMAUX_GATEWAY_PG_DSN", "HUMAUX_MAINTENANCE_PG_DSN"] {
                let mut runtime = purge_connection(env);
                // dep: PostgreSQL(any) — production ACLs are part of this regression
                let mut txn = runtime.transaction().unwrap();
                set_purge_tenant(&mut txn, h.tenant_id).unwrap();
                txn.batch_execute(MARKER).unwrap();
                let acl = txn
                    .execute(
                        "DELETE FROM private.note_heads WHERE note_id=$1",
                        &[&memory],
                    )
                    .unwrap_err();
                assert_eq!(
                    acl.code(),
                    Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
                    "{env}"
                );
                txn.rollback().unwrap();

                // dep: PostgreSQL(owner) — exercise the same trigger after the temp table ACL admits DELETE
                let mut probe = h.admin.transaction().unwrap();
                probe
                    .batch_execute(
                        "CREATE TEMP TABLE r51_note_anchor_probe (id integer);
                 INSERT INTO pg_temp.r51_note_anchor_probe VALUES (1);
                 CREATE TRIGGER r51_guard_probe BEFORE DELETE ON pg_temp.r51_note_anchor_probe
                   FOR EACH ROW EXECUTE FUNCTION private.refuse_note_anchor_purge();
                 GRANT DELETE ON pg_temp.r51_note_anchor_probe TO role_gateway, role_maintenance;",
                    )
                    .unwrap();
                if env == "HUMAUX_GATEWAY_PG_DSN" {
                    // dep: PostgreSQL(role_gateway) — the temporary fixture isolates the trigger from table ACLs
                    probe.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
                } else {
                    // dep: PostgreSQL(role_maintenance) — the temporary fixture isolates the trigger from table ACLs
                    probe
                        .batch_execute("SET LOCAL ROLE role_maintenance")
                        .unwrap();
                }
                probe.batch_execute(MARKER).unwrap();
                let denied = probe
                    .execute("DELETE FROM pg_temp.r51_note_anchor_probe", &[])
                    .unwrap_err();
                let denied = denied.as_db_error().unwrap();
                assert_eq!(
                    (denied.code().code(), denied.message()),
                    (
                        "42501",
                        "note anchor purge context requires the migration owner"
                    ),
                    "{env} trigger must reject caller context"
                );
                probe.rollback().unwrap();
            }
        },
    );
}

#[test]
fn evidence_closure_census_marker_alone_blocks_owner_completion() {
    run_db_fixture::<Fixture, _>(
        "evidence_closure_census_marker_alone_blocks_owner_completion",
        |mut h| {
            pg19(&mut h);
            let rig = Rig::new(&mut h);
            let memory = unbound_memory(&mut h, "r70 census marker only");
            let root = private_root(&mut h, &rig, memory);
            attest_fixture_derivation(&mut h, memory, root);
            let (request, token) =
                prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
            assert_eq!(
                structured(&accept(&rig, &h, request, &token))["forgotten"],
                true
            );
            record_journal(&h, request);
            let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
            let tenant = h.tenant_id;
            assert_eq!(
                purge(&mut maintenance, tenant, request).unwrap(),
                "PG_PURGED"
            );

            assert_owner_completion_boundary(&mut h, request, false);
            assert_eq!(
                h.admin.execute(
                    "UPDATE ops.deletion_plan_steps SET detail='REQUEST_FINGERPRINT_PENDING'
                     WHERE tenant_id=$1 AND deletion_request_id=$2 AND step='AUTHORITY_ROWS'
                       AND detail IS NULL AND NOT EXISTS (
                           SELECT FROM ops.outbox o JOIN control.operation_receipts r USING (tenant_id,commit_seq)
                            WHERE o.tenant_id=$1 AND o.evidence_id=$3 AND o.event_type='EVIDENCE_ACCEPTED'
                       )",
                    &[&tenant, &request, &root],
                ).unwrap(),
                1,
                "the fixture adds exactly one marker with no live fingerprint association"
            );
            assert_owner_completion_boundary(&mut h, request, true);
        },
    );
}

#[test]
fn journal_receipt_retires_through_the_real_gateway_and_owner_purge() {
    run_db_fixture::<Fixture, _>("journal_receipt_owner_retirement", |mut h| {
        pg19(&mut h);
        let rig = Rig::new(&mut h);
        operation_receipt_fixture::seed_receipt_lease_plan(&mut h, 1);
        let put = json!({
            "action":"put", "content":"synthetic journal-backed private payload",
            "visibility_class":"USER_PRIVATE", "workspace_id":h.workspace_id,
            "idempotency_key":Uuid::new_v4(),
        });
        let rt = h.rt.handle().clone();
        let call = |args| rt.block_on(call_tool(rig.address, &rig.bearer, "remember", args));
        let root: Uuid =
            serde_json::from_value(structured(&call(put.clone()))["evidence_id"].clone()).unwrap();
        let row=h.admin.query_one(
            "SELECT r.request_id,r.journal_event_id,r.request_fingerprint
               FROM control.operation_receipts r JOIN ops.usage_journal j
                 ON (j.tenant_id,j.event_id,j.occurred_at)=(r.tenant_id,r.journal_event_id,r.journal_occurred_at)
              WHERE r.evidence_id=$1 AND r.reservation_id IS NULL
                AND j.request_fingerprint=r.request_fingerprint",
            &[&root],
        ).expect("gateway uses one journal proof");
        let usage: Uuid = row.get(0);
        let event: Uuid = row.get(1);
        let fingerprint: String = row.get(2);
        let (request, token) = prepare(&rig, &h, json!({"action":"forget","evidence_ids":[root]}));
        assert!(
            structured(&accept(&rig, &h, request, &token))["forgotten"]
                .as_bool()
                .unwrap()
        );
        record_journal(&h, request);

        let mut maintenance = purge_connection("HUMAUX_MAINTENANCE_PG_DSN");
        let tenant = h.tenant_id;
        let mut rollback = maintenance.transaction().unwrap();
        set_purge_tenant(&mut rollback, tenant).unwrap();
        assert_eq!(
            rollback
                .query_one("SELECT control.purge_deletion_request($1)", &[&request])
                .unwrap()
                .get::<_, String>(0),
            "PG_PURGED"
        );
        rollback.rollback().unwrap();
        let still_active: bool=h.admin.query_one(
            "SELECT j.request_fingerprint=$2 AND NOT EXISTS (
                 SELECT FROM control.erasure_retirement_proofs p WHERE p.journal_event_id=j.event_id)
             FROM ops.usage_journal j WHERE j.event_id=$1",
            &[&event,&fingerprint],
        ).unwrap().get(0);
        assert!(
            still_active,
            "retirement audit, raw fingerprint clear and occupancy roll back together"
        );
        assert_eq!(
            purge(&mut maintenance, tenant, request).unwrap(),
            "PG_PURGED"
        );
        assert_eq!(
            purge(&mut maintenance, tenant, request).unwrap(),
            "PG_ALREADY_PURGED"
        );
        assert_retired_journal_receipt(&mut h, event, request);

        let before = ordinary_retry_footprint(&mut h, rig.principal_id);
        assert_retired_wire(&call(put.clone()));
        let mut changed = put;
        changed["content"] = json!("retired response ignores the old content");
        assert_retired_wire(&call(changed));
        assert_retired_reserve(&mut h, &rig, usage, &fingerprint);
        assert_eq!(ordinary_retry_footprint(&mut h, rig.principal_id), before);
    });
}

fn assert_retired_journal_receipt(h: &mut Handle, event: Uuid, request: Uuid) {
    let row = h
        .admin
        .query_one(
            "SELECT r.request_fingerprint IS NULL AND r.evidence_id IS NULL,
                j.request_fingerprint IS NULL,
                (j.occurred_at,j.window_start)=(p.finished_at,p.window_start),
                p.units=1 AND p.reservation_id IS NULL,
                (a.action,a.result,a.request_id)=('REQUEST_FINGERPRINT_RETIRED','OK',$2::uuid::text),
                p.deletion_request=$2
           FROM control.operation_receipts r
           JOIN ops.usage_journal j ON (j.tenant_id,j.event_id,j.occurred_at)=
                (r.tenant_id,r.journal_event_id,r.journal_occurred_at)
           JOIN control.erasure_retirement_proofs p
             ON (p.tenant_id,p.journal_event_id,p.retirement_event)=
                (r.tenant_id,r.journal_event_id,r.fingerprint_retired_by)
           JOIN control.recovered_usage_keys k
             ON (k.tenant_id,k.request_id,k.journal_event_id,k.retirement_event)=
                (r.tenant_id,r.request_id,r.journal_event_id,r.fingerprint_retired_by)
           JOIN control.audit_events a ON (a.tenant_id,a.audit_event_id)=
                (r.tenant_id,r.fingerprint_retired_by)
          WHERE r.journal_event_id=$1 AND j.fingerprint_retired_by=r.fingerprint_retired_by",
            &[&event, &request],
        )
        .expect(
            "the owner purges exactly the journal-backed receipt and records its occupied keys",
        );
    for column in 0..6 {
        assert!(
            row.get::<_, bool>(column),
            "retirement proof field {column}"
        );
    }
}
