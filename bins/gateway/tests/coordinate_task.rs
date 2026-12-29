//! `gateway::tests::coordinate_task` — G-T04b-1..3 (M29 T04b): `coordinate.task_submit` / `task_claim` /
//!   `task_heartbeat` / `task_complete` / `task_fail` through the real MCP surface against real PostgreSQL.
//! Depends-on: crates=[axum, hex, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-protocol, humaux-testkit,
//!   serde_json, tokio, uuid]; services=[HTTP(gateway), PostgreSQL(owner)
//!   r=[control.quota_windows, coord.canvas_elements, coord.canvases, coord.handoffs, coord.leases, coord.locks,
//!   coord.task_runs, coord.tasks, coord.workspace_unfiled_projects, private.continuity_facet_versions]
//!   w=[control.api_keys, control.tenants, control.workspace_memberships,
//!   control.workspaces, coord.handoffs, coord.task_runs, private.evidence_objects, private.memory_evidence, private.memory_records],
//!   PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, gateway::limiter,
//!   adapters::tests::support::operation_receipt_fixture, application::coordination, contracts::retrieval_config, domain::context,
//!   domain::dataclass, domain::error, domain::identity, domain::ids, gateway::context, gateway::bootstrap,
//!   gateway::coordinate, gateway::guard, gateway::mcp_application,
//!   gateway::remember, humaux-testkit, protocol::edge, protocol::mcp, protocol::mcp_catalog]
//! Called-by: [cargo-test]
//! Invariants: [every call travels the in-process gateway over loopback MCP as a real service credential holding only
//!   `coordination:manage`; a lease is expired by SQL (`clock_timestamp() - interval '1 second'`), never by sleeping;
//!   a refusal is asserted by the tool error code AND by the rows the refused call must not have changed; BMO usage
//!   is the sum of `control.quota_windows.consumed` for the fixture tenant and is compared with `==`]
//! Spec: Baseline §30.1; §30.2; §33; §52; §80.1; ADR-0078 Q10
//!
//! Faults these gates are built for: the gateway or repository accepting a stale holder's token (G-T04b-2), a run that
//! belongs to another task (G-T04b-3), and `coordinate.task_heartbeat` being charged one BMO (G-T04b-1).

use humaux_gateway::limiter::RatePolicy;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use humaux_adapters::postgres::RuntimeDbPool;
use humaux_application::coordination::TaskCoordinationPort;
use humaux_domain::{
    context::ContextBudget,
    dataclass::DataClass,
    error::ErrorCode,
    identity::{AuthorizationScope, BoundedSet, PrincipalId, VisibilityClass},
    ids::{TenantId, WorkspaceId},
};
use humaux_gateway::{
    bootstrap::build_gateway_guard,
    context::ContextBootstrap,
    coordinate::handoff_run,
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

use operation_receipt_fixture::{
    Fixture, Handle, SYNTHETIC_CREDENTIAL_PEPPER, SyntheticCredentialScopes,
    SyntheticServiceCredential,
};

const HOST: &str = "mcp.test";
const ORIGIN: &str = "https://mcp.test";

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

fn application(handle: &Handle) -> GatewayMcpApplication {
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
        guard(Arc::clone(&runtime)),
        Arc::clone(&runtime),
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
    .with_task_coordination(runtime, Duration::from_secs(300))
    .expect("positive task lease TTL")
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

/// One `tools/call` to `coordinate`: the HTTP status and the JSON body.
async fn call_coordinate(address: SocketAddr, bearer: &str, arguments: Value) -> (u16, Value) {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name": "coordinate", "arguments": arguments, "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "coordinate-task", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }}})
    .to_string();
    // dep: HTTP(gateway) — the test dials the in-process gateway's loopback listener
    let mut stream = TcpStream::connect(address).await.expect("connect gateway");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\n\
         MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: coordinate\r\n\
         Authorization: {bearer}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    let response = String::from_utf8(response).expect("utf8");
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
    )
}

/// The gateway under test plus the credential that reaches it.
struct Rig {
    address: SocketAddr,
    credential: SyntheticServiceCredential,
    _server: tokio::task::JoinHandle<()>,
}

impl Rig {
    fn new(handle: &mut Handle) -> Self {
        let credential = Self::seed_credential(handle, SyntheticCredentialScopes::RememberWrite);
        handle.seed_current_entitlement_and_window(400);
        let updated = handle
            .admin
            .execute(
                "UPDATE control.api_keys SET scopes = ARRAY['coordination:manage'] WHERE api_key_id = $1",
                &[&credential.api_key_id],
            )
            .expect("owner grants the coordination scope");
        assert_eq!(updated, 1);
        let application = application(handle);
        let (address, server) = handle.rt.block_on(start(application));
        Self {
            address,
            credential,
            _server: server,
        }
    }

    fn seed_credential(
        handle: &mut Handle,
        scopes: SyntheticCredentialScopes,
    ) -> SyntheticServiceCredential {
        let prefix = format!("ct{}", &Uuid::new_v4().simple().to_string()[..12]);
        let wire = format!("{prefix}.{}", "c".repeat(32));
        handle.seed_synthetic_service_credential(
            scopes,
            &prefix,
            &wire,
            &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
        )
    }

    fn call(&self, handle: &Handle, arguments: Value) -> (u16, Value) {
        self.call_as(handle, &self.credential, arguments)
    }

    fn call_as(
        &self,
        handle: &Handle,
        credential: &SyntheticServiceCredential,
        arguments: Value,
    ) -> (u16, Value) {
        handle
            .rt
            .block_on(call_coordinate(self.address, &credential.bearer, arguments))
    }
}

// ----------------------------------------------------------------------------------------------
// Wire helpers
// ----------------------------------------------------------------------------------------------

#[track_caller]
fn structured(response: &(u16, Value)) -> &Value {
    assert_eq!(response.0, 200, "{}", response.1);
    assert_ne!(response.1["result"]["isError"], true, "{}", response.1);
    &response.1["result"]["structuredContent"]
}

#[track_caller]
fn assert_refused(response: &(u16, Value), code: &str, label: &str) {
    let result = &response.1["result"];
    assert_eq!(
        result["isError"], true,
        "{label}: expected {code}: {}",
        response.1
    );
    assert_eq!(
        result["structuredContent"]["code"], code,
        "{label}: {}",
        response.1
    );
}

#[track_caller]
fn assert_forbidden(response: &(u16, Value), label: &str) {
    assert_eq!(
        response.1["error"]["code"], -32002,
        "{label}: {}",
        response.1
    );
    assert_eq!(
        response.1["error"]["data"]["code"], "FORBIDDEN",
        "{label}: {}",
        response.1
    );
}

#[track_caller]
fn uuid_field(value: &Value, field: &str) -> Uuid {
    Uuid::parse_str(
        value[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field}: {value}")),
    )
    .unwrap_or_else(|_| panic!("{field} is a uuid: {value}"))
}

struct Claim {
    run: Uuid,
    token: i64,
}

fn submit(rig: &Rig, handle: &Handle, title: &str, description: &str) -> Uuid {
    let response = rig.call(
        handle,
        json!({"action":"task_submit","title":title,"description":description}),
    );
    uuid_field(structured(&response), "task_id")
}

fn claim(rig: &Rig, handle: &Handle, task: Uuid) -> Claim {
    let response = rig.call(handle, json!({"action":"task_claim","task_id":task}));
    let result = structured(&response);
    assert!(
        result["lease_expires_at"].as_str().is_some(),
        "claim answers the lease expiry: {result}"
    );
    Claim {
        run: uuid_field(result, "task_run_id"),
        token: result["fencing_token"].as_i64().expect("fencing_token"),
    }
}

fn heartbeat(rig: &Rig, handle: &Handle, task: Uuid, run: Uuid, token: i64) -> (u16, Value) {
    rig.call(
        handle,
        json!({"action":"task_heartbeat","task_id":task,"task_run_id":run,"fencing_token":token}),
    )
}

fn close(
    rig: &Rig,
    handle: &Handle,
    action: &str,
    task: Uuid,
    run: Uuid,
    token: i64,
    summary: &str,
) -> (u16, Value) {
    rig.call(
        handle,
        json!({"action":action,"task_id":task,"task_run_id":run,"fencing_token":token,"summary":summary}),
    )
}

// ----------------------------------------------------------------------------------------------
// Database probes (owner role; the request path never uses these)
// ----------------------------------------------------------------------------------------------

/// The tenant's total consumed BMO across its quota windows.
fn consumed(handle: &mut Handle) -> i64 {
    handle
        .admin
        .query_one(
            "SELECT COALESCE(sum(consumed), 0)::bigint FROM control.quota_windows WHERE tenant_id = $1",
            &[&handle.tenant_id],
        )
        .expect("owner reads consumed BMO")
        .get(0)
}

fn expire_lease(handle: &mut Handle, run: Uuid) {
    let updated = handle
        .admin
        .execute(
            "UPDATE coord.task_runs SET lease_expires_at = clock_timestamp() - interval '1 second' \
             WHERE task_run_id = $1",
            &[&run],
        )
        .expect("owner expires the lease");
    assert_eq!(updated, 1, "exactly the named run is expired");
}

fn task_state(handle: &mut Handle, task: Uuid) -> String {
    handle
        .admin
        .query_one("SELECT state FROM coord.tasks WHERE task_id = $1", &[&task])
        .expect("owner reads the task")
        .get(0)
}

/// `(finished, outcome_summary)` of one run.
fn run_outcome(handle: &mut Handle, run: Uuid) -> (bool, Option<String>) {
    let row = handle
        .admin
        .query_one(
            "SELECT finished_at IS NOT NULL, outcome_summary FROM coord.task_runs WHERE task_run_id = $1",
            &[&run],
        )
        .expect("owner reads the run");
    (row.get(0), row.get(1))
}

fn coordination_rows(handle: &mut Handle) -> Vec<String> {
    handle.admin.query(
        "SELECT to_jsonb(t)::text FROM coord.tasks t WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(r)::text FROM coord.task_runs r WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(l)::text FROM coord.leases l WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(l)::text FROM coord.locks l WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(c)::text FROM coord.canvases c WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(e)::text FROM coord.canvas_elements e
           JOIN coord.canvases c USING (canvas_id) WHERE c.tenant_id=$1
         UNION ALL SELECT to_jsonb(h)::text FROM coord.handoffs h WHERE tenant_id=$1
         UNION ALL SELECT to_jsonb(p)::text FROM coord.workspace_unfiled_projects p WHERE tenant_id=$1
         ORDER BY 1",
        &[&handle.tenant_id],
    ).expect("owner reads isolated coordination rows").into_iter().map(|row| row.get(0)).collect()
}

fn other_workspace_for_same_principal(handle: &mut Handle, rig: &Rig) {
    let workspace = handle.seed_workspace();
    handle
        .admin
        .execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role,state)
         VALUES($1,$2,$3,'MEMBER','ACTIVE')",
            &[&handle.tenant_id, &workspace, &handle.user_id],
        )
        .expect("grant access to the second fixture workspace");
    handle
        .admin
        .execute(
            "UPDATE control.api_keys SET workspace_id=$1 WHERE api_key_id=$2",
            &[&workspace, &rig.credential.api_key_id],
        )
        .expect("narrow the same principal to the second workspace");
}

#[test]
fn hook_s_m5_coordinate_scope_matrix() {
    run_db_fixture::<Fixture, _>("hook_s_m5_scope_matrix", |mut handle| {
        let rig = Rig::new(&mut handle);
        let read_only = Rig::seed_credential(&mut handle, SyntheticCredentialScopes::ContextRead);
        let agent_or_verifier = Rig::seed_credential(
            &mut handle,
            SyntheticCredentialScopes::RememberWriteAndContextRead,
        );
        let task = submit(&rig, &handle, "scope matrix", "scope matrix task");
        let run = claim(&rig, &handle, task);
        let before = coordination_rows(&mut handle);
        let bmo = consumed(&mut handle);
        let declared_only = [
            json!({"action":"task_block","task_id":task,"summary":"block"}),
            json!({"action":"task_resume","task_id":task}),
            json!({"action":"task_cancel","task_id":task}),
            json!({"action":"handoff","task_id":task,"summary":"handoff"}),
            json!({"action":"lock_acquire","resource":"matrix"}),
            json!({"action":"lock_release","resource":"matrix"}),
            json!({"action":"canvas_get","workspace_id":handle.workspace_id}),
            json!({"action":"canvas_update","operations":[{"kind":"add","id":Uuid::new_v4()}]}),
        ];
        let wired = [
            json!({"action":"task_submit","title":"unauthorized","description":"matrix"}),
            json!({"action":"task_claim","task_id":task}),
            json!({"action":"task_heartbeat","task_id":task,"task_run_id":run.run,"fencing_token":run.token}),
            json!({"action":"task_complete","task_id":task,"task_run_id":run.run,"fencing_token":run.token,"summary":"complete"}),
            json!({"action":"task_fail","task_id":task,"task_run_id":run.run,"fencing_token":run.token,"summary":"fail"}),
        ];
        for arguments in wired.iter().chain(&declared_only) {
            let action = arguments["action"].as_str().expect("action");
            for (role, credential) in [
                ("read_only", &read_only),
                ("agent/verifier", &agent_or_verifier),
            ] {
                assert_forbidden(
                    &rig.call_as(&handle, credential, arguments.clone()),
                    &format!("{action}: {role}"),
                );
            }
        }
        for arguments in declared_only {
            let action = arguments["action"].as_str().expect("action").to_owned();
            assert_refused(
                &rig.call(&handle, arguments),
                "DEPENDENCY_UNAVAILABLE",
                &action,
            );
            assert_eq!(coordination_rows(&mut handle), before, "{action}");
            assert_eq!(consumed(&mut handle), bmo, "{action}");
        }
        let other_workspace = handle.seed_workspace();
        assert_forbidden(
            &rig.call(
                &handle,
                json!({"action":"canvas_get","workspace_id":other_workspace}),
            ),
            "canvas_get with an out-of-scope workspace",
        );
        assert_eq!(coordination_rows(&mut handle), before);
        assert_eq!(consumed(&mut handle), bmo);
    });
}

#[test]
fn hook_s_m5_coordinate_cross_tenant_refusals() {
    run_db_fixture::<Fixture, _>("hook_s_m5_cross_tenant", |mut handle| {
        let mut other = Fixture::isolate().expect("second isolated tenant");
        let rig = Rig::new(&mut handle);
        let other_rig = Rig::new(&mut other);
        let ready = submit(&rig, &handle, "ready task", "fixture tenant only");
        let running = submit(&rig, &handle, "running task", "fixture tenant only");
        let run = claim(&rig, &handle, running);
        let before = coordination_rows(&mut handle);
        let other_before = coordination_rows(&mut other);
        let other_bmo = consumed(&mut other);
        for arguments in [
            json!({"action":"task_claim","task_id":ready}),
            json!({"action":"task_heartbeat","task_id":running,"task_run_id":run.run,"fencing_token":run.token}),
            json!({"action":"task_complete","task_id":running,"task_run_id":run.run,"fencing_token":run.token,"summary":"complete"}),
            json!({"action":"task_fail","task_id":running,"task_run_id":run.run,"fencing_token":run.token,"summary":"fail"}),
        ] {
            let action = arguments["action"].as_str().expect("action").to_owned();
            assert_refused(
                &rig.call_as(&handle, &other_rig.credential, arguments),
                "NOT_FOUND",
                &format!("{action}: across tenants"),
            );
        }
        assert_forbidden(
            &rig.call_as(
                &handle,
                &other_rig.credential,
                json!({"action":"canvas_get","workspace_id":handle.workspace_id}),
            ),
            "canvas_get across tenants",
        );
        assert_eq!(coordination_rows(&mut handle), before);
        assert_eq!(coordination_rows(&mut other), other_before);
        assert_eq!(consumed(&mut other), other_bmo);
    });
}

#[test]
fn hook_s_m5_claim_refuses_task_outside_bound_workspace() {
    run_db_fixture::<Fixture, _>("hook_s_m5_workspace_claim", |mut handle| {
        let rig = Rig::new(&mut handle);
        let task = submit(
            &rig,
            &handle,
            "workspace one",
            "a task confined to workspace one",
        );
        other_workspace_for_same_principal(&mut handle, &rig);
        let before = coordination_rows(&mut handle);
        let bmo = consumed(&mut handle);
        assert_refused(
            &rig.call(&handle, json!({"action":"task_claim","task_id":task})),
            "NOT_FOUND",
            "task_claim outside the credential's bound workspace",
        );
        assert_eq!(coordination_rows(&mut handle), before);
        assert_eq!(consumed(&mut handle), bmo);
    });
}

#[test]
fn hook_s_m5_run_writes_refuse_task_outside_bound_workspace() {
    run_db_fixture::<Fixture, _>("hook_s_m5_workspace_run", |mut handle| {
        let rig = Rig::new(&mut handle);
        let task = submit(
            &rig,
            &handle,
            "workspace one",
            "a task confined to workspace one",
        );
        let run = claim(&rig, &handle, task);
        other_workspace_for_same_principal(&mut handle, &rig);
        let before = coordination_rows(&mut handle);
        let bmo = consumed(&mut handle);
        let results = [
            heartbeat(&rig, &handle, task, run.run, run.token),
            close(
                &rig,
                &handle,
                "task_complete",
                task,
                run.run,
                run.token,
                "complete",
            ),
            close(&rig, &handle, "task_fail", task, run.run, run.token, "fail"),
        ];
        for (action, response) in ["task_heartbeat", "task_complete", "task_fail"]
            .iter()
            .zip(&results)
        {
            assert_refused(response, "NOT_FOUND", action);
        }
        assert_eq!(coordination_rows(&mut handle), before);
        assert_eq!(consumed(&mut handle), bmo);
    });
}

// ----------------------------------------------------------------------------------------------
// Gates
// ----------------------------------------------------------------------------------------------

/// G-T04b-1: submit -> claim (run id + token) -> heartbeat OK -> lease expires -> heartbeat and complete with the same
/// token are `CONFLICT`. Metering rides the contract: claim adds exactly one BMO, heartbeat none.
#[test]
fn g_t04b_1_end_to_end_then_expiry_refuses_with_bmo_per_contract() {
    run_db_fixture::<Fixture, _>("coordinate_task_g1", |mut handle| {
        let rig = Rig::new(&mut handle);

        let before_submit = consumed(&mut handle);
        let task = submit(&rig, &handle, "g1 task", "g1 description");
        assert_eq!(
            consumed(&mut handle),
            before_submit + 1,
            "task_submit is ordinary1"
        );
        let stored: Option<String> = handle
            .admin
            .query_one(
                "SELECT description FROM coord.tasks WHERE task_id = $1",
                &[&task],
            )
            .expect("owner reads the task")
            .get(0);
        assert_eq!(stored.as_deref(), Some("g1 description"));

        let before_claim = consumed(&mut handle);
        let claimed = claim(&rig, &handle, task);
        assert_eq!(
            claimed.token, 1,
            "the first claim of a task carries token 1"
        );
        assert_eq!(
            consumed(&mut handle),
            before_claim + 1,
            "task_claim is ordinary1: exactly one BMO"
        );

        let before_heartbeat = consumed(&mut handle);
        let renewed = heartbeat(&rig, &handle, task, claimed.run, claimed.token);
        assert!(
            structured(&renewed)["lease_expires_at"].as_str().is_some(),
            "heartbeat answers the renewed expiry: {}",
            renewed.1
        );
        assert_eq!(
            consumed(&mut handle),
            before_heartbeat,
            "task_heartbeat is zeroControl: no BMO"
        );
        assert_eq!(task_state(&mut handle, task), "WORKING");

        expire_lease(&mut handle, claimed.run);
        assert_refused(
            &heartbeat(&rig, &handle, task, claimed.run, claimed.token),
            "CONFLICT",
            "heartbeat after expiry",
        );
        assert_refused(
            &close(
                &rig,
                &handle,
                "task_complete",
                task,
                claimed.run,
                claimed.token,
                "too late",
            ),
            "CONFLICT",
            "complete after expiry",
        );
        assert_eq!(
            task_state(&mut handle, task),
            "WORKING",
            "the refused complete changed nothing"
        );
        assert_eq!(run_outcome(&mut handle, claimed.run), (false, None));
    });
}

/// G-T04b-2: a token from before a re-claim is `CONFLICT` on heartbeat and complete — against its own run and against
/// the new run alike — while the new token works; complete stores the sent summary and leaves the task `COMPLETED`.
#[test]
fn g_t04b_2_stale_token_on_the_wire_is_refused_and_the_new_one_completes() {
    run_db_fixture::<Fixture, _>("coordinate_task_g2", |mut handle| {
        let rig = Rig::new(&mut handle);
        let task = submit(&rig, &handle, "g2 task", "g2 description");

        let first = claim(&rig, &handle, task);
        expire_lease(&mut handle, first.run);
        let second = claim(&rig, &handle, task);
        assert_eq!(second.token, first.token + 1, "a re-claim bumps the token");
        assert_ne!(second.run, first.run);

        for (label, run, token) in [
            ("first run, first token", first.run, first.token),
            ("second run, first token", second.run, first.token),
        ] {
            assert_refused(
                &heartbeat(&rig, &handle, task, run, token),
                "CONFLICT",
                &format!("heartbeat: {label}"),
            );
            assert_refused(
                &close(&rig, &handle, "task_complete", task, run, token, "stale"),
                "CONFLICT",
                &format!("complete: {label}"),
            );
            assert_refused(
                &close(&rig, &handle, "task_fail", task, run, token, "stale"),
                "CONFLICT",
                &format!("fail: {label}"),
            );
        }
        assert_eq!(task_state(&mut handle, task), "CLAIMED");
        assert_eq!(run_outcome(&mut handle, second.run), (false, None));

        structured(&heartbeat(&rig, &handle, task, second.run, second.token));
        let done = close(
            &rig,
            &handle,
            "task_complete",
            task,
            second.run,
            second.token,
            "g2 finished",
        );
        assert_eq!(structured(&done)["state"], "COMPLETED", "{}", done.1);
        assert_eq!(structured(&done)["task_id"], json!(task));
        assert_eq!(task_state(&mut handle, task), "COMPLETED");
        assert_eq!(
            run_outcome(&mut handle, second.run),
            (true, Some("g2 finished".to_owned())),
            "outcome_summary equals the sent summary"
        );
        assert_eq!(
            run_outcome(&mut handle, first.run),
            (true, None),
            "the superseded run closed by the re-claim carries no summary"
        );
    });
}

/// G-T04b-3: run A's id and token under task B's `task_id` is `NOT_FOUND` on heartbeat, complete and fail, and changes
/// neither run nor task; the same ids under their own task work, `task_fail` included.
#[test]
fn g_t04b_3_run_that_is_not_of_the_named_task_is_not_found() {
    run_db_fixture::<Fixture, _>("coordinate_task_g3", |mut handle| {
        let rig = Rig::new(&mut handle);
        let task_a = submit(&rig, &handle, "g3 task a", "g3 description a");
        let task_b = submit(&rig, &handle, "g3 task b", "g3 description b");
        let run_a = claim(&rig, &handle, task_a);
        let run_b = claim(&rig, &handle, task_b);

        assert_refused(
            &heartbeat(&rig, &handle, task_b, run_a.run, run_a.token),
            "NOT_FOUND",
            "heartbeat: run A under task B",
        );
        for action in ["task_complete", "task_fail"] {
            assert_refused(
                &close(
                    &rig,
                    &handle,
                    action,
                    task_b,
                    run_a.run,
                    run_a.token,
                    "mismatch",
                ),
                "NOT_FOUND",
                &format!("{action}: run A under task B"),
            );
        }
        assert_eq!(task_state(&mut handle, task_a), "CLAIMED");
        assert_eq!(task_state(&mut handle, task_b), "CLAIMED");
        assert_eq!(run_outcome(&mut handle, run_a.run), (false, None));

        structured(&heartbeat(&rig, &handle, task_a, run_a.run, run_a.token));
        let failed = close(
            &rig,
            &handle,
            "task_fail",
            task_b,
            run_b.run,
            run_b.token,
            "g3 broke",
        );
        assert_eq!(structured(&failed)["state"], "FAILED", "{}", failed.1);
        assert_eq!(structured(&failed)["task_id"], json!(task_b));
        assert_eq!(task_state(&mut handle, task_b), "FAILED");
        assert_eq!(
            run_outcome(&mut handle, run_b.run),
            (true, Some("g3 broke".to_owned()))
        );
    });
}

// ----------------------------------------------------------------------------------------------
// M18-HANDOFF-2: Gateway launch-prep `coordinate.handoff` against real PG19
// ----------------------------------------------------------------------------------------------

fn seed_handoff_memory(handle: &mut Handle) -> (Uuid, String) {
    let memory = Uuid::now_v7();
    let evidence = Uuid::now_v7();
    let evidence_hash = vec![0x5a_u8; 32];
    let content = json!({"continuity": "handoff source"});
    handle
        .admin
        .batch_execute("BEGIN")
        .expect("begin memory seed");
    handle
        .admin
        .execute(
            "INSERT INTO private.evidence_objects( \
              evidence_id,tenant_id,evidence_kind,payload_sha256,data_class,origin_class, \
              visibility_class,reasoning_domain_id) \
             VALUES($1,$2,'EVENT',$3,'PRIVATE','AuthenticatedAgent','TENANT_SHARED',$4)",
            &[
                &evidence,
                &handle.tenant_id,
                &evidence_hash,
                &handle.reasoning_domain_id,
            ],
        )
        .expect("seed evidence");
    handle
        .admin
        .execute(
            "INSERT INTO private.memory_records( \
              memory_id,tenant_id,memory_type,content,visibility_class,authority_class, \
              confidence,status,asserted_at) \
             VALUES($1,$2,'DECISION',$3,'TENANT_SHARED','ProjectDecision',1,'active',now())",
            &[&memory, &handle.tenant_id, &content],
        )
        .expect("seed memory");
    handle
        .admin
        .execute(
            "INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode) \
             VALUES($1,$2,'SUPPORTING','IMMUTABLE')",
            &[&memory, &evidence],
        )
        .expect("seed memory evidence");
    handle
        .admin
        .batch_execute("COMMIT")
        .expect("commit memory seed");
    let hash: Vec<u8> = handle
        .admin
        .query_one(
            "SELECT sha256(convert_to(content::text,'UTF8')) FROM private.memory_records WHERE memory_id=$1",
            &[&memory],
        )
        .expect("memory hash")
        .get(0);
    (memory, hex::encode(hash))
}

fn task_project(handle: &mut Handle, task: Uuid) -> Uuid {
    handle
        .admin
        .query_one(
            "SELECT project_id FROM coord.tasks WHERE task_id = $1",
            &[&task],
        )
        .expect("project")
        .get(0)
}

struct HandoffBody<'a> {
    handle: &'a Handle,
    task: Uuid,
    run: Uuid,
    token: i64,
    project_id: Uuid,
    memory_id: Uuid,
    memory_hash: &'a str,
    key: &'a str,
    summary: &'a str,
}

fn handoff_body(input: HandoffBody<'_>) -> Value {
    json!({
        "action": "handoff",
        "task_id": input.task,
        "project_id": input.project_id,
        "task_run_id": input.run,
        "fencing_token": input.token,
        "idempotency_key": input.key,
        "summary": input.summary,
        "remaining_items": [{"item": "remain"}],
        "original_receipts": [{"receipt": "r1"}],
        "artifact_pointers": [{"artifact": "a1"}],
        "facet": {
            "workspace_id": input.handle.workspace_id,
            "project_id": input.project_id,
            "facet_kind": "GOAL",
            "body": {"goal": "handoff"},
            "memories": [{"memory_id": input.memory_id, "content_sha256": input.memory_hash}],
            "evidence": [],
            "removals": [],
            "list_merge_attempts": 3
        }
    })
}

fn handoff_count(handle: &mut Handle) -> i64 {
    handle
        .admin
        .query_one(
            "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
            &[&handle.tenant_id],
        )
        .expect("handoff count")
        .get(0)
}

fn facet_versions(handle: &mut Handle, project_id: Uuid) -> i64 {
    handle
        .admin
        .query_one(
            "SELECT count(*) FROM private.continuity_facet_versions WHERE project_id = $1",
            &[&project_id],
        )
        .expect("facet versions")
        .get(0)
}

fn run_finished_and_task_state(handle: &mut Handle, run: Uuid) -> (bool, String) {
    let row = handle
        .admin
        .query_one(
            "SELECT r.finished_at IS NOT NULL AS finished, t.state \
             FROM coord.task_runs r JOIN coord.tasks t ON t.task_id = r.task_id \
             WHERE r.task_run_id = $1",
            &[&run],
        )
        .expect("run state");
    (row.get("finished"), row.get("state"))
}

/// 0369 makes `coord.handoffs` immutable, so the shared fixture cannot delete the parent task
/// until the owner connection lifts the seal trigger for this throwaway tenant.
fn purge_handoff_seals(handle: &mut Handle) {
    let mut txn = handle.admin.transaction().expect("begin handoff purge");
    txn.batch_execute("SET LOCAL session_replication_role = replica")
        .expect("replica role for immutable handoff purge");
    txn.execute(
        "DELETE FROM coord.handoffs WHERE tenant_id = $1",
        &[&handle.tenant_id],
    )
    .expect("delete fixture handoffs");
    txn.commit().expect("commit handoff purge");
}

#[test]
fn handoff_run_seals_publishes_and_yields_without_completing_the_task() {
    run_db_fixture::<Fixture, _>(
        "handoff_run_seals_publishes_and_yields_without_completing_the_task",
        |mut handle| {
            let (memory_id, memory_hash) = seed_handoff_memory(&mut handle);
            let ttl = Duration::from_secs(300);
            let task = handle
                .rt
                .block_on(handle.runtime.submit_task(
                    &handle.auth,
                    "handoff task",
                    "handoff description",
                ))
                .expect("submit");
            let claimed = handle
                .rt
                .block_on(handle.runtime.claim_task(&handle.auth, task, ttl))
                .expect("claim");
            let project_id = task_project(&mut handle, task.0);
            let body = handoff_body(HandoffBody {
                handle: &handle,
                task: task.0,
                run: claimed.task_run_id.0,
                token: claimed.fencing_token.0,
                project_id,
                memory_id,
                memory_hash: &memory_hash,
                key: "handoff-green",
                summary: "yield for successor",
            });
            let receipt = handle
                .rt
                .block_on(handoff_run(&handle.runtime, &handle.auth, &body))
                .expect("handoff");
            assert_eq!(receipt["task_id"], json!(task.0));
            assert_eq!(receipt["task_run_id"], json!(claimed.task_run_id.0));
            assert_eq!(receipt["fencing_token"], json!(claimed.fencing_token.0));
            assert_eq!(receipt["idempotency_key"], json!("handoff-green"));
            assert!(receipt["handoff_id"].as_str().is_some());
            assert!(receipt["intent_sha256"].as_str().is_some());
            assert!(receipt["created_at"].as_str().is_some());
            assert_eq!(handoff_count(&mut handle), 1);
            assert_eq!(facet_versions(&mut handle, project_id), 1);
            let (finished, state) = run_finished_and_task_state(&mut handle, claimed.task_run_id.0);
            assert!(finished);
            assert!(state == "CLAIMED" || state == "WORKING");
            assert_ne!(state, "COMPLETED");
            assert_ne!(state, "FAILED");

            let replay = handle
                .rt
                .block_on(handoff_run(&handle.runtime, &handle.auth, &body))
                .expect("same-intent replay");
            assert_eq!(replay["handoff_id"], receipt["handoff_id"]);
            assert_eq!(replay["intent_sha256"], receipt["intent_sha256"]);
            assert_eq!(handoff_count(&mut handle), 1);
            assert_eq!(facet_versions(&mut handle, project_id), 1);

            let mut conflict = body.clone();
            conflict["summary"] = json!("different intent");
            assert_eq!(
                handle
                    .rt
                    .block_on(handoff_run(&handle.runtime, &handle.auth, &conflict)),
                Err(ErrorCode::Conflict)
            );
            assert_eq!(handoff_count(&mut handle), 1);

            assert_eq!(
                handle.rt.block_on(handle.runtime.heartbeat(
                    &handle.auth,
                    claimed.task_run_id,
                    claimed.fencing_token,
                    ttl
                )),
                Err(ErrorCode::Conflict)
            );
            assert_eq!(
                handle.rt.block_on(handle.runtime.complete(
                    &handle.auth,
                    claimed.task_run_id,
                    claimed.fencing_token,
                    "late complete"
                )),
                Err(ErrorCode::Conflict)
            );
            let mut stale = body.clone();
            stale["idempotency_key"] = json!("handoff-stale");
            assert_eq!(
                handle
                    .rt
                    .block_on(handoff_run(&handle.runtime, &handle.auth, &stale)),
                Err(ErrorCode::Conflict)
            );

            let next = handle
                .rt
                .block_on(handle.runtime.claim_task(&handle.auth, task, ttl))
                .expect("successor claim");
            assert_eq!(next.fencing_token.0, claimed.fencing_token.0 + 1);
            assert_ne!(next.task_run_id, claimed.task_run_id);
            purge_handoff_seals(&mut handle);
        },
    );
}

#[test]
fn handoff_run_rejects_cross_tenant_and_unauthorized_workspace_with_zero_side_effects() {
    run_db_fixture::<Fixture, _>(
        "handoff_run_rejects_cross_tenant_and_unauthorized_workspace_with_zero_side_effects",
        |mut handle| {
            let (memory_id, memory_hash) = seed_handoff_memory(&mut handle);
            let ttl = Duration::from_secs(300);
            let task = handle
                .rt
                .block_on(handle.runtime.submit_task(
                    &handle.auth,
                    "handoff authz",
                    "handoff authz description",
                ))
                .expect("submit");
            let claimed = handle
                .rt
                .block_on(handle.runtime.claim_task(&handle.auth, task, ttl))
                .expect("claim");
            let project_id = task_project(&mut handle, task.0);
            let body = handoff_body(HandoffBody {
                handle: &handle,
                task: task.0,
                run: claimed.task_run_id.0,
                token: claimed.fencing_token.0,
                project_id,
                memory_id,
                memory_hash: &memory_hash,
                key: "handoff-authz",
                summary: "authz",
            });

            let other_tenant = Uuid::now_v7();
            let other_workspace = Uuid::now_v7();
            let other_user = Uuid::now_v7();
            handle
                .admin
                .execute(
                    "INSERT INTO control.tenants(tenant_id,name,state) VALUES($1,$2,'ACTIVE')",
                    &[&other_tenant, &"handoff other tenant"],
                )
                .expect("other tenant");
            handle
                .admin
                .execute(
                    "INSERT INTO control.workspaces(workspace_id,tenant_id,name) VALUES($1,$2,'other')",
                    &[&other_workspace, &other_tenant],
                )
                .expect("other workspace");
            let other_scope = AuthorizationScope::new(
                TenantId(other_tenant),
                PrincipalId(other_user),
                Some(humaux_domain::ids::UserId(other_user)),
                BoundedSet::new([WorkspaceId(other_workspace)]).expect("one workspace"),
            );
            let mut other_body = body.clone();
            other_body["facet"]["workspace_id"] = json!(other_workspace);
            assert!(
                handle
                    .rt
                    .block_on(handoff_run(&handle.runtime, &other_scope, &other_body))
                    .is_err()
            );

            let foreign = AuthorizationScope::new(
                TenantId(handle.tenant_id),
                PrincipalId(handle.principal_id),
                handle.auth.user_id(),
                BoundedSet::new([WorkspaceId(Uuid::now_v7())]).expect("foreign workspace"),
            );
            assert_eq!(
                handle
                    .rt
                    .block_on(handoff_run(&handle.runtime, &foreign, &body)),
                Err(ErrorCode::Forbidden)
            );
            assert_eq!(handoff_count(&mut handle), 0);
            assert_eq!(facet_versions(&mut handle, project_id), 0);
            let (finished, _) = run_finished_and_task_state(&mut handle, claimed.task_run_id.0);
            assert!(!finished);
            purge_handoff_seals(&mut handle);
        },
    );
}
