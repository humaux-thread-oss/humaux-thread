//! `gateway::tests::continuity_get` — Real native MCP -> Gateway -> application -> one PostgreSQL RR continuity.get
//!   witness.
//! Depends-on: crates=[async-trait, axum, humaux-adapters, humaux-application, humaux-contracts, humaux-domain,
//!   humaux-infra-cell, humaux-protocol, humaux-retrieval, humaux-testkit, postgres, serde_json, sha2, time, tokio,
//!   uuid]; services=[PostgreSQL(role_gateway)
//!   r=[control.audit_events, control.usage_reservations, private.evidence_objects, private.memory_records] w=[control.api_keys,
//!   control.memberships, control.tenants, control.workspaces, private.continuity_facet_evidence_links,
//!   private.continuity_facet_memory_links, private.continuity_facet_slots, private.continuity_facet_versions,
//!   private.continuity_projects] x=[private.publish_continuity_facet, private.register_continuity_project],
//!   PostgreSQL(owner) r=[ops.commit_seq_seq, ops.model_call_ledger] w=[ops.outbox, private.evidence_objects,
//!   private.memory_records, projection.stream_log], HTTP(gateway)];
//!   env=[HUMAUX_CONTINUITY_W2_FORCE_NATIVE_CLEANUP_FAILURE,
//!   HUMAUX_CONTINUITY_W2_FORCE_NATIVE_PANIC]; modules=[adapters::postgres, gateway::limiter,
//!   adapters::qdrant, adapters::tests::support::operation_receipt_fixture, application::recall_read,
//!   application::retrieval_embedding_port,
//!   contracts::retrieval_config, domain::context, domain::dataclass, domain::error, domain::identity, domain::ids,
//!   gateway::context, gateway::bootstrap, gateway::guard, gateway::mcp_application, gateway::recall, gateway::remember,
//!   humaux-testkit, infra-cell::permit, infra-cell::resource, infra-cell::transport, protocol::edge, protocol::mcp,
//!   protocol::mcp_catalog, retrieval::rerank]
//! Called-by: [cargo-test]
//! Invariants: [each test connects, seeds and tears down its own PostgreSQL fixture; no test shares state across HUMAUX_CONTINUITY_W2_* fault-injection runs]
//! Spec: Baseline §73.5.1; ADR-0035

use humaux_gateway::limiter::RatePolicy;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv6Addr, SocketAddr},
    panic::{self, AssertUnwindSafe},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use humaux_adapters::{
    postgres::RuntimeDbPool,
    qdrant::{self, QdrantTransportError, VisibleCountFilter},
};
use humaux_application::{
    recall_read::{RerankAnswer, RerankCall, RerankLane, RerankPort},
    retrieval_embedding_port::{
        RetrievalEmbeddingInput, RetrievalEmbeddingOutcome, RetrievalEmbeddingPort,
    },
};
use humaux_domain::{
    context::ContextBudget, dataclass::DataClass, error::ErrorCode, identity::VisibilityClass,
    ids::WorkspaceId,
};
use humaux_gateway::{
    bootstrap::build_gateway_guard,
    context::ContextBootstrap,
    guard::{GatewayGuard, GuardRatePolicies, GuardSettings},
    mcp_application::{GatewayMcpApplication, Q03_NONCURRENT_SERVER_CONTROL},
    recall::{SemanticRecallRuntime, SemanticRecallVersions},
    remember::{ProcessFamily, RememberEventKind, RememberPolicy},
};
use humaux_infra_cell::{
    permit::{CallerId, CellAccessPermit, CellId, authorize_cell_access},
    resource::{CellAccessMode, IntraCellResource, IntraCellResourceRegistry, ResourceEntry},
    transport::{IntraCellError, IntraCellHttpTransport, IntraCellRequest, IntraCellResponse},
};
use humaux_protocol::{
    edge::{Cidr, TrustedProxyConfig, compute_api_key_hash},
    mcp::{McpAdapter, McpHttpConfig, ToolName},
    mcp_catalog::CanonicalCatalog,
};
use humaux_retrieval::rerank::ModelIdentity;
use humaux_testkit::run_db_fixture;
use postgres::{Client, GenericClient, Transaction};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};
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
const NIL: Uuid = Uuid::nil();
const FORCE_NATIVE_PANIC: &str = "HUMAUX_CONTINUITY_W2_FORCE_NATIVE_PANIC";
const FORCE_NATIVE_CLEANUP_FAILURE: &str = "HUMAUX_CONTINUITY_W2_FORCE_NATIVE_CLEANUP_FAILURE";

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
                    trusted_proxy_cidrs: vec![Cidr::from_str("127.0.0.1/32").unwrap()],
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

fn application(handle: &Handle, runtime: RuntimeDbPool) -> GatewayMcpApplication {
    let policy = RememberPolicy::new(
        // ADR-0054 D-D: the family only — no default (tenant, workspace) pair.
        ProcessFamily::new("workspace", "knowledge", "ingest", "v1").expect("trusted family"),
        handle.reasoning_domain_id,
        Duration::from_secs(60),
        DataClass::Internal,
        VisibilityClass::WorkspaceShared,
    )
    .unwrap();
    let bootstrap = ContextBootstrap::new(
        ContextBudget::new(2_048, 1_024).unwrap(),
        humaux_contracts::retrieval_config::resolve_registered_retrieval_profile(
            &Default::default(),
        )
        .unwrap(),
        &policy,
        std::time::Duration::from_secs(60),
    )
    .unwrap();
    let runtime = Arc::new(runtime);
    GatewayMcpApplication::new(
        CanonicalCatalog::load().unwrap(),
        guard(Arc::clone(&runtime)),
        runtime,
        policy,
        RememberEventKind::UserMessage,
        bootstrap,
    )
}

fn set_context(
    client: &mut impl GenericClient,
    tenant: Uuid,
    workspace: Uuid,
    principal: Uuid,
    user: Option<Uuid>,
) {
    client
        .query_one(
            "SELECT set_config('humaux.tenant_id',$1,true),\
                    set_config('humaux.workspace_id',$2,true),\
                    set_config('humaux.principal_id',$3,true),\
                    set_config('humaux.user_id',$4,true)",
            &[
                &tenant.to_string(),
                &workspace.to_string(),
                &principal.to_string(),
                &user.unwrap_or(NIL).to_string(),
            ],
        )
        .unwrap();
}

fn register(client: &mut Client, handle: &Handle, workspace: Uuid, project: Uuid, title: &str) {
    register_for(
        client,
        handle.tenant_id,
        workspace,
        project,
        handle.principal_id,
        handle.user_id,
        title,
    );
}

fn register_for(
    client: &mut Client,
    tenant: Uuid,
    workspace: Uuid,
    project: Uuid,
    principal: Uuid,
    user: Uuid,
    title: &str,
) {
    client.batch_execute("BEGIN").unwrap();
    set_context(client, tenant, workspace, principal, Some(user));
    client
        .query_one(
            "SELECT private.register_continuity_project($1,$2,$3,$4,$5,$6)",
            &[
                &tenant,
                &workspace,
                &project,
                &principal,
                &Some(user),
                &title,
            ],
        )
        .unwrap();
    client.batch_execute("COMMIT").unwrap();
}

enum GoalSource {
    Memory(Uuid),
    Evidence(Uuid),
}

fn publish_goal(
    client: &mut Client,
    handle: &mut Handle,
    project: Uuid,
    source: GoalSource,
    published_state: &str,
) -> Value {
    let (id, select_hash) = match source {
        GoalSource::Memory(id) => (
            id,
            "SELECT sha256(convert_to(content::text,'UTF8')) FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$2",
        ),
        GoalSource::Evidence(id) => (
            id,
            "SELECT payload_sha256 FROM private.evidence_objects WHERE tenant_id=$1 AND evidence_id=$2",
        ),
    };
    let hash: Vec<u8> = handle
        .admin
        .query_one(select_hash, &[&handle.tenant_id, &id])
        .unwrap()
        .get(0);
    let (memories, memory_hashes, evidence, evidence_hashes) = match source {
        GoalSource::Memory(_) => (vec![id], vec![hash], vec![], vec![]),
        GoalSource::Evidence(_) => (vec![], vec![], vec![id], vec![hash]),
    };
    client.batch_execute("BEGIN").unwrap();
    set_context(
        client,
        handle.tenant_id,
        handle.workspace_id,
        handle.principal_id,
        Some(handle.user_id),
    );
    let body = json!({"goal":"native continuity"});
    let row = client
        .query_one(
            "SELECT facet_version_id, facet_version, encode(body_sha256,'hex') AS body_hash \
             FROM private.publish_continuity_facet(\
               $1,$2,$3,$4,$5,'GOAL',0,$6,$7,$8,$9,$10,$11)",
            &[
                &handle.tenant_id,
                &handle.workspace_id,
                &project,
                &handle.principal_id,
                &Some(handle.user_id),
                &published_state,
                &body,
                &memories,
                &memory_hashes,
                &evidence,
                &evidence_hashes,
            ],
        )
        .unwrap();
    client.batch_execute("COMMIT").unwrap();
    json!({
        "facet_version_id": row.get::<_, Uuid>("facet_version_id"),
        "facet_version": row.get::<_, i64>("facet_version"),
        "body": body,
        "body_sha256": row.get::<_, String>("body_hash"),
        "memory_source_ids": memories,
        "evidence_source_ids": evidence
    })
}

async fn start(application: GatewayMcpApplication) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let catalog = CanonicalCatalog::load().unwrap().trusted_catalog().unwrap();
    let adapter = McpAdapter::new(
        Arc::new(application),
        catalog,
        McpHttpConfig::new(vec![HOST.into()], vec![ORIGIN.into()], 64 * 1024).unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            adapter
                .router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (address, server)
}

async fn stop_server(server: tokio::task::JoinHandle<()>) -> Result<(), String> {
    server.abort();
    match server.await {
        Err(error) if error.is_cancelled() => {
            eprintln!(
                "continuity_native_server_join pid={} result=cancelled",
                std::process::id()
            );
            Ok(())
        }
        Ok(()) => Err("continuity native server exited cleanly before cancellation".into()),
        Err(error) => Err(format!("continuity native server failed: {error}")),
    }
}

fn exact_fault_mode(name: &str) -> bool {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            panic!("{name} must be unset or exactly 1")
        }
    }
}

fn fixture_forwarded(tenant_id: Uuid) -> Ipv6Addr {
    Ipv6Addr::from((0x2001_0db8_u128 << 96) | (tenant_id.as_u128() & ((1_u128 << 96) - 1)))
}

#[derive(Debug)]
struct HttpResponse {
    status: String,
    headers: Vec<String>,
    body: String,
    json: Value,
}

#[derive(Debug, Eq, PartialEq)]
struct ComparableResponse {
    status: String,
    headers: Vec<String>,
    body: String,
}

fn comparable_response(response: &HttpResponse) -> (ComparableResponse, String) {
    let mut raw_date = None;
    let headers = response
        .headers
        .iter()
        .map(|header| {
            let (name, value) = header
                .split_once(':')
                .unwrap_or_else(|| panic!("malformed response header sha={}", digest(header)));
            if name.eq_ignore_ascii_case("date") {
                assert!(raw_date.is_none(), "response must contain exactly one Date");
                let value = value.trim_matches([' ', '\t']);
                assert!(
                    is_imf_fixdate(value),
                    "response Date is not a valid IMF-fixdate"
                );
                raw_date = Some(value.to_owned());
                let ows_prefix_len = header[name.len() + 1..].len()
                    - header[name.len() + 1..]
                        .trim_start_matches([' ', '\t'])
                        .len();
                let value_start = name.len() + 1 + ows_prefix_len;
                let value_end = value_start + value.len();
                format!(
                    "{}<validated-http-date>{}",
                    &header[..value_start],
                    &header[value_end..]
                )
            } else {
                header.clone()
            }
        })
        .collect();
    let raw_date = raw_date.expect("response must contain exactly one Date");
    (
        ComparableResponse {
            status: response.status.clone(),
            headers,
            body: response.body.clone(),
        },
        raw_date,
    )
}

fn is_imf_fixdate(value: &str) -> bool {
    let bytes = value.as_bytes();
    value.len() == 29
        && bytes[0..3].iter().all(u8::is_ascii_alphabetic)
        && &bytes[3..5] == b", "
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b' '
        && bytes[8..11].iter().all(u8::is_ascii_alphabetic)
        && bytes[11] == b' '
        && bytes[12..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b' '
        && bytes[17..19].iter().all(u8::is_ascii_digit)
        && bytes[19] == b':'
        && bytes[20..22].iter().all(u8::is_ascii_digit)
        && bytes[22] == b':'
        && bytes[23..25].iter().all(u8::is_ascii_digit)
        && &bytes[25..29] == b" GMT"
        && OffsetDateTime::parse(value, &Rfc2822).is_ok()
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn assert_equivalent(left: &ComparableResponse, right: &ComparableResponse, pair: usize) {
    assert_eq!(
        left.status, right.status,
        "failure status differs at pair {pair}"
    );
    assert!(
        left.headers == right.headers,
        "failure headers differ at pair {pair}: left_sha={} right_sha={}",
        digest(&left.headers.join("\n")),
        digest(&right.headers.join("\n"))
    );
    assert!(
        left.body == right.body,
        "failure body differs at pair {pair}: left_sha={} right_sha={}",
        digest(&left.body),
        digest(&right.body)
    );
}

#[derive(Debug)]
struct WrongTenantIds {
    tenant: Uuid,
    workspace: Uuid,
    user: Uuid,
}

#[derive(Debug, Default)]
struct NativeOwnedRows {
    projects: Vec<Uuid>,
    wrong_tenant: Option<WrongTenantIds>,
}

impl NativeOwnedRows {
    fn seed_wrong_tenant(
        &mut self,
        client: &mut Client,
        tenant: Uuid,
        workspace: Uuid,
        user: Uuid,
    ) {
        assert!(self.wrong_tenant.is_none(), "wrong tenant seeded once");
        let mut seed = client.transaction().expect("begin wrong-tenant seed");
        assert_eq!(
            seed.execute(
                "INSERT INTO control.tenants(tenant_id,name,state) VALUES($1,'wrong','ACTIVE')",
                &[&tenant],
            )
            .expect("seed wrong tenant"),
            1
        );
        assert_eq!(
            seed.execute(
                "INSERT INTO control.memberships(tenant_id,user_id,role,state) \
                 VALUES($1,$2,'OWNER','ACTIVE')",
                &[&tenant, &user],
            )
            .expect("seed wrong-tenant membership"),
            1
        );
        assert_eq!(
            seed.execute(
                "INSERT INTO control.workspaces(workspace_id,tenant_id,name) \
                 VALUES($1,$2,'wrong')",
                &[&workspace, &tenant],
            )
            .expect("seed wrong-tenant workspace"),
            1
        );
        seed.commit().expect("commit wrong-tenant seed");
        self.wrong_tenant = Some(WrongTenantIds {
            tenant,
            workspace,
            user,
        });
    }

    fn track_project(&mut self, project: Uuid) {
        assert!(!self.projects.contains(&project), "project tracked once");
        self.projects.push(project);
    }

    fn finish_projects(cleanup: &mut Transaction<'_>, projects: &[Uuid]) -> Result<(), String> {
        cleanup
            .query_one(
                "SELECT pg_advisory_xact_lock(\
                   hashtextextended('operation_receipt_fixture_continuity_cleanup',0))",
                &[],
            )
            .map_err(|error| format!("lock native continuity cleanup: {error:?}"))?;
        cleanup
            .batch_execute(
                "ALTER TABLE private.continuity_facet_memory_links \
                   DISABLE TRIGGER continuity_facet_memory_links_append_only; \
                 ALTER TABLE private.continuity_facet_evidence_links \
                   DISABLE TRIGGER continuity_facet_evidence_links_append_only; \
                 ALTER TABLE private.continuity_facet_versions \
                   DISABLE TRIGGER continuity_facet_versions_append_only; \
                 ALTER TABLE private.continuity_projects \
                   DISABLE TRIGGER continuity_project_mutation_guard",
            )
            .map_err(|error| format!("disable native continuity triggers: {error:?}"))?;
        for statement in [
            "DELETE FROM private.continuity_facet_memory_links WHERE project_id=ANY($1)",
            "DELETE FROM private.continuity_facet_evidence_links WHERE project_id=ANY($1)",
            "DELETE FROM private.continuity_facet_slots WHERE project_id=ANY($1)",
            "DELETE FROM private.continuity_facet_versions WHERE project_id=ANY($1)",
        ] {
            cleanup
                .execute(statement, &[&projects])
                .map_err(|error| format!("delete native project child: {error:?}"))?;
        }
        let deleted = cleanup
            .execute(
                "DELETE FROM private.continuity_projects WHERE project_id=ANY($1)",
                &[&projects],
            )
            .map_err(|error| format!("delete native projects: {error:?}"))?;
        if deleted != projects.len() as u64 {
            return Err(format!(
                "native project cleanup rowcount: expected={} actual={deleted}",
                projects.len()
            ));
        }
        cleanup
            .batch_execute("SET CONSTRAINTS ALL IMMEDIATE")
            .map_err(|error| format!("validate native cleanup constraints: {error:?}"))?;
        cleanup
            .batch_execute(
                "ALTER TABLE private.continuity_facet_memory_links \
                   ENABLE TRIGGER continuity_facet_memory_links_append_only; \
                 ALTER TABLE private.continuity_facet_evidence_links \
                   ENABLE TRIGGER continuity_facet_evidence_links_append_only; \
                 ALTER TABLE private.continuity_facet_versions \
                   ENABLE TRIGGER continuity_facet_versions_append_only; \
                 ALTER TABLE private.continuity_projects \
                   ENABLE TRIGGER continuity_project_mutation_guard",
            )
            .map_err(|error| format!("restore native continuity triggers: {error:?}"))?;
        Ok(())
    }

    fn finish(&mut self, client: &mut Client) -> Result<(), String> {
        let mut cleanup = client
            .transaction()
            .map_err(|error| format!("begin native cleanup: {error:?}"))?;
        if !self.projects.is_empty() {
            Self::finish_projects(&mut cleanup, &self.projects)?;
        }
        if let Some(ids) = &self.wrong_tenant {
            for (label, deleted) in [
                (
                    "membership",
                    cleanup
                        .execute(
                            "DELETE FROM control.memberships WHERE tenant_id=$1 AND user_id=$2",
                            &[&ids.tenant, &ids.user],
                        )
                        .map_err(|error| format!("delete wrong-tenant membership: {error:?}"))?,
                ),
                (
                    "workspace",
                    cleanup
                        .execute(
                            "DELETE FROM control.workspaces WHERE tenant_id=$1 AND workspace_id=$2",
                            &[&ids.tenant, &ids.workspace],
                        )
                        .map_err(|error| format!("delete wrong-tenant workspace: {error:?}"))?,
                ),
                (
                    "tenant",
                    cleanup
                        .execute(
                            "DELETE FROM control.tenants WHERE tenant_id=$1",
                            &[&ids.tenant],
                        )
                        .map_err(|error| format!("delete wrong tenant: {error:?}"))?,
                ),
            ] {
                if deleted != 1 {
                    return Err(format!(
                        "wrong-tenant {label} cleanup rowcount: expected=1 actual={deleted}"
                    ));
                }
            }
        }
        cleanup
            .commit()
            .map_err(|error| format!("commit native cleanup: {error:?}"))?;
        self.projects.clear();
        self.wrong_tenant = None;
        Ok(())
    }
}

impl Drop for NativeOwnedRows {
    fn drop(&mut self) {
        if !self.projects.is_empty() || self.wrong_tenant.is_some() {
            eprintln!(
                "native owned rows left armed: projects={:?} wrong_tenant={:?}",
                self.projects, self.wrong_tenant
            );
        }
    }
}

async fn request(
    address: SocketAddr,
    bearer: &str,
    arguments: Value,
    forwarded: Ipv6Addr,
) -> HttpResponse {
    let body = json!({
        "jsonrpc":"2.0",
        "id":1,
        "method":"tools/call",
        "params":{
            "name":"continuity",
            "arguments":arguments,
            "_meta":{
                "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                "io.modelcontextprotocol/clientInfo":{"name":"continuity-w2","version":"1"},
                "io.modelcontextprotocol/clientCapabilities":{}
            }
        }
    })
    .to_string();
    let headers = [
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", "continuity"),
        ("Authorization", bearer),
    ];
    // dep: HTTP(gateway) — test helper dials the gateway's own HTTP listener
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {ORIGIN}\r\nConnection: close\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(value);
        wire.push_str("\r\n");
    }
    wire.push_str("Forwarded: ");
    wire.push_str(&forwarded.to_string());
    wire.push_str("\r\n");
    wire.push_str("\r\n");
    wire.push_str(&body);
    stream.write_all(wire.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let mut head_lines = head.lines();
    let status = head_lines.next().unwrap().to_owned();
    let headers: Vec<String> = head_lines.map(str::to_owned).collect();
    let body = if body.starts_with("event:") {
        body.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap()
    } else {
        body
    };
    HttpResponse {
        status,
        headers,
        body: body.to_owned(),
        json: serde_json::from_str(body).unwrap(),
    }
}

fn assert_not_found(response: &HttpResponse) {
    assert_eq!(response.json["result"]["isError"], true, "{:?}", response);
    assert_eq!(
        response.json["result"]["structuredContent"]["code"], "NOT_FOUND",
        "{:?}",
        response
    );
}

fn assert_continuity_result(response: &HttpResponse, project: Uuid, goal: Value) {
    let value = &response.json["result"]["structuredContent"];
    assert_ne!(response.json["result"]["isError"], true, "{response:?}");
    CanonicalCatalog::load()
        .unwrap()
        .validate_output(ToolName::Continuity, value)
        .unwrap();
    assert_eq!(value["project_id"], project.to_string());
    let current = if goal["status"] == "CURRENT" { 3 } else { 2 };
    assert_eq!(value["facets"][0], goal);
    let statuses: Vec<&str> = value["facets"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .map(|facet| facet["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses,
        [
            "MISSING",
            "MISSING",
            "MISSING",
            "MISSING",
            "MISSING",
            "MISSING",
            "UNAVAILABLE",
            "UNAVAILABLE",
            "UNAVAILABLE",
            "UNAVAILABLE",
            "UNAVAILABLE",
            "UNAVAILABLE",
            "CURRENT",
            "MISSING",
            "MISSING",
            "CURRENT",
        ],
        "§25.3.1 ordered census after GOAL"
    );
    assert_eq!(value["facets"][13]["payload_ref"], "#/handoff");
    assert_eq!(value["facets"][16]["payload_ref"], "#/coverage");
    let coverage = &value["coverage"];
    assert_eq!(coverage["required"], 17);
    assert_eq!(coverage["current"], current);
    assert_eq!(coverage["missing"], 8);
    assert_eq!(coverage["unavailable"], 6);
    assert_eq!(coverage["stale"], u64::from(goal["status"] == "STALE"));
    assert_eq!(
        coverage["conflicted"],
        u64::from(goal["status"] == "CONFLICTED")
    );
    assert!((coverage["ratio"].as_f64().unwrap() - f64::from(current) / 17.0).abs() < f64::EPSILON);
    assert_eq!(coverage["completeness_class"], "CANNOT_ESTABLISH");
    for field in ["context_snapshot_seq", "snapshot_token_sha256"] {
        assert!(value["handoff"].get(field).is_some());
        assert_eq!(value["handoff"][field], value["snapshot"][field], "{field}");
    }
}

async fn assert_no_limit(address: SocketAddr, bearer: &str, forwarded: Ipv6Addr, project: Uuid) {
    let refused = request(
        address,
        bearer,
        json!({"action":"get","project_id":project,"limit":1}),
        forwarded,
    )
    .await;
    assert_eq!(
        refused.json["error"]["data"]["code"], "INVALID_INPUT",
        "{refused:?}"
    );
}

async fn assert_noncurrent_server_control(
    address: SocketAddr,
    bearer: &str,
    forwarded: Ipv6Addr,
    scope: (Uuid, Uuid),
    goal: &Value,
    target: &'static str,
) {
    let (project, workspace) = scope;
    let arguments = json!({"action":"get","project_id":project,"workspace_id":workspace});
    let baseline = request(address, bearer, arguments.clone(), forwarded).await;
    assert_continuity_result(&baseline, project, goal.clone());
    let facet = baseline.json["result"]["structuredContent"]["facets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facet| facet["mode"] == "SOURCE_BACKED" && facet["status"] == target)
        .expect("unmodified fixture has the target state");
    assert!(facet.get("current").is_none());
    let kind = facet["kind"].as_str().unwrap();
    assert_eq!(baseline.json["id"], 1);
    eprintln!(
        "Q03_SERVER_NONCURRENT baseline status={target} kind={kind} http={:?} id=1 normal_assertion=PASS current=false",
        baseline.status
    );

    assert!(
        Q03_NONCURRENT_SERVER_CONTROL
            .lock()
            .unwrap()
            .replace(target)
            .is_none()
    );
    let rejected = request(address, bearer, arguments.clone(), forwarded).await;
    assert_eq!(rejected.json["id"], 1);
    assert_eq!(rejected.json["result"]["isError"], true);
    assert_eq!(
        rejected.json["result"]["structuredContent"],
        json!({"code": ErrorCode::Internal.as_str()})
    );
    assert!(!rejected.body.contains("Q03_SERVER_NONCURRENT_PLACEHOLDER"));
    let normal = panic::catch_unwind(|| assert_continuity_result(&rejected, project, goal.clone()));
    assert!(
        normal.is_err(),
        "invalid server output must fail the ordinary success assertion"
    );
    eprintln!(
        "Q03_SERVER_NONCURRENT variant status={target} kind={kind} http={:?} id=1 mcp_is_error=true mcp_code={} normal_assertion=REJECTED_IS_ERROR facets=false placeholder=false",
        rejected.status,
        ErrorCode::Internal.as_str()
    );

    assert!(Q03_NONCURRENT_SERVER_CONTROL.lock().unwrap().is_none());
    let restored = request(address, bearer, arguments, forwarded).await;
    assert_continuity_result(&restored, project, goal.clone());
    assert_eq!(restored.json["id"], 1);
    assert!(
        restored.json["result"]["structuredContent"]["facets"]
            .as_array()
            .unwrap()
            .contains(facet)
    );
    eprintln!(
        "Q03_SERVER_NONCURRENT restored status={target} kind={kind} http={:?} id=1 normal_assertion=PASS same_facet=true",
        restored.status
    );
}

fn set_fixture_source(
    owner: &mut Client,
    tenant: Uuid,
    memory: Uuid,
    workspace: Uuid,
    status: &str,
) {
    assert_eq!(
        owner
            .execute(
                "UPDATE private.memory_records SET visibility_workspace_id=$3, status=$4 \
             WHERE tenant_id=$1 AND memory_id=$2 AND status='active'",
                &[&tenant, &memory, &workspace, &status],
            )
            .unwrap(),
        1
    );
}

async fn assert_stale_source(
    address: SocketAddr,
    bearer: &str,
    forwarded: Ipv6Addr,
    project: Uuid,
    workspace: Uuid,
    diagnostic: &str,
) {
    let stale = request(
        address,
        bearer,
        json!({"action":"get","project_id":project,"workspace_id":workspace}),
        forwarded,
    )
    .await;
    assert_continuity_result(
        &stale,
        project,
        json!({
            "kind":"GOAL", "mode":"SOURCE_BACKED", "status":"STALE",
            "diagnostic_code":diagnostic
        }),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
// ponytail: nesting past clippy.toml's 5 (§78.4 / G-M01-8, measured 39973585345); M01-6 refactors nothing
#[allow(clippy::excessive_nesting)]
fn native_gateway_preserves_raw_workspace_non_disclosure_and_validates_output() {
    run_db_fixture::<Fixture, _>(
        "native_gateway_preserves_raw_workspace_non_disclosure_and_validates_output",
        |mut handle| {
            let force_native_panic = exact_fault_mode(FORCE_NATIVE_PANIC);
            let force_cleanup_failure = exact_fault_mode(FORCE_NATIVE_CLEANUP_FAILURE);
            let forwarded = fixture_forwarded(handle.tenant_id);
            let project = Uuid::now_v7();
            let conflicted = Uuid::now_v7();
            let archived = Uuid::now_v7();
            let unauthorized = Uuid::now_v7();
            let wrong_tenant_project = Uuid::now_v7();
            let absent = Uuid::now_v7();
            let wrong_tenant = Uuid::now_v7();
            let wrong_tenant_workspace = Uuid::now_v7();
            let mut owned = NativeOwnedRows::default();
            let run_result = panic::catch_unwind(AssertUnwindSafe(|| {
                let prefix = format!("ct{}", &Uuid::new_v4().simple().to_string()[..12]);
                let wire = format!("{prefix}.{}", "d".repeat(32));
                let credential = handle.seed_synthetic_service_credential_and_window(
                    SyntheticCredentialScopes::ContextRead,
                    &prefix,
                    &wire,
                    &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
                    20,
                );
                let source = handle.seed_workspace_visible_context_record();
                let other_workspace = handle.seed_workspace();
                owned.seed_wrong_tenant(
                    &mut handle.admin,
                    wrong_tenant,
                    wrong_tenant_workspace,
                    handle.user_id,
                );
                let mut gateway = handle.gateway_client().unwrap();
                register(
                    &mut gateway,
                    &handle,
                    handle.workspace_id,
                    project,
                    "native",
                );
                owned.track_project(project);
                let goal = publish_goal(
                    &mut gateway,
                    &mut handle,
                    project,
                    GoalSource::Memory(source.memory_id),
                    "CURRENT",
                );
                register(
                    &mut gateway,
                    &handle,
                    handle.workspace_id,
                    conflicted,
                    "noncurrent server conflict fixture",
                );
                owned.track_project(conflicted);
                publish_goal(
                    &mut gateway,
                    &mut handle,
                    conflicted,
                    GoalSource::Memory(source.memory_id),
                    "CONFLICTED",
                );
                register(
                    &mut gateway,
                    &handle,
                    handle.workspace_id,
                    archived,
                    "archived",
                );
                owned.track_project(archived);
                register(
                    &mut gateway,
                    &handle,
                    other_workspace,
                    unauthorized,
                    "unauthorized",
                );
                owned.track_project(unauthorized);
                register_for(
                    &mut gateway,
                    wrong_tenant,
                    wrong_tenant_workspace,
                    wrong_tenant_project,
                    handle.principal_id,
                    handle.user_id,
                    "wrong tenant",
                );
                owned.track_project(wrong_tenant_project);
                handle
                    .admin
                    .execute(
                        "UPDATE private.continuity_projects SET lifecycle_state='ARCHIVED'\
                         WHERE project_id=$1",
                        &[&archived],
                    )
                    .unwrap();

                let unbound_prefix = format!("cu{}", &Uuid::new_v4().simple().to_string()[..12]);
                let unbound_wire = format!("{unbound_prefix}.{}", "e".repeat(32));
                let unbound = handle.seed_synthetic_service_credential(
                    SyntheticCredentialScopes::ContextRead,
                    &unbound_prefix,
                    &unbound_wire,
                    &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &unbound_wire),
                );
                handle
                    .admin
                    .execute(
                        "UPDATE control.api_keys SET workspace_id=NULL WHERE api_key_id=$1",
                        &[&unbound.api_key_id],
                    )
                    .unwrap();

                let polluted_dsn = format!(
                    "{}?options=-c%20humaux.workspace_id%3D{}%20-c%20humaux.user_id%3D{}",
                    handle.gateway_dsn_for_process(),
                    other_workspace,
                    Uuid::now_v7()
                );
                let runtime_handle = handle.rt.handle().clone();
                let runtime = runtime_handle
                    // dep: PostgreSQL(role_gateway) — test fixture pool for the continuity.get integration test
                    .block_on(RuntimeDbPool::connect(&polluted_dsn))
                    .expect("checked polluted Gateway pool");
                let app = application(&handle, runtime);
                let credential_bearer = credential.bearer.clone();
                let unbound_bearer = unbound.bearer.clone();
                let mut owner = handle.owner_client().expect("separate fixture writer");
                let (tenant, workspace, memory) =
                    (handle.tenant_id, handle.workspace_id, source.memory_id);
                let (change_source, mut changes) =
                    tokio::sync::mpsc::channel::<(Uuid, &str, tokio::sync::oneshot::Sender<()>)>(1);
                let writer = runtime_handle.spawn_blocking(move || {
                    while let Some((source_workspace, status, committed)) = changes.blocking_recv()
                    {
                        set_fixture_source(&mut owner, tenant, memory, source_workspace, status);
                        if committed.send(()).is_err() {
                            break;
                        }
                    }
                });
                runtime_handle.block_on(async move {
                    let (address, server) = start(app).await;
                    let requests = tokio::spawn(async move {
                        if force_native_panic {
                            panic!("continuity forced native panic witness");
                        }
                        // ADR-0035 (card 13): an unbound PAT is no longer an empty workspace
                        // set. `allowed_workspace_ids` is derived per request from live ACTIVE
                        // control.workspace_memberships, so this credential reads exactly the
                        // workspaces its user is a member of — here the fixture's own workspace,
                        // which holds `project`. (Baseline §73.5.1 corrected in the same change;
                        // a machine key with no bound workspace still has an empty set.)
                        // Non-disclosure is unchanged where it matters: an unbound PAT must
                        // still not learn anything about a workspace it holds no membership in.
                        // `unauthorized` lives in `other_workspace`, which was seeded WITHOUT a
                        // membership (the freeze rule), so this stays NOT_FOUND and remains the
                        // seventh member of the byte-identical failure set compared below.
                        let unbound_failure = request(
                            address,
                            &unbound_bearer,
                            json!({"action":"get","project_id":unauthorized}),
                            forwarded,
                        )
                        .await;
                        assert_not_found(&unbound_failure);
                        let success = request(
                            address,
                            &credential_bearer,
                            json!({"action":"get","project_id":project}),
                            forwarded,
                        )
                        .await;
                        let current_goal = json!({
                            "kind":"GOAL", "mode":"SOURCE_BACKED", "status":"CURRENT", "current":goal
                        });
                        assert_continuity_result(&success, project, current_goal.clone());

                        // Gate witness: this delay must cross Hyper's cached Date second.
                        tokio::time::sleep(Duration::from_millis(1_100)).await;
                        let mut failures = Vec::new();
                        for arguments in [
                            json!({"action":"get","project_id":absent}),
                            json!({"action":"get","project_id":archived}),
                            json!({"action":"get","project_id":wrong_tenant_project}),
                            json!({"action":"get","project_id":unauthorized}),
                            json!({"action":"get","project_id":project,"workspace_id":other_workspace}),
                            json!({"action":"get","project_id":project,"workspace_id":NIL}),
                        ] {
                            let failure =
                                request(address, &credential_bearer, arguments, forwarded).await;
                            assert_not_found(&failure);
                            failures.push(failure);
                        }
                        failures.push(unbound_failure);
                        let comparable: Vec<_> = failures.iter().map(comparable_response).collect();
                        let raw_dates: BTreeSet<_> = comparable
                            .iter()
                            .map(|(_, raw_date)| raw_date.as_str())
                            .collect();
                        assert!(
                            raw_dates.len() >= 2,
                            "cross-second witness requires at least two raw Date values"
                        );
                        eprintln!(
                            "continuity_native_date_witness distinct={} sha={:?}",
                            raw_dates.len(),
                            raw_dates
                                .iter()
                                .map(|value| digest(value))
                                .collect::<Vec<_>>()
                        );
                        for (pair_index, pair) in comparable.windows(2).enumerate() {
                            assert_equivalent(&pair[0].0, &pair[1].0, pair_index);
                        }
                        assert_no_limit(address, &credential_bearer, forwarded, project).await;
                        let conflicted_goal = json!({
                            "kind":"GOAL", "mode":"SOURCE_BACKED", "status":"CONFLICTED",
                            "diagnostic_code":"UNRESOLVED_SEMANTIC_CONFLICT"
                        });
                        assert_noncurrent_server_control(
                            address, &credential_bearer, forwarded, (conflicted, workspace),
                            &conflicted_goal, "CONFLICTED",
                        ).await;
                        for (source_workspace, status, diagnostic) in [
                            (other_workspace, "active", Some("VISIBILITY_REVALIDATION_FAILED")),
                            (workspace, "active", None),
                            (workspace, "revoked", Some("SOURCE_REVALIDATION_FAILED")),
                        ] {
                            let (committed, after_commit) = tokio::sync::oneshot::channel();
                            change_source.send((source_workspace, status, committed)).await.unwrap();
                            after_commit.await.expect("source change committed");
                            if let Some(diagnostic) = diagnostic {
                                assert_stale_source(address, &credential_bearer, forwarded, project, workspace, diagnostic).await;
                            } else {
                                let restored = request(address, &credential_bearer,
                                    json!({"action":"get","project_id":project,"workspace_id":workspace}),
                                    forwarded,
                                ).await;
                                assert_continuity_result(&restored, project, current_goal.clone());
                            }
                        }
                        let stale_goal = json!({
                            "kind":"GOAL", "mode":"SOURCE_BACKED", "status":"STALE",
                            "diagnostic_code":"SOURCE_REVALIDATION_FAILED"
                        });
                        for target in ["STALE", "MISSING", "UNAVAILABLE"] {
                            assert_noncurrent_server_control(
                                address, &credential_bearer, forwarded, (project, workspace),
                                &stale_goal, target,
                            ).await;
                        }
                        drop(change_source);
                        writer.await.expect("fixture writer finished");
                    });
                    let request_result = requests.await;
                    let stop_result = stop_server(server).await;
                    match (request_result, stop_result) {
                        (Ok(()), Ok(())) => {}
                        (Ok(()), Err(stop_error)) => panic!("{stop_error}"),
                        (Err(request_error), Ok(())) if request_error.is_panic() => {
                            panic::resume_unwind(request_error.into_panic());
                        }
                        (Err(request_error), Ok(())) => {
                            panic!("continuity request task failed: {request_error}");
                        }
                        (Err(request_error), Err(stop_error)) => {
                            eprintln!("continuity server cleanup secondary failure: {stop_error}");
                            if request_error.is_panic() {
                                panic::resume_unwind(request_error.into_panic());
                            }
                            panic!("continuity request task failed: {request_error}; {stop_error}");
                        }
                    }
                });
                let receipt: (i64, i64, i64) = handle
                    .admin
                    .query_one(
                        "SELECT \
                           (SELECT count(*) FROM control.usage_reservations \
                            WHERE tenant_id=$1 AND operation='continuity.get' AND status='CONSUMED'), \
                           (SELECT count(*) FROM control.audit_events \
                            WHERE tenant_id=$1 AND resource_id='continuity.get' \
                              AND action='MCP_REQUEST_FINISHED' AND result='OK'), \
                           (SELECT count(*) FROM ops.model_call_ledger WHERE tenant_id=$1)",
                        &[&handle.tenant_id],
                    )
                    .map(|row| (row.get(0), row.get(1), row.get(2)))
                    .unwrap();
                assert_eq!(
                    receipt,
                    (12, 12, 0),
                    "four original and eight control reads metered, with zero model ledger rows"
                );
                eprintln!(
                    "G25-2 native get: 17 facets; 7 equivalent NOT_FOUND; limit rejected; GOAL current -> visibility stale -> current -> source stale; snapshot/handoff identity; model ledger=0"
                );
            }));
            let mut cleanup_result = owned.finish(&mut handle.admin);
            if force_cleanup_failure && cleanup_result.is_ok() {
                cleanup_result = Err("continuity forced native cleanup failure witness".into());
            }
            match (run_result, cleanup_result) {
                (Ok(()), Ok(())) => {}
                (Ok(()), Err(cleanup_error)) => panic!("{cleanup_error}"),
                (Err(original_panic), Ok(())) => panic::resume_unwind(original_panic),
                (Err(original_panic), Err(cleanup_error)) => {
                    eprintln!("continuity native cleanup secondary failure: {cleanup_error}");
                    panic::resume_unwind(original_panic);
                }
            }
        },
    );
}

#[derive(Default)]
struct CountingContinuityTransport {
    embed: AtomicUsize,
    rerank: AtomicUsize,
    qdrant: AtomicUsize,
}

impl CountingContinuityTransport {
    fn counts(&self) -> [usize; 3] {
        [&self.embed, &self.rerank, &self.qdrant].map(|count| count.load(Ordering::SeqCst))
    }

    fn qdrant_registry() -> IntraCellResourceRegistry {
        let cell = CellId(Uuid::now_v7());
        let caller = CallerId("continuity-fixture".into());
        let qdrant = ResourceEntry::new(
            "127.0.0.1",
            6333,
            cell,
            vec!["127.0.0.1/32".parse().unwrap()],
            BTreeSet::from([caller.clone()]),
            false,
        )
        .unwrap()
        .with_access_mode(CellAccessMode::QdrantReadOnly);
        IntraCellResourceRegistry::new(
            BTreeMap::from([(IntraCellResource::QDRANT_REST, qdrant)]),
            cell,
            caller,
        )
    }

    fn runtime(self: &Arc<Self>, registry: &IntraCellResourceRegistry) -> SemanticRecallRuntime {
        let model = ModelIdentity::new(
            "fixture/rerank",
            "v1",
            "fixture",
            &"a".repeat(64),
            &"b".repeat(64),
        )
        .unwrap();
        SemanticRecallRuntime::new(
            self.clone(),
            self.clone(),
            registry.clone(),
            SemanticRecallVersions {
                embedding_version: "fixture-v1".into(),
                dimension: 4,
            },
            Duration::from_secs(5),
            Some(RerankLane::new(self.clone(), model)),
        )
        .unwrap()
    }
}

#[async_trait::async_trait]
impl RetrievalEmbeddingPort for CountingContinuityTransport {
    async fn embed_query(
        &self,
        _input: RetrievalEmbeddingInput<'_>,
    ) -> Result<RetrievalEmbeddingOutcome, ErrorCode> {
        self.embed.fetch_add(1, Ordering::SeqCst);
        Err(ErrorCode::DependencyUnavailable)
    }
}

#[async_trait::async_trait]
impl RerankPort for CountingContinuityTransport {
    async fn rerank(&self, _call: RerankCall<'_>) -> RerankAnswer {
        self.rerank.fetch_add(1, Ordering::SeqCst);
        RerankAnswer::Failed { class: "transport" }
    }
}

#[async_trait::async_trait]
impl IntraCellHttpTransport for CountingContinuityTransport {
    async fn execute(
        &self,
        _permit: &CellAccessPermit,
        _request: IntraCellRequest,
    ) -> Result<IntraCellResponse, IntraCellError> {
        self.qdrant.fetch_add(1, Ordering::SeqCst);
        Err(IntraCellError::WriteDenied)
    }
}

fn associate_fixture_evidence(owner: &mut Client, tenant: Uuid, evidence: Uuid, state: &str) {
    owner.query_one(
        "WITH seq AS (SELECT nextval('ops.commit_seq_seq') AS n), \
         stream AS (INSERT INTO projection.stream_log(tenant_id,scope_kind,scope_id,domain, \
             projection_kind,projection_version,stream_seq,commit_seq,state,settled_at) \
             SELECT $1,'tenant',$1,'knowledge','continuity-w3','v1',n,n,$3,now() FROM seq \
             RETURNING commit_seq) \
         INSERT INTO ops.outbox(tenant_id,commit_seq,stream_seq,event_type,evidence_id) \
             SELECT $1,commit_seq,commit_seq,'EVIDENCE_ACCEPTED',$2 FROM stream RETURNING commit_seq",
        &[&tenant, &evidence, &state],
    ).unwrap();
}

fn assert_transport_calibration(
    handle: &Handle,
    transport: &CountingContinuityTransport,
    registry: &IntraCellResourceRegistry,
) {
    handle.rt.block_on(async {
        assert!(
            transport
                .embed_query(RetrievalEmbeddingInput {
                    authorization: &handle.auth,
                    workspace_id: WorkspaceId(handle.workspace_id),
                    request_id: Uuid::now_v7(),
                    logical_call_id: Uuid::now_v7(),
                    attempt_no: 1,
                    profile_fingerprint: "fixture",
                    dimension: 4,
                    query: "fixture",
                    deadline_unix_ms: 0,
                })
                .await
                .is_err()
        );
        assert!(matches!(
            transport
                .rerank(RerankCall {
                    call_id: Uuid::now_v7(),
                    query: "fixture",
                    documents: &[],
                    max_len: 1,
                })
                .await,
            RerankAnswer::Failed { class: "transport" }
        ));
        let permit = authorize_cell_access(
            registry,
            IntraCellResource::QDRANT_REST,
            Duration::from_secs(5),
        )
        .expect("the fixture Qdrant registry authorizes the read");
        let filter = VisibleCountFilter::family_probe(
            &handle.auth,
            WorkspaceId(handle.workspace_id),
            "fixture-v1",
        )
        .expect("fixture projection version");
        assert_eq!(
            qdrant::count_visible(transport, &permit, "continuity_fixture", &filter, &[]).await,
            Err(QdrantTransportError::Transport(IntraCellError::WriteDenied))
        );
    });
    assert_eq!(
        transport.counts(),
        [1, 1, 1],
        "synthetic transport calibration"
    );
    eprintln!("W3_TRANSPORT_CALIBRATION embedding=1 rerank=1 qdrant=1");
}

#[test]
fn native_gateway_revalidates_direct_evidence_without_transport_calls() {
    run_db_fixture::<Fixture, _>(
        "native_gateway_revalidates_direct_evidence_without_transport_calls",
        |mut handle| {
            let (tenant, workspace) = (handle.tenant_id, handle.workspace_id);
            let project = Uuid::now_v7();
            let other_workspace = handle.seed_workspace();
            let evidence = handle.seed_workspace_visible_context_record().evidence_id;
            associate_fixture_evidence(&mut handle.admin, tenant, evidence, "DONE");
            let mut gateway = handle.gateway_client().unwrap();
            register(&mut gateway, &handle, workspace, project, "direct evidence");
            let goal = publish_goal(
                &mut gateway,
                &mut handle,
                project,
                GoalSource::Evidence(evidence),
                "CURRENT",
            );
            let prefix = format!("ce{}", &Uuid::new_v4().simple().to_string()[..12]);
            let wire = format!("{prefix}.{}", "f".repeat(32));
            let credential = handle.seed_synthetic_service_credential_and_window(
                SyntheticCredentialScopes::ContextRead,
                &prefix,
                &wire,
                &compute_api_key_hash(SYNTHETIC_CREDENTIAL_PEPPER, &wire),
                20,
            );
            let transport = Arc::new(CountingContinuityTransport::default());
            let registry = CountingContinuityTransport::qdrant_registry();
            let runtime = handle.rt.block_on(handle.fresh_runtime()).unwrap();
            let gateway =
                application(&handle, runtime).with_semantic_recall(transport.runtime(&registry));
            let (address, server) = handle.rt.block_on(start(gateway));
            let forwarded = fixture_forwarded(tenant);
            let observed = panic::catch_unwind(AssertUnwindSafe(|| {
                for visible_workspace in [workspace, other_workspace, workspace] {
                    assert_eq!(handle.admin.execute(
                        "UPDATE private.evidence_objects SET visibility_workspace_id=$3 \
                         WHERE tenant_id=$1 AND evidence_id=$2 AND visibility_class='WORKSPACE_SHARED'",
                        &[&tenant, &evidence, &visible_workspace],
                    ).unwrap(), 1);
                    let response = handle.rt.block_on(request(
                        address,
                        &credential.bearer,
                        json!({"action":"get","project_id":project,"workspace_id":workspace}),
                        forwarded,
                    ));
                    let expected = if visible_workspace == workspace {
                        json!({"kind":"GOAL","mode":"SOURCE_BACKED","status":"CURRENT","current":goal})
                    } else {
                        json!({"kind":"GOAL","mode":"SOURCE_BACKED","status":"STALE",
                            "diagnostic_code":"VISIBILITY_REVALIDATION_FAILED"})
                    };
                    assert_continuity_result(&response, project, expected);
                }
                associate_fixture_evidence(&mut handle.admin, tenant, evidence, "TOMBSTONED");
                handle.rt.block_on(assert_stale_source(
                    address,
                    &credential.bearer,
                    forwarded,
                    project,
                    workspace,
                    "SOURCE_REVALIDATION_FAILED",
                ));
                assert_eq!(
                    transport.counts(),
                    [0, 0, 0],
                    "embedding, rerank and Qdrant calls"
                );
                eprintln!(
                    "W3_DIRECT_EVIDENCE current -> visibility stale -> same version -> source stale; embedding=0 rerank=0 qdrant=0"
                );
                assert_transport_calibration(&handle, &transport, &registry);
            }));
            handle.rt.block_on(stop_server(server)).unwrap();
            if let Err(error) = observed {
                panic::resume_unwind(error);
            }
        },
    );
}

#[test]
fn continuity_guard_and_dispatch_are_not_generic_narrowing() {
    let guard = include_str!("../src/guard.rs");
    let dispatch = include_str!("../src/mcp_application.rs");
    assert!(guard.contains("WorkspaceAdmission::PreserveContinuityFilter => None"));
    assert!(guard.contains(concat!(
        "let auth = match Self::authorize_bearer(\n",
        "            &credential,\n",
        "            operation.required_scope(),\n",
        "            authorization_filter,\n",
        "            context,\n",
        "        )"
    )));
    assert!(guard.contains("credential.authorize_reporting_scope(scope, requested_workspace"));
    assert!(guard.contains("operation.operation_key() != \"continuity.get\""));
    assert!(dispatch.contains("ToolName::Continuity"));
    assert!(dispatch.contains("catalog.validate_output(ToolName::Continuity, &value)"));
    assert!(dispatch.contains("SUPPORTED_OPERATION_KEYS: [&str; 31]"));
    assert!(!dispatch.contains("Scope::Project"));

    let baseline = HttpResponse {
        status: "HTTP/1.1 200 OK".into(),
        headers: vec![
            "content-type: application/json".into(),
            "date: Sun, 06 Nov 1994 08:49:37 GMT".into(),
            "x-stable: one".into(),
        ],
        body: "{}".into(),
        json: json!({}),
    };
    let date_only_change = HttpResponse {
        status: baseline.status.clone(),
        headers: vec![
            "content-type: application/json".into(),
            "date: Sun, 06 Nov 1994 08:49:38 GMT".into(),
            "x-stable: one".into(),
        ],
        body: baseline.body.clone(),
        json: json!({}),
    };
    let stable_header_change = HttpResponse {
        status: baseline.status.clone(),
        headers: vec![
            "content-type: application/json".into(),
            "date: Sun, 06 Nov 1994 08:49:38 GMT".into(),
            "x-stable: two".into(),
        ],
        body: baseline.body.clone(),
        json: json!({}),
    };
    let baseline = comparable_response(&baseline).0;
    assert_eq!(baseline, comparable_response(&date_only_change).0);
    assert_ne!(baseline, comparable_response(&stable_header_change).0);
}
