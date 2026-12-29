//! `gateway::tests::oauth_flow` — ADR-0137 chooser and G-M02-5/6/7/8/9/14 through real HTTP and PG doors.
//! Depends-on: crates=[async-trait, axum, hex, humaux-adapters, humaux-application, humaux-contracts, humaux-domain, humaux-protocol,
//!   humaux-testkit, postgres, rand, serde_json, time, tokio, url, uuid];
//!   services=[HTTP(loopback), PostgreSQL(any) r=[coord.customer_binding_receipts, coord.task_customer_bindings, coord.tasks, control.sessions, private.evidence_objects, control.mcp_connection_policies, control.oauth_authorization_codes, control.oauth_client_registrations, control.oauth_grants, control.oauth_refresh_tokens, ops.email_outbox, public.cimd_fixture_code_attempt] w=[coord.customer_binding_receipts, coord.tasks, control.private_reasoning_domains, private.continuity_projects, private.evidence_objects, private.subject_roles, private.subjects, control.workspaces, control.workspace_memberships, control.email_challenges, control.entitlement_snapshots, control.memberships, control.oauth_authorization_codes, control.oauth_client_registrations,
//!   control.oauth_grants, control.oauth_refresh_tokens, control.sessions, control.tenants, control.user_emails, control.users, ops.email_outbox]
//!   x=[control.bump_user_security_epoch, public.cimd_refuse_fixture_code], PostgreSQL(role_gateway) x=[coord.customer_binding_confirmation], PostgreSQL(role_private_worker) x=[coord.customer_binding_confirmation], subprocess(humaux-gateway), subprocess(kill), subprocess(oauth_flow)]; env=[CARGO_BIN_EXE_humaux-gateway, CARGO_MANIFEST_DIR, CI,
//!   HUMAUX_GATEWAY_ALLOWED_HOSTS, HUMAUX_GATEWAY_ALLOWED_ORIGINS, HUMAUX_GATEWAY_AUTH_HMAC_KEY, HUMAUX_GATEWAY_AUTH_SURFACE_ENABLED, HUMAUX_GATEWAY_LOGIN_CODE_PEPPER, HUMAUX_GATEWAY_LOGIN_MAIL_FROM, HUMAUX_GATEWAY_PUBLIC_BASE_URL, HUMAUX_TEST_PG_DSN, HUMAUX_TEST_S_M3_LEAK, HUMAUX_TEST_S_M3_SECRETS];
//!   modules=[application::cimd, adapters::oauth_repo, adapters::postgres, adapters::session_repo, adapters::tests::support::throwaway_db, application::auth, application::coordination, application::login, application::oauth, application::oauth_exchange, application::session, application::signed_token, contracts::retrieval_config, domain::context, domain::dataclass, domain::error, domain::identity,
//!   domain::ids, gateway::auth, gateway::auth_pages, gateway::bootstrap, gateway::context, gateway::guard, gateway::limiter, gateway::mcp_application, gateway::oauth_http, gateway::remember, gateway::tests::support::singleton_env, humaux-testkit, protocol::edge, protocol::mcp, protocol::mcp_catalog]
//! Called-by: [cargo-test]
//! Invariants: [fixture rows are unique and cleaned; missing DB on CI fails; token comparisons use production
//!   verification and the live grant; every expected refusal checks the exact wire object and no-store]
//! Spec: §73.5; §78.1; §79.2; M02 D3; M02 D4; M02 D9; ADR-0125

use humaux_adapters::{
    oauth_repo::{self, ClientKind, CodeIssue, GrantRecord, SecretHash},
    postgres::{PoolInitError, RuntimeDbPool},
    session_repo,
};
use humaux_application::{
    auth::AuthConfig,
    coordination::CustomerBindingIntent,
    login::LoginVerifyOutcome,
    oauth::{self, ACCESS_TOKEN_LABEL, AccessTerms, GrantView, OAuthReason, RegistrationBudget},
    oauth_exchange::OAuthExchange,
    session::SessionPolicy,
    signed_token::TokenKeys,
};
use humaux_domain::{
    context::ContextBudget,
    dataclass::DataClass,
    error::ErrorCode,
    identity::VisibilityClass,
    ids::{TenantId, UserId, WorkspaceId},
};
use humaux_gateway::{
    auth::AuthenticatedBearer,
    auth_pages::{self, AuthPagesConfig},
    bootstrap::{
        build_gateway_guard, oauth_chooser, passwordless_login_port, provision_oauth_clients,
    },
    context::ContextBootstrap,
    guard::{GatewayGuard, GuardRatePolicies, GuardSettings, OAuthRequestContext},
    limiter::RatePolicy,
    mcp_application::GatewayMcpApplication,
    oauth_http::{self, OAuthHttpConfig, OAuthHttpPorts, RegistrationPolicy},
    remember::{ProcessFamily, RememberEventKind, RememberPolicy},
};
use humaux_protocol::{
    edge::TrustedProxyConfig,
    mcp::{McpAdapter, McpHttpConfig},
    mcp_catalog::CanonicalCatalog,
};
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::Read,
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

#[path = "support/singleton_env.rs"]
mod singleton_env;
#[path = "../../../crates/adapters/tests/support/throwaway_db.rs"]
mod throwaway_db;

const ORIGIN: &str = "https://as.example.test";
const NATIVE_RESOURCE: &str = "https://as.example.test/mcp";
const LEGACY_RESOURCE: &str = "https://as.example.test/mcp/legacy";
const REDIRECT: &str = "https://client.example.test/cb";
// RFC 7636 Appendix B: base64url(SHA256(VERIFIER)), without padding.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn keys() -> TokenKeys {
    TokenKeys::new(vec![7; 32], None).expect("test key")
}
fn config(max: u64) -> OAuthHttpConfig {
    OAuthHttpConfig {
        keys: Arc::new(keys()),
        issuer: ORIGIN.to_owned(),
        resources: vec![NATIVE_RESOURCE.to_owned()],
        login_return_ttl: Duration::from_secs(900),
        session_policy: SessionPolicy::from(&AuthConfig::default()),
        code_ttl: Duration::from_secs(300),
        access_ttl: Duration::from_secs(3600),
        refresh_ttl: Duration::from_secs(3600),
        grant_max_ttl: Duration::from_secs(max),
        registration: test_registration_policy(10_000, 10_000, 10_000),
        cimd: None,
    }
}
fn test_registration_policy(capacity: i64, refill: i64, max_unused: i64) -> RegistrationPolicy {
    test_policy_with_budget(capacity, refill, max_unused, max_unused)
}

fn test_policy_with_budget(
    capacity: i64,
    refill: i64,
    max_unused: i64,
    max_unused_per_ip: i64,
) -> RegistrationPolicy {
    RegistrationPolicy::new(
        RatePolicy::per_minute(capacity, refill).unwrap(),
        50_000,
        RegistrationBudget {
            max_unused,
            max_unused_per_ip,
            unused_ttl_seconds: 3600,
        },
    )
    .unwrap()
}

fn dsn_as_role(dsn: &str) -> String {
    let sep = if dsn.contains('?') { '&' } else { '?' };
    format!("{dsn}{sep}options=-c%20role%3Drole_gateway")
}
struct Handle {
    rt: tokio::runtime::Runtime,
    gateway: RuntimeDbPool,
    admin: Client,
    dsn: String,
    tenant_id: Uuid,
    user_id: Uuid,
    client_id: String,
    registered_clients: Vec<String>,
    scopes: Vec<String>,
    _db: Option<throwaway_db::ThrowawayDb>,
}
impl Drop for Handle {
    fn drop(&mut self) {
        for sql in [
            "DELETE FROM ops.email_outbox WHERE user_id=$1",
            "DELETE FROM control.email_challenges WHERE user_id=$1",
            "DELETE FROM control.user_emails WHERE user_id=$1",
        ] {
            let _ = self.admin.execute(sql, &[&self.user_id]);
        }
        let _ = self.admin.execute(
            "DELETE FROM control.sessions WHERE user_id=$1",
            &[&self.user_id],
        );
        for sql in [
            "DELETE FROM control.entitlement_snapshots WHERE tenant_id=$1",
            "DELETE FROM control.memberships WHERE tenant_id=$1",
            "DELETE FROM control.oauth_refresh_tokens WHERE grant_id IN (SELECT grant_id FROM control.oauth_grants WHERE tenant_id=$1)",
            "DELETE FROM control.oauth_grants WHERE tenant_id=$1",
            "DELETE FROM control.oauth_authorization_codes WHERE tenant_id=$1",
            "DELETE FROM control.workspaces WHERE tenant_id=$1",
            "DELETE FROM control.tenants WHERE tenant_id=$1",
        ] {
            let _ = self.admin.execute(sql, &[&self.tenant_id]);
        }
        self.registered_clients.push(self.client_id.clone());
        let _ = self.admin.execute(
            "DELETE FROM control.oauth_client_registrations WHERE client_id=ANY($1)",
            &[&self.registered_clients],
        );
        let _ = self.admin.execute(
            "DELETE FROM control.users WHERE user_id=$1",
            &[&self.user_id],
        );
    }
}
struct OAuthFixture;
impl DbIntegrationFixture for OAuthFixture {
    type Handle = Handle;
    fn isolate() -> Result<Handle, DbFixtureSkipReason> {
        let dsn = match std::env::var("HUMAUX_TEST_PG_DSN") {
            Ok(dsn) => dsn,
            Err(_) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "CI missing HUMAUX_TEST_PG_DSN"
                );
                return Err(DbFixtureSkipReason::NoDatabaseUrl);
            }
        };
        seed_fixture(dsn, None)
    }
}

struct IsolatedOAuthFixture;
impl DbIntegrationFixture for IsolatedOAuthFixture {
    type Handle = Handle;
    fn isolate() -> Result<Handle, DbFixtureSkipReason> {
        let db = throwaway_db::create("oauth_browser")?;
        seed_fixture(db.dsn(), Some(db))
    }
}

fn seed_fixture(
    dsn: String,
    db: Option<throwaway_db::ThrowawayDb>,
) -> Result<Handle, DbFixtureSkipReason> {
    // dep: PostgreSQL(any) — fixture setup and inspection only.
    let mut admin = Client::connect(&dsn, NoTls)
        .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
    let setup = |e: postgres::Error| DbFixtureSkipReason::IsolationSetupFailed(e.to_string());
    let tenant_id = admin.query_one("INSERT INTO control.tenants(name,state) VALUES ('oauth_flow fixture','ACTIVE') RETURNING tenant_id", &[]).map_err(setup)?.get(0);
    let user_id = admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .map_err(setup)?
        .get(0);
    let client_id = format!("client-{}", Uuid::new_v4());
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
    // dep: PostgreSQL(role_gateway) — the production doors under test
    let gateway = rt
        .block_on(RuntimeDbPool::connect(&dsn_as_role(&dsn)))
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
    let h = Handle {
        rt,
        gateway,
        admin,
        dsn,
        tenant_id,
        user_id,
        client_id,
        registered_clients: Vec::new(),
        scopes: vec!["context:read".to_owned(), "memory:write".to_owned()],
        _db: db,
    };
    h.rt.block_on(async {
        let mut txn = oauth_repo::begin(&h.gateway).await?;
        assert!(
            txn.register_client(
                &h.client_id,
                ClientKind::Static,
                &[REDIRECT.to_owned()],
                &serde_json::json!({}),
                None
            )
            .await?
        );
        txn.commit().await
    })
    .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(format!("{e:?}")))?;
    Ok(h)
}
fn guard_settings() -> GuardSettings {
    let rate = || RatePolicy::new(10_000, 10_000).expect("positive");
    GuardSettings {
        credential_pepper: vec![9; 32],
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
    }
}
fn serve(h: &Handle, max: u64) -> SocketAddr {
    serve_surface(h, Some(config(max)))
}

fn serve_with_legacy(h: &Handle) -> SocketAddr {
    let mut enabled = config(7200);
    enabled.resources.push(LEGACY_RESOURCE.to_owned());
    serve_surface(h, Some(enabled))
}

fn serve_surface(h: &Handle, config: Option<OAuthHttpConfig>) -> SocketAddr {
    serve_oauth_dsn(h, config, &dsn_as_role(&h.dsn))
}

fn serve_oauth_dsn(h: &Handle, config: Option<OAuthHttpConfig>, dsn: &str) -> SocketAddr {
    serve_oauth_with_exchange(h, config, dsn, None)
}

fn serve_oauth_with_exchange(
    h: &Handle,
    config: Option<OAuthHttpConfig>,
    dsn: &str,
    exchange_dsn: Option<&str>,
) -> SocketAddr {
    // dep: PostgreSQL(role_gateway) — §79.2: exercise the runtime role.
    let pool =
        h.rt.block_on(RuntimeDbPool::connect(dsn))
            .expect("gateway pool");
    let mut settings = guard_settings();
    settings.trusted_proxies.trusted_proxy_cidrs = vec!["127.0.0.1/32".parse().unwrap()];
    let pool = Arc::new(pool);
    let guard = Arc::new(build_gateway_guard(Arc::clone(&pool), settings).expect("guard"));
    let pages = AuthPagesConfig {
        keys: keys(),
        public_origin: ORIGIN.to_owned(),
        auth: AuthConfig::default(),
        mail_from: "no-reply@as.example.test".to_owned(),
        code_pepper: b"oauth-flow-fixture-login-pepper".to_vec(),
        recipient_allowlist: String::new(),
    };
    let login = passwordless_login_port(Arc::clone(&pool), &pages);
    let enabled = config.is_some();
    let exchange_pool = match exchange_dsn {
        Some(exchange_dsn) => {
            // dep: PostgreSQL(role_gateway) — §79.2 keeps role permissions fixed in the wrong-DSN control.
            Arc::new(h.rt.block_on(RuntimeDbPool::connect(exchange_dsn)).unwrap())
        }
        None => Arc::clone(&pool),
    };
    let router = oauth_http::router_with_ports(
        Arc::clone(&guard),
        OAuthHttpPorts {
            chooser: oauth_chooser(Arc::clone(&pool)),
            task_customer_confirmation: pool.clone(),
            client_registry: Arc::new(oauth_repo::PostgresDynamicClientRegistry::new(pool)),
            exchange: OAuthExchange::new(exchange_pool),
        },
        config,
        Arc::clone(&login),
    );
    let router = if enabled {
        router.merge(auth_pages::router(guard, pages, login))
    } else {
        router
    };
    serve_router(h, router)
}

fn serve_router(h: &Handle, router: axum::Router) -> SocketAddr {
    h.rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .expect("serve");
        });
        address
    })
}
struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    cookies: Vec<String>,
    body: String,
}
async fn http(address: SocketAddr, method: &str, path: &str, body: &str) -> Reply {
    http_with(address, method, path, &[], body).await
}

async fn http_with(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Reply {
    // dep: HTTP(loopback) — production router and pre-auth guard
    let mut stream = TcpStream::connect(address).await.expect("connect");
    let content_type = headers
        .iter()
        .find_map(|(name, value)| name.eq_ignore_ascii_case("content-type").then_some(*value))
        .unwrap_or("application/x-www-form-urlencoded");
    let extra: String = headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("content-type"))
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: as.example.test\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra}\r\n{body}",
        body.len()
    );
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read");
    let (head, body) = raw.split_once("\r\n\r\n").expect("complete response");
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut cookies = Vec::new();
    let headers = lines
        .map(|line| {
            let (key, value) = line.split_once(": ").unwrap();
            if key.eq_ignore_ascii_case("set-cookie") {
                cookies.push(value.to_owned());
            }
            (key.to_ascii_lowercase(), value.to_owned())
        })
        .collect();
    Reply {
        status,
        headers,
        cookies,
        body: body.to_owned(),
    }
}
fn post(h: &Handle, address: SocketAddr, body: &str) -> Reply {
    h.rt.block_on(http(address, "POST", "/oauth/token", body))
}
fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}
fn code_form(h: &Handle, code: &str, overrides: &[(&str, Option<&str>)]) -> String {
    let mut fields = BTreeMap::from([
        ("grant_type", "authorization_code"),
        ("client_id", h.client_id.as_str()),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("resource", NATIVE_RESOURCE),
    ]);
    for (key, value) in overrides {
        if let Some(value) = value {
            fields.insert(key, value);
        } else {
            fields.remove(key);
        }
    }
    form(&fields.into_iter().collect::<Vec<_>>())
}
fn issue_code(h: &Handle) -> String {
    issue_code_for(h, NATIVE_RESOURCE)
}

fn issue_code_for(h: &Handle, resource: &str) -> String {
    let code = Uuid::new_v4().to_string();
    h.rt.block_on(async {
        let mut txn = oauth_repo::begin(&h.gateway).await?;
        assert!(
            txn.issue_code(
                &CodeIssue {
                    code_hash: &SecretHash::of_secret(&code),
                    client_id: &h.client_id,
                    redirect_uri: REDIRECT,
                    pkce_challenge: CHALLENGE,
                    resource,
                    user_id: UserId(h.user_id),
                    tenant_id: TenantId(h.tenant_id),
                    workspace_id: None,
                    scopes: &h.scopes
                },
                Duration::from_secs(300)
            )
            .await?
            .is_some()
        );
        txn.commit().await
    })
    .expect("issue code");
    code
}
fn issued(h: &Handle, address: SocketAddr) -> Value {
    let code = issue_code(h);
    success(&post(h, address, &code_form(h, &code, &[])), 3600)
}
fn success(reply: &Reply, max: u64) -> Value {
    assert_eq!(reply.status, 200, "token response status");
    assert_eq!(
        reply.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    let value: Value = serde_json::from_str(&reply.body).expect("JSON");
    let fields = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            "access_token",
            "expires_in",
            "refresh_token",
            "scope",
            "token_type"
        ]
    );
    assert_eq!(value["token_type"], "Bearer");
    assert_eq!(value["scope"], "context:read memory:write");
    let expires = value["expires_in"]
        .as_u64()
        .expect("whole positive seconds");
    assert!((1..=max).contains(&expires));
    assert_eq!(value["refresh_token"].as_str().unwrap().len(), 64);
    let claims = decode(&value);
    assert_eq!(claims.resource, NATIVE_RESOURCE);
    assert_eq!(claims.scopes, ["context:read", "memory:write"]);
    value
}
fn denied(reply: &Reply, reason: OAuthReason) {
    assert_eq!(reply.status, 400, "refusal status");
    assert_eq!(
        reply.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    let value: Value = serde_json::from_str(&reply.body).expect("JSON");
    assert_eq!(
        value,
        serde_json::json!({"error": reason.row().unwrap().wire_error})
    );
}
fn decode(tokens: &Value) -> AccessTerms {
    let raw = keys()
        .verify(
            &ACCESS_TOKEN_LABEL,
            tokens["access_token"].as_str().unwrap(),
        )
        .expect("access MAC");
    oauth::parse_access_token_payload(&raw).expect("access claims")
}
fn refresh(h: &Handle, address: SocketAddr, tokens: &Value, client: &str) -> Reply {
    post(
        h,
        address,
        &form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("scope", "artifact:manage code:manage"),
        ]),
    )
}
fn grant_count(h: &mut Handle) -> i64 {
    h.admin
        .query_one(
            "SELECT count(*) FROM control.oauth_grants WHERE tenant_id=$1",
            &[&h.tenant_id],
        )
        .unwrap()
        .get(0)
}
fn lookup(h: &Handle, grant: Uuid) -> GrantRecord {
    h.rt.block_on(async {
        let mut txn = oauth_repo::begin(&h.gateway).await?;
        let grant = txn.lookup_grant(grant).await?.expect("grant");
        txn.commit().await?;
        Ok::<_, ErrorCode>(grant)
    })
    .expect("lookup")
}
fn view(grant: &GrantRecord) -> GrantView<'_> {
    GrantView {
        client_id: &grant.client_id,
        resource: &grant.resource,
        scopes: &grant.scopes,
        active: grant.status == Some(oauth_repo::GrantStatus::Active),
        revoked_at: grant.revoked_at,
        grant_max_expires_at: grant.grant_max_expires_at,
        user_epoch_snapshot: grant.user_epoch_snapshot,
        tenant_epoch_snapshot: grant.tenant_epoch_snapshot,
        live_user_epoch: grant.live_user_epoch,
        live_tenant_epoch: grant.live_tenant_epoch,
    }
}
fn revoked(h: &mut Handle, grant_id: Uuid, reason: &str) {
    let rows = h
        .admin
        .query(
            "SELECT status,revoke_reason FROM control.oauth_grants WHERE grant_id=$1",
            &[&grant_id],
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].get::<_, String>(0), rows[0].get::<_, String>(1)),
        ("REVOKED".to_owned(), reason.to_owned())
    );
}

#[test]
fn g_m02_7_good_exchange_and_replay() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 exchange/replay", |mut h| {
        let address = serve(&h, 7200);
        let code = issue_code(&h);
        success(&post(&h, address, &code_form(&h, &code, &[])), 3600);
        let used: bool = h.admin.query_one("SELECT used_at IS NOT NULL FROM control.oauth_authorization_codes WHERE code_hash=$1", &[&SecretHash::of_secret(&code).as_bytes().as_slice()]).unwrap().get(0);
        assert!(used);
        assert_eq!(grant_count(&mut h), 1);
        let active: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM control.oauth_grants WHERE tenant_id=$1 AND status='ACTIVE'",
                &[&h.tenant_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(active, 1);
        denied(
            &post(&h, address, &code_form(&h, &code, &[])),
            OAuthReason::CODE_INVALID,
        );
        assert_eq!(grant_count(&mut h), 1);
    });
}
#[test]
fn g_m02_7_wrong_verifier_spends_the_code() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 verifier", |mut h| {
        let address = serve(&h, 7200);
        let code = issue_code(&h);
        denied(
            &post(
                &h,
                address,
                &code_form(
                    &h,
                    &code,
                    &[(
                        "code_verifier",
                        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    )],
                ),
            ),
            OAuthReason::VERIFIER_MISMATCH,
        );
        denied(
            &post(&h, address, &code_form(&h, &code, &[])),
            OAuthReason::CODE_INVALID,
        );
        assert_eq!(grant_count(&mut h), 0);
    });
}
#[test]
fn g_m02_7_resource_redirect_and_client_are_bound() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 bindings", |mut h| {
        let address = serve(&h, 7200);
        for (key, value, reason) in [
            (
                "resource",
                Some("https://foreign.example.test/mcp"),
                OAuthReason::CODE_RESOURCE_MISMATCH,
            ),
            (
                "redirect_uri",
                Some("https://foreign.example.test/cb"),
                OAuthReason::CODE_REDIRECT_MISMATCH,
            ),
            ("redirect_uri", None, OAuthReason::CODE_REDIRECT_MISMATCH),
            (
                "client_id",
                Some("foreign"),
                OAuthReason::CODE_CLIENT_MISMATCH,
            ),
        ] {
            let code = issue_code(&h);
            denied(
                &post(&h, address, &code_form(&h, &code, &[(key, value)])),
                reason,
            );
            denied(
                &post(&h, address, &code_form(&h, &code, &[])),
                OAuthReason::CODE_INVALID,
            );
        }
        assert_eq!(grant_count(&mut h), 0);
    });
}
#[test]
fn hook_s_m3_rejects_repeated_token_resource() {
    run_db_fixture::<OAuthFixture, _>("S-M3 single token resource", |mut h| {
        let address = serve_with_legacy(&h);
        let code = issue_code(&h);
        let exchange = code_form(&h, &code, &[]);
        let repeated = format!("{exchange}&{}", form(&[("resource", LEGACY_RESOURCE)]));
        let response = post(&h, address, &repeated);
        denied(&response, OAuthReason::CODE_RESOURCE_MISMATCH);
        assert_eq!(grant_count(&mut h), 0);
        success(&post(&h, address, &exchange), 3600);
    });
}

#[test]
fn g_m02_7_precheck_preserves_code_and_unsupported_grant_is_refused() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 precheck", |mut h| {
        let address = serve(&h, 7200);
        let code = issue_code(&h);
        denied(
            &post(
                &h,
                address,
                &code_form(&h, &code, &[("code_verifier", Some(&"a".repeat(42)))]),
            ),
            OAuthReason::VERIFIER_MALFORMED,
        );
        success(&post(&h, address, &code_form(&h, &code, &[])), 3600);
        denied(
            &post(&h, address, &form(&[("grant_type", "password")])),
            OAuthReason::GRANT_TYPE_UNSUPPORTED,
        );
        assert_eq!(grant_count(&mut h), 1);
    });
}
#[test]
fn g_m02_8_reuse_revokes_successor_and_both_access_tokens() {
    run_db_fixture::<OAuthFixture, _>("G-M02-8 reuse", |mut h| {
        let address = serve(&h, 7200);
        let first = issued(&h, address);
        let second = success(&refresh(&h, address, &first, &h.client_id), 3600);
        assert_ne!(first["refresh_token"], second["refresh_token"]);
        denied(
            &refresh(&h, address, &first, &h.client_id),
            OAuthReason::REFRESH_REUSED,
        );
        denied(
            &refresh(&h, address, &second, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
        revoked(&mut h, decode(&first).grant_id, "REFRESH_REUSE");
        for tokens in [&first, &second] {
            let claims = decode(tokens);
            let grant = lookup(&h, claims.grant_id);
            assert_eq!(
                oauth::check_grant(&view(&grant), OffsetDateTime::now_utc())
                    .unwrap_err()
                    .refusal
                    .reason,
                OAuthReason::GRANT_CLOSED
            );
        }
        assert_eq!(grant_count(&mut h), 1);
    });
}
#[test]
fn g_m02_8_reused_access_tokens_fail_the_live_grant_check() {
    run_db_fixture::<OAuthFixture, _>("G-M02-8 access reuse", |h| {
        let address = serve(&h, 7200);
        let first = issued(&h, address);
        let second = success(&refresh(&h, address, &first, &h.client_id), 3600);
        denied(
            &refresh(&h, address, &first, &h.client_id),
            OAuthReason::REFRESH_REUSED,
        );
        for tokens in [&first, &second] {
            let claims = decode(tokens);
            assert_eq!(
                oauth::check_grant(
                    &view(&lookup(&h, claims.grant_id)),
                    OffsetDateTime::now_utc()
                )
                .unwrap_err()
                .refusal
                .reason,
                OAuthReason::GRANT_CLOSED
            );
        }
    });
}
#[test]
fn g_m02_8_wrong_client_rolls_back_rotation() {
    run_db_fixture::<OAuthFixture, _>("G-M02-8 rollback", |mut h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        denied(
            &refresh(&h, address, &tokens, "foreign"),
            OAuthReason::REFRESH_CLIENT_MISMATCH,
        );
        success(&refresh(&h, address, &tokens, &h.client_id), 3600);
        assert_eq!(grant_count(&mut h), 1);
    });
}

#[test]
fn hook_s_m4_wrong_client_cannot_revoke_via_replay() {
    run_db_fixture::<OAuthFixture, _>("S-M4 replay client binding", |h| {
        let address = serve(&h, 7200);
        let first = issued(&h, address);
        let second = success(&refresh(&h, address, &first, &h.client_id), 3600);
        denied(
            &refresh(&h, address, &first, "foreign"),
            OAuthReason::REFRESH_CLIENT_MISMATCH,
        );
        success(&refresh(&h, address, &second, &h.client_id), 3600);
    });
}

#[test]
fn hook_s_m4_wrong_resource_cannot_revoke_via_replay() {
    run_db_fixture::<OAuthFixture, _>("S-M4 replay resource binding", |h| {
        let address = serve_with_legacy(&h);
        let first = issued(&h, address);
        let second = success(&refresh(&h, address, &first, &h.client_id), 3600);
        denied(
            &post(
                &h,
                address,
                &form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", &h.client_id),
                    ("refresh_token", first["refresh_token"].as_str().unwrap()),
                    ("resource", LEGACY_RESOURCE),
                ]),
            ),
            OAuthReason::REFRESH_RESOURCE_MISMATCH,
        );
        success(&refresh(&h, address, &second, &h.client_id), 3600);
    });
}

#[test]
fn hook_s_m4_repeated_resource_is_refused() {
    run_db_fixture::<OAuthFixture, _>("S-M4 ambiguous resource", |h| {
        let address = serve_with_legacy(&h);
        let first = issued(&h, address);
        denied(
            &post(
                &h,
                address,
                &form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", &h.client_id),
                    ("refresh_token", first["refresh_token"].as_str().unwrap()),
                    ("resource", NATIVE_RESOURCE),
                    ("resource", LEGACY_RESOURCE),
                ]),
            ),
            OAuthReason::REFRESH_RESOURCE_MISMATCH,
        );
        success(&refresh(&h, address, &first, &h.client_id), 3600);
    });
}
fn epoch_test(tenant: bool) {
    run_db_fixture::<OAuthFixture, _>("G-M02-9 epoch", |mut h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        if tenant {
            h.admin
                .execute(
                    "UPDATE control.tenants SET security_epoch=security_epoch+1 WHERE tenant_id=$1",
                    &[&h.tenant_id],
                )
                .unwrap();
        } else {
            h.admin
                .query_one("SELECT control.bump_user_security_epoch($1)", &[&h.user_id])
                .unwrap();
        }
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::GRANT_EPOCH_STALE,
        );
        revoked(&mut h, decode(&tokens).grant_id, "SECURITY_EPOCH");
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
    });
}
#[test]
fn g_m02_9_user_epoch_revokes() {
    epoch_test(false);
}
#[test]
fn g_m02_9_tenant_epoch_revokes() {
    epoch_test(true);
}
#[test]
fn g_m02_9_absolute_grant_expiry_rejects_refresh() {
    run_db_fixture::<OAuthFixture, _>("G-M02-9 expiry", |mut h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        h.admin.execute("UPDATE control.oauth_grants SET issued_at=now()-interval '2 seconds', grant_max_expires_at=now()-interval '1 second' WHERE grant_id=$1", &[&decode(&tokens).grant_id]).unwrap();
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
    });
}
#[test]
fn g_m02_9_access_expiry_never_exceeds_grant_ceiling() {
    run_db_fixture::<OAuthFixture, _>("G-M02-9 cap", |h| {
        let address = serve(&h, 120);
        let tokens = issued(&h, address);
        assert!(tokens["expires_in"].as_u64().unwrap() <= 120);
        let claims = decode(&tokens);
        assert!(claims.expires_at <= lookup(&h, claims.grant_id).grant_max_expires_at);
        let rotated = success(&refresh(&h, address, &tokens, &h.client_id), 120);
        assert!(decode(&rotated).expires_at <= lookup(&h, claims.grant_id).grant_max_expires_at);
    });
}
#[test]
fn g_m02_14_served_metadata_is_the_document() {
    run_db_fixture::<OAuthFixture, _>("G-M02-14 served metadata", |h| {
        let address = serve(&h, 7200);
        let reply = h.rt.block_on(http(
            address,
            "GET",
            "/.well-known/oauth-authorization-server",
            "",
        ));
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(reply.body, oauth_http::metadata_document(ORIGIN, false));
        assert_eq!(
            h.rt.block_on(http(
                address,
                "GET",
                "/.well-known/oauth-authorization-server/x",
                ""
            ))
            .status,
            404
        );
    });
}
#[test]
fn g_m02_7_duplicate_and_absent_parameters_fail_without_minting() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 absent and duplicate", |mut h| {
        let address = serve(&h, 7200);
        denied(&post(&h, address, ""), OAuthReason::GRANT_TYPE_UNSUPPORTED);
        denied(
            &post(&h, address, "grant_type=refresh_token"),
            OAuthReason::REFRESH_REJECTED,
        );
        let code = issue_code(&h);
        let body = code_form(&h, &code, &[]);
        denied(
            &post(&h, address, &format!("{body}&code={code}")),
            OAuthReason::CODE_INVALID,
        );
        denied(
            &post(&h, address, &code_form(&h, &code, &[("code", None)])),
            OAuthReason::CODE_INVALID,
        );
        denied(
            &post(&h, address, &format!("{body}&code_verifier={VERIFIER}")),
            OAuthReason::VERIFIER_MISSING,
        );
        assert_eq!(grant_count(&mut h), 0);
        success(&post(&h, address, &body), 3600);
        assert_eq!(grant_count(&mut h), 1);
    });
}

#[test]
fn g_m02_7_disabled_client_spends_code_without_issuing_grant() {
    run_db_fixture::<OAuthFixture, _>("G-M02-7 closed grant", |mut h| {
        let address = serve(&h, 7200);
        let code = issue_code(&h);
        h.admin.execute("UPDATE control.oauth_client_registrations SET disabled_at=now() WHERE client_id=$1", &[&h.client_id]).unwrap();
        denied(
            &post(&h, address, &code_form(&h, &code, &[])),
            OAuthReason::GRANT_CLOSED,
        );
        denied(
            &post(&h, address, &code_form(&h, &code, &[])),
            OAuthReason::CODE_INVALID,
        );
        assert_eq!(grant_count(&mut h), 0);
    });
}

#[test]
fn token_resource_policy_disabled_code_is_spent() {
    run_db_fixture::<OAuthFixture, _>("disabled legacy resource spends code", |mut h| {
        let off = serve(&h, 7200);
        let codes = [None, Some(LEGACY_RESOURCE)].map(|resource| {
            let code = issue_code_for(&h, LEGACY_RESOURCE);
            let request = code_form(&h, &code, &[("resource", resource)]);
            denied(&post(&h, off, &request), OAuthReason::RESOURCE_UNKNOWN);
            request
        });
        let reopened = serve_with_legacy(&h);
        for request in codes {
            denied(&post(&h, reopened, &request), OAuthReason::CODE_INVALID);
        }
        assert_eq!(grant_count(&mut h), 0);
    });
}

#[test]
fn token_resource_policy_disabled_refresh_closes_grant() {
    run_db_fixture::<OAuthFixture, _>("disabled legacy resource revokes grant", |mut h| {
        let on = serve_with_legacy(&h);
        let off = serve(&h, 7200);
        let requests = [None, Some(LEGACY_RESOURCE)].map(|resource| {
            let code = issue_code_for(&h, LEGACY_RESOURCE);
            let exchange = code_form(&h, &code, &[("resource", resource)]);
            let reply = post(&h, on, &exchange);
            assert_eq!(reply.status, 200, "enabled legacy resource");
            let tokens: Value = serde_json::from_str(&reply.body).unwrap();
            let claims = decode(&tokens);
            assert_eq!(claims.resource, LEGACY_RESOURCE);
            let mut fields = vec![
                ("grant_type", "refresh_token"),
                ("client_id", h.client_id.as_str()),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ];
            if let Some(resource) = resource {
                fields.push(("resource", resource));
            }
            let request = form(&fields);
            denied(&post(&h, off, &request), OAuthReason::RESOURCE_UNKNOWN);
            (request, claims.grant_id)
        });
        let reopened = serve_with_legacy(&h);
        for (request, grant_id) in requests {
            denied(&post(&h, reopened, &request), OAuthReason::REFRESH_REJECTED);
            revoked(&mut h, grant_id, "OPERATOR");
        }
    });
}

#[test]
fn token_resource_policy_native_survives_legacy_disable() {
    run_db_fixture::<OAuthFixture, _>("native tokens survive legacy disable", |h| {
        let on = serve_with_legacy(&h);
        let tokens = issued(&h, on);
        let native_code = issue_code(&h);
        let off = serve(&h, 7200);
        success(
            &post(&h, off, &code_form(&h, &native_code, &[("resource", None)])),
            3600,
        );
        let rotated = success(&refresh(&h, off, &tokens, &h.client_id), 3600);
        assert_eq!(decode(&rotated).grant_id, decode(&tokens).grant_id);
        assert_ne!(rotated["refresh_token"], tokens["refresh_token"]);
    });
}

#[test]
fn g_m02_8_wrong_resource_rolls_back_rotation() {
    run_db_fixture::<OAuthFixture, _>("G-M02-8 resource rollback", |mut h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        let body = form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("client_id", &h.client_id),
            ("resource", "https://foreign.example.test/mcp"),
        ]);
        denied(
            &post(&h, address, &body),
            OAuthReason::REFRESH_RESOURCE_MISMATCH,
        );
        success(&refresh(&h, address, &tokens, &h.client_id), 3600);
        assert_eq!(grant_count(&mut h), 1);
    });
}

#[test]
fn g_m02_8_unknown_refresh_secret_cannot_mint() {
    run_db_fixture::<OAuthFixture, _>("G-M02-8 unknown secret", |mut h| {
        let address = serve(&h, 7200);
        let unknown = hex::encode(rand::random::<[u8; 32]>());
        let body = form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &unknown),
            ("client_id", &h.client_id),
            ("resource", NATIVE_RESOURCE),
        ]);
        denied(&post(&h, address, &body), OAuthReason::REFRESH_REJECTED);
        assert_eq!(grant_count(&mut h), 0);
    });
}

#[derive(Default)]
struct ResourceRequest<'a> {
    resource: Option<&'a str>,
    missing_scope: RefCell<Option<String>>,
}

impl OAuthRequestContext for ResourceRequest<'_> {
    fn expected_resource(&self) -> Option<&str> {
        self.resource
    }

    fn mark_insufficient_scope(&self, required_scope: &str) {
        self.missing_scope.replace(Some(required_scope.to_owned()));
    }
}

fn bearer_fixture(h: &mut Handle) -> (GatewayGuard, Value) {
    let tenant = h.tenant_id;
    add_active_membership(h, tenant);
    let address = serve(h, 7200);
    let tokens = issued(h, address);
    (bearer_guard(bearer_pool(h)), tokens)
}

fn bearer_pool(h: &Handle) -> Arc<RuntimeDbPool> {
    // dep: PostgreSQL(role_gateway) — the same role and guard entry as the gateway
    Arc::new(
        h.rt.block_on(RuntimeDbPool::connect(&dsn_as_role(&h.dsn)))
            .expect("gateway pool"),
    )
}

fn bearer_guard(pool: Arc<RuntimeDbPool>) -> GatewayGuard {
    build_gateway_guard(pool, guard_settings())
        .expect("guard")
        .with_oauth_issuer(ORIGIN.to_owned(), Arc::new(keys()))
}

fn bearer(
    h: &Handle,
    guard: &GatewayGuard,
    token: &str,
    resource: Option<&str>,
) -> Result<AuthenticatedBearer, ErrorCode> {
    let header = format!("Bearer {token}");
    h.rt.block_on(guard.authenticate_bearer(
        Some(&header),
        "127.0.0.1".parse().unwrap(),
        &ResourceRequest {
            resource,
            ..Default::default()
        },
    ))
}

fn raw_access(tokens: &Value) -> &str {
    tokens["access_token"].as_str().unwrap()
}

fn signed_access(terms: &AccessTerms) -> String {
    keys().sign(&ACCESS_TOKEN_LABEL, &oauth::access_token_payload(terms))
}

#[test]
fn g_m02_10_bearer_good_and_requires_header() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 good", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        assert_eq!(guard.oauth_issuer(), Some(ORIGIN));
        let request = ResourceRequest {
            resource: Some(NATIVE_RESOURCE),
            ..Default::default()
        };
        let credential = bearer(&h, &guard, raw_access(&tokens), request.resource).unwrap();
        let auth = GatewayGuard::authorize_bearer(&credential, "context:read", None, &request)
            .expect("authorized OAuth request");
        assert_eq!(auth.tenant_id(), TenantId(h.tenant_id));
        assert_eq!(auth.user_id(), Some(UserId(h.user_id)));
        assert_eq!(auth.principal().0, decode(&tokens).grant_id);
        assert_eq!(*request.missing_scope.borrow(), None);
        let no_header =
            h.rt.block_on(guard.authenticate_bearer(None, "127.0.0.1".parse().unwrap(), &request));
        assert_eq!(no_header.err(), Some(ErrorCode::Unauthorized));
        assert_eq!(
            bearer(&h, &guard, raw_access(&tokens), None).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

#[test]
fn g_m02_10_bearer_resource_is_exact() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 exact audience", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let code = issue_code_for(&h, LEGACY_RESOURCE);
        let reply = post(
            &h,
            serve_with_legacy(&h),
            &code_form(&h, &code, &[("resource", Some(LEGACY_RESOURCE))]),
        );
        assert_eq!(reply.status, 200);
        let legacy_tokens: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(decode(&legacy_tokens).resource, LEGACY_RESOURCE);
        assert_eq!(
            bearer(
                &h,
                &guard,
                raw_access(&legacy_tokens),
                Some(NATIVE_RESOURCE)
            )
            .err(),
            Some(ErrorCode::Unauthorized),
            "legacy token on the native resource"
        );
        for resource in [
            "/mcp",
            "https://resource.example.test/mcp",
            LEGACY_RESOURCE,
            &format!("{NATIVE_RESOURCE}/"),
        ] {
            assert_eq!(
                bearer(&h, &guard, raw_access(&tokens), Some(resource)).err(),
                Some(ErrorCode::Unauthorized),
                "audience {resource}"
            );
        }
    });
}

#[test]
fn g_m02_10_bearer_signature_and_issuer() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 issuer and MAC", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let payload = oauth::access_token_payload(&decode(&tokens));
        let foreign = TokenKeys::new(vec![8; 32], None)
            .unwrap()
            .sign(&ACCESS_TOKEN_LABEL, &payload);
        assert_eq!(
            bearer(&h, &guard, &foreign, Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
        let mut altered = hex::decode(raw_access(&tokens)).unwrap();
        let last = altered.last_mut().unwrap();
        *last = if *last == b'a' { b'b' } else { b'a' };
        assert_eq!(
            bearer(&h, &guard, &hex::encode(altered), Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

#[test]
fn g_m02_10_bearer_expiry() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 token expired", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let mut terms = decode(&tokens);
        terms.expires_at = OffsetDateTime::now_utc() - time::Duration::seconds(1);
        assert_eq!(
            bearer(&h, &guard, &signed_access(&terms), Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

#[test]
fn g_m02_10_bearer_revocation_is_live() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 grant revoked", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let token = raw_access(&tokens);
        assert!(bearer(&h, &guard, token, Some(NATIVE_RESOURCE)).is_ok());
        let address = serve(&h, 7200);
        let reply = h.rt.block_on(http_with(
            address,
            "POST",
            "/oauth/revoke",
            &[],
            &form(&[
                ("token", tokens["refresh_token"].as_str().unwrap()),
                ("client_id", &h.client_id),
            ]),
        ));
        assert_eq!(reply.status, 200);
        assert_eq!(
            bearer(&h, &guard, token, Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
    });
}

#[test]
fn hook_s_m4_access_revocation_closes_the_grant() {
    run_db_fixture::<OAuthFixture, _>("S-M4 RFC 7009 access revocation", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let address = serve(&h, 7200);
        let token = raw_access(&tokens);
        let revoke = |client, presented| {
            h.rt.block_on(http(
                address,
                "POST",
                "/oauth/revoke",
                &form(&[
                    ("client_id", client),
                    ("token", presented),
                    ("token_type_hint", "refresh_token"),
                ]),
            ))
        };
        let forged = TokenKeys::new(vec![8; 32], None).unwrap().sign(
            &ACCESS_TOKEN_LABEL,
            &oauth::access_token_payload(&decode(&tokens)),
        );
        assert_eq!(revoke(&h.client_id, &forged).status, 200);
        assert!(bearer(&h, &guard, token, Some(NATIVE_RESOURCE)).is_ok());
        assert_eq!(revoke("foreign", token).status, 200);
        assert!(bearer(&h, &guard, token, Some(NATIVE_RESOURCE)).is_ok());
        assert_eq!(revoke(&h.client_id, token).status, 200);
        assert_eq!(
            bearer(&h, &guard, token, Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized),
            "presenting a valid access token revokes its grant"
        );
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
        assert_eq!(revoke(&h.client_id, token).status, 200);
    });
}

#[test]
fn g_m02_10_bearer_epoch_is_live() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 epoch moved", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        h.admin
            .query_one("SELECT control.bump_user_security_epoch($1)", &[&h.user_id])
            .unwrap();
        assert_eq!(
            bearer(&h, &guard, raw_access(&tokens), Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

#[test]
fn g_m02_10_bearer_membership_is_live() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 removed membership", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        h.admin.execute(
            "UPDATE control.memberships SET state='SUSPENDED' WHERE tenant_id=$1 AND user_id=$2",
            &[&h.tenant_id, &h.user_id],
        ).unwrap();
        assert_eq!(
            bearer(&h, &guard, raw_access(&tokens), Some(NATIVE_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

#[test]
fn g_m02_10_bearer_scope_and_signal() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 least privilege", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let request = ResourceRequest {
            resource: Some(NATIVE_RESOURCE),
            ..Default::default()
        };
        let credential = bearer(&h, &guard, raw_access(&tokens), request.resource).unwrap();
        assert_eq!(
            GatewayGuard::authorize_bearer(&credential, "artifact:manage", None, &request),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            request.missing_scope.borrow().as_deref(),
            Some("artifact:manage")
        );

        let mut terms = decode(&tokens);
        terms.scopes.push("artifact:manage".to_owned());
        assert_eq!(
            bearer(&h, &guard, &signed_access(&terms), request.resource).err(),
            Some(ErrorCode::Unauthorized)
        );
    });
}

fn fixture_workspace(h: &mut Handle) -> WorkspaceId {
    WorkspaceId(h.admin.query_one(
        "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'bearer fixture') RETURNING workspace_id",
        &[&h.tenant_id],
    ).unwrap().get(0))
}

#[test]
fn g_m02_10_bearer_cross_tenant_scope_is_not_widened() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 cross tenant", |mut h| {
        let (guard, tokens) = bearer_fixture(&mut h);
        let own = fixture_workspace(&mut h);
        h.admin.execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role) VALUES ($1,$2,$3,'MEMBER')",
            &[&h.tenant_id, &own.0, &h.user_id],
        ).unwrap();
        run_db_fixture::<OAuthFixture, _>("G-M02-10 foreign tenant", |mut foreign| {
            let foreign_workspace = fixture_workspace(&mut foreign);
            let foreign_tenant = foreign.tenant_id;
            add_active_membership(&mut foreign, foreign_tenant);
            foreign.admin.execute(
                "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role) VALUES ($1,$2,$3,'MEMBER')",
                &[&foreign.tenant_id, &foreign_workspace.0, &foreign.user_id],
            ).unwrap();
            let request = ResourceRequest {
                resource: Some(NATIVE_RESOURCE),
                ..Default::default()
            };
            let credential = bearer(&h, &guard, raw_access(&tokens), request.resource).unwrap();
            assert!(
                GatewayGuard::authorize_bearer(&credential, "context:read", Some(own), &request)
                    .is_ok()
            );
            assert_eq!(
                GatewayGuard::authorize_bearer(
                    &credential,
                    "context:read",
                    Some(foreign_workspace),
                    &request
                ),
                Err(ErrorCode::Forbidden)
            );
            assert_eq!(*request.missing_scope.borrow(), None);
        });
    });
}

fn mcp_router(guard: GatewayGuard, pool: Arc<RuntimeDbPool>, legacy_enabled: bool) -> axum::Router {
    let catalog = CanonicalCatalog::load().expect("canonical catalog");
    let advertised = catalog.trusted_catalog().expect("trusted catalog");
    let remember = RememberPolicy::new(
        ProcessFamily::new("workspace", "knowledge", "ingest", "v1").unwrap(),
        Uuid::new_v4(),
        Duration::from_secs(60),
        DataClass::Internal,
        VisibilityClass::WorkspaceShared,
    )
    .unwrap();
    let context = ContextBootstrap::new(
        ContextBudget::new(4_096, 512).unwrap(),
        humaux_contracts::retrieval_config::resolve_registered_retrieval_profile(
            &Default::default(),
        )
        .unwrap(),
        &remember,
        Duration::from_secs(60),
    )
    .unwrap();
    let app = GatewayMcpApplication::new(
        catalog,
        Arc::new(guard),
        pool,
        remember,
        RememberEventKind::UserMessage,
        context,
    );
    let config = McpHttpConfig::new(
        vec!["as.example.test".into()],
        vec![ORIGIN.into()],
        64 * 1024,
    )
    .unwrap()
    .with_oauth_issuer(ORIGIN.to_owned())
    .with_legacy_enabled(legacy_enabled);
    McpAdapter::new(Arc::new(app), advertised, config).router()
}

fn native_mcp_request(
    h: &Handle,
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    tool: Option<(&str, Value)>,
) -> Reply {
    let mut params = serde_json::json!({"_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "oauth-flow", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }});
    let method = if tool.is_some() {
        "tools/call"
    } else {
        "tools/list"
    };
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", method),
    ];
    if let Some((name, arguments)) = tool {
        headers.push(("Mcp-Name", name));
        params["name"] = name.into();
        params["arguments"] = arguments;
    }
    let authorization = token.map(|value| format!("Bearer {value}"));
    if let Some(header) = authorization.as_deref() {
        headers.push(("Authorization", header));
    }
    h.rt.block_on(http_with(
        address,
        "POST",
        path,
        &headers,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        })
        .to_string(),
    ))
}

#[test]
fn g_m02_10_bearer_native_http() {
    run_db_fixture::<OAuthFixture, _>("G-M02-10 real native OAuth", |mut h| {
        // A write-only token authenticates for protocol traffic. It cannot run memory.get.
        h.scopes = vec!["memory:write".to_owned()];
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        let as_address = serve_with_legacy(&h);
        let mint = |resource: &str| {
            let code = issue_code_for(&h, resource);
            let reply = post(
                &h,
                as_address,
                &code_form(&h, &code, &[("resource", Some(resource))]),
            );
            assert_eq!(reply.status, 200, "access token was not issued");
            let tokens: Value = serde_json::from_str(&reply.body).unwrap();
            let claims = decode(&tokens);
            assert_eq!(claims.resource, resource);
            assert_eq!(claims.scopes, ["memory:write"]);
            raw_access(&tokens).to_owned()
        };
        let native = mint(NATIVE_RESOURCE);
        let legacy = mint(LEGACY_RESOURCE);
        // dep: PostgreSQL(role_gateway) — same role and guard as the real MCP listener.
        let pool =
            h.rt.block_on(RuntimeDbPool::connect(&dsn_as_role(&h.dsn)))
                .unwrap();
        let pool = Arc::new(pool);
        let guard = build_gateway_guard(Arc::clone(&pool), guard_settings())
            .unwrap()
            .with_oauth_issuer(ORIGIN.to_owned(), Arc::new(keys()));
        let address = serve_router(&h, mcp_router(guard, pool, false));
        let good = native_mcp_request(&h, address, "/mcp", Some(&native), None);
        assert_eq!(good.status, 200, "native audience");
        let catalog: Value = serde_json::from_str(&good.body).unwrap();
        assert!(catalog["result"]["tools"].is_array());

        let wrong = native_mcp_request(&h, address, "/mcp", Some(&legacy), None);
        assert_eq!(wrong.status, 401, "legacy audience on native route");
        let challenge = format!(
            "Bearer resource_metadata=\"{ORIGIN}/.well-known/oauth-protected-resource/mcp\""
        );
        assert_eq!(
            wrong.headers["www-authenticate"],
            format!("{challenge}, error=\"invalid_token\"")
        );

        let scope = native_mcp_request(
            &h,
            address,
            "/mcp",
            Some(&native),
            Some((
                "memory",
                serde_json::json!({"action":"get","memory_id":Uuid::now_v7()}),
            )),
        );
        assert_eq!(scope.status, 403, "missing context:read");
        assert_eq!(
            scope.headers.get("www-authenticate"),
            Some(&format!(
                "{challenge}, error=\"insufficient_scope\", scope=\"context:read\""
            ))
        );

        let query = native_mcp_request(
            &h,
            address,
            &format!("/mcp?access_token={native}"),
            None,
            None,
        );
        assert_eq!(query.status, 401, "query transport cannot authenticate");
        assert_eq!(query.headers["www-authenticate"], challenge);
    });
}

#[test]
fn legacy_mount_oauth_audience_and_authorization_parity() {
    run_db_fixture::<OAuthFixture, _>("M26 legacy mount OAuth parity", |mut h| {
        h.scopes = vec!["memory:write".to_owned()];
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        let as_address = serve_with_legacy(&h);
        let mint = |resource| {
            let code = issue_code_for(&h, resource);
            let reply = post(
                &h,
                as_address,
                &code_form(&h, &code, &[("resource", Some(resource))]),
            );
            assert_eq!(reply.status, 200, "access token was not issued");
            let tokens: Value = serde_json::from_str(&reply.body).unwrap();
            assert_eq!(decode(&tokens).resource, resource);
            assert_eq!(tokens["scope"], "memory:write");
            raw_access(&tokens).to_owned()
        };
        let native = mint(NATIVE_RESOURCE);
        let legacy = mint(LEGACY_RESOURCE);
        let pool = bearer_pool(&h);
        let address = serve_router(&h, mcp_router(bearer_guard(Arc::clone(&pool)), pool, true));
        let legacy_request = |token: Option<&str>, body: Value| {
            let mut headers = vec![
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
                ("MCP-Protocol-Version", "2025-06-18"),
            ];
            let authorization = token.map(|token| format!("Bearer {token}"));
            if let Some(header) = authorization.as_deref() {
                headers.push(("Authorization", header));
            }
            h.rt.block_on(http_with(
                address,
                "POST",
                "/mcp/legacy",
                &headers,
                &body.to_string(),
            ))
        };
        let list = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let legacy_challenge = format!(
            "Bearer resource_metadata=\"{ORIGIN}/.well-known/oauth-protected-resource/mcp/legacy\""
        );
        let wrong_legacy = legacy_request(Some(&native), list.clone());
        let wrong_native = native_mcp_request(&h, address, "/mcp", Some(&legacy), None);
        assert_eq!((wrong_legacy.status, wrong_native.status), (401, 401));
        assert_eq!(
            wrong_legacy.headers["www-authenticate"],
            format!("{legacy_challenge}, error=\"invalid_token\"")
        );
        let anonymous = legacy_request(None, list.clone());
        assert_eq!(anonymous.status, 401);
        assert_eq!(anonymous.headers["www-authenticate"], legacy_challenge);

        let legacy_list = legacy_request(Some(&legacy), list);
        let native_list = native_mcp_request(&h, address, "/mcp", Some(&native), None);
        assert_eq!((legacy_list.status, native_list.status), (200, 200));
        let tools = |reply: Reply| {
            serde_json::from_str::<Value>(&reply.body).unwrap()["result"]["tools"].clone()
        };
        let native_tools = tools(native_list);
        assert!(native_tools.is_array());
        assert_eq!(tools(legacy_list), native_tools);

        let arguments = serde_json::json!({"action": "get", "memory_id": Uuid::now_v7()});
        let legacy_denied = legacy_request(
            Some(&legacy),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "memory", "arguments": arguments}
            }),
        );
        let native_denied = native_mcp_request(
            &h,
            address,
            "/mcp",
            Some(&native),
            Some(("memory", arguments)),
        );
        assert_eq!((legacy_denied.status, native_denied.status), (403, 403));
        assert_eq!(
            legacy_denied.headers["www-authenticate"],
            format!("{legacy_challenge}, error=\"insufficient_scope\", scope=\"context:read\"")
        );
    });
}

fn authorize_url(client: &str, redirect: &str, method: &str) -> String {
    authorize_url_for(client, redirect, method, NATIVE_RESOURCE)
}

fn authorize_url_for(client: &str, redirect: &str, method: &str, resource: &str) -> String {
    format!(
        "/oauth/authorize?{}",
        form(&[
            ("client_id", client),
            ("redirect_uri", redirect),
            ("response_type", "code"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", method),
            ("resource", resource),
            ("scope", "context:read"),
            ("state", "state + & 東京"),
        ])
    )
}

#[test]
fn legacy_mount_authorize_only_admits_enabled_exact_resource() {
    run_db_fixture::<OAuthFixture, _>("M26 legacy mount authorize allowlist", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let cookie = session_cookie(&h);
        let on = serve_with_legacy(&h);
        let off = serve(&h, 7200);
        let authorize = |address, resource| {
            let path = authorize_url_for(&h.client_id, REDIRECT, "S256", resource);
            browser_get(&h, address, &path, &cookie)
        };
        for address in [off, on] {
            assert_eq!(authorize(address, NATIVE_RESOURCE).status, 200);
        }
        assert_eq!(authorize(on, LEGACY_RESOURCE).status, 200);
        for reply in [
            authorize(off, LEGACY_RESOURCE),
            authorize(on, &format!("{LEGACY_RESOURCE}/")),
        ] {
            assert_eq!(callback(&reply)["error"], "invalid_target");
        }
    });
}

fn session_cookie(h: &Handle) -> String {
    let session =
        h.rt.block_on(session_repo::issue(
            &h.gateway,
            &SessionPolicy::from(&AuthConfig::default()),
            LoginVerifyOutcome::Accepted(UserId(h.user_id)),
        ))
        .unwrap()
        .unwrap();
    format!("__Host-humaux_session={}", session.secret.cookie_value())
}

fn add_active_membership(h: &mut Handle, tenant: Uuid) {
    h.admin.execute("INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES($1,$2,'OWNER','ACTIVE')",
        &[&tenant, &h.user_id]).unwrap();
}

fn add_entitlement(h: &mut Handle, tenant: Uuid) {
    let feature = serde_json::json!({"mcp.billable_operations.per_period": {
        "limit": 50, "period": "calendar_month", "period_start": "2000-01-01T00:00:00Z",
        "period_end": "2100-01-01T00:00:00Z", "charge_policy": "success_only"
    }});
    h.admin.execute("INSERT INTO control.entitlement_snapshots(tenant_id,effective,source_grant_ids,computed_at) VALUES($1,$2,ARRAY[]::uuid[],clock_timestamp())",
        &[&tenant, &feature]).unwrap();
}

fn browser_get(h: &Handle, address: SocketAddr, path: &str, cookie: &str) -> Reply {
    h.rt.block_on(http_with(address, "GET", path, &[("Cookie", cookie)], ""))
}

fn hidden<'a>(reply: &'a Reply, name: &str) -> &'a str {
    reply
        .body
        .split_once(&format!(r#"name="{name}" value=""#))
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

fn consent_body(page: &Reply, decision: &str) -> String {
    let target = (decision == "allow").then(|| {
        let targets = consent_targets(page);
        assert_eq!(
            targets.len(),
            1,
            "single-target test fixture must explicitly select its option"
        );
        targets[0]
    });
    consent_selection(page, hidden(page, "csrf"), decision, target)
}

fn consent_targets(page: &Reply) -> Vec<&str> {
    page.body
        .split(r#"<option value=""#)
        .skip(1)
        .filter_map(|option| option.split('"').next().filter(|id| !id.is_empty()))
        .collect()
}

fn consent_selection(page: &Reply, csrf: &str, decision: &str, target: Option<&str>) -> String {
    form(&[
        ("ticket", hidden(page, "ticket")),
        ("csrf", csrf),
        ("decision", decision),
        ("target", target.unwrap_or_default()),
    ])
}

fn browser_consent(
    h: &Handle,
    address: SocketAddr,
    cookie: &str,
    origin: &str,
    body: &str,
) -> Reply {
    h.rt.block_on(http_with(
        address,
        "POST",
        "/oauth/authorize",
        &[
            ("Cookie", cookie),
            ("Origin", origin),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        body,
    ))
}

fn callback(reply: &Reply) -> BTreeMap<String, String> {
    callback_at(reply, REDIRECT)
}

fn callback_at(reply: &Reply, redirect: &str) -> BTreeMap<String, String> {
    assert_eq!(reply.status, 303, "{}", reply.body);
    let url = url::Url::parse(&reply.headers["location"]).unwrap();
    assert_eq!(url.as_str().split('?').next(), Some(redirect));
    url.query_pairs().into_owned().collect()
}

#[test]
fn m02_10b_rejects_zero_active_tenants() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_rejects_zero_active_tenants", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        h.admin.execute("UPDATE control.memberships SET state='SUSPENDED' WHERE tenant_id=$1 AND user_id=$2",
            &[&tenant, &h.user_id]).unwrap();
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let empty = browser_get(&h, serve(&h, 7200), &path, &session_cookie(&h));
        assert_eq!(empty.status, 403);
        assert!(!empty.body.contains("name=\"target\"") && !empty.headers.contains_key("location"));
        assert_eq!(authorization_code_count(&mut h), 0);
    });
}

#[test]
fn m02_10b_rejects_no_entitlement() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_rejects_no_entitlement", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        assert_eq!(
            browser_get(&h, serve(&h, 7200), &path, &session_cookie(&h)).status,
            403
        );
    });
}

#[test]
fn chooser_browser_requires_an_explicit_signed_target() {
    run_db_fixture::<IsolatedOAuthFixture, _>(
        "chooser_browser_requires_an_explicit_signed_target",
        |mut h| {
            let tenant = h.tenant_id;
            let second: Uuid = h.admin.query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('other chooser tenant','ACTIVE') RETURNING tenant_id", &[],
        ).unwrap().get(0);
            for id in [tenant, second] {
                add_active_membership(&mut h, id);
                add_entitlement(&mut h, id);
            }
            let workspace: Uuid = h.admin.query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES($1,'selected workspace') RETURNING workspace_id", &[&second],
        ).unwrap().get(0);
            h.admin.execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role) VALUES($1,$2,$3,'MEMBER')",
            &[&second, &workspace, &h.user_id],
        ).unwrap();
            let third: Uuid = h.admin.query_one(
            "INSERT INTO control.tenants(name,state) VALUES ('later chooser tenant','ACTIVE') RETURNING tenant_id", &[],
        ).unwrap().get(0);
            add_entitlement(&mut h, third);

            let address = serve(&h, 7200);
            let session = session_cookie(&h);
            let path = authorize_url(&h.client_id, REDIRECT, "S256");
            let page = browser_get(&h, address, &path, &session);
            assert_eq!(page.status, 200);
            assert_eq!(page.headers["cache-control"], "no-store");
            let selected = format!("{second}/{workspace}");
            let offered = consent_targets(&page);
            assert_eq!(offered.len(), 3);
            assert!(offered.contains(&tenant.to_string().as_str()));
            assert!(offered.contains(&second.to_string().as_str()));
            assert!(offered.contains(&selected.as_str()));
            assert!(
                !page.body.contains(&third.to_string()),
                "non-member tenant must not be displayed"
            );
            add_active_membership(&mut h, third);
            let unsigned = third.to_string();
            let next_page = browser_get(&h, address, &path, &session);
            assert!(
                consent_targets(&next_page).contains(&unsigned.as_str()),
                "target is now eligible on a new page"
            );

            let csrf = hidden(&page, "csrf");
            for (target, reason) in [
                (None, "missing explicit selection"),
                (
                    Some(unsigned.as_str()),
                    "target absent from this signed page",
                ),
            ] {
                let reply = browser_consent(
                    &h,
                    address,
                    &session,
                    ORIGIN,
                    &consent_selection(&page, csrf, "allow", target),
                );
                assert_eq!(reply.status, 403, "{reason}");
                assert!(!reply.headers.contains_key("location"), "{reason}");
            }
            let ticket = hidden(&page, "ticket");
            let first = if ticket.starts_with('0') { '1' } else { '0' };
            let altered = format!("{first}{}", &ticket[1..]);
            let tampered = form(&[
                ("ticket", &altered),
                ("csrf", csrf),
                ("decision", "allow"),
                ("target", &selected),
            ]);
            assert_eq!(
                browser_consent(&h, address, &session, ORIGIN, &tampered).status,
                403,
                "altered signed ticket"
            );
            assert_eq!(authorization_code_count(&mut h), 0);

            let chosen = browser_consent(
                &h,
                address,
                &session,
                ORIGIN,
                &consent_selection(&page, csrf, "allow", Some(&selected)),
            );
            let callback = callback(&chosen);
            assert_eq!(callback["state"], "state + & 東京");
            let row = h.admin.query_one(
            "SELECT tenant_id, workspace_id FROM control.oauth_authorization_codes WHERE user_id=$1",
            &[&h.user_id],
        ).unwrap();
            assert_eq!(
                (row.get::<_, Uuid>(0), row.get::<_, Option<Uuid>>(1)),
                (second, Some(workspace))
            );
        },
    );
}

#[test]
fn chooser_browser_binds_ticket_to_the_session_even_with_valid_csrf() {
    run_db_fixture::<OAuthFixture, _>(
        "chooser_browser_binds_ticket_to_the_session_even_with_valid_csrf",
        |mut h| {
            let tenant = h.tenant_id;
            add_active_membership(&mut h, tenant);
            add_entitlement(&mut h, tenant);
            let address = serve(&h, 7200);
            let path = authorize_url(&h.client_id, REDIRECT, "S256");
            let original = session_cookie(&h);
            let other = session_cookie(&h);
            let page = browser_get(&h, address, &path, &original);
            let other_page = browser_get(&h, address, &path, &other);
            assert_eq!((page.status, other_page.status), (200, 200));
            let target = tenant.to_string();
            for (origin, csrf) in [
                ("https://wrong.example.test", hidden(&page, "csrf")),
                (ORIGIN, "invalid"),
            ] {
                let body = consent_selection(&page, csrf, "allow", Some(&target));
                let reply = browser_consent(&h, address, &original, origin, &body);
                assert_eq!(reply.status, 403, "origin and CSRF checks precede issuance");
                assert!(!reply.headers.contains_key("location"));
            }
            let body =
                consent_selection(&page, hidden(&other_page, "csrf"), "allow", Some(&target));
            let reply = browser_consent(&h, address, &other, ORIGIN, &body);
            assert_eq!(
                reply.status, 403,
                "consent ticket must belong to the current session"
            );
            assert!(!reply.headers.contains_key("location"));
            assert_eq!(authorization_code_count(&mut h), 0);
            let accepted = browser_consent(
                &h,
                address,
                &other,
                ORIGIN,
                &consent_body(&other_page, "allow"),
            );
            assert!(
                callback(&accepted).contains_key("code"),
                "other session and its CSRF are valid"
            );
        },
    );
}

#[test]
#[ignore = "lane(a:disposable) takes AccessExclusive locks on policy and entitlement tables in its own database"]
fn chooser_browser_dependency_failure_never_defaults_to_tenant() {
    run_db_fixture::<IsolatedOAuthFixture, _>(
        "chooser_browser_dependency_failure_never_defaults_to_tenant",
        |mut h| {
            let tenant = h.tenant_id;
            add_active_membership(&mut h, tenant);
            add_entitlement(&mut h, tenant);
            let dsn = format!("{}%20-c%20lock_timeout%3D200ms", dsn_as_role(&h.dsn));
            let address = serve_oauth_dsn(&h, Some(config(7200)), &dsn);
            let session = session_cookie(&h);
            let path = authorize_url(&h.client_id, REDIRECT, "S256");
            let page = browser_get(&h, address, &path, &session);
            assert_eq!(page.status, 200);
            let body = consent_body(&page, "allow");
            // dep: PostgreSQL(any) — the blocker is independent of the browser fixture connection.
            let mut owner = Client::connect(&h.dsn, NoTls).unwrap();
            for (dependency, lock) in [
                (
                    "policy",
                    "LOCK TABLE control.mcp_connection_policies IN ACCESS EXCLUSIVE MODE",
                ),
                (
                    "commercial",
                    "LOCK TABLE control.entitlement_snapshots IN ACCESS EXCLUSIVE MODE",
                ),
            ] {
                // dep: PostgreSQL(any) — force a real lock timeout only in this disposable database.
                let mut blocker = owner.transaction().unwrap();
                blocker.batch_execute(lock).unwrap();
                for reply in [
                    browser_get(&h, address, &path, &session),
                    browser_consent(&h, address, &session, ORIGIN, &body),
                ] {
                    assert_eq!(
                        reply.status, 503,
                        "{dependency} unavailable must fail closed"
                    );
                    assert!(!reply.headers.contains_key("location"));
                    assert_eq!(
                        serde_json::from_str::<Value>(&reply.body).unwrap(),
                        serde_json::json!({"error":"server_error"})
                    );
                }
                blocker.rollback().unwrap();
                assert_eq!(authorization_code_count(&mut h), 0);
            }
        },
    );
}

#[test]
fn m02_10b_returns_to_authorize_after_real_login() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_returns_to_authorize_after_real_login", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let email = format!("{}@as.example.test", h.user_id);
        h.admin.execute("INSERT INTO control.user_emails(user_id,original_email,canonical_email) VALUES($1,$2,$2)",
            &[&h.user_id, &email]).unwrap();
        let addr = serve(&h, 7200);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let redirect = browser_get(&h, addr, &path, "");
        assert_eq!(redirect.headers["location"], "/auth/login");
        let cookie = |reply: &Reply, prefix: &str| {
            reply
                .cookies
                .iter()
                .find(|line| line.starts_with(prefix))
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        };
        let continuation = cookie(&redirect, "__Host-humaux_oauth_return=");
        let login = h.rt.block_on(http_with(
            addr,
            "POST",
            "/auth/login",
            &[("Origin", ORIGIN), ("Cookie", &continuation)],
            &form(&[("email", &email)]),
        ));
        let pending = cookie(&login, "__Host-humaux_login=");
        let code: String = h.admin.query_one("SELECT payload->>'code' FROM ops.email_outbox WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1",
            &[&h.user_id]).unwrap().get(0);
        let cookies = format!("{pending}; {continuation}");
        let reply = h.rt.block_on(http_with(
            addr,
            "POST",
            "/auth/code",
            &[("Origin", ORIGIN), ("Cookie", &cookies)],
            &form(&[("code", &code)]),
        ));
        assert_eq!(reply.status, 303);
        assert_eq!(reply.headers["location"], path);
        let session = cookie(&reply, "__Host-humaux_session=");
        assert_eq!(browser_get(&h, addr, &path, &session).status, 200);
    });
}

#[test]
fn m02_10b_authorize_and_consent() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_authorize_and_consent", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let pending = browser_get(&h, address, &path, "");
        assert_eq!(pending.status, 303);
        assert_eq!(pending.headers["location"], "/auth/login");
        assert!(
            pending
                .cookies
                .iter()
                .any(|c| c.starts_with("__Host-humaux_oauth_return=") && c.contains("HttpOnly"))
        );
        let wrong = browser_get(
            &h,
            address,
            &authorize_url(&h.client_id, "https://invalid.example.test", "S256"),
            &session,
        );
        assert_eq!(wrong.status, 400);
        assert!(!wrong.headers.contains_key("location"));
        let invalid_pkce = browser_get(
            &h,
            address,
            &authorize_url(&h.client_id, REDIRECT, "plain"),
            &session,
        );
        let error = callback(&invalid_pkce);
        assert_eq!(error["iss"], ORIGIN);
        assert!(!error.contains_key("code"));
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let body = consent_body(&page, "allow");
        assert_eq!(
            browser_consent(&h, address, &session, "https://wrong.example.test", &body).status,
            403
        );
        assert_eq!(
            browser_consent(&h, address, &session_cookie(&h), ORIGIN, &body).status,
            403
        );
        let denied = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "deny"));
        assert_eq!(callback(&denied)["error"], "access_denied");
        let allowed = browser_consent(&h, address, &session, ORIGIN, &body);
        let params = callback(&allowed);
        assert_eq!(params["iss"], ORIGIN);
        assert_eq!(params["state"], "state + & 東京");
        let tokens = post(
            &h,
            address,
            &code_form(&h, &params["code"], &[("resource", Some(NATIVE_RESOURCE))]),
        );
        assert_eq!(tokens.status, 200, "{}", tokens.body);
    });
}

#[test]
fn m02_10b_preregistered_client_contract() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_preregistered_client_contract", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        for name in ["claude-code", "codex", "claude-ai", "chatgpt"] {
            // These are server contract fixtures for already registered clients (M02 X-M02-2).
            let client = format!("{name}-{}", h.client_id);
            h.rt.block_on(async {
                let mut txn = oauth_repo::begin(&h.gateway).await.unwrap();
                assert!(
                    txn.register_client(
                        &client,
                        ClientKind::Static,
                        &[REDIRECT.to_owned()],
                        &serde_json::json!({}),
                        None
                    )
                    .await
                    .unwrap()
                );
                txn.commit().await.unwrap();
            });
            let page = browser_get(
                &h,
                address,
                &authorize_url(&client, REDIRECT, "S256"),
                &session,
            );
            let error = browser_get(
                &h,
                address,
                &authorize_url(&client, REDIRECT, "plain"),
                &session,
            );
            h.admin
                .execute(
                    "DELETE FROM control.oauth_client_registrations WHERE client_id=$1",
                    &[&client],
                )
                .unwrap();
            assert_eq!(page.status, 200, "{name}");
            assert_eq!(callback(&error)["iss"], ORIGIN, "{name}");
        }
    });
}

#[test]
fn m01_5_authorize_uses_injected_client_lookup() {
    run_db_fixture::<OAuthFixture, _>("M01-5 injected OAuth client lookup", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        assert_eq!(
            browser_get(&h, serve(&h, 7200), &path, &session).status,
            200
        );

        let other = throwaway_db::create("oauth_lookup").expect("separate migrated database");
        let address = serve_oauth_with_exchange(
            &h,
            Some(config(7200)),
            &dsn_as_role(&h.dsn),
            Some(&dsn_as_role(&other.dsn())),
        );
        let reply = browser_get(&h, address, &path, &session);
        assert_eq!(
            reply.status, 400,
            "client lookup must use its injected store"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&reply.body).unwrap(),
            serde_json::json!({"error": OAuthReason::CLIENT_UNKNOWN.row().unwrap().wire_error})
        );
    });
}

struct GatewayProcess(Child);

fn gateway_logs(child: &mut Child) -> String {
    // dep: subprocess(kill) — SIGTERM lets the gateway drain and exit before its pipes are read.
    let signalled = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(signalled.success(), "SIGTERM delivered");
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().expect("poll gateway").is_none() {
        assert!(Instant::now() < deadline, "gateway did not drain");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut logs = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut logs).unwrap();
    child.stderr.take().unwrap().read_to_end(&mut logs).unwrap();
    let logs = String::from_utf8_lossy(&logs).into_owned();
    assert!(
        logs.contains("drain window elapsed"),
        "capture runs through graceful shutdown"
    );
    logs
}

fn refuse_wrong_verifier(h: &Handle, address: SocketAddr, code: &str) -> String {
    let wrong_verifier = "b".repeat(43);
    let mismatch = code_form(h, code, &[("code_verifier", Some(&wrong_verifier))]);
    denied(&post(h, address, &mismatch), OAuthReason::VERIFIER_MISMATCH);
    wrong_verifier
}

fn leaked(logs: &str, secrets: &str) -> Vec<String> {
    secrets
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(_, secret)| logs.contains(secret))
        .map(|(name, _)| name.to_owned())
        .collect()
}

impl Drop for GatewayProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn m01_5_gateway_boot_binds_oauth_to_request_pool() {
    run_db_fixture::<OAuthFixture, _>("M01-5 production OAuth wiring", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let cookie = session_cookie(&h);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ops = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut vars =
            singleton_env::base_env(&dsn_as_role(&h.dsn), address, ops.local_addr().unwrap());
        vars.extend([
            ("HUMAUX_GATEWAY_AUTH_SURFACE_ENABLED".into(), "true".into()),
            ("HUMAUX_GATEWAY_AUTH_HMAC_KEY".into(), hex::encode([7; 32])),
            (
                "HUMAUX_GATEWAY_LOGIN_CODE_PEPPER".into(),
                hex::encode([8; 32]),
            ),
            (
                "HUMAUX_GATEWAY_LOGIN_MAIL_FROM".into(),
                "no-reply@as.example.test".into(),
            ),
            ("HUMAUX_GATEWAY_PUBLIC_BASE_URL".into(), ORIGIN.into()),
            (
                "HUMAUX_GATEWAY_ALLOWED_HOSTS".into(),
                "as.example.test".into(),
            ),
            ("HUMAUX_GATEWAY_ALLOWED_ORIGINS".into(), ORIGIN.into()),
        ]);
        // dep: subprocess(humaux-gateway) — ADR-0139 tests the gateway's production OAuth composition.
        let mut command = Command::new(env!("CARGO_BIN_EXE_humaux-gateway"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("HUMAUX_GATEWAY_") {
                command.env_remove(key);
            }
        }
        drop((listener, ops));
        let mut child = GatewayProcess(
            command
                .envs(vars)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                // dep: subprocess(humaux-gateway) — ADR-0139 exercises main and GatewayRuntime's real factory.
                .spawn()
                .expect("spawn the real gateway"),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            assert_eq!(
                child.0.try_wait().unwrap(),
                None,
                "gateway exited during boot"
            );
            // dep: HTTP(loopback) — this fixture's local gateway listener (§79).
            if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "gateway did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let reply = browser_get(
            &h,
            address,
            &authorize_url(&h.client_id, REDIRECT, "S256"),
            &cookie,
        );
        assert_eq!(
            reply.status, 200,
            "production OAuth client lookup must use the gateway request pool"
        );
        let consent = browser_consent(&h, address, &cookie, ORIGIN, &consent_body(&reply, "allow"));
        let params = callback(&consent);
        let code = &params["code"];
        let consent = browser_consent(&h, address, &cookie, ORIGIN, &consent_body(&reply, "allow"));
        let refused = callback(&consent)["code"].clone();
        let wrong_verifier = refuse_wrong_verifier(&h, address, &refused);
        assert_gateway_token_exchange_logs(
            &h,
            address,
            code,
            &refused,
            &wrong_verifier,
            &mut child.0,
        );
    });
}

fn assert_gateway_token_exchange_logs(
    h: &Handle,
    address: SocketAddr,
    code: &str,
    refused: &str,
    wrong_verifier: &str,
    child: &mut Child,
) {
    let response = post(h, address, &code_form(h, code, &[]));
    assert_eq!(response.status, 200, "production token exchange");
    let tokens: Value = serde_json::from_str(&response.body).expect("token JSON");
    denied(
        &post(h, address, &code_form(h, code, &[])),
        OAuthReason::CODE_INVALID,
    );
    let refreshed = refresh(h, address, &tokens, &h.client_id);
    assert_eq!(refreshed.status, 200, "production refresh");
    let refreshed: Value = serde_json::from_str(&refreshed.body).expect("refreshed token JSON");
    let original = decode(&tokens);
    let rotated = decode(&refreshed);
    assert_eq!(rotated.grant_id, original.grant_id);
    assert_eq!(rotated.scopes, original.scopes);
    assert_eq!(rotated.resource, original.resource);
    assert!(refreshed["refresh_token"].is_string());
    assert!(
        refreshed["refresh_token"] != tokens["refresh_token"],
        "refresh token rotated"
    );
    let secrets = format!(
        "code\t{code}\nrefused_code\t{refused}\nverifier\t{VERIFIER}\nwrong_verifier\t{wrong_verifier}\naccess\t{}\nrefresh\t{}\nrotated_access\t{}\nrotated_refresh\t{}\n",
        raw_access(&tokens),
        tokens["refresh_token"].as_str().unwrap(),
        raw_access(&refreshed),
        refreshed["refresh_token"].as_str().unwrap(),
    );
    let logs = gateway_logs(child);
    assert_eq!(secrets.lines().count(), 8, "scan both issued token pairs");
    assert!(
        leaked(&logs, &secrets).is_empty(),
        "gateway logged a fixture secret"
    );
    assert!(
        leaked(
            &format!("{logs}\n{OAUTH_LOG_CANARY}"),
            &format!("{secrets}canary\t{OAUTH_LOG_CANARY}\n")
        ) == ["canary"],
        "the synthetic positive control must be detected"
    );
}

#[test]
fn m01_5_refresh_uses_injected_exchange() {
    run_db_fixture::<OAuthFixture, _>("M01-5 injected OAuth refresh", |h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        let other = throwaway_db::create("oauth_refresh").expect("separate migrated database");
        let other_address = serve_oauth_with_exchange(
            &h,
            Some(config(7200)),
            &dsn_as_role(&h.dsn),
            Some(&dsn_as_role(&other.dsn())),
        );
        let reply = refresh(&h, other_address, &tokens, &h.client_id);
        assert_eq!(reply.status, 400, "refresh must use its injected store");
        denied(&reply, OAuthReason::REFRESH_REJECTED);
        success(&refresh(&h, address, &tokens, &h.client_id), 3600);
    });
}

#[test]
fn m01_5_exchange_pool_rejects_other_role() {
    run_db_fixture::<OAuthFixture, _>("M01-5 OAuth pool role", |h| {
        let separator = if h.dsn.contains('?') { '&' } else { '?' };
        let dsn = format!("{}{separator}options=-c%20role%3Drole_admin", h.dsn);
        // dep: PostgreSQL(role_gateway) — §6.2.3 rejects a non-gateway session at pool construction.
        let result = h.rt.block_on(RuntimeDbPool::connect(&dsn));
        assert!(matches!(
            result,
            Err(PoolInitError::RoleMismatch {
                expected: "role_gateway",
                actual,
            }) if actual == "role_admin"
        ));
    });
}

#[test]
fn m02_10b_revoke_is_client_bound_and_idempotent() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_revoke_is_client_bound_and_idempotent", |h| {
        let address = serve(&h, 7200);
        let tokens = post(&h, address, &code_form(&h, &issue_code(&h), &[]));
        assert_eq!(tokens.status, 200);
        let value: Value = serde_json::from_str(&tokens.body).unwrap();
        let refresh = value["refresh_token"].as_str().unwrap();
        let dsn = dsn_as_role(&h.dsn);
        let revoke_address = serve_oauth_with_exchange(&h, Some(config(7200)), &dsn, Some(&dsn));
        let revoke = |client: &str, token: &str| {
            h.rt.block_on(http(
                revoke_address,
                "POST",
                "/oauth/revoke",
                &form(&[("client_id", client), ("token", token)]),
            ))
        };
        assert_eq!(revoke("different-client", refresh).status, 200);
        let access = decode(&value);
        assert_eq!(
            lookup(&h, access.grant_id).status,
            Some(oauth_repo::GrantStatus::Active)
        );
        assert_eq!(revoke(&h.client_id, refresh).status, 200);
        assert_eq!(revoke(&h.client_id, refresh).status, 200);
        assert_eq!(
            lookup(&h, access.grant_id).status,
            Some(oauth_repo::GrantStatus::Revoked)
        );
    });
}

#[test]
fn m02_10b_review_entitlement_revocation_wins_pending_issuance() {
    run_db_fixture::<OAuthFixture, _>("M02-10b review: entitlement revocation", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let body = consent_body(&page, "allow");

        // On the old path the plain entitlement read sees the prior row version, but
        // the code's client FK keeps issuance pending until the revocation commits.
        let mut revoke = h.admin.transaction().unwrap();
        revoke.query_one(
            "SELECT client_id FROM control.oauth_client_registrations WHERE client_id=$1 FOR UPDATE",
            &[&h.client_id],
        ).unwrap();
        assert_eq!(
            revoke
                .execute(
                    "UPDATE control.entitlement_snapshots SET effective='{}' WHERE tenant_id=$1",
                    &[&tenant]
                )
                .unwrap(),
            1
        );
        let request = h.rt.spawn(async move {
            http_with(
                address,
                "POST",
                "/oauth/authorize",
                &[
                    ("Cookie", &session),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
                &body,
            )
            .await
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let waiting: bool = revoke.query_one(
                "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='transactionid' AND NOT granted \
                 AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                &[],
            ).unwrap().get(0);
            if waiting {
                break;
            }
            assert!(
                !request.is_finished() && std::time::Instant::now() < deadline,
                "issuance did not reach the DB barrier"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        revoke.commit().unwrap();
        let reply = h.rt.block_on(request).unwrap();
        assert_eq!(reply.status, 403, "revocation must prevent code issuance");
        assert!(!reply.headers.contains_key("location"));
        assert_eq!(authorization_code_count(&mut h), 0);
    });
}

#[test]
fn m02_10b_review_entitlement_expiry_wins_pending_issuance() {
    run_db_fixture::<OAuthFixture, _>("M02-10b review: entitlement expiry", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let body = consent_body(&page, "allow");

        let expires_at: String = h
            .admin
            .query_one(
                r#"UPDATE control.entitlement_snapshots SET effective = jsonb_set(effective,
                 '{mcp.billable_operations.per_period,period_end}', to_jsonb(to_char(
                 (clock_timestamp() + interval '5 seconds') AT TIME ZONE 'UTC',
                 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))) WHERE tenant_id=$1
                 RETURNING effective #>> '{mcp.billable_operations.per_period,period_end}'"#,
                &[&tenant],
            )
            .unwrap()
            .get(0);
        // The client's FK blocks the insert after the consent entitlement check.
        let mut barrier = h.admin.transaction().unwrap();
        barrier.query_one(
            "SELECT client_id FROM control.oauth_client_registrations WHERE client_id=$1 FOR UPDATE",
            &[&h.client_id],
        ).unwrap();
        let request = h.rt.spawn(async move {
            http_with(
                address,
                "POST",
                "/oauth/authorize",
                &[
                    ("Cookie", &session),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
                &body,
            )
            .await
        });
        wait_for_oauth_blockers(&mut barrier, &request, "transactionid", 1);
        let still_valid: bool = barrier
            .query_one(
                "SELECT clock_timestamp() < $1::text::timestamptz",
                &[&expires_at],
            )
            .unwrap()
            .get(0);
        assert!(still_valid, "issuance must reach the insert before expiry");
        barrier
            .query_one(
                "SELECT pg_sleep_until($1::text::timestamptz)",
                &[&expires_at],
            )
            .unwrap();
        barrier.commit().unwrap();
        let reply = h.rt.block_on(request).unwrap();
        assert_eq!(reply.status, 403, "expiry must prevent code issuance");
        assert!(!reply.headers.contains_key("location"));
        assert_eq!(authorization_code_count(&mut h), 0);
    });
}

#[test]
fn m02_10b_review_membership_deactivation_wins_pending_issuance() {
    membership_change_wins_pending_issuance(false);
}

#[test]
fn chooser_browser_keeps_the_signed_target_when_another_tenant_appears() {
    membership_change_wins_pending_issuance(true);
}

fn membership_change_wins_pending_issuance(add_second_tenant: bool) {
    run_db_fixture::<OAuthFixture, _>("M02-10b review: membership change", |mut h| {
        let tenant = h.tenant_id;
        let user = h.user_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let body = consent_body(&page, "allow");

        let mut barrier = h.admin.transaction().unwrap();
        if add_second_tenant {
            barrier.query_one(
                "SELECT client_id FROM control.oauth_client_registrations WHERE client_id=$1 FOR UPDATE",
                &[&h.client_id],
            ).unwrap();
        } else {
            assert_eq!(barrier.execute(
                "UPDATE control.memberships SET state='SUSPENDED' WHERE tenant_id=$1 AND user_id=$2",
                &[&tenant, &user],
            ).unwrap(), 1);
        }
        let request = h.rt.spawn(async move {
            http_with(
                address,
                "POST",
                "/oauth/authorize",
                &[
                    ("Cookie", &session),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
                &body,
            )
            .await
        });
        wait_for_oauth_blockers(&mut barrier, &request, "transactionid", 1);
        let second = if add_second_tenant {
            let second: Uuid = barrier.query_one(
                "INSERT INTO control.tenants(name,state) VALUES ('oauth second fixture','ACTIVE') RETURNING tenant_id",
                &[],
            ).unwrap().get(0);
            barrier.execute(
                "INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES($1,$2,'OWNER','ACTIVE')",
                &[&second, &user],
            ).unwrap();
            barrier.execute(
                "INSERT INTO control.entitlement_snapshots(tenant_id,effective,source_grant_ids,computed_at)
                 SELECT $1,effective,source_grant_ids,computed_at FROM control.entitlement_snapshots WHERE tenant_id=$2",
                &[&second, &tenant],
            ).unwrap();
            Some(second)
        } else {
            None
        };
        barrier.commit().unwrap();

        let reply = h.rt.block_on(request);
        if let Some(second) = second {
            h.admin
                .execute(
                    "DELETE FROM control.entitlement_snapshots WHERE tenant_id=$1",
                    &[&second],
                )
                .unwrap();
            h.admin
                .execute(
                    "DELETE FROM control.memberships WHERE tenant_id=$1",
                    &[&second],
                )
                .unwrap();
            h.admin
                .execute("DELETE FROM control.tenants WHERE tenant_id=$1", &[&second])
                .unwrap();
        }
        let reply = reply.unwrap();
        if add_second_tenant {
            assert!(callback(&reply).contains_key("code"));
            let actual: Uuid = h
                .admin
                .query_one(
                    "SELECT tenant_id FROM control.oauth_authorization_codes WHERE user_id=$1",
                    &[&user],
                )
                .unwrap()
                .get(0);
            assert_eq!(
                actual, tenant,
                "a new candidate cannot replace the signed selection"
            );
            assert_eq!(authorization_code_count(&mut h), 1);
        } else {
            assert_eq!(
                reply.status, 403,
                "withdrawal of the selected membership prevents issuance"
            );
            assert!(!reply.headers.contains_key("location"));
            assert_eq!(authorization_code_count(&mut h), 0);
        }
    });
}

fn wait_for_oauth_blockers<T>(
    barrier: &mut postgres::Transaction<'_>,
    request: &tokio::task::JoinHandle<T>,
    lock_type: &str,
    count: usize,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let waiting = barrier.query(
            "SELECT pid, pg_backend_pid(), virtualtransaction, locktype, mode FROM pg_locks \
             WHERE locktype=$1 AND NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)) ORDER BY pid",
            &[&lock_type],
        ).unwrap();
        if waiting.len() == count {
            for row in waiting {
                eprintln!(
                    "PG_BLOCKED pid={} blocker={} vxid={} lock={} mode={}",
                    row.get::<_, i32>(0),
                    row.get::<_, i32>(1),
                    row.get::<_, String>(2),
                    row.get::<_, String>(3),
                    row.get::<_, String>(4)
                );
            }
            break;
        }
        assert!(
            !request.is_finished() && Instant::now() < deadline,
            "OAuth lock barrier did not see {count} {lock_type} waiters, last saw {}",
            waiting.len()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn authorization_code_count(h: &mut Handle) -> i64 {
    h.admin
        .query_one(
            "SELECT count(*) FROM control.oauth_authorization_codes WHERE tenant_id=$1",
            &[&h.tenant_id],
        )
        .unwrap()
        .get(0)
}

#[test]
fn m02_10b_review_revokes_refresh_for_disabled_client() {
    run_db_fixture::<OAuthFixture, _>("M02-10b review: disabled client revoke", |mut h| {
        let address = serve(&h, 7200);
        let tokens = issued(&h, address);
        h.admin.execute("UPDATE control.oauth_client_registrations SET disabled_at=now() WHERE client_id=$1",
            &[&h.client_id]).unwrap();
        let reply = h.rt.block_on(http(
            address,
            "POST",
            "/oauth/revoke",
            &form(&[
                ("client_id", &h.client_id),
                ("token", tokens["refresh_token"].as_str().unwrap()),
            ]),
        ));
        assert_eq!(reply.status, 200);
        h.admin
            .execute(
                "UPDATE control.oauth_client_registrations SET disabled_at=NULL WHERE client_id=$1",
                &[&h.client_id],
            )
            .unwrap();
        denied(
            &refresh(&h, address, &tokens, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
        assert_eq!(
            lookup(&h, decode(&tokens).grant_id).status,
            Some(oauth_repo::GrantStatus::Revoked)
        );
    });
}

#[test]
fn m02_10b_review_duplicate_authorize_parameters_are_invalid() {
    run_db_fixture::<OAuthFixture, _>("M02-10b review: duplicate authorize parameters", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        for key in [
            "state",
            "redirect_uri",
            "response_type",
            "code_challenge",
            "code_challenge_method",
            "client_id",
            "resource",
            "scope",
        ] {
            let duplicate = format!("{path}&{key}=duplicate");
            let reply = browser_get(&h, address, &duplicate, &session);
            assert_eq!(reply.status, 400, "duplicate {key}");
            assert_eq!(
                serde_json::from_str::<Value>(&reply.body).unwrap(),
                serde_json::json!({"error": "invalid_request"})
            );
            assert!(!reply.headers.contains_key("location"));
        }
        assert_eq!(authorization_code_count(&mut h), 0);
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let reply = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
        let params = callback(&reply);
        assert_eq!(params["state"], "state + & 東京");
        assert!(!params["code"].is_empty());
        assert_eq!(authorization_code_count(&mut h), 1);
    });
}

#[test]
fn m02_10b_consent_rejects_cross_origin() {
    run_db_fixture::<OAuthFixture, _>("m02_10b_consent_rejects_cross_origin", |mut h| {
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let path = authorize_url(&h.client_id, REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200);
        let body = consent_body(&page, "allow");
        assert_eq!(
            browser_consent(&h, address, &session, "https://wrong.example.test", &body).status,
            403
        );
    });
}

// The quota is cluster-wide. Keep the lock until fixture cleanup, including across nextest processes.
fn lock_registration_fixture(h: &mut Handle) {
    h.admin
        .execute(
            "SELECT pg_advisory_lock(hashtext('humaux.test.oauth_registration'))",
            &[],
        )
        .expect("serialize DCR fixtures");
}

fn registration_body(redirects: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "redirect_uris": redirects,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "client_name": "M02-10c fixture"
    })
}

fn register_client_http(h: &Handle, address: SocketAddr, path: &str, body: &str) -> Reply {
    h.rt.block_on(http_with(
        address,
        "POST",
        path,
        &[("Content-Type", "application/json")],
        body,
    ))
}

fn recorded_client(h: &Handle, client_id: &str) -> Option<oauth_repo::ClientRecord> {
    h.rt.block_on(async {
        let mut txn = oauth_repo::begin(&h.gateway).await.unwrap();
        txn.lookup_client(client_id).await.unwrap()
    })
}

#[test]
fn m02_10c_advertised_registration_persists_public_client() {
    run_db_fixture::<OAuthFixture, _>("M02-10c dynamic registration", |mut h| {
        lock_registration_fixture(&mut h);
        let address = serve(&h, 7200);
        let metadata = h.rt.block_on(http(
            address,
            "GET",
            "/.well-known/oauth-authorization-server",
            "",
        ));
        assert_eq!(metadata.status, 200);
        let metadata: Value = serde_json::from_str(&metadata.body).unwrap();
        let registration =
            url::Url::parse(metadata["registration_endpoint"].as_str().unwrap()).unwrap();
        assert_eq!(registration.origin().ascii_serialization(), ORIGIN);
        let mut input = registration_body(&[
            REDIRECT,
            "http://localhost:37123/cb",
            "http://127.0.0.1/cb",
            "http://[::1]/cb",
        ]);
        input
            .as_object_mut()
            .unwrap()
            .remove("token_endpoint_auth_method");
        let reply = register_client_http(&h, address, registration.path(), &input.to_string());
        assert_eq!(reply.status, 201, "{}", reply.body);
        assert_eq!(reply.headers["cache-control"], "no-store");
        let mut response: Value = serde_json::from_str(&reply.body).unwrap();
        let client = response
            .as_object_mut()
            .unwrap()
            .remove("client_id")
            .unwrap();
        let client = client.as_str().unwrap();
        h.registered_clients.push(client.to_owned());
        assert!(Uuid::parse_str(client).is_ok());
        let record = recorded_client(&h, client).expect("committed client");
        assert_eq!(record.kind, Some(ClientKind::Dcr));
        assert_eq!(
            serde_json::json!(record.redirect_uris),
            input["redirect_uris"]
        );
        assert_eq!(record.metadata, response);
        assert_eq!(response["client_name"], input["client_name"]);
        assert_eq!(response["token_endpoint_auth_method"], "none");
        assert_eq!(response["grant_types"], input["grant_types"]);
        assert_eq!(response["response_types"], serde_json::json!(["code"]));
        assert!(response.get("client_secret").is_none());
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let uri = "http://localhost:37124/cb";
        let session = session_cookie(&h);
        let page = browser_get(&h, address, &authorize_url(client, uri, "S256"), &session);
        assert_eq!(page.status, 200, "dynamic authorize: {}", page.body);
        let consent = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
        assert_eq!(consent.status, 303, "{}", consent.body);
        let callback = url::Url::parse(&consent.headers["location"]).unwrap();
        let code = callback
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1;
        let reply = post(
            &h,
            address,
            &code_form(
                &h,
                &code,
                &[("client_id", Some(client)), ("redirect_uri", Some(uri))],
            ),
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
    });
}

#[test]
fn m02_10c_disabled_surface_has_no_registration_or_advertisement() {
    run_db_fixture::<OAuthFixture, _>("M02-10c disabled auth surface", |h| {
        let address = serve_surface(&h, None);
        assert_eq!(
            h.rt.block_on(http(
                address,
                "GET",
                "/.well-known/oauth-authorization-server",
                ""
            ))
            .status,
            404
        );
        assert_eq!(
            register_client_http(
                &h,
                address,
                "/oauth/register",
                &registration_body(&[REDIRECT]).to_string()
            )
            .status,
            404
        );
    });
}

#[test]
fn m02_10c_rejects_invalid_registration_metadata_and_redirects() {
    run_db_fixture::<OAuthFixture, _>("M02-10c invalid registration", |mut h| {
        lock_registration_fixture(&mut h);
        let address = serve(&h, 7200);
        let valid = registration_body(&[REDIRECT]);
        let mut metadata = vec!["{".into(), r#"{"token_endpoint_auth_method":"none","token_endpoint_auth_method":"none","redirect_uris":["https://example.test/cb"]}"#.into()];
        for method in [
            serde_json::json!("client_secret_basic"),
            serde_json::json!("client_secret_post"),
            serde_json::json!("private_key_jwt"),
            serde_json::json!(""),
            Value::Null,
        ] {
            let mut body = valid.clone();
            body["token_endpoint_auth_method"] = method;
            metadata.push(body.to_string());
        }
        for (key, value) in [
            ("client_id", serde_json::json!(h.client_id)),
            ("client_secret", serde_json::json!("not-a-real-secret")),
            ("grant_types", serde_json::json!(["client_credentials"])),
            ("response_types", serde_json::json!(["token"])),
        ] {
            let mut body = valid.clone();
            body[key] = value;
            metadata.push(body.to_string());
        }
        let mut name = valid.clone();
        name["client_name"] = "control\0character".into();
        metadata.push(name.to_string());
        let mut too_large = valid.clone();
        too_large["ignored"] = "x".repeat(8192).into();
        metadata.push(too_large.to_string());
        let mut failures = Vec::new();
        for (error, bodies) in [
            ("invalid_client_metadata", metadata),
            (
                "invalid_redirect_uri",
                [
                    vec![],
                    vec![REDIRECT, REDIRECT],
                    vec![REDIRECT, "https://client.example.test/cb#fragment"],
                    vec!["javascript:ignored"],
                    vec!["com.example.app:/cb"],
                    vec!["http://client.example.test/cb"],
                    vec!["http://localhost.evil.test/cb"],
                    vec!["http://127.0.0.2/cb"],
                    vec!["http://[0:0:0:0:0:0:0:1]/cb"],
                    vec!["http://127.000.0.1/cb"],
                    vec!["https://client.example.test/cb?%73tate=old"],
                    vec!["https://username@client.example.test/cb"],
                    vec!["http://localhost:65536/cb"],
                    vec!["https://client.example.test:invalid/cb"],
                    vec!["https://client.example.test:0/cb"],
                ]
                .into_iter()
                .map(|uris| registration_body(&uris).to_string())
                .collect(),
            ),
        ] {
            for (index, body) in bodies.iter().enumerate() {
                let reply = register_client_http(&h, address, "/oauth/register", body);
                let value: Value = serde_json::from_str(&reply.body).unwrap();
                if let Some(id) = value["client_id"].as_str() {
                    h.registered_clients.push(id.to_owned());
                }
                if (reply.status, &value) != (400, &serde_json::json!({"error": error})) {
                    failures.push((error, index, reply.status, value));
                }
                assert_eq!(reply.headers["cache-control"], "no-store");
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    });
}

#[test]
fn m02_10c_operator_preregistration_is_atomic_and_authorizes() {
    run_db_fixture::<OAuthFixture, _>("M02-10c controlled registration", |mut h| {
        let id = format!("static-{}", h.client_id);
        h.registered_clients.push(id.clone());
        let mut registration = registration_body(&[REDIRECT]);
        registration["client_id"] = id.clone().into();
        let mut invalid = registration.clone();
        let invalid_id = format!("invalid-{id}");
        h.registered_clients.push(invalid_id.clone());
        invalid["client_id"] = invalid_id.into();
        invalid["token_endpoint_auth_method"] = "client_secret_basic".into();
        assert!(
            h.rt.block_on(provision_oauth_clients(
                &h.gateway,
                &serde_json::json!([registration, invalid]).to_string()
            ))
            .is_err()
        );
        assert!(recorded_client(&h, &id).is_none());
        let mut missing = registration.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("token_endpoint_auth_method");
        assert!(
            matches!(
                h.rt.block_on(provision_oauth_clients(
                    &h.gateway,
                    &serde_json::json!([missing]).to_string()
                )),
                Err(ErrorCode::InvalidInput)
            ),
            "operator provisioning requires an explicit public auth method"
        );
        assert!(recorded_client(&h, &id).is_none());

        h.admin.execute(
            "UPDATE control.oauth_client_registrations SET disabled_at = now() WHERE client_id = $1",
            &[&h.client_id],
        ).unwrap();
        let mut conflict = registration.clone();
        conflict["client_id"] = h.client_id.clone().into();
        let result = h.rt.block_on(provision_oauth_clients(
            &h.gateway,
            &serde_json::json!([registration, conflict]).to_string(),
        ));
        assert_eq!(result, Err(ErrorCode::Conflict));
        assert!(
            recorded_client(&h, &id).is_none(),
            "the first write rolled back"
        );

        h.rt.block_on(provision_oauth_clients(
            &h.gateway,
            &serde_json::json!([registration]).to_string(),
        ))
        .unwrap();
        let record = recorded_client(&h, &id);
        assert_eq!(
            record.as_ref().and_then(|record| record.kind),
            Some(ClientKind::Static),
            "committed static client"
        );
        let record = record.unwrap();
        assert_eq!(record.redirect_uris, [REDIRECT]);
        assert_eq!(record.metadata["token_endpoint_auth_method"], "none");
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        let page = browser_get(&h, address, &authorize_url(&id, REDIRECT, "S256"), &session);
        assert_eq!(page.status, 200, "{}", page.body);
    });
}

fn seed_loopback_client(h: &Handle) {
    h.rt.block_on(async {
        let mut txn = oauth_repo::begin(&h.gateway).await.unwrap();
        assert!(
            txn.register_client(
                &h.client_id,
                ClientKind::Static,
                &[
                    "http://localhost:31000/cb?mode=desktop",
                    "http://127.0.0.1/cb",
                    "http://[::1]:31000/cb",
                    REDIRECT
                ]
                .map(str::to_owned),
                &serde_json::json!({}),
                None,
            )
            .await
            .unwrap()
        );
        txn.commit().await.unwrap();
    });
}

#[test]
fn m02_10c_loopback_port_varies_but_code_binds_actual_uri() {
    run_db_fixture::<OAuthFixture, _>("M02-10c loopback issuance and exchange", |mut h| {
        seed_loopback_client(&h);
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let address = serve(&h, 7200);
        let session = session_cookie(&h);
        for (uri, exchange_uri, status) in [
            (
                "http://localhost:36493/cb?mode=desktop",
                "http://localhost:31000/cb?mode=desktop",
                400,
            ),
            (
                "http://localhost:36494/cb?mode=desktop",
                "http://localhost:36494/cb?mode=desktop",
                200,
            ),
            (
                "http://127.0.0.1:36494/cb",
                "http://127.0.0.1:36494/cb",
                200,
            ),
            ("http://[::1]:36494/cb", "http://[::1]:36494/cb", 200),
        ] {
            let page = browser_get(
                &h,
                address,
                &authorize_url(&h.client_id, uri, "S256"),
                &session,
            );
            assert_eq!(page.status, 200, "authorize {uri}: {}", page.body);
            let consent =
                browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
            assert_eq!(consent.status, 303, "consent {uri}: {}", consent.body);
            let target = &consent.headers["location"];
            assert!(target.starts_with(&format!(
                "{uri}{}",
                if uri.contains('?') { '&' } else { '?' }
            )));
            let callback = url::Url::parse(target).unwrap();
            let code = callback
                .query_pairs()
                .find(|(key, _)| key == "code")
                .unwrap()
                .1;
            let reply = post(
                &h,
                address,
                &code_form(
                    &h,
                    &code,
                    &[
                        ("redirect_uri", Some(exchange_uri)),
                        ("resource", Some(NATIVE_RESOURCE)),
                    ],
                ),
            );
            assert_eq!(
                reply.status, status,
                "{uri} to {exchange_uri}: {}",
                reply.body
            );
            if status == 400 {
                denied(&reply, OAuthReason::CODE_REDIRECT_MISMATCH);
            }
        }
    });
}

#[test]
fn m02_10c_refuses_unregistered_redirect_in_http_and_pg() {
    run_db_fixture::<OAuthFixture, _>("M02-10c callback matching bounds", |mut h| {
        seed_loopback_client(&h);
        let address = serve(&h, 7200);
        let mut accepted = Vec::new();
        for uri in [
            "https://client.example.test:444/cb",
            "http://127.0.0.2:36000/cb",
            "http://127.0.0.1:36000/cb?mode=desktop",
            "http://localhost:36000/cb",
            "http://localhost:36000/cb?mode=other",
            "http://[::1]:36000/other",
            "https://localhost:36000/cb?mode=desktop",
            "http://LOCALHOST:36000/cb?mode=desktop",
            "http://localhost:0/cb?mode=desktop",
        ] {
            let reply = browser_get(&h, address, &authorize_url(&h.client_id, uri, "S256"), "");
            if reply.status != 400 || reply.headers.contains_key("location") {
                accepted.push(("authorize", uri));
            }
            let result = h.rt.block_on(async {
                let mut txn = oauth_repo::begin(&h.gateway).await.unwrap();
                txn.issue_code(
                    &CodeIssue {
                        code_hash: &SecretHash::of_secret("negative loopback door probe"),
                        client_id: &h.client_id,
                        redirect_uri: uri,
                        pkce_challenge: CHALLENGE,
                        resource: NATIVE_RESOURCE,
                        user_id: UserId(h.user_id),
                        tenant_id: TenantId(h.tenant_id),
                        workspace_id: None,
                        scopes: &h.scopes,
                    },
                    Duration::from_secs(300),
                )
                .await
                .unwrap()
            });
            if result.is_some() {
                accepted.push(("issuing door", uri));
            }
        }
        assert!(accepted.is_empty(), "{accepted:?}");
        assert_eq!(grant_count(&mut h), 0);
    });
}

async fn registration_from(address: SocketAddr, forwarded: &str, body: &str) -> Reply {
    http_with(
        address,
        "POST",
        "/oauth/register",
        &[
            ("Content-Type", "application/json"),
            ("Forwarded", forwarded),
        ],
        body,
    )
    .await
}

fn limited_registration(h: &mut Handle, reply: &Reply) -> u16 {
    let value: Value = serde_json::from_str(&reply.body).expect("registration JSON");
    match reply.status {
        201 => {
            let id = value["client_id"].as_str().expect("issued client ID");
            h.registered_clients.push(id.to_owned());
            assert!(recorded_client(h, id).is_some(), "registration committed");
        }
        429 => assert_eq!(value["error"], ErrorCode::RateLimited.as_str()),
        _ => panic!(
            "unexpected registration status {}: {}",
            reply.status, reply.body
        ),
    }
    assert_eq!(reply.headers["cache-control"], "no-store");
    reply.status
}

#[test]
fn m02_10c_registration_ip_rate_is_separate() {
    run_db_fixture::<OAuthFixture, _>("M02-10c DCR per-source rate", |mut h| {
        lock_registration_fixture(&mut h);
        let mut limits = config(7200);
        limits.registration = test_registration_policy(1, 1, 10_000);
        let address = serve_surface(&h, Some(limits));
        let body = registration_body(&[REDIRECT]).to_string();
        let (one, two, separate_ip) = h.rt.block_on(async {
            tokio::join!(
                registration_from(address, "192.0.2.1", &body),
                registration_from(address, "192.0.2.1", &body),
                registration_from(address, "192.0.2.2", &body),
            )
        });
        let mut shared = [
            limited_registration(&mut h, &one),
            limited_registration(&mut h, &two),
        ];
        shared.sort_unstable();
        let independent = limited_registration(&mut h, &separate_ip);
        assert_eq!(shared, [201, 429], "same source must share a budget");
        assert_eq!(independent, 201, "another source keeps its own budget");

        let invalid = h.rt.block_on(registration_from(address, "192.0.2.1", "{"));
        assert_eq!(
            limited_registration(&mut h, &invalid),
            429,
            "IP admission precedes metadata parsing"
        );
    });
}

fn unused_dcr_count(h: &mut Handle) -> i64 {
    h.admin.query_one(
            "SELECT count(*) FROM control.oauth_client_registrations r WHERE r.kind='DCR' AND NOT EXISTS (SELECT FROM control.oauth_grants g WHERE g.client_id=r.client_id)",
            &[],
        ).unwrap().get(0)
}

#[test]
fn m02_10c_registration_full_quota_refuses_without_inserting() {
    run_db_fixture::<OAuthFixture, _>("M02-10c full DCR quota", |mut h| {
        lock_registration_fixture(&mut h);
        let full = unused_dcr_count(&mut h) + 1;
        let mut limits = config(7200);
        limits.registration = test_registration_policy(10_000, 10_000, full);
        let address = serve_surface(&h, Some(limits));
        let valid = registration_body(&[REDIRECT]);
        let body = valid.to_string();
        assert_eq!(register_from_ip(&mut h, address, "192.0.2.3", &body), 201);
        assert_eq!(unused_dcr_count(&mut h), full);

        let mut invalid = valid;
        invalid["response_types"] = serde_json::json!(["token"]);
        let invalid = h.rt.block_on(registration_from(
            address,
            "192.0.2.4",
            &invalid.to_string(),
        ));
        assert_eq!(
            invalid.status, 400,
            "metadata validation precedes durable quota"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&invalid.body).unwrap(),
            serde_json::json!({"error": "invalid_client_metadata"})
        );
        assert_eq!(unused_dcr_count(&mut h), full);

        let denied =
            h.rt.block_on(registration_from(address, "192.0.2.5", &body));
        assert_eq!(
            limited_registration(&mut h, &denied),
            429,
            "durable quota refuses valid registration from a fresh source"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&denied.body).unwrap(),
            serde_json::json!({"error": ErrorCode::RateLimited.as_str()})
        );
        assert_eq!(unused_dcr_count(&mut h), full);
        eprintln!("OAUTH_RESULT dcr_full accepted=201 invalid=400 quota=429 inserted=1");
    });
}

#[test]
fn m02_10c_registration_unused_quota_is_atomic_across_ips() {
    run_db_fixture::<OAuthFixture, _>("M02-10c DCR durable quota", |mut h| {
        lock_registration_fixture(&mut h);
        let existing = unused_dcr_count(&mut h);
        let mut limits = config(7200);
        limits.registration = test_registration_policy(10_000, 10_000, existing + 1);
        let address = serve_surface(&h, Some(limits));
        let body = registration_body(&[REDIRECT]).to_string();
        let mut barrier = h.admin.transaction().unwrap();
        barrier
            .batch_execute(
                "SELECT pg_advisory_xact_lock(hashtextextended('oauth_dcr_register', 0))",
            )
            .unwrap();
        let requests = h.rt.spawn(async move {
            tokio::join!(
                registration_from(address, "192.0.2.3", &body),
                registration_from(address, "192.0.2.4", &body),
            )
        });
        wait_for_oauth_blockers(&mut barrier, &requests, "advisory", 2);
        barrier.commit().unwrap();
        let (one, two) = h.rt.block_on(requests).unwrap();
        let mut result = [
            limited_registration(&mut h, &one),
            limited_registration(&mut h, &two),
        ];
        result.sort_unstable();
        assert_eq!(
            result,
            [201, 429],
            "one global slot for the two distinct sources"
        );

        assert_eq!(
            unused_dcr_count(&mut h),
            existing + 1,
            "only the admitted registration committed"
        );
        eprintln!("OAUTH_RESULT dcr_race statuses={result:?} inserted=1");

        let client = h.registered_clients[0].clone();
        let tenant = h.tenant_id;
        add_active_membership(&mut h, tenant);
        add_entitlement(&mut h, tenant);
        let session = session_cookie(&h);
        let page = browser_get(
            &h,
            address,
            &authorize_url(&client, REDIRECT, "S256"),
            &session,
        );
        assert_eq!(page.status, 200, "{}", page.body);
        let consent = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
        let code = callback(&consent);
        let exchange = post(
            &h,
            address,
            &code_form(
                &h,
                &code["code"],
                &[
                    ("client_id", Some(&client)),
                    ("resource", Some(NATIVE_RESOURCE)),
                ],
            ),
        );
        assert_eq!(exchange.status, 200, "{}", exchange.body);
        let body = registration_body(&[REDIRECT]).to_string();
        let freed =
            h.rt.block_on(registration_from(address, "192.0.2.5", &body));
        assert_eq!(
            limited_registration(&mut h, &freed),
            201,
            "first grant frees the unused slot"
        );
    });
}

fn register_from_ip(h: &mut Handle, address: SocketAddr, ip: &str, body: &str) -> u16 {
    let reply = h.rt.block_on(registration_from(address, ip, body));
    limited_registration(h, &reply)
}

#[test]
fn m02_10c_registration_ignores_expired_unused() {
    run_db_fixture::<OAuthFixture, _>("M02-10c expired unused capacity", |mut h| {
        lock_registration_fixture(&mut h);
        let mut cfg = config(7200);
        cfg.registration = test_policy_with_budget(10_000, 10_000, 1, 1);
        let address = serve_surface(&h, Some(cfg));
        let body = registration_body(&[REDIRECT]).to_string();
        assert_eq!(register_from_ip(&mut h, address, "192.0.2.1", &body), 201);
        let expired = h.registered_clients[0].clone();
        h.admin.execute(
            "UPDATE control.oauth_client_registrations SET created_at = now() - interval '2 hours' WHERE client_id = $1",
            &[&expired],
        ).unwrap();
        assert_eq!(
            register_from_ip(&mut h, address, "192.0.2.1", &body),
            201,
            "expired unused client releases capacity"
        );
        assert!(
            recorded_client(&h, &expired).is_some(),
            "expiry preserves registry history"
        );
    });
}

#[test]
fn m02_10c_registration_ignores_disabled_unused() {
    run_db_fixture::<OAuthFixture, _>("M02-10c disabled unused capacity", |mut h| {
        lock_registration_fixture(&mut h);
        let mut cfg = config(7200);
        cfg.registration = test_policy_with_budget(10_000, 10_000, 1, 1);
        let address = serve_surface(&h, Some(cfg));
        let body = registration_body(&[REDIRECT]).to_string();
        assert_eq!(register_from_ip(&mut h, address, "192.0.2.1", &body), 201);
        let disabled = h.registered_clients[0].clone();
        h.admin.execute(
            "UPDATE control.oauth_client_registrations SET disabled_at = now() WHERE client_id = $1",
            &[&disabled],
        ).unwrap();
        assert_eq!(
            register_from_ip(&mut h, address, "192.0.2.1", &body),
            201,
            "disabled unused client releases capacity"
        );
    });
}

#[test]
fn m02_10c_registration_has_durable_source_cap() {
    run_db_fixture::<OAuthFixture, _>("M02-10c durable source quota", |mut h| {
        lock_registration_fixture(&mut h);
        let mut cfg = config(7200);
        cfg.registration = test_policy_with_budget(10_000, 10_000, 10_000, 1);
        let address = serve_surface(&h, Some(cfg));
        let body = registration_body(&[REDIRECT]).to_string();
        assert_eq!(register_from_ip(&mut h, address, "192.0.2.1", &body), 201);

        let mut replacement = config(7200);
        replacement.keys = Arc::new(TokenKeys::new(vec![8; 32], Some(vec![7; 32])).unwrap());
        replacement.registration = test_policy_with_budget(10_000, 10_000, 10_000, 1);
        let new_address = serve_surface(&h, Some(replacement));
        assert_eq!(
            register_from_ip(&mut h, new_address, "192.0.2.1", &body),
            429,
            "source quota survives a new router and normal key rollover"
        );
        assert_eq!(
            register_from_ip(&mut h, new_address, "192.0.2.2", &body),
            201,
            "another source has its own quota"
        );
    });
}

#[test]
fn m02_10c_registration_refills_per_minute() {
    run_db_fixture::<OAuthFixture, _>("M02-10c sub-second token rate", |mut h| {
        lock_registration_fixture(&mut h);
        let mut cfg = config(7200);
        cfg.registration = test_policy_with_budget(1, 1, 10_000, 10_000);
        let address = serve_surface(&h, Some(cfg));
        let body = registration_body(&[REDIRECT]).to_string();
        assert_eq!(register_from_ip(&mut h, address, "192.0.2.1", &body), 201);
        let early = h.rt.block_on(async {
            // Cross the old one-second boundary while remaining inside the new minute.
            tokio::time::sleep(Duration::from_secs(2)).await;
            registration_from(address, "192.0.2.1", &body).await
        });
        assert_eq!(
            limited_registration(&mut h, &early),
            429,
            "one second must not refill the minute bucket"
        );
    });
}

struct CimdFixture(String);

#[async_trait::async_trait]
impl humaux_application::cimd::CimdFetch for CimdFixture {
    async fn fetch(
        &self,
        _: &str,
    ) -> Result<humaux_application::cimd::FetchedDocument, humaux_application::cimd::CimdError>
    {
        Ok(humaux_application::cimd::FetchedDocument {
            body: serde_json::to_vec(&serde_json::json!({
                "client_id": self.0, "client_name": "<Desktop>",
                "redirect_uris": ["http://127.0.0.1:18001/cb"],
                "token_endpoint_auth_method": "private_key_jwt",
                "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            }))
            .unwrap(),
            cache_control: vec!["max-age=30".into()],
            age: None,
        })
    }
}

const CIMD_REDIRECT: &str = "http://127.0.0.1:31001/cb";

fn serve_cimd_fixture(h: &mut Handle, legacy: bool) -> (SocketAddr, String) {
    let tenant = h.tenant_id;
    add_active_membership(h, tenant);
    add_entitlement(h, tenant);
    let id = format!("https://client.example.test/{}/metadata", h.client_id);
    h.registered_clients.push(id.clone());
    let mut enabled = config(7200);
    if legacy {
        enabled.resources.push(LEGACY_RESOURCE.to_owned());
    }
    enabled.cimd = Some(humaux_application::cimd::CimdResolver::new(
        ORIGIN.into(),
        Arc::new(CimdFixture(id.clone())),
        Duration::from_secs(60),
        std::num::NonZeroUsize::MIN,
        oauth_http::public_client_callback,
    ));
    (serve_surface(h, Some(enabled)), id)
}

const S_M3_SECRETS: &str = "HUMAUX_TEST_S_M3_SECRETS";
const S_M3_LEAK: &str = "HUMAUX_TEST_S_M3_LEAK";
const OAUTH_LOG_CANARY: &str = "synthetic-oauth-log-scan-canary";

#[test]
fn hook_s_m3_native_cimd() {
    hook_s_m3_profile("hook_s_m3_native_cimd", NATIVE_RESOURCE, true);
}

#[test]
fn hook_s_m3_native_dcr() {
    hook_s_m3_profile("hook_s_m3_native_dcr", NATIVE_RESOURCE, false);
}

#[test]
fn hook_s_m3_legacy_cimd() {
    hook_s_m3_profile("hook_s_m3_legacy_cimd", LEGACY_RESOURCE, true);
}

#[test]
fn hook_s_m3_legacy_dcr() {
    hook_s_m3_profile("hook_s_m3_legacy_dcr", LEGACY_RESOURCE, false);
}

#[test]
fn hook_s_m3_log_scan_detects_a_logged_secret() {
    for leak in ["code", "wrong_verifier"] {
        let found = scan_oauth_child("hook_s_m3_native_cimd", Some(leak), 12);
        assert!(found == [leak], "positive control did not detect {leak}");
    }
}

fn hook_s_m3_profile(test: &str, resource: &str, cimd: bool) {
    match std::env::var_os(S_M3_SECRETS) {
        Some(path) => hook_s_m3_flow(resource, cimd, std::path::Path::new(&path)),
        None => assert!(
            scan_oauth_child(test, None, 12).is_empty(),
            "{test} logged a fixture secret"
        ),
    }
}

#[test]
fn hook_s_m4_token_lifecycle_and_log_scan() {
    let Some(path) = std::env::var_os(S_M3_SECRETS) else {
        let test = "hook_s_m4_token_lifecycle_and_log_scan";
        assert!(
            scan_oauth_child(test, None, 4).is_empty(),
            "logged a fixture token"
        );
        for name in [
            "initial_access",
            "initial_refresh",
            "rotated_access",
            "rotated_refresh",
        ] {
            assert!(
                scan_oauth_child(test, Some(name), 4) == [name],
                "positive control did not detect {name}"
            );
        }
        return;
    };

    let secrets = std::path::Path::new(&path);
    run_db_fixture::<OAuthFixture, _>("S-M4 token scope, audience, expiry and logs", |mut h| {
        let (guard, first) = bearer_fixture(&mut h);
        record_oauth_secret(secrets, "initial_access", raw_access(&first));
        record_oauth_secret(
            secrets,
            "initial_refresh",
            first["refresh_token"].as_str().unwrap(),
        );
        let mut configured = config(7200);
        configured.access_ttl = Duration::from_secs(601);
        configured.refresh_ttl = Duration::from_secs(731);
        let address = serve_surface(&h, Some(configured));
        let second = success(&refresh(&h, address, &first, &h.client_id), 601);
        record_oauth_secret(secrets, "rotated_access", raw_access(&second));
        let refresh_secret = second["refresh_token"].as_str().unwrap();
        record_oauth_secret(secrets, "rotated_refresh", refresh_secret);

        let initial = decode(&first);
        let rotated = decode(&second);
        assert_eq!(rotated.grant_id, initial.grant_id);
        assert_eq!(rotated.client_id, initial.client_id);
        assert_eq!(rotated.resource, initial.resource);
        assert_eq!(rotated.scopes, initial.scopes);
        assert_eq!(second["expires_in"], 601);
        assert_ne!(raw_access(&first), raw_access(&second));
        assert_ne!(first["refresh_token"], second["refresh_token"]);
        assert!(bearer(&h, &guard, raw_access(&second), Some(NATIVE_RESOURCE)).is_ok());
        assert_eq!(
            bearer(&h, &guard, raw_access(&second), Some(LEGACY_RESOURCE)).err(),
            Some(ErrorCode::Unauthorized)
        );

        let digest = SecretHash::of_secret(refresh_secret);
        let seconds: i32 = h.admin.query_one(
            "SELECT extract(epoch FROM expires_at - issued_at)::int FROM control.oauth_refresh_tokens WHERE token_hash=$1",
            &[&digest.as_bytes().as_slice()],
        ).unwrap().get(0);
        assert_eq!(seconds, 731, "rotation uses the configured refresh TTL");
        assert_eq!(h.admin.execute(
            "UPDATE control.oauth_refresh_tokens SET issued_at=now()-interval '2 seconds', expires_at=now()-interval '1 second' WHERE token_hash=$1",
            &[&digest.as_bytes().as_slice()],
        ).unwrap(), 1);
        denied(
            &refresh(&h, address, &second, &h.client_id),
            OAuthReason::REFRESH_REJECTED,
        );
        assert!(bearer(&h, &guard, raw_access(&second), Some(NATIVE_RESOURCE)).is_ok());

        denied(
            &refresh(&h, address, &first, &h.client_id),
            OAuthReason::REFRESH_REUSED,
        );
        revoked(&mut h, initial.grant_id, "REFRESH_REUSE");
        for token in [&first, &second] {
            assert_eq!(
                bearer(&h, &guard, raw_access(token), Some(NATIVE_RESOURCE)).err(),
                Some(ErrorCode::Unauthorized)
            );
        }
    });
}

fn scan_oauth_child(test: &str, leak: Option<&str>, expected_secrets: usize) -> Vec<String> {
    use std::fmt::Write as _;

    let secrets = std::env::temp_dir().join(format!("hook-s-m3-{}.tsv", Uuid::new_v4()));
    // dep: subprocess(oauth_flow) — the child's stdout/stderr is everything its in-process gateway wrote.
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args([test, "--exact", "--nocapture"])
        .env(S_M3_SECRETS, &secrets)
        .env_remove(S_M3_LEAK);
    if let Some(name) = leak {
        command.env(S_M3_LEAK, name);
    }
    let output = command.output().expect("run profile child");
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let recorded = std::fs::read_to_string(&secrets);
    let removed = std::fs::remove_file(&secrets);
    assert!(
        output.status.success() && logs.contains("test result: ok. 1 passed"),
        "{test} child failed ({})",
        output.status
    );
    let mut recorded = recorded.expect("child secrets");
    removed.expect("remove child secrets");
    assert_eq!(
        recorded.lines().count(),
        expected_secrets,
        "every expected secret is recorded"
    );
    if let Some(name) = leak {
        writeln!(&mut recorded, "{name}\t{OAUTH_LOG_CANARY}").expect("expected synthetic leak");
    }
    leaked(&logs, &recorded)
}

fn record_oauth_secret(path: &std::path::Path, name: &str, value: &str) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open child secrets");
    writeln!(file, "{name}\t{value}").expect("record child secret");
    if std::env::var(S_M3_LEAK).as_deref() == Ok(name) {
        eprintln!("{OAUTH_LOG_CANARY}");
    }
}

fn hook_s_m3_flow(resource: &str, cimd: bool, secrets: &std::path::Path) {
    run_db_fixture::<OAuthFixture, _>("S-M3 discovery through PG token issuance", |mut h| {
        record_oauth_secret(secrets, "verifier", VERIFIER);
        let legacy = resource == LEGACY_RESOURCE;
        let prm = hook_s_m3_discover(&h, resource, legacy);
        let (address, metadata, client, redirect, kind) =
            hook_s_m3_register(&mut h, &prm, legacy, cimd);
        let session = session_cookie(&h);
        let other_redirect = format!("{redirect}?extra=1");
        let wrong_verifier = "a".repeat(43);
        let other_resource = if legacy {
            NATIVE_RESOURCE
        } else {
            LEGACY_RESOURCE
        };
        for (name, value) in [
            ("wrong_redirect", other_redirect.as_str()),
            ("wrong_verifier", wrong_verifier.as_str()),
            ("wrong_client", h.client_id.as_str()),
            ("wrong_resource", other_resource),
        ] {
            record_oauth_secret(secrets, name, value);
        }
        hook_s_m3_authorize_refusals(&h, address, &session, &client, redirect, resource);
        let page = browser_get(
            &h,
            address,
            &authorize_url_for(&client, redirect, "S256", resource),
            &session,
        );
        assert_eq!(page.status, 200, "S256 consent");
        let allow = consent_body(&page, "allow");
        let code = || {
            let reply = browser_consent(&h, address, &session, ORIGIN, &allow);
            assert_eq!(reply.headers["cache-control"], "no-store");
            let mut params = callback_at(&reply, redirect);
            assert_eq!(params["iss"], metadata["issuer"]);
            assert_eq!(params["state"], "state + & 東京");
            let code = params.remove("code").expect("callback code");
            record_oauth_secret(secrets, "code", &code);
            code
        };
        let exchange = |code: &str, overrides: &[(&str, Option<&str>)]| {
            let mut terms = vec![
                ("client_id", Some(client.as_str())),
                ("redirect_uri", Some(redirect)),
                ("resource", Some(resource)),
            ];
            terms.extend_from_slice(overrides);
            post(&h, address, &code_form(&h, code, &terms))
        };
        denied(
            &exchange(&code(), &[("redirect_uri", Some(&other_redirect))]),
            OAuthReason::CODE_REDIRECT_MISMATCH,
        );
        let spent = code();
        denied(
            &exchange(&spent, &[("code_verifier", Some(&wrong_verifier))]),
            OAuthReason::VERIFIER_MISMATCH,
        );
        denied(&exchange(&spent, &[]), OAuthReason::CODE_INVALID);
        denied(
            &exchange(&code(), &[("client_id", Some(&h.client_id))]),
            OAuthReason::CODE_CLIENT_MISMATCH,
        );
        denied(
            &exchange(&code(), &[("resource", Some(other_resource))]),
            OAuthReason::CODE_RESOURCE_MISMATCH,
        );

        let fresh = code();
        denied(
            &exchange(&fresh, &[("code_verifier", None)]),
            OAuthReason::VERIFIER_MISSING,
        );
        let tokens = exchange(&fresh, &[]);
        assert_eq!(tokens.status, 200, "token exchange after S256");
        assert_eq!(tokens.headers["cache-control"], "no-store");
        let value: Value = serde_json::from_str(&tokens.body).unwrap();
        record_oauth_secret(secrets, "access", raw_access(&value));
        record_oauth_secret(secrets, "refresh", value["refresh_token"].as_str().unwrap());
        hook_s_m3_assert_grant(&h, &tokens, &client, resource, kind);
        denied(&exchange(&fresh, &[]), OAuthReason::CODE_INVALID);
        assert_eq!(
            grant_count(&mut h),
            1,
            "only the valid exchange created a grant"
        );
    });
}

fn hook_s_m3_discover(h: &Handle, resource: &str, legacy: bool) -> Value {
    let pool = bearer_pool(h);
    let rs = serve_router(h, mcp_router(bearer_guard(Arc::clone(&pool)), pool, legacy));
    let route = resource.strip_prefix(ORIGIN).unwrap();
    let prm = browser_get(
        h,
        rs,
        &format!("/.well-known/oauth-protected-resource{route}"),
        "",
    );
    assert_eq!(prm.status, 200, "protected resource discovery");
    let prm: Value = serde_json::from_str(&prm.body).unwrap();
    assert_eq!(prm["resource"], resource);
    assert_eq!(prm["authorization_servers"], serde_json::json!([ORIGIN]));
    prm
}

fn hook_s_m3_register(
    h: &mut Handle,
    prm: &Value,
    legacy: bool,
    cimd: bool,
) -> (SocketAddr, Value, String, &'static str, ClientKind) {
    let (address, cimd_id) = if cimd {
        let (address, id) = serve_cimd_fixture(h, legacy);
        (address, Some(id))
    } else {
        lock_registration_fixture(h);
        let tenant = h.tenant_id;
        add_active_membership(h, tenant);
        add_entitlement(h, tenant);
        let address = if legacy {
            serve_with_legacy(h)
        } else {
            serve(h, 7200)
        };
        (address, None)
    };
    let as_metadata = browser_get(h, address, "/.well-known/oauth-authorization-server", "");
    assert_eq!(as_metadata.status, 200, "authorization server discovery");
    let metadata: Value = serde_json::from_str(&as_metadata.body).unwrap();
    assert_eq!(metadata["issuer"], prm["authorization_servers"][0]);
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        metadata["authorization_response_iss_parameter_supported"],
        true
    );
    assert_eq!(
        metadata["authorization_endpoint"],
        format!("{ORIGIN}/oauth/authorize")
    );
    assert_eq!(metadata["token_endpoint"], format!("{ORIGIN}/oauth/token"));
    let registration =
        url::Url::parse(metadata["registration_endpoint"].as_str().unwrap()).unwrap();
    assert_eq!(registration.origin().ascii_serialization(), ORIGIN);
    let (client, redirect, kind) = if let Some(id) = cimd_id {
        assert_eq!(metadata["client_id_metadata_document_supported"], true);
        assert!(
            recorded_client(h, &id).is_none(),
            "CIMD starts without registration POST"
        );
        (id, CIMD_REDIRECT, ClientKind::Cimd)
    } else {
        assert!(
            metadata
                .get("client_id_metadata_document_supported")
                .is_none()
        );
        let reply = register_client_http(
            h,
            address,
            registration.path(),
            &registration_body(&[REDIRECT]).to_string(),
        );
        assert_eq!(reply.status, 201, "DCR compatibility registration");
        let value: Value = serde_json::from_str(&reply.body).unwrap();
        assert!(value.get("client_secret").is_none());
        let id = value["client_id"].as_str().unwrap().to_owned();
        h.registered_clients.push(id.clone());
        (id, REDIRECT, ClientKind::Dcr)
    };
    (address, metadata, client, redirect, kind)
}

fn hook_s_m3_authorize_refusals(
    h: &Handle,
    address: SocketAddr,
    session: &str,
    client: &str,
    redirect: &str,
    resource: &str,
) {
    let other_redirect = format!("{redirect}?extra=1");
    let bad_redirect = authorize_url_for(client, &other_redirect, "S256", resource);
    let refusal = browser_get(h, address, &bad_redirect, session);
    denied(&refusal, OAuthReason::REDIRECT_URI_MISMATCH);
    assert!(
        !refusal.headers.contains_key("location"),
        "unregistered redirect gets no callback"
    );
    let plain = authorize_url_for(client, redirect, "plain", resource);
    let params = callback_at(&browser_get(h, address, &plain, session), redirect);
    assert_eq!(
        params.get("error").map(String::as_str),
        Some("invalid_request"),
        "plain"
    );
    assert!(!params.contains_key("code"), "plain must not get a code");
}

fn hook_s_m3_assert_grant(
    h: &Handle,
    tokens: &Reply,
    client: &str,
    resource: &str,
    kind: ClientKind,
) {
    let value: Value = serde_json::from_str(&tokens.body).unwrap();
    let claims = decode(&value);
    assert_eq!(claims.resource, resource);
    assert_eq!(claims.client_id, client);
    assert_eq!(claims.scopes, ["context:read"]);
    assert_eq!(value["scope"], "context:read");
    let grant = lookup(h, claims.grant_id);
    assert_eq!(grant.tenant_id, TenantId(h.tenant_id));
    assert_eq!(grant.resource, resource);
    assert_eq!(grant.scopes, claims.scopes);
    assert_eq!(recorded_client(h, client).unwrap().kind, Some(kind));
}

#[test]
fn m02_11_cimd_resolves_and_commits_with_consent() {
    run_db_fixture::<OAuthFixture, _>("M02-11 authorize and token exchange", |mut h| {
        let (address, id) = serve_cimd_fixture(&mut h, false);
        assert_eq!(
            browser_get(&h, address, "/.well-known/oauth-authorization-server", "").body,
            oauth_http::metadata_document(ORIGIN, true),
        );
        let session = session_cookie(&h);
        for (client, redirect) in [
            (format!("{id}?unmatched=true"), CIMD_REDIRECT),
            (id.clone(), "http://127.0.0.1:31001/other"),
        ] {
            let denied = browser_get(
                &h,
                address,
                &authorize_url(&client, redirect, "S256"),
                &session,
            );
            assert_eq!(denied.status, 400, "{}", denied.body);
            assert!(!denied.headers.contains_key("location"));
        }
        let path = authorize_url(&id, CIMD_REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(page.status, 200, "{}", page.body);
        assert!(
            page.body
                .contains("Client name: &lt;Desktop&gt;. Redirect host: 127.0.0.1.")
        );
        assert!(recorded_client(&h, &id).is_none());
        let denied = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "deny"));
        assert_eq!(denied.status, 303, "{}", denied.body);
        assert!(recorded_client(&h, &id).is_none());
        let allowed = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
        assert_eq!(allowed.status, 303, "{}", allowed.body);
        let target = &allowed.headers["location"];
        assert!(target.starts_with(&format!("{CIMD_REDIRECT}?")), "{target}");
        let url = url::Url::parse(target).unwrap();
        let params: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(params["iss"], ORIGIN);
        let client = recorded_client(&h, &id).unwrap();
        assert_eq!(client.kind, Some(oauth_repo::ClientKind::Cimd));
        assert_eq!(client.metadata["issuer"], ORIGIN);
        let tokens = post(
            &h,
            address,
            &code_form(
                &h,
                &params["code"],
                &[
                    ("client_id", Some(&id)),
                    ("redirect_uri", Some(CIMD_REDIRECT)),
                ],
            ),
        );
        assert_eq!(tokens.status, 200, "{}", tokens.body);
        let repeat_page = browser_get(&h, address, &path, &session);
        assert_eq!(
            repeat_page.status, 200,
            "existing active CIMD still resolves"
        );
        let repeat = browser_consent(
            &h,
            address,
            &session,
            ORIGIN,
            &consent_body(&repeat_page, "allow"),
        );
        assert_eq!(
            repeat.status, 303,
            "existing active CIMD can issue a new code"
        );
        let repeat = url::Url::parse(&repeat.headers["location"]).unwrap();
        let repeated_code = repeat
            .query_pairs()
            .find(|(name, _)| name == "code")
            .unwrap()
            .1;
        assert_ne!(repeated_code, params["code"]);
        assert_eq!(
            recorded_client(&h, &id).unwrap().kind,
            Some(ClientKind::Cimd)
        );
        let disabled = serve(&h, 7200);
        let denied = browser_get(&h, disabled, &path, &session);
        assert_eq!(
            denied.status, 400,
            "persisted registration must require enabled CIMD"
        );
        assert!(!denied.headers.contains_key("location"));
    });
}

#[test]
#[ignore = "lane(a:disposable) installs a code-refusal trigger on its own migrated database"]
fn m02_11_cimd_registration_rolls_back_when_code_is_refused() {
    run_db_fixture::<IsolatedOAuthFixture, _>("CIMD rollback on code refusal", |mut h| {
        let (address, id) = serve_cimd_fixture(&mut h, false);
        let session = session_cookie(&h);
        let path = authorize_url(&id, CIMD_REDIRECT, "S256");
        let page = browser_get(&h, address, &path, &session);
        assert_eq!(
            page.status, 200,
            "the CIMD document reaches the consent screen"
        );
        assert!(recorded_client(&h, &id).is_none());
        // Returning NULL from BEFORE INSERT makes the real code door return !issued
        // after it has validated the just-inserted CIMD registration.
        h.admin.batch_execute(
            "CREATE SEQUENCE public.cimd_fixture_code_attempt;
             ALTER SEQUENCE public.cimd_fixture_code_attempt OWNER TO role_migration_owner;
             CREATE FUNCTION public.cimd_refuse_fixture_code() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN PERFORM nextval('public.cimd_fixture_code_attempt'); RETURN NULL; END; $$;
             CREATE TRIGGER cimd_refuse_fixture_code BEFORE INSERT ON control.oauth_authorization_codes
             FOR EACH ROW EXECUTE FUNCTION public.cimd_refuse_fixture_code()",
        ).expect("install refusal in disposable database");
        let refused = browser_consent(&h, address, &session, ORIGIN, &consent_body(&page, "allow"));
        assert_eq!(refused.status, 403, "the code persistence door refused");
        assert!(!refused.headers.contains_key("location"));
        let attempted: bool = h
            .admin
            .query_one(
                "SELECT is_called FROM public.cimd_fixture_code_attempt",
                &[],
            )
            .expect("nontransactional code-door witness")
            .get(0);
        assert!(
            attempted,
            "the real code insertion reached the refusal trigger"
        );
        assert!(
            recorded_client(&h, &id).is_none(),
            "a !issued consent must roll back the new CIMD row"
        );
    });
}

/// Exercise the documented Claude CIMD fallback in the regular workspace suite.
mod claude_fixture {
    use std::{num::NonZeroUsize, sync::Arc, time::Duration};

    use humaux_application::{
        cimd::{CimdError, CimdFetch, CimdResolver, FetchedDocument},
        oauth::{AuthorizeRequest, ClientView, OAuthPolicy, OAuthReason, authorize_request},
    };
    use humaux_gateway::oauth_http::public_client_callback;

    const DOCUMENT: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/clients/claude_cimd.json"
    ));

    struct Fixture;

    #[async_trait::async_trait]
    impl CimdFetch for Fixture {
        async fn fetch(&self, _: &str) -> Result<FetchedDocument, CimdError> {
            Ok(FetchedDocument {
                body: DOCUMENT.as_bytes().to_vec(),
                cache_control: vec!["max-age=30".into()],
                age: None,
            })
        }
    }

    #[tokio::test]
    async fn claude_public_cimd_uses_its_exact_callback() {
        let metadata: serde_json::Value = serde_json::from_str(DOCUMENT).unwrap();
        let client_id = metadata["client_id"].as_str().unwrap();
        let callback = metadata["redirect_uris"][0].as_str().unwrap();
        let resolver = CimdResolver::new(
            "https://as.example.test".into(),
            Arc::new(Fixture),
            Duration::from_secs(60),
            NonZeroUsize::MIN,
            public_client_callback,
        );
        let client = resolver.resolve(client_id).await.unwrap();
        assert_eq!(client.client_id(), client_id);
        assert_eq!(client.redirect_uris(), [callback]);

        let resource = "https://as.example.test/mcp";
        let policy = OAuthPolicy {
            code_ttl: Duration::ZERO,
            access_ttl: Duration::ZERO,
            refresh_ttl: Duration::ZERO,
            grant_max_ttl: Duration::ZERO,
            allowed_resources: &[resource.into()],
            supported_scopes: &["memory:write".into()],
        };
        let view = ClientView {
            redirect_uris: client.redirect_uris(),
            kind_recognized: true,
            disabled: false,
        };
        let request = AuthorizeRequest {
            response_type: Some("code"),
            client_id,
            redirect_uri: Some(callback),
            code_challenge: Some("abcdefghijklmnopqrstuvwxyzABCDEFG0123456789"),
            code_challenge_method: Some("S256"),
            resource: Some(resource),
            scope: Some("memory:write"),
            state: None,
        };
        assert_eq!(
            authorize_request(&request, Some(&view), &policy)
                .unwrap()
                .redirect_uri,
            callback
        );
        let wrong_callback = format!("{callback}/ci-mismatch");
        let invalid = authorize_request(
            &AuthorizeRequest {
                redirect_uri: Some(&wrong_callback),
                ..request
            },
            Some(&view),
            &policy,
        )
        .unwrap_err();
        assert_eq!(invalid.refusal.reason, OAuthReason::REDIRECT_URI_MISMATCH);
        assert_eq!(invalid.redirect_to, None);
    }
}

const BINDING_ROUTE: &str = "/console/task-customer-binding";
const BINDING_SUBMIT: &str = "/console/task-customer-binding/confirm";
const BINDING_DOOR: &str = "SELECT coord.customer_binding_confirmation($1,$2,$3,$4,$5,$6,$7,$8,$9)";

struct BindingWorld {
    address: SocketAddr,
    cookie: String,
    tenant: Uuid,
    customer: Uuid,
    domain: Uuid,
    tasks: [Uuid; 3],
}

fn binding_customer(h: &mut Handle) -> Uuid {
    binding_customer_in(h, h.tenant_id)
}

fn binding_customer_in(h: &mut Handle, tenant: Uuid) -> Uuid {
    h.admin
        .query_one(
            "WITH registered AS (
           INSERT INTO private.subjects (tenant_id, kind, display_name)
           VALUES ($1,'ORGANISATION','customer fixture') RETURNING subject_id
         ) INSERT INTO private.subject_roles (tenant_id,subject_id,role)
           SELECT $1,subject_id,'CUSTOMER' FROM registered RETURNING subject_id",
            &[&tenant],
        )
        .unwrap()
        .get(0)
}

fn register_binding_alias(h: &mut Handle, root: Uuid) -> Uuid {
    let alias = binding_customer(h);
    h.admin
        .execute(
            "UPDATE private.subjects SET merged_into=$3 WHERE tenant_id=$1 AND subject_id=$2",
            &[&h.tenant_id, &alias, &root],
        )
        .unwrap();
    alias
}

fn binding_world(h: &mut Handle) -> BindingWorld {
    binding_world_in(h, h.tenant_id)
}

fn binding_world_in(h: &mut Handle, tenant: Uuid) -> BindingWorld {
    add_active_membership(h, tenant);
    let workspace: Uuid = h.admin.query_one(
        "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'binding fixture') RETURNING workspace_id",
        &[&tenant],
    ).unwrap().get(0);
    h.admin
        .execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role)
         VALUES ($1,$2,$3,'MEMBER')",
            &[&tenant, &workspace, &h.user_id],
        )
        .unwrap();
    let project: Uuid = h
        .admin
        .query_one(
            "INSERT INTO private.continuity_projects(project_id,tenant_id,workspace_id,title)
         VALUES (uuidv7(),$1,$2,'binding fixture') RETURNING project_id",
            &[&tenant, &workspace],
        )
        .unwrap()
        .get(0);
    let domain = h
        .admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains(tenant_id,owner_user_id,name)
         VALUES ($1,$2,'binding fixture') RETURNING reasoning_domain_id",
            &[&tenant, &h.user_id],
        )
        .unwrap()
        .get(0);
    let tasks = std::array::from_fn(|_| {
        h.admin.query_one(
        "INSERT INTO coord.tasks(tenant_id,project_id,title) VALUES ($1,$2,'binding fixture')
         RETURNING task_id",
        &[&tenant,&project],
    ).unwrap().get(0)
    });
    let customer = binding_customer_in(h, tenant);
    BindingWorld {
        address: serve(h, 900),
        cookie: session_cookie(h),
        tenant,
        customer,
        domain,
        tasks,
    }
}

fn binding_tenants(h: &mut Handle) -> [BindingWorld; 2] {
    let own = binding_world(h);
    let tenant: Uuid = h.admin.query_one(
        "INSERT INTO control.tenants(name,state) VALUES ('other binding fixture','ACTIVE') RETURNING tenant_id",
        &[],
    ).unwrap().get(0);
    [own, binding_world_in(h, tenant)]
}

struct BindingReview {
    csrf: String,
    ticket: String,
    intent: String,
}

fn binding_preview_request(
    h: &Handle,
    world: &BindingWorld,
    action: &str,
    customer: Uuid,
    tasks: &[Uuid],
) -> Reply {
    let page = browser_get(h, world.address, BINDING_ROUTE, &world.cookie);
    assert_eq!(page.status, 200);
    let tasks_text = tasks
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let request = form(&[
        ("csrf", hidden(&page, "csrf")),
        ("tenant_id", &world.tenant.to_string()),
        ("customer_id", &customer.to_string()),
        ("action", action),
        ("tasks", &tasks_text),
    ]);
    h.rt.block_on(http_with(
        world.address,
        "POST",
        BINDING_ROUTE,
        &[
            ("Cookie", &world.cookie),
            ("Origin", ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        &request,
    ))
}

fn binding_review(
    h: &Handle,
    world: &BindingWorld,
    action: &str,
    customer: Uuid,
    tasks: &[Uuid],
) -> BindingReview {
    let review = binding_preview_request(h, world, action, customer, tasks);
    assert_eq!(review.status, 200, "{}", review.body);
    let intent = hidden(&review, "intent").replace("&quot;", "\"");
    let decoded: CustomerBindingIntent = serde_json::from_str(&intent).unwrap();
    assert_eq!(decoded.tasks.len(), tasks.len());
    for task in tasks {
        assert!(decoded.tasks.iter().any(|item| item.task_id == *task));
        assert!(review.body.contains(&task.to_string()));
    }
    assert_eq!(decoded.customer_id, customer);
    BindingReview {
        csrf: hidden(&review, "csrf").to_owned(),
        ticket: hidden(&review, "ticket").to_owned(),
        intent,
    }
}

fn binding_confirm_request(
    h: &Handle,
    world: &BindingWorld,
    review: &BindingReview,
    headers: &[(&str, &str)],
) -> Reply {
    let payload = binding_confirmation_payload(review);
    h.rt.block_on(http_with(
        world.address,
        "POST",
        BINDING_SUBMIT,
        headers,
        &payload,
    ))
}

fn binding_confirmation_payload(review: &BindingReview) -> String {
    form(&[
        ("csrf", &review.csrf),
        ("ticket", &review.ticket),
        ("intent", &review.intent),
    ])
}

fn normal_binding_headers(world: &BindingWorld) -> [(&str, &str); 3] {
    [
        ("Cookie", &world.cookie),
        ("Origin", ORIGIN),
        ("Sec-Fetch-Site", "same-origin"),
    ]
}

#[derive(Debug, Eq, PartialEq)]
struct BindingFootprint {
    tasks: String,
    bindings: String,
    receipts: String,
    evidence: String,
}

fn binding_footprint(h: &mut Handle) -> BindingFootprint {
    binding_footprint_in(h, h.tenant_id)
}

fn binding_footprint_in(h: &mut Handle, tenant: Uuid) -> BindingFootprint {
    let row = h.admin.query_one(
        "SELECT
           (SELECT jsonb_agg(jsonb_build_array(task_id,project_id,task_project_version,customer_binding_version)
             ORDER BY task_id)::text FROM coord.tasks WHERE tenant_id=$1),
           (SELECT coalesce(jsonb_agg(to_jsonb(b) ORDER BY task_id),'[]')::text
             FROM coord.task_customer_bindings b WHERE tenant_id=$1),
           (SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY receipt_id),'[]')::text
             FROM coord.customer_binding_receipts r WHERE tenant_id=$1),
           (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY evidence_id),'[]')::text
             FROM private.evidence_objects e WHERE tenant_id=$1)",
        &[&tenant],
    ).unwrap();
    BindingFootprint {
        tasks: row.get(0),
        bindings: row.get(1),
        receipts: row.get(2),
        evidence: row.get(3),
    }
}

fn binding_footprints(
    h: &mut Handle,
    own: &BindingWorld,
    other: &BindingWorld,
) -> [BindingFootprint; 2] {
    [
        binding_footprint_in(h, own.tenant),
        binding_footprint_in(h, other.tenant),
    ]
}

#[test]
fn adr0141_owner_confirms_exact_batch_then_rebinds_and_revokes() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 exact Owner batch", |mut h| {
        let world = binding_world(&mut h);
        let initial = binding_footprint(&mut h);
        let chosen = &world.tasks[..2];
        let review = binding_review(&h, &world, "bind", world.customer, chosen);
        let pending = binding_footprint(&mut h);
        assert_eq!(
            (&pending.tasks, &pending.bindings, pending.evidence),
            (&initial.tasks, &initial.bindings, initial.evidence)
        );
        assert_ne!(pending.receipts, initial.receipts);

        apply_binding_review(&h, &world, &review);
        let alias = register_binding_alias(&mut h, world.customer);
        let review = binding_review(&h, &world, "rebind", world.customer, chosen);
        apply_binding_review(&h, &world, &review);
        let updated: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM coord.task_customer_bindings
             WHERE tenant_id=$1 AND customer_subject_id=$2
               AND $3=ANY(identity_subject_ids) AND $3=ANY(customer_role_subject_ids)",
                &[&h.tenant_id, &world.customer, &alias],
            )
            .unwrap()
            .get(0);
        assert_eq!(updated, 2);
        let next_customer = binding_customer(&mut h);
        let review = binding_review(&h, &world, "rebind", next_customer, chosen);
        apply_binding_review(&h, &world, &review);
        let receipt_state = h.admin.query_one(
            "SELECT count(b.*), count(DISTINCT b.authorization_evidence_id)
             FROM coord.task_customer_bindings b
             JOIN private.evidence_objects e USING (tenant_id)
             JOIN coord.customer_binding_receipts r ON r.tenant_id=b.tenant_id AND r.evidence_id=e.evidence_id
             WHERE b.tenant_id=$1 AND b.customer_subject_id=$2 AND b.authorization_evidence_id=e.evidence_id
               AND e.origin_class='UserConfirmed' AND e.origin_principal_id=$3
               AND e.visibility_class='USER_PRIVATE' AND r.consumed_at IS NOT NULL",
            &[&h.tenant_id,&next_customer,&h.user_id],
        ).unwrap();
        assert_eq!(
            (
                receipt_state.get::<_, i64>(0),
                receipt_state.get::<_, i64>(1)
            ),
            (2, 1)
        );
        let review = binding_review(&h, &world, "revoke", next_customer, chosen);
        apply_binding_review(&h, &world, &review);
        assert_eq!(binding_footprint(&mut h).bindings, "[]");
        let rows = h
            .admin
            .query(
                "SELECT task_id,customer_binding_version FROM coord.tasks WHERE tenant_id=$1",
                &[&h.tenant_id],
            )
            .unwrap();
        for row in rows {
            assert_eq!(
                row.get::<_, i64>(1),
                if chosen.contains(&row.get::<_, Uuid>(0)) {
                    4
                } else {
                    0
                }
            );
        }
    });
}

#[derive(Clone, Copy)]
enum BindingPostRefusal {
    Owner,
    Origin,
    Csrf,
    Session,
    Intent,
    Version,
    Replay,
    Expired,
    IdentityScope,
    Bearer,
}

fn demote_binding_owner(h: &mut Handle) {
    let other_owner: Uuid = h
        .admin
        .query_one(
            "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .unwrap()
        .get(0);
    h.admin.execute(
        "INSERT INTO control.memberships(tenant_id,user_id,role,state) VALUES($1,$2,'OWNER','ACTIVE')",
        &[&h.tenant_id,&other_owner],
    ).unwrap();
    h.admin
        .execute(
            "UPDATE control.memberships SET role='MEMBER' WHERE tenant_id=$1 AND user_id=$2",
            &[&h.tenant_id, &h.user_id],
        )
        .unwrap();
}

fn expire_binding_receipts(h: &mut Handle) {
    h.admin
        .execute(
            "UPDATE coord.customer_binding_receipts
         SET issued_at=clock_timestamp()-interval '2 minutes',
             expires_at=clock_timestamp()-interval '1 minute' WHERE tenant_id=$1",
            &[&h.tenant_id],
        )
        .unwrap();
}

fn binding_http_refusal(case: BindingPostRefusal, name: &str) {
    run_db_fixture::<IsolatedOAuthFixture, _>(name, |mut h| {
        let world = binding_world(&mut h);
        let mut review = binding_review(&h, &world, "bind", world.customer, &world.tasks[..2]);
        let mut headers = normal_binding_headers(&world).to_vec();
        let other_cookie;
        let expected = match case {
            BindingPostRefusal::Owner => {
                demote_binding_owner(&mut h);
                403
            }
            BindingPostRefusal::Origin => {
                headers.retain(|(key, _)| *key != "Origin");
                403
            }
            BindingPostRefusal::Csrf => {
                review.csrf.clear();
                403
            }
            BindingPostRefusal::Session => {
                other_cookie = session_cookie(&h);
                let page = browser_get(&h, world.address, BINDING_ROUTE, &other_cookie);
                review.csrf = hidden(&page, "csrf").to_string();
                headers[0].1 = &other_cookie;
                403
            }
            BindingPostRefusal::Intent => {
                let mut submitted: CustomerBindingIntent =
                    serde_json::from_str(&review.intent).unwrap();
                submitted.tasks.pop();
                review.intent = serde_json::to_string(&submitted).unwrap();
                403
            }
            BindingPostRefusal::Version => {
                h.admin
                    .execute(
                        "UPDATE coord.tasks SET task_project_version=task_project_version+1
                     WHERE tenant_id=$1 AND task_id=$2",
                        &[&h.tenant_id, &world.tasks[0]],
                    )
                    .unwrap();
                409
            }
            BindingPostRefusal::Replay => {
                let success = binding_confirm_request(&h, &world, &review, &headers);
                assert_eq!(success.status, 200, "{}", success.body);
                409
            }
            BindingPostRefusal::Expired => {
                expire_binding_receipts(&mut h);
                409
            }
            BindingPostRefusal::IdentityScope => {
                register_binding_alias(&mut h, world.customer);
                409
            }
            BindingPostRefusal::Bearer => {
                headers.push(("Authorization", "Bearer fixture-credential"));
                403
            }
        };
        let before = binding_footprint(&mut h);
        let response = binding_confirm_request(&h, &world, &review, &headers);
        let after = binding_footprint(&mut h);
        assert_eq!(response.status, expected, "{}", response.body);
        assert_eq!(
            after, before,
            "refusal preserves the complete binding footprint"
        );
        if matches!(case, BindingPostRefusal::Version) {
            assert!(
                response
                    .body
                    .contains(&format!("<li>{}</li>", world.tasks[0]))
            );
            assert!(
                !response
                    .body
                    .contains(&format!("<li>{}</li>", world.tasks[1]))
            );
        }
        if matches!(
            case,
            BindingPostRefusal::Replay | BindingPostRefusal::Expired
        ) {
            assert!(
                response.body.contains("Receipt unavailable"),
                "{}",
                response.body
            );
        }
        if matches!(case, BindingPostRefusal::Bearer) {
            headers.retain(|(name, _)| *name != "Cookie" && *name != "Authorization");
            let response = binding_confirm_request(&h, &world, &review, &headers);
            assert_eq!(response.status, 403);
            assert_eq!(binding_footprint(&mut h), before);
        }
    });
}

macro_rules! binding_refusal_tests {
    ($($name:ident: $case:ident),+ $(,)?) => { $(
        #[test]
        fn $name() {
            binding_http_refusal(BindingPostRefusal::$case,stringify!($name));
        }
    )+ };
}

binding_refusal_tests! {
    adr0141_http_refuses_non_owner: Owner,
    adr0141_http_requires_same_origin: Origin,
    adr0141_http_requires_csrf: Csrf,
    adr0141_http_refuses_other_session: Session,
    adr0141_http_refuses_changed_intent: Intent,
    adr0141_http_identifies_stale_task_without_writing_batch: Version,
    adr0141_http_refuses_replayed_receipt: Replay,
    adr0141_http_refuses_expired_receipt: Expired,
    adr0141_http_refuses_changed_customer_scope: IdentityScope,
    adr0141_http_refuses_bearer_credentials: Bearer,
}

#[test]
fn adr0141_http_rolls_back_mid_batch_failure() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 atomic batch", |mut h| {
        let world = binding_world(&mut h);
        let mut tasks = world.tasks[..2].to_vec();
        tasks.sort_unstable();
        let review = binding_review(&h, &world, "bind", world.customer, &tasks);
        h.admin
            .batch_execute(&format!(
                "ALTER TABLE coord.task_customer_bindings
             ADD CONSTRAINT fixture_second_binding CHECK (task_id <> '{}')",
                tasks[1]
            ))
            .unwrap();
        let before = binding_footprint(&mut h);
        let response =
            binding_confirm_request(&h, &world, &review, &normal_binding_headers(&world));
        assert_eq!(response.status, 400, "{}", response.body);
        assert_eq!(binding_footprint(&mut h), before);
        h.admin
            .batch_execute(
                "ALTER TABLE coord.task_customer_bindings DROP CONSTRAINT fixture_second_binding",
            )
            .unwrap();
        let response =
            binding_confirm_request(&h, &world, &review, &normal_binding_headers(&world));
        assert_eq!(response.status, 200, "{}", response.body);
    });
}

#[derive(Clone, Copy)]
enum PgBindingRefusal {
    Absent,
    Unknown,
    Intent,
    Replay,
    Worker,
}

fn issued_binding_receipt(h: &mut Handle, world: &BindingWorld) -> (Uuid, Uuid) {
    let secret = world.cookie.split_once('=').unwrap().1;
    let session: Uuid = h
        .admin
        .query_one(
            "SELECT session_id FROM control.sessions WHERE token_hash=sha256(decode($1,'hex'))",
            &[&secret],
        )
        .unwrap()
        .get(0);
    let receipt = h.admin.query_one(
        "SELECT receipt_id FROM coord.customer_binding_receipts WHERE tenant_id=$1 AND session_id=$2",
        &[&world.tenant,&session],
    ).unwrap().get(0);
    (session, receipt)
}

fn binding_evidence(h: &mut Handle, world: &BindingWorld, request: &str) -> Uuid {
    h.admin.query_one(
        "INSERT INTO private.evidence_objects
         (tenant_id,evidence_kind,payload_sha256,data_class,origin_class,origin_principal_id,
          visibility_class,visibility_user_id,reasoning_domain_id)
         VALUES($1,'EVENT',sha256(convert_to($4,'UTF8')),'INTERNAL','UserConfirmed',$2,'USER_PRIVATE',$2,$3)
         RETURNING evidence_id",
        &[&world.tenant,&h.user_id,&world.domain,&request],
    ).unwrap().get(0)
}

fn binding_pg_refusal(case: PgBindingRefusal, name: &str) {
    run_db_fixture::<IsolatedOAuthFixture, _>(name, |mut h| {
        let world = binding_world(&mut h);
        let review = binding_review(&h, &world, "bind", world.customer, &world.tasks[..2]);
        let secret = world.cookie.split_once('=').unwrap().1;
        let (session, issued) = issued_binding_receipt(&mut h, &world);
        let mut request = review.intent.clone();
        let receipt = match case {
            PgBindingRefusal::Absent => None,
            PgBindingRefusal::Unknown => Some(Uuid::new_v4()),
            PgBindingRefusal::Intent => {
                let mut intent: CustomerBindingIntent =
                    serde_json::from_str(&review.intent).unwrap();
                intent.tasks.pop();
                request = serde_json::to_string(&intent).unwrap();
                Some(issued)
            }
            PgBindingRefusal::Replay => {
                let response =
                    binding_confirm_request(&h, &world, &review, &normal_binding_headers(&world));
                assert_eq!(response.status, 200, "{}", response.body);
                Some(issued)
            }
            PgBindingRefusal::Worker => Some(issued),
        };
        let evidence = binding_evidence(&mut h, &world, &request);
        let before = binding_footprint(&mut h);
        let tenant = h.tenant_id;
        let user = h.user_id;
        // dep: PostgreSQL(any) — the disposable cluster exercises an explicit runtime role.
        let mut txn = h.admin.transaction().unwrap();
        if matches!(case, PgBindingRefusal::Worker) {
            // dep: PostgreSQL(role_private_worker) — exercise the exact function ACL.
            txn.batch_execute("SET LOCAL ROLE role_private_worker")
                .unwrap();
        } else {
            // dep: PostgreSQL(role_gateway) — invoke the production wrapper as the gateway.
            txn.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
        }
        let result = txn.query_one(
            BINDING_DOOR,
            &[
                &user,
                &session,
                &secret,
                &1_800_i32,
                &tenant,
                &request,
                &None::<i32>,
                &receipt,
                &Some(evidence),
            ],
        );
        if matches!(case, PgBindingRefusal::Worker) {
            let error = result.expect_err("worker lacks wrapper EXECUTE");
            let database = error.as_db_error().unwrap();
            assert_eq!(database.code().code(), "42501");
            assert!(
                database
                    .message()
                    .contains("permission denied for function"),
                "{}",
                database.message()
            );
            txn.rollback().unwrap();
        } else {
            let verdict: Value = result.unwrap().get(0);
            txn.commit().unwrap();
            assert_eq!(verdict["status"], "receipt_unavailable");
        }
        assert_eq!(
            binding_footprint(&mut h),
            before,
            "refusal leaves the complete binding footprint unchanged"
        );
    });
}

macro_rules! binding_pg_tests {
    ($($name:ident: $case:ident),+ $(,)?) => { $(
        #[test]
        fn $name() { binding_pg_refusal(PgBindingRefusal::$case,stringify!($name)); }
    )+ };
}
binding_pg_tests! {
    adr0141_pg_refuses_absent_receipt: Absent,
    adr0141_pg_refuses_unknown_receipt: Unknown,
    adr0141_pg_refuses_changed_receipt_intent: Intent,
    adr0141_pg_refuses_consumed_receipt: Replay,
    adr0141_pg_wrapper_is_gateway_only: Worker,
}

fn apply_binding_review(h: &Handle, world: &BindingWorld, review: &BindingReview) {
    let response = binding_confirm_request(h, world, review, &normal_binding_headers(world));
    assert_eq!(response.status, 200, "{}", response.body);
}

fn assert_binding_conflicts(response: &Reply, tasks: &[Uuid]) {
    assert_eq!(response.status, 409);
    let mut shown: Vec<Uuid> = response
        .body
        .match_indices("<li>")
        .map(|(start, prefix)| {
            response.body[start + prefix.len()..]
                .split_once("</li>")
                .unwrap()
                .0
                .parse()
                .unwrap()
        })
        .collect();
    shown.sort_unstable();
    let mut expected = tasks.to_vec();
    expected.sort_unstable();
    assert_eq!(shown, expected);
}

#[derive(Clone, Copy)]
enum StaleBindingVersion {
    Task,
    Binding,
}

fn binding_version_refusal(version: StaleBindingVersion, name: &str) {
    run_db_fixture::<IsolatedOAuthFixture, _>(name, |mut h| {
        let [world, other] = binding_tenants(&mut h);
        let tasks = &world.tasks[..2];
        let initial = binding_review(&h, &world, "bind", world.customer, tasks);
        apply_binding_review(&h, &world, &initial);
        let stale = binding_review(&h, &world, "rebind", world.customer, tasks);
        let checked = tasks[0];
        let expected: CustomerBindingIntent = serde_json::from_str(&stale.intent).unwrap();
        let expected = expected
            .tasks
            .iter()
            .find(|task| task.task_id == checked)
            .unwrap();

        let (task_delta, binding_delta) = match version {
            StaleBindingVersion::Task => {
                assert_eq!(
                    h.admin
                        .execute(
                            "UPDATE coord.tasks SET task_project_version=task_project_version+1
                     WHERE tenant_id=$1 AND task_id=$2",
                            &[&world.tenant, &checked],
                        )
                        .unwrap(),
                    1
                );
                (1, 0)
            }
            StaleBindingVersion::Binding => {
                let refresh = binding_review(&h, &world, "rebind", world.customer, &[checked]);
                apply_binding_review(&h, &world, &refresh);
                (0, 1)
            }
        };
        let row = h.admin.query_one(
            "SELECT t.project_id,t.task_project_version,t.customer_binding_version,b.customer_subject_id
             FROM coord.tasks t JOIN coord.task_customer_bindings b USING (tenant_id,task_id)
             WHERE t.tenant_id=$1 AND t.task_id=$2",
            &[&world.tenant,&checked],
        ).unwrap();
        assert_eq!(row.get::<_, Uuid>(0), expected.project_id);
        assert_eq!(row.get::<_, i64>(1), expected.task_version + task_delta);
        assert_eq!(
            row.get::<_, i64>(2),
            expected.binding_version + binding_delta
        );
        assert_eq!(row.get::<_, Option<Uuid>>(3), expected.expected_customer_id);
        assert_eq!(expected.expected_customer_id, Some(world.customer));

        let before = binding_footprints(&mut h, &world, &other);
        let response = binding_confirm_request(&h, &world, &stale, &normal_binding_headers(&world));
        assert_binding_conflicts(&response, &[checked]);
        assert_eq!(binding_footprints(&mut h, &world, &other), before);
    });
}

#[test]
fn adr0141_r24_refuses_only_stale_binding_version() {
    binding_version_refusal(
        StaleBindingVersion::Binding,
        "ADR-0141 stale binding version only",
    );
}

#[test]
fn adr0141_r24_refuses_only_stale_task_version() {
    binding_version_refusal(
        StaleBindingVersion::Task,
        "ADR-0141 stale task version only",
    );
}

#[test]
fn adr0141_r24_refuses_a_mixed_tenant_batch() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 mixed tenant batch", |mut h| {
        let [world, other] = binding_tenants(&mut h);
        let foreign_task = other.tasks[0];
        let tasks = [world.tasks[0], world.tasks[1], foreign_task];
        let before = binding_footprints(&mut h, &world, &other);
        let response = binding_preview_request(&h, &world, "bind", world.customer, &tasks);
        assert_binding_conflicts(&response, &[foreign_task]);
        assert_eq!(binding_footprints(&mut h, &world, &other), before);
    });
}

#[test]
fn adr0141_r24_refuses_a_foreign_tenant_receipt() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 foreign tenant receipt", |mut h| {
        let [world, other] = binding_tenants(&mut h);
        let review = binding_review(&h, &world, "bind", world.customer, &world.tasks[..2]);
        let secret = world.cookie.split_once('=').unwrap().1;
        let (session, receipt) = issued_binding_receipt(&mut h, &world);
        let evidence = binding_evidence(&mut h, &other, &review.intent);
        let before = binding_footprints(&mut h, &world, &other);
        let user = h.user_id;
        // dep: PostgreSQL(any) — fixture-scoped role transition
        let mut txn = h.admin.transaction().unwrap();
        // dep: PostgreSQL(role_gateway) — production EXECUTE grant
        txn.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
        let verdict: Value = txn
            .query_one(
                BINDING_DOOR,
                &[
                    &user,
                    &session,
                    &secret,
                    &1_800_i32,
                    &other.tenant,
                    &review.intent,
                    &None::<i32>,
                    &Some(receipt),
                    &Some(evidence),
                ],
            )
            .unwrap()
            .get(0);
        txn.commit().unwrap();
        assert_eq!(verdict["status"], "receipt_unavailable");
        assert_eq!(binding_footprints(&mut h, &world, &other), before);
    });
}

#[derive(Clone, Copy)]
enum BindingScopeChange {
    CustomerRole,
    Merge,
}

fn wait_for_blocked_binding_confirmation(h: &mut Handle, blocker_pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let blocked: bool = h
            .admin
            .query_one(
                "SELECT EXISTS (
               SELECT FROM pg_stat_activity
               WHERE datname=current_database()
                 AND query LIKE 'SELECT coord.customer_binding_confirmation(%'
                 AND $1=ANY(pg_blocking_pids(pid)))",
                &[&blocker_pid],
            )
            .unwrap()
            .get(0);
        if blocked {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "confirmation never waited on the fixture lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn binding_scope_race(change: BindingScopeChange, name: &str) {
    run_db_fixture::<IsolatedOAuthFixture, _>(name, |mut h| {
        let [world, other] = binding_tenants(&mut h);
        let alias = match change {
            BindingScopeChange::CustomerRole => register_binding_alias(&mut h, world.customer),
            BindingScopeChange::Merge => h
                .admin
                .query_one(
                    "INSERT INTO private.subjects(tenant_id,kind,display_name)
                 VALUES($1,'ORGANISATION','independent fixture identity') RETURNING subject_id",
                    &[&world.tenant],
                )
                .unwrap()
                .get(0),
        };
        let selected = &world.tasks[..2];
        let review = binding_review(&h, &world, "bind", world.customer, selected);
        let before = binding_footprints(&mut h, &world, &other);

        // dep: PostgreSQL(any) — separate backend for the registry writer
        let mut conn = Client::connect(&h.dsn, NoTls).unwrap();
        // dep: PostgreSQL(any) — hold the registry row across confirmation
        let mut blocker = conn.transaction().unwrap();
        let blocker_pid: i32 = blocker
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0);
        match change {
            BindingScopeChange::CustomerRole => blocker.query_one(
                "SELECT subject_id FROM private.subject_roles
                 WHERE tenant_id=$1 AND subject_id=$2 AND role='CUSTOMER' FOR UPDATE",
                &[&world.tenant,&alias],
            ).unwrap(),
            BindingScopeChange::Merge => blocker.query_one(
                "SELECT subject_id FROM private.subjects WHERE tenant_id=$1 AND subject_id=$2 FOR UPDATE",
                &[&world.tenant,&world.customer],
            ).unwrap(),
        };

        let address = world.address;
        let cookie = world.cookie.clone();
        let payload = binding_confirmation_payload(&review);
        let confirmation = h.rt.spawn(async move {
            http_with(
                address,
                "POST",
                BINDING_SUBMIT,
                &[
                    ("Cookie", &cookie),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
                &payload,
            )
            .await
        });
        wait_for_blocked_binding_confirmation(&mut h, blocker_pid);

        let changed = match change {
            BindingScopeChange::CustomerRole => blocker.execute(
                "DELETE FROM private.subject_roles WHERE tenant_id=$1 AND subject_id=$2 AND role='CUSTOMER'",
                &[&world.tenant,&alias],
            ).unwrap(),
            BindingScopeChange::Merge => blocker.execute(
                "UPDATE private.subjects SET merged_into=$3 WHERE tenant_id=$1 AND subject_id=$2",
                &[&world.tenant,&alias,&world.customer],
            ).unwrap(),
        };
        assert_eq!(changed, 1);
        blocker.commit().unwrap();
        let response = h.rt.block_on(confirmation).unwrap();
        assert_binding_conflicts(&response, selected);
        assert_eq!(binding_footprints(&mut h, &world, &other), before);
    });
}

#[test]
fn adr0141_r24_refuses_customer_role_changed_during_confirmation() {
    binding_scope_race(
        BindingScopeChange::CustomerRole,
        "ADR-0141 concurrent CUSTOMER role change",
    );
}

#[test]
fn adr0141_r24_refuses_merge_committed_during_confirmation() {
    binding_scope_race(
        BindingScopeChange::Merge,
        "ADR-0141 concurrent customer merge",
    );
}

const CROSS_CUSTOMER_ROUTE: &str = "/console/cross-customer-query";
const CROSS_CUSTOMER_INTENT: &str = "confirm_cross_customer_read";

fn cross_customer_headers(world: &BindingWorld) -> [(&'static str, String); 3] {
    [
        ("Cookie", world.cookie.clone()),
        ("Origin", ORIGIN.to_owned()),
        ("Sec-Fetch-Site", "same-origin".to_owned()),
    ]
}

fn cross_customer_header_refs<'a>(
    headers: &'a [(&'static str, String)],
) -> Vec<(&'a str, &'a str)> {
    headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect()
}

fn bind_cross_customer_tasks(h: &Handle, world: &BindingWorld, customer: Uuid, tasks: &[Uuid]) {
    let review = binding_review(h, world, "bind", customer, tasks);
    apply_binding_review(h, world, &review);
}

fn cross_customer_csrf(h: &Handle, world: &BindingWorld) -> String {
    let page = browser_get(h, world.address, CROSS_CUSTOMER_ROUTE, &world.cookie);
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(
        page.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert_eq!(
        page.headers
            .get("x-humaux-human-console")
            .map(String::as_str),
        Some("explicit-only")
    );
    hidden(&page, "csrf").to_owned()
}

fn cross_customer_payload(
    csrf: &str,
    tenant: Uuid,
    intent: &str,
    customers: &str,
    limit: &str,
    offset: &str,
) -> String {
    form(&[
        ("csrf", csrf),
        ("tenant_id", &tenant.to_string()),
        ("explicit_intent", intent),
        ("customer_ids", customers),
        ("limit", limit),
        ("offset", offset),
    ])
}

fn cross_customer_post(
    h: &Handle,
    world: &BindingWorld,
    headers: &[(&str, &str)],
    payload: &str,
) -> Reply {
    h.rt.block_on(http_with(
        world.address,
        "POST",
        CROSS_CUSTOMER_ROUTE,
        headers,
        payload,
    ))
}

fn assert_cross_customer_refusal(reply: &Reply, status: u16) {
    assert_eq!(reply.status, status, "{}", reply.body);
    assert_eq!(
        reply.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert!(
        !reply.body.contains("customer_id") && !reply.body.contains("task_id"),
        "refusal leaked customer data: {}",
        reply.body
    );
}

fn parse_cross_customer_page(reply: &Reply) -> Value {
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        reply.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert_eq!(
        reply
            .headers
            .get("x-humaux-human-console")
            .map(String::as_str),
        Some("explicit-only")
    );
    serde_json::from_str(&reply.body).expect("cross-customer JSON")
}

#[test]
fn cross_customer_query_human_session_pages_two_customers() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 human cross-customer query", |mut h| {
        let world = binding_world(&mut h);
        let customer_b = binding_customer(&mut h);
        bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
        bind_cross_customer_tasks(&h, &world, customer_b, &world.tasks[1..2]);
        let csrf = cross_customer_csrf(&h, &world);
        let headers = cross_customer_headers(&world);
        let refs = cross_customer_header_refs(&headers);
        let first = parse_cross_customer_page(&cross_customer_post(
            &h,
            &world,
            &refs,
            &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "1", "0"),
        ));
        let second = parse_cross_customer_page(&cross_customer_post(
            &h,
            &world,
            &refs,
            &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "1", "1"),
        ));
        assert_eq!(first["total_matching"], 2);
        assert_eq!(first["has_more"], true);
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        assert_eq!(second["has_more"], false);
        assert_eq!(second["items"].as_array().unwrap().len(), 1);
        assert_ne!(first["items"][0]["task_id"], second["items"][0]["task_id"]);
        let summaries = first["summaries"].as_array().unwrap();
        assert_eq!(summaries.len(), 2);
        let counts: BTreeMap<_, _> = summaries
            .iter()
            .map(|row| {
                (
                    row["customer_id"].as_str().unwrap().to_owned(),
                    row["task_count"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(counts.get(&world.customer.to_string()), Some(&1));
        assert_eq!(counts.get(&customer_b.to_string()), Some(&1));
        let ordered = [
            first["items"][0]["task_id"].clone(),
            second["items"][0]["task_id"].clone(),
        ];
        let expected = h
            .admin
            .query(
                "SELECT task_id FROM coord.tasks WHERE tenant_id=$1 AND task_id=ANY($2)
                 ORDER BY created_at DESC, task_id ASC",
                &[&world.tenant, &world.tasks[..2].to_vec()],
            )
            .unwrap();
        assert_eq!(
            ordered,
            [
                Value::String(expected[0].get::<_, Uuid>(0).to_string()),
                Value::String(expected[1].get::<_, Uuid>(0).to_string())
            ]
        );
    });
}

#[test]
fn cross_customer_query_refuses_bearer_even_with_cookie() {
    run_db_fixture::<IsolatedOAuthFixture, _>(
        "ADR-0141 cross-customer bearer isolation",
        |mut h| {
            let world = binding_world(&mut h);
            bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
            let tokens = issued(&h, world.address);
            let bearer = format!("Bearer {}", raw_access(&tokens));
            let csrf = cross_customer_csrf(&h, &world);
            let payload =
                cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0");
            for headers in [
                vec![("Authorization", bearer.as_str())],
                vec![
                    ("Authorization", bearer.as_str()),
                    ("Cookie", world.cookie.as_str()),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
            ] {
                let get = h.rt.block_on(http_with(
                    world.address,
                    "GET",
                    CROSS_CUSTOMER_ROUTE,
                    &headers,
                    "",
                ));
                assert_cross_customer_refusal(&get, 403);
                let post = cross_customer_post(&h, &world, &headers, &payload);
                assert_cross_customer_refusal(&post, 403);
            }
        },
    );
}

#[test]
fn cross_customer_query_refuses_missing_or_wrong_intent() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 cross-customer intent", |mut h| {
        let world = binding_world(&mut h);
        bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
        let csrf = cross_customer_csrf(&h, &world);
        let headers = cross_customer_headers(&world);
        let refs = cross_customer_header_refs(&headers);
        for intent in ["", "please"] {
            let reply = cross_customer_post(
                &h,
                &world,
                &refs,
                &cross_customer_payload(&csrf, world.tenant, intent, "", "20", "0"),
            );
            assert!(reply.status == 400 || reply.status == 403, "{}", reply.body);
            assert_cross_customer_refusal(&reply, reply.status);
        }
    });
}

#[test]
fn cross_customer_query_refuses_csrf_and_cross_origin() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 cross-customer CSRF origin", |mut h| {
        let world = binding_world(&mut h);
        bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
        let csrf = cross_customer_csrf(&h, &world);
        let payload =
            cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0");
        let missing_csrf = cross_customer_post(
            &h,
            &world,
            &[
                ("Cookie", &world.cookie),
                ("Origin", ORIGIN),
                ("Sec-Fetch-Site", "same-origin"),
            ],
            &cross_customer_payload(
                "deadbeef",
                world.tenant,
                CROSS_CUSTOMER_INTENT,
                "",
                "20",
                "0",
            ),
        );
        assert_cross_customer_refusal(&missing_csrf, 403);
        let cross_origin = cross_customer_post(
            &h,
            &world,
            &[
                ("Cookie", &world.cookie),
                ("Origin", "https://evil.example.test"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
            &payload,
        );
        assert_cross_customer_refusal(&cross_origin, 403);
    });
}

#[test]
fn cross_customer_query_refuses_revoked_session() {
    run_db_fixture::<IsolatedOAuthFixture, _>(
        "ADR-0141 cross-customer revoked session",
        |mut h| {
            let world = binding_world(&mut h);
            bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
            let csrf = cross_customer_csrf(&h, &world);
            let secret = world.cookie.split_once('=').unwrap().1;
            h.admin
                .execute(
                    "UPDATE control.sessions SET revoked_at=clock_timestamp()
                 WHERE token_hash=sha256(decode($1,'hex'))",
                    &[&secret],
                )
                .unwrap();
            let get = browser_get(&h, world.address, CROSS_CUSTOMER_ROUTE, &world.cookie);
            assert_cross_customer_refusal(&get, 403);
            let post = cross_customer_post(
                &h,
                &world,
                &[
                    ("Cookie", &world.cookie),
                    ("Origin", ORIGIN),
                    ("Sec-Fetch-Site", "same-origin"),
                ],
                &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
            );
            assert_cross_customer_refusal(&post, 403);
            let missing = h.rt.block_on(http_with(
                world.address,
                "GET",
                CROSS_CUSTOMER_ROUTE,
                &[],
                "",
            ));
            assert_cross_customer_refusal(&missing, 403);
        },
    );
}

fn hidden_workspace_binding(h: &mut Handle, world: &BindingWorld) -> (Uuid, Uuid) {
    let workspace: Uuid = h
        .admin
        .query_one(
            "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'hidden fixture') RETURNING workspace_id",
            &[&world.tenant],
        )
        .unwrap()
        .get(0);
    h.admin
        .execute(
            "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role)
             VALUES ($1,$2,$3,'MEMBER')",
            &[&world.tenant, &workspace, &h.user_id],
        )
        .unwrap();
    let project: Uuid = h
        .admin
        .query_one(
            "INSERT INTO private.continuity_projects(project_id,tenant_id,workspace_id,title)
             VALUES (uuidv7(),$1,$2,'hidden fixture') RETURNING project_id",
            &[&world.tenant, &workspace],
        )
        .unwrap()
        .get(0);
    let task: Uuid = h
        .admin
        .query_one(
            "INSERT INTO coord.tasks(tenant_id,project_id,title) VALUES ($1,$2,'hidden fixture')
             RETURNING task_id",
            &[&world.tenant, &project],
        )
        .unwrap()
        .get(0);
    let customer = binding_customer(h);
    bind_cross_customer_tasks(h, world, customer, &[task]);
    h.admin
        .execute(
            "UPDATE control.workspace_memberships SET state='REMOVED'
             WHERE tenant_id=$1 AND workspace_id=$2 AND user_id=$3",
            &[&world.tenant, &workspace, &h.user_id],
        )
        .unwrap();
    (customer, task)
}

#[test]
fn cross_customer_query_hides_unauthorized_workspace_and_tenant() {
    run_db_fixture::<IsolatedOAuthFixture, _>("ADR-0141 cross-customer ACL hide", |mut h| {
        let [world, other] = binding_tenants(&mut h);
        let customer_b = binding_customer(&mut h);
        bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..1]);
        bind_cross_customer_tasks(&h, &world, customer_b, &world.tasks[1..2]);
        let (hidden_customer, hidden_task) = hidden_workspace_binding(&mut h, &world);
        bind_cross_customer_tasks(&h, &other, other.customer, &other.tasks[..1]);
        let csrf = cross_customer_csrf(&h, &world);
        let headers = cross_customer_headers(&world);
        let refs = cross_customer_header_refs(&headers);
        let page = parse_cross_customer_page(&cross_customer_post(
            &h,
            &world,
            &refs,
            &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
        ));
        let body = page.to_string();
        assert_eq!(page["total_matching"], 2);
        assert!(!body.contains(&hidden_customer.to_string()));
        assert!(!body.contains(&hidden_task.to_string()));
        assert!(!body.contains(&other.customer.to_string()));
        assert!(!body.contains(&other.tasks[0].to_string()));
        let summaries = page["summaries"].as_array().unwrap();
        assert_eq!(summaries.len(), 2);
        assert!(summaries.iter().all(|row| row["task_count"] == 1));
        let other_page = parse_cross_customer_page(&cross_customer_post(
            &h,
            &world,
            &refs,
            &cross_customer_payload(&csrf, other.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
        ));
        let other_body = other_page.to_string();
        assert_eq!(other_page["total_matching"], 1);
        assert!(!other_body.contains(&world.customer.to_string()));
        assert!(!other_body.contains(&world.tasks[0].to_string()));
        assert!(!other_body.contains(&hidden_customer.to_string()));
        let unknown_tenant: Uuid = h
            .admin
            .query_one(
                "INSERT INTO control.tenants(name,state) VALUES ('unjoined tenant fixture','ACTIVE') RETURNING tenant_id",
                &[],
            )
            .unwrap()
            .get(0);
        let foreign = cross_customer_post(
            &h,
            &world,
            &refs,
            &cross_customer_payload(&csrf, unknown_tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
        );
        assert_cross_customer_refusal(&foreign, 403);
    });
}

#[test]
fn cross_customer_query_hides_rebound_revoked_and_stale_bindings() {
    run_db_fixture::<IsolatedOAuthFixture, _>(
        "ADR-0141 cross-customer current binding versions",
        |mut h| {
            let world = binding_world(&mut h);
            let customer_b = binding_customer(&mut h);
            bind_cross_customer_tasks(&h, &world, world.customer, &world.tasks[..2]);
            let rebind = binding_review(&h, &world, "rebind", customer_b, &world.tasks[..1]);
            apply_binding_review(&h, &world, &rebind);
            let revoke = binding_review(&h, &world, "revoke", world.customer, &world.tasks[1..2]);
            apply_binding_review(&h, &world, &revoke);
            let csrf = cross_customer_csrf(&h, &world);
            let headers = cross_customer_headers(&world);
            let refs = cross_customer_header_refs(&headers);
            let page = parse_cross_customer_page(&cross_customer_post(
                &h,
                &world,
                &refs,
                &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
            ));
            let body = page.to_string();
            assert_eq!(page["total_matching"], 1);
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            assert_eq!(
                page["items"][0]["task_id"].as_str().unwrap(),
                world.tasks[0].to_string()
            );
            assert_eq!(
                page["items"][0]["customer_id"].as_str().unwrap(),
                customer_b.to_string()
            );
            assert!(!body.contains(&world.customer.to_string()));
            assert!(!body.contains(&world.tasks[1].to_string()));
            let summaries = page["summaries"].as_array().unwrap();
            assert_eq!(summaries.len(), 1);
            assert_eq!(summaries[0]["customer_id"], customer_b.to_string());
            assert_eq!(summaries[0]["task_count"], 1);
            h.admin
                .execute(
                    "UPDATE coord.tasks SET customer_binding_version=customer_binding_version+1
                     WHERE tenant_id=$1 AND task_id=$2",
                    &[&world.tenant, &world.tasks[0]],
                )
                .unwrap();
            let stale = parse_cross_customer_page(&cross_customer_post(
                &h,
                &world,
                &refs,
                &cross_customer_payload(&csrf, world.tenant, CROSS_CUSTOMER_INTENT, "", "20", "0"),
            ));
            let stale_body = stale.to_string();
            assert_eq!(stale["total_matching"], 0);
            assert_eq!(stale["items"].as_array().unwrap().len(), 0);
            assert_eq!(stale["summaries"].as_array().unwrap().len(), 0);
            assert!(!stale_body.contains(&customer_b.to_string()));
            assert!(!stale_body.contains(&world.tasks[0].to_string()));
        },
    );
}
