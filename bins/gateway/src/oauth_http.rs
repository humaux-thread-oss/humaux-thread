//! `gateway::oauth_http` — M02 browser authorization, token exchange, revocation, registration and AS metadata.
//! Depends-on: crates=[axum, humaux-application, humaux-domain, humaux-protocol, serde, serde_json, time, url, uuid]; services=[]; env=[]; modules=[application::cimd, application::coordination, application::login, application::oauth, application::oauth_exchange, application::session, application::signed_token, domain::error, domain::identity, domain::ids, gateway::auth_pages, gateway::guard, gateway::limiter, protocol::edge]
//! Called-by: [gateway::bootstrap, gateway::main, tests]
//! Invariants: [OAuth refusals render OAUTH_REASONS strings; DCR admission uses the bounded IP limiter; precheck precedes consume; spent codes and revoking denies
//!   commit, other denies roll back; consent submits one exact target from a signed, session-bound page; no raw code or refresh token is logged or stored]
//! Spec: ADR-0137; ADR-0141; §73.5; §78.1; M02 D3; M02 D4; M02 D9; RFC 8414; RFC 8707; RFC 6749 §5; MCP 2026-07-28

use crate::{
    auth_pages,
    guard::GatewayGuard,
    limiter::{Limiter, RatePolicy, Subject},
};
use axum::{
    Extension, Form, Json, Router,
    extract::{
        ConnectInfo, DefaultBodyLimit, RawQuery, Request, State,
        rejection::{FormRejection, JsonRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use humaux_application::{
    cimd::{CimdClient, CimdResolver, is_url_identifier},
    coordination::{
        CROSS_CUSTOMER_QUERY_INTENT, CrossCustomerQueryPage, CrossCustomerQueryRequest,
        CustomerBindingAction, CustomerBindingCommit, CustomerBindingDraft, CustomerBindingIntent,
        CustomerBindingPreview, CustomerBindingReceipt, CustomerBindingSession,
        DEFAULT_CROSS_CUSTOMER_QUERY_LIMIT, MAX_CROSS_CUSTOMER_QUERY_CUSTOMERS,
        MAX_CROSS_CUSTOMER_QUERY_LIMIT, MAX_CROSS_CUSTOMER_QUERY_OFFSET,
        MAX_CUSTOMER_BINDING_TASKS, TaskCustomerConfirmationPort,
    },
    login::{self, PasswordlessLoginPort},
    oauth::{
        self, ACCESS_TOKEN_LABEL, AccessTerms, AuthorizeRequest, ClientView, CodeExchangeRequest,
        ConsentTarget, OAuthPolicy, OAuthReason, RefreshRequest, RegistrationBudget,
        SUPPORTED_SCOPES, ValidatedAuthorize,
    },
    oauth_exchange::{
        ClientKind, DynamicClientRegistration, DynamicClientRegistry, OAuthChooser, OAuthExchange,
    },
    session::{SessionPolicy, SessionSecret, VerifiedSession, csrf_token},
    signed_token::{TokenKeys, TokenLabel},
};
use humaux_domain::{
    error::ErrorCode,
    identity::BoundedSet,
    ids::{TenantId, WorkspaceId},
};
use humaux_protocol::edge::{FETCH_SITE_HEADER_NAME, FetchSite, SESSION_COOKIE_NAME, verify_csrf};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};
use time::OffsetDateTime;
use url::{Url, form_urlencoded};
use uuid::Uuid;

const AUTHORIZE: &str = "/oauth/authorize";
const REVOKE: &str = "/oauth/revoke";
const REGISTER: &str = "/oauth/register";
// Matches the client registry's M02 D5 metadata bound.
const REGISTRATION_BODY_LIMIT: usize = 8192;
const CONSENT_LABEL: TokenLabel = TokenLabel::new(b"oauth-consent@2", b"oauth-consent.kid@2");
const BINDING_LABEL: TokenLabel =
    TokenLabel::new(b"task-customer-binding@1", b"task-customer-binding.kid@1");
const BINDING_PAGE: &str = "/console/task-customer-binding";
const BINDING_CONFIRM: &str = "/console/task-customer-binding/confirm";
const CROSS_CUSTOMER_QUERY: &str = "/console/cross-customer-query";
const BINDING_FORM_LIMIT: usize = 128 * 1024;
const CROSS_CUSTOMER_FORM_LIMIT: usize = 8192;
const HUMAN_CONSOLE_HEADER: HeaderName = HeaderName::from_static("x-humaux-human-console");
// A signed, hex-encoded return value must fit in the browser's 4 KiB cookie.
const MAX_AUTH_QUERY: usize = 1750;

const SERVER_ERROR: &str = "server_error";

/// M02 D3/D4 policy and auth MAC keys; constructed only while the auth surface is enabled (§78.1).
pub struct OAuthHttpConfig {
    /// Dedicated auth key pair.
    pub keys: Arc<TokenKeys>,
    /// Normalized public origin, identical to the metadata issuer (RFC 8414 §3.3).
    pub issuer: String,
    /// Exact resource URIs currently enabled for authorization and token issuance (RFC 8707).
    pub resources: Vec<String>,
    /// Same lifetime as the interactive login challenge.
    pub login_return_ttl: Duration,
    /// The same console session policy used by the passwordless login adapter.
    pub session_policy: SessionPolicy,
    /// Authorization-code lifetime.
    pub code_ttl: Duration,
    /// Access-token lifetime.
    pub access_ttl: Duration,
    /// Refresh-token lifetime.
    pub refresh_ttl: Duration,
    /// Absolute grant lifetime.
    pub grant_max_ttl: Duration,
    /// Admission policy for the anonymous registration route.
    pub registration: RegistrationPolicy,
    /// Client metadata resolver assembled for this authorization server.
    pub cimd: Option<CimdResolver>,
}

impl OAuthHttpConfig {
    fn cimd(&self) -> Option<&CimdResolver> {
        self.cimd
            .as_ref()
            .filter(|resolver| resolver.issuer() == self.issuer)
    }

    fn policy(&self) -> OAuthPolicy<'_> {
        OAuthPolicy {
            code_ttl: self.code_ttl,
            access_ttl: self.access_ttl,
            refresh_ttl: self.refresh_ttl,
            grant_max_ttl: self.grant_max_ttl,
            allowed_resources: &self.resources,
            supported_scopes: &[],
        }
    }
}

/// DCR's separate source bucket and durable quota (§78.1).
pub struct RegistrationPolicy {
    ip: Limiter,
    budget: RegistrationBudget,
}

impl RegistrationPolicy {
    /// Construct a bounded source limiter and reject a non-positive registry quota.
    pub fn new(
        rate: RatePolicy,
        max_sources: usize,
        budget: RegistrationBudget,
    ) -> Result<Self, ErrorCode> {
        if budget.max_unused <= 0 || budget.max_unused_per_ip <= 0 || budget.unused_ttl_seconds <= 0
        {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            ip: Limiter::new([rate; 5], [max_sources; 5])?,
            budget,
        })
    }
}

pub struct OAuthHttpPorts {
    pub exchange: OAuthExchange,
    pub chooser: OAuthChooser,
    pub client_registry: Arc<dyn DynamicClientRegistry>,
    pub task_customer_confirmation: Arc<dyn TaskCustomerConfirmationPort>,
}

struct HttpState {
    guard: Arc<GatewayGuard>,
    ports: OAuthHttpPorts,
    config: OAuthHttpConfig,
    login: Arc<dyn PasswordlessLoginPort>,
    scopes: [String; SUPPORTED_SCOPES.len()],
}

/// The M02 OAuth routes, inside admission and the one pre-auth layer (ADR-0125 D1/D3).
pub fn router_with_ports(
    guard: Arc<GatewayGuard>,
    ports: OAuthHttpPorts,
    config: Option<OAuthHttpConfig>,
    login: Arc<dyn PasswordlessLoginPort>,
) -> Router {
    let Some(config) = config else {
        return Router::new();
    };
    let state = Arc::new(HttpState {
        ports,
        guard,
        config,
        login,
        scopes: SUPPORTED_SCOPES.map(str::to_owned),
    });
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/oauth/token", post(token))
        .route(AUTHORIZE, get(authorize).post(consent))
        .route(BINDING_PAGE, get(binding_page).post(prepare_binding))
        .route(
            BINDING_CONFIRM,
            post(confirm_binding).layer(DefaultBodyLimit::max(BINDING_FORM_LIMIT)),
        )
        .route(
            CROSS_CUSTOMER_QUERY,
            get(cross_customer_query_page)
                .post(cross_customer_query_submit)
                .layer(DefaultBodyLimit::max(CROSS_CUSTOMER_FORM_LIMIT)),
        )
        .route(REVOKE, post(revoke))
        .route(
            REGISTER,
            post(register)
                .layer(DefaultBodyLimit::max(REGISTRATION_BODY_LIMIT))
                .layer(middleware::from_fn_with_state(
                    Arc::clone(&state),
                    registration_gate,
                )),
        )
        .layer(middleware::from_fn_with_state(Arc::clone(&state), gate))
        .with_state(state)
}

async fn gate(
    State(state): State<Arc<HttpState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    auth_pages::guarded(&state.guard, "oauth", peer, request, next).await
}

#[derive(Clone)]
struct RegistrationSource(Vec<Vec<u8>>);

async fn registration_gate(
    State(state): State<Arc<HttpState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    // The outer pre-auth gate already rejected malformed or repeated Forwarded headers.
    let forwarded = auth_pages::header_str(request.headers(), "forwarded");
    let Some(ip) = state.guard.bucket_ip(peer.ip(), forwarded) else {
        return server_failure(ErrorCode::Internal);
    };
    if let Err(denial) = state.config.registration.ip.check(&[Subject::Ip(ip)]) {
        return registration_denial(denial.code);
    }
    let tags = state
        .config
        .keys
        .labelled_hmac_candidates(b"oauth-dcr-source@1", ip.to_string().as_bytes());
    request.extensions_mut().insert(RegistrationSource(tags));
    next.run(request).await
}

fn registration_denial(code: ErrorCode) -> Response {
    if code == ErrorCode::RateLimited {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": code.as_str()})),
        )
            .into_response();
    }
    server_failure(code)
}

#[derive(Serialize)]
struct Metadata<'a> {
    issuer: &'a str,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    revocation_endpoint: String,
    revocation_endpoint_auth_methods_supported: [&'static str; 1],
    response_types_supported: [&'static str; 1],
    grant_types_supported: [&'static str; 2],
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: [&'static str; 1],
    scopes_supported: [&'static str; 5],
    authorization_response_iss_parameter_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id_metadata_document_supported: Option<bool>,
}

/// Compact, ordered RFC 8414 document for the mounted OAuth router.
pub fn metadata_document(issuer: &str, cimd_available: bool) -> String {
    serde_json::to_string(&Metadata {
        issuer,
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        registration_endpoint: format!("{issuer}{REGISTER}"),
        revocation_endpoint: format!("{issuer}{REVOKE}"),
        revocation_endpoint_auth_methods_supported: ["none"],
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        scopes_supported: SUPPORTED_SCOPES,
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: cimd_available.then_some(true),
    })
    .expect("metadata contains only strings and a bool")
}

async fn metadata(State(state): State<Arc<HttpState>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        metadata_document(&state.config.issuer, state.config.cimd().is_some()),
    )
        .into_response()
}

#[derive(Deserialize, Serialize)]
/// Supported metadata for a public authorization-code client.
pub(crate) struct PublicClientMetadata {
    /// The original callback strings persisted to the client registry.
    #[serde(default)]
    pub(crate) redirect_uris: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_auth_method")]
    token_endpoint_auth_method: Option<String>,
    #[serde(default = "default_grants")]
    grant_types: Vec<String>,
    #[serde(default = "default_response_types")]
    response_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
    #[serde(flatten, skip_serializing)]
    extensions: serde_json::Map<String, serde_json::Value>,
}

fn deserialize_auth_method<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn default_grants() -> Vec<String> {
    vec!["authorization_code".to_owned()]
}

fn default_response_types() -> Vec<String> {
    vec!["code".to_owned()]
}

impl PublicClientMetadata {
    /// Apply the same screening to dynamic and operator-managed public clients.
    pub(crate) fn validate(&self) -> Result<(), OAuthReason> {
        use OAuthReason as Reason;
        let grants: HashSet<_> = self.grant_types.iter().map(String::as_str).collect();
        if self.token_endpoint_auth_method.as_deref() != Some("none")
            || self.response_types != ["code"]
            || self
                .client_name
                .as_ref()
                .is_some_and(|name| name.chars().any(char::is_control))
            || grants.len() != self.grant_types.len()
            || !grants.contains("authorization_code")
            || grants
                .iter()
                .any(|grant| !matches!(*grant, "authorization_code" | "refresh_token"))
            || [
                "client_id",
                "client_secret",
                "client_secret_expires_at",
                "software_statement",
            ]
            .iter()
            .any(|key| self.extensions.contains_key(*key))
        {
            return Err(Reason::REGISTRATION_METADATA_INVALID);
        }
        let mut seen = HashSet::new();
        if self.redirect_uris.is_empty()
            || self
                .redirect_uris
                .iter()
                .any(|uri| !seen.insert(uri) || !public_client_callback(uri))
        {
            return Err(Reason::REGISTRATION_REDIRECT_INVALID);
        }
        Ok(())
    }
}

/// Shared screening for every callback in a public client's registration metadata.
pub fn public_client_callback(uri: &str) -> bool {
    oauth::public_registration_redirect(uri) && uri.parse::<Uri>().is_ok() && valid_callback(uri)
}

async fn register(
    State(state): State<Arc<HttpState>>,
    Extension(source): Extension<RegistrationSource>,
    body: Result<Json<PublicClientMetadata>, JsonRejection>,
) -> Response {
    let Ok(Json(mut metadata)) = body else {
        return refusal(OAuthReason::REGISTRATION_METADATA_INVALID);
    };
    // RFC 7591 §§2, 3.2.1: choose the public auth method for DCR and return the registered value.
    metadata
        .token_endpoint_auth_method
        .get_or_insert_with(|| "none".to_owned());
    if let Err(reason) = metadata.validate() {
        return refusal(reason);
    }
    let mut document = serde_json::json!(metadata);
    let client_id = uuid::Uuid::new_v4().to_string();
    match state
        .ports
        .client_registry
        .register_dynamic_client(DynamicClientRegistration {
            client_id: &client_id,
            redirect_uris: &metadata.redirect_uris,
            metadata: &document,
            source_tags: &source.0,
            budget: state.config.registration.budget,
        })
        .await
    {
        Ok(()) => {
            document["client_id"] = serde_json::Value::String(client_id);
            (StatusCode::CREATED, Json(document)).into_response()
        }
        Err(ErrorCode::InvalidInput) => refusal(OAuthReason::REGISTRATION_METADATA_INVALID),
        Err(code) => registration_denial(code),
    }
}

struct Params(Vec<(String, String)>);
impl Params {
    fn single(&self, key: &str) -> Result<Option<&str>, OAuthReason> {
        let mut values = self
            .0
            .iter()
            .filter(|(name, _)| name == key)
            .map(|(_, value)| value.as_str());
        let value = values.next();
        if values.next().is_some() {
            return Err(OAuthReason::CLIENT_UNKNOWN);
        }
        Ok(value)
    }

    // Token and revocation inputs retain their endpoint-specific missing-parameter errors.
    fn get(&self, key: &str) -> Option<&str> {
        self.single(key).ok().flatten()
    }

    fn authorize_request(&self) -> Result<AuthorizeRequest<'_>, OAuthReason> {
        Ok(AuthorizeRequest {
            client_id: self.single("client_id")?.unwrap_or_default(),
            redirect_uri: self.single("redirect_uri")?,
            response_type: self.single("response_type")?,
            code_challenge: self.single("code_challenge")?,
            code_challenge_method: self.single("code_challenge_method")?,
            resource: self.single("resource")?,
            scope: self.single("scope")?,
            state: self.single("state")?,
        })
    }

    fn code_request(&self) -> CodeExchangeRequest<'_> {
        CodeExchangeRequest {
            grant_type: self.get("grant_type"),
            client_id: self.get("client_id").unwrap_or_default(),
            redirect_uri: self.get("redirect_uri"),
            code_verifier: self.get("code_verifier"),
            resource: self.get("resource"),
        }
    }
}

async fn live_session(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<Option<VerifiedSession>, ErrorCode> {
    let Some(secret) = session_secret(headers) else {
        return Ok(None);
    };
    login::authenticate_session(state.login.as_ref(), &secret).await
}

fn session_secret(headers: &HeaderMap) -> Option<SessionSecret> {
    auth_pages::cookie_value(headers, SESSION_COOKIE_NAME)
        .and_then(SessionSecret::from_cookie_value)
}

async fn binding_browser_session(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<(VerifiedSession, SessionSecret), ErrorCode> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(ErrorCode::Forbidden);
    }
    let secret = session_secret(headers).ok_or(ErrorCode::Forbidden)?;
    let verified = login::authenticate_session(state.login.as_ref(), &secret)
        .await?
        .ok_or(ErrorCode::Forbidden)?;
    Ok((verified, secret))
}

async fn binding_post_session(
    state: &HttpState,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<(VerifiedSession, SessionSecret), ErrorCode> {
    if !auth_pages::same_origin(headers, &state.config.issuer) {
        return Err(ErrorCode::Forbidden);
    }
    let (session, secret) = binding_browser_session(state, headers).await?;
    if !verify_csrf(
        "POST",
        FetchSite::from_header(auth_pages::header_str(headers, FETCH_SITE_HEADER_NAME)),
        Some(csrf),
        &csrf_token(&state.config.keys, session.session_id),
    ) {
        return Err(ErrorCode::Forbidden);
    }
    Ok((session, secret))
}

async fn binding_page(State(state): State<Arc<HttpState>>, headers: HeaderMap) -> Response {
    let (session, _) = match binding_browser_session(&state, &headers).await {
        Ok(session) => session,
        Err(code) => return binding_failure(code),
    };
    let csrf = csrf_token(&state.config.keys, session.session_id);
    Html(format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Task customer binding</title>
<main><h1>Task customer binding</h1>
<form action="{BINDING_PAGE}" method="post">
<input type="hidden" name="csrf" value="{csrf}">
<label>Tenant ID <input name="tenant_id" required></label>
<label>Customer ID <input name="customer_id" required></label>
<label>Operation <select name="action"><option value="bind">Bind</option>
<option value="rebind">Change binding</option><option value="revoke">Revoke binding</option></select></label>
<label>Task IDs, separated by commas <textarea name="tasks" required></textarea></label>
<button type="submit">Review tasks</button></form></main></html>"#
    ))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingDraftForm {
    csrf: String,
    tenant_id: Uuid,
    customer_id: Uuid,
    action: CustomerBindingAction,
    tasks: String,
}

#[derive(Deserialize, Serialize)]
struct BindingTicket {
    session_id: Uuid,
    user_id: Uuid,
    receipt: CustomerBindingReceipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingConfirmForm {
    csrf: String,
    ticket: String,
    intent: String,
}

async fn prepare_binding(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    form: Result<Form<BindingDraftForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return auth_pages::forbidden();
    };
    let (verified, secret) = match binding_post_session(&state, &headers, &form.csrf).await {
        Ok(session) => session,
        Err(code) => return binding_failure(code),
    };
    let task_ids = form
        .tasks
        .split(',')
        .take(MAX_CUSTOMER_BINDING_TASKS + 1)
        .map(|id| id.trim().parse::<Uuid>())
        .collect::<Result<Vec<_>, _>>();
    let Ok(task_ids) = task_ids else {
        return binding_failure(ErrorCode::InvalidInput);
    };
    if task_ids.len() > MAX_CUSTOMER_BINDING_TASKS {
        return binding_failure(ErrorCode::InvalidInput);
    }
    let draft = CustomerBindingDraft {
        customer_id: form.customer_id,
        action: form.action,
        task_ids,
    };
    let session = CustomerBindingSession {
        verified,
        secret: &secret,
        policy: state.config.session_policy,
    };
    match state
        .ports
        .task_customer_confirmation
        .preview(session, form.tenant_id, draft, state.config.code_ttl)
        .await
    {
        Ok(CustomerBindingPreview::Ready(receipt)) => {
            show_binding_confirmation(&state, verified, receipt)
        }
        Ok(CustomerBindingPreview::Conflict { tasks }) => binding_conflicts(&tasks),
        Err(code) => binding_failure(code),
    }
}

fn show_binding_confirmation(
    state: &HttpState,
    session: VerifiedSession,
    receipt: CustomerBindingReceipt,
) -> Response {
    let ticket = BindingTicket {
        session_id: session.session_id.0,
        user_id: session.user_id.0,
        receipt,
    };
    let Ok(signed) = serde_json::to_string(&ticket) else {
        return server_failure(ErrorCode::Internal);
    };
    let token = state.config.keys.sign(&BINDING_LABEL, &signed);
    let intent = &ticket.receipt.intent;
    let Ok(intent_json) = serde_json::to_string(intent) else {
        return server_failure(ErrorCode::Internal);
    };
    let intent_json = html_text(&intent_json).replace('"', "&quot;");
    let csrf = csrf_token(&state.config.keys, session.session_id);
    let action = match intent.action {
        CustomerBindingAction::Bind => "Bind",
        CustomerBindingAction::Rebind => "Change binding",
        CustomerBindingAction::Revoke => "Revoke binding",
    };
    let tasks = intent
        .tasks
        .iter()
        .map(|task| {
            let old = task
                .expected_customer_id
                .map_or_else(|| "None".to_owned(), |id| id.to_string());
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{old}</td><td>{}</td><td>{}</td></tr>",
                task.task_id,
                task.project_id,
                task.workspace_id,
                task.task_version,
                task.binding_version
            )
        })
        .collect::<String>();
    let ids = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    Html(format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Confirm task customer binding</title>
<main><h1>Confirm task customer binding</h1>
<dl><dt>Operation</dt><dd>{action}</dd><dt>Tenant ID</dt><dd>{}</dd>
<dt>Customer ID</dt><dd>{}</dd><dt>Confirmed identity IDs</dt><dd>{}</dd>
<dt>CUSTOMER role subject IDs</dt><dd>{}</dd></dl>
<table><thead><tr><th>Task</th><th>Project</th><th>Workspace</th><th>Current customer</th>
<th>Task version</th><th>Binding version</th></tr></thead><tbody>{tasks}</tbody></table>
<form action="{BINDING_CONFIRM}" method="post">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="ticket" value="{token}">
<input type="hidden" name="intent" value="{intent_json}">
<button type="submit">Confirm this batch</button></form></main></html>"#,
        intent.tenant_id, intent.customer_id, ids(&intent.identity_ids), ids(&intent.customer_role_ids)
    )).into_response()
}

async fn confirm_binding(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    form: Result<Form<BindingConfirmForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return auth_pages::forbidden();
    };
    let (verified, secret) = match binding_post_session(&state, &headers, &form.csrf).await {
        Ok(session) => session,
        Err(code) => return binding_failure(code),
    };
    let ticket = state
        .config
        .keys
        .verify(&BINDING_LABEL, &form.ticket)
        .ok()
        .and_then(|payload| serde_json::from_str::<BindingTicket>(&payload).ok());
    let Some(ticket) = ticket else {
        return auth_pages::forbidden();
    };
    if ticket.session_id != verified.session_id.0
        || ticket.user_id != verified.user_id.0
        || ticket.receipt.expires <= auth_pages::unix_now()
        || serde_json::from_str::<CustomerBindingIntent>(&form.intent)
            .ok()
            .as_ref()
            != Some(&ticket.receipt.intent)
    {
        return auth_pages::forbidden();
    }
    let session = CustomerBindingSession {
        verified,
        secret: &secret,
        policy: state.config.session_policy,
    };
    match state.ports.task_customer_confirmation.confirm(session, &ticket.receipt).await {
        Ok(CustomerBindingCommit::Applied) =>
            Html("<!doctype html><meta charset=utf-8><title>Batch applied</title><main><h1>Batch applied</h1></main>").into_response(),
        Ok(CustomerBindingCommit::Conflict { tasks }) => binding_conflicts(&tasks),
        Ok(CustomerBindingCommit::ReceiptUnavailable) => (
            StatusCode::CONFLICT, Html("<!doctype html><meta charset=utf-8><title>Receipt unavailable</title><main><h1>Receipt unavailable</h1><p>Review the task list again.</p></main>")
        ).into_response(),
        Err(code) => binding_failure(code),
    }
}

fn binding_conflicts(tasks: &[Uuid]) -> Response {
    let items = tasks
        .iter()
        .map(|task| format!("<li>{task}</li>"))
        .collect::<String>();
    (StatusCode::CONFLICT, Html(format!(
        "<!doctype html><meta charset=utf-8><title>Tasks changed</title><main><h1>Tasks changed</h1><p>Review the task list again.</p><ul>{items}</ul></main>"
    ))).into_response()
}

fn binding_failure(code: ErrorCode) -> Response {
    match code {
        ErrorCode::Forbidden | ErrorCode::NotFound => auth_pages::forbidden(),
        ErrorCode::InvalidInput => (
            StatusCode::BAD_REQUEST,
            Html("<!doctype html><meta charset=utf-8><title>Task list unavailable</title><main><h1>Task list unavailable</h1></main>"),
        ).into_response(),
        ErrorCode::Conflict => (StatusCode::CONFLICT, Html("<!doctype html><meta charset=utf-8><title>Review tasks again</title><main><h1>Review tasks again</h1></main>")).into_response(),
        _ => server_failure(code),
    }
}

fn human_console(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HUMAN_CONSOLE_HEADER,
        HeaderValue::from_static("explicit-only"),
    );
    response
}

fn human_console_status(status: StatusCode) -> Response {
    human_console((status, Html("<!doctype html><meta charset=utf-8><title>Query unavailable</title><main><h1>Query unavailable</h1></main>")).into_response())
}

fn reject_work_agent(headers: &HeaderMap) -> Option<Response> {
    headers
        .contains_key(header::AUTHORIZATION)
        .then(|| human_console_status(StatusCode::FORBIDDEN))
}

async fn cross_customer_query_page(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(denied) = reject_work_agent(&headers) {
        return denied;
    }
    let (session, _) = match binding_browser_session(&state, &headers).await {
        Ok(session) => session,
        Err(_) => return human_console_status(StatusCode::FORBIDDEN),
    };
    let csrf = csrf_token(&state.config.keys, session.session_id);
    human_console(
        Html(format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Cross-customer query</title>
<main><h1>Cross-customer query</h1>
<form action="{CROSS_CUSTOMER_QUERY}" method="post">
<input type="hidden" name="csrf" value="{csrf}">
<label>Tenant ID <input name="tenant_id" required></label>
<label>Customer IDs, separated by commas <input name="customer_ids"></label>
<label>Limit <input name="limit" value="{DEFAULT_CROSS_CUSTOMER_QUERY_LIMIT}"></label>
<label>Offset <input name="offset" value="0"></label>
<label><input type="checkbox" name="explicit_intent" value="{CROSS_CUSTOMER_QUERY_INTENT}" required> Confirm this explicit cross-customer read</label>
<button type="submit">Query</button></form></main></html>"#
        ))
        .into_response(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CrossCustomerQueryForm {
    csrf: String,
    tenant_id: Uuid,
    explicit_intent: String,
    #[serde(default)]
    customer_ids: String,
    limit: Option<u16>,
    offset: Option<u32>,
}

fn parse_customer_ids(raw: &str) -> Result<Vec<Uuid>, ErrorCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let ids = trimmed
        .split(',')
        .take(MAX_CROSS_CUSTOMER_QUERY_CUSTOMERS + 1)
        .map(|id| id.trim().parse::<Uuid>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorCode::InvalidInput)?;
    if ids.len() > MAX_CROSS_CUSTOMER_QUERY_CUSTOMERS {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(ids)
}

fn parse_cross_customer_form(
    form: CrossCustomerQueryForm,
) -> Result<(String, CrossCustomerQueryRequest), ErrorCode> {
    if form.explicit_intent != CROSS_CUSTOMER_QUERY_INTENT {
        return Err(ErrorCode::InvalidInput);
    }
    let limit = form.limit.unwrap_or(DEFAULT_CROSS_CUSTOMER_QUERY_LIMIT);
    let offset = form.offset.unwrap_or(0);
    if limit == 0
        || limit > MAX_CROSS_CUSTOMER_QUERY_LIMIT
        || offset > MAX_CROSS_CUSTOMER_QUERY_OFFSET
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok((
        form.csrf,
        CrossCustomerQueryRequest {
            tenant_id: form.tenant_id,
            customer_ids: parse_customer_ids(&form.customer_ids)?,
            limit,
            offset,
        },
    ))
}

async fn cross_customer_query_submit(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    form: Result<Form<CrossCustomerQueryForm>, FormRejection>,
) -> Response {
    if let Some(denied) = reject_work_agent(&headers) {
        return denied;
    }
    let Ok(Form(form)) = form else {
        return human_console_status(StatusCode::BAD_REQUEST);
    };
    let (csrf, request) = match parse_cross_customer_form(form) {
        Ok(parsed) => parsed,
        Err(_) => return human_console_status(StatusCode::BAD_REQUEST),
    };
    let (verified, secret) = match binding_post_session(&state, &headers, &csrf).await {
        Ok(session) => session,
        Err(_) => return human_console_status(StatusCode::FORBIDDEN),
    };
    let session = CustomerBindingSession {
        verified,
        secret: &secret,
        policy: state.config.session_policy,
    };
    match state
        .ports
        .task_customer_confirmation
        .cross_customer_query(session, request)
        .await
    {
        Ok(page) => human_console(Json::<CrossCustomerQueryPage>(page).into_response()),
        Err(ErrorCode::InvalidInput) => human_console_status(StatusCode::BAD_REQUEST),
        Err(ErrorCode::Forbidden | ErrorCode::NotFound) => {
            human_console_status(StatusCode::FORBIDDEN)
        }
        Err(_) => human_console_status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

struct Authorization {
    request: ValidatedAuthorize,
    cimd: Option<Arc<CimdClient>>,
}

async fn validate(state: &HttpState, query: &str) -> Result<Authorization, Box<Response>> {
    let params = Params(
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect(),
    );
    let request = params
        .authorize_request()
        .map_err(|reason| Box::new(refusal(reason)))?;
    let registered = state
        .ports
        .exchange
        .lookup_client(request.client_id)
        .await
        .map_err(|code| Box::new(server_failure(code)))?;
    let unknown = || Box::new(refusal(OAuthReason::CLIENT_UNKNOWN));
    let cimd = if is_url_identifier(request.client_id) {
        let resolver = state.config.cimd().ok_or_else(unknown)?;
        if registered
            .as_ref()
            .is_some_and(|row| row.disabled_at.is_some() || row.kind != Some(ClientKind::Cimd))
        {
            return Err(unknown());
        }
        Some(
            resolver
                .resolve(request.client_id)
                .await
                .map_err(|_| unknown())?,
        )
    } else {
        None
    };
    let client = if let Some(cimd) = &cimd {
        Some(ClientView {
            redirect_uris: cimd.redirect_uris(),
            kind_recognized: true,
            disabled: false,
        })
    } else {
        registered.as_ref().map(|c| ClientView {
            redirect_uris: &c.redirect_uris,
            kind_recognized: c.kind.is_some() && c.kind != Some(ClientKind::Cimd),
            disabled: c.disabled_at.is_some(),
        })
    };
    let policy = OAuthPolicy {
        supported_scopes: &state.scopes,
        ..state.config.policy()
    };
    let result = oauth::authorize_request(&request, client.as_ref(), &policy);
    match result {
        Ok(request) if valid_callback(&request.redirect_uri) => Ok(Authorization { request, cimd }),
        Ok(_) => Err(Box::new(refusal(OAuthReason::REDIRECT_URI_INVALID))),
        Err(denied) => Err(Box::new(authorize_refusal(state, &denied))),
    }
}

fn valid_callback(target: &str) -> bool {
    Url::parse(target).is_ok_and(|url| {
        !url.query_pairs()
            .any(|(key, _)| matches!(key.as_ref(), "code" | "state" | "error" | "iss"))
    })
}

fn callback(
    state: &HttpState,
    target: &str,
    echo: Option<&str>,
    key: &str,
    value: &str,
) -> Response {
    let mut pairs = form_urlencoded::Serializer::new(String::new());
    pairs
        .append_pair(key, value)
        .append_pair("iss", &state.config.issuer);
    if let Some(echo) = echo {
        pairs.append_pair("state", echo);
    }
    let separator = if target.contains('?') { '&' } else { '?' };
    auth_pages::redirect(&format!("{target}{separator}{}", pairs.finish()), [])
}

fn authorize_refusal(state: &HttpState, denied: &oauth::AuthorizeRefusal) -> Response {
    if let Some(target) = denied
        .redirect_to
        .as_deref()
        .filter(|uri| valid_callback(uri))
        && let Some(row) = denied.refusal.reason.row()
    {
        return callback(
            state,
            target,
            denied.state.as_deref(),
            "error",
            row.wire_error,
        );
    }
    refusal(denied.refusal.reason)
}

fn consent_failure(code: ErrorCode) -> Response {
    match code {
        ErrorCode::Forbidden | ErrorCode::EntitlementRequired => auth_pages::forbidden(),
        _ => server_failure(code),
    }
}

async fn authorize(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    if query.len() > MAX_AUTH_QUERY {
        return refusal(OAuthReason::CLIENT_UNKNOWN);
    }
    let validated = match validate(&state, &query).await {
        Ok(validated) => validated,
        Err(response) => return *response,
    };
    let session = match live_session(&state, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return request_login(&state, &query),
        Err(code) => return server_failure(code),
    };
    let targets = match state
        .ports
        .chooser
        .candidates(
            session,
            &state.config.session_policy,
            validated.request.validated_client_id(),
        )
        .await
    {
        Ok(targets) => targets,
        Err(code) => return consent_failure(code),
    };
    show_consent(&state, &validated, session, &targets, query)
}

fn request_login(state: &HttpState, query: &str) -> Response {
    auth_pages::oauth_login_redirect(
        &state.config.keys,
        query,
        state.config.login_return_ttl.as_secs(),
    )
}

fn html_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn show_consent(
    state: &HttpState,
    authorization: &Authorization,
    session: VerifiedSession,
    targets: &BoundedSet<ConsentTarget>,
    query: String,
) -> Response {
    let validated = &authorization.request;
    let ttl = state.config.code_ttl.as_secs();
    let expires = auth_pages::unix_now().saturating_add(ttl);
    let csrf = csrf_token(&state.config.keys, session.session_id);
    let signed_page = ConsentTicket {
        expires,
        session_id: session.session_id.0,
        query,
        targets: targets
            .iter()
            .map(|(tenant, workspace)| (tenant.0, workspace.map(|id| id.0)))
            .collect(),
    };
    let Ok(payload) = serde_json::to_string(&signed_page) else {
        return server_failure(ErrorCode::Internal);
    };
    let ticket = state.config.keys.sign(&CONSENT_LABEL, &payload);
    let options = signed_page.targets.iter().map(|(tenant, workspace)| match workspace {
        Some(workspace) => format!(r#"<option value="{tenant}/{workspace}">Tenant {tenant}, workspace {workspace}</option>"#),
        None => format!(r#"<option value="{tenant}">Tenant {tenant}</option>"#),
    }).collect::<String>();
    let client = html_text(&validated.client_id);
    let client_details = authorization
        .cimd
        .as_ref()
        .map_or_else(String::new, |client| {
            let redirect = Url::parse(&validated.redirect_uri).ok();
            let host = redirect
                .as_ref()
                .and_then(Url::host_str)
                .unwrap_or_default();
            let warning = if redirect.as_ref().is_some_and(|url| url.scheme() == "http") {
                " Confirm this callback is running in the client on your device."
            } else {
                ""
            };
            format!(
                "<p>Client name: {}. Redirect host: {}.{warning}</p>",
                html_text(client.name()),
                html_text(host)
            )
        });
    let resource = html_text(&validated.resource);
    let scopes = html_text(&validated.scopes.join(", "));
    ([(header::CACHE_CONTROL, "no-store")], Html(format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Authorize client</title>
<main><h1>Authorize client</h1><p>{client} requests {scopes} on {resource}.</p>{client_details}
<form action="{AUTHORIZE}" method="post"><input type="hidden" name="ticket" value="{ticket}">
<input type="hidden" name="csrf" value="{csrf}">
<label>Connection target <select name="target" required>
<option value="" disabled selected>Choose a tenant or workspace</option>{options}</select></label>
<button type="submit" name="decision" value="allow">Allow</button>
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button></form></main></html>"#,
    )))
    .into_response()
}

#[derive(Deserialize)]
struct ConsentForm {
    ticket: String,
    csrf: String,
    decision: String,
    target: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ConsentTicket {
    expires: u64,
    session_id: Uuid,
    query: String,
    targets: Vec<(Uuid, Option<Uuid>)>,
}

impl ConsentTicket {
    fn select(&self, submitted: &str) -> Option<ConsentTarget> {
        let (tenant, workspace) = match submitted.split_once('/') {
            Some((tenant, workspace)) => (tenant.parse().ok()?, Some(workspace.parse().ok()?)),
            None => (submitted.parse().ok()?, None),
        };
        self.targets
            .contains(&(tenant, workspace))
            .then_some((TenantId(tenant), workspace.map(WorkspaceId)))
    }
}

fn consent_ticket(
    config: &OAuthHttpConfig,
    ticket: &str,
    session: VerifiedSession,
) -> Option<ConsentTicket> {
    let payload = config.keys.verify(&CONSENT_LABEL, ticket).ok()?;
    let page: ConsentTicket = serde_json::from_str(&payload).ok()?;
    (page.expires > auth_pages::unix_now() && page.session_id == session.session_id.0)
        .then_some(page)
}

async fn consent(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    form: Result<Form<ConsentForm>, FormRejection>,
) -> Response {
    if !auth_pages::same_origin(&headers, &state.config.issuer) {
        return auth_pages::forbidden();
    }
    let Ok(Form(form)) = form else {
        return auth_pages::forbidden();
    };
    let session = match live_session(&state, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return auth_pages::forbidden(),
        Err(code) => return server_failure(code),
    };
    if !verify_csrf(
        "POST",
        FetchSite::from_header(auth_pages::header_str(&headers, FETCH_SITE_HEADER_NAME)),
        Some(&form.csrf),
        &csrf_token(&state.config.keys, session.session_id),
    ) {
        return auth_pages::forbidden();
    }
    let Some(page) = consent_ticket(&state.config, &form.ticket, session) else {
        return auth_pages::forbidden();
    };
    let authorization = match validate(&state, &page.query).await {
        Ok(authorization) => authorization,
        Err(response) => return *response,
    };
    let request = &authorization.request;
    match form.decision.as_str() {
        "deny" => authorize_refusal(
            &state,
            &oauth::AuthorizeRefusal {
                refusal: oauth::OAuthRefusal::of(OAuthReason::CONSENT_DENIED),
                redirect_to: Some(request.redirect_uri.clone()),
                state: request.state.clone(),
            },
        ),
        "allow" => match form
            .target
            .as_deref()
            .and_then(|target| page.select(target))
        {
            Some(target) => allow_consent(&state, session, target, &authorization).await,
            None => auth_pages::forbidden(),
        },
        _ => auth_pages::forbidden(),
    }
}

async fn allow_consent(
    state: &HttpState,
    session: VerifiedSession,
    target: ConsentTarget,
    authorization: &Authorization,
) -> Response {
    let request = &authorization.request;
    match state
        .ports
        .chooser
        .issue_code(
            session,
            &state.config.session_policy,
            target,
            request,
            &state.config.policy(),
            authorization.cimd.as_deref(),
        )
        .await
    {
        Ok(code) => callback(
            state,
            &request.redirect_uri,
            request.state.as_deref(),
            "code",
            &code,
        ),
        Err(code) => consent_failure(code),
    }
}

async fn revoke(
    State(state): State<Arc<HttpState>>,
    form: Result<Form<Vec<(String, String)>>, FormRejection>,
) -> Response {
    let Ok(Form(values)) = form else {
        return refusal(OAuthReason::CLIENT_UNKNOWN);
    };
    let params = Params(values);
    let (Some(client), Some(token)) = (params.get("client_id"), params.get("token")) else {
        return refusal(OAuthReason::CLIENT_UNKNOWN);
    };
    if client.is_empty() || token.is_empty() {
        return refusal(OAuthReason::CLIENT_UNKNOWN);
    }
    match state
        .ports
        .exchange
        .revoke_token(&state.config.keys, client, token)
        .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(code) => server_failure(code),
    }
}

async fn token(
    State(state): State<Arc<HttpState>>,
    form: Result<Form<Vec<(String, String)>>, FormRejection>,
) -> Response {
    let params = Params(form.map_or_else(|_| vec![], |Form(values)| values));
    let result = match params.get("grant_type") {
        Some("refresh_token") => {
            let Ok(resource) = params.single("resource") else {
                return refusal(OAuthReason::REFRESH_RESOURCE_MISMATCH);
            };
            state
                .ports
                .exchange
                .refresh_token(
                    &state.config.policy(),
                    RefreshRequest {
                        client_id: params.get("client_id").unwrap_or_default(),
                        resource,
                    },
                    params.get("refresh_token"),
                )
                .await
        }
        _ => {
            // RFC 8707 §2.2: each token here is usable at exactly one resource.
            if params.single("resource").is_err() {
                return refusal(OAuthReason::CODE_RESOURCE_MISMATCH);
            }
            state
                .ports
                .exchange
                .exchange_code(
                    &state.config.policy(),
                    params.code_request(),
                    params.get("code"),
                )
                .await
        }
    };
    match result {
        Ok(Ok(tokens)) => success(
            &state.config,
            &tokens.access,
            &tokens.refresh,
            tokens.observed_at,
        ),
        Ok(Err(reason)) => refusal(reason),
        Err(code) => server_failure(code),
    }
}

fn refusal(reason: OAuthReason) -> Response {
    let Some(row) = reason.row() else {
        return server_failure(ErrorCode::Internal);
    };
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": row.wire_error})),
    )
        .into_response()
}

fn server_failure(code: ErrorCode) -> Response {
    let status = if code == ErrorCode::DependencyUnavailable {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, Json(serde_json::json!({"error": SERVER_ERROR}))).into_response()
}

fn success(
    config: &OAuthHttpConfig,
    access: &AccessTerms,
    refresh: &str,
    now: OffsetDateTime,
) -> Response {
    Json(serde_json::json!({"access_token": config.keys.sign(&ACCESS_TOKEN_LABEL, &oauth::access_token_payload(access)),
        "token_type": "Bearer", "expires_in": (access.expires_at - now).whole_seconds().max(1),
        "refresh_token": refresh, "scope": access.scopes.join(" ")})).into_response()
}
