//! `gateway::guard` — §83: one business admission path for every canonical MCP operation.
//! Depends-on: crates=[async-trait, hex, humaux-application, humaux-domain, humaux-protocol, humaux-telemetry, serde, serde_json, sha2, time, tokio, uuid]; services=[]; env=[]; modules=[application::signed_token, application::bearer, application::read_quota, application::independent_audit, application::lifecycle_execution, application::remember, application::supersede, domain::affect, domain::audit, domain::confirm, domain::error, domain::identity, domain::ids, domain::selection, domain::subject, gateway::auth, gateway::bootstrap, gateway::limiter, gateway::route_cache, protocol::edge, protocol::mcp, protocol::mcp_catalog, telemetry::admission, telemetry::cache, telemetry::metrics]
//! Called-by: [gateway::admission, gateway::auth_pages, gateway::billing_webhook, gateway::bootstrap, gateway::main, gateway::mcp_application, gateway::memory, gateway::oauth_http, gateway::recall, gateway::status, tests, gateway::artifact]
//! Invariants: [no path mints and accepts in one call; transport owns HTTP validation only; this layer is the sole place that authenticates, authorizes and admits a request, so an operation that bypasses it is a bug, not a variant path]
//! Spec: Baseline §83; §52.1; ADR-0018; ADR-0028; ADR-0030; ADR-0054; ADR-0065 D-D; ADR-0125
//!
//! Transport owns HTTP validation; this layer owns authentication through finalization.

use humaux_application::bearer::VerifiedAccess;
use humaux_application::independent_audit::{
    AuditIdentity, IndependentAuditStore, record_independent_audit,
};
use humaux_application::lifecycle_execution::LifecycleConfirmation;
use humaux_application::read_quota::{
    self, ChargePolicy, ReadQuotaStore, ReadReservationRequest, ReservationLease,
};
use humaux_application::remember::{
    AtomicRememberRequest, AtomicRememberResult, ReceiptRateAdmission, ReceiptWriteError,
    RememberCommand, SourcedPutError,
};
use humaux_application::signed_token::TokenKeys;
use std::{
    collections::BTreeMap,
    future::Future,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use humaux_domain::{
    affect::AffectWriteOp,
    audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction, SYSTEM_TENANT_ID},
    confirm::{ConfirmToken, DestructiveOp, RISK_TAG_CONFIRMATION_MINTED},
    error::ErrorCode,
    identity::{AuthorizationScope, PrincipalId},
    ids::WorkspaceId,
    subject::SubjectWriteOp,
};
use humaux_protocol::{
    edge::{
        Cidr, ClientNetworkIdentity, IpPolicyDecision, IpPolicyInput, TrustedProxyConfig,
        build_client_network_identity, evaluate_ip_policy,
    },
    mcp::{McpHttpContext, McpOperation, ToolName},
    mcp_catalog::{LaunchOperationDescriptor, MeterKind, OperationDescriptor},
};
use humaux_telemetry::metrics::{Family, families, write_family};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::limiter::{Limiter, RatePolicy, Subject};

use crate::auth::{
    AuthenticatedBearer, BatchTouch, CredentialScope, MIN_BATCH_TOUCH_SECONDS, TouchThrottle,
    parse_bearer_header,
};

use crate::route_cache::CredentialRouteCache;

/// Explicit bootstrap policy. Empty CIDR lists mean the operator has imposed no such
/// network restriction; they never replace credential authentication or scoped grants.
pub struct GuardSettings {
    pub credential_pepper: Vec<u8>,
    /// ADR-0059 D-H: the previous pepper while a rotation window is open, `None` otherwise.
    pub credential_pepper_previous: Option<Vec<u8>>,
    pub trusted_proxies: TrustedProxyConfig,
    pub global_denylist: Vec<Cidr>,
    pub global_emergency_allowlist: Vec<Cidr>,
    pub tenant_network: BTreeMap<Uuid, TenantNetworkPolicy>,
    pub rates: GuardRatePolicies,
    /// Registered IP / credential / user / account / operation subject caps (§78.1; ADR-0100).
    pub rate_max_subjects: [usize; 5],
    pub reservation_ttl: Duration,
    pub handler_timeout: Duration,
    pub finalize_timeout: Duration,
    pub replay_ttl: Duration,
}

pub struct TenantNetworkPolicy {
    pub denylist: Vec<Cidr>,
    pub allowlist: Vec<Cidr>,
}

pub struct GuardRatePolicies {
    pub preauth_ip: RatePolicy,
    pub credential: RatePolicy,
    pub user: RatePolicy,
    pub tenant: RatePolicy,
    pub operation: RatePolicy,
    /// ADR-0065 D-D: `HUMAUX_GATEWAY_RATE_LOCK_TIMEOUT_MS`, the bound on a rate-bucket lock wait.
    pub lock_timeout: Duration,
    /// ADR-0065 D-E: `HUMAUX_GATEWAY_RATE_PREAUTH_IPV6_PREFIX_BITS`, the IPv6 prefix a pre-auth client is keyed by.
    pub preauth_ipv6_prefix_bits: u8,
}

/// A handler receives an already narrowed resource route, not credential material.
#[derive(Clone)]
pub struct AuthorizedRequest {
    authorization: AuthorizationScope,
    authorization_epoch: i64,
    authorization_filter: Option<WorkspaceId>,
    workspace_id: Option<WorkspaceId>,
    request_id: Uuid,
}

pub(crate) struct StartupOAuthProof<'a> {
    keys: &'a TokenKeys,
    token: &'a str,
    resource: &'a str,
}

impl StartupOAuthProof<'_> {
    pub(crate) fn verify(&self, checked_at: OffsetDateTime) -> Result<VerifiedAccess, ErrorCode> {
        VerifiedAccess::verify(self.keys, self.token, self.resource, checked_at)
    }
}

impl AuthorizedRequest {
    pub fn authorization(&self) -> &AuthorizationScope {
        &self.authorization
    }
    pub(crate) fn authorization_epoch(&self) -> i64 {
        self.authorization_epoch
    }
    pub fn workspace_id(&self) -> Option<WorkspaceId> {
        self.workspace_id
    }
    pub fn request_id(&self) -> Uuid {
        self.request_id
    }
}

/// Operational counters only. They are never an authority for rate limits or billing.
/// Every label value is a `&'static str` from this module or a closed protocol/error enum, in the
/// order of its family's §41.2 label list (ADR-0061 D-A).
#[derive(Default)]
pub struct GuardMetrics {
    counters: Mutex<BTreeMap<(&'static str, Vec<&'static str>), u64>>,
}

/// The six guard families, in render order (ADR-0061 D-C).
const GUARD_FAMILIES: [&Family; 6] = [
    &families::HUMAUX_MCP_REQUESTS_TOTAL,
    &families::MCP_AUTH_ATTEMPTS_TOTAL,
    &families::MCP_AUTHZ_DENIED_TOTAL,
    &families::MCP_QUOTA_RESERVATIONS_TOTAL,
    &families::MCP_BMO_CONSUMED_TOTAL,
    &families::RATE_LIMIT_REJECTED_TOTAL,
];

/// Every `ToolName` (protocol keeps its own list private); the exhaustive match in
/// `tools_list_every_variant_once` makes a new variant a compile error until it is added here (§78.2).
const TOOLS: [ToolName; 9] = [
    ToolName::Remember,
    ToolName::Recall,
    ToolName::Memory,
    ToolName::Context,
    ToolName::Continuity,
    ToolName::Artifact,
    ToolName::Code,
    ToolName::Coordinate,
    ToolName::ExperienceLookup,
];

/// The closed value set of each label of `f`, in label order (ADR-0061 D-A seeding rule). The
/// values are exactly what this module's `increment` calls pass.
fn label_values(f: &Family) -> Vec<Vec<&'static str>> {
    let error_codes = || ErrorCode::ALL.iter().map(|c| c.as_str());
    match f.name {
        "humaux_mcp_requests_total" => vec![
            TOOLS.iter().map(|t| t.as_str()).collect(),
            std::iter::once("ok").chain(error_codes()).collect(),
            vec![PLAN_CLASS],
        ],
        // §41.2 frozen `result` set; `flow` has one authenticate path (`authenticate`).
        "mcp_auth_attempts_total" => vec![
            vec!["ok", "bad_credential", "expired", "locked"],
            vec![AUTH_FLOW],
        ],
        "mcp_authz_denied_total" => vec![error_codes().collect()],
        "mcp_quota_reservations_total" => vec![vec!["ok", "denied"]],
        "mcp_bmo_consumed_total" => vec![vec![PLAN_CLASS]],
        "rate_limit_rejected_total" => {
            vec![vec![
                "ip",
                "credential",
                "user",
                "tenant",
                "operation",
                "capacity",
            ]]
        }
        other => unreachable!("{other} is not a guard family"),
    }
}

/// Every combination of the per-label value sets.
fn combinations(sets: &[Vec<&'static str>]) -> Vec<Vec<&'static str>> {
    sets.iter().fold(vec![Vec::new()], |acc, set| {
        acc.iter()
            .flat_map(|prefix| {
                set.iter().map(move |v| {
                    let mut next = prefix.clone();
                    next.push(*v);
                    next
                })
            })
            .collect()
    })
}

/// ADR-0078 Q10: the wired `coordinate.task_*` operation keys [`GatewayGuard::run_local_write`] admits; the same five
/// literals as `mcp_application`'s dispatch arms, which `xtask architecture-check` reads.
const COORDINATE_TASK_KEYS: [&str; 5] = [
    "coordinate.task_submit",
    "coordinate.task_claim",
    "coordinate.task_heartbeat",
    "coordinate.task_complete",
    "coordinate.task_fail",
];

/// Its own narrow admitted-write set (ADR-0094 D-A): `continuity.publish` writes project continuity, which is neither
/// a memory write nor a coordination write, so it is never folded into either closed list above.
const CONTINUITY_PUBLISH_KEYS: [&str; 1] = ["continuity.publish"];
// §41.2: plan classes are not modelled yet; every call is `unclassified` (guard.rs record sites).
const PLAN_CLASS: &str = "unclassified";
const AUTH_FLOW: &str = "service_credential";

impl GuardMetrics {
    fn increment(&self, family: &Family, values: &[&'static str]) {
        debug_assert_eq!(values.len(), family.labels.len(), "{}", family.name);
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let count = counters.entry((family.name, values.to_vec())).or_default();
        *count = count.saturating_add(1);
    }

    /// The six guard families seeded over their closed label sets, plus any recorded combination
    /// outside them, through `write_family` (ADR-0061 D-A, D-C); then the gateway's admission family, whose one
    /// counter lives in `telemetry::admission` (ADR-0065 D-C).
    pub fn render(&self, out: &mut String) {
        let counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        for family in GUARD_FAMILIES {
            let mut series: BTreeMap<Vec<&'static str>, u64> = combinations(&label_values(family))
                .into_iter()
                .map(|values| (values, 0))
                .collect();
            for ((name, values), count) in counters.iter() {
                if *name == family.name {
                    series.insert(values.clone(), *count);
                }
            }
            let samples: Vec<(&[&'static str], f64)> = series
                .iter()
                .map(|(values, count)| (values.as_slice(), *count as f64))
                .collect();
            write_family(out, family, &samples);
        }
        humaux_telemetry::admission::render(out);
        // ADR-0076 D-C: the §51 cache families are served by the process that owns the cache (M12 D2).
        humaux_telemetry::cache::render(out);
    }
}

/// Trusted, route-owned OAuth inputs and the request-local scope refusal signal.
pub trait OAuthRequestContext {
    /// The exact resource for the matched route, if it supports OAuth.
    fn expected_resource(&self) -> Option<&str>;

    /// Record a verified credential's missing operation scope for the HTTP response.
    fn mark_insufficient_scope(&self, required_scope: &str);
}

impl OAuthRequestContext for McpHttpContext {
    fn expected_resource(&self) -> Option<&str> {
        McpHttpContext::expected_resource(self)
    }

    fn mark_insufficient_scope(&self, required_scope: &str) {
        McpHttpContext::mark_insufficient_scope(self, required_scope);
    }
}

pub struct GatewayGuard {
    ports: GuardPorts,
    settings: GuardSettings,
    metrics: GuardMetrics,
    /// M02 D8: when a credential's `last_used_at` is written again; never consulted for a validity decision.
    touch: TouchThrottle,
    batch_touch: Option<BatchTouch>,
    route_cache: Option<Arc<CredentialRouteCache>>,
    limiter: Limiter,
    oauth_issuer: Option<(String, Arc<TokenKeys>)>,
}

pub(crate) struct GuardPorts {
    pub(crate) credentials: Arc<dyn GuardCredentials>,
    pub(crate) receipt_rate: Arc<dyn ReceiptRateAdmission>,
    pub(crate) quota: Arc<
        dyn ReadQuotaStore<Audit = AuditEvent, Reservation = crate::bootstrap::GuardReservation>,
    >,
    pub(crate) audit: Arc<dyn IndependentAuditStore>,
    pub(crate) confirmation_minter: ConfirmationMinter,
}

#[async_trait::async_trait]
pub(crate) trait GuardCredentials: Send + Sync {
    async fn authenticate_live(
        &self,
        header: &str,
        pepper: &[u8],
        previous_pepper: Option<&[u8]>,
        ip: IpAddr,
        now: SystemTime,
        cache: Option<&CredentialRouteCache>,
    ) -> Result<AuthenticatedBearer, ErrorCode>;

    async fn authenticate_access_token(
        &self,
        keys: &TokenKeys,
        token: &str,
        resource: &str,
        now: OffsetDateTime,
    ) -> Result<AuthenticatedBearer, ErrorCode>;

    async fn stamp(
        &self,
        throttle: &TouchThrottle,
        principal: PrincipalId,
        now: SystemTime,
    ) -> Result<(), ErrorCode>;

    fn batch_touch(&self, interval: Duration, seconds: i32) -> BatchTouch;
}

/// §33.10: persist a confirmation challenge and its finished audit in one commit.
pub(crate) type ConfirmationMinter = Box<
    dyn for<'a> Fn(
            ConfirmationMint<'a>,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<OffsetDateTime, ErrorCode>> + Send + 'a>,
        > + Send
        + Sync,
>;

/// ADR-0018 / ADR-0067: the mint binds the routed scope, target, nonce and optional intent.
pub(crate) struct ConfirmationMint<'a> {
    pub(crate) authorization: &'a AuthorizationScope,
    pub(crate) op: DestructiveOp,
    pub(crate) target_id: Uuid,
    pub(crate) successor_id: Option<Uuid>,
    pub(crate) ttl: Duration,
    pub(crate) nonce_sha256: [u8; 32],
    pub(crate) request_sha256: Option<[u8; 32]>,
    pub(crate) finished_audit: &'a AuditEvent,
}

struct AdmittedOperation {
    request: AuthorizedRequest,
    network: ClientNetworkIdentity,
    charge_policy: ChargePolicy,
    headless_workspace: Option<WorkspaceId>,
    oauth_access: bool,
}

/// Borrowed operation metadata derived exclusively from a schema-validated catalog descriptor.
/// Private to this module so no caller can fabricate admission metadata from raw arguments.
#[derive(Clone, Copy)]
struct GuardedOp<'a> {
    tool: &'static str,
    operation_key: &'a str,
    required_scope: &'a str,
    feature_key: &'a str,
    meter_kind: MeterKind,
}

impl<'a> GuardedOp<'a> {
    fn tool(self) -> &'static str {
        self.tool
    }

    fn operation_key(self) -> &'a str {
        self.operation_key
    }

    fn required_scope(self) -> &'a str {
        self.required_scope
    }

    fn feature_key(self) -> &'a str {
        self.feature_key
    }

    fn meter_kind(self) -> MeterKind {
        self.meter_kind
    }
}

impl<'a> From<&'a OperationDescriptor> for GuardedOp<'a> {
    fn from(descriptor: &'a OperationDescriptor) -> Self {
        Self {
            tool: descriptor.tool().as_str(),
            operation_key: descriptor.operation_key(),
            required_scope: descriptor.required_scope(),
            feature_key: descriptor.feature_key(),
            meter_kind: descriptor.meter_kind(),
        }
    }
}

impl<'a> From<&'a LaunchOperationDescriptor> for GuardedOp<'a> {
    fn from(descriptor: &'a LaunchOperationDescriptor) -> Self {
        Self {
            tool: descriptor.tool().as_str(),
            operation_key: descriptor.operation_key(),
            required_scope: descriptor.required_scope(),
            feature_key: descriptor.feature_key(),
            meter_kind: descriptor.meter_kind(),
        }
    }
}

struct ReadCompletion<'a, R> {
    reservation: Option<&'a R>,
    consume: bool,
    error: Option<ErrorCode>,
    defer_finished: bool,
}

pub(crate) type ReadPublication<'a, T> = Box<
    dyn FnOnce(
            AuthorizedRequest,
            T,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<T, ErrorCode>> + Send + 'a>>
        + Send
        + 'a,
>;

/// §33.10 rule 9 / ADR-0018: the shared precondition of every destructive action. The
/// dispatch arm names the closed operation and its target; the guard decides between
/// "mint and ask" (no token) and "hand the claim to a same-transaction consumer" (token).
pub(crate) struct ConfirmGate {
    pub op: DestructiveOp,
    pub target_id: Uuid,
    /// The operation's second argument, bound with the target (a confirmed `supersede C
    /// with B` can never execute as `supersede C with E`).
    pub successor_id: Option<Uuid>,
    pub presented: Option<ConfirmToken>,
    /// Server policy TTL (`HUMAUX_GATEWAY_CONFIRM_TOKEN_TTL_SECONDS`), never a literal.
    pub ttl: Duration,
    /// ADR-0067 D-J: the replacement intent digest a `memory.note_put` token binds; `None` for every other op.
    pub request_sha256: Option<[u8; 32]>,
}

/// Everything a confirmed write handler needs to run its one transaction. The claim is
/// consumed by the adapter inside that transaction (`confirm_token_repo::consume_in_txn`),
/// never here — that is what makes verify+consume+mutate atomic by construction.
pub(crate) struct ConfirmedWrite {
    pub request: AuthorizedRequest,
    pub claim: LifecycleConfirmation,
    pub request_fingerprint: String,
    pub reservation_ttl: Duration,
    /// §34.0.1 receipt replay window, for a confirmed write that keeps an idempotency receipt (ADR-0067 D-J).
    pub replay_ttl: Duration,
    pub finished_audit: AuditEvent,
}

/// ADR-0067 D-J: what a pre-mint check sees on a gate's first call — the admitted request and the facts a receipt read
/// needs. It runs after admission and before the token is minted.
pub(crate) struct PreMint {
    pub request: AuthorizedRequest,
    pub reservation_ttl: Duration,
    pub replay_ttl: Duration,
    pub finished_audit: AuditEvent,
}

/// D-B: the first call is a success-shaped result, not an error (§52.1 keeps 18 codes).
pub(crate) enum ConfirmedOutcome<T> {
    ConfirmationRequired {
        token: ConfirmToken,
        expires_at: OffsetDateTime,
    },
    Executed(T),
}

#[derive(Clone, Copy)]
enum WorkspaceAdmission {
    NarrowRequested,
    PreserveContinuityFilter,
}

/// §83: the MCP routes allowed to run an atomic remember transaction.
pub(crate) enum AtomicRememberOp {
    /// `remember.put`.
    Remember,
    /// The create leg of `memory.note_put`.
    NoteCreate,
}

impl AtomicRememberOp {
    fn operation_key(&self) -> &'static str {
        match self {
            Self::Remember => "remember.put",
            Self::NoteCreate => "memory.note_put",
        }
    }
}

impl GatewayGuard {
    /// §83: the composition root supplies the persistence ports.
    pub(crate) fn new(settings: GuardSettings, ports: GuardPorts) -> Result<Self, ErrorCode> {
        let execution_budget = settings
            .handler_timeout
            .checked_add(settings.finalize_timeout)
            .ok_or(ErrorCode::InvalidInput)?;
        if settings.credential_pepper.is_empty()
            || settings.trusted_proxies.max_forwarded_hops == 0
            || settings.handler_timeout.is_zero()
            || settings.finalize_timeout.is_zero()
            || settings.replay_ttl.is_zero()
            || settings.reservation_ttl <= execution_budget
        {
            return Err(ErrorCode::InvalidInput);
        }
        let r = &settings.rates;
        let limiter = Limiter::new(
            [r.preauth_ip, r.credential, r.user, r.tenant, r.operation],
            settings.rate_max_subjects,
        )?;
        Ok(Self {
            limiter,
            ports,
            settings,
            metrics: GuardMetrics::default(),
            touch: TouchThrottle::new(Duration::ZERO),
            batch_touch: None,
            route_cache: None,
            oauth_issuer: None,
        })
    }

    /// M02 D8 / §78.1: `HUMAUX_GATEWAY_CREDENTIAL_TOUCH_INTERVAL_SECONDS`, the least time between two `last_used_at`
    /// writes of one credential. Every request still reads and validates the credential. Without this call the
    /// interval is zero: every request writes the stamp, as before M02-2.
    pub fn with_credential_touch_interval(mut self, interval: Duration) -> Self {
        self.touch = TouchThrottle::new(interval);
        self
    }

    /// Install the same issuer and dedicated key ring the authorization server uses.
    pub fn with_oauth_issuer(mut self, issuer: String, keys: Arc<TokenKeys>) -> Self {
        self.oauth_issuer = Some((issuer, keys));
        self
    }

    /// The configured issuer for this guard's OAuth verifier.
    pub fn oauth_issuer(&self) -> Option<&str> {
        self.oauth_issuer
            .as_ref()
            .map(|(issuer, _)| issuer.as_str())
    }

    /// Enable the optional route region. It is consulted only for provisional routing.
    pub fn with_credential_route_cache(mut self, cache: Arc<CredentialRouteCache>) -> Self {
        self.route_cache = Some(cache);
        self
    }

    /// Enable one credential activity batch writer for this guard (ADR-0133).
    pub fn with_batched_credential_touch(mut self, interval: Duration) -> Result<Self, ErrorCode> {
        let seconds = i32::try_from(interval.as_secs()).map_err(|_| ErrorCode::InvalidInput)?;
        if interval.as_secs() < MIN_BATCH_TOUCH_SECONDS {
            return Err(ErrorCode::InvalidInput);
        }
        self.batch_touch = Some(self.ports.credentials.batch_touch(interval, seconds));
        Ok(self)
    }

    pub fn metrics(&self) -> &GuardMetrics {
        &self.metrics
    }

    pub(crate) fn enumeration_mac_key(&self) -> [u8; 32] {
        humaux_domain::selection::cursor_mac_key(&self.settings.credential_pepper)
    }

    fn network(&self, context: &McpHttpContext) -> ClientNetworkIdentity {
        self.network_of(context.peer_ip(), context.forwarded())
    }

    fn network_of(&self, peer_ip: IpAddr, forwarded: Option<&str>) -> ClientNetworkIdentity {
        build_client_network_identity(
            peer_ip,
            forwarded,
            &self.settings.trusted_proxies,
            None,
            None,
        )
    }

    /// The pre-auth bucket identity of a caller (§73.3): the one place the masked `Subject::Ip` is derived.
    fn ip_subject(&self, network: &ClientNetworkIdentity) -> Result<Subject, ErrorCode> {
        Subject::ip(
            network.client_ip,
            self.settings.rates.preauth_ipv6_prefix_bits,
        )
    }

    /// ADR-0125: the IP the pre-auth bucket would charge this caller, for the admission layer's fairness key. It is
    /// derived exactly as [`Self::preflight_peer`] derives it, so the two tiers always agree on who a caller is.
    pub fn bucket_ip(&self, peer_ip: IpAddr, forwarded: Option<&str>) -> Option<IpAddr> {
        let Subject::Ip(ip) = self.ip_subject(&self.network_of(peer_ip, forwarded)).ok()? else {
            return None;
        };
        Some(ip)
    }

    fn network_allowed(
        &self,
        network: &ClientNetworkIdentity,
        auth: Option<&AuthorizationScope>,
    ) -> bool {
        let tenant = auth.and_then(|auth| self.settings.tenant_network.get(&auth.tenant_id().0));
        matches!(
            evaluate_ip_policy(&IpPolicyInput {
                ip: network.client_ip,
                global_denylist: &self.settings.global_denylist,
                global_emergency_allowlist: &self.settings.global_emergency_allowlist,
                tenant_denylist: tenant.map(|p| p.denylist.as_slice()).unwrap_or(&[]),
                tenant_allowlist: tenant.map(|p| p.allowlist.as_slice()).unwrap_or(&[]),
                // authenticate_service_credential already checks the actual DB credential CIDRs.
                credential_allowed_cidrs: &[],
                region_asn_risk_tags: &network.risk_tags,
            }),
            IpPolicyDecision::Allow { .. }
        )
    }

    /// The one limiter path. A capacity denial marks `context` so `Retry-After` goes only on limiter capacity refusals
    /// (§67.2; ADR-0100); `/auth/*` has no `McpHttpContext` and passes `None`.
    // ponytail: /auth/* capacity refusals carry no Retry-After (no McpHttpContext); headers on admission refusals are tracked in #375
    fn rate(
        &self,
        context: Option<&McpHttpContext>,
        subjects: &[Subject],
    ) -> Result<(), ErrorCode> {
        self.limiter.check(subjects).map_err(|denial| {
            if let Some(context) = context.filter(|_| denial.scope == "capacity") {
                context.mark_capacity_denied();
            }
            if matches!(
                denial.code,
                ErrorCode::RateLimited | ErrorCode::DependencyUnavailable
            ) {
                self.metrics
                    .increment(&families::RATE_LIMIT_REJECTED_TOTAL, &[denial.scope]);
            }
            denial.code
        })
    }

    /// Authenticate the HTTP Bearer header against live facts, using a trusted route resource for OAuth.
    pub async fn authenticate_bearer(
        &self,
        authorization_header: Option<&str>,
        client_ip: IpAddr,
        context: &impl OAuthRequestContext,
    ) -> Result<AuthenticatedBearer, ErrorCode> {
        let header = authorization_header.ok_or(ErrorCode::Unauthorized)?;
        let raw = parse_bearer_header(header)?;
        // Service credentials have a dot separator. oauth-at@1 is hex and never contains one.
        if !raw.contains('.') {
            let oauth = self.oauth_proof(raw, context)?;
            return self
                .ports
                .credentials
                .authenticate_access_token(
                    oauth.keys,
                    oauth.token,
                    oauth.resource,
                    OffsetDateTime::now_utc(),
                )
                .await;
        }
        let now = SystemTime::now();
        let credential = self
            .ports
            .credentials
            .authenticate_live(
                header,
                &self.settings.credential_pepper,
                self.settings.credential_pepper_previous.as_deref(),
                client_ip,
                now,
                self.route_cache.as_deref(),
            )
            .await?;
        let principal = credential.identity().principal();
        match &self.batch_touch {
            Some(batch) => batch.stamp(principal, now).await?,
            None => {
                self.ports
                    .credentials
                    .stamp(&self.touch, principal, now)
                    .await?
            }
        }
        Ok(credential)
    }

    pub(crate) fn startup_oauth_proof<'a>(
        &'a self,
        context: &'a McpHttpContext,
    ) -> Result<StartupOAuthProof<'a>, ErrorCode> {
        let token = parse_bearer_header(context.authorization().ok_or(ErrorCode::Unauthorized)?)?;
        self.oauth_proof(token, context)
    }

    fn oauth_proof<'a>(
        &'a self,
        token: &'a str,
        context: &'a impl OAuthRequestContext,
    ) -> Result<StartupOAuthProof<'a>, ErrorCode> {
        let (_, keys) = self.oauth_issuer.as_ref().ok_or(ErrorCode::Unauthorized)?;
        let resource = context.expected_resource().ok_or(ErrorCode::Unauthorized)?;
        Ok(StartupOAuthProof {
            keys,
            token,
            resource,
        })
    }

    /// Narrow the verified bearer and preserve the distinction between scope and workspace refusals.
    pub fn authorize_bearer(
        credential: &AuthenticatedBearer,
        required_scope: &str,
        requested_workspace: Option<WorkspaceId>,
        context: &impl OAuthRequestContext,
    ) -> Result<AuthorizationScope, ErrorCode> {
        let scope = CredentialScope::parse(required_scope)?;
        credential.authorize_reporting_scope(scope, requested_workspace, || {
            context.mark_insufficient_scope(required_scope);
        })
    }

    async fn authenticate(
        &self,
        context: &McpHttpContext,
        network: &ClientNetworkIdentity,
    ) -> Result<AuthenticatedBearer, ErrorCode> {
        let result = self
            .authenticate_bearer(context.authorization(), network.client_ip, context)
            .await;
        self.metrics.increment(
            &families::MCP_AUTH_ATTEMPTS_TOTAL,
            &[
                if result.is_ok() {
                    "ok"
                } else {
                    "bad_credential"
                },
                AUTH_FLOW,
            ],
        );
        match &result {
            Ok(credential) => {
                self.audit(
                    context,
                    network,
                    Some(credential.identity()),
                    McpAuditAction::McpAuthLogin,
                    "protocol",
                    None,
                )
                .await?
            }
            Err(code) => {
                self.audit(
                    context,
                    network,
                    None,
                    McpAuditAction::McpAuthLogin,
                    "protocol",
                    Some(*code),
                )
                .await?
            }
        }
        result
    }

    /// Exactly once per HTTP request, before JSON-RPC parsing (including malformed RPC).
    pub async fn preflight(&self, context: &McpHttpContext) -> Result<(), ErrorCode> {
        self.preflight_peer(
            context.request_id(),
            context.peer_ip(),
            context.forwarded(),
            "protocol",
            Some(context),
        )
        .await
    }

    /// ADR-0125: the one pre-auth IP tier (network policy, then the `Subject::Ip` bucket) for any HTTP surface.
    /// `/mcp` reaches it through [`Self::preflight`] with its context, `/auth/*` directly with `None`; `surface` is the
    /// audit `resource_id`.
    pub async fn preflight_peer(
        &self,
        request_id: Uuid,
        peer_ip: IpAddr,
        forwarded: Option<&str>,
        surface: &str,
        context: Option<&McpHttpContext>,
    ) -> Result<(), ErrorCode> {
        let network = self.network_of(peer_ip, forwarded);
        let result = if !self.network_allowed(&network, None) {
            Err(ErrorCode::Forbidden)
        } else {
            self.rate(context, &[self.ip_subject(&network)?])
        };
        if let Err(code) = result {
            let event = self.audit_event_for(
                request_id,
                &network,
                None,
                McpAuditAction::McpRequestDenied,
                surface,
                Some(code),
            );
            self.record_audit(None, &event).await?;
        }
        result
    }

    /// Authenticated protocol/control traffic is rate-limited but has no BMO reservation.
    pub async fn protocol(
        &self,
        context: &McpHttpContext,
        operation: McpOperation,
    ) -> Result<(), ErrorCode> {
        if matches!(operation, McpOperation::Preflight) {
            return self.preflight(context).await;
        }
        let network = self.network(context);
        let credential = self.authenticate(context, &network).await?;
        let auth = credential.identity();
        let result = if !self.network_allowed(&network, Some(auth)) {
            Err(ErrorCode::Forbidden)
        } else {
            self.postauth_rate(context, auth, "protocol")
        };
        self.audit(
            context,
            &network,
            Some(auth),
            if result.is_ok() {
                McpAuditAction::McpRequestFinished
            } else {
                McpAuditAction::McpRequestDenied
            },
            "protocol",
            result.as_ref().err().copied(),
        )
        .await?;
        result
    }

    /// Preserve the §72.3 credential/user/account/operation coverage with zero PG rate I/O (ADR-0100).
    fn postauth_rate(
        &self,
        context: &McpHttpContext,
        auth: &AuthorizationScope,
        operation: &str,
    ) -> Result<(), ErrorCode> {
        let tenant = auth.tenant_id().0;
        let credential = auth.principal().0;
        let mut subjects = vec![Subject::Credential(tenant, credential)];
        if let Some(user) = auth.user_id() {
            subjects.push(Subject::User(tenant, user.0));
        }
        subjects.push(Subject::Account(tenant));
        subjects.push(Subject::Operation(tenant, credential, operation.to_owned()));
        self.rate(Some(context), &subjects)
    }

    pub(crate) fn rate_experience_lookup(
        &self,
        context: &McpHttpContext,
        tenant: Uuid,
        task: Uuid,
    ) -> Result<(), ErrorCode> {
        self.rate(
            Some(context),
            &[Subject::experience_lookup_task(tenant, task)],
        )
    }

    /// Only local reads with no external provider cost can use this entry.
    /// The fixed dispatch table must not send writes or provider calls here.
    pub(crate) async fn run_local_read<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        self.run_local_read_with_publication(
            context,
            operation,
            requested_workspace,
            raw_arguments,
            handler,
            None,
        )
        .await
    }

    pub(crate) async fn run_local_read_with_publication<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
        publication: Option<ReadPublication<'_, T>>,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            if !matches!(
                operation.operation_key(),
                "artifact.get"
                    | "artifact.search"
                    | "context.assemble"
                    | "memory.get"
                    | "memory.enumerate"
                    | "memory.grep"
            ) {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                publication,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Launch-candidate local read entry (ADR-0143): admits `artifact.status` (session_id locator)
    /// through the single `GatewayGuard` admission, rate, entitlement, BMO, and audit path.
    pub(crate) async fn run_launch_local_read<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &LaunchOperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            if operation.operation_key() != "artifact.status"
                || operation.required_scope() != "artifact:manage"
                || operation.meter_kind() != MeterKind::Ordinary
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                None,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    pub(crate) async fn recheck_read_scope(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        request: &AuthorizedRequest,
    ) -> Result<(), ErrorCode> {
        self.recheck_read_scope_op(context, GuardedOp::from(operation), request)
            .await
    }

    async fn recheck_read_scope_op(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        request: &AuthorizedRequest,
    ) -> Result<(), ErrorCode> {
        let network = self.network(context);
        let credential = self
            .authenticate_bearer(context.authorization(), network.client_ip, context)
            .await?;
        let current = Self::authorize_bearer(
            &credential,
            operation.required_scope(),
            request.authorization_filter,
            context,
        )?;
        if current != request.authorization
            || credential.authorization_epoch() != request.authorization_epoch
            || !self.network_allowed(&network, Some(&current))
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    /// A non-destructive admitted write (§6.1.3 / ADR-0028 D-F: the `SubjectWriteOp` registry
    /// ops — `memory.subject_register` / `memory.subject_link_key`; ADR-0078 Q10: the five
    /// `coordinate.task_*` ops; ADR-0094 D-A: `continuity.publish`). Same admission, rate,
    /// entitlement, BMO reservation/settlement and finished audit as a local read; no confirm gate
    /// because nothing is deleted, superseded or hidden. The handler owns its own transaction; an
    /// error there settles as a refused write (reservation released).
    pub(crate) async fn run_local_write<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            // ADR-0028 D-F / ADR-0030 D-C / ADR-0078 Q10 / ADR-0094 D-A: the closed non-destructive write sets (subject
            // registry ops, affect annotation, coordinate.task_*, continuity.publish) — never a generic "any write"
            // admission. The contract's `meter_kind` is the charge: a task op may be zeroControl
            // (heartbeat, §33), every other write is ordinary1.
            let key = operation.operation_key();
            let admissible =
                if CONTINUITY_PUBLISH_KEYS.contains(&key) || key == "artifact.create_upload" {
                    operation.meter_kind() == MeterKind::Ordinary
                } else if COORDINATE_TASK_KEYS.contains(&key) {
                    matches!(
                        operation.meter_kind(),
                        MeterKind::Ordinary | MeterKind::Zero
                    )
                } else {
                    (SubjectWriteOp::parse_operation_key(key).is_some()
                        || AffectWriteOp::parse_operation_key(key).is_some())
                        && operation.meter_kind() == MeterKind::Ordinary
                };
            if !admissible {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                None,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Launch-candidate local write entry (ADR-0143): admits `coordinate.handoff` and
    /// `coordinate.record_acceptance` through the single `GatewayGuard` admission, rate,
    /// entitlement, BMO, and audit path.
    pub(crate) async fn run_launch_local_write<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &LaunchOperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            let admissible = matches!(
                operation.operation_key(),
                "coordinate.handoff" | "coordinate.record_acceptance"
            ) && operation.required_scope() == "coordination:manage"
                && operation.meter_kind() == MeterKind::Ordinary;
            if !admissible {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                None,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    pub(crate) async fn run_artifact_transfer<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        workspace: WorkspaceId,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizationScope) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let network = self.network(context);
        let credential = self.authenticate(context, &network).await?;
        let scope =
            Self::authorize_bearer(&credential, "artifact:manage", Some(workspace), context)?;
        let operation = "artifact.create_upload";
        let result = match self
            .check_artifact_transfer_policy(context, &network, &scope)
            .await
        {
            Ok(()) => tokio::time::timeout(self.settings.handler_timeout, handler(scope.clone()))
                .await
                .unwrap_or(Err(ErrorCode::DependencyUnavailable)),
            Err(code) => Err(code),
        };
        self.audit(
            context,
            &network,
            Some(&scope),
            McpAuditAction::McpRequestFinished,
            operation,
            result.as_ref().err().copied(),
        )
        .await?;
        result
    }

    async fn check_artifact_transfer_policy(
        &self,
        context: &McpHttpContext,
        network: &ClientNetworkIdentity,
        scope: &AuthorizationScope,
    ) -> Result<(), ErrorCode> {
        if !self.network_allowed(network, Some(scope)) {
            return Err(ErrorCode::Forbidden);
        }
        self.postauth_rate(context, scope, "artifact.create_upload")?;
        let facts = self.ports.quota.policy_facts(scope).await?;
        read_quota::quota_policy(&facts, read_quota::BMO_ENTITLEMENT)?;
        Ok(())
    }

    /// Continuity keeps the raw optional workspace only as a database result filter. The
    /// credential binding still narrows the trusted scope, but the tool argument cannot take
    /// the generic pre-database `AuthorizationScope::narrow` path and disclose a 403 oracle.
    pub(crate) async fn run_continuity_read<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self
                .admit_with_workspace_policy(
                    context,
                    op,
                    requested_workspace,
                    WorkspaceAdmission::PreserveContinuityFilter,
                    None,
                )
                .await?;
            if operation.operation_key() != "continuity.get" {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                None,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Test-only admission seam for a trusted authn/authz result. The real HTTP path still
    /// authenticates the service credential; this helper only lets the unit test exercise the
    /// frozen multi-workspace scope through the same continuity read, reservation, and finalize
    /// path without adding a production injection point.
    #[cfg(test)]
    pub(crate) async fn run_continuity_read_with_trusted_scope<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        authorization: AuthorizationScope,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let mut admitted = self
                .admit_with_workspace_policy(
                    context,
                    op,
                    requested_workspace,
                    WorkspaceAdmission::PreserveContinuityFilter,
                    None,
                )
                .await?;
            admitted.request.authorization = authorization;
            if operation.operation_key() != "continuity.get" {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(
                context,
                op,
                raw_arguments,
                &admitted,
                |request, _| handler(request),
                None,
            )
            .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Authenticated retrieval read. External provider admission, persistent provider budget,
    /// egress authorization, and disclosure provenance remain inside the injected
    /// `EmbeddingProvider`; this guard owns request admission and ordinary BMO settlement.
    pub(crate) async fn run_retrieval_read<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        handler: F,
        publication: Option<ReadPublication<'_, T>>,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest, Instant) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            if !matches!(
                operation.operation_key(),
                "recall.search" | "experience_lookup.lookup"
            ) {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            self.read_admitted(context, op, raw_arguments, &admitted, handler, publication)
                .await
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// A local write, its BMO settlement and its success audit share one commit.
    /// An unknown commit outcome is resolved by replaying the same logical key.
    /// The fingerprint covers the exact wire arguments (§34.0.1); a replay is accounted for by the handler's receipt.
    #[allow(clippy::too_many_arguments)] // keep the authorization, route and write parameters explicit
    pub(crate) async fn run_atomic_remember<F, H>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        route: AtomicRememberOp,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        idempotency_key: String,
        prepare: F,
        handler: H,
    ) -> Result<AtomicRememberResult, SourcedPutError>
    where
        F: FnOnce(&AuthorizedRequest) -> Result<RememberCommand, ErrorCode>,
        H: AsyncFnOnce(
            &AuthorizedRequest,
            AtomicRememberRequest,
        ) -> Result<AtomicRememberResult, ReceiptWriteError>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self
                .admit_with_workspace_policy(
                    context,
                    op,
                    requested_workspace,
                    WorkspaceAdmission::NarrowRequested,
                    Some((route.operation_key(), idempotency_key.as_str())),
                )
                .await?;
            if operation.operation_key() != route.operation_key()
                || operation.meter_kind() != MeterKind::Ordinary
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await
                    .map_err(SourcedPutError::from);
            }
            let command = match prepare(&admitted.request) {
                Ok(command) => command,
                Err(code) => return Ok(self.denied(context, op, &admitted, code).await?),
            };
            let finished_audit = self.audit_event(
                context,
                &admitted.network,
                Some(admitted.request.authorization()),
                McpAuditAction::McpRequestFinished,
                operation.operation_key(),
                None,
            );
            let request = AtomicRememberRequest {
                request_id: context.request_id(),
                idempotency_key,
                request_fingerprint: hex::encode(Sha256::digest(raw_arguments.as_bytes())),
                workspace_id: admitted.request.workspace_id(),
                reservation_ttl: self.settings.reservation_ttl,
                replay_ttl: self.settings.replay_ttl,
                command,
                finished_audit,
            };
            let result = tokio::time::timeout(
                self.settings.handler_timeout,
                handler(&admitted.request, request),
            )
            .await
            .unwrap_or_else(|_| Err(ErrorCode::DependencyUnavailable.into()))
            .map_err(|error| Self::receipt_write_error(context, error));
            match &result {
                Ok(outcome) if !outcome.replayed => {
                    self.metrics
                        .increment(&families::MCP_QUOTA_RESERVATIONS_TOTAL, &["ok"]);
                    self.metrics
                        .increment(&families::MCP_BMO_CONSUMED_TOTAL, &[PLAN_CLASS]);
                }
                // A replay is a newly authenticated request, but never another business write/BMO.
                Ok(_) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        None,
                    )
                    .await?
                }
                Err(_) if context.request_key_retired() => {}
                Err(error) if error.code == ErrorCode::DependencyUnavailable => {
                    self.observe_unknown(context, op, &admitted).await;
                }
                Err(error) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        Some(error.code),
                    )
                    .await?
                }
            }
            result
        }
        .await;
        self.record_request(op, &result.as_ref().map_err(|error| error.code));
        result
    }

    pub(crate) fn receipt_write_error(
        context: &McpHttpContext,
        error: ReceiptWriteError,
    ) -> SourcedPutError {
        match error {
            ReceiptWriteError::Retired => context.mark_request_key_retired().into(),
            ReceiptWriteError::Refused(error) => error,
        }
    }

    /// A confirm-gated local write (§33.10 rule 9, ADR-0018). Same admission as every other
    /// route; the first call mints a token (one transaction: token row + finished audit, no
    /// other durable write, no BMO); the second call runs `handler` under the handler
    /// timeout with the claim it must consume in its own transaction. The token binds the
    /// routed workspace (ADR-0054): presented in another workspace it matches nothing (CONFLICT).
    pub(crate) async fn run_confirmed_write<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        gate: ConfirmGate,
        handler: F,
    ) -> Result<ConfirmedOutcome<T>, ErrorCode>
    where
        F: FnOnce(ConfirmedWrite) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        self.run_confirmed_write_checked(
            context,
            operation,
            requested_workspace,
            raw_arguments,
            gate,
            |_| std::future::ready(Ok(None)),
            handler,
        )
        .await
    }

    /// [`Self::run_confirmed_write`] with a pre-mint check (ADR-0067 D-J). On the first call `pre_mint` runs after
    /// admission and before any token exists: `Err(code)` is a denial with nothing minted (G26's note refusal, the
    /// replacement's CAS), `Ok(Some(done))` is a stored result answered without a token (a committed replacement's
    /// replay, audited as finished), `Ok(None)` mints as usual. The second call never runs it.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // the shared gate's six inputs plus the one hook; one linear admission
    pub(crate) async fn run_confirmed_write_checked<T, P, PFut, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        raw_arguments: &str,
        gate: ConfirmGate,
        pre_mint: P,
        handler: F,
    ) -> Result<ConfirmedOutcome<T>, ErrorCode>
    where
        P: FnOnce(PreMint) -> PFut,
        PFut: Future<Output = Result<Option<T>, ErrorCode>>,
        F: FnOnce(ConfirmedWrite) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let note_key = if gate.op == DestructiveOp::MemoryNoteReplace {
                #[derive(serde::Deserialize)]
                struct NoteReceiptKey {
                    idempotency_key: String,
                }

                let key: NoteReceiptKey =
                    serde_json::from_str(raw_arguments).map_err(|_| ErrorCode::InvalidInput)?;
                Some(key.idempotency_key)
            } else {
                None
            };
            let admitted = self
                .admit_with_workspace_policy(
                    context,
                    op,
                    requested_workspace,
                    WorkspaceAdmission::NarrowRequested,
                    note_key.as_deref().map(|key| ("memory.note_put", key)),
                )
                .await?;
            if DestructiveOp::parse_operation_key(operation.operation_key()) != Some(gate.op)
                || operation.meter_kind() != MeterKind::Ordinary
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            // D-A: a token binds to a real user; a headless credential cannot confirm.
            if admitted.request.authorization().user_id().is_none() {
                return self
                    .denied(context, op, &admitted, ErrorCode::Forbidden)
                    .await;
            }
            let finished_audit = self.audit_event(
                context,
                &admitted.network,
                Some(admitted.request.authorization()),
                McpAuditAction::McpRequestFinished,
                operation.operation_key(),
                None,
            );
            let Some(token) = gate.presented else {
                let checked = tokio::time::timeout(
                    self.settings.handler_timeout,
                    pre_mint(PreMint {
                        request: admitted.request.clone(),
                        reservation_ttl: self.settings.reservation_ttl,
                        replay_ttl: self.settings.replay_ttl,
                        finished_audit: finished_audit.clone(),
                    }),
                )
                .await
                .unwrap_or(Err(ErrorCode::DependencyUnavailable));
                match checked {
                    Ok(None) => {}
                    // A replay is a newly authenticated request, never another business write or BMO.
                    Ok(Some(done)) => {
                        self.audit(
                            context,
                            &admitted.network,
                            Some(admitted.request.authorization()),
                            McpAuditAction::McpRequestFinished,
                            operation.operation_key(),
                            None,
                        )
                        .await?;
                        return Ok(ConfirmedOutcome::Executed(done));
                    }
                    Err(code) if context.request_key_retired() => return Err(code),
                    Err(code) => return self.denied(context, op, &admitted, code).await,
                }
                // §77: the mint's finished audit must not read as an executed write.
                let mut mint_audit = finished_audit;
                mint_audit
                    .risk_tags
                    .push(RISK_TAG_CONFIRMATION_MINTED.to_owned());
                return match self.mint_confirmation(&admitted, &gate, &mint_audit).await {
                    Ok((token, expires_at)) => {
                        Ok(ConfirmedOutcome::ConfirmationRequired { token, expires_at })
                    }
                    Err(code) => self.denied(context, op, &admitted, code).await,
                };
            };
            let write = ConfirmedWrite {
                request: admitted.request.clone(),
                claim: LifecycleConfirmation {
                    op: gate.op,
                    target_id: gate.target_id,
                    successor_id: gate.successor_id,
                    nonce_sha256: token.sha256(),
                    request_sha256: gate.request_sha256,
                },
                request_fingerprint: hex::encode(Sha256::digest(raw_arguments.as_bytes())),
                reservation_ttl: self.settings.reservation_ttl,
                replay_ttl: self.settings.replay_ttl,
                finished_audit,
            };
            let result = tokio::time::timeout(self.settings.handler_timeout, handler(write))
                .await
                .unwrap_or(Err(ErrorCode::DependencyUnavailable));
            match &result {
                Ok(_) => {
                    self.metrics
                        .increment(&families::MCP_QUOTA_RESERVATIONS_TOTAL, &["ok"]);
                    self.metrics
                        .increment(&families::MCP_BMO_CONSUMED_TOTAL, &[PLAN_CLASS]);
                }
                Err(_) if context.request_key_retired() => {}
                Err(ErrorCode::DependencyUnavailable) => {
                    self.observe_unknown(context, op, &admitted).await;
                }
                Err(code) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        Some(*code),
                    )
                    .await?;
                }
            }
            result.map(ConfirmedOutcome::Executed)
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// ADR-0092 D-B / §33.10: prepare a frozen target after admission, then mint; never accept.
    pub(crate) async fn run_confirmed_write_prepared<T, P, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        ttl: Duration,
        evidence_closure: bool,
        prepare: P,
    ) -> Result<Option<(ConfirmToken, OffsetDateTime, Uuid, T)>, ErrorCode>
    where
        P: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<(Uuid, [u8; 32], T), ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, None).await?;
            let destructive = DestructiveOp::MemoryForget;
            let refused = if operation.operation_key() != destructive.operation_key()
                || operation.meter_kind() != MeterKind::Ordinary
            {
                Some(ErrorCode::DependencyUnavailable)
            } else {
                admitted
                    .request
                    .authorization()
                    .user_id()
                    .is_none()
                    .then_some(ErrorCode::Forbidden)
            };
            if let Some(code) = refused {
                return self.denied(context, op, &admitted, code).await;
            }
            let prepared = tokio::time::timeout(
                self.settings.handler_timeout,
                prepare(admitted.request.clone()),
            )
            .await
            .unwrap_or(Err(ErrorCode::DependencyUnavailable));
            let (target_id, intent, view) = match prepared {
                Ok(view) => view,
                Err(ErrorCode::Conflict) if evidence_closure => return Ok(None),
                Err(code) => return self.denied(context, op, &admitted, code).await,
            };
            let gate = ConfirmGate {
                op: destructive,
                target_id,
                successor_id: None,
                presented: None,
                ttl,
                request_sha256: Some(intent),
            };
            let mut audit = self.audit_event(
                context,
                &admitted.network,
                Some(admitted.request.authorization()),
                McpAuditAction::McpRequestFinished,
                operation.operation_key(),
                None,
            );
            audit
                .risk_tags
                .extend([RISK_TAG_CONFIRMATION_MINTED.into()]);
            match self.mint_confirmation(&admitted, &gate, &audit).await {
                Ok((token, expires)) => Ok(Some((token, expires, target_id, view))),
                Err(code) => self.denied(context, op, &admitted, code).await,
            }
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// D-B first call: mint the nonce, persist only its digest + the finished audit. ADR-0054
    /// D-C: the token binds the routed workspace — an admitted request without one (an unbound
    /// PAT on a confirm-gated op, whose schema carries no `workspace_id`) is refused before any
    /// row is written, with the code its second leg would answer.
    async fn mint_confirmation(
        &self,
        admitted: &AdmittedOperation,
        gate: &ConfirmGate,
        finished_audit: &AuditEvent,
    ) -> Result<(ConfirmToken, OffsetDateTime), ErrorCode> {
        let workspace = admitted
            .request
            .workspace_id()
            .ok_or(ErrorCode::DependencyUnavailable)?;
        let authorization = admitted.request.authorization().narrow(workspace)?;
        let token = humaux_application::supersede::mint_confirm_token();
        let minted = tokio::time::timeout(
            self.settings.handler_timeout,
            (self.ports.confirmation_minter)(ConfirmationMint {
                authorization: &authorization,
                op: gate.op,
                target_id: gate.target_id,
                successor_id: gate.successor_id,
                ttl: gate.ttl,
                nonce_sha256: token.sha256(),
                request_sha256: gate.request_sha256,
                finished_audit,
            }),
        )
        .await
        .unwrap_or(Err(ErrorCode::DependencyUnavailable))?;
        Ok((token, minted))
    }

    async fn observe_unknown(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        admitted: &AdmittedOperation,
    ) {
        // Timeout or a lost COMMIT acknowledgement does not prove rollback.
        // This observation is not a terminal business outcome; the receipt
        // remains authoritative when the client retries the same logical key.
        let mut observation = self.audit_event(
            context,
            &admitted.network,
            Some(admitted.request.authorization()),
            McpAuditAction::McpRequestOutcomeUnknown,
            operation.operation_key(),
            None,
        );
        observation.result = "UNKNOWN".to_owned();
        // An unavailable database may also prevent this observation. Never
        // replace the retryable unknown outcome with a purported failure.
        let _ = tokio::time::timeout(
            self.settings.finalize_timeout,
            self.record_audit(Some(admitted.request.authorization()), &observation),
        )
        .await;
    }

    /// Reservation lifetime used by `remember.begin_batch` quota claims.
    pub(crate) fn reservation_ttl(&self) -> Duration {
        self.settings.reservation_ttl
    }

    /// Admit `remember.begin_batch` without the ordinary one-unit read reservation.
    /// The handler owns the declared-count batch reservation on the runtime pool.
    pub(crate) async fn run_begin_batch<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, requested_workspace).await?;
            if operation.operation_key() != "remember.begin_batch"
                || operation.meter_kind() != MeterKind::BatchReservation
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            match handler(admitted.request.clone()).await {
                Ok(value) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        None,
                    )
                    .await?;
                    Ok(value)
                }
                Err(code) => self.denied(context, op, &admitted, code).await,
            }
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Admit `remember.put_batch` without a second BMO debit (§34.2 / §60 transaction B).
    /// Quota was prepaid at `remember.begin_batch`; this path authenticates, rate-limits,
    /// audits, and lets the handler redeem one ticket on the runtime pool.
    pub(crate) async fn run_put_batch<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, None).await?;
            if operation.operation_key() != "remember.put_batch"
                || operation.meter_kind() != MeterKind::BatchConsumption
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            match handler(admitted.request.clone()).await {
                Ok(value) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        None,
                    )
                    .await?;
                    Ok(value)
                }
                Err(code) => self.denied(context, op, &admitted, code).await,
            }
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Admit `remember.batch_status` as a zeroControl read: auth first, then no quota or rate debit.
    pub(crate) async fn run_batch_status<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        handler: F,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let op = GuardedOp::from(operation);
        let result = async {
            let admitted = self.admit(context, op, None).await?;
            if operation.operation_key() != "remember.batch_status"
                || operation.meter_kind() != MeterKind::Zero
            {
                return self
                    .denied(context, op, &admitted, ErrorCode::DependencyUnavailable)
                    .await;
            }
            match handler(admitted.request.clone()).await {
                Ok(value) => {
                    self.audit(
                        context,
                        &admitted.network,
                        Some(admitted.request.authorization()),
                        McpAuditAction::McpRequestFinished,
                        operation.operation_key(),
                        None,
                    )
                    .await?;
                    Ok(value)
                }
                Err(code) => self.denied(context, op, &admitted, code).await,
            }
        }
        .await;
        self.record_request(op, &result);
        result
    }

    /// Schema validity never silently turns an unimplemented action into a successful no-op.
    pub(crate) async fn reject_unsupported(
        &self,
        context: &McpHttpContext,
        operation: &OperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<(), ErrorCode> {
        self.reject_unsupported_op(context, GuardedOp::from(operation), requested_workspace)
            .await
    }

    /// Same fail-closed refusal path for unconfigured launch-candidate handlers.
    pub(crate) async fn reject_unsupported_launch(
        &self,
        context: &McpHttpContext,
        operation: &LaunchOperationDescriptor,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<(), ErrorCode> {
        self.reject_unsupported_op(context, GuardedOp::from(operation), requested_workspace)
            .await
    }

    async fn reject_unsupported_op(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<(), ErrorCode> {
        let result = async {
            let admitted = self.admit(context, operation, requested_workspace).await?;
            self.denied(
                context,
                operation,
                &admitted,
                ErrorCode::DependencyUnavailable,
            )
            .await
        }
        .await;
        self.record_request(operation, &result);
        result
    }

    fn record_request<T>(&self, operation: GuardedOp<'_>, result: &Result<T, ErrorCode>) {
        self.metrics.increment(
            &families::HUMAUX_MCP_REQUESTS_TOTAL,
            &[
                operation.tool(),
                result.as_ref().err().map(|e| e.as_str()).unwrap_or("ok"),
                PLAN_CLASS,
            ],
        );
    }

    async fn admit(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        requested_workspace: Option<WorkspaceId>,
    ) -> Result<AdmittedOperation, ErrorCode> {
        self.admit_with_workspace_policy(
            context,
            operation,
            requested_workspace,
            WorkspaceAdmission::NarrowRequested,
            None,
        )
        .await
    }

    async fn admit_with_workspace_policy(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        requested_workspace: Option<WorkspaceId>,
        workspace_policy: WorkspaceAdmission,
        receipt: Option<(&str, &str)>,
    ) -> Result<AdmittedOperation, ErrorCode> {
        let network = self.network(context);
        let credential = self.authenticate(context, &network).await?;
        let authorization_filter = match workspace_policy {
            WorkspaceAdmission::NarrowRequested => requested_workspace,
            WorkspaceAdmission::PreserveContinuityFilter => None,
        };
        let auth = match Self::authorize_bearer(
            &credential,
            operation.required_scope(),
            authorization_filter,
            context,
        ) {
            Ok(auth) => auth,
            Err(code) => {
                self.metrics
                    .increment(&families::MCP_AUTHZ_DENIED_TOTAL, &[code.as_str()]);
                self.audit(
                    context,
                    &network,
                    Some(credential.identity()),
                    McpAuditAction::McpScopeDenied,
                    operation.operation_key(),
                    Some(code),
                )
                .await?;
                return Err(code);
            }
        };
        let routed_workspace = match workspace_policy {
            WorkspaceAdmission::NarrowRequested => {
                requested_workspace.or(credential.bound_workspace_id())
            }
            WorkspaceAdmission::PreserveContinuityFilter => requested_workspace,
        };
        let request = AuthorizedRequest {
            authorization: auth,
            authorization_epoch: credential.authorization_epoch(),
            authorization_filter,
            workspace_id: routed_workspace,
            request_id: context.request_id(),
        };
        let policy_result = async {
            if !self.network_allowed(&network, Some(request.authorization())) {
                return Err(ErrorCode::Forbidden);
            }
            self.debit_after_receipt_check(context, operation, &request, receipt)
                .await?;
            let facts = self
                .ports
                .quota
                .policy_facts(request.authorization())
                .await?;
            let policy = read_quota::quota_policy(&facts, operation.feature_key())?;
            if operation.meter_kind() == MeterKind::BatchConsumption
                && operation.operation_key() != "remember.put_batch"
            {
                return Err(ErrorCode::DependencyUnavailable);
            }
            if operation.meter_kind() == MeterKind::BatchReservation
                && operation.operation_key() != "remember.begin_batch"
            {
                return Err(ErrorCode::DependencyUnavailable);
            }
            Ok(policy)
        }
        .await;
        match policy_result {
            Ok(charge_policy) => {
                let oauth_access = context
                    .authorization()
                    .is_some_and(|header| !header.contains('.'));
                Ok(AdmittedOperation {
                    request,
                    network,
                    charge_policy,
                    headless_workspace: credential
                        .workspace_read_only_pat()
                        .filter(|_| !oauth_access),
                    oauth_access,
                })
            }
            Err(code) if context.request_key_retired() => Err(code),
            Err(code) => {
                self.audit(
                    context,
                    &network,
                    Some(request.authorization()),
                    McpAuditAction::McpRequestDenied,
                    operation.operation_key(),
                    Some(code),
                )
                .await?;
                Err(code)
            }
        }
    }

    async fn debit_after_receipt_check(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        request: &AuthorizedRequest,
        receipt: Option<(&str, &str)>,
    ) -> Result<(), ErrorCode> {
        let debit = || {
            // `remember.batch_status` is zeroControl: read-only and charged neither quota nor rate.
            if operation.operation_key() == "remember.batch_status" {
                return Ok(());
            }
            self.postauth_rate(context, request.authorization(), operation.operation_key())
        };
        let Some((receipt_operation, key)) = receipt else {
            return debit();
        };
        if self
            .ports
            .receipt_rate
            .rate_if_receipt_active(
                request.authorization(),
                request.workspace_id(),
                receipt_operation,
                key,
                &debit,
            )
            .await?
        {
            return Err(context.mark_request_key_retired());
        }
        Ok(())
    }

    async fn denied<T>(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        admitted: &AdmittedOperation,
        code: ErrorCode,
    ) -> Result<T, ErrorCode> {
        self.audit(
            context,
            &admitted.network,
            Some(admitted.request.authorization()),
            McpAuditAction::McpRequestDenied,
            operation.operation_key(),
            Some(code),
        )
        .await?;
        Err(code)
    }

    async fn read_admitted<T, F, Fut>(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        raw_arguments: &str,
        admitted: &AdmittedOperation,
        handler: F,
        publication: Option<ReadPublication<'_, T>>,
    ) -> Result<T, ErrorCode>
    where
        F: FnOnce(AuthorizedRequest, Instant) -> Fut,
        Fut: Future<Output = Result<T, ErrorCode>>,
    {
        let store = self.ports.quota.as_ref();
        let reservation_started = Instant::now();
        let reservation = match self
            .reserve_read(store, context, operation, raw_arguments, admitted)
            .await
        {
            Ok(value) => value,
            Err(code) => return self.denied(context, operation, admitted, code).await,
        };
        let execution_started = Instant::now();
        let execution_limit = reservation
            .as_ref()
            .map(|r| {
                r.valid_for()
                    .saturating_sub(execution_started.duration_since(reservation_started))
                    .saturating_sub(self.settings.finalize_timeout)
                    .min(self.settings.handler_timeout)
            })
            .unwrap_or(self.settings.handler_timeout);
        let result = if execution_limit.is_zero() {
            Err(ErrorCode::Conflict)
        } else if let Some(deadline) = execution_started.checked_add(execution_limit) {
            tokio::time::timeout_at(deadline.into(), async {
                let result = handler(admitted.request.clone(), deadline).await;
                self.recheck_revocable_read(context, operation, admitted)
                    .await?;
                result
            })
            .await
            .unwrap_or(Err(ErrorCode::DependencyUnavailable))
        } else {
            Err(ErrorCode::DependencyUnavailable)
        };
        let consume = !execution_limit.is_zero() && admitted.charge_policy.consumes(&result);
        let defer_finished = consume
            && (admitted.oauth_access
                || admitted.headless_workspace.is_some()
                || (result.is_ok() && publication.is_some()));
        let completion = ReadCompletion {
            reservation: reservation.as_ref(),
            consume,
            error: result.as_ref().err().copied(),
            defer_finished,
        };
        let settled = self
            .finish_read(store, context, operation, admitted, completion)
            .await?;
        let result = if consume && !settled {
            Err(ErrorCode::Conflict)
        } else {
            result
        };
        if !defer_finished {
            return result;
        }
        // ADR-0142 H2: settlement and reference assembly can wait after admission.
        let result = if settled {
            self.publish_read(context, operation, admitted, result, publication)
                .await
        } else {
            result
        };
        tokio::time::timeout(
            self.settings.finalize_timeout,
            self.audit(
                context,
                &admitted.network,
                Some(admitted.request.authorization()),
                McpAuditAction::McpRequestFinished,
                operation.operation_key(),
                result.as_ref().err().copied(),
            ),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)??;
        result
    }

    async fn publish_read<T>(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        admitted: &AdmittedOperation,
        result: Result<T, ErrorCode>,
        publication: Option<ReadPublication<'_, T>>,
    ) -> Result<T, ErrorCode> {
        tokio::time::timeout(
            self.settings.finalize_timeout,
            self.recheck_revocable_read(context, operation, admitted),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)??;
        let value = result?;
        let Some(publish) = publication else {
            return Ok(value);
        };
        let value = publish(admitted.request.clone(), value).await?;
        tokio::time::timeout(
            self.settings.finalize_timeout,
            self.recheck_read_scope_op(context, operation, &admitted.request),
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)??;
        Ok(value)
    }

    async fn recheck_revocable_read(
        &self,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        admitted: &AdmittedOperation,
    ) -> Result<(), ErrorCode> {
        if admitted.oauth_access {
            return self
                .recheck_read_scope_op(context, operation, &admitted.request)
                .await;
        }
        let Some(workspace) = admitted.headless_workspace else {
            return Ok(());
        };
        let current = self
            .ports
            .credentials
            .authenticate_live(
                context.authorization().ok_or(ErrorCode::Unauthorized)?,
                &self.settings.credential_pepper,
                self.settings.credential_pepper_previous.as_deref(),
                admitted.network.client_ip,
                SystemTime::now(),
                None,
            )
            .await?;
        if current.workspace_read_only_pat() != Some(workspace)
            || current.authorize(CredentialScope::ContextRead, Some(workspace))?
                != *admitted.request.authorization()
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    async fn reserve_read<S: ReadQuotaStore<Audit = AuditEvent> + ?Sized>(
        &self,
        store: &S,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        raw_arguments: &str,
        admitted: &AdmittedOperation,
    ) -> Result<Option<S::Reservation>, ErrorCode> {
        if operation.meter_kind() == MeterKind::Zero {
            return Ok(None);
        }
        let event = self.audit_event(
            context,
            &admitted.network,
            Some(admitted.request.authorization()),
            McpAuditAction::McpQuotaReserved,
            operation.operation_key(),
            None,
        );
        let digest = hex::encode(Sha256::digest(raw_arguments.as_bytes()));
        let result = store
            .reserve(
                admitted.request.authorization(),
                ReadReservationRequest {
                    operation: operation.operation_key(),
                    fingerprint: &digest,
                    authorization_epoch: admitted.request.authorization_epoch(),
                    ttl: self.settings.reservation_ttl,
                    timeout: self.settings.finalize_timeout,
                },
                &event,
            )
            .await
            .map(Some);
        self.metrics.increment(
            &families::MCP_QUOTA_RESERVATIONS_TOTAL,
            &[if result.is_ok() { "ok" } else { "denied" }],
        );
        result
    }

    async fn finish_read<S: ReadQuotaStore<Audit = AuditEvent> + ?Sized>(
        &self,
        store: &S,
        context: &McpHttpContext,
        operation: GuardedOp<'_>,
        admitted: &AdmittedOperation,
        completion: ReadCompletion<'_, S::Reservation>,
    ) -> Result<bool, ErrorCode> {
        let event = self.audit_event(
            context,
            &admitted.network,
            Some(admitted.request.authorization()),
            if completion.defer_finished {
                McpAuditAction::McpQuotaConsumed
            } else {
                McpAuditAction::McpRequestFinished
            },
            operation.operation_key(),
            completion.error,
        );
        let settled = store
            .settle(
                admitted.request.authorization(),
                completion.reservation,
                completion.consume,
                &event,
                self.settings.finalize_timeout,
            )
            .await?;
        if settled && completion.reservation.is_some() && completion.consume {
            self.metrics
                .increment(&families::MCP_BMO_CONSUMED_TOTAL, &[PLAN_CLASS]);
        }
        Ok(settled)
    }
    async fn audit(
        &self,
        context: &McpHttpContext,
        network: &ClientNetworkIdentity,
        auth: Option<&AuthorizationScope>,
        action: McpAuditAction,
        operation: &str,
        error: Option<ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let event = self.audit_event(context, network, auth, action, operation, error);
        self.record_audit(auth, &event).await
    }

    async fn record_audit(
        &self,
        auth: Option<&AuthorizationScope>,
        event: &AuditEvent,
    ) -> Result<(), ErrorCode> {
        let identity = auth.map_or(AuditIdentity::System, |authorization| {
            AuditIdentity::Authorized {
                tenant_id: authorization.tenant_id(),
                user_id: authorization.user_id(),
            }
        });
        record_independent_audit(self.ports.audit.as_ref(), identity, event).await?;
        Ok(())
    }

    fn audit_event(
        &self,
        context: &McpHttpContext,
        network: &ClientNetworkIdentity,
        auth: Option<&AuthorizationScope>,
        action: McpAuditAction,
        operation: &str,
        error: Option<ErrorCode>,
    ) -> AuditEvent {
        self.audit_event_for(
            context.request_id(),
            network,
            auth,
            action,
            operation,
            error,
        )
    }

    fn audit_event_for(
        &self,
        request_id: Uuid,
        network: &ClientNetworkIdentity,
        auth: Option<&AuthorizationScope>,
        action: McpAuditAction,
        operation: &str,
        error: Option<ErrorCode>,
    ) -> AuditEvent {
        AuditEvent {
            event_id: AuditEventId::new(),
            ts: SystemTime::now(),
            tenant_id: auth
                .map(|auth| auth.tenant_id())
                .unwrap_or(SYSTEM_TENANT_ID),
            actor_type: if auth.is_some() {
                "SERVICE_CREDENTIAL"
            } else {
                "ANONYMOUS"
            }
            .to_owned(),
            actor_id: auth
                .map(|auth| auth.principal().0.to_string())
                .unwrap_or_else(|| "anonymous".to_owned()),
            action: action.as_str().to_owned(),
            resource_type: "MCP_OPERATION".to_owned(),
            resource_id: operation.to_owned(),
            result: error.map(|code| code.as_str()).unwrap_or("OK").to_owned(),
            request_id: request_id.to_string(),
            trace_id: request_id.to_string(),
            client_ip: network.client_ip.to_string(),
            user_agent_hash: String::new(),
            risk_tags: network.risk_tags.clone(),
            before_fingerprint: None,
            after_fingerprint: None,
            metadata: AuditMetadata::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exhaustive over `ToolName`: a new variant does not compile until it is placed in `TOOLS`.
    #[test]
    fn tools_list_every_variant_once() {
        let slot = |tool: ToolName| match tool {
            ToolName::Remember => 0,
            ToolName::Recall => 1,
            ToolName::Memory => 2,
            ToolName::Context => 3,
            ToolName::Continuity => 4,
            ToolName::Artifact => 5,
            ToolName::Code => 6,
            ToolName::Coordinate => 7,
            ToolName::ExperienceLookup => 8,
        };
        for (i, tool) in TOOLS.iter().enumerate() {
            assert_eq!(slot(*tool), i, "{tool:?}");
        }
    }

    fn series(out: &str, family: &str) -> Vec<String> {
        out.lines()
            .filter(|l| {
                l.starts_with(&format!("{family}{{")) || l.starts_with(&format!("{family} "))
            })
            .map(str::to_owned)
            .collect()
    }

    /// ADR-0061 D-A seeding: every guard family has HELP/TYPE and its full closed product at zero
    /// state, with exactly the §41.2 label keys. Fault: seed one family from an empty set ⇒ red.
    #[test]
    fn render_seeds_every_guard_family_over_its_closed_sets() {
        let mut out = String::new();
        GuardMetrics::default().render(&mut out);
        let expected = [
            ("humaux_mcp_requests_total", 9 * (ErrorCode::ALL.len() + 1)),
            ("mcp_auth_attempts_total", 4),
            ("mcp_authz_denied_total", ErrorCode::ALL.len()),
            ("mcp_quota_reservations_total", 2),
            ("mcp_bmo_consumed_total", 1),
            ("rate_limit_rejected_total", 6),
        ];
        for (family, n) in expected {
            assert!(
                out.contains(&format!("# TYPE {family} counter\n")),
                "{family}"
            );
            let lines = series(&out, family);
            assert_eq!(lines.len(), n, "{family}: {lines:?}");
            let f = GUARD_FAMILIES
                .iter()
                .find(|f| f.name == family)
                .expect("guard family");
            for line in &lines {
                let keys: Vec<&str> = line[family.len() + 1..line.find('}').expect("labels")]
                    .split(',')
                    .map(|kv| kv.split('=').next().expect("key"))
                    .collect();
                assert_eq!(keys, f.labels, "{line}");
                assert!(line.ends_with(" 0"), "{line}");
            }
        }
    }

    /// An increment lands on its seeded series, and a value outside the seed set still renders.
    #[test]
    fn increments_render_on_their_series() {
        let metrics = GuardMetrics::default();
        metrics.increment(&families::MCP_AUTHZ_DENIED_TOTAL, &["FORBIDDEN"]);
        metrics.increment(&families::MCP_AUTHZ_DENIED_TOTAL, &["FORBIDDEN"]);
        metrics.increment(&families::MCP_AUTH_ATTEMPTS_TOTAL, &["ok", AUTH_FLOW]);
        metrics.increment(&families::RATE_LIMIT_REJECTED_TOTAL, &["unseeded"]);
        let mut out = String::new();
        metrics.render(&mut out);
        assert!(
            out.contains("mcp_authz_denied_total{reason=\"FORBIDDEN\"} 2\n"),
            "{out}"
        );
        assert!(
            out.contains("mcp_auth_attempts_total{result=\"ok\",flow=\"service_credential\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("rate_limit_rejected_total{scope=\"unseeded\"} 1\n"),
            "{out}"
        );
        assert_eq!(series(&out, "rate_limit_rejected_total").len(), 7);
    }
}
