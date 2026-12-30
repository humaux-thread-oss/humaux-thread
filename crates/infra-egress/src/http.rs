//! `infra-egress::http` — ADR-0003 / §83.4 Layer 1A: external-egress HTTP transport.
//! Depends-on: crates=[async-trait, humaux-contracts, humaux-domain, humaux-infra-network, tokio, uuid, zeroize];
//!   services=[HTTP(loopback), HTTP(provider)];
//!   env=[HUMAUX_TEST_INFRA_EGRESS_ENV_CREDENTIAL_SOURCE_FAILS_CLOSED_WHEN_UNSET,
//!   HUMAUX_TEST_INFRA_EGRESS_ENV_CREDENTIAL_SOURCE_READS_A_SET_VARIABLE,
//!   HUMAUX_TEST_BILLING_FIXTURE_NOT_A_CREDENTIAL]; modules=[contracts::config_registry,
//!   domain::egress, domain::error, humaux-infra-network, infra-egress::resolver, infra-network::http]
//! Called-by: [billing-worker::creem_egress, infra-egress::raw, retrieval-provider::adapters, tests]
//! Invariants: [the only holder of a reqwest client for external destinations (built via infra-network, never
//!   Client::new here); non-HTTPS endpoints are refused; provider HTTP statuses map to typed ErrorCodes (401
//!   Unauthorized, 429 RateLimited, 5xx Transient)]
//! Spec: Baseline §7.4; ADR-0003; §19; §7.3; §73.5
//!
//! §19 DOD-028 limits the platform retrieval credential to embedding and rerank permits.
//! §71.2 isolates billing credentials by instance and requires an explicit method, auth header and host allowlist.
//! G80-3 confines raw HTTP client construction to infra-network so both egress layers share one factory.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use humaux_domain::egress::{
    AuthorizedEgressPayload, EgressPermit, ExternalCall, ExternalCallError, PrivateDataPurpose,
    ProcessorId,
};
use humaux_domain::error::ErrorCode;
use humaux_infra_network::http::ClientConfig;
use humaux_infra_network::reqwest;

use crate::resolver::{DEFAULT_PIN_TTL, SystemCheckedResolve, build_pinned_client};

/// §73.5 requires redacted debug output and zeroization for outbound credentials.
pub struct EgressSecret(zeroize::Zeroizing<String>);

impl EgressSecret {
    pub fn new(value: String) -> Self {
        Self(zeroize::Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EgressSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressSecret(redacted)")
    }
}

/// §19: resolve credentials per request so rotation takes effect on the next call.
#[async_trait::async_trait]
pub trait RetrievalCredentialSource: Send + Sync {
    async fn credential(&self) -> Result<EgressSecret, ErrorCode>;
}

/// §50.1 and §78 route dev/OSS credential reads through the config registry. §7 puts production credentials behind the platform secret store.
pub struct EnvCredentialSource {
    var_name: String,
}

impl EnvCredentialSource {
    pub fn new(var_name: impl Into<String>) -> Self {
        Self {
            var_name: var_name.into(),
        }
    }
}

#[async_trait::async_trait]
impl RetrievalCredentialSource for EnvCredentialSource {
    /// §19 treats an absent platform credential as a configuration error independent of user key state.
    async fn credential(&self) -> Result<EgressSecret, ErrorCode> {
        match humaux_contracts::config_registry::read_env_var(&self.var_name) {
            Some(value) => Ok(EgressSecret::new(value)),
            None => Err(ErrorCode::Internal),
        }
    }
}

#[derive(Debug)]
pub enum HttpExternalCallError {
    Client(reqwest::Error),
    InsecureEndpoint,
}

impl fmt::Display for HttpExternalCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => write!(f, "client build failed: {e}"),
            Self::InsecureEndpoint => f.write_str(
                "endpoint must be https://, or http://127.0.0.1|localhost|[::1] for local testing",
            ),
        }
    }
}

impl std::error::Error for HttpExternalCallError {}

impl From<reqwest::Error> for HttpExternalCallError {
    fn from(e: reqwest::Error) -> Self {
        Self::Client(e)
    }
}

/// §7.4 allows cleartext only for parsed loopback authorities so real provider credentials use TLS.
pub(crate) fn endpoint_scheme_is_allowed(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        _ => false,
    }
}

/// §78.1 makes these limits caller-configurable so request deadlines and response caps can follow deployment policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpEgressConfig {
    /// §7.4 requires a whole-request deadline so a stalled provider cannot leave a reservation open indefinitely.
    pub request_timeout: Duration,
    /// §83.4 caps buffered response bytes so a provider cannot exhaust memory.
    pub max_response_bytes: usize,
}

impl Default for HttpEgressConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(20),
            max_response_bytes: 8 * 1024 * 1024,
        }
    }
}

/// §7.4 binds the endpoint to the permit recipient so the §7.0 disclosure audit identifies the actual recipient.
/// §7.3 assigns one-shot permit consumption to the disclosure ledger.
pub struct HttpExternalCall {
    client: reqwest::Client,
    endpoint: String,
    processor: ProcessorId,
    config: HttpEgressConfig,
    credential_source: Arc<dyn RetrievalCredentialSource>,
    /// §19.2 preserves provider- and key-domain classifications so the §42 alerts can distinguish auth, rate-limit and outage outcomes.
    status_classifier: fn(u16) -> ErrorCode,
    request_policy: Option<(reqwest::Method, reqwest::header::HeaderName, Vec<String>)>,
}

impl HttpExternalCall {
    /// ADR-0039 uses the pinned system resolver for operator endpoints. BYOK endpoints require the separate address policy in §11.4.
    ///
    /// # Errors
    /// Returns an endpoint scheme error or a client construction error.
    pub fn new(
        endpoint: impl Into<String>,
        processor: ProcessorId,
        config: HttpEgressConfig,
        credential_source: Arc<dyn RetrievalCredentialSource>,
        status_classifier: fn(u16) -> ErrorCode,
    ) -> Result<Self, HttpExternalCallError> {
        let endpoint = endpoint.into();
        if !endpoint_scheme_is_allowed(&endpoint) {
            return Err(HttpExternalCallError::InsecureEndpoint);
        }
        let client = build_pinned_client(
            ClientConfig {
                request_timeout: config.request_timeout,
                // ADR-0039 allows the operator proxy on external egress, where the proxy owns DNS resolution.
                trust_env_proxy: true,
            },
            std::sync::Arc::new(SystemCheckedResolve),
            DEFAULT_PIN_TTL,
        )?;
        Ok(Self {
            client,
            endpoint,
            processor,
            config,
            credential_source,
            status_classifier,
            request_policy: None,
        })
    }

    /// §71.2: billing credentials require a separate instance and an explicit host allowlist.
    pub fn with_request_policy(
        mut self,
        method: reqwest::Method,
        header: reqwest::header::HeaderName,
        hosts: Vec<String>,
    ) -> Result<Self, ErrorCode> {
        if !matches!(method, reqwest::Method::GET | reqwest::Method::POST) || hosts.is_empty() {
            return Err(ErrorCode::Forbidden);
        }
        self.request_policy = Some((method, header, hosts));
        Ok(self)
    }

    fn request_parts(
        &self,
        purpose: PrivateDataPurpose,
    ) -> Result<(reqwest::Method, reqwest::header::HeaderName, bool), ErrorCode> {
        if purpose == PrivateDataPurpose::BillingProvider {
            let (method, header, hosts) =
                self.request_policy.as_ref().ok_or(ErrorCode::Forbidden)?;
            let url = reqwest::Url::parse(&self.endpoint).map_err(|_| ErrorCode::Forbidden)?;
            let host = url.host_str().ok_or(ErrorCode::Forbidden)?;
            // §71.2: destination authorization precedes credential lookup and request construction.
            if !hosts.iter().any(|h| h == host)
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(ErrorCode::Forbidden);
            }
            return Ok((method.clone(), header.clone(), true));
        }
        if self.request_policy.is_some()
            || !matches!(
                purpose,
                PrivateDataPurpose::RetrievalEmbedding | PrivateDataPurpose::RetrievalRerank
            )
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok((reqwest::Method::POST, reqwest::header::AUTHORIZATION, false))
    }
}

impl HttpExternalCall {
    async fn send_authorized(
        &self,
        permit: &EgressPermit,
        payload: &AuthorizedEgressPayload,
    ) -> Result<Vec<u8>, ExternalCallError> {
        let (method, auth_header, billing) = self
            .request_parts(permit.purpose())
            .map_err(ExternalCallError::Failed)?;
        // §7.4 requires the ledger to identify the actual recipient of the request.
        if permit.processor() != self.processor {
            return Err(ExternalCallError::Failed(ErrorCode::Forbidden));
        }
        // §7.3 binds the permit to the authorized payload before any network I/O.
        if payload.sha256() != permit.payload_sha256() {
            return Err(ExternalCallError::Failed(ErrorCode::Forbidden));
        }
        if permit.is_expired(std::time::Instant::now()) {
            return Err(ExternalCallError::Failed(ErrorCode::Forbidden));
        }

        let credential = self
            .credential_source
            .credential()
            .await
            .map_err(ExternalCallError::Failed)?;

        // §73.5: zeroize the formatted credential too and mark its header sensitive to keep it out of debug output and HPACK indexing.
        let bearer = zeroize::Zeroizing::new(if billing {
            credential.expose().to_owned()
        } else {
            format!("Bearer {}", credential.expose())
        });
        let mut auth_value = reqwest::header::HeaderValue::from_str(&bearer)
            .map_err(|_| ExternalCallError::Failed(ErrorCode::Internal))?;
        auth_value.set_sensitive(true);

        let mut response = self
            .client
            .request(method, &self.endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(auth_header, auth_value)
            .body(payload.bytes().to_vec())
            // dep: HTTP(provider) — outbound http call
            .send()
            .await
            .map_err(|e| {
                // §19.2 and §53 keep malformed local configuration out of the transient retry path.
                if e.is_builder() {
                    ExternalCallError::Failed(ErrorCode::Internal)
                } else if e.is_timeout() {
                    ExternalCallError::TimedOut
                } else {
                    ExternalCallError::Failed(ErrorCode::ProviderTransient)
                }
            })?;

        if !response.status().is_success() {
            return Err(ExternalCallError::Failed((self.status_classifier)(
                response.status().as_u16(),
            )));
        }

        // §83.4 needs a chunked read because `response.bytes()` buffers the whole response before the cap can be checked.
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > self.config.max_response_bytes {
                        return Err(ExternalCallError::Failed(ErrorCode::ProviderPermanent));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) if error.is_timeout() => return Err(ExternalCallError::TimedOut),
                Err(_) => {
                    return Err(ExternalCallError::Failed(ErrorCode::ProviderTransient));
                }
            }
        }
        Ok(body)
    }
}

#[async_trait::async_trait]
impl ExternalCall for HttpExternalCall {
    async fn call(
        &self,
        permit: &EgressPermit,
        payload: &AuthorizedEgressPayload,
    ) -> Result<Vec<u8>, ErrorCode> {
        self.send_authorized(permit, payload)
            .await
            .map_err(ExternalCallError::error_code)
    }

    async fn call_timed(
        &self,
        permit: &EgressPermit,
        payload: &AuthorizedEgressPayload,
    ) -> Result<Vec<u8>, ExternalCallError> {
        self.send_authorized(permit, payload).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::dataclass::DataClass;
    use humaux_domain::egress::authorize;
    use humaux_domain::ids::TenantId;
    use std::time::Duration as StdDuration;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    struct FixedCredential;

    #[async_trait::async_trait]
    impl RetrievalCredentialSource for FixedCredential {
        async fn credential(&self) -> Result<EgressSecret, ErrorCode> {
            Ok(EgressSecret::new("test-credential".to_string()))
        }
    }

    fn test_status_classifier(status: u16) -> ErrorCode {
        match status {
            401 => ErrorCode::Unauthorized,
            429 => ErrorCode::ProviderRateLimited,
            500..=599 => ErrorCode::ProviderTransient,
            _ => ErrorCode::ProviderPermanent,
        }
    }

    fn call_at(addr: std::net::SocketAddr, processor: ProcessorId) -> HttpExternalCall {
        HttpExternalCall::new(
            format!("http://{addr}/x"),
            processor,
            HttpEgressConfig::default(),
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        )
        .expect("client builds")
    }

    fn billing_permit(processor: ProcessorId, payload: &AuthorizedEgressPayload) -> EgressPermit {
        authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::BillingProvider,
            DataClass::Private,
            payload,
            StdDuration::from_secs(60),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn billing_non_allowlisted_host_is_refused_before_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let processor = ProcessorId(Uuid::now_v7());
        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let call = call_at(listener.local_addr().unwrap(), processor)
            .with_request_policy(
                reqwest::Method::GET,
                reqwest::header::HeaderName::from_static("x-api-key"),
                vec!["localhost".into()],
            )
            .unwrap();
        // dep: HTTP(loopback) — §71.2 destination rejection must precede dialing
        let result = call
            .call(&billing_permit(processor, &payload), &payload)
            .await;
        let accepted = usize::from(
            tokio::time::timeout(StdDuration::from_millis(200), listener.accept())
                .await
                .is_ok(),
        );
        assert_eq!(
            accepted, 0,
            "non-allowlisted host must accept zero connections"
        );
        assert_eq!(result, Err(ErrorCode::Forbidden));
    }

    #[tokio::test]
    async fn billing_configured_host_has_no_provider_specific_transport_deny() {
        let processor = ProcessorId(Uuid::now_v7());
        let call = HttpExternalCall::new(
            "https://api.creem.io/x",
            processor,
            HttpEgressConfig::default(),
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        )
        .unwrap()
        .with_request_policy(
            reqwest::Method::GET,
            reqwest::header::HeaderName::from_static("x-api-key"),
            vec!["api.creem.io".into()],
        )
        .unwrap();
        // dep: HTTP(provider) — §71.2 checks configured authorization without sending.
        assert_eq!(
            call.request_parts(PrivateDataPurpose::BillingProvider),
            Ok((
                reqwest::Method::GET,
                reqwest::header::HeaderName::from_static("x-api-key"),
                true
            ))
        );
    }

    #[tokio::test]
    async fn retrieval_permit_on_billing_instance_is_refused_before_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let processor = ProcessorId(Uuid::now_v7());
        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();
        let call = call_at(listener.local_addr().unwrap(), processor)
            .with_request_policy(
                reqwest::Method::GET,
                reqwest::header::HeaderName::from_static("x-api-key"),
                vec!["127.0.0.1".into()],
            )
            .unwrap();
        // dep: HTTP(loopback) — §71.2 purpose rejection precedes dialing.
        let result = call.call(&permit, &payload).await;
        let accepted = usize::from(
            tokio::time::timeout(StdDuration::from_millis(200), listener.accept())
                .await
                .is_ok(),
        );
        assert_eq!(accepted, 0);
        assert_eq!(result, Err(ErrorCode::Forbidden));
    }

    async fn billing_redirect(listener: TcpListener, location: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut buf = [0; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        socket.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn billing_get_post_auth_and_redirect_refusal() {
        let var = "HUMAUX_TEST_BILLING_FIXTURE_NOT_A_CREDENTIAL";
        // SAFETY: §79 test fixture uses a unique environment variable that no other test accesses.
        unsafe {
            std::env::set_var(var, "fixture-not-a-credential");
        }
        for method in [reqwest::Method::GET, reqwest::Method::POST] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let location = format!("http://{}/", target.local_addr().unwrap());
            let processor = ProcessorId(Uuid::now_v7());
            let payload = AuthorizedEgressPayload::new(b"x".to_vec());
            let mut call = call_at(listener.local_addr().unwrap(), processor)
                .with_request_policy(
                    method.clone(),
                    reqwest::header::HeaderName::from_static("x-api-key"),
                    vec!["127.0.0.1".into()],
                )
                .unwrap();
            call.credential_source = Arc::new(EnvCredentialSource::new(var));
            let server = tokio::spawn(billing_redirect(listener, location));
            // dep: HTTP(loopback) — §71.2 billing must never follow the provider redirect
            let result = call
                .call(&billing_permit(processor, &payload), &payload)
                .await;
            assert_eq!(result, Err(ErrorCode::ProviderPermanent));
            let request = tokio::time::timeout(StdDuration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
            let first = format!("{method} /x HTTP/1.1");
            assert_eq!(request.lines().next(), Some(first.as_str()));
            let auth: Vec<_> = request
                .lines()
                .filter(|l| l.starts_with("x-api-key:") || l.starts_with("authorization:"))
                .collect();
            assert_eq!(auth, ["x-api-key: fixture-not-a-credential"]);
            let accepted = usize::from(
                tokio::time::timeout(StdDuration::from_millis(200), target.accept())
                    .await
                    .is_ok(),
            );
            assert_eq!(accepted, 0, "billing redirects must never be followed");
        }
        unsafe {
            std::env::remove_var(var);
        }
    }

    #[tokio::test]
    async fn mismatched_payload_makes_zero_network_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        let original = AuthorizedEgressPayload::new(b"authorized content".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &original,
            StdDuration::from_secs(60),
        )
        .unwrap();
        let swapped = AuthorizedEgressPayload::new(b"a different payload entirely".to_vec());

        let call = call_at(addr, processor);
        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &swapped).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));

        let accepted = tokio::time::timeout(StdDuration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "digest mismatch must be rejected before any connection is attempted"
        );
    }

    #[tokio::test]
    async fn matching_payload_reaches_the_network_exactly_once() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        let payload = AuthorizedEgressPayload::new(b"authorized content".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let call = call_at(addr, processor);
        // dep: HTTP(loopback) — outbound http call
        let call_task = tokio::spawn(async move { call.call(&permit, &payload).await });

        let (socket, _) = tokio::time::timeout(StdDuration::from_secs(2), listener.accept())
            .await
            .expect("exactly one connection must arrive")
            .expect("accept succeeds");
        drop(socket); // Reset before any response — the call errors out, that's not this test's concern.

        let _ = call_task.await;

        let second = tokio::time::timeout(StdDuration::from_millis(150), listener.accept()).await;
        assert!(
            second.is_err(),
            "expected exactly one connection attempt, saw a second"
        );
    }

    #[tokio::test]
    async fn expired_permit_is_rejected() {
        let processor = ProcessorId(Uuid::now_v7());
        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_millis(0),
        )
        .unwrap();
        tokio::time::sleep(StdDuration::from_millis(5)).await;

        let call = call_at("127.0.0.1:1".parse().unwrap(), processor);
        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &payload).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));
    }

    #[tokio::test]
    async fn permit_for_a_different_processor_is_rejected() {
        let minted_for = ProcessorId(Uuid::now_v7());
        let wired_to = ProcessorId(Uuid::now_v7());
        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            minted_for,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call = call_at(addr, wired_to);
        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &payload).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));

        let accepted = tokio::time::timeout(StdDuration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "a processor mismatch must be rejected before any connection is attempted"
        );
    }

    #[tokio::test]
    async fn permit_for_a_non_retrieval_purpose_is_rejected() {
        let processor = ProcessorId(Uuid::now_v7());
        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::UserReasoning,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call = call_at(addr, processor);
        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &payload).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));

        let accepted = tokio::time::timeout(StdDuration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "a non-retrieval purpose must be rejected before any connection is attempted, \
             never silently borrow the platform retrieval credential"
        );
    }

    #[test]
    fn insecure_non_loopback_endpoint_is_rejected_at_construction() {
        let result = HttpExternalCall::new(
            "http://attacker.example/x",
            ProcessorId(Uuid::now_v7()),
            HttpEgressConfig::default(),
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        );
        assert!(matches!(
            result,
            Err(HttpExternalCallError::InsecureEndpoint)
        ));
    }

    #[test]
    fn a_remote_host_never_passes_as_loopback() {
        for refused in [
            "http://localhost:80@evil.example/",
            "http://127.0.0.1@evil.example/x",
            "http://evil.example\\@localhost/",
            "http://evil.example#@localhost/",
            "http://localhost.evil.example/x",
            "http://attacker.example/x",
            "http://127.0.0.2/x",
            "ftp://localhost/x",
            "https://",
            "not a url",
        ] {
            assert!(!endpoint_scheme_is_allowed(refused), "{refused}");
        }
    }

    #[test]
    fn https_and_loopback_http_are_allowed() {
        for allowed in [
            "https://dashscope.aliyuncs.com/v1/embeddings",
            "http://127.0.0.1:9999/x",
            "http://localhost:9999/x",
            "http://localhost/x",
            "http://[::1]:9999/x",
        ] {
            assert!(endpoint_scheme_is_allowed(allowed), "{allowed}");
        }
    }

    #[test]
    fn https_endpoint_is_accepted() {
        let result = HttpExternalCall::new(
            "https://dashscope.aliyuncs.com/v1/embeddings",
            ProcessorId(Uuid::now_v7()),
            HttpEgressConfig::default(),
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        );
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn distinct_non_2xx_statuses_classify_to_distinct_error_codes() {
        async fn call_with_status(status: u16) -> Result<Vec<u8>, ErrorCode> {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let processor = ProcessorId(Uuid::now_v7());

            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });

            let payload = AuthorizedEgressPayload::new(b"x".to_vec());
            let permit = authorize(
                TenantId::new(),
                processor,
                PrivateDataPurpose::RetrievalEmbedding,
                DataClass::Private,
                &payload,
                StdDuration::from_secs(60),
            )
            .unwrap();
            let call = call_at(addr, processor);
            // dep: HTTP(loopback) — outbound http call
            let result = call.call(&permit, &payload).await;
            server.abort();
            result
        }

        let unauthorized = call_with_status(401).await;
        let rate_limited = call_with_status(429).await;
        let server_error = call_with_status(500).await;

        assert_eq!(unauthorized, Err(ErrorCode::Unauthorized));
        assert_eq!(rate_limited, Err(ErrorCode::ProviderRateLimited));
        assert_eq!(server_error, Err(ErrorCode::ProviderTransient));
        assert_ne!(unauthorized, rate_limited);
        assert_ne!(rate_limited, server_error);
        assert_ne!(unauthorized, server_error);
    }

    #[tokio::test]
    async fn hung_provider_is_bounded_by_the_configured_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                std::mem::forget(socket); // keep the fd open, never respond
            }
        });

        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let config = HttpEgressConfig {
            request_timeout: StdDuration::from_millis(300),
            ..HttpEgressConfig::default()
        };
        let call = HttpExternalCall::new(
            format!("http://{addr}/x"),
            processor,
            config,
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        )
        .unwrap();

        // dep: HTTP(loopback) — outbound http call
        let result = tokio::time::timeout(StdDuration::from_secs(5), call.call(&permit, &payload))
            .await
            .expect("the transport's own timeout must fire well before this outer bound");
        assert_eq!(result, Err(ErrorCode::ProviderTransient));
    }

    #[tokio::test]
    async fn hung_provider_call_timed_reports_a_proven_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                std::mem::forget(socket);
            }
        });

        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let config = HttpEgressConfig {
            request_timeout: StdDuration::from_millis(300),
            ..HttpEgressConfig::default()
        };
        let call = HttpExternalCall::new(
            format!("http://{addr}/x"),
            processor,
            config,
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        )
        .unwrap();

        // dep: HTTP(loopback) — outbound http call
        let timed = tokio::time::timeout(
            StdDuration::from_secs(5),
            call.call_timed(&permit, &payload),
        )
        .await
        .expect("the transport's own timeout must fire well before this outer bound");
        assert_eq!(timed, Err(ExternalCallError::TimedOut));
    }

    #[tokio::test]
    async fn oversized_response_is_rejected_not_buffered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await; // drain the request, ignore its content
            let oversized_body = "x".repeat(64 * 1024);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                oversized_body.len(),
                oversized_body
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });

        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let config = HttpEgressConfig {
            max_response_bytes: 1024, // far below the 64 KiB the fake server sends
            ..HttpEgressConfig::default()
        };
        let call = HttpExternalCall::new(
            format!("http://{addr}/x"),
            processor,
            config,
            std::sync::Arc::new(FixedCredential),
            test_status_classifier,
        )
        .unwrap();

        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &payload).await;
        assert_eq!(result, Err(ErrorCode::ProviderPermanent));
        server.abort();
    }

    #[test]
    fn egress_secret_debug_never_prints_the_value() {
        let secret = EgressSecret::new("do-not-print-me".to_string());
        let debug = format!("{secret:?}");
        assert!(!debug.contains("do-not-print-me"));
        assert_eq!(debug, "EgressSecret(redacted)");
    }

    #[tokio::test]
    async fn malformed_credential_is_a_config_error_not_a_transient_one() {
        struct NewlineCredential;
        #[async_trait::async_trait]
        impl RetrievalCredentialSource for NewlineCredential {
            async fn credential(&self) -> Result<EgressSecret, ErrorCode> {
                Ok(EgressSecret::new("bad-key\n".to_string()))
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let processor = ProcessorId(Uuid::now_v7());

        let payload = AuthorizedEgressPayload::new(b"x".to_vec());
        let permit = authorize(
            TenantId::new(),
            processor,
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &payload,
            StdDuration::from_secs(60),
        )
        .unwrap();

        let call = HttpExternalCall::new(
            format!("http://{addr}/x"),
            processor,
            HttpEgressConfig::default(),
            std::sync::Arc::new(NewlineCredential),
            test_status_classifier,
        )
        .unwrap();
        // dep: HTTP(loopback) — outbound http call
        let result = call.call(&permit, &payload).await;
        assert_eq!(result, Err(ErrorCode::Internal));

        let accepted = tokio::time::timeout(StdDuration::from_millis(200), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "a malformed credential must be rejected before any connection is attempted"
        );
    }

    #[tokio::test]
    async fn env_credential_source_reads_a_set_variable() {
        let var = "HUMAUX_TEST_INFRA_EGRESS_ENV_CREDENTIAL_SOURCE_READS_A_SET_VARIABLE";
        // SAFETY: §79 test fixture uses a unique environment variable that no other test accesses.
        unsafe { std::env::set_var(var, "shh") };
        let source = EnvCredentialSource::new(var);
        let secret = source.credential().await.expect("var is set and non-empty");
        assert_eq!(secret.expose(), "shh");
        unsafe { std::env::remove_var(var) };
    }

    #[tokio::test]
    async fn env_credential_source_fails_closed_when_variable_is_unset() {
        let var = "HUMAUX_TEST_INFRA_EGRESS_ENV_CREDENTIAL_SOURCE_FAILS_CLOSED_WHEN_UNSET";
        // SAFETY: §79 test fixture uses a unique environment variable that no other test accesses.
        unsafe { std::env::remove_var(var) }; // ensure clean regardless of run order
        let source = EnvCredentialSource::new(var);
        let result = source.credential().await;
        assert_eq!(result.err(), Some(ErrorCode::Internal));
    }
}
