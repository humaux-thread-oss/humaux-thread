//! `infra-egress::raw` — Layer 1A 的原始 HTTPS POST 出口，给 **BYOK 域**（§11）用。
//! Depends-on: crates=[httpdate, humaux-infra-network, tokio]; services=[HTTP(provider)]; env=[];
//!   modules=[humaux-infra-network, infra-egress::http, infra-egress::resolver, infra-network::http]
//! Called-by: [adapters::byok, adapters::byok::ssrf]
//! Invariants: [the BYOK-domain raw HTTPS POST: it injects no Authorization and classifies no status (both belong to
//!   adapters::byok); non-HTTPS endpoints and oversize bodies are RawSendErrors; dialing goes through the checked
//!   resolver]
//! Spec: Baseline §19; §11.1; §11.3; §83.4; ADR-0039; §11.4
//!
//! §11.1 and §11.3 keep credential injection and provider-specific status classification in the BYOK adapter.
//! ADR-0003 and G80-3 keep raw HTTP client construction below the BYOK adapter boundary.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use humaux_infra_network::http::ClientConfig;
use humaux_infra_network::reqwest;

use crate::resolver::{CheckedDnsResolve, DEFAULT_PIN_TTL, build_pinned_client};

#[derive(Debug)]
pub struct RawOutcome {
    pub status: u16,
    /// Parsed delta-seconds or HTTP-date relative to response receipt. The caller caps this hint.
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub enum RawSendError {
    NonHttpsEndpoint,
    Timeout,
    BodyTooLarge {
        limit: usize,
    },
    Network(String),
    /// ADR-0039 distinguishes a policy refusal before connecting from a transient network failure.
    EgressRefused {
        host: String,
        reason: String,
    },
}

pub struct RawHttpPost {
    client: reqwest::Client,
}

impl RawHttpPost {
    /// ADR-0039 uses the caller’s checked resolver for direct connections so address validation and dialing share the resolution.
    /// §53 INV-3 requires a deadline so a stalled provider cannot indefinitely tie up a disclosure reservation.
    ///
    /// # Errors
    /// Returns [`RawSendError::Network`] if the client cannot be built.
    pub fn new(
        request_timeout: Duration,
        resolver: Arc<dyn CheckedDnsResolve>,
    ) -> Result<Self, RawSendError> {
        let client = build_pinned_client(
            ClientConfig {
                request_timeout,
                // ADR-0039 allows the operator proxy to own DNS resolution on external egress.
                trust_env_proxy: true,
            },
            resolver,
            DEFAULT_PIN_TTL,
        )
        .map_err(|e| RawSendError::Network(e.to_string()))?;
        Ok(Self { client })
    }

    /// §7.3 binds the permit to the supplied body bytes; §11.3 leaves status classification with the BYOK adapter.
    ///
    /// # Errors
    /// Returns [`RawSendError`] on transport or response-size failure.
    pub async fn send(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
        max_response_bytes: usize,
    ) -> Result<RawOutcome, RawSendError> {
        // §7.4 limits cleartext to parsed loopback destinations to protect the BYOK credential in transit.
        if !crate::http::endpoint_scheme_is_allowed(url) {
            return Err(RawSendError::NonHttpsEndpoint);
        }
        let mut req = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .body(body);
        for (name, value) in headers {
            req = req.header(name.as_str(), value.as_str());
        }
        // dep: HTTP(provider) — outbound http call
        let mut response = req.send().await.map_err(classify_transport_error)?;

        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|value| parse_retry_after(value.trim(), SystemTime::now()));

        // §83.4 bounds each read because an eager body read can exceed the cap before returning.
        let mut out = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(classify_transport_error)? {
            if out.len() + chunk.len() > max_response_bytes {
                return Err(RawSendError::BodyTooLarge {
                    limit: max_response_bytes,
                });
            }
            out.extend_from_slice(&chunk);
        }

        Ok(RawOutcome {
            status,
            retry_after,
            body: out,
        })
    }
}

fn parse_retry_after(value: &str, received_at: SystemTime) -> Option<Duration> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(received_at).unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialAuthority {
    pub scheme: String,
    /// Domain (lowercase, IDNA-mapped) or canonical IP literal; IPv6 without brackets.
    pub host: String,
    pub port: Option<u16>,
    pub has_userinfo: bool,
}

/// §11.4 uses the same URL parser as the connector so policy judges the actual destination.
///
/// # Errors
/// Returns the parser error when the endpoint is invalid or has no host.
pub fn dial_authority(endpoint: &str) -> Result<DialAuthority, String> {
    let url = reqwest::Url::parse(endpoint).map_err(|e| e.to_string())?;
    let host = url.host_str().ok_or("URL has no host")?;
    Ok(DialAuthority {
        scheme: url.scheme().to_owned(),
        host: host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned(),
        port: url.port_or_known_default(),
        has_userinfo: !url.username().is_empty() || url.password().is_some(),
    })
}

/// ADR-0039 recovers policy refusals from the error chain so they cannot be mistaken for retryable network errors.
fn classify_transport_error(e: reqwest::Error) -> RawSendError {
    if let Some(refused) = crate::resolver::refusal_in_error_chain(&e) {
        return RawSendError::EgressRefused {
            host: refused.host,
            reason: refused.reason,
        };
    }
    if e.is_timeout() {
        RawSendError::Timeout
    } else {
        RawSendError::Network(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::SystemCheckedResolve;

    #[tokio::test]
    async fn non_https_is_rejected_before_any_connection() {
        let raw = RawHttpPost::new(Duration::from_secs(1), Arc::new(SystemCheckedResolve))
            .expect("client");
        let err = raw
            .send("http://api.minimaxi.com/v1/x", &[], vec![], 1024)
            .await
            .expect_err("非 loopback 的 http 必须拒");
        assert!(matches!(err, RawSendError::NonHttpsEndpoint));
    }

    #[tokio::test]
    async fn userinfo_cannot_pass_a_remote_host_off_as_loopback() {
        let raw = RawHttpPost::new(Duration::from_secs(1), Arc::new(SystemCheckedResolve))
            .expect("client");
        let err = raw
            .send("http://localhost:80@evil.example/v1/x", &[], vec![], 1024)
            .await
            .expect_err("the real host is evil.example");
        assert!(matches!(err, RawSendError::NonHttpsEndpoint));
    }

    #[tokio::test]
    async fn an_oversized_body_is_rejected_not_truncated() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let big = "x".repeat(4096);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                big.len(),
                big
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let raw = RawHttpPost::new(Duration::from_secs(5), Arc::new(SystemCheckedResolve))
            .expect("client");
        let err = raw
            .send(
                &format!("http://127.0.0.1:{}/x", addr.port()),
                &[],
                vec![],
                1024,
            )
            .await
            .expect_err("4096 字节的 body 必须撞上 1024 的上限");
        assert!(matches!(err, RawSendError::BodyTooLarge { limit: 1024 }));
    }

    #[tokio::test]
    async fn provider_error_metadata_retry_after_over_http() {
        use std::time::SystemTime;
        use tokio::io::AsyncWriteExt;

        let raw = RawHttpPost::new(Duration::from_secs(5), Arc::new(SystemCheckedResolve))
            .expect("client");
        let future = SystemTime::UNIX_EPOCH + Duration::from_secs(4_070_908_800);
        for (header, expected) in [
            ("17", Some(Duration::from_secs(17))),
            ("18446744073709551616", Some(Duration::from_secs(u64::MAX))),
            ("Thu, 01 Jan 2099 00:00:00 GMT", None),
            ("Sat, 01 Jan 2000 00:00:00 GMT", Some(Duration::ZERO)),
            ("invalid", None),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let response = format!(
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {header}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let before = SystemTime::now();
            let outcome = raw
                .send(&format!("http://{addr}/x"), &[], vec![], 1024)
                .await
                .expect("loopback HTTP response");
            let after = SystemTime::now();
            server.await.unwrap();
            assert_eq!(outcome.status, 429);
            if header.contains("2099") {
                let delay = outcome.retry_after.expect("HTTP-date Retry-After");
                assert!(delay >= future.duration_since(after).unwrap());
                assert!(delay <= future.duration_since(before).unwrap());
            } else {
                assert_eq!(outcome.retry_after, expected, "{header}");
            }
        }
    }
}
