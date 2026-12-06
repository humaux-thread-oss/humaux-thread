//! `infra-network::http` — ADR-0003 / §83.4 G80-3 判据1's real raw-client construction point.
//! Depends-on: crates=[reqwest, tokio]; services=[HTTP(loopback)]; env=[]; modules=[]
//! Called-by: [infra-cell::transport, infra-egress::http, infra-egress::oauth_metadata, infra-egress::raw, infra-egress::resolver]
//! Invariants: [egress HTTP failure surfaces as a transport error to the caller; no silent retry across trust boundaries]
//! Spec: none

use std::time::Duration;

/// §78.1 leaves the request deadline to the caller because external disclosure (§7.4) and Cell traffic have different deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Whole-request deadline covering connect, send and receive.
    pub request_timeout: Duration,
    /// §83.4 forbids an external hop for same-Cell traffic; a proxy also resolves names outside the local resolver.
    pub trust_env_proxy: bool,
}

fn client_builder(config: ClientConfig) -> reqwest::ClientBuilder {
    // §83.4 requires redirects to stay disabled so each request is subject to destination policy.
    let builder = reqwest::Client::builder()
        .timeout(config.request_timeout)
        .redirect(reqwest::redirect::Policy::none());
    if config.trust_env_proxy {
        builder
    } else {
        builder.no_proxy()
    }
}

/// ADR-0039 installs the checked resolver for direct connections so §11.4 validates the address actually dialed while TLS verifies the hostname.
///
/// # Errors
/// Returns the underlying client initialization error.
pub fn build_client_with_resolver<R>(
    config: ClientConfig,
    resolver: std::sync::Arc<R>,
) -> Result<reqwest::Client, reqwest::Error>
where
    R: reqwest::dns::Resolve + 'static,
{
    client_builder(config).dns_resolver(resolver).build()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubResolve;
    impl reqwest::dns::Resolve for StubResolve {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(async {
                Ok(Box::new(std::iter::empty())
                    as Box<dyn Iterator<Item = std::net::SocketAddr> + Send>)
            })
        }
    }

    #[test]
    fn build_client_with_resolver_succeeds() {
        let client = build_client_with_resolver(
            ClientConfig {
                request_timeout: Duration::from_secs(5),
                trust_env_proxy: false,
            },
            std::sync::Arc::new(StubResolve),
        );
        assert!(client.is_ok());
    }

    #[tokio::test]
    async fn redirect_is_never_followed_to_a_second_host() {
        let redirect_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = redirect_target.local_addr().unwrap();
        let target_saw_connection = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target_flag = target_saw_connection.clone();
        tokio::spawn(async move {
            if redirect_target.accept().await.is_ok() {
                target_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/pwned\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });

        // This fixture uses an IP literal because reqwest bypasses the custom resolver for literal addresses (§83.4).
        let client = build_client_with_resolver(
            ClientConfig {
                request_timeout: Duration::from_secs(2),
                trust_env_proxy: false,
            },
            std::sync::Arc::new(StubResolve),
        )
        .unwrap();
        let response = client
            .get(format!("http://{origin_addr}/start"))
            // dep: HTTP(loopback) — outbound http call
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 302);

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !target_saw_connection.load(std::sync::atomic::Ordering::SeqCst),
            "REDIRECT_FOLLOWED = true — the redirect target must never see a connection"
        );
    }
}
