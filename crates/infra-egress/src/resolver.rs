//! `infra-egress::resolver` — Layer 1A 的「检查即拨号」解析器：**出网 client 的唯一构造点**。
//! Depends-on: crates=[humaux-infra-network, tokio]; services=[HTTP(loopback)]; env=[];
//!   modules=[humaux-infra-network, infra-network::http]
//! Called-by: [adapters::byok, infra-egress::http, infra-egress::oauth_metadata, infra-egress::raw, tests]
//! Invariants: [the only outbound client constructor: the address the SSRF check approved is the address that is
//!   dialed (one resolution, ADR-0039); behind an operator proxy the pin does not hold, a documented residual]
//! Spec: ADR-0039; §11.4; §83.4

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use humaux_infra_network::http::{ClientConfig, build_client_with_resolver};
use humaux_infra_network::reqwest;

/// ADR-0039 puts address policy with the caller so BYOK policy can differ from operator endpoint policy.
/// G80-3 keeps adapters outside infra-network, so the resolver contract uses only standard-library types.
pub trait CheckedDnsResolve: Send + Sync {
    /// # Errors
    /// Returns the reason when resolution fails or policy rejects an address.
    fn resolve_checked(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// §11.4 address policy applies to user endpoints; operator-configured endpoints use the system resolver.
pub struct SystemCheckedResolve;

impl CheckedDnsResolve for SystemCheckedResolve {
    fn resolve_checked(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        (host, 0u16)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect())
            .map_err(|_| format!("DNS resolution failed for {host}"))
    }
}

/// ADR-0039 preserves this error through the HTTP error chain so a policy refusal remains distinguishable from a connection failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressResolutionRefused {
    pub host: String,
    pub reason: String,
}

impl std::fmt::Display for EgressResolutionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "egress policy refused {}: {}", self.host, self.reason)
    }
}

impl std::error::Error for EgressResolutionRefused {}

#[must_use]
pub fn refusal_in_error_chain(err: &reqwest::Error) -> Option<EgressResolutionRefused> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(e) = source {
        if let Some(refused) = e.downcast_ref::<EgressResolutionRefused>() {
            return Some(refused.clone());
        }
        source = e.source();
    }
    None
}

/// §78.1 and ADR-0039 make the pin lifetime configurable to balance DNS freshness against resolution cost.
pub const DEFAULT_PIN_TTL: Duration = Duration::from_secs(60);

// ADR-0039 revalidates cached answers after expiry so an earlier approval cannot persist indefinitely.
type PinCache = Arc<Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>>;

pub struct PinnedResolver {
    inner: Arc<dyn CheckedDnsResolve>,
    ttl: Duration,
    cache: PinCache,
}

impl PinnedResolver {
    #[must_use]
    pub fn new(inner: Arc<dyn CheckedDnsResolve>, ttl: Duration) -> Self {
        Self {
            inner,
            ttl,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn cached(&self, host: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let guard = self.cache.lock().ok()?;
        let (at, addrs) = guard.get(host)?;
        (now.duration_since(*at) < self.ttl).then(|| addrs.clone())
    }
}

fn refused(host: &str, reason: String) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(EgressResolutionRefused {
        host: host.to_string(),
        reason,
    })
}

fn as_addrs(addrs: Vec<IpAddr>) -> reqwest::dns::Addrs {
    // ADR-0039 relies on reqwest using the URL port even when the resolver returns port zero.
    Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)))
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        if let Some(pinned) = self.cached(&host, Instant::now()) {
            return Box::pin(std::future::ready(Ok(as_addrs(pinned))));
        }
        let inner = self.inner.clone();
        let cache = self.cache.clone();
        let cache_enabled = !self.ttl.is_zero();
        Box::pin(async move {
            let lookup_host = host.clone();
            // ADR-0039: the injected resolver may block in the OS and must run off the async executor.
            let addrs = tokio::task::spawn_blocking(move || inner.resolve_checked(&lookup_host))
                .await
                .map_err(|e| refused(&host, format!("resolver task did not complete: {e}")))?
                .map_err(|reason| refused(&host, reason))?;
            if addrs.is_empty() {
                return Err(refused(&host, "resolved to zero addresses".to_string()));
            }
            if cache_enabled && let Ok(mut guard) = cache.lock() {
                guard.insert(host, (Instant::now(), addrs.clone()));
            }
            Ok(as_addrs(addrs))
        })
    }
}

/// # Errors
/// Returns the underlying client initialization error.
pub fn build_pinned_client(
    config: ClientConfig,
    resolver: Arc<dyn CheckedDnsResolve>,
    ttl: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    build_client_with_resolver(config, Arc::new(PinnedResolver::new(resolver, ttl)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct RebindingResolver {
        first: Vec<IpAddr>,
        then: Result<Vec<IpAddr>, String>,
        calls: Arc<AtomicUsize>,
    }

    impl CheckedDnsResolve for RebindingResolver {
        fn resolve_checked(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(self.first.clone())
            } else {
                self.then.clone()
            }
        }
    }

    // See `the_checked_address_is_the_one_dialed`: both listeners need the same URL port to isolate address selection.
    fn loopback_pair() -> Option<(std::net::TcpListener, std::net::TcpListener, u16)> {
        for _ in 0..64 {
            let v6 = std::net::TcpListener::bind("[::1]:0").ok()?;
            let port = v6.local_addr().ok()?.port();
            if let Ok(v4) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                return Some((v4, v6, port));
            }
        }
        None
    }

    fn serve_once(listener: std::net::TcpListener, saw: Arc<AtomicBool>) {
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                saw.store(true, Ordering::SeqCst);
                use std::io::{Read, Write};
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
    }

    fn client_for(resolver: Arc<dyn CheckedDnsResolve>, ttl: Duration) -> reqwest::Client {
        build_pinned_client(
            ClientConfig {
                request_timeout: Duration::from_secs(3),
                // ADR-0039: disable proxy DNS so this fixture exercises the checked resolver.
                trust_env_proxy: false,
            },
            resolver,
            ttl,
        )
        .expect("client")
    }

    #[tokio::test]
    async fn a_rebound_second_answer_is_refused_before_any_connection() {
        let Some((v4, v6, port)) = loopback_pair() else {
            eprintln!(
                "SKIP a_rebound_second_answer_is_refused_before_any_connection: 无法在同一端口上同时绑 127.0.0.1 与 [::1]"
            );
            return;
        };
        let allowed_saw = Arc::new(AtomicBool::new(false));
        let forbidden_saw = Arc::new(AtomicBool::new(false));
        serve_once(v4, allowed_saw.clone());
        serve_once(v6, forbidden_saw.clone());

        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(RebindingResolver {
            first: vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            then: Err("::1 is private/reserved/loopback".to_string()),
            calls: calls.clone(),
        });

        assert_eq!(
            resolver.resolve_checked("pinned.test").unwrap(),
            vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
        );

        let client = client_for(resolver, Duration::ZERO);
        let err = client
            .get(format!("http://pinned.test:{port}/x"))
            // dep: HTTP(loopback) — outbound http call
            .send()
            .await
            .expect_err("拨号必须被拒");

        let refusal = refusal_in_error_chain(&err)
            .expect("拒绝必须是一条能认回来的出网判定，不是被压平的连接错误");
        assert_eq!(refusal.host, "pinned.test");
        assert!(refusal.reason.contains("private/reserved/loopback"));
        assert!(err.is_connect() || err.is_request());

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !forbidden_saw.load(Ordering::SeqCst),
            "REBOUND_ADDRESS_DIALED = true —— 被拒地址上的监听器收到了连接，说明拒绝只是记了日志"
        );
        assert!(
            !allowed_saw.load(Ordering::SeqCst),
            "拒绝发生在建连之前，允许地址也不该有连接"
        );
    }

    #[tokio::test]
    async fn the_checked_address_is_the_one_dialed() {
        let Some((v4, v6, port)) = loopback_pair() else {
            eprintln!(
                "SKIP the_checked_address_is_the_one_dialed: 无法在同一端口上同时绑 127.0.0.1 与 [::1]"
            );
            return;
        };
        let v4_saw = Arc::new(AtomicBool::new(false));
        let v6_saw = Arc::new(AtomicBool::new(false));
        serve_once(v4, v4_saw.clone());
        serve_once(v6, v6_saw.clone());

        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(RebindingResolver {
            first: vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            then: Ok(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
            calls: calls.clone(),
        });
        let client = client_for(resolver, DEFAULT_PIN_TTL);
        let response = client
            .get(format!("http://pinned.test:{port}/x"))
            // dep: HTTP(loopback) — outbound http call
            .send()
            .await
            .expect("允许地址必须连得上");
        assert_eq!(response.status().as_u16(), 200);
        assert!(v4_saw.load(Ordering::SeqCst), "解析出来的地址必须真的被连");
        assert!(!v6_saw.load(Ordering::SeqCst), "没解析出来的地址不该被连");
    }

    #[tokio::test]
    async fn the_checked_answer_is_reused_for_the_ttl_not_re_resolved_per_request() {
        let Some((v4, _v6, port)) = loopback_pair() else {
            eprintln!(
                "SKIP the_checked_answer_is_reused_for_the_ttl_not_re_resolved_per_request: 端口对绑失败"
            );
            return;
        };
        serve_once(v4, Arc::new(AtomicBool::new(false)));

        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = Arc::new(RebindingResolver {
            first: vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            then: Err("second lookup must not happen inside the TTL".to_string()),
            calls: calls.clone(),
        });
        let client = client_for(resolver, DEFAULT_PIN_TTL);
        // ADR-0039’s latency comparison uses at least 30 requests.
        const N: usize = 30;
        let mut samples_us = Vec::with_capacity(N);
        for _ in 0..N {
            let started = Instant::now();
            let response = client
                .get(format!("http://pinned.test:{port}/x"))
                // dep: HTTP(loopback) — outbound http call
                .send()
                .await
                .expect("TTL 窗口内每次都该用 pin 住的答案");
            assert_eq!(response.status().as_u16(), 200);
            samples_us.push(started.elapsed().as_micros());
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "TTL 窗口内 {N} 个请求只该有 1 次解析"
        );
        samples_us.sort_unstable();
        eprintln!(
            "PIN_LATENCY n={N} p50={:.3}ms p95={:.3}ms (loopback, pin 命中路径)",
            samples_us[N / 2] as f64 / 1000.0,
            samples_us[(N * 95) / 100] as f64 / 1000.0,
        );
    }

    #[tokio::test]
    async fn zero_addresses_is_a_refusal() {
        struct Empty;
        impl CheckedDnsResolve for Empty {
            fn resolve_checked(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
                Ok(Vec::new())
            }
        }
        let client = client_for(Arc::new(Empty), DEFAULT_PIN_TTL);
        let err = client
            .get("http://nowhere.test:9/x")
            // dep: HTTP(loopback) — outbound http call
            .send()
            .await
            .expect_err("零地址必须拒");
        let refusal = refusal_in_error_chain(&err).expect("必须是出网判定");
        assert_eq!(refusal.reason, "resolved to zero addresses");
    }

    #[test]
    fn system_checked_resolve_resolves_localhost() {
        let addrs = SystemCheckedResolve.resolve_checked("localhost").unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|ip| ip.is_loopback()));
    }
}
