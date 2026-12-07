//! `gateway::main` — `humaux-gateway` 进程入口（最小必要进程集见 §4.2；admin 探针契约见 §4.4）。
//! Depends-on: crates=[axum, humaux-telemetry, tokio]; services=[HTTP(loopback)]; env=[CARGO_PKG_VERSION,
//!   HUMAUX_BUILD_GIT_SHA, HUMAUX_BUILD_TIME, HUMAUX_GATEWAY_BIND_ADDR]; modules=[gateway::bootstrap,
//!   gateway::auth_pages, gateway::billing_webhook, gateway::oauth_http, gateway::guard, gateway::status, humaux-telemetry, telemetry::metrics]
//! Called-by: [process(humaux-gateway)]
//! Invariants: [/readyz flips to 503 and the accept loop keeps draining for DRAIN_ANNOUNCE_WINDOW before closing, so a k8s readinessProbe never sees ECONNREFUSED confused with a crash; the ops listener stays up through the drain window and closes after it; `--metrics-families` and `--version` read no configuration; `--readyz` / `--livez` read only HUMAUX_GATEWAY_BIND_ADDR; no argument = serve, any other argument = usage and exit 2; a configuration error exits 2, a runtime failure 1 (ADR-0066 D-N)]
//! Spec: Baseline §4.2; §4.4; §67.2; ADR-0037; ADR-0061 D-B; ADR-0061 D-F; ADR-0065 D-C; ADR-0066 D-D; ADR-0066 D-N; ADR-0125
//!
//! ADR-0037 and §67.2 allow data-free probes outside the MCP boundary and admission so pod-IP supervisors can reach them.
//! §6.2.3 assertion E requires a verified `role_gateway` login before serving readiness so a wrong-role boot cannot report ready.
//! ADR-0061 D-B keeps `/metrics` and `/status` on loopback so the reverse proxy cannot expose operational details.

use std::future::IntoFuture;
use std::{error::Error, net::SocketAddr, process::ExitCode, sync::Arc, time::Duration};

use axum::{Router, http::StatusCode, routing::get};
use humaux_gateway::{
    auth_pages, billing_webhook,
    bootstrap::GatewayBootstrap,
    guard::GuardMetrics,
    oauth_http,
    status::{METRICS_ADDR_KEY, Readiness, Verdict, render_metrics},
};
use humaux_telemetry::metrics::{Routes, serve_loopback};
use humaux_telemetry::{probe_http, start_line, version_mode};

/// ADR-0065 D-C: The drain window must exceed one poll so fresh probes can see 503, and SIGTERM grace must cover it plus body, queue, handler and finalize time (supervision.md §3).
const DRAIN_ANNOUNCE_WINDOW: Duration = Duration::from_secs(5);

/// ADR-0061 D-F: Public probes use a cached status word that goes stale after two refresh periods so polling skips dependency calls and keeps their details private.
fn supervision_routes(readiness: Arc<Readiness>) -> Router {
    Router::new()
        .route("/livez", get(async || (StatusCode::OK, "live\n")))
        .route(
            "/readyz",
            get(async move || {
                let verdict = readiness.verdict();
                let code = if verdict == Verdict::Ready {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                (
                    code,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    format!("{{\"status\":\"{}\"}}\n", verdict.as_str()),
                )
            }),
        )
}

const BIN: &str = "humaux-gateway";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const GIT_SHA: Option<&str> = option_env!("HUMAUX_BUILD_GIT_SHA");
const BIND_ADDR_KEY: &str = "HUMAUX_GATEWAY_BIND_ADDR";

fn usage() -> &'static str {
    "usage: humaux-gateway [--metrics-families | --version | --readyz | --livez] (no argument = serve)"
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        // ADR-0061 D-C: the zero-state exposition, before any configuration is read (D-H reads it).
        ["--metrics-families"] => {
            print!("{}", render_metrics(&GuardMetrics::default()));
            ExitCode::SUCCESS
        }
        ["--version"] => version_mode(BIN, VERSION, GIT_SHA, option_env!("HUMAUX_BUILD_TIME")),
        // ADR-0066 D-D: Compose healthchecks dial the public listener from the binary because the image has no shell or curl.
        [mode @ ("--readyz" | "--livez")] => {
            let path = if *mode == "--readyz" {
                "/readyz"
            } else {
                "/livez"
            };
            probe_http(
                BIND_ADDR_KEY,
                std::env::var(BIND_ADDR_KEY).ok().as_deref(),
                path,
            )
        }
        [] => {
            eprintln!("{}", start_line(BIN, "serve", VERSION, GIT_SHA));
            // ADR-0066 D-N: a configuration error is an operator's to fix (2); anything after it is runtime (1).
            let bootstrap = match GatewayBootstrap::load_from_env() {
                Ok(bootstrap) => bootstrap,
                Err(error) => {
                    eprintln!("{BIN}: {error}");
                    return ExitCode::from(2);
                }
            };
            match serve(bootstrap).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{BIN}: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("{BIN}: {}", usage());
            ExitCode::from(2)
        }
    }
}

async fn serve(bootstrap: GatewayBootstrap) -> Result<(), Box<dyn Error>> {
    let started = std::time::SystemTime::now();
    let mut runtime = bootstrap.build().await?;
    let refresh = runtime.readiness_refresh();
    let probe = runtime
        .take_readiness_probe()
        .ok_or("readiness probe already taken")?;
    // ADR-0061 D-F: the first snapshot exists before anything accepts, so there is no "unknown".
    let readiness = Arc::new(Readiness::new(probe.check(refresh).await, refresh));
    readiness.spawn_refresh(probe);

    let (guard, for_status, config) = (
        runtime.guard(),
        Arc::clone(&readiness),
        runtime.effective_config().clone(),
    );
    // dep: HTTP(loopback) — the ops listener serving /metrics and /status (ADR-0061 D-B)
    let ops = serve_loopback(
        METRICS_ADDR_KEY,
        runtime.metrics_addr(),
        Routes {
            metrics: Box::new(move || Ok(render_metrics(guard.metrics()))),
            status: Box::new(move || Ok(for_status.status_json(started, &config))),
        },
    )?;
    let listener = tokio::net::TcpListener::bind(runtime.bind_addr()).await?;
    // ADR-0125: merge auth before admission so its pages share the MCP body and concurrency bounds.
    let mut mcp = runtime.adapter().router();
    if let Some(config) = runtime.take_auth_pages() {
        let login = runtime.passwordless_login(&config);
        mcp = mcp.merge(auth_pages::router(
            runtime.guard(),
            config,
            Arc::clone(&login),
        ));
        mcp = mcp.merge(oauth_http::router_with_ports(
            runtime.guard(),
            runtime.oauth_http_ports(),
            runtime.take_oauth_http(),
            login,
        ));
    }
    let app = billing_webhook::compose(
        mcp,
        supervision_routes(readiness.clone()),
        runtime.admission(),
        runtime.guard(),
        runtime.billing_webhook_inbox(),
        runtime.take_billing_webhook(),
    );

    // ADR-0065 D-C: install signal handlers before serving because `ctrl_c()` registers only on its first poll.
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let shutdown = async move {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        readiness.stop_accepting();
        eprintln!(
            "humaux-gateway: signal received, /readyz now 503, accepting for {}s more",
            DRAIN_ANNOUNCE_WINDOW.as_secs()
        );
        tokio::time::sleep(DRAIN_ANNOUNCE_WINDOW).await;
        // ADR-0061 D-B: keep the ops listener up so metrics show the drain.
        drop(ops);
        eprintln!("humaux-gateway: drain window elapsed, closing the accept loop");
    };

    eprintln!(
        "humaux-gateway listening on {} ops={} config_fingerprint={}",
        listener.local_addr()?,
        runtime.metrics_addr(),
        runtime.config_fingerprint()
    );
    tokio::select! {
        result = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown).into_future() => { result?; },
        result = runtime.watch_session_lock() => { result.map_err(|code| std::io::Error::other(code.as_str()))?; },
    }
    Ok(())
}
