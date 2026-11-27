//! `private-worker::tests::support::startup_metrics_witness` — checks the process startup binding with a real commit and scrape.
//! Depends-on: crates=[humaux-adapters, humaux-testkit, sqlx, tokio]; services=[HTTP(loopback), PostgreSQL(role_private_worker), subprocess(current_exe)]; env=[HUMAUX_TEST_PG_DSN, HUMAUX_TEST_R932_METRICS_CHILD]; modules=[adapters::distill_repo, humaux-testkit, private-worker::main, testkit::disposable]
//! Called-by: [private-worker::main]
//! Invariants: [a fresh child binds the production counters before mode dispatch; only a disposable database accepts the temporary write; one committed row must appear as one exported run]
//! Spec: Baseline §41.2; ADR-0061

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode};
use std::time::Duration;

use humaux_adapters::distill_repo::commit_distill_write;
use humaux_testkit::{ExternalDep, disposable::is_disposable, role_login_dsn, skip_or_fail};
use sqlx::{Connection, PgConnection};

const CHILD: &str = "HUMAUX_TEST_R932_METRICS_CHILD";
const SAMPLE: &str = "R932 metrics sample: ";
const TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn startup_binding_publishes_a_committed_distill_run() {
    let Ok(admin_dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "startup_binding_publishes_a_committed_distill_run",
            "HUMAUX_TEST_PG_DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    if std::env::var_os(CHILD).is_some() {
        witness_in_child(&admin_dsn);
        return;
    }

    // dep: HTTP(loopback) — reserve the witness's ops address
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve ops address");
    let addr = reserved.local_addr().expect("ops address");
    drop(reserved);
    // dep: subprocess(current_exe) — an isolated process starts with a fresh metric binding
    let child = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            concat!(
                module_path!(),
                "::startup_binding_publishes_a_committed_distill_run"
            )
            .split_once("::")
            .expect("test module path")
            .1,
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env(super::DISTILL_SERVE_METRICS_ADDR, addr.to_string())
        .output()
        .expect("run startup witness in a child");
    let stdout = String::from_utf8(child.stdout).expect("child stdout");
    print!("{stdout}");
    assert!(
        child.status.success(),
        "startup witness child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    let after: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix(SAMPLE))
        .expect("child's /metrics sample")
        .parse()
        .expect("numeric metric sample");
    assert_eq!(
        after, 1,
        "R932 startup binding: /metrics private_distill_runs_total after one committed run"
    );
}

fn witness_in_child(admin_dsn: &str) {
    // main binds before checking the libtest argument list.
    assert_eq!(super::main(), ExitCode::from(2));
    let ops = super::ops_listener(super::DISTILL_SERVE_METRICS_ADDR, "distill-serve")
        .expect("start production ops listener");
    assert_eq!(scrape_runs(ops.local_addr()), 0, "fresh worker counter");

    let dsn = role_login_dsn(admin_dsn, "role_private_worker", |key| {
        std::env::var(key).ok()
    })
    .expect("private-worker fixture login");
    tokio::runtime::Runtime::new()
        .expect("fixture runtime")
        .block_on(async {
            // dep: PostgreSQL(role_private_worker) — commit one throwaway fixture write
            let mut conn = tokio::time::timeout(TIMEOUT, PgConnection::connect(&dsn))
                .await
                .expect("connect timeout")
                .expect("connect to fixture database");
            // dep: PostgreSQL(role_private_worker) — isolate the temporary write in one transaction
            let mut txn = conn.begin().await.expect("begin fixture transaction");
            let db: String = sqlx::query_scalar("SELECT current_database()::text")
                .fetch_one(&mut *txn)
                .await
                .expect("read fixture database name");
            assert!(
                is_disposable(&db),
                "startup witness needs a disposable database"
            );
            sqlx::query("CREATE TEMP TABLE r932_completed_runs (id int) ON COMMIT DROP")
                .execute(&mut *txn)
                .await
                .expect("create temporary fixture table");
            let runs = sqlx::query("INSERT INTO r932_completed_runs VALUES (1)")
                .execute(&mut *txn)
                .await
                .expect("write one fixture row")
                .rows_affected();
            assert_eq!(runs, 1, "one completed fixture run");
            commit_distill_write(txn, runs, 0)
                .await
                .expect("commit through the distill counting entry");
            println!("R932 committed PostgreSQL rows: {runs}");
        });
    println!("{SAMPLE}{}", scrape_runs(ops.local_addr()));
}

fn scrape_runs(addr: std::net::SocketAddr) -> u64 {
    // dep: HTTP(loopback) — a real scrape of the child's production ops listener
    let mut conn = TcpStream::connect_timeout(&addr, TIMEOUT).expect("dial ops listener");
    conn.set_read_timeout(Some(TIMEOUT))
        .expect("ops read timeout");
    conn.set_write_timeout(Some(TIMEOUT))
        .expect("ops write timeout");
    write!(conn, "GET /metrics HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("write scrape");
    let mut response = String::new();
    conn.read_to_string(&mut response).expect("read scrape");
    let (headers, body) = response.split_once("\r\n\r\n").expect("parse scrape");
    assert!(headers.starts_with("HTTP/1.1 200 "), "{response}");
    body.lines()
        .find_map(|line| line.strip_prefix("private_distill_runs_total "))
        .expect("distill run sample")
        .parse()
        .expect("numeric distill run count")
}
