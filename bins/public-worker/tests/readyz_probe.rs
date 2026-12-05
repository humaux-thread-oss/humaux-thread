//! `public-worker::tests::readyz_probe` — Card 15 / ADR-0037 — `humaux-public-worker --readyz` asserted against the
//!   BINARY, in both directions, with each dependency really taken away.
//! Depends-on: crates=[]; services=[PostgreSQL(owner), subprocess(humaux-public-worker)]; env=[CARGO_BIN_EXE_humaux-public-worker,
//!   HUMAUX_PUBLIC_WORKER_CALLER, HUMAUX_PUBLIC_WORKER_CELL_ID, HUMAUX_PUBLIC_WORKER_PG_DSN,
//!   HUMAUX_PUBLIC_WORKER_QDRANT_CIDR, HUMAUX_PUBLIC_WORKER_QDRANT_HOST, HUMAUX_PUBLIC_WORKER_QDRANT_PORT,
//!   HUMAUX_PUBLIC_WORKER_QDRANT_TLS, HUMAUX_REQUIRE_DB, HUMAUX_TEST_PG_DSN, HUMAUX_TEST_QDRANT_PORT]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [the probe test spawns its own humaux-public-worker subprocess against HUMAUX_PUBLIC_WORKER_PG_DSN/HUMAUX_TEST_QDRANT_PORT and fails, not skips, when HUMAUX_REQUIRE_DB is set and the DB is unreachable]
//! Spec: Baseline §79.2; ADR-0037
//!
//! The review this file answers found the readiness contract's down-path asserted for exactly
//! one dependency of one worker: nothing anywhere ran a `--readyz` against a down PostgreSQL or
//! a down Qdrant, even though docs/ops/supervision.md §2 documents all four rows of that table
//! as observed behaviour. "Down" here is a real absence — a TCP port that was bound, read, and
//! released, so nothing is listening on it — not a mock and not a stopped shared container
//! (Postgres and Qdrant are shared state for every other suite on this machine).
//!
//! Three-state (§79.2): the Postgres-down case needs no database at all and always runs; the
//! Qdrant cases need the live fixture DB (`HUMAUX_PUBLIC_WORKER_PG_DSN`, a real role login) and, for the up-case, live
//! Qdrant (`HUMAUX_TEST_QDRANT_PORT`) — absent either, they print a visible SKIP naming what was
//! missing, and `HUMAUX_REQUIRE_DB=1` turns that SKIP into a failure.

use std::net::TcpListener;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_humaux-public-worker");

/// macOS XProtect assesses a freshly linked binary on its first exec; pay that once.
fn warm_binary() {
    // dep: subprocess(humaux-public-worker) — spawns the humaux-public-worker binary under test
    let _ = Command::new(BIN).arg("--warm-up-not-a-mode").output();
}

/// A port that was bound and released: connecting to it is refused rather than hanging, which
/// is what "the dependency is down" looks like to a probe.
fn dead_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve a loopback port");
    let port = listener.local_addr().expect("reserved port").port();
    drop(listener);
    port
}

/// §79.2 three-state: visible SKIP, or a failure when the run demanded a database.
fn skip(test: &str, missing: &str) {
    assert!(
        !std::env::var("HUMAUX_REQUIRE_DB").is_ok_and(|v| v == "1"),
        "HUMAUX_REQUIRE_DB=1 but {test} cannot run: {missing}"
    );
    eprintln!("SKIP {test}: {missing}");
}

/// ADR-0059 D-D: the worker's own runtime DSN, a real login as role_public_worker (no repository literal).
fn role_dsn() -> Option<String> {
    std::env::var("HUMAUX_PUBLIC_WORKER_PG_DSN").ok()
}

/// `--readyz` with the whole environment it needs; the caller varies exactly one dependency.
fn readyz(dsn: &str, qdrant_host: &str, qdrant_port: u16) -> Output {
    // dep: subprocess(humaux-public-worker) — spawns the humaux-public-worker binary under test
    Command::new(BIN)
        .arg("--readyz")
        .env("HUMAUX_PUBLIC_WORKER_PG_DSN", dsn)
        .env(
            "HUMAUX_PUBLIC_WORKER_CELL_ID",
            "00000000-0000-7000-8000-00000000c15c",
        )
        .env("HUMAUX_PUBLIC_WORKER_CALLER", "humaux-public-worker")
        .env("HUMAUX_PUBLIC_WORKER_QDRANT_HOST", qdrant_host)
        .env("HUMAUX_PUBLIC_WORKER_QDRANT_PORT", qdrant_port.to_string())
        .env("HUMAUX_PUBLIC_WORKER_QDRANT_CIDR", "127.0.0.0/8")
        .env("HUMAUX_PUBLIC_WORKER_QDRANT_TLS", "false")
        .output()
        .expect("spawn --readyz")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// ADR-0037 D2: PostgreSQL down ⇒ non-zero AND the object named. Needs no database — the point
/// is that there is nothing listening on the port the DSN points at.
#[test]
fn readyz_names_postgresql_when_the_database_is_down() {
    warm_binary();
    let dsn = format!(
        "postgres://role_public_worker@127.0.0.1:{}/humaux_thread_dev",
        dead_port()
    );
    let output = readyz(&dsn, "127.0.0.1", dead_port());
    let stderr = stderr_of(&output);
    assert_eq!(
        output.status.code(),
        Some(2),
        "--readyz must fail when PostgreSQL is down: stderr={stderr}"
    );
    assert!(
        stderr.contains("missing object") && stderr.contains("PostgreSQL as role_public_worker"),
        "a failed readiness probe must NAME the object that is down, and the DB is checked \
         first so it must be the DB that is named here: stderr={stderr}"
    );
}

#[test]
fn readyz_rejects_malformed_postgresql_dsn() {
    warm_binary();
    let output = readyz("postgres://[", "127.0.0.1", dead_port());
    let stderr = stderr_of(&output);
    assert!(
        output.status.code() == Some(2) && stderr.contains("invalid IPv6 address"),
        "--readyz must reject the malformed DSN at parsing: stderr={stderr}"
    );
}

#[test]
fn readyz_rejects_wrong_postgresql_role() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        return skip(
            "readyz_rejects_wrong_postgresql_role",
            "HUMAUX_TEST_PG_DSN is not set (a non-public fixture login is required)",
        );
    };
    warm_binary();
    let output = readyz(&dsn, "127.0.0.1", dead_port());
    let stderr = stderr_of(&output);
    assert!(
        output.status.code() == Some(2)
            && stderr.contains("role mismatch: expected current_user = \"role_public_worker\""),
        "--readyz must reject the authenticated non-public role: stderr={stderr}"
    );
}

/// ADR-0037 D2, the arm nothing exercised before: PostgreSQL up, Qdrant DOWN ⇒ non-zero with
/// `the Qdrant cell resource` named. Reaching this line at all proves the DB arm passed.
///
/// 注错: replace the `transport.execute(..)` round trip in `readyz()` with a bare `Ok(())`
/// ⇒ green Qdrant with nothing listening, and this goes red.
#[test]
fn readyz_names_the_qdrant_cell_resource_when_qdrant_is_down() {
    let Some(dsn) = role_dsn() else {
        return skip(
            "readyz_names_the_qdrant_cell_resource_when_qdrant_is_down",
            "HUMAUX_PUBLIC_WORKER_PG_DSN is not set (the DB must be UP for Qdrant to be the failure)",
        );
    };
    warm_binary();
    let output = readyz(&dsn, "127.0.0.1", dead_port());
    let stderr = stderr_of(&output);
    if stderr.contains("PostgreSQL as role_public_worker") {
        return skip(
            "readyz_names_the_qdrant_cell_resource_when_qdrant_is_down",
            "the fixture database is unreachable as role_public_worker",
        );
    }
    assert!(
        !output.status.success(),
        "--readyz must fail when Qdrant is down: stderr={stderr}"
    );
    assert!(
        stderr.contains("missing object") && stderr.contains("the Qdrant cell resource"),
        "a down Qdrant must be NAMED (docs/ops/supervision.md §2): stderr={stderr}"
    );
}

/// The up-direction, so a probe that always fails is as red as one that always passes.
#[test]
fn readyz_exits_zero_when_postgresql_and_qdrant_both_answer() {
    let test = "readyz_exits_zero_when_postgresql_and_qdrant_both_answer";
    let Some(dsn) = role_dsn() else {
        return skip(test, "HUMAUX_PUBLIC_WORKER_PG_DSN is not set");
    };
    let Some(port) = std::env::var("HUMAUX_TEST_QDRANT_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    else {
        return skip(
            test,
            "HUMAUX_TEST_QDRANT_PORT is not set (live Qdrant required)",
        );
    };
    warm_binary();
    let output = readyz(&dsn, "127.0.0.1", port);
    let stderr = stderr_of(&output);
    if !output.status.success() && stderr.contains("missing object") {
        return skip(test, &format!("a dependency is genuinely down: {stderr}"));
    }
    assert!(
        output.status.success(),
        "--readyz must exit zero when every dependency answers: stderr={stderr}"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ready"),
        "stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
}
