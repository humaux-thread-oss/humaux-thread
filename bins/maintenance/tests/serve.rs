//! `maintenance::tests::serve` — the resident `humaux-maintenance --serve` daemon and its one-shot twin `sweep once`
//!   against real throwaway PostgreSQL databases (ADR-0062 D-A..D-D, D-L, D-Q; card 35 S1/S2): required keys, the
//!   lag relation, one counted cycle, 503 and recovery across a closed PG port, SIGTERM between calls, the tenant
//!   page rotation, the §77-gated one-page sweep with its per-task counts, the boot refusal of both resident
//!   modes when the migrator DSN is in their environment (ADR-0063 D-H, T-H3), the PARTITIONS proposer with its
//!   `partition_horizon_months` family (ADR-0063 D-K, T-K1..T-K3), and the DR_EVIDENCE task with the six DR
//!   families (ADR-0064 D-K / 10.11 D; card 37 T-K1..T-K4, T-K3' through the archiver parameter seam), and the
//!   QUOTA_RENEWAL task's lead refusal and `quota_window_horizon_seconds` sample (ADR-0072 D-C, D-D).
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-telemetry, serde_json, time, tokio]; services=[PostgreSQL(any), PostgreSQL(owner)
//!   r=[control.confirm_tokens, control.partition_registry, control.quota_windows, control.retention_policies, control.retrieval_provider_admission_limits, ops.maintenance_receipts, ops.retrieval_provider_budget_reservations,
//!   ops.stage_runs, ops.wal_archive_failures, private.ingest_tickets, public.allowed_quota_horizon]
//!   w=[control.confirm_tokens, control.entitlement_snapshots, control.quota_windows, control.retrieval_provider_admission_limits, control.tenants, control.usage_reservations, control.users,
//!   control.workspaces,
//!   ops.backup_receipts, ops.backup_sets, ops.jobs, ops.model_call_ledger, ops.restore_drills, ops.retrieval_provider_budget_allocations, ops.retrieval_provider_budget_reservations, ops.selection_snapshots,
//!   private.ingest_tickets, projection.stream_log]
//!   x=[control.maintenance_tenant_page, control.reap_quota_reservations], PostgreSQL(role_maintenance),
//!   HTTP(loopback), subprocess(humaux-maintenance)];
//!   env=[CARGO_TARGET_TMPDIR, HUMAUX_GATEWAY_PROJECTION_LAG_SECONDS, HUMAUX_MAINTENANCE_DR_PGDATA_FS_PATH,
//!   HUMAUX_MAINTENANCE_DR_REPO_FS_PATH, HUMAUX_MAINTENANCE_HEALTH_SAMPLE_SECONDS,
//!   HUMAUX_MAINTENANCE_HEALTH_SERVE_METRICS_ADDR, HUMAUX_MAINTENANCE_SERVE_CONFIRM_TOKENS_CONSUMED_RETENTION_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_CYCLE_SECONDS, HUMAUX_MAINTENANCE_SERVE_DR_EVIDENCE_EVERY_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_INGEST_TICKETS_EVERY_SECONDS, HUMAUX_MAINTENANCE_SERVE_INGEST_TICKETS_LIMIT,
//!   HUMAUX_MAINTENANCE_SERVE_JOBS_DEAD_RETENTION_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_JOBS_DONE_RETENTION_SECONDS, HUMAUX_MAINTENANCE_SERVE_LOST_AFTER_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_LOST_EVERY_SECONDS, HUMAUX_MAINTENANCE_SERVE_LOST_LIMIT,
//!   HUMAUX_MAINTENANCE_SERVE_METRICS_ADDR, HUMAUX_MAINTENANCE_SERVE_PARTITIONS_EVERY_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_LEAD_SECONDS, HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_SUBSCRIPTION_MONTHS,
//!   HUMAUX_MAINTENANCE_SERVE_REDRIVE_COOLDOWN_SECONDS, HUMAUX_MAINTENANCE_SERVE_REISSUE_COOLDOWN_SECONDS,
//!   HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN,
//!   HUMAUX_MIGRATOR_PG_DSN, HUMAUX_PRIVATE_WORKER_DISTILL_BUDGET_WINDOW_SECS];
//!   modules=[adapters::maintenance_repo, adapters::postgres, adapters::quota_repo, application::read_quota, domain::ids, maintenance::tests::support::throwaway, telemetry::degrade]
//! Called-by: [cargo-test]
//! Invariants: [every DB test owns its throwaway database humaux_thread_c35_serve_<pid>_<n>, dropped by the
//!   fixture's Drop even on panic, so no LOST transition ever touches the shared dev database; every spawned
//!   daemon is killed by its own Drop; the key tests point at a closed port and never reach a database]
//! Spec: Baseline §15.2; §15.6; §77; §78.1; §79.2; ADR-0037; ADR-0057 D-F; ADR-0062 D-A; ADR-0062 D-B; ADR-0062 D-D;
//!   ADR-0062 D-Q; ADR-0063 D-H; ADR-0063 D-K; ADR-0064 D-K; ADR-0064 10.11 D; ADR-0072 D-C; ADR-0072 D-D

use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use humaux_telemetry::degrade::DegradeCode;
use serde_json::Value;

#[path = "support/throwaway.rs"]
#[allow(dead_code)]
mod throwaway;
use throwaway::{BIN, Db, MAINTENANCE_DSN, Serve, free_addr, get, poll, run};

const CYCLE_SECONDS: &str = "HUMAUX_MAINTENANCE_SERVE_CYCLE_SECONDS";
const LOST_AFTER_SECONDS: &str = "HUMAUX_MAINTENANCE_SERVE_LOST_AFTER_SECONDS";
const LAG_SECONDS: &str = "HUMAUX_GATEWAY_PROJECTION_LAG_SECONDS";
/// A DSN nothing listens on: a config check that passes when it should not reaches the connect and names the DSN.
const CLOSED_DSN: &str = "postgres://role_maintenance:unused@127.0.0.1:1/none";
/// ADR-0063 D-K: the PARTITIONS cadence (seconds, >= CYCLE_SECONDS).
const PARTITIONS_EVERY: &str = "HUMAUX_MAINTENANCE_SERVE_PARTITIONS_EVERY_SECONDS";
/// ADR-0064 D-K: the DR_EVIDENCE cadence (seconds, >= CYCLE_SECONDS).
const DR_EVIDENCE_EVERY: &str = "HUMAUX_MAINTENANCE_SERVE_DR_EVIDENCE_EVERY_SECONDS";
/// ADR-0072 D-C / D-D: the renewal lead (seconds, > the 7-day QuotaWindowRenewalMissing threshold).
const QUOTA_RENEWAL_LEAD: &str = "HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_LEAD_SECONDS";
/// ADR-0072 D-D: the renewal gauge's unlabeled sample line prefix.
const HORIZON_SAMPLE: &str = "quota_window_horizon_seconds ";
/// Their `/status` and receipt labels, in the same order.
const LABELS: [&str; 10] = [
    "lost",
    "ingest_tickets",
    "quota_reservations",
    "quota_renewal",
    "provider_budgets",
    "confirm_tokens",
    "snapshots",
    "jobs",
    "reissue",
    "redrive",
];
/// The §77 fields every writing subcommand requires.
const ADMIN: [&str; 8] = [
    "--actor",
    "ops@example.test",
    "--reason",
    "card 35 T-Q1",
    "--ticket",
    "T-Q1",
    "--step-up-auth",
    "test-step-up",
];

/// Every key `--serve` requires, with values valid for `cycle` seconds (EVERY = CYCLE, LOST_AFTER > LAG).
fn keys(addr: SocketAddr, dsn: &str, cycle: u64, tenants_per_run: u32) -> Vec<(String, String)> {
    throwaway::serve_keys(
        addr,
        dsn,
        cycle,
        tenants_per_run,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    )
}

/// The keys `sweep once` reads: every `--serve` key but the listener and the cadences (ADR-0062 D-Q).
fn once_keys(dsn: &str) -> Vec<(String, String)> {
    keys(free_addr(), dsn, 5, 1000)
        .into_iter()
        .filter(|(k, _)| {
            k != "HUMAUX_MAINTENANCE_SERVE_METRICS_ADDR" && !k.ends_with("_EVERY_SECONDS")
        })
        .collect()
}

fn serve_with(env: &[(String, String)]) -> std::process::Output {
    let env: Vec<(&str, String)> = env.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    run(&["--serve"], &env)
}

fn spawn(env: &[(String, String)]) -> Serve {
    // dep: subprocess(humaux-maintenance) — the resident `--serve` under test
    let child = Command::new(BIN)
        .arg("--serve")
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn humaux-maintenance --serve");
    Serve(child)
}

fn status(addr: SocketAddr) -> Value {
    let (code, body) = get(addr, "/status").expect("/status answers");
    assert_eq!(code, 200, "{body}");
    serde_json::from_str(&body).expect("/status is JSON")
}

/// Polls `/status` until at least `n` cycles finished.
fn after_cycles(addr: SocketAddr, n: u64, within: Duration) -> Value {
    let answer = poll(addr, "/status", within, |(code, body)| {
        *code == 200
            && serde_json::from_str::<Value>(body)
                .is_ok_and(|s| s["cycles"].as_u64().is_some_and(|c| c >= n))
    });
    let (_, body) = answer.expect("/status answers");
    let status: Value = serde_json::from_str(&body).expect("/status is JSON");
    assert!(
        status["cycles"].as_u64().is_some_and(|c| c >= n),
        "fewer than {n} cycles within {within:?}: {status}"
    );
    status
}

fn db(test: &str) -> Option<Db> {
    throwaway::db(test, "c35_serve")
}

/// One orphan ISSUED ticket (no job) issued two hours ago on a fresh tenant; returns the tenant.
fn seed_orphan(db: &mut Db, name: &str) -> String {
    let row = db
        .client()
        .query_one(
            "WITH t AS (INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id) \
             INSERT INTO projection.stream_log (tenant_id, scope_kind, scope_id, domain, projection_kind, \
               projection_version, stream_seq, commit_seq, state, issued_at) \
             SELECT tenant_id, 'workspace', gen_random_uuid(), 'code', 'retrieval_card', 'v1', 1, 1, 'ISSUED', \
               now() - interval '2 hours' FROM t RETURNING tenant_id::text",
            &[&name],
        )
        .expect("seed an orphan ticket");
    row.get(0)
}

fn ticket_state(db: &mut Db, tenant: &str) -> String {
    db.client()
        .query_one(
            "SELECT state FROM projection.stream_log WHERE tenant_id = $1::text::uuid",
            &[&tenant],
        )
        .expect("ticket row")
        .get(0)
}

fn task<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["last_cycle"]
        .as_array()
        .and_then(|tasks| tasks.iter().find(|t| t["task"] == name))
        .unwrap_or_else(|| panic!("task {name} missing from last_cycle: {status}"))
}

/// T-B1: every key is required by name before any connection (§78.1). Fault: give CYCLE_SECONDS a default ⇒
/// removing it no longer names it (the run reaches the closed DSN instead) ⇒ red.
#[test]
fn serve_refuses_to_boot_without_each_key_naming_it() {
    let full = keys(free_addr(), CLOSED_DSN, 1, 10);
    for (i, (key, _)) in full.iter().enumerate() {
        let mut env = full.clone();
        env.remove(i);
        let out = serve_with(&env);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "without {key}: {stderr}");
        assert!(stderr.contains(key.as_str()), "without {key}: {stderr}");
    }
    for (key, bad) in [
        (CYCLE_SECONDS, "0"),
        ("HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN", "0"),
        ("HUMAUX_MAINTENANCE_SERVE_LOST_LIMIT", "0"),
        // An EVERY below the cycle could never be honoured.
        ("HUMAUX_MAINTENANCE_SERVE_LOST_EVERY_SECONDS", "0"),
        // ADR-0062 D-N: a zero cool-down would reissue a ticket the moment it fails.
        ("HUMAUX_MAINTENANCE_SERVE_REISSUE_COOLDOWN_SECONDS", "0"),
        // ADR-0062 D-P: a zero cool-down would re-drive a death in the pass that killed it.
        ("HUMAUX_MAINTENANCE_SERVE_REDRIVE_COOLDOWN_SECONDS", "0"),
        // ADR-0072 D-D: a lead at the 7-day alert threshold fires QuotaWindowRenewalMissing every period.
        (QUOTA_RENEWAL_LEAD, "604800"),
        (
            "HUMAUX_MAINTENANCE_SERVE_QUOTA_RENEWAL_SUBSCRIPTION_MONTHS",
            "0",
        ),
    ] {
        let env: Vec<(String, String)> = full
            .iter()
            .map(|(k, v)| (k.clone(), if k == key { bad.to_owned() } else { v.clone() }))
            .collect();
        let out = serve_with(&env);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{key}={bad}: {stderr}");
        assert!(stderr.contains(key), "{key}={bad}: {stderr}");
    }
}

/// Card W0 (ADR-0072 D-D): the lead must exceed the renewal alert's 7-day threshold; at it or below, boot refuses and
/// names the key. Fault: drop the threshold check ⇒ 604800 reaches the closed DSN (exit 1, not 2) ⇒ red.
#[test]
fn serve_refuses_a_renewal_lead_not_above_the_alert_threshold() {
    for lead in ["604800", "3600"] {
        let env: Vec<(String, String)> = keys(free_addr(), CLOSED_DSN, 1, 10)
            .into_iter()
            .map(|(k, v)| {
                if k == QUOTA_RENEWAL_LEAD {
                    (k, lead.to_owned())
                } else {
                    (k, v)
                }
            })
            .collect();
        let out = serve_with(&env);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "lead {lead}: {stderr}");
        assert!(
            stderr.contains(QUOTA_RENEWAL_LEAD) && stderr.contains("QuotaWindowRenewalMissing"),
            "names the key and the alert: {stderr}"
        );
    }
}

/// T-B2 (ADR-0057 D-F): LOST_AFTER must exceed the gateway's lag key, or a stalled ticket turns LOST before it
/// ever reads as lag. Fault: drop the relation check ⇒ the run reaches the closed DSN ⇒ red.
#[test]
fn serve_refuses_lost_after_not_above_projection_lag() {
    for (lost_after, lag) in [("60", "60"), ("30", "60")] {
        let env: Vec<(String, String)> = keys(free_addr(), CLOSED_DSN, 1, 10)
            .into_iter()
            .map(|(k, v)| match k.as_str() {
                LOST_AFTER_SECONDS => (k, lost_after.to_owned()),
                LAG_SECONDS => (k, lag.to_owned()),
                _ => (k, v),
            })
            .collect();
        let out = serve_with(&env);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{lost_after}/{lag}: {stderr}");
        assert!(
            stderr.contains(LOST_AFTER_SECONDS) && stderr.contains(LAG_SECONDS),
            "names both keys: {stderr}"
        );
    }
}

/// T-A1: one cycle runs every due task over every tenant, sweeps the orphan LOST and answers 200; a failing door
/// makes the next cycles answer 503 naming the task, and the grant back makes it 200 again. Fault: the verdict
/// ignores failures ⇒ 200 after the revoke ⇒ red.
#[test]
fn one_cycle_answers_200_and_counts_each_due_task() {
    let Some(mut db) = db("one_cycle_answers_200_and_counts_each_due_task") else {
        return;
    };
    let orphan = seed_orphan(&mut db, "c35-serve-orphan");
    db.sql("INSERT INTO control.tenants (name) VALUES ('c35-serve-idle')");
    let tenants: i64 = db
        .client()
        .query_one("SELECT count(*) FROM control.tenants", &[])
        .expect("tenant count")
        .get(0);
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 1, 1000));
    let status = after_cycles(addr, 1, Duration::from_secs(15));
    for name in LABELS {
        let run = task(&status, name);
        assert_eq!(run["ran"], true, "{name}: {status}");
        assert_eq!(run["tenants"].as_i64(), Some(tenants), "{name}: {status}");
        assert_eq!(run["failed"], 0, "{name}: {status}");
    }
    assert_eq!(task(&status, "lost")["affected"], 1, "{status}");
    // ADR-0061 D-B: the identity document every resident mode serves; `humaux-admin q degrade.counters` reads its
    // `degrade` block on every ops address (the card-35 rehearsal was red on its absence).
    assert_eq!(status["process"], "humaux-maintenance", "{status}");
    assert_eq!(status["mode"], "--serve", "{status}");
    assert!(
        status.get("git_sha").is_some() && status["started_at"].is_u64(),
        "{status}"
    );
    let degrade = status["degrade"].as_object().expect("degrade object");
    for code in DegradeCode::ALL {
        let key = code.as_str();
        let entry = degrade
            .get(key)
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("missing degrade object for {key}"));
        assert_eq!(
            entry.get("count").and_then(Value::as_u64),
            Some(0),
            "{key}.count"
        );
        assert_eq!(
            entry.get("last_fired_at"),
            Some(&Value::Null),
            "{key}.last_fired_at"
        );
    }
    assert_eq!(degrade.len(), DegradeCode::ALL.len());
    assert_eq!(ticket_state(&mut db, &orphan), "LOST");
    let ready = poll(addr, "/metrics", Duration::from_secs(5), |(c, _)| *c == 200);
    let (code, body) = ready.expect("/metrics after a clean cycle");
    assert_eq!(code, 200, "ready after a clean cycle: {body}");
    // ADR-0062 D-S: one ok run per tenant door call, the swept orphan as one LOST row, every pair seeded.
    let lost_ok = sample(
        &body,
        r#"maintenance_task_runs_total{task="lost",outcome="ok"}"#,
    );
    assert!(lost_ok >= tenants, "a run per tenant call: {body}");
    assert_eq!(
        sample(&body, r#"maintenance_task_rows_total{task="lost"}"#),
        1,
        "{body}"
    );
    assert_eq!(
        sample(
            &body,
            r#"maintenance_task_runs_total{task="redrive",outcome="failed"}"#
        ),
        0,
        "{body}"
    );

    db.sql("REVOKE EXECUTE ON FUNCTION control.reap_quota_reservations(uuid,integer) FROM role_maintenance");
    let failed = poll(addr, "/metrics", Duration::from_secs(10), |(c, _)| {
        *c == 503
    });
    let (code, body) = failed.expect("/metrics after the revoke");
    assert_eq!(code, 503, "a failed call must not answer ready: {body}");
    assert!(
        body.contains("quota_reservations"),
        "503 names the task: {body}"
    );
    db.sql("GRANT EXECUTE ON FUNCTION control.reap_quota_reservations(uuid,integer) TO role_maintenance");
    let back = poll(addr, "/metrics", Duration::from_secs(10), |(c, _)| {
        *c == 200
    });
    let (code, body) = back.expect("/metrics after the re-grant");
    assert_eq!(code, 200, "recovers after the re-grant: {body}");
    assert!(
        sample(
            &body,
            r#"maintenance_task_runs_total{task="quota_reservations",outcome="failed"}"#
        ) > 0,
        "the revoked door's failed calls stay counted (§42 MaintenanceTaskFailing): {body}"
    );
}

/// §15.6 / ADR-0123 D4: the resident task calls the owner door and retains the exact issued denominator.
#[test]
fn ingest_ticket_task_expires_due_rows_in_a_real_cycle() {
    use humaux_adapters::maintenance_repo::MaintenanceTask;

    let Some(mut db) = db("ingest_ticket_task_expires_due_rows_in_a_real_cycle") else {
        return;
    };
    let tenant = seed_orphan(&mut db, "ingest-expiry-cycle");
    // dep: PostgreSQL(owner) — §15.6 due and fresh tickets on the same tenant
    let seeded = db.client().execute(
        "INSERT INTO private.ingest_tickets (tenant_id, scope_kind, scope_id, batch_id, client_batch_id, \
             ordinal, expires_at) \
         SELECT $1::text::uuid, 'workspace', gen_random_uuid(), gen_random_uuid(), 'cycle', v.ordinal, \
             now() + make_interval(secs => v.seconds) \
         FROM (VALUES (1, -3600), (2, 3600)) v(ordinal, seconds)",
        &[&tenant],
    ).expect("seed ingest tickets");
    assert_eq!(seeded, 2);
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 10, 1000));
    let status = after_cycles(addr, 1, Duration::from_secs(15));
    let tasks = status["last_cycle"].as_array().expect("closed task list");
    assert_eq!(tasks.len(), 13);
    assert_eq!(
        tasks
            .iter()
            .map(|t| t["task"].as_str().expect("task label"))
            .collect::<Vec<_>>(),
        MaintenanceTask::ALL.map(MaintenanceTask::label)
    );
    let run = task(&status, "ingest_tickets");
    assert_eq!(run["ran"], true, "{status}");
    assert_eq!(run["failed"], 0, "{status}");
    assert_eq!(run["affected"], 1, "{status}");
    // dep: PostgreSQL(owner) — read back every row, including the unexpired denominator entry
    let states: Vec<(i32, String)> = db
        .client()
        .query(
            "SELECT ordinal, state FROM private.ingest_tickets ORDER BY ordinal",
            &[],
        )
        .expect("retained tickets")
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(
        states,
        [(1, "EXPIRED".to_owned()), (2, "ISSUED".to_owned())]
    );
}

/// The value of the exposition sample whose name and labels are exactly `series`.
fn sample(body: &str, series: &str) -> i64 {
    body.lines()
        .find_map(|l| l.strip_prefix(series)?.trim().parse::<f64>().ok())
        .map_or_else(
            || panic!("{series} missing from /metrics: {body}"),
            |v| v as i64,
        )
}

/// A loopback TCP proxy in front of PostgreSQL that the test can close (every live connection cut, port freed)
/// and reopen on the same port.
struct Proxy {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Proxy {
    // ponytail: the accept loop and its nested per-connection spawn nest past clippy.toml's ceiling of 5
    // (§78.4 / G-M01-8) and M01-6 refactors nothing; extract the connection pump when this proxy is next
    // touched.
    #[allow(clippy::excessive_nesting)]
    fn open(listen: SocketAddr, upstream: String) -> Self {
        let listener = TcpListener::bind(listen).expect("bind the proxy port");
        listener.set_nonblocking(true).expect("nonblocking accept");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let live: Mutex<Vec<TcpStream>> = Mutex::new(Vec::new());
            while !flag.load(Ordering::Acquire) {
                let Ok((client, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                // dep: PostgreSQL(any) — the real server behind the test's loopback proxy
                let Ok(server) = TcpStream::connect(&upstream) else {
                    continue;
                };
                client.set_nonblocking(false).expect("blocking client");
                let mut guard = live.lock().expect("live list");
                for (from, to) in [(&client, &server), (&server, &client)] {
                    let (mut from, mut to) = (
                        from.try_clone().expect("clone"),
                        to.try_clone().expect("clone"),
                    );
                    guard.push(from.try_clone().expect("clone"));
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(Shutdown::Both);
                    });
                }
            }
            for stream in live.lock().expect("live list").iter() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("proxy thread");
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.close();
    }
}

/// `host:port` of a `postgres://user:pass@host:port/db?q` DSN, and the DSN with that authority replaced.
fn reroute(dsn: &str, to: SocketAddr) -> (String, String) {
    let at = dsn.rfind('@').expect("dsn has userinfo");
    let slash = at + dsn[at..].find('/').expect("dsn has a database path");
    let upstream = dsn[at + 1..slash].to_owned();
    (upstream, format!("{}@{to}{}", &dsn[..at], &dsn[slash..]))
}

/// T-A2: the daemon's database goes away (the proxy closes: live connections cut, port refused) ⇒ cycles fail,
/// `/metrics` answers 503 and the process stays alive; the port reopens ⇒ 200 without a restart. Fault: a cycle
/// failure returns `Err` ⇒ the process exits ⇒ red.
#[test]
fn a_closed_pg_port_fails_cycles_with_503_and_recovers_without_restart() {
    let Some(db) = db("a_closed_pg_port_fails_cycles_with_503_and_recovers_without_restart") else {
        return;
    };
    let port = free_addr();
    let (upstream, via_proxy) = reroute(&db.maintenance_dsn, port);
    let mut proxy = Proxy::open(port, upstream.clone());
    let addr = free_addr();
    let mut serve = spawn(&keys(addr, &via_proxy, 1, 100));
    let first = after_cycles(addr, 1, Duration::from_secs(15));
    assert_eq!(task(&first, "lost")["failed"], 0, "{first}");

    proxy.close();
    let failed = poll(addr, "/metrics", Duration::from_secs(15), |(c, _)| {
        *c == 503
    });
    let (code, body) = failed.expect("/metrics while PostgreSQL is unreachable");
    assert_eq!(code, 503, "{body}");
    assert!(
        serve.0.try_wait().expect("try_wait").is_none(),
        "the daemon exited on a failed cycle"
    );
    let cycles_down = status(addr)["cycles"].as_u64().expect("cycles");

    let _proxy = Proxy::open(port, upstream);
    let back = poll(addr, "/metrics", Duration::from_secs(20), |(c, _)| {
        *c == 200
    });
    assert_eq!(
        back.map(|(c, _)| c),
        Some(200),
        "recovers without a restart"
    );
    assert!(
        status(addr)["cycles"].as_u64().expect("cycles") > cycles_down,
        "cycles continue after the port reopens"
    );
    assert!(
        serve.0.try_wait().expect("try_wait").is_none(),
        "same process"
    );
}

/// T-A3 (ADR-0037 drain): SIGTERM while a long cycle is still issuing calls ⇒ exit 0 with the `stopped` receipt
/// within a quarter cycle, not at the end of the cycle. Fault: check the latch only between cycles ⇒ the exit
/// waits out the cycle budget ⇒ red.
#[test]
fn sigterm_between_calls_exits_0_with_a_stopped_receipt() {
    const CYCLE: u64 = 10;
    const TENANTS: u32 = 5000;
    let Some(mut db) = db("sigterm_between_calls_exits_0_with_a_stopped_receipt") else {
        return;
    };
    db.sql(&format!(
        "INSERT INTO control.tenants (name) SELECT 'c35-drain-' || g FROM generate_series(1, {TENANTS}) g"
    ));
    let addr = free_addr();
    let mut serve = spawn(&keys(addr, &db.maintenance_dsn, CYCLE, TENANTS));
    let running = poll(addr, "/status", Duration::from_secs(10), |(code, body)| {
        *code == 200 && serde_json::from_str::<Value>(body).is_ok_and(|s| s["in_cycle"] == true)
    });
    assert!(running.is_some(), "the first cycle never started");
    std::thread::sleep(Duration::from_secs(1));
    let mid = status(addr);
    assert_eq!(
        mid["in_cycle"], true,
        "the cycle must still be issuing calls: {mid}"
    );
    assert_eq!(mid["cycles"], 0, "{mid}");
    let (exit, took, receipt) = serve.terminate(Duration::from_secs(2 * CYCLE));
    println!("sigterm: exit={exit} took={took:?} receipt={receipt}");
    assert!(exit.success(), "exit {exit}");
    assert!(
        took < Duration::from_secs(CYCLE) / 4,
        "SIGTERM waited {took:?}: the latch must be checked between calls, not between cycles"
    );
    let receipt: Value = serde_json::from_str(receipt.trim()).expect("one JSON receipt");
    assert_eq!(receipt["outcome"], "stopped", "{receipt}");
    assert_eq!(receipt["command"], "--serve", "{receipt}");
    // dep: HTTP(loopback) — the closed ops port must refuse
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err(),
        "the ops port is still open after exit"
    );
}

/// T-A4 (ADR-0062 D-A): the listener is up before the first cycle has finished, and until it has `/metrics` answers
/// 503 saying so — never 200 with zero counters; after the first clean cycle it answers 200. A long first cycle (5000
/// tenants, one page each, a 4 s budget) holds the window open. Fault: start the record as a good outcome
/// (`Last::ok()` in `serve`) ⇒ 200 mid-first-cycle ⇒ red.
#[test]
fn metrics_answers_503_until_the_first_cycle_finishes() {
    const CYCLE: u64 = 4;
    const TENANTS: u32 = 5000;
    let Some(mut db) = db("metrics_answers_503_until_the_first_cycle_finishes") else {
        return;
    };
    db.sql(&format!(
        "INSERT INTO control.tenants (name) SELECT 'c35-first-' || g FROM generate_series(1, {TENANTS}) g"
    ));
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, CYCLE, TENANTS));
    let running = poll(addr, "/status", Duration::from_secs(10), |(code, body)| {
        *code == 200
            && serde_json::from_str::<Value>(body)
                .is_ok_and(|s| s["in_cycle"] == true && s["cycles"] == 0)
    });
    assert!(running.is_some(), "the first cycle never started");
    let (code, body) = get(addr, "/metrics").expect("/metrics answers");
    let mid = status(addr);
    assert_eq!(
        mid["cycles"], 0,
        "the scrape must land inside the first cycle: {mid}"
    );
    println!("mid-first-cycle /metrics => {code}: {body}");
    assert_eq!(code, 503, "booted is not ready: {body}");
    assert!(body.contains("pending"), "503 names the state: {body}");
    after_cycles(addr, 1, Duration::from_secs(30));
    let ready = poll(addr, "/metrics", Duration::from_secs(10), |(c, _)| {
        *c == 200
    });
    assert_eq!(
        ready.as_ref().map(|(c, _)| *c),
        Some(200),
        "ready after the first clean cycle: {ready:?}"
    );
}

/// T-D1 (ADR-0062 D-D): walking `control.maintenance_tenant_page` as role_maintenance with a small page visits
/// every tenant exactly once and ends on a short page; `p_limit <= 0` is refused. Fault: `>=` for `>` in the
/// keyset predicate ⇒ the cursor tenant repeats ⇒ red.
#[test]
fn the_tenant_page_walks_every_tenant_once_per_rotation() {
    let Some(mut db) = db("the_tenant_page_walks_every_tenant_once_per_rotation") else {
        return;
    };
    db.sql(
        "INSERT INTO control.tenants (name) SELECT 'c35-page-' || g FROM generate_series(1, 7) g",
    );
    let client = db.client();
    let mut all: Vec<String> = client
        .query("SELECT tenant_id::text FROM control.tenants", &[])
        .expect("every tenant (owner)")
        .iter()
        .map(|r| r.get(0))
        .collect();
    all.sort();
    let mut txn = client.transaction().expect("txn");
    // dep: PostgreSQL(role_maintenance) — role switch: the page is walked as the daemon's role
    txn.batch_execute("SET LOCAL ROLE role_maintenance")
        .expect("act as role_maintenance");
    let mut seen: Vec<String> = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..=all.len() {
        let page: Vec<String> = txn
            .query(
                "SELECT t::text FROM control.maintenance_tenant_page($1::text::uuid, 3) AS t",
                &[&after],
            )
            .expect("tenant page as role_maintenance")
            .iter()
            .map(|r| r.get(0))
            .collect();
        seen.extend(page.iter().cloned());
        if page.len() < 3 {
            break;
        }
        after = page.last().cloned();
    }
    assert_eq!(
        seen, all,
        "one rotation = every tenant once, in tenant_id order"
    );
    let refused = txn
        .query("SELECT control.maintenance_tenant_page(NULL, 0)", &[])
        .expect_err("p_limit 0 is refused");
    assert_eq!(
        refused.code().map(|c| c.code()),
        Some("22023"),
        "{refused:?}"
    );
}

/// §15.6 / ADR-0062 D-Q: one due ingest ticket and one row per purge door, past the one-hour ages of [`keys`].
fn seed_purgeable(db: &mut Db, tenant: &str) {
    db.sql(&format!(
        "WITH u AS (INSERT INTO control.users (user_id) VALUES (gen_random_uuid()) RETURNING user_id), \
              w AS (INSERT INTO control.workspaces (tenant_id, name) VALUES ('{tenant}', 'c35 once') \
                    RETURNING workspace_id) \
         INSERT INTO control.confirm_tokens (tenant_id, user_id, operation, target_id, nonce_sha256, issued_at, \
           expires_at, workspace_id) \
         SELECT '{tenant}', u.user_id, 'memory.pin', gen_random_uuid(), \
                sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now() - interval '1 day', \
                now() - interval '1 minute', w.workspace_id FROM u, w; \
         INSERT INTO ops.selection_snapshots (tenant_id, query_fingerprint, expires_at) \
           VALUES ('{tenant}', 'c35-once', now() - interval '1 minute'); \
         INSERT INTO ops.jobs (tenant_id, job_type, status, idempotency_key, created_at) \
           VALUES ('{tenant}', 'c35.fixture', 'DONE', gen_random_uuid()::text, now() - interval '2 hours'); \
         INSERT INTO private.ingest_tickets (tenant_id, scope_kind, scope_id, batch_id, client_batch_id, \
             ordinal, expires_at) \
           VALUES ('{tenant}', 'workspace', gen_random_uuid(), gen_random_uuid(), 'once', 1, \
             now() - interval '1 hour');"
    ));
}

#[test]
fn sweep_once_attributes_ticket_counts_and_respects_the_tenant_page() {
    let Some(mut db) = db("sweep_once_attributes_ticket_counts_and_respects_the_tenant_page")
    else {
        return;
    };
    let mut tenants = [
        seed_orphan(&mut db, "c35-ticket-tenant-a"),
        seed_orphan(&mut db, "c35-ticket-tenant-b"),
    ];
    tenants.sort();
    let [selected, excluded] = tenants;
    // dep: PostgreSQL(owner) — two expired rows per tenant distinguish the two task receipts.
    db.client()
        .execute(
            "INSERT INTO private.ingest_tickets (tenant_id, scope_kind, scope_id, batch_id, client_batch_id, ordinal, expires_at)
             SELECT tenant_id, 'workspace', gen_random_uuid(), gen_random_uuid(), 'sweep', ordinal, now() - interval '1 hour'
             FROM control.tenants CROSS JOIN (VALUES (1), (2)) v(ordinal)
             WHERE tenant_id IN ($1::text::uuid, $2::text::uuid)",
            &[&selected, &excluded],
        )
        .expect("seed due ingest tickets");
    let page: i64 = db
        .client()
        .query_one(
            "SELECT count(*) FROM control.tenants WHERE tenant_id <= $1::text::uuid",
            &[&selected],
        )
        .expect("size the first page to end at the selected tenant")
        .get(0);
    let env = once_keys(&db.maintenance_dsn);
    let mut env: Vec<(&str, String)> = env.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    env.iter_mut()
        .find(|(k, _)| *k == "HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN")
        .expect("tenant page configuration")
        .1 = page.to_string();
    let mut args = vec!["sweep", "once"];
    args.extend(ADMIN);
    let out = run(&args, &env);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        [
            ticket_state(&mut db, &selected),
            ticket_state(&mut db, &excluded)
        ],
        ["LOST", "ISSUED"],
        "LOST must only touch the tenant on the selected page"
    );
    // dep: PostgreSQL(owner) — checked by tenant, including the tenant beyond the cursor.
    let expired: Vec<i64> = db
        .client()
        .query(
            "SELECT count(*) FILTER (WHERE state = 'EXPIRED') FROM private.ingest_tickets
             GROUP BY tenant_id ORDER BY tenant_id",
            &[],
        )
        .expect("expiry counts by tenant")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        expired,
        [2, 0],
        "expiry must only touch the tenant on the selected page"
    );
    let receipt: Value = serde_json::from_str(stdout.trim()).expect("sweep receipt");
    let affected = |name: &str| {
        receipt["tasks"]
            .as_array()
            .expect("tasks")
            .iter()
            .find(|task| task["task"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {receipt}"))["affected"]
            .as_u64()
    };
    assert_eq!(
        [affected("lost"), affected("ingest_tickets")],
        [Some(1), Some(2)],
        "each named task must report its own changed rows"
    );
}

#[test]
fn paged_ticket_sweep_metrics_count_committed_rows() {
    let Some(mut db) = db("paged_ticket_sweep_metrics_count_committed_rows") else {
        return;
    };
    let a = seed_orphan(&mut db, "metrics-page-a");
    let b = seed_orphan(&mut db, "metrics-page-b");
    // dep: PostgreSQL(owner) — unequal expiry counts on separate tenant pages.
    db.client()
        .execute(
            "INSERT INTO private.ingest_tickets
               (tenant_id, scope_kind, scope_id, batch_id, client_batch_id, ordinal, expires_at)
             SELECT tenant_id, 'workspace', gen_random_uuid(), gen_random_uuid(), 'metrics', ordinal,
                    now() - interval '1 hour'
             FROM control.tenants CROSS JOIN (VALUES (1), (2)) v(ordinal)
             WHERE (tenant_id = $1::text::uuid AND ordinal = 1) OR tenant_id = $2::text::uuid",
            &[&a, &b],
        )
        .expect("seed 1 and 2 due ingest tickets");
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 1, 1));
    let db = std::cell::RefCell::new(&mut db);
    let committed = || {
        // dep: PostgreSQL(owner) — independent evidence for the scrape contract.
        let row = db
            .borrow_mut()
            .client()
            .query_one(
                "SELECT (SELECT count(*) FROM projection.stream_log
                          WHERE tenant_id IN ($1::text::uuid, $2::text::uuid) AND state = 'LOST'),
                        (SELECT count(*) FROM private.ingest_tickets
                          WHERE tenant_id IN ($1::text::uuid, $2::text::uuid) AND state = 'EXPIRED')",
                &[&a, &b],
            )
            .expect("read committed ticket transitions");
        (row.get::<_, i64>(0), row.get::<_, i64>(1)) == (2, 3)
    };
    poll(addr, "/status", Duration::from_secs(20), |_| committed())
        .expect("both tenant pages commit");
    assert!(
        committed(),
        "both tenant pages must commit before the scrape"
    );
    let cycles = status(addr)["cycles"].as_u64().expect("cycle count");
    after_cycles(addr, cycles + 1, Duration::from_secs(5));
    let (code, body) = poll(addr, "/metrics", Duration::from_secs(5), |(code, _)| {
        *code == 200
    })
    .expect("/metrics after both tenant pages commit");
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        sample(&body, r#"maintenance_task_rows_total{task="lost"}"#),
        2,
        "lost"
    );
    assert_eq!(
        sample(
            &body,
            r#"maintenance_task_rows_total{task="ingest_tickets"}"#
        ),
        3,
        "ingest tickets"
    );
}

fn seed_confirmation_and_budget_sweeps(db: &mut Db, tenants: [&str; 2]) {
    db.sql(
        "INSERT INTO control.retrieval_provider_admission_limits (provider_id, region, tpm_limit, rpm_limit)
         VALUES ('sweep', NULL, 100, 100), ('sweep', 'region', 100, 100)",
    );
    for (tenant, tokens, budgets) in [(tenants[0], 2_i32, 1_i32), (tenants[1], 51_i32, 2_i32)] {
        let client = db.client();
        client
            .execute(
                "WITH t AS (
                    INSERT INTO control.tenants (tenant_id, name)
                    VALUES ($1::text::uuid, $1) RETURNING tenant_id
                 ), w AS (
                    INSERT INTO control.workspaces (tenant_id, name)
                    SELECT tenant_id, 'sweep' FROM t RETURNING tenant_id, workspace_id
                 ), u AS (
                    INSERT INTO control.users (user_id) VALUES (gen_random_uuid()) RETURNING user_id
                 )
                 INSERT INTO control.confirm_tokens
                   (tenant_id, user_id, operation, target_id, nonce_sha256, issued_at, expires_at, workspace_id)
                 SELECT tenant_id, user_id, 'memory.pin', gen_random_uuid(),
                        sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
                        now() - interval '1 day', now() - interval '1 minute', workspace_id
                 FROM w CROSS JOIN u CROSS JOIN generate_series(1, $2)",
                &[&tenant, &tokens],
            )
            .expect("seed expired confirmation tokens");
        client
            .execute(
                "WITH calls AS (
                    INSERT INTO ops.model_call_ledger (tenant_id, provider, model, purpose)
                    SELECT $1::text::uuid, 'sweep', 'model', CASE g WHEN 1 THEN 'embedding' ELSE 'rerank' END
                    FROM generate_series(1, $2) g RETURNING tenant_id, model_call_id, purpose
                 )
                 INSERT INTO ops.retrieval_provider_budget_reservations
                   (tenant_id, model_call_id, provider_id, model_id, region, purpose,
                    requested_tokens, ttl_micros, reserved_at, expires_at, status)
                 SELECT tenant_id, model_call_id, 'sweep', 'model', 'region', purpose,
                        1, 60000000, now() - interval '2 minutes', now() - interval '1 minute', 'RESERVED'
                 FROM calls",
                &[&tenant, &budgets],
            )
            .expect("seed expired provider budgets");
        client
            .execute(
                "INSERT INTO control.retrieval_provider_admission_limits
                   (tenant_id, provider_id, purpose, tpm_limit, rpm_limit)
                 SELECT $1::text::uuid, 'sweep', purpose, 100, 100
                 FROM (VALUES (NULL), ('RETRIEVAL_EMBEDDING'), ('RETRIEVAL_RERANK')) p(purpose)",
                &[&tenant],
            )
            .expect("seed tenant and purpose budget limits");
        client
            .execute(
                "INSERT INTO ops.retrieval_provider_budget_allocations
                   (tenant_id, reservation_id, limit_id, tier, limit_provider_id, limit_tenant_id,
                    limit_region, limit_purpose, limit_tpm_limit, limit_rpm_limit, tokens, requests, reserved_at)
                 SELECT r.tenant_id, r.reservation_id, l.limit_id,
                        CASE WHEN l.region IS NOT NULL THEN 'REGION'
                             WHEN l.tenant_id IS NULL THEN 'GLOBAL'
                             WHEN l.purpose IS NULL THEN 'TENANT' ELSE 'PURPOSE' END,
                        l.provider_id, l.tenant_id, l.region, l.purpose, l.tpm_limit, l.rpm_limit,
                        r.requested_tokens, 1, r.reserved_at
                 FROM ops.retrieval_provider_budget_reservations r
                 JOIN control.retrieval_provider_admission_limits l ON l.provider_id = r.provider_id
                 WHERE r.tenant_id = $1::text::uuid
                   AND (l.tenant_id IS NULL OR l.tenant_id = r.tenant_id)
                   AND (l.purpose IS NULL OR l.purpose = 'RETRIEVAL_' || upper(r.purpose))",
                &[&tenant],
            )
            .expect("seed the four budget allocations per reservation");
    }
}

#[test]
fn sweep_once_routes_confirmation_and_budget_to_separate_tenant_doors() {
    let Some(mut db) = db("sweep_once_routes_confirmation_and_budget_to_separate_tenant_doors")
    else {
        return;
    };
    let tenants = [
        "10000000-0000-0000-0000-000000000011",
        "20000000-0000-0000-0000-000000000022",
    ];
    seed_confirmation_and_budget_sweeps(&mut db, tenants);

    let mut args = vec!["sweep", "once"];
    args.extend(ADMIN);
    for (end, remaining_tokens, expired_budgets, token_count, budget_count) in [
        (tenants[0], [0, 51], [[1, 0], [0, 0]], 2, 1),
        (tenants[1], [0, 1], [[1, 0], [1, 1]], 50, 2),
    ] {
        let page: i64 = db
            .client()
            .query_one(
                "SELECT count(*) FROM control.tenants WHERE tenant_id <= $1::text::uuid",
                &[&end],
            )
            .expect("size the page through its last tenant")
            .get(0);
        let mut env = once_keys(&db.maintenance_dsn);
        env.iter_mut()
            .find(|(key, _)| key == "HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN")
            .expect("tenant page configuration")
            .1 = page.to_string();
        let env: Vec<_> = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        let out = run(&args, &env);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let committed = tenants.map(|tenant| {
            let row = db
                .client()
                .query_one(
                    "SELECT (SELECT count(*) FROM control.confirm_tokens WHERE tenant_id = $1::text::uuid),
                            count(*) FILTER (WHERE purpose = 'embedding'),
                            count(*) FILTER (WHERE purpose = 'rerank')
                     FROM ops.retrieval_provider_budget_reservations
                     WHERE tenant_id = $1::text::uuid AND status = 'EXPIRED'",
                    &[&tenant],
                )
                .expect("read committed sweep state by tenant");
            (row.get::<_, i64>(0), [row.get::<_, i64>(1), row.get::<_, i64>(2)])
        });
        for (index, purpose) in ["embedding", "rerank"].into_iter().enumerate() {
            assert_eq!(
                committed.map(|(_, budgets)| budgets[index]),
                expired_budgets.map(|budgets| budgets[index]),
                "provider budget {purpose} tenant scope through {end}"
            );
        }
        assert_eq!(
            committed.map(|(tokens, _)| tokens),
            remaining_tokens,
            "confirmation tenant scope and batch limit through {end}"
        );
        let receipt: Value = serde_json::from_str(stdout.trim()).expect("sweep receipt");
        let affected = |name: &str| {
            receipt["tasks"]
                .as_array()
                .expect("tasks")
                .iter()
                .find(|task| task["task"] == name)
                .expect("task receipt")["affected"]
                .as_u64()
        };
        assert_eq!(
            affected("provider_budgets"),
            Some(budget_count),
            "provider budget affected count: {receipt}"
        );
        assert_eq!(affected("confirm_tokens"), Some(token_count), "{receipt}");
    }
}

/// T-Q1 (ADR-0062 D-Q): `sweep once` without the §77 fields exits 2 naming the first; with them it runs every task
/// for one page on its throwaway database, cadence keys absent, and prints one receipt with the per-task counts.
/// Fault: drop the §77 check ⇒ the fieldless run sweeps and exits 0 ⇒ red.
#[test]
fn sweep_once_requires_admin_fields_and_prints_per_task_counts() {
    let Some(mut db) = db("sweep_once_requires_admin_fields_and_prints_per_task_counts") else {
        return;
    };
    let orphan = seed_orphan(&mut db, "c35-once");
    seed_purgeable(&mut db, &orphan);
    let env: Vec<(String, String)> = once_keys(&db.maintenance_dsn);
    let env: Vec<(&str, String)> = env.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();

    let refused = run(&["sweep", "once"], &env);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--actor"), "{stderr}");
    assert_eq!(
        ticket_state(&mut db, &orphan),
        "ISSUED",
        "a refused run writes nothing"
    );

    let mut args = vec!["sweep", "once"];
    args.extend(ADMIN);
    let out = run(&args, &env);
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("sweep once => {stdout}");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt: Value = serde_json::from_str(stdout.trim()).expect("one JSON receipt");
    assert_eq!(receipt["command"], "sweep once", "{receipt}");
    assert_eq!(receipt["outcome"], "swept", "{receipt}");
    for name in LABELS {
        let run = receipt["tasks"]
            .as_array()
            .and_then(|tasks| tasks.iter().find(|t| t["task"] == name))
            .unwrap_or_else(|| panic!("{name} missing: {receipt}"));
        assert_eq!(run["ran"], true, "{name}: {receipt}");
        assert_eq!(run["failed"], 0, "{name}: {receipt}");
        // The orphan has no outbox carrier, so it reaches no memory and the reissue door has nothing to drain; no
        // distill job died of its schema, so the re-drive door has nothing to re-arm; no tenant has a snapshot, so
        // none renews (ADR-0072 D-B).
        let expected = u64::from(!matches!(
            name,
            "quota_reservations" | "quota_renewal" | "provider_budgets" | "reissue" | "redrive"
        ));
        assert_eq!(run["affected"], expected, "{name}: {receipt}");
    }
    assert_eq!(ticket_state(&mut db, &orphan), "LOST");
    let left: i64 = db
        .client()
        .query_one(
            "SELECT (SELECT count(*) FROM control.confirm_tokens) + (SELECT count(*) FROM ops.selection_snapshots) \
                  + (SELECT count(*) FROM ops.jobs)",
            &[],
        )
        .expect("leftovers")
        .get(0);
    assert_eq!(left, 0, "every seeded purgeable row went through its door");
    let receipts: i64 = db
        .client()
        .query_one("SELECT count(*) FROM ops.maintenance_receipts", &[])
        .expect("receipts")
        .get(0);
    assert_eq!(receipts, 3, "one receipt per purge door that removed a row");
}

/// Starts one resident mode with `env` (every key it needs plus the migrator key) and returns its exit status and
/// stderr; panics when it is still running after 5 s, i.e. when it booted.
fn refused_boot(args: &[&str], env: &[(String, String)]) -> (Option<i32>, String) {
    // dep: subprocess(humaux-maintenance) — a resident mode that must refuse to boot
    let child = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn a resident mode");
    let mut serve = Serve(child);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = serve.0.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{args:?} booted with HUMAUX_MIGRATOR_PG_DSN in its environment"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(serve.0.stderr.as_mut().expect("piped stderr"), &mut stderr)
        .expect("read stderr");
    (status.code(), stderr)
}

/// T-H3 (ADR-0063 D-H): both resident modes refuse to boot, exit 2, when their environment defines the superuser
/// migrator DSN at all (even empty); stderr names the key and never its value, and nothing listens. Fault: delete
/// the `resident::refuse_owner_credentials()` call from either mode ⇒ that mode boots against the throwaway ⇒ red.
#[test]
fn resident_modes_refuse_to_boot_with_the_migrator_dsn_in_env() {
    const TEST: &str = "resident_modes_refuse_to_boot_with_the_migrator_dsn_in_env";
    const MIGRATOR: &str = "HUMAUX_MIGRATOR_PG_DSN";
    const DUMMY: &str = "postgres://refused@127.0.0.1:1/none";
    let Some(db) = throwaway::db(TEST, "c36_boot") else {
        return;
    };
    let serve_addr = free_addr();
    let health_addr = free_addr();
    let health_keys = |value: &str| {
        vec![
            (MAINTENANCE_DSN.to_owned(), db.maintenance_dsn.clone()),
            (
                "HUMAUX_MAINTENANCE_HEALTH_SERVE_METRICS_ADDR".to_owned(),
                health_addr.to_string(),
            ),
            (
                "HUMAUX_MAINTENANCE_HEALTH_SAMPLE_SECONDS".to_owned(),
                "1".to_owned(),
            ),
            (MIGRATOR.to_owned(), value.to_owned()),
        ]
    };
    let serve_keys = |value: &str| {
        let mut env = keys(serve_addr, &db.maintenance_dsn, 1, 100);
        env.push((MIGRATOR.to_owned(), value.to_owned()));
        env
    };
    let cases = [
        (vec!["--serve"], serve_keys(DUMMY), serve_addr),
        (vec!["--serve"], serve_keys(""), serve_addr),
        (vec!["health", "serve"], health_keys(DUMMY), health_addr),
        (vec!["health", "serve"], health_keys(""), health_addr),
    ];
    for (args, env, addr) in cases {
        let (code, stderr) = refused_boot(&args, &env);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains(
                "boot refused: HUMAUX_MIGRATOR_PG_DSN is set in a resident mode's environment (ADR-0063 D-H)"
            ),
            "{args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("refused@"),
            "{args:?} printed the value: {stderr}"
        );
        assert!(get(addr, "/metrics").is_none(), "{args:?} bound {addr}");
    }
}

/// The daemon's proposal state of every STAGE_RUNS registry row that has one: `(leaf, revision, proposed_at >=
/// effective_at of that revision)`, by leaf.
fn proposals(db: &mut Db) -> Vec<(String, i32, bool)> {
    db.client()
        .query(
            "SELECT r.leaf_name, r.proposed_policy_revision, r.proposed_at >= p.effective_at \
               FROM control.partition_registry r JOIN control.retention_policies p \
                 ON p.table_key = r.table_key AND p.policy_revision = r.proposed_policy_revision \
              WHERE r.table_key = 'STAGE_RUNS' AND r.proposed_at IS NOT NULL ORDER BY 1",
            &[],
        )
        .expect("proposals")
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect()
}

/// `true` when the exposition carries any `partition_horizon_months` sample.
fn has_horizon_sample(body: &str) -> bool {
    body.lines()
        .any(|l| l.starts_with("partition_horizon_months{"))
}

/// Asserts every closed table_key renders `months`.
fn assert_horizon(body: &str, months: i64) {
    // Every closed key, so a table added to the enum is asserted without touching this test (§41.2, ADR-0063 D-K).
    for table in humaux_adapters::maintenance_repo::PartitionTable::ALL.map(|t| t.label()) {
        assert_eq!(
            sample(
                body,
                &format!("partition_horizon_months{{table=\"{table}\"}}")
            ),
            months,
            "{table}: {body}"
        );
    }
}

/// T-K1 (ADR-0063 D-K): with revision 1 (1 month) superseded by revision 2 (2 months), the daemon proposes only the
/// leaf expired under revision 2, under revision 2; the newer expired month, the current month and the future months
/// are never proposed; every closed key renders its horizon (current month + 3 ⇒ 3) and the run counts once as ok.
/// Fault: propose under the first revision ⇒ the newer month is proposed (revision 1) ⇒ red.
#[test]
fn the_daemon_proposes_only_expired_months_of_the_latest_policy() {
    let Some(mut db) = throwaway::db(
        "the_daemon_proposes_only_expired_months_of_the_latest_policy",
        "c36_serve",
    ) else {
        return;
    };
    let c = db.client();
    let (_, oldest) = throwaway::past_leaf(c, "STAGE_RUNS", "ops.stage_runs", -3);
    throwaway::past_leaf(c, "STAGE_RUNS", "ops.stage_runs", -2);
    throwaway::effective_policy(c, "STAGE_RUNS", Some(1));
    throwaway::effective_policy(c, "STAGE_RUNS", Some(2));
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 1, 1000));
    after_cycles(addr, 2, Duration::from_secs(15));
    assert_eq!(proposals(&mut db), vec![(oldest, 2, true)]);
    let ready = poll(addr, "/metrics", Duration::from_secs(5), |(c, _)| *c == 200);
    let (code, body) = ready.expect("/metrics");
    assert_eq!(code, 200, "{body}");
    assert_horizon(&body, 3);
    assert!(
        sample(
            &body,
            r#"maintenance_task_runs_total{task="partitions",outcome="ok"}"#
        ) >= 1,
        "{body}"
    );
}

/// T-K2 (ADR-0063 D-K, review finding 7): a policy approved with a future `effective_at` is not proposed by ticks
/// before it takes effect (an early forged proposal under the same revision stays as forged); after `effective_at`
/// the next tick proposes the expired month and re-proposes the forged one, both with `proposed_at >= effective_at`,
/// and `retention execute` drops each. Fault: drop the `effective_at <= clock_timestamp()` term from the proposer ⇒
/// an early tick proposes ⇒ red.
#[test]
fn a_future_effective_policy_is_proposed_after_it_takes_effect_and_executes() {
    let Some(mut db) = throwaway::db(
        "a_future_effective_policy_is_proposed_after_it_takes_effect_and_executes",
        "c36_serve",
    ) else {
        return;
    };
    let c = db.client();
    let (forged, forged_leaf) = throwaway::past_leaf(c, "STAGE_RUNS", "ops.stage_runs", -3);
    let (fresh, fresh_leaf) = throwaway::past_leaf(c, "STAGE_RUNS", "ops.stage_runs", -2);
    let effective: String = c
        .query_one(
            "SELECT to_char((clock_timestamp() + interval '8 seconds') AT TIME ZONE 'UTC', \
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
            &[],
        )
        .expect("effective_at")
        .get(0);
    let owner = throwaway::with_db(&db.owner_dsn, &db.name);
    let retention = |args: &[&str]| {
        let mut all = vec!["retention"];
        all.extend(args);
        all.extend(ADMIN);
        run(&all, &[("HUMAUX_MIGRATOR_PG_DSN", owner.clone())])
    };
    let approved = retention(&[
        "approve",
        "--table",
        "STAGE_RUNS",
        "--months",
        "1",
        "--effective-at",
        &effective,
        "--lock-timeout-ms",
        "5000",
    ]);
    let stdout = String::from_utf8_lossy(&approved.stdout);
    assert_eq!(
        approved.status.code(),
        Some(0),
        "{stdout} {}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let receipt: Value = serde_json::from_str(stdout.trim()).expect("approve receipt");
    let policy = receipt["policy_id"].as_str().expect("policy_id").to_owned();
    throwaway::forge_proposal(db.client(), &forged, 1, "clock_timestamp()");
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 1, 1000));
    after_cycles(addr, 2, Duration::from_secs(6));
    let before: bool = db
        .client()
        .query_one(
            "SELECT clock_timestamp() < effective_at FROM control.retention_policies WHERE policy_id = $1::text::uuid",
            &[&policy],
        )
        .expect("clock")
        .get(0);
    assert!(
        before,
        "two ticks must finish before effective_at for this test to mean anything"
    );
    assert_eq!(
        proposals(&mut db),
        vec![(forged_leaf.clone(), 1, false)],
        "no tick before effective_at proposes; the early forge stays as it was"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let expected = vec![(forged_leaf, 1, true), (fresh_leaf, 1, true)];
    while proposals(&mut db) != expected {
        assert!(
            std::time::Instant::now() < deadline,
            "not (re-)proposed after effective_at: {:?}",
            proposals(&mut db)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c36_t_k2");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("export dir");
    let dir = dir.display().to_string();
    for registry in [&forged, &fresh] {
        let out = retention(&[
            "execute",
            "--policy",
            &policy,
            "--registry-id",
            registry,
            "--export-dir",
            &dir,
            "--lock-timeout-ms",
            "5000",
        ]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(r#""outcome":"dropped""#), "{stdout}");
    }
}

/// T-K3 (ADR-0063 D-K, D-F, review finding 8): with PARTITIONS every 4 cycles, a run that fails (SELECT on the
/// registry revoked) counts `{task="partitions",outcome="failed"}` and removes every `partition_horizon_months`
/// sample, so the next clean cycle's 200 renders the family header with no sample (`PartitionHorizonAbsent`), never
/// the last value; after the re-grant the family is back with the right values. Fault: skip
/// `reset_partition_horizon_months()` ⇒ the stale samples render under 200 ⇒ red.
#[test]
fn a_failed_partitions_run_removes_the_horizon_family_and_counts_failed() {
    let Some(mut db) = throwaway::db(
        "a_failed_partitions_run_removes_the_horizon_family_and_counts_failed",
        "c36_serve",
    ) else {
        return;
    };
    let addr = free_addr();
    let env: Vec<(String, String)> = keys(addr, &db.maintenance_dsn, 1, 1000)
        .into_iter()
        .map(|(k, v)| {
            if k == PARTITIONS_EVERY {
                (k, "4".to_owned())
            } else {
                (k, v)
            }
        })
        .collect();
    let _serve = spawn(&env);
    let first = poll(addr, "/metrics", Duration::from_secs(15), |(c, b)| {
        *c == 200 && has_horizon_sample(b)
    });
    let (code, body) = first.expect("/metrics after the first run");
    assert_eq!(code, 200, "{body}");
    assert_horizon(&body, 3);

    db.sql("REVOKE SELECT ON control.partition_registry FROM role_maintenance");
    let failed_series = r#"maintenance_task_runs_total{task="partitions",outcome="failed"}"#;
    let failed = poll(addr, "/metrics", Duration::from_secs(20), |(c, b)| {
        *c == 200
            && b.lines()
                .find_map(|l| l.strip_prefix(failed_series)?.trim().parse::<f64>().ok())
                .is_some_and(|n| n >= 1.0)
    });
    let (code, body) = failed.expect("/metrics after a failed run");
    assert_eq!(code, 200, "a clean cycle after the failed run: {body}");
    assert!(sample(&body, failed_series) >= 1, "{body}");
    assert!(
        body.contains("# TYPE partition_horizon_months gauge"),
        "the header stays: {body}"
    );
    assert!(
        !has_horizon_sample(&body),
        "a failed run leaves no horizon sample: {body}"
    );

    db.sql("GRANT SELECT ON control.partition_registry TO role_maintenance");
    let back = poll(addr, "/metrics", Duration::from_secs(20), |(c, b)| {
        *c == 200 && has_horizon_sample(b)
    });
    let (code, body) = back.expect("/metrics after the re-grant");
    assert_eq!(code, 200, "{body}");
    assert_horizon(&body, 3);
}

// ---- card 37 S6: the DR_EVIDENCE task (ADR-0064 D-K as corrected by 10.11 D) ----

/// 2026-09-01T00:00:00Z: the receipts below are fixed in time so each gauge value is an exact number.
const DAY0: i64 = 1_788_220_800;
const HOUR: i64 = 3_600;

fn c37_db(test: &str) -> Option<Db> {
    throwaway::db(test, "c37_serve")
}

fn value(body: &str, series: &str) -> Option<f64> {
    throwaway::sample_value(body, series)
}

/// One VERIFIED receipt for `label` as `backup run` writes it: the label identity in `ops.backup_sets` first, then
/// a receipt whose verified manifest is that identity. `measured` = (repo, repo_max, min_free, estimate) bytes.
fn seed_verified(
    db: &mut Db,
    label: &str,
    (started, stopped): (f64, f64),
    set_repo_bytes: i64,
    measured: Option<[i64; 4]>,
) {
    let m = measured.map_or([None; 4], |m| m.map(Some));
    db.client()
        .execute(
            "INSERT INTO ops.backup_sets (backup_label, manifest_sha256) \
             VALUES ($1, sha256(convert_to($1, 'UTF8'))) ON CONFLICT DO NOTHING",
            &[&label],
        )
        .expect("backup set identity");
    db.client()
        .execute(
            "INSERT INTO ops.backup_receipts (backup_label, backup_type, backup_started_at, backup_stopped_at, \
               manifest_sha256, verify_exit, verified_manifest_sha256, outcome, set_repo_bytes, repo_bytes, \
               repo_max_bytes, min_free_bytes, estimate_bytes) \
             VALUES ($1, 'full', to_timestamp($2), to_timestamp($3), sha256(convert_to($1, 'UTF8')), 0, \
               sha256(convert_to($1, 'UTF8')), 'VERIFIED', $4, $5, $6, $7, $8)",
            &[&label, &started, &stopped, &set_repo_bytes, &m[0], &m[1], &m[2], &m[3]],
        )
        .expect("VERIFIED receipt");
}

/// One FAILED receipt (a failed run or re-verification of `label`, or with `None` a budget refusal).
fn seed_failed(
    db: &mut Db,
    label: Option<&str>,
    stopped: Option<f64>,
    failure: &str,
    measured: Option<[i64; 4]>,
) {
    let m = measured.map_or([None; 4], |m| m.map(Some));
    db.client()
        .execute(
            "INSERT INTO ops.backup_receipts (backup_label, backup_type, backup_stopped_at, outcome, failure, \
               repo_bytes, repo_max_bytes, min_free_bytes, estimate_bytes) \
             VALUES ($1, 'full', to_timestamp($2), 'FAILED', $3, $4, $5, $6, $7)",
            &[&label, &stopped, &failure, &m[0], &m[1], &m[2], &m[3]],
        )
        .expect("FAILED receipt");
}

/// One drill receipt; `succeeded` is derived by `restore_drills_succeeded_derived`, so a passing row carries every
/// check and a failing one a failure.
fn seed_drill(db: &mut Db, succeeded: bool, finished: f64) {
    let sql = if succeeded {
        "INSERT INTO ops.restore_drills (succeeded, finished_at, manifest_matches, witness_a_present, \
           witness_b_absent, server_version_matches, rebuild_equivalent, repo_intact, migrations_drift, rls_unforced, \
           isolation_violations, isolation_pairs, payload_digest_mismatches, provider_calls, drill_archiver_attempts, \
           legacy_points_without_vector, residue, rebuild_points) \
         VALUES (true, to_timestamp($1), true, true, true, true, true, true, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1)"
    } else {
        "INSERT INTO ops.restore_drills (succeeded, finished_at, failure) \
         VALUES (false, to_timestamp($1), 'restore_failed')"
    };
    db.client()
        .execute(sql, &[&finished])
        .expect("drill receipt");
}

/// `--serve` keys with the DR_EVIDENCE cadence set to `every` seconds (cycle 1 s).
fn dr_keys(addr: SocketAddr, db: &Db, every: u64) -> Vec<(String, String)> {
    keys(addr, &db.maintenance_dsn, 1, 1000)
        .into_iter()
        .map(|(k, v)| {
            if k == DR_EVIDENCE_EVERY {
                (k, every.to_string())
            } else {
                (k, v)
            }
        })
        .collect()
}

const BACKUP_LOCAL: &str = r#"backup_last_success_timestamp_seconds{target="local"}"#;
const DRILL_LOCAL: &str = r#"restore_drill_last_success_timestamp_seconds{target="local"}"#;
const DR_FAILED: &str = r#"maintenance_task_runs_total{task="dr_evidence",outcome="failed"}"#;

/// T-K1 (ADR-0064 D-K): the backup gauge is the stop time of the newest set whose LATEST receipt is VERIFIED — not a
/// set verified earlier and FAILED since (its stop is later), not the newest set (FAILED only) — and the drill gauge
/// is the newest drill the table derived as succeeded, not a later failed one; no other `target` is rendered. Fault:
/// `max` over every VERIFIED row, ignoring a later FAILED → the withdrawn set's stop → red.
#[test]
fn dr_evidence_sets_both_gauges_from_the_latest_verified_receipts_only() {
    let Some(mut db) =
        c37_db("dr_evidence_sets_both_gauges_from_the_latest_verified_receipts_only")
    else {
        return;
    };
    let good = (DAY0 as f64, (DAY0 + HOUR) as f64);
    seed_verified(&mut db, "20260901-000000F", good, 100, None);
    let withdrawn = ((DAY0 + 24 * HOUR) as f64, (DAY0 + 25 * HOUR) as f64);
    seed_verified(&mut db, "20260902-000000F", withdrawn, 100, None);
    seed_failed(
        &mut db,
        Some("20260902-000000F"),
        Some(withdrawn.1),
        "verify_exit:1",
        None,
    );
    seed_failed(
        &mut db,
        Some("20260903-000000F"),
        Some((DAY0 + 49 * HOUR) as f64),
        "backup_exit:1",
        None,
    );
    seed_drill(&mut db, true, (DAY0 + 3 * 24 * HOUR) as f64);
    seed_drill(&mut db, false, (DAY0 + 4 * 24 * HOUR) as f64);

    let addr = free_addr();
    let _serve = spawn(&dr_keys(addr, &db, 1));
    let ready = poll(addr, "/metrics", Duration::from_secs(15), |(c, b)| {
        *c == 200 && value(b, BACKUP_LOCAL).is_some_and(|v| v > 0.0)
    });
    let (code, body) = ready.expect("/metrics after the first DR_EVIDENCE run");
    assert_eq!(code, 200, "{body}");
    assert_eq!(value(&body, BACKUP_LOCAL), Some(good.1), "{body}");
    assert_eq!(
        value(&body, DRILL_LOCAL),
        Some((DAY0 + 3 * 24 * HOUR) as f64),
        "{body}"
    );
    assert_eq!(
        body.matches("target=").count(),
        body.matches(r#"target="local""#).count(),
        "only target=\"local\" is rendered: {body}"
    );
    assert!(
        sample(
            &body,
            r#"maintenance_task_runs_total{task="dr_evidence",outcome="ok"}"#
        ) >= 1,
        "one counted run: {body}"
    );
}

/// T-K2 (ADR-0064 D-K): a failed DR_EVIDENCE run (SELECT on the receipts revoked on the throwaway database) counts
/// `outcome="failed"` and keeps every DR series at its last value — never reset, never 0. Fault: `reset()` (publish
/// a zero reading) on failure → the backup gauge reads 0 → red.
#[test]
fn a_failed_dr_evidence_run_keeps_the_last_values_and_counts_failed() {
    let Some(mut db) = c37_db("a_failed_dr_evidence_run_keeps_the_last_values_and_counts_failed")
    else {
        return;
    };
    let set = (DAY0 as f64, (DAY0 + HOUR) as f64);
    seed_verified(
        &mut db,
        "20260901-000000F",
        set,
        100,
        Some([1_000, 5_000, 100, 300]),
    );
    let addr = free_addr();
    let _serve = spawn(&dr_keys(addr, &db, 4));
    let first = poll(addr, "/metrics", Duration::from_secs(15), |(c, b)| {
        *c == 200 && value(b, BACKUP_LOCAL) == Some(set.1)
    });
    let (code, body) = first.expect("/metrics after the first run");
    assert_eq!(
        (code, value(&body, BACKUP_LOCAL)),
        (200, Some(set.1)),
        "{body}"
    );
    let repo_max = value(&body, r#"backup_budget_headroom_bytes{limit="repo_max"}"#);

    db.sql("REVOKE SELECT ON ops.backup_receipts FROM role_maintenance");
    let failed = poll(addr, "/metrics", Duration::from_secs(20), |(c, b)| {
        *c == 200 && value(b, DR_FAILED).is_some_and(|n| n >= 1.0)
    });
    let (code, body) = failed.expect("/metrics after a failed run");
    assert_eq!(code, 200, "a clean cycle after the failed run: {body}");
    assert_eq!(value(&body, BACKUP_LOCAL), Some(set.1), "kept: {body}");
    assert_eq!(
        value(&body, r#"backup_repo_bytes"#),
        Some(1_000.0),
        "kept: {body}"
    );
    assert_eq!(
        value(&body, r#"backup_budget_headroom_bytes{limit="repo_max"}"#),
        repo_max,
        "kept: {body}"
    );
}

/// The DB clock now, as a timestamp the seam can bind (the Docker VM's clock, not the host's).
fn db_now(db: &mut Db) -> f64 {
    db.client()
        .query_one("SELECT extract(epoch FROM clock_timestamp())::float8", &[])
        .expect("clock")
        .get(0)
}

fn at(epoch: f64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp_nanos((epoch * 1e9) as i128).expect("timestamp")
}

fn latch_rows(db: &mut Db) -> i64 {
    db.client()
        .query_one("SELECT count(*) FROM ops.wal_archive_failures", &[])
        .expect("latch rows")
        .get(0)
}

/// T-K3' (ADR-0064 10.11 D / I, dev-cluster leg; the live leg is T-J13): through the archiver parameter seam —
/// no ALTER SYSTEM, no stats reset — (a) no receipts, a failure seen in two runs → exactly one latch row, failing;
/// (b) a later archived segment → still failing; (c) no archiver failure at all (archive-off cluster = a reset) →
/// still failing; (d) a VERIFIED full started after the observation → cleared; (e) a failure after that start
/// followed by an archived segment (a queue-max drop PostgreSQL counts as archived) → latched again. Faults: the
/// `last_failed_time > last_archived_time` comparison alone → (b) red; no `-infinity` coalesce → (a) red.
#[test]
fn wal_archive_failing_latches_until_a_later_verified_full() {
    let Some(mut db) = c37_db("wal_archive_failing_latches_until_a_later_verified_full") else {
        return;
    };
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    // dep: PostgreSQL(role_maintenance) — the daemon's own statement, called through its parameter seam
    let pool = rt
        .block_on(humaux_adapters::postgres::MaintenanceDbPool::connect(
            &db.maintenance_dsn,
        ))
        .expect("maintenance pool");
    let pass = |failed: Option<f64>, archived: Option<f64>| {
        rt.block_on(humaux_adapters::maintenance_repo::dr_evidence(
            &pool,
            failed.map(at),
            archived.map(at),
        ))
        .expect("dr_evidence")
        .wal_archive_failing
    };
    let t1 = db_now(&mut db) - 600.0;
    assert!(pass(Some(t1), None), "(a) first run");
    assert!(pass(Some(t1), None), "(a) second run");
    assert_eq!(latch_rows(&mut db), 1, "(a) one row per incident");
    assert!(
        pass(Some(t1), Some(t1 + 60.0)),
        "(b) a later archived segment does not clear it"
    );
    assert!(
        pass(None, None),
        "(c) the archiver forgot the failure; the latch did not"
    );
    let started = db_now(&mut db) + 1.0;
    seed_verified(
        &mut db,
        "20261006-000000F",
        (started, started + 1.0),
        100,
        None,
    );
    assert!(
        !pass(None, None),
        "(d) a VERIFIED full started after the observation clears it"
    );
    assert_eq!(latch_rows(&mut db), 1, "(d) nothing new latched");
    let t2 = started + 60.0;
    assert!(
        pass(Some(t2), Some(t2 + 1.0)),
        "(e) a dropped segment after that start latches again"
    );
    assert_eq!(latch_rows(&mut db), 2, "(e) one more row");
}

/// T-K4 (ADR-0064 D-V / 10.11 D): no receipt → both headrooms 0; after a VERIFIED run, `repo_max` = the recorded
/// max − repo bytes − estimate (newest VERIFIED set bytes × 1.25, not the recorded estimate) and `free_floor` = live
/// repo free − min free − estimate; when the newest measuring receipt is a budget refusal (label NULL) its numbers
/// count and `repo_max` goes negative. Faults: estimate omitted → red; headroom from the newest VERIFIED receipt only
/// → the refusal is ignored, `repo_max` stays positive → red.
#[test]
fn budget_headroom_is_max_minus_repo_minus_estimate() {
    let Some(mut db) = c37_db("budget_headroom_is_max_minus_repo_minus_estimate") else {
        return;
    };
    let repo_max = r#"backup_budget_headroom_bytes{limit="repo_max"}"#;
    let free_floor = r#"backup_budget_headroom_bytes{limit="free_floor"}"#;
    let repo_free = r#"backup_disk_free_bytes{volume="repo"}"#;
    let addr = free_addr();
    let _serve = spawn(&dr_keys(addr, &db, 1));
    let first = poll(addr, "/metrics", Duration::from_secs(15), |(c, _)| {
        *c == 200
    });
    let (code, body) = first.expect("/metrics after the first run");
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        (value(&body, repo_max), value(&body, free_floor)),
        (Some(0.0), Some(0.0)),
        "{body}"
    );
    assert!(
        value(&body, repo_free).is_some_and(|v| v > 0.0),
        "live df: {body}"
    );

    let set = (DAY0 as f64, (DAY0 + HOUR) as f64);
    seed_verified(
        &mut db,
        "20260901-000000F",
        set,
        400,
        Some([1_000, 5_000, 100, 300]),
    );
    let verified = poll(addr, "/metrics", Duration::from_secs(15), |(c, b)| {
        *c == 200 && value(b, "backup_repo_bytes") == Some(1_000.0)
    });
    let (_, body) = verified.expect("/metrics after the VERIFIED receipt");
    let estimate = 400 * 5 / 4;
    assert_eq!(
        value(&body, repo_max),
        Some(f64::from(5_000 - 1_000 - estimate)),
        "{body}"
    );
    let free = value(&body, repo_free).expect("repo free");
    assert_eq!(
        value(&body, free_floor),
        Some(free - 100.0 - f64::from(estimate)),
        "{body}"
    );

    seed_failed(
        &mut db,
        None,
        None,
        "budget_repo_max:6500",
        Some([6_000, 5_000, 100, 700]),
    );
    let refused = poll(addr, "/metrics", Duration::from_secs(15), |(c, b)| {
        *c == 200 && value(b, "backup_repo_bytes") == Some(6_000.0)
    });
    let (_, body) = refused.expect("/metrics after the refusal");
    assert_eq!(
        value(&body, repo_max),
        Some(f64::from(5_000 - 6_000 - estimate)),
        "{body}"
    );
    assert!(
        value(&body, repo_max).is_some_and(|v| v < 0.0),
        "BackupBudgetLow: {body}"
    );
}

// ---- card W0: the QUOTA_RENEWAL task (ADR-0072 D-C / D-D) ----

const QUOTA_TENANT_A: &str = "34000000-0000-0000-0000-000000000001";
const QUOTA_TENANT_B: &str = "34000000-0000-0000-0000-000000000002";

fn seed_renewing_quota_tenant(db: &mut Db, tenant: &str) {
    db.client()
        .execute(
            "WITH t AS (INSERT INTO control.tenants (tenant_id, name, state) VALUES ($1::text::uuid, $1, 'ACTIVE') \
               RETURNING tenant_id) \
             INSERT INTO control.entitlement_snapshots (tenant_id, effective, computed_at) \
             SELECT tenant_id, jsonb_build_object('mcp.billable_operations.per_period', jsonb_build_object( \
               'limit', 50, 'period', 'subscription_period', 'charge_policy', 'success_only', \
               'period_start', to_char((clock_timestamp() - interval '1 second') AT TIME ZONE 'UTC', \
                 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), \
               'period_end', to_char((clock_timestamp() + interval '10 minutes') AT TIME ZONE 'UTC', \
                 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'))), clock_timestamp() \
             FROM t",
            &[&tenant],
        )
        .expect("seed a renewing tenant");
}

#[test]
fn sweep_once_reports_reaped_and_renewed_quota() {
    let Some(mut db) = db("sweep_once_reports_reaped_and_renewed_quota") else {
        return;
    };
    let tenants = [QUOTA_TENANT_A, QUOTA_TENANT_B];
    for tenant in tenants {
        seed_renewing_quota_tenant(&mut db, tenant);
    }
    db.client()
        .execute(
            "WITH w AS (
                INSERT INTO control.quota_windows
                  (tenant_id, entitlement_key, window_start, window_end, hard_limit, reserved)
                SELECT tenant_id, 'mcp.billable_operations.per_period',
                       now() - interval '1 month', now() - interval '1 minute', 50, 2
                FROM control.entitlement_snapshots WHERE tenant_id IN ($1::text::uuid, $2::text::uuid)
                RETURNING tenant_id, entitlement_key, window_start
             )
             INSERT INTO control.usage_reservations
                (request_id, tenant_id, principal_id, entitlement_key, window_start,
                 operation, request_fingerprint, units, created_at, expires_at)
             SELECT gen_random_uuid(), tenant_id, gen_random_uuid(), entitlement_key, window_start,
                    'test.sweep', repeat('0', 64), 1, now() - interval '2 minutes',
                    now() - interval '1 minute' FROM w CROSS JOIN generate_series(1, 2)",
            &[&tenants[0], &tenants[1]],
        )
        .expect("seed two expired quota reservations per tenant");

    let mut args = vec!["sweep", "once"];
    args.extend(ADMIN);
    for (page_end, released, staged) in [
        (QUOTA_TENANT_A, [2, 0], [true, false]),
        (QUOTA_TENANT_B, [2, 2], [true, true]),
    ] {
        let page: i64 = db
            .client()
            .query_one(
                "SELECT count(*) FROM control.tenants WHERE tenant_id <= $1::text::uuid",
                &[&page_end],
            )
            .expect("size the page through its last tenant")
            .get(0);
        let env = once_keys(&db.maintenance_dsn);
        let mut env: Vec<_> = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        env.iter_mut()
            .find(|(key, _)| *key == "HUMAUX_MAINTENANCE_SERVE_TENANTS_PER_RUN")
            .expect("tenant page configuration")
            .1 = page.to_string();
        let out = run(&args, &env);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            tenants.map(|tenant| {
                db.client()
                    .query_one(
                        "SELECT count(*) FROM control.usage_reservations
                         WHERE tenant_id = $1::text::uuid AND status = 'RELEASED'",
                        &[&tenant],
                    )
                    .expect("read released quota reservations")
                    .get::<_, i64>(0)
            }),
            released,
            "reap tenant scope through {page_end}"
        );
        assert_eq!(
            tenants.map(|tenant| quota_successor_committed(&mut db, tenant)),
            staged,
            "renew tenant scope through {page_end}"
        );

        let receipt: Value = serde_json::from_str(stdout.trim()).expect("sweep receipt");
        let affected = |name: &str| {
            receipt["tasks"]
                .as_array()
                .expect("tasks")
                .iter()
                .find(|task| task["task"] == name)
                .unwrap_or_else(|| panic!("missing {name}: {receipt}"))["affected"]
                .as_u64()
        };
        assert_eq!(affected("quota_reservations"), Some(2), "reaped {receipt}");
        assert_eq!(affected("quota_renewal"), Some(1), "renewed {receipt}");
    }
}

fn quota_successor_committed(db: &mut Db, tenant: &str) -> bool {
    db.client()
        .query_one(
            "SELECT s.successor_from IS NOT NULL AND EXISTS (
               SELECT 1 FROM control.quota_windows w
                WHERE w.tenant_id = s.tenant_id AND w.window_start = s.successor_from
                  AND w.entitlement_key = 'mcp.billable_operations.per_period')
             FROM control.entitlement_snapshots s WHERE s.tenant_id = $1::text::uuid",
            &[&tenant],
        )
        .expect("read the quota snapshot and successor window")
        .get(0)
}

fn seed_due_quota_successor(db: &mut Db) -> i64 {
    db.client()
        .query_one(
            r#"WITH base AS (SELECT date_trunc('second', now()) AS start),
             staged AS (
                 UPDATE control.entitlement_snapshots AS s
                 SET successor_from = base.start - interval '1 second',
                     successor = jsonb_set(s.effective,
                       '{mcp.billable_operations.per_period,period_end}',
                       to_jsonb(to_char((base.start + interval '20 days') AT TIME ZONE 'UTC',
                                        'YYYY-MM-DD"T"HH24:MI:SS"Z"')))
                 FROM base WHERE tenant_id = $1::text::uuid
                 RETURNING tenant_id, computed_at
             )
             INSERT INTO control.quota_windows
                 (tenant_id, entitlement_key, window_start, window_end, hard_limit, issued_snapshot_at)
             SELECT tenant_id, 'mcp.billable_operations.per_period', base.start,
                    base.start + interval '20 days', 50, computed_at FROM staged CROSS JOIN base
             RETURNING extract(epoch FROM window_end)::bigint"#,
            &[&QUOTA_TENANT_B],
        )
        .expect("stage a due successor whose horizon is nearer than A's")
        .get(0)
}

#[test]
fn quota_renewal_publishes_the_horizon_gauge() {
    let Some(mut db) = db("quota_renewal_publishes_the_horizon_gauge") else {
        return;
    };
    seed_renewing_quota_tenant(&mut db, QUOTA_TENANT_A);
    seed_renewing_quota_tenant(&mut db, QUOTA_TENANT_B);
    let nearer_end = seed_due_quota_successor(&mut db);
    let addr = free_addr();
    let _serve = spawn(&keys(addr, &db.maintenance_dsn, 1, 1));
    let db = std::cell::RefCell::new(&mut db);
    let committed = || {
        // dep: PostgreSQL(owner) — independent evidence of both completed renewal pages.
        let mut db = db.borrow_mut();
        quota_successor_committed(&mut db, QUOTA_TENANT_A)
            && db
                .client()
                .query_one(
                    "SELECT successor_from IS NULL FROM control.entitlement_snapshots
                     WHERE tenant_id = $1::text::uuid",
                    &[&QUOTA_TENANT_B],
                )
                .expect("read committed successor promotion")
                .get::<_, bool>(0)
    };
    poll(addr, "/status", Duration::from_secs(20), |_| committed()).expect("maintenance status");
    assert!(committed(), "both paged quota renewals must commit");
    let cycles = status(addr)["cycles"].as_u64().expect("cycle count");
    after_cycles(addr, cycles + 1, Duration::from_secs(5));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (code, body) = get(addr, "/metrics").expect("read committed quota horizon");
    let after = time::OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(code, 200, "{body}");
    assert_eq!(
        sample(
            &body,
            r#"maintenance_task_rows_total{task="quota_renewal"}"#
        ),
        1,
        "A stages one period; B promotes without staging"
    );
    assert!(
        body.contains("# TYPE quota_window_horizon_seconds gauge"),
        "{body}"
    );
    let seconds: i64 = body
        .lines()
        .find_map(|line| line.strip_prefix(HORIZON_SAMPLE))
        .expect("committed quota horizon sample")
        .parse()
        .expect("integer horizon seconds");
    assert!(
        (nearer_end - after..=nearer_end - now).contains(&seconds),
        "nearest horizon at scrape: actual {seconds}, expected [{}, {}]",
        nearer_end - after,
        nearer_end - now
    );
}

#[test]
fn quota_horizon_changes_only_after_commit() {
    use humaux_adapters::{postgres::MaintenanceDbPool, quota_repo::PgQuotaSweep};
    use humaux_application::read_quota::QuotaSweepPort;
    use humaux_domain::ids::TenantId;

    let Some(mut db) = db("quota_horizon_changes_only_after_commit") else {
        return;
    };
    seed_renewing_quota_tenant(&mut db, QUOTA_TENANT_A);
    seed_renewing_quota_tenant(&mut db, QUOTA_TENANT_B);
    let rt = tokio::runtime::Runtime::new().expect("test runtime");
    // dep: PostgreSQL(role_maintenance) — exercise the real quota door and commit.
    let pool = rt
        .block_on(MaintenanceDbPool::connect(&db.maintenance_dsn))
        .expect("maintenance pool");
    let quota = PgQuotaSweep(&pool);
    let a = TenantId(QUOTA_TENANT_A.parse().expect("tenant A"));
    let b = TenantId(QUOTA_TENANT_B.parse().expect("tenant B"));
    let renew = |tenant, months| {
        rt.block_on(quota.renew_period(tenant, Duration::from_secs(3600), months, 1))
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(quota.horizon_seconds(now), None);
    assert_eq!(renew(a, 2), Ok(1));
    let prior = quota.horizon_seconds(now).expect("committed A horizon");
    db.sql(
        r#"UPDATE control.entitlement_snapshots
           SET effective = jsonb_set(effective, '{mcp.billable_operations.per_period,period_end}',
               to_jsonb(to_char((now() + interval '1 minute') AT TIME ZONE 'UTC',
                                'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))
           WHERE tenant_id = '34000000-0000-0000-0000-000000000002';
           CREATE TABLE public.allowed_quota_horizon (window_end timestamptz PRIMARY KEY);
           ALTER TABLE control.quota_windows ADD CONSTRAINT reject_quota_commit
             FOREIGN KEY (window_end) REFERENCES public.allowed_quota_horizon (window_end)
             DEFERRABLE INITIALLY DEFERRED NOT VALID;"#,
    );
    assert!(renew(b, 1).is_err(), "deferred constraint rejects commit");
    assert!(!quota_successor_committed(&mut db, QUOTA_TENANT_B));
    assert_eq!(
        quota.horizon_seconds(now),
        Some(prior),
        "failed commit keeps the last published horizon"
    );
    db.sql("ALTER TABLE control.quota_windows DROP CONSTRAINT reject_quota_commit");
    assert_eq!(renew(b, 1), Ok(1));
    let nearer = quota.horizon_seconds(now).expect("committed B horizon");
    assert!(nearer < prior, "B is nearer than A");
    assert_eq!(quota.horizon_seconds(now + 11), Some(nearer - 11));
    db.sql("UPDATE control.tenants SET state = 'SUSPENDED' WHERE tenant_id = '34000000-0000-0000-0000-000000000002'");
    assert_eq!(renew(b, 1), Ok(0));
    assert_eq!(
        quota.horizon_seconds(now),
        Some(prior),
        "committed None removes B's old horizon"
    );
}
