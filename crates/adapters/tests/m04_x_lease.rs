//! X-LEASE synthetic evidence only. Install as adapters/tests/m04_x_lease.rs on a disposable evidence ref.
use postgres::{Client, NoTls, Statement, error::SqlState};
use serde_json::json;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

fn connect() -> Client {
    open(postgres::Config::new())
}

fn open(mut config: postgres::Config) -> Client {
    let mut pg = config
        .host("127.0.0.1")
        .port(5432)
        .user("postgres")
        .password("ci") // Public disposable credential from targeted.yml.
        .dbname("humaux_thread_ci")
        .connect_timeout(Duration::from_secs(3))
        .connect(NoTls)
        .expect("connect to the targeted workflow's PostgreSQL service");
    pg.batch_execute("SET statement_timeout = '4s'; SET lock_timeout = '2s'")
        .expect("bound fixture statements");
    pg
}

#[derive(Default)]
struct WaitEvents {
    micros: u64,
    count: u64,
}

struct Probe {
    client: Client,
    spend: Statement,
    events: Arc<Mutex<WaitEvents>>,
}

struct Sample {
    schedule_us: u64,
    client_us: u64,
    function_us: u64,
    lock_us: u64,
    waits: WaitEvents,
}

impl Probe {
    fn open() -> Self {
        let events = Arc::new(Mutex::new(WaitEvents::default()));
        let captured = Arc::clone(&events);
        let mut config = postgres::Config::new();
        config.notice_callback(move |notice| {
            let message = notice.message();
            let context = notice.where_().unwrap_or_default();
            if message.contains(" acquired ")
                && (message.contains(" on transaction ") || message.contains(" on tuple "))
                && context.contains("SELECT id FROM xlease.lease WHERE id=account AND active FOR ")
            {
                let (_, duration) = message
                    .rsplit_once(" after ")
                    .expect("native wait duration");
                let duration = duration.strip_suffix(" ms").expect("wait measured in ms");
                let (ms, us) = duration.split_once('.').expect("fractional wait duration");
                assert_eq!(us.len(), 3, "native wait timestamp resolution");
                let micros = ms.parse::<u64>().unwrap() * 1000 + us.parse::<u64>().unwrap();
                let mut event = captured.lock().unwrap();
                event.micros += micros;
                event.count += 1;
            }
        });
        let mut client = open(config);
        client
            .batch_execute(
                "SET client_min_messages='log'; SET log_lock_waits=on; SET deadlock_timeout='1ms'",
            )
            .unwrap();
        let spend = client
            .prepare("SELECT * FROM xlease.spend($1, $2, $3)")
            .unwrap();
        Self {
            client,
            spend,
            events,
        }
    }

    fn measure(&mut self, account: i32, op: i32, share: bool, due: Instant) -> Sample {
        let start = Instant::now();
        let reply = self
            .client
            .query_one(&self.spend, &[&account, &op, &share])
            .unwrap();
        let client_us = start.elapsed().as_micros() as u64;
        let lock_us = u64::try_from(reply.get::<_, i64>(0)).unwrap();
        let function_us = u64::try_from(reply.get::<_, i64>(1)).unwrap();
        let waits = std::mem::take(&mut *self.events.lock().unwrap());
        assert!(
            waits.micros <= lock_us && lock_us <= function_us,
            "per-request intervals disagree: wait={} statement={lock_us} function={function_us}",
            waits.micros
        );
        Sample {
            schedule_us: start.saturating_duration_since(due).as_micros() as u64,
            client_us,
            function_us,
            lock_us,
            waits,
        }
    }
}

fn calibrate(admin: &mut Client, share: bool) {
    let mut holder = connect();
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let mut hold = holder.transaction().unwrap();
    hold.query_one("SELECT id FROM xlease.lease WHERE id=1 FOR UPDATE", &[])
        .unwrap();
    let mut probe = Probe::open();
    let waiter_pid: i32 = probe
        .client
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let (ready, started) = mpsc::sync_channel(0);
    let (known_us, sample) = thread::scope(|scope| {
        let waiter = scope.spawn(move || {
            ready.send(()).unwrap();
            probe.measure(1, -1, share, Instant::now())
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let blocks: bool = admin
                .query_one(
                    "SELECT $1 = ANY(pg_blocking_pids($2))",
                    &[&holder_pid, &waiter_pid],
                )
                .unwrap()
                .get(0);
            if blocks {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "calibration never observed the known blocker"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let observed = Instant::now();
        thread::sleep(Duration::from_millis(40));
        let known_us = observed.elapsed().as_micros() as u64;
        hold.commit().unwrap();
        (known_us, waiter.join().unwrap())
    });
    assert!(
        sample.waits.count > 0 && sample.waits.micros + 1 >= known_us,
        "missing calibrated engine event: observed={known_us} log={} elapsed={}",
        sample.waits.micros,
        sample.lock_us
    );
    let immediate = Probe::open().measure(1, -2, share, Instant::now());
    assert_eq!(
        immediate.waits.count, 0,
        "no-contention negative control emitted a wait"
    );
    println!(
        "X-LEASE CALIBRATION {}",
        json!({
            "share": share, "waiter_pid": waiter_pid, "holder_pid": holder_pid,
            "confirmed_blocked_at_least_us": known_us, "pg_reported_wait_us": sample.waits.micros,
            "native_events": sample.waits.count, "lock_statement_us": sample.lock_us,
            "no_holder_native_events": immediate.waits.count, "no_holder_statement_us": immediate.lock_us,
        })
    );
    admin.batch_execute("TRUNCATE xlease.journal").unwrap();
}

fn key_share_negative_control(admin: &mut Client) {
    let mut reader = connect();
    let mut spend = reader.transaction().unwrap();
    spend
        .query_one(
            "SELECT id FROM xlease.lease WHERE id=1 AND active FOR KEY SHARE",
            &[],
        )
        .unwrap();
    assert_eq!(
        admin
            .execute("UPDATE xlease.lease SET active=false WHERE id=1", &[])
            .unwrap(),
        1
    );
    assert_eq!(
        spend
            .execute("INSERT INTO xlease.journal VALUES (-1, 1)", &[])
            .unwrap(),
        1
    );
    spend.commit().unwrap();
    let row = admin.query_one(
        "SELECT active, EXISTS(SELECT FROM xlease.journal WHERE op=-1) FROM xlease.lease WHERE id=1", &[],
    ).unwrap();
    assert!(
        !row.get::<_, bool>(0) && row.get::<_, bool>(1),
        "omitting explicit writer lock must reproduce a journal commit after seal"
    );
    println!(
        "X-LEASE NEGATIVE CONTROL bare non-key seal committed before the previously checked KEY SHARE spend; FK admitted its journal"
    );
    admin
        .batch_execute("TRUNCATE xlease.journal; UPDATE xlease.lease SET active=true WHERE id=1")
        .unwrap();
}

fn witness(admin: &mut Client, share: bool, lock_clause: &str) {
    let mut client = connect();
    let mut reader = client.transaction().unwrap();
    reader
        .query_one(
            &format!("SELECT id FROM xlease.lease WHERE id=1 {lock_clause}"),
            &[],
        )
        .unwrap();
    let mut writer = admin.transaction().unwrap();
    let outcome = writer.query_one(
        "SELECT id FROM xlease.lease WHERE id=1 FOR UPDATE NOWAIT",
        &[],
    );
    match lock_clause {
        "" => assert!(
            outcome.is_ok(),
            "negative control without row lock must admit the sealer"
        ),
        _ => assert_eq!(
            outcome.unwrap_err().code(),
            Some(&SqlState::LOCK_NOT_AVAILABLE)
        ),
    }
    writer.rollback().unwrap();
    let mut writer = admin.transaction().unwrap();
    writer
        .batch_execute("SET LOCAL lock_timeout = '100ms'")
        .unwrap();
    let outcome = writer.execute("UPDATE xlease.lease SET active=false WHERE id=1", &[]);
    if share && !lock_clause.is_empty() {
        assert_eq!(
            outcome.unwrap_err().code(),
            Some(&SqlState::LOCK_NOT_AVAILABLE)
        );
    } else {
        assert_eq!(
            outcome.unwrap(),
            1,
            "KEY SHARE does not fence a bare non-key update"
        );
    }
    writer.rollback().unwrap();
    reader.commit().unwrap();
    let mut writer = admin.transaction().unwrap();
    writer
        .query_one("SELECT id FROM xlease.lease WHERE id=1 FOR UPDATE", &[])
        .unwrap();
    writer
        .execute("UPDATE xlease.lease SET active=false WHERE id=1", &[])
        .unwrap();
    writer.commit().unwrap();
    let blocked = client
        .query_one("SELECT xlease.spend(1, 0, $1)", &[&share])
        .unwrap_err();
    assert_eq!(blocked.code(), Some(&SqlState::CHECK_VIOLATION));
    assert_eq!(blocked.as_db_error().unwrap().message(), "lease not active");
    admin
        .execute("UPDATE xlease.lease SET active=true WHERE id=1", &[])
        .unwrap();
}

fn mx(pg: &mut Client) -> [i64; 3] {
    let row = pg
        .query_one(
            "SELECT num_mxids, num_members, members_size FROM pg_get_multixact_stats()",
            &[],
        )
        .expect("PostgreSQL MultiXact statistics");
    [row.get(0), row.get(1), row.get(2)]
}

fn p95(mut values: Vec<u64>) -> u64 {
    let index = (values.len() * 95).div_ceil(100) - 1;
    *values.select_nth_unstable(index).1
}

fn measure(pg: &mut Client, order: &str, arm: usize, share: bool, accounts: i32) {
    let rps = accounts as u64 * 60;
    let requests = (rps * 8) as i32;
    let workers = if accounts == 1 { 8 } else { 32 };
    let clients: Vec<_> = (0..workers).map(|_| Probe::open()).collect();
    let mut sealer = connect();
    let before = mx(pg);
    let start = Instant::now() + Duration::from_millis(100);
    let samples = thread::scope(|scope| {
        let maintenance = scope.spawn(move || {
            for tick in 0..8 {
                let at = start + Duration::from_millis(300 + tick * 1000);
                thread::sleep(at.saturating_duration_since(Instant::now()));
                let account = (tick as i32 % accounts) + 1;
                let mut txn = sealer.transaction().unwrap();
                txn.query_one(
                    "SELECT id FROM xlease.lease WHERE id=$1 FOR UPDATE",
                    &[&account],
                )
                .unwrap();
                txn.batch_execute("SELECT pg_sleep(0.010)").unwrap();
                txn.rollback().unwrap();
            }
        });
        let handles: Vec<_> = clients
            .into_iter()
            .enumerate()
            .map(|(worker, mut probe)| {
                scope.spawn(move || {
                    let mut observations = Vec::new();
                    for i in (worker as i32..requests).step_by(workers) {
                        let at = start + Duration::from_nanos(i as u64 * 1_000_000_000 / rps);
                        thread::sleep(at.saturating_duration_since(Instant::now()));
                        let account = i % accounts + 1;
                        observations.push(probe.measure(account, i, share, at));
                    }
                    observations
                })
            })
            .collect();
        let samples: Vec<_> = handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect();
        maintenance.join().unwrap();
        samples
    });
    let elapsed_s = start.elapsed().as_secs_f64();
    let after = mx(pg);
    let stored: i64 = pg
        .query_one("SELECT count(*) FROM xlease.journal", &[])
        .unwrap()
        .get(0);
    assert_eq!(
        stored,
        i64::from(requests),
        "one durable journal row per request"
    );
    assert_eq!(samples.len(), requests as usize);
    let percentile = |sample: fn(&Sample) -> u64| p95(samples.iter().map(sample).collect());
    let censored = samples
        .iter()
        .filter(|sample| sample.waits.count == 0)
        .count();
    println!(
        "X-LEASE {}",
        json!({
            "mode": if share { "FOR SHARE" } else { "FOR KEY SHARE" },
            "order": order, "arm": arm,
            "accounts": accounts, "target_rps_total": rps, "requests": requests,
            "duration_s": elapsed_s,
            "schedule_p95_us": percentile(|s| s.schedule_us),
            "schedule_max_us": samples.iter().map(|s| s.schedule_us).max(),
            "client_query_p95_us": percentile(|s| s.client_us),
            "sql_function_p95_us": percentile(|s| s.function_us),
            "outside_function_residual_p95_us": percentile(|s| s.client_us.saturating_sub(s.function_us)),
            "row_lock_wait_p95_lower_us": percentile(|s| s.waits.micros),
            "row_lock_wait_p95_upper_us": percentile(|s| s.lock_us),
            "no_native_event_requests": censored,
            "native_wait_events": samples.iter().map(|s| s.waits.count).sum::<u64>(),
            "max_native_wait_sum_us": samples.iter().map(|s| s.waits.micros).max(),
            "multixact_before": before, "multixact_after": after,
            "multixact_delta": [after[0]-before[0], after[1]-before[1], after[2]-before[2]],
        })
    );
    pg.batch_execute("TRUNCATE xlease.journal").unwrap();
}

#[test]
fn x_lease_lock_comparison() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    assert_eq!(std::env::var("HUMAUX_REQUIRE_DB").as_deref(), Ok("1"));
    let mut pg = connect();
    let version: String = pg.query_one("SHOW server_version", &[]).unwrap().get(0);
    println!("X-LEASE PostgreSQL {version}");
    pg.batch_execute(
        "CREATE SCHEMA xlease;
         CREATE TABLE xlease.lease (id integer PRIMARY KEY, active bool NOT NULL);
         CREATE TABLE xlease.journal (op integer PRIMARY KEY, lease integer NOT NULL REFERENCES xlease.lease);
         INSERT INTO xlease.lease SELECT n, true FROM generate_series(1, 100) n;
         CREATE FUNCTION xlease.spend(account integer, operation integer, share bool)
         RETURNS TABLE(lock_us bigint, function_us bigint) LANGUAGE plpgsql AS $fn$
         DECLARE body_start timestamptz := clock_timestamp(); started timestamptz;
         BEGIN
           started := clock_timestamp();
           IF share THEN
             PERFORM id FROM xlease.lease WHERE id=account AND active FOR SHARE;
           ELSE
             PERFORM id FROM xlease.lease WHERE id=account AND active FOR KEY SHARE;
           END IF;
           IF NOT FOUND THEN RAISE EXCEPTION 'lease not active' USING ERRCODE='23514'; END IF;
           lock_us := (extract(epoch FROM clock_timestamp()-started)*1000000)::bigint;
           INSERT INTO xlease.journal VALUES (operation, account);
           PERFORM pg_sleep(0.003);
           function_us := (extract(epoch FROM clock_timestamp()-body_start)*1000000)::bigint;
           RETURN NEXT;
         END $fn$;"
    ).unwrap();
    witness(&mut pg, true, "");
    witness(&mut pg, true, "FOR SHARE");
    witness(&mut pg, false, "FOR KEY SHARE");
    key_share_negative_control(&mut pg);
    calibrate(&mut pg, true);
    calibrate(&mut pg, false);
    println!(
        "X-LEASE fence controls: both modes conflict with FOR UPDATE; bare UPDATE bypasses KEY SHARE; sealed spend refused"
    );
    let original = [(true, 1), (false, 1), (false, 100), (true, 100)];
    for (order, arms) in [
        ("original", original),
        (
            "reversed",
            [original[3], original[2], original[1], original[0]],
        ),
    ] {
        pg.batch_execute("TRUNCATE xlease.journal, xlease.lease; INSERT INTO xlease.lease SELECT n, true FROM generate_series(1, 100) n").unwrap();
        for (arm, (share, accounts)) in arms.into_iter().enumerate() {
            measure(&mut pg, order, arm + 1, share, accounts);
        }
    }
}
