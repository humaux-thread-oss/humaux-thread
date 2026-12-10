//! X-LEASE synthetic evidence only. Install as adapters/tests/m04_x_lease.rs on a disposable evidence ref.
use postgres::{Client, NoTls, error::SqlState};
use serde_json::json;
use std::thread;
use std::time::{Duration, Instant};

fn connect() -> Client {
    let mut pg = postgres::Config::new()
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

fn measure(pg: &mut Client, share: bool, accounts: i32) {
    let rps = accounts as u64 * 60;
    let requests = (rps * 8) as i32;
    let workers = if accounts == 1 { 8 } else { 32 };
    let clients: Vec<_> = (0..workers).map(|_| connect()).collect();
    let mut sealer = connect();
    let before = mx(pg);
    let start = Instant::now() + Duration::from_millis(100);
    let (mut lock_us, max_lag_us) = thread::scope(|scope| {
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
            .map(|(worker, mut client)| {
                scope.spawn(move || {
                    let spend = client.prepare("SELECT xlease.spend($1, $2, $3)").unwrap();
                    let mut observations = Vec::new();
                    for i in (worker as i32..requests).step_by(workers) {
                        let at = start + Duration::from_nanos(i as u64 * 1_000_000_000 / rps);
                        thread::sleep(at.saturating_duration_since(Instant::now()));
                        let lag = Instant::now().saturating_duration_since(at).as_micros();
                        let account = i % accounts + 1;
                        let row = client.query_one(&spend, &[&account, &i, &share]).unwrap();
                        observations.push((row.get::<_, i64>(0), lag));
                    }
                    observations
                })
            })
            .collect();
        let (mut lock_us, mut max_lag_us) = (Vec::new(), 0);
        for handle in handles {
            for (elapsed, lag) in handle.join().unwrap() {
                lock_us.push(elapsed);
                max_lag_us = max_lag_us.max(lag);
            }
        }
        maintenance.join().unwrap();
        (lock_us, max_lag_us)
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
    assert_eq!(lock_us.len(), requests as usize);
    lock_us.sort_unstable();
    let p95 = lock_us[(lock_us.len() * 95).div_ceil(100) - 1];
    println!(
        "X-LEASE {}",
        json!({
            "mode": if share { "FOR SHARE" } else { "FOR KEY SHARE" },
            "accounts": accounts, "target_rps_total": rps, "requests": requests,
            "duration_s": elapsed_s, "max_schedule_lag_us": max_lag_us,
            "row_lock_statement_p95_us": p95, "row_lock_statement_max_us": lock_us.last(),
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
         RETURNS bigint LANGUAGE plpgsql AS $fn$
         DECLARE started timestamptz := clock_timestamp(); elapsed bigint;
         BEGIN
           IF share THEN
             PERFORM id FROM xlease.lease WHERE id=account AND active FOR SHARE;
           ELSE
             PERFORM id FROM xlease.lease WHERE id=account AND active FOR KEY SHARE;
           END IF;
           IF NOT FOUND THEN RAISE EXCEPTION 'lease not active' USING ERRCODE='23514'; END IF;
           elapsed := (extract(epoch FROM clock_timestamp()-started)*1000000)::bigint;
           INSERT INTO xlease.journal VALUES (operation, account);
           PERFORM pg_sleep(0.003);
           RETURN elapsed;
         END $fn$;"
    ).unwrap();
    witness(&mut pg, true, "");
    witness(&mut pg, true, "FOR SHARE");
    witness(&mut pg, false, "FOR KEY SHARE");
    println!(
        "X-LEASE fence controls: both modes conflict with FOR UPDATE; bare UPDATE bypasses KEY SHARE; sealed spend refused"
    );
    for (share, accounts) in [(true, 1), (false, 1), (false, 100), (true, 100)] {
        measure(&mut pg, share, accounts);
    }
}
