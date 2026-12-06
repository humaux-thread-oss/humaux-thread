//! `humaux-testkit` — 测试基建：DB fixture、注错（fault injection）夹具、正哨兵样本。
//! Depends-on: crates=[postgres]; services=[fs(nextest fixture receipt), PostgreSQL(any)]; env=[HUMAUX_REQUIRE_DASHSCOPE, HUMAUX_REQUIRE_DB, HUMAUX_REQUIRE_DOCKER, HUMAUX_REQUIRE_MINIMAX,
//!   HUMAUX_REQUIRE_QDRANT, HUMAUX_REQUIRE_RERANK_MODEL, HUMAUX_ROLE_PASSWORD_ADMIN, HUMAUX_ROLE_PASSWORD_BATCH_ISSUER,
//!   HUMAUX_ROLE_PASSWORD_CONSOLIDATION_WORKER, HUMAUX_ROLE_PASSWORD_GATEWAY, HUMAUX_ROLE_PASSWORD_MAINTENANCE,
//!   HUMAUX_ROLE_PASSWORD_PRIVATE_WORKER, HUMAUX_ROLE_PASSWORD_PUBLIC_WORKER, HUMAUX_ROLE_PASSWORD_RETRIEVAL_WORKER, HUMAUX_TEST_PG_DSN, NEXTEST_RUN_ID, RUNNER_TEMP];
//!   modules=[]
//! Called-by: [crate(humaux-adapters), crate(humaux-admin), crate(humaux-billing-worker), crate(humaux-consolidation-worker), crate(humaux-gateway), crate(humaux-maintenance), crate(humaux-private-worker), crate(humaux-public-pool), crate(humaux-retrieval-provider), crate(humaux-retrieval-worker), crate(xtask), tests]
//! Invariants: [skip_or_fail prints a visible SKIP naming the missing object, or panics when the matching
//!   HUMAUX_REQUIRE_* is set (a skip is not a pass, §79.2); the crate depends on no domain/adapters type;
//!   role_login_dsn never substitutes a repository literal for a missing role password (ADR-0059 D-D)]
//! Spec: Baseline §53.3; §80.2; §53.4; §52.4; §78.3; ADR-0059
//!
//! Place terminal/degraded cases together in `tests/pair/` because §52.4 G52-5 counts both for each registry row.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbFixtureSkipReason {
    NoDatabaseUrl,
    ConnectFailed(String),
    IsolationSetupFailed(String),
}

impl fmt::Display for DbFixtureSkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDatabaseUrl => write!(f, "no database URL configured"),
            Self::ConnectFailed(msg) => write!(f, "connect failed: {msg}"),
            Self::IsolationSetupFailed(msg) => write!(f, "isolation setup failed: {msg}"),
        }
    }
}

/// §79.2 requires real PostgreSQL with per-test schema or transaction isolation to verify database semantics.
pub trait DbIntegrationFixture: Sized {
    /// The handle releases its schema or transaction on `Drop` (§79.2).
    type Handle;

    /// Return a skip reason when real database isolation is unavailable (§79.2).
    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason>;
}

pub const PG_FIXTURE_CASES: &[(&str, &str, &str)] = &[
    (
        "humaux-adapters::billing_doors",
        "apply_is_idempotent",
        "m04_doors",
    ),
    (
        "humaux-adapters::billing_doors",
        "apply_refuses_mismatched_tenant_guc",
        "m04_doors",
    ),
    (
        "humaux-adapters::mcp_chooser_storage",
        "adr_0137_tenant_admin_write_contract",
        "mcp_chooser",
    ),
];

fn pg_fixture_identity(dsn: &str, prefix: &str) -> Option<(String, u32)> {
    use postgres::{Config, NoTls};

    let mut config = dsn.parse::<Config>().ok()?;
    config.connect_timeout(std::time::Duration::from_secs(2));
    // dep: PostgreSQL(any) — attest the database created by the standard test-process fixture.
    let mut catalog = config.connect(NoTls).ok()?;
    let shared: String = catalog
        .query_one("SELECT current_database()::text", &[])
        .ok()?
        .get(0);
    let stem = format!("humaux_thread_{prefix}_{}_", std::process::id());
    let rows = catalog
        .query(
            "SELECT datname::text FROM pg_catalog.pg_database WHERE starts_with(datname::text, $1)",
            &[&stem],
        )
        .ok()?;
    let [row] = rows.as_slice() else { return None };
    let database: String = row.get(0);
    if database == shared || database.strip_prefix(&stem)?.parse::<u32>().is_err() {
        return None;
    }
    // dep: PostgreSQL(any) — verify identity on a connection to the isolated database itself.
    let mut fixture = config.dbname(&database).connect(NoTls).ok()?;
    let oid = pg_fixture_oid(&mut fixture, &database)?;
    Some((database, oid))
}

fn pg_fixture_oid(client: &mut postgres::Client, expected_database: &str) -> Option<u32> {
    client.query_opt(
        "SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database() AND datname::text = $1",
        &[&expected_database],
    ).ok()?.map(|row| row.get(0))
}

fn nextest_pg_receipt(test_name: &str) -> Option<(std::path::PathBuf, String, u32)> {
    let run = std::env::var("NEXTEST_RUN_ID").ok()?;
    if run.len() != 36
        || !run
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return None;
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.iter().any(|arg| arg == test_name) || !args.iter().any(|arg| arg == "--exact") {
        return None;
    }
    let directory = std::env::var_os("RUNNER_TEMP")?;
    let executable = std::env::current_exe().ok()?;
    let stem = executable.file_stem()?.to_str()?;
    let (binary, _, prefix) = PG_FIXTURE_CASES.iter().find(|(binary, name, _)| {
        *name == test_name
            && binary.split_once("::").is_some_and(|(_, target)| {
                stem.strip_prefix(target)
                    .is_some_and(|suffix| suffix.starts_with('-'))
            })
    })?;
    let (database, oid) = pg_fixture_identity(&std::env::var("HUMAUX_TEST_PG_DSN").ok()?, prefix)?;
    let filename = format!("p2-test-{run}-{}-{test_name}", binary.replace("::", "-"));
    Some((
        std::path::PathBuf::from(directory).join(filename),
        database,
        oid,
    ))
}

pub fn run_db_fixture<F, R>(test_name: &str, body: impl FnOnce(F::Handle) -> R)
where
    F: DbIntegrationFixture,
{
    match F::isolate() {
        Ok(handle) => {
            let evidence = nextest_pg_receipt(test_name);
            body(handle);
            if let Some((path, database, oid)) = evidence {
                // dep: fs(nextest fixture receipt) — the JUnit run UUID and case identity bind this file.
                if let Err(error) = std::fs::write(path, format!("{database} {oid}\n")) {
                    eprintln!("P2-TEST {test_name}: could not write fixture receipt: {error}");
                }
            }
        }
        Err(reason) => {
            skip_or_fail(test_name, &reason.to_string(), ExternalDep::Postgres);
        }
    }
}

/// Share this session lock across binaries because the §7.4 guard's `TRUNCATE … CASCADE` takes exclusive table locks before the trigger fires. Readers hold it shared and the truncation test holds it exclusively.
pub const DISCLOSURE_LEDGER_ADVISORY_LOCK: i64 = 0x0074_4C45_4447_5231;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalDep {
    Postgres,
    Qdrant,
    DashScope,
    /// Use live MiniMax to exercise the BYOK provider boundary (§11).
    MiniMax,
    /// Backup and drill fixtures require a Docker engine for the pinned PostgreSQL image and pgBackRest (ADR-0064 D-P).
    Docker,
    /// G-RET-11 and G-RET-14 require the SHA-256-pinned ONNX model, tokenizer, and runtime (ADR-0084 D-G).
    RerankModel,
}

impl ExternalDep {
    /// Read literal variable names so the §78 environment scan can recognize test controls.
    #[must_use]
    pub fn declared(self) -> bool {
        let raw = match self {
            Self::Postgres => std::env::var("HUMAUX_REQUIRE_DB"),
            Self::Qdrant => std::env::var("HUMAUX_REQUIRE_QDRANT"),
            Self::DashScope => std::env::var("HUMAUX_REQUIRE_DASHSCOPE"),
            Self::MiniMax => std::env::var("HUMAUX_REQUIRE_MINIMAX"),
            Self::Docker => std::env::var("HUMAUX_REQUIRE_DOCKER"),
            Self::RerankModel => std::env::var("HUMAUX_REQUIRE_RERANK_MODEL"),
        };
        raw.is_ok_and(|v| v == "1")
    }

    #[must_use]
    pub const fn env_var(self) -> &'static str {
        match self {
            Self::Postgres => "HUMAUX_REQUIRE_DB",
            Self::Qdrant => "HUMAUX_REQUIRE_QDRANT",
            Self::DashScope => "HUMAUX_REQUIRE_DASHSCOPE",
            Self::MiniMax => "HUMAUX_REQUIRE_MINIMAX",
            Self::Docker => "HUMAUX_REQUIRE_DOCKER",
            Self::RerankModel => "HUMAUX_REQUIRE_RERANK_MODEL",
        }
    }
}

/// Use this entry point so a missing CI dependency fails when declared and every other skip is visible (§79.2, ADR-0005).
pub fn skip_or_fail(test_name: &str, missing_object: &str, dep: ExternalDep) {
    if dep.declared() {
        let var = dep.env_var();
        panic!(
            "{test_name}: {var} is set, so a skip here is a failure — {missing_object}\n\
             声明了「本次运行有这个依赖」却拿不到它：这是环境坏了，不是这条测试不适用。"
        );
    }
    eprintln!("SKIP {test_name}: {missing_object} (§79.2 — 跳过不等于通过)");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantIdentity {
    pub tenant_id: String,
    pub actor_id: String,
    pub credential: String,
}

/// §79.3 requires two real identities from distinct tenants to test cross-tenant isolation.
pub struct TenantPair {
    pub a: TenantIdentity,
    pub b: TenantIdentity,
}

impl TenantPair {
    pub fn new(a: TenantIdentity, b: TenantIdentity) -> Self {
        assert_ne!(
            a.tenant_id, b.tenant_id,
            "§79.3: A/B tenant pair 必须是两个不同租户"
        );
        Self { a, b }
    }
}

pub struct FaultObservation<'a> {
    /// Exact PascalCase `DegradeCode` variant for the metric label, distinct from the SCREAMING_SNAKE_CASE response value (§53.2).
    pub degrade_variant: &'a str,
    pub degrade_total_before: u64,
    pub degrade_total_after: u64,
    pub completeness_degradations: &'a [String],
}

fn fold_to_wire_format(variant: &str) -> String {
    let mut out = String::with_capacity(variant.len() + 4);
    for (i, c) in variant.chars().enumerate() {
        if i > 0 && c.is_ascii_uppercase() {
            out.push('_');
        }
        out.extend(c.to_uppercase());
    }
    out
}

/// §53.4 requires both the metric and the response evidence so either missing observation makes the fault test fail.
pub fn assert_fault_observed(obs: &FaultObservation<'_>) {
    assert_eq!(
        obs.degrade_total_after,
        obs.degrade_total_before + 1,
        "§53.4: degrade_total{{code=\"{}\"}} 必须恰好 +1（before={}, after={}）",
        obs.degrade_variant,
        obs.degrade_total_before,
        obs.degrade_total_after
    );
    let wire = fold_to_wire_format(obs.degrade_variant);
    assert!(
        obs.completeness_degradations.contains(&wire),
        "§53.4: completeness.degradations[] 必须含 \"{}\"，实际 {:?}",
        wire,
        obs.completeness_degradations
    );
}

/// Use the same role password variables as `humaux-maintenance roles rotate` and require a nonempty password for real logins (ADR-0059 D-D).
/// The caller reads role credentials because §78 limits testkit's own environment reads to test controls.
pub fn role_login_dsn(
    admin_dsn: &str,
    role: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let host = admin_dsn
        .strip_prefix("postgres://")
        .or_else(|| admin_dsn.strip_prefix("postgresql://"))
        .and_then(|rest| rest.split_once('@'))
        .map(|(_userinfo, host)| host)
        .ok_or_else(|| "admin DSN postgres://<userinfo>@<host>/<db>".to_string())?;
    let var = format!(
        "HUMAUX_ROLE_PASSWORD_{}",
        role.strip_prefix("role_")
            .unwrap_or(role)
            .to_ascii_uppercase()
    );
    let password = lookup(&var).filter(|v| !v.is_empty()).ok_or(var)?;
    Ok(format!("postgres://{role}:{password}@{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2_test_live_fixture_red_green() {
        use postgres::{Config, NoTls};

        let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
            skip_or_fail(
                "p2_test_live_fixture_red_green",
                "HUMAUX_TEST_PG_DSN",
                ExternalDep::Postgres,
            );
            return;
        };
        let mut config: Config = dsn.parse().unwrap();
        // dep: PostgreSQL(any) — disposable CI catalog for the real fixture mutation controls.
        let mut shared = config.connect(NoTls).unwrap();
        let shared_name = disposable::require_disposable(&mut shared).unwrap();
        let database = format!("humaux_thread_p2_control_{}_0", std::process::id());
        assert_eq!(pg_fixture_identity(&dsn, "p2_control"), None);
        println!("P2-TEST fail — mock/shared setup produced no isolated PostgreSQL fixture");
        shared
            .batch_execute(&format!("CREATE DATABASE {database}"))
            .unwrap();
        let control = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (actual, oid) = pg_fixture_identity(&dsn, "p2_control").unwrap();
            assert_eq!(actual, database);
            assert_ne!(shared_name, actual);
            assert_eq!(pg_fixture_oid(&mut shared, &actual), None);
            println!(
                "P2-TEST fail — wrong PostgreSQL instance {shared_name}; use the disposable fixture connection {actual}"
            );
            // dep: PostgreSQL(any) — reconnect to the actual per-test target and observe its live identity.
            let mut target = config.dbname(&actual).connect(NoTls).unwrap();
            assert_eq!(pg_fixture_oid(&mut target, &actual), Some(oid));
            println!("P2-TEST pass — restored real PostgreSQL fixture {actual}, oid={oid}");
        }));
        shared
            .batch_execute(&format!("DROP DATABASE {database}"))
            .unwrap();
        if let Err(panic) = control {
            std::panic::resume_unwind(panic);
        }
    }

    struct AlwaysSkip;

    impl DbIntegrationFixture for AlwaysSkip {
        type Handle = ();

        fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
            Err(DbFixtureSkipReason::NoDatabaseUrl)
        }
    }

    #[test]
    fn run_db_fixture_never_runs_the_body_on_an_unreachable_db() {
        // Exercise the inherited DB mode because environment changes would race other tests in this process (ADR-0005).
        let ran = std::sync::atomic::AtomicBool::new(false);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_db_fixture::<AlwaysSkip, _>("smoke", |_handle| {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        }));

        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "body must not run when the DB fixture is unreachable"
        );
        assert_eq!(
            outcome.is_err(),
            ExternalDep::Postgres.declared(),
            "panic 与否必须恰好等于「本次运行有没有声明它有真库」——\
             声明了却拿不到是环境故障；没声明则是这条测试不适用"
        );
    }

    #[test]
    #[should_panic(expected = "两个不同租户")]
    fn tenant_pair_rejects_identical_tenant() {
        let identity = TenantIdentity {
            tenant_id: "t1".into(),
            actor_id: "a1".into(),
            credential: "c1".into(),
        };
        TenantPair::new(identity.clone(), identity);
    }

    #[test]
    fn assert_fault_observed_passes_on_matching_evidence() {
        let degradations = vec!["RERANK_PROVIDER_TIMEOUT".to_string()];
        assert_fault_observed(&FaultObservation {
            degrade_variant: "RerankProviderTimeout",
            degrade_total_before: 0,
            degrade_total_after: 1,
            completeness_degradations: &degradations,
        });
    }

    #[test]
    #[should_panic(expected = "恰好 +1")]
    fn assert_fault_observed_fails_when_counter_did_not_move() {
        let degradations = vec!["RERANK_PROVIDER_TIMEOUT".to_string()];
        assert_fault_observed(&FaultObservation {
            degrade_variant: "RerankProviderTimeout",
            degrade_total_before: 0,
            degrade_total_after: 0,
            completeness_degradations: &degradations,
        });
    }

    #[test]
    #[should_panic(expected = "completeness.degradations")]
    fn assert_fault_observed_fails_when_degradations_carry_wrong_case() {
        let degradations = vec!["RerankProviderTimeout".to_string()];
        assert_fault_observed(&FaultObservation {
            degrade_variant: "RerankProviderTimeout",
            degrade_total_before: 0,
            degrade_total_after: 1,
            completeness_degradations: &degradations,
        });
    }

    fn throwaway() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        format!("t{nanos:x}")
    }

    #[test]
    fn role_login_dsn_keeps_host_db_query_and_takes_the_role_password_variable() {
        let value = throwaway();
        let lookup =
            |name: &str| (name == "HUMAUX_ROLE_PASSWORD_PRIVATE_WORKER").then(|| value.clone());
        for scheme in ["postgres", "postgresql"] {
            let admin = format!("{scheme}://admin:x@127.0.0.1:54329/db?sslmode=disable");
            assert_eq!(
                role_login_dsn(&admin, "role_private_worker", lookup),
                Ok(format!(
                    "postgres://role_private_worker:{value}@127.0.0.1:54329/db?sslmode=disable"
                ))
            );
        }
    }

    #[test]
    fn role_login_dsn_names_the_missing_variable_and_never_falls_back() {
        let admin = "postgres://admin:x@127.0.0.1:54329/db";
        assert_eq!(
            role_login_dsn(admin, "role_gateway", |_| None),
            Err("HUMAUX_ROLE_PASSWORD_GATEWAY".to_string())
        );
        assert_eq!(
            role_login_dsn(admin, "role_gateway", |_| Some(String::new())),
            Err("HUMAUX_ROLE_PASSWORD_GATEWAY".to_string())
        );
        let malformed = role_login_dsn("127.0.0.1:54329/db", "role_gateway", |_| Some(throwaway()));
        assert!(malformed.is_err_and(|e| e.starts_with("admin DSN")));
    }

    #[test]
    fn fold_to_wire_format_matches_spec_example() {
        assert_eq!(
            fold_to_wire_format("ProjectionInvisibleLoss"),
            "PROJECTION_INVISIBLE_LOSS"
        );
    }
}

pub mod disposable;
pub mod dod;
pub mod fixture_purge;
pub mod reaped;
