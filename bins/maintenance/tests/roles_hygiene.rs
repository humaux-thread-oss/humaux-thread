//! `maintenance::tests::roles_hygiene` — real-PostgreSQL tests of role rotation and deploy-check (ADR-0059 D-A, D-E, D-F).
//! Depends-on: crates=[humaux-adapters, humaux-testkit, postgres, rand, serde_json, tokio]; services=[PostgreSQL(owner) w=[ops.schema_migrations], PostgreSQL(any), subprocess(humaux-maintenance)];
//!   env=[CARGO_BIN_EXE_humaux-maintenance, DATABASE_URL, HUMAUX_MAINTENANCE_PG_DSN, HUMAUX_MIGRATOR_PG_DSN, HUMAUX_PG_LISTEN_ADDRESSES, HUMAUX_TEST_PG_DSN]; modules=[adapters::postgres, adapters::role_hygiene, humaux-testkit, maintenance::tests::support::containers]
//! Called-by: [cargo-test]
//! Invariants: [the shared-cluster tests touch only their own hx33_<pid>_<random>_<suffix> roles, dropped on unwind;
//!   deploy-check touches role_* only in its disposable cluster; fixture passwords never enter receipts]
//! Spec: Baseline §6.2.0; §79.2; ADR-0059

#[path = "support/containers.rs"]
#[allow(dead_code)]
mod containers;

use std::process::Command;

use humaux_adapters::postgres::{
    MigratorDbPool, ROLE_BATCH_ISSUER, ROLE_CONSOLIDATION_WORKER, ROLE_GATEWAY, ROLE_MAINTENANCE,
    ROLE_MIGRATION_OWNER, ROLE_PRIVATE_WORKER, ROLE_PUBLIC_WORKER, ROLE_RETRIEVAL_WORKER,
};
use humaux_adapters::role_hygiene::{self, CheckStatus, Placeholders, RolePassword, RotateRequest};
use humaux_testkit::{ExternalDep, skip_or_fail};
use postgres::error::SqlState;
use postgres::{Client, NoTls};
use serde_json::Value;

const OWNER_DSN: &str = "HUMAUX_TEST_PG_DSN";

fn random_token(len: usize) -> String {
    (0..len)
        .map(|_| char::from_digit(rand::random_range(0..36u32), 36).expect("base-36 digit"))
        .collect()
}

fn password() -> RolePassword {
    RolePassword::new(random_token(40))
}

/// Throwaway roles plus the superuser DSN; drops every role it named, even on panic.
struct Fixture {
    dsn: String,
    stem: String,
    rt: tokio::runtime::Runtime,
}

impl Fixture {
    fn new(test: &str) -> Option<Self> {
        let Ok(dsn) = std::env::var(OWNER_DSN) else {
            skip_or_fail(
                test,
                "missing object: HUMAUX_TEST_PG_DSN",
                ExternalDep::Postgres,
            );
            return None;
        };
        Some(Self {
            dsn,
            stem: format!("hx33_{}_{}", std::process::id(), random_token(8)),
            rt: tokio::runtime::Runtime::new().expect("runtime"),
        })
    }

    fn role(&self, suffix: &str) -> String {
        format!("{}_{suffix}", self.stem)
    }

    fn migrator(&self) -> MigratorDbPool {
        // dep: PostgreSQL(owner) — the rotation principal (superuser from HUMAUX_TEST_PG_DSN)
        self.rt
            .block_on(MigratorDbPool::connect(&self.dsn))
            .expect("HUMAUX_TEST_PG_DSN is a superuser outside the §6.2.0 set")
    }

    fn rotate(
        &self,
        pool: &MigratorDbPool,
        targets: &[(String, RolePassword)],
        create_missing: bool,
    ) -> Result<(), String> {
        let owner = self.role("own");
        self.rt
            .block_on(role_hygiene::rotate_in_txn(
                pool,
                &RotateRequest {
                    targets,
                    owner: &owner,
                    create_missing,
                },
            ))
            .map_err(|e| e.to_string())
    }

    /// `Ok(())` on a successful login as `role`, else the SQLSTATE (or a non-server error label).
    fn login(&self, role: &str, password: &RolePassword) -> Result<(), String> {
        let mut config: postgres::Config = self.dsn.parse().expect("postgres URL");
        config.user(role).password(password.expose());
        // dep: PostgreSQL(any) — one login attempt as a throwaway role
        match config.connect(NoTls) {
            Ok(_) => Ok(()),
            Err(e) => Err(e
                .code()
                .map_or_else(|| "no-sqlstate".to_owned(), |c| c.code().to_owned())),
        }
    }

    fn probe_login(&self, roles: &[String], placeholders: &Placeholders) -> (CheckStatus, String) {
        let probe = role_hygiene::probe_options(&self.dsn).expect("probe path");
        let r = self
            .rt
            .block_on(role_hygiene::check_placeholder_login(
                &probe,
                roles,
                placeholders,
            ))
            .expect("server answered every probe");
        (r.status, r.detail)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // dep: PostgreSQL(owner) — drops this test's throwaway roles
        if let Ok(mut admin) = Client::connect(&self.dsn, NoTls) {
            let roles: Vec<String> = admin
                .query(
                    "SELECT rolname::text FROM pg_roles WHERE starts_with(rolname, $1)",
                    &[&format!("{}_", self.stem)],
                )
                .map(|rows| rows.iter().map(|r| r.get(0)).collect())
                .unwrap_or_default();
            for role in roles {
                if let Err(e) = admin.batch_execute(&format!("DROP ROLE IF EXISTS \"{role}\"")) {
                    eprintln!("roles_hygiene cleanup: DROP ROLE {role} failed: {e}");
                }
            }
        }
    }
}

/// The path must verify passwords, or every refusal below would be vacuous (D-F `probe_valid`).
fn assert_password_path(f: &Fixture, role: &str) {
    assert_eq!(
        f.login(role, &password()),
        Err(SqlState::INVALID_PASSWORD.code().to_owned()),
        "the test path must check passwords (28P01 for a random one)"
    );
}

/// T7 (card acceptance): placeholder roles are named, rotation turns the check green, and re-setting
/// one role to its placeholder names exactly that role.
#[test]
fn deploy_check_names_each_placeholder_role_then_green_after_rotate() {
    let Some(f) = Fixture::new("deploy_check_names_each_placeholder_role_then_green_after_rotate")
    else {
        return;
    };
    let (a, b) = (f.role("a"), f.role("b"));
    let prefix = random_token(24);
    let pairs: Vec<(String, RolePassword)> = [&a, &b]
        .iter()
        .map(|r| ((*r).clone(), RolePassword::new(format!("{prefix}_{r}"))))
        .collect();
    let placeholders = role_hygiene::derive_candidates(&pairs).expect("P_<role> convention");
    let pool = f.migrator();
    f.rotate(&pool, &pairs, true)
        .expect("create both with placeholders");
    assert_password_path(&f, &a);
    let roles = vec![a.clone(), b.clone()];

    let (status, detail) = f.probe_login(&roles, &placeholders);
    assert_eq!(status, CheckStatus::Fail, "{detail}");
    assert!(detail.contains(&format!("role {a}:")) && detail.contains(&format!("role {b}:")));

    let fresh = vec![(a.clone(), password()), (b.clone(), password())];
    f.rotate(&pool, &fresh, false).expect("rotate both");
    let (status, detail) = f.probe_login(&roles, &placeholders);
    assert_eq!(status, CheckStatus::Pass, "{detail}");

    f.rotate(&pool, &pairs[1..], false)
        .expect("re-set b to its placeholder");
    let (status, detail) = f.probe_login(&roles, &placeholders);
    assert_eq!(status, CheckStatus::Fail, "{detail}");
    assert_eq!(detail.matches("role ").count(), 1, "{detail}");
    assert!(detail.contains(&format!("role {b}:")), "{detail}");
    assert!(!detail.contains(&prefix));
}

/// T8 (ADR-0059 D-E): a rotation that meets a missing role changes nothing, including the roles
/// before it in the list.
#[test]
fn rotate_is_one_transaction() {
    let Some(f) = Fixture::new("rotate_is_one_transaction") else {
        return;
    };
    let a = f.role("a");
    let old = password();
    let pool = f.migrator();
    f.rotate(&pool, &[(a.clone(), old.clone())], true)
        .expect("create a");
    let err = f
        .rotate(
            &pool,
            &[(a.clone(), password()), (f.role("missing"), password())],
            false,
        )
        .expect_err("a missing role refuses the whole rotation");
    assert!(
        err.contains(&format!("missing object: role {}", f.role("missing"))),
        "{err}"
    );
    assert_eq!(f.login(&a, &old), Ok(()), "a keeps its old password");
}

/// T9 (ADR-0059 D-E): after a rotation the new password logs in and the old one is refused (28P01).
#[test]
fn rotate_new_password_logs_in_old_refused() {
    let Some(f) = Fixture::new("rotate_new_password_logs_in_old_refused") else {
        return;
    };
    let a = f.role("a");
    let (old, new) = (password(), password());
    let pool = f.migrator();
    f.rotate(&pool, &[(a.clone(), old.clone())], true)
        .expect("create a");
    f.rotate(&pool, &[(a.clone(), new.clone())], false)
        .expect("rotate a");
    assert_eq!(f.login(&a, &new), Ok(()));
    assert_eq!(
        f.login(&a, &old),
        Err(SqlState::INVALID_PASSWORD.code().to_owned())
    );
}

/// T28 (ADR-0059 D-A): `--create-missing` makes a LOGIN role that accepts only its new value, and the
/// owner-like role NOLOGIN without a verifier, so any password is refused with 28P01.
#[test]
fn create_missing_makes_login_with_verifier_and_owner_nologin() {
    let Some(f) = Fixture::new("create_missing_makes_login_with_verifier_and_owner_nologin") else {
        return;
    };
    let rt_role = f.role("rt");
    let value = password();
    let pool = f.migrator();
    f.rotate(&pool, &[(rt_role.clone(), value.clone())], true)
        .expect("create-missing");
    assert_eq!(f.login(&rt_role, &value), Ok(()));
    assert_password_path(&f, &rt_role);

    let owner = f.role("own");
    // dep: PostgreSQL(owner) — catalog read of the created owner-like role
    let mut admin = Client::connect(&f.dsn, NoTls).expect("superuser");
    let login: bool = admin
        .query_one(
            "SELECT rolcanlogin FROM pg_roles WHERE rolname = $1",
            &[&owner],
        )
        .expect("owner-like role exists")
        .get(0);
    assert!(!login, "owner-like role is NOLOGIN");
    assert_eq!(
        f.login(&owner, &value),
        Err(SqlState::INVALID_PASSWORD.code().to_owned()),
        "no stored verifier: every password is refused"
    );
}

/// ADR-0059 D-E: the rotating principal never rotates itself, and a LOGIN owner refuses rotation.
#[test]
fn rotate_refuses_the_principal_and_a_login_owner() {
    let Some(f) = Fixture::new("rotate_refuses_the_principal_and_a_login_owner") else {
        return;
    };
    let pool = f.migrator();
    let principal = role_hygiene::dsn_user(&f.dsn).expect("user in HUMAUX_TEST_PG_DSN");
    f.rotate(&pool, &[(f.role("a"), password())], true)
        .expect("create a and the NOLOGIN owner");
    let err = f
        .rotate(&pool, &[(principal.clone(), password())], false)
        .expect_err("principal is never a target");
    assert!(
        err.contains(&format!("role {principal} is not a rotation target")),
        "{err}"
    );

    // dep: PostgreSQL(owner) — make the throwaway owner LOGIN to drive the refusal
    let mut admin = Client::connect(&f.dsn, NoTls).expect("superuser");
    admin
        .batch_execute(&format!("ALTER ROLE \"{}\" LOGIN", f.role("own")))
        .expect("throwaway owner LOGIN");
    let err = f
        .rotate(&pool, &[(f.role("a"), password())], false)
        .expect_err("a LOGIN owner refuses");
    assert!(err.contains("ADR-0059 D-A requires NOLOGIN"), "{err}");
}

const DEPLOY_CHECK_ROLES: [&str; 8] = [
    ROLE_GATEWAY,
    ROLE_PRIVATE_WORKER,
    ROLE_CONSOLIDATION_WORKER,
    ROLE_PUBLIC_WORKER,
    ROLE_RETRIEVAL_WORKER,
    ROLE_BATCH_ISSUER,
    ROLE_MAINTENANCE,
    ROLE_MIGRATION_OWNER,
];

fn seed_deploy_check(
    source: &containers::Source,
    maintenance_password: &str,
    gateway_password: &str,
) {
    // dep: PostgreSQL(owner) — ADR-0059 D-F fixture; role names are isolated by the scratch cluster.
    source.psql(
        "CREATE ROLE role_migration_owner NOLOGIN;
         CREATE SCHEMA ops AUTHORIZATION role_migration_owner;
         CREATE TABLE ops.schema_migrations (version integer PRIMARY KEY);
         ALTER TABLE ops.schema_migrations OWNER TO role_migration_owner;
         INSERT INTO ops.schema_migrations VALUES (1);",
    );
    for role in DEPLOY_CHECK_ROLES {
        if role != ROLE_MIGRATION_OWNER {
            source.psql(&format!("CREATE ROLE {role} LOGIN"));
        }
    }
    source.psql(&format!(
        "ALTER ROLE role_maintenance PASSWORD '{maintenance_password}';
         ALTER ROLE role_gateway PASSWORD '{gateway_password}';
         CREATE ROLE role_admin LOGIN;
         GRANT USAGE ON SCHEMA ops TO role_maintenance, role_gateway;
         GRANT SELECT ON ops.schema_migrations TO role_maintenance;"
    ));
}

fn deploy_check_snapshot(source: &containers::Source) -> (Vec<u8>, Vec<u8>) {
    let globals = source.exec(&[
        "pg_dumpall",
        "--globals-only",
        "--restrict-key=H2DeployCheck",
    ]);
    let database = source.exec(&["pg_dump", "--restrict-key=H2DeployCheck", "postgres"]);
    assert!(
        globals.status.success() && database.status.success(),
        "fixture dump"
    );
    (globals.stdout, database.stdout)
}

fn assert_deploy_check_receipt(
    out: &std::process::Output,
    scenario: &str,
    gateway_placeholder: &str,
    wrong_role: bool,
    failed: &[&str],
) {
    assert!(
        !out.stdout
            .windows(gateway_placeholder.len())
            .any(|value| value == gateway_placeholder.as_bytes())
            && !out
                .stderr
                .windows(gateway_placeholder.len())
                .any(|value| value == gateway_placeholder.as_bytes()),
        "{scenario}: placeholder leaked"
    );
    if wrong_role {
        assert_eq!(out.status.code(), Some(1), "{scenario}");
        assert!(out.stdout.is_empty(), "{scenario}: unexpected receipt");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                r#"role mismatch: expected current_user = "role_maintenance", got "role_gateway""#
            ),
            "{scenario}: missing role isolation refusal"
        );
        println!("{scenario}: exit {}, PostgreSQL dump unchanged", out.status);
        return;
    }
    let receipt: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{scenario}: missing JSON receipt ({e}), exit {}",
            out.status
        )
    });
    assert_eq!(receipt["command"], "deploy-check", "{scenario}");
    let checks = receipt["checks"].as_array().expect("five named checks");
    assert_eq!(checks.len(), 5, "{scenario}");
    for name in [
        "placeholder_login",
        "probe_valid",
        "owner_nologin",
        "schema_migrations_write",
        "env_dsn_placeholders",
    ] {
        let got: Vec<_> = checks
            .iter()
            .filter(|check| check["name"] == name)
            .collect();
        assert_eq!(got.len(), 1, "{scenario}: {name}");
        let expected = if failed.contains(&name) {
            "fail"
        } else {
            "pass"
        };
        assert_eq!(got[0]["status"], expected, "{scenario}: {name}");
    }
    assert_eq!(
        out.status.code(),
        Some(if failed.is_empty() { 0 } else { 3 }),
        "{scenario}"
    );
    println!(
        "{scenario}: exit {}, failed checks={failed:?}, PostgreSQL dump unchanged",
        out.status
    );
}

#[test]
fn deploy_check_cli_refuses_each_fault_without_changing_postgres() {
    let Some(mut source) = containers::Source::prepare(
        "deploy_check_cli_refuses_each_fault_without_changing_postgres",
        "deploy-check",
    ) else {
        return;
    };
    source.set_env("HUMAUX_PG_LISTEN_ADDRESSES", "*");
    source.restart("");
    let owner_dsn = source.owner_dsn("postgres");
    let roles_sql = source.dir.join("fixture-roles.sql");
    let prefix = random_token(32);
    let gateway_placeholder = format!("{prefix}_{ROLE_GATEWAY}");
    let sql: String = DEPLOY_CHECK_ROLES
        .iter()
        .map(|role| format!("CREATE ROLE {role} LOGIN PASSWORD '{prefix}_{role}';\n"))
        .collect();
    std::fs::write(&roles_sql, sql).expect("write fixture roles SQL");
    let maintenance_password = random_token(40);
    let gateway_password = random_token(40);

    seed_deploy_check(&source, &maintenance_password, &gateway_password);

    let maintenance_dsn =
        role_hygiene::role_dsn(&owner_dsn, "role_maintenance", &maintenance_password).unwrap();
    let gateway_dsn =
        role_hygiene::role_dsn(&owner_dsn, "role_gateway", &gateway_password).unwrap();
    let unsafe_dsn =
        role_hygiene::role_dsn(&owner_dsn, "role_gateway", &gateway_placeholder).unwrap();

    let check = |scenario: &str, dsn: &str, extra_dsn: Option<&str>, failed: &[&str]| {
        let before = deploy_check_snapshot(&source);
        // dep: subprocess(humaux-maintenance) — ADR-0059 D-F CLI, with only fixture DSNs.
        let mut command = Command::new(env!("CARGO_BIN_EXE_humaux-maintenance"));
        command
            .arg("deploy-check")
            .arg("--roles-sql")
            .arg(&roles_sql)
            .env_clear()
            .env("HUMAUX_MAINTENANCE_PG_DSN", dsn)
            .env("HUMAUX_MIGRATOR_PG_DSN", &owner_dsn);
        if let Some(extra_dsn) = extra_dsn {
            command.env("DATABASE_URL", extra_dsn);
        }
        let out = command.output().expect("run deploy-check");
        assert!(
            before == deploy_check_snapshot(&source),
            "{scenario}: durable PostgreSQL state changed"
        );

        assert_deploy_check_receipt(
            &out,
            scenario,
            &gateway_placeholder,
            dsn == gateway_dsn,
            failed,
        );
    };

    check("clean", &maintenance_dsn, None, &[]);
    source.psql(&format!(
        "ALTER ROLE role_gateway PASSWORD '{gateway_placeholder}'"
    ));
    check(
        "placeholder login",
        &maintenance_dsn,
        None,
        &["placeholder_login"],
    );
    source.psql(&format!(
        "ALTER ROLE role_gateway PASSWORD '{gateway_password}'"
    ));
    source.psql("ALTER ROLE role_migration_owner LOGIN");
    check("owner login", &maintenance_dsn, None, &["owner_nologin"]);
    source.psql("ALTER ROLE role_migration_owner NOLOGIN");
    source.psql("GRANT INSERT ON ops.schema_migrations TO role_gateway");
    check(
        "migration writer",
        &maintenance_dsn,
        None,
        &["schema_migrations_write"],
    );
    source.psql("REVOKE INSERT ON ops.schema_migrations FROM role_gateway");
    check(
        "environment placeholder",
        &maintenance_dsn,
        Some(&unsafe_dsn),
        &["env_dsn_placeholders"],
    );
    check("wrong catalog role", &gateway_dsn, None, &[]);

    source.sh(r#"hba=$(psql -qAt -c 'SHOW hba_file')
        { printf 'host all role_gateway all trust\n'; cat "$hba"; } > "$hba.h2"
        mv "$hba.h2" "$hba""#);
    source.restart("");
    check(
        "passwordless probe",
        &maintenance_dsn,
        None,
        &["placeholder_login", "probe_valid"],
    );
}
