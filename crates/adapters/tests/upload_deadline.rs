//! `adapters::tests::upload_deadline` — Session, consent and probe database contracts.
//! Depends-on: crates=[humaux-testkit, postgres]; services=[PostgreSQL(owner)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::tests::support::throwaway_db, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [migration and deadlines run against PostgreSQL with disposable fixtures]
//! Spec: ADR-0115, ADR-0116; M17-4b

use humaux_testkit::{ExternalDep, skip_or_fail};
use postgres::{Client, NoTls};

#[test]
fn c6_document_session_deadline_cannot_move() {
    if std::env::var_os("HUMAUX_TEST_PG_DSN").is_none() {
        skip_or_fail(
            "c6_document_session_deadline_cannot_move",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    }
    let db = throwaway_db::create("m17_intake")
        .unwrap_or_else(|error| panic!("new database fixture: {error:?}"));
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("upload_deadline.sql"))
        .unwrap_or_else(|error| panic!("{error:?}"));
    transaction.rollback().unwrap();
}

#[test]
fn document_intake_probe_and_poison_contracts() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "document_intake_probe_and_poison_contracts",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("document_intake_probe_poison.sql"))
        .unwrap_or_else(|error| panic!("{error:?}"));
    transaction.rollback().unwrap();
}

#[path = "support/throwaway_db.rs"]
mod throwaway_db;

#[test]
fn document_intake_upgrade_preserves_legacy_parts_and_defaults_to_no_raw_consent() {
    if std::env::var_os("HUMAUX_TEST_PG_DSN").is_none() {
        skip_or_fail(
            "document_intake_upgrade_preserves_legacy_parts_and_defaults_to_no_raw_consent",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    }
    let db = throwaway_db::create_before("m17_upgrade", Some("0349_document_intake"))
        .unwrap_or_else(|error| panic!("upgrade fixture: {error:?}"));
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    for sql in [
        include_str!("document_intake_upgrade_before.sql"),
        include_str!("../../../migrations/0349_document_intake.sql"),
        include_str!("document_intake_upgrade_after.sql"),
    ] {
        client
            .batch_execute(sql)
            .unwrap_or_else(|error| panic!("{error:?}"));
    }
}
