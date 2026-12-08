//! `adapters::tests::document_storage` — Exercises the deployed document schema.
//! Depends-on: crates=[humaux-domain, humaux-testkit, postgres]; services=[PostgreSQL(owner) r=[private.document_adoptions,
//!   private.document_nodes, private.document_receipts, private.document_state, private.subjects]];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[domain::document, domain::subject, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [two tenants read their own rows, and owner-written fixture data is rolled back]
//! Spec: Baseline §8.3.1, §78.2; M17-4a

use humaux_domain::document::{
    AttributionMode, AuthorityState, Coverage, Derivation, IngestChannel, NodeKind,
    ReceivedPayloadKind, ScopeKind,
};
use humaux_domain::subject::SubjectKind;
use humaux_testkit::{ExternalDep, skip_or_fail};
use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;

fn check_values(
    pg: &mut Transaction<'_>,
    table: &str,
    check: &str,
    expected: impl IntoIterator<Item = &'static str>,
) {
    let deployed: String = pg
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=$1::text::regclass AND conname=$2",
            &[&table, &check],
        )
        .unwrap()
        .get(0);
    let literals: BTreeSet<_> = deployed.split('\'').skip(1).step_by(2).collect();
    assert_eq!(literals, expected.into_iter().collect(), "{table}/{check}");
}

#[test]
fn document_storage_contract() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail("document_storage_contract", "PG DSN", ExternalDep::Postgres);
        return;
    };
    // dep: PostgreSQL(owner) — synthetic rows are scoped to a rolled-back transaction.
    let mut client = Client::connect(&dsn, NoTls).expect("connect to the migrated test database");
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("document_storage.sql"))
        .unwrap_or_else(|error| panic!("{}", error.as_db_error().unwrap().message()));

    check_values(
        &mut transaction,
        "private.subjects",
        "subjects_kind_check",
        SubjectKind::ALL.iter().map(|v| v.as_str()),
    );
    for (check, values) in [
        (
            "document_receipts_ingest_channel_check",
            IngestChannel::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>(),
        ),
        (
            "document_receipts_received_payload_kind_check",
            ReceivedPayloadKind::ALL
                .iter()
                .map(|v| v.as_str())
                .collect(),
        ),
        (
            "document_receipts_coverage_check",
            Coverage::ALL.iter().map(|v| v.as_str()).collect(),
        ),
        (
            "document_receipts_attribution_mode_check",
            AttributionMode::ALL.iter().map(|v| v.as_str()).collect(),
        ),
    ] {
        check_values(&mut transaction, "private.document_receipts", check, values);
    }
    check_values(
        &mut transaction,
        "private.document_nodes",
        "document_nodes_kind_check",
        NodeKind::ALL.iter().map(|v| v.as_str()),
    );
    check_values(
        &mut transaction,
        "private.document_nodes",
        "document_nodes_derivation_check",
        Derivation::ALL.iter().map(|v| v.as_str()),
    );
    check_values(
        &mut transaction,
        "private.document_state",
        "document_state_scope_kind_check",
        ScopeKind::ALL.iter().map(|v| v.as_str()),
    );
    check_values(
        &mut transaction,
        "private.document_adoptions",
        "document_adoptions_scope_kind_check",
        ScopeKind::ALL.iter().map(|v| v.as_str()),
    );
    check_values(
        &mut transaction,
        "private.document_state",
        "document_state_authority_state_check",
        AuthorityState::ALL.iter().map(|v| v.as_str()),
    );
    transaction.rollback().unwrap();
}
