//! `adapters::tests::document_storage` — Exercises the deployed document schema.
//! Depends-on: crates=[humaux-domain, humaux-testkit, postgres]; services=[PostgreSQL(owner) r=[private.document_adoptions,
//!   private.document_nodes, private.document_receipts, private.document_state, private.subjects]];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[domain::document, domain::subject, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [two tenants read their own rows, and owner-written fixture data is rolled back]
//! Spec: Baseline §8.3.1, §78.2; M17-4a

use humaux_domain::document::{
    AttributionMode, AuthorityState, Coverage, Derivation, DocumentAnchorKind, IngestChannel,
    NodeKind, ReceivedPayloadKind, ScopeKind,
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

fn check_condition(pg: &mut Transaction<'_>, table: &str, name: &str, expected: String) {
    let rows = pg
        .query(
            "SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint
         WHERE conrelid=$1::text::regclass AND conname=$2 AND contype='c'",
            &[&table, &name],
        )
        .unwrap();
    assert_eq!(rows.len(), 1, "{table}/{name}");
    let definition: String = rows[0].get(0);
    let validated: bool = rows[0].get(1);
    assert!(validated, "{table}/{name} is not validated");
    assert_eq!(definition, expected, "{table}/{name}");
}

#[test]
fn document_conditional_checks_match_pg_catalog() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "document_conditional_checks_match_pg_catalog",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — read deployed document conditional CHECKs on a disposable migrated database.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    let mut pg = client.transaction().unwrap();
    check_condition(
        &mut pg,
        "private.subjects",
        "document_subject_identity",
        format!(
            "CHECK (((kind <> '{0}'::text) OR ((display_name = '{0}'::text) AND (merged_into IS NULL))))",
            SubjectKind::Document.as_str(),
        ),
    );
    check_condition(
        &mut pg,
        "private.document_receipts",
        "document_receipts_original_verified_shape",
        format!(
            "CHECK (((NOT original_bytes_verified) OR (received_payload_kind = '{}'::text)))",
            ReceivedPayloadKind::OriginalBytes.as_str(),
        ),
    );
    let labels = DocumentAnchorKind::ALL
        .map(DocumentAnchorKind::as_str)
        .map(|label| format!("'{label}'::text"))
        .join(", ");
    check_condition(
        &mut pg,
        "private.document_nodes",
        "document_nodes_anchor_check",
        format!(
            "CHECK (((anchor IS NULL) OR ((jsonb_typeof(anchor) = 'object'::text) AND (anchor ? 'kind'::text) AND ((anchor ->> 'kind'::text) IS NOT NULL) AND ((anchor ->> 'kind'::text) = ANY (ARRAY[{labels}])))))",
        ),
    );
    check_condition(
        &mut pg,
        "private.document_nodes",
        "document_nodes_cp_check",
        format!(
            "CHECK ((((start_cp IS NULL) AND (end_cp IS NULL) AND (derivation = '{}'::text)) OR ((start_cp IS NOT NULL) AND (end_cp IS NOT NULL) AND (start_cp >= 0) AND ((end_cp - start_cp) = char_length(body)))))",
            Derivation::LegacyUnverified.as_str(),
        ),
    );
    check_condition(
        &mut pg,
        "private.document_state",
        "document_state_check",
        format!(
            "CHECK (((NOT head_erased) OR (authority_state = '{}'::text)))",
            AuthorityState::Unknown.as_str(),
        ),
    );
    check_condition(
        &mut pg,
        "private.document_state",
        "document_state_check1",
        format!(
            "CHECK (((scope_kind = '{}'::text) = (scope_project_id IS NULL)))",
            ScopeKind::Global.as_str(),
        ),
    );
    check_condition(
        &mut pg,
        "private.document_state",
        "document_state_check2",
        format!(
            "CHECK (((authority_state = '{}'::text) = (head_version_id IS NOT NULL)))",
            AuthorityState::Resolved.as_str(),
        ),
    );
    check_condition(
        &mut pg,
        "private.document_adoptions",
        "document_adoptions_check",
        format!(
            "CHECK (((scope_kind = '{}'::text) = (scope_project_id IS NULL)))",
            ScopeKind::Global.as_str(),
        ),
    );
    pg.rollback().unwrap();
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
