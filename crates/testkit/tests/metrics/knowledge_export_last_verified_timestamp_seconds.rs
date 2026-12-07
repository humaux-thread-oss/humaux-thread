// witness: family=knowledge_export_last_verified_timestamp_seconds labels=-
//! `testkit::tests::metrics::knowledge_export_last_verified_timestamp_seconds` — §41.2 DR-02 gauge witness.
//! Depends-on: crates=[humaux-telemetry]; services=[]; env=[]; modules=[telemetry::metrics]
//! Called-by: []
//! Invariants: [the unlabeled gauge reports the persisted VERIFIED timestamp in Unix seconds]
//! Spec: Baseline §41.2; §80.2; ADR-0121 D-J

use humaux_telemetry::metrics::render_dr_schedule_metrics;

#[test]
fn knowledge_export_last_verified_timestamp_seconds() {
    let metrics = render_dr_schedule_metrics(1_700_000_000, true, Some(true));
    assert!(
        metrics
            .lines()
            .any(|l| l == "# TYPE knowledge_export_last_verified_timestamp_seconds gauge")
    );
    assert!(
        metrics
            .lines()
            .any(|l| l == "knowledge_export_last_verified_timestamp_seconds 1700000000")
    );
}
