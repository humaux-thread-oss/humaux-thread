// witness: family=knowledge_export_failed labels=-
//! `testkit::tests::metrics::knowledge_export_failed` — §41.2 DR-02 gauge witness.
//! Depends-on: crates=[humaux-telemetry]; services=[]; env=[]; modules=[telemetry::metrics]
//! Called-by: []
//! Invariants: [the persisted export failure flag renders an unlabeled gauge with value 1 when set]
//! Spec: Baseline §41.2; §80.2; ADR-0121 D-J

use humaux_telemetry::metrics::render_dr_schedule_metrics;

#[test]
fn knowledge_export_failed() {
    let metrics = render_dr_schedule_metrics(1_700_000_000, true, Some(true));
    assert!(
        metrics
            .lines()
            .any(|l| l == "# TYPE knowledge_export_failed gauge")
    );
    assert!(metrics.lines().any(|l| l == "knowledge_export_failed 1"));
}
