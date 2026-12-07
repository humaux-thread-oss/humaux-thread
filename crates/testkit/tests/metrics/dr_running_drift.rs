// witness: family=dr_running_drift labels=-
//! `testkit::tests::metrics::dr_running_drift` — §41.2 DR-02 gauge witness.
//! Depends-on: crates=[humaux-telemetry]; services=[]; env=[]; modules=[telemetry::metrics]
//! Called-by: []
//! Invariants: [DRIFT renders 1, PASS renders 0, and an unknown outcome emits no drift family]
//! Spec: Baseline §41.2; §80.2; ADR-0121 D-J

use humaux_telemetry::metrics::render_dr_schedule_metrics;

#[test]
fn dr_running_drift() {
    let metrics = render_dr_schedule_metrics(1_700_000_000, true, Some(true));
    assert!(
        metrics
            .lines()
            .any(|l| l == "# TYPE dr_running_drift gauge")
    );
    assert!(metrics.lines().any(|l| l == "dr_running_drift 1"));
}

#[test]
fn only_observed_drift_is_sampled() {
    let pass = render_dr_schedule_metrics(0, false, Some(false));
    assert!(pass.lines().any(|l| l == "dr_running_drift 0"));
    let unknown = render_dr_schedule_metrics(0, false, None);
    assert!(!unknown.contains("dr_running_drift"));
}
