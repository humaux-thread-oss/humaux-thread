// witness: family=maintenance_task_runs_total labels=task,outcome
//! `testkit::tests::metrics::maintenance_task_runs_total` — Metric Witness for
//!   `maintenance_task_runs_total{task,outcome}` (§80.2 W-side; registry row §41.2 「§4.2 每次门调用收尾 · 1」;
//!   consumers §39 stage liveness and §42 MaintenanceTaskFailing).
//! Depends-on: crates=[humaux-telemetry]; services=[]; env=[]; modules=[telemetry::metrics]
//! Called-by: []
//! Invariants: [drives the family's one emit (`metrics::record_maintenance_call`, called once per tenant door call
//!   by `maintenance::serve`'s cycle) and asserts the exact delta of every closed `task` x `outcome` pair, never
//!   mere presence]
//! Spec: Baseline §41.2; §42; §80.2; ADR-0061 D-C; ADR-0062 D-S
//!
//! The encoder seeds a never-incremented counter at 0 (ADR-0061 D-A), so presence proves nothing: this asserts the
//! increment, per label pair, and that a failed call never counts as ok (the MaintenanceTaskFailing matcher reads
//! `outcome="failed"`). The real cycle's counts are asserted against PostgreSQL by
//! `bins/maintenance/tests/serve.rs::one_cycle_answers_200_and_counts_each_due_task`. Compiled and run standalone
//! by `cargo xtask metrics-registry` (`run_witness_probe`).

use humaux_telemetry::metrics::{
    MAINTENANCE_OUTCOME_SLOTS, MAINTENANCE_TASK_SLOTS, record_maintenance_call, maintenance_task_runs_total,
};

/// One call adds exactly one run to its own `{task,outcome}` pair and to no other.
#[test]
fn each_call_counts_one_run_under_its_task_and_outcome() {
    for task in 0..MAINTENANCE_TASK_SLOTS {
        for outcome in 0..MAINTENANCE_OUTCOME_SLOTS {
            let before: Vec<u64> = (0..MAINTENANCE_TASK_SLOTS)
                .flat_map(|t| (0..MAINTENANCE_OUTCOME_SLOTS).map(move |o| maintenance_task_runs_total(t, o)))
                .collect();
            record_maintenance_call(task, outcome, 0);
            let after: Vec<u64> = (0..MAINTENANCE_TASK_SLOTS)
                .flat_map(|t| (0..MAINTENANCE_OUTCOME_SLOTS).map(move |o| maintenance_task_runs_total(t, o)))
                .collect();
            let moved: Vec<usize> = (0..before.len()).filter(|&i| after[i] != before[i]).collect();
            let index = task * MAINTENANCE_OUTCOME_SLOTS + outcome;
            assert_eq!(
                moved,
                vec![index],
                "{}/{}: one call moves exactly its own pair (§41.2, §42 MaintenanceTaskFailing)",
                task,
                outcome
            );
            assert_eq!(after[index], before[index] + 1, "{}: +1 run", task);
        }
    }
}
