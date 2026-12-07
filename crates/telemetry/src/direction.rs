//! `telemetry::direction` — §53.6 direction table: hand-written data checked for parity against its own generation
//!   source by `cargo xtask direction-table` (G80-9).
//! Depends-on: crates=[humaux-fail-closed-macro]; services=[]; env=[]; modules=[humaux-fail-closed-macro]
//! Called-by: []
//! Invariants: []
//! Spec: Baseline §53.2; §53.3; §53.4
//!
//! Keep the table to subject and direction because §53.3–§53.4 verify fault coverage separately.

use humaux_fail_closed_macro::fail_closed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// A `DegradeCode` variant name, spelled exactly as in §53.2.
    FailOpen,
    /// A function name registered by `#[fail_closed]` (§53.6).
    FailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectionRow {
    pub subject: &'static str,
    pub direction: Direction,
}

pub const DIRECTION_TABLE: &[DirectionRow] = &[
    DirectionRow {
        subject: "RerankModelMismatch",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "RerankProviderTimeout",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "EmbedProviderTimeout",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "EgressDenied",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "StatePinMissing",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "StatePinAmbiguous",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "CompletenessUnknown",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "ProjectionLag",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "GraphExpandCapped",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "ProjectionInvisibleLoss",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "LaneSubstituted",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "SparseLaneUnavailable",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "DenseLaneUnavailable",
        direction: Direction::FailOpen,
    },
    DirectionRow {
        subject: "example_fail_closed_check",
        direction: Direction::FailClosed,
    },
];

/// Keeps a nonempty fail-closed generation source for the G80-9 negative control (§80.1.1).
#[fail_closed(threat = "demo threat model — no production caller yet")]
pub fn example_fail_closed_check() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_table_has_thirteen_fail_open_rows_and_one_fail_closed_row() {
        let fail_open = DIRECTION_TABLE
            .iter()
            .filter(|r| r.direction == Direction::FailOpen)
            .count();
        let fail_closed = DIRECTION_TABLE
            .iter()
            .filter(|r| r.direction == Direction::FailClosed)
            .count();
        assert_eq!(fail_open, 13);
        assert_eq!(fail_closed, 1);
    }

    #[test]
    fn fail_open_side_matches_degrade_code_all_by_name() {
        let table_subjects: std::collections::BTreeSet<&str> = DIRECTION_TABLE
            .iter()
            .filter(|r| r.direction == Direction::FailOpen)
            .map(|r| r.subject)
            .collect();
        let variant_subjects: std::collections::BTreeSet<&str> = crate::degrade::DegradeCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        assert_eq!(table_subjects, variant_subjects);
    }

    #[test]
    fn example_fail_closed_check_is_callable() {
        assert!(example_fail_closed_check());
    }
}
