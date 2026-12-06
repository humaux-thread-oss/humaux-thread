//! `domain::ledger` — §23.1② / §22.5 的 **A1 恒等式唯一实现处**。
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::consolidation_reasoner, adapters::contribution_reasoner, adapters::distill_reasoner, adapters::model_call_ledger, adapters::structured_reasoning, projection::stream, retrieval-provider::adapters, retrieval::completeness, tests]
//! Invariants: []
//! Spec: Baseline §22.5; §15.4; §78.3
//! §22.5 and §78.3 place the shared A1 formula in domain so retrieval and projection can reuse it without a dependency between them.

/// §15.4 requires retrieval and projection to fail closed when the A1 ledger cannot reconcile.
#[must_use]
pub fn a1_holds(expected: u64, done: u64, open_gaps: u64, pending: u64) -> bool {
    done.saturating_add(open_gaps).saturating_add(pending) == expected
}

#[cfg(test)]
mod tests {
    use super::a1_holds;

    #[test]
    fn holds_when_the_three_parts_sum_to_expected() {
        assert!(a1_holds(100, 90, 7, 3));
        assert!(a1_holds(0, 0, 0, 0));
    }

    #[test]
    fn broken_when_any_part_drifts() {
        assert!(!a1_holds(100, 90, 7, 2), "one short must not close");
        assert!(!a1_holds(100, 90, 7, 4), "one over must not close");
    }

    #[test]
    fn saturating_addition_cannot_wrap_into_a_false_close() {
        assert!(!a1_holds(0, u64::MAX, 1, 0));
    }
}

/// §78.2 pins the DB purpose CHECK to this vocabulary in `db_purpose_check_mirrors_the_rust_closed_set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelCallPurpose {
    QueryRewrite,
    Embedding,
    Rerank,
    ContributionDeidentify,
    PrivateDistillText,
    PrivateDistillVision,
    PrivateConsolidate,
}

impl ModelCallPurpose {
    pub const ALL: [Self; 7] = [
        Self::QueryRewrite,
        Self::Embedding,
        Self::Rerank,
        Self::ContributionDeidentify,
        Self::PrivateDistillText,
        Self::PrivateDistillVision,
        Self::PrivateConsolidate,
    ];

    /// The three private labels match §7.4 disclosure purposes so both records agree for one provider call.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::QueryRewrite => "query_rewrite",
            Self::Embedding => "embedding",
            Self::Rerank => "rerank",
            Self::ContributionDeidentify => "CONTRIBUTION_DEIDENTIFY",
            Self::PrivateDistillText => "PRIVATE_DISTILL_TEXT",
            Self::PrivateDistillVision => "PRIVATE_DISTILL_VISION",
            Self::PrivateConsolidate => "PRIVATE_CONSOLIDATE",
        }
    }

    #[must_use]
    pub fn from_db_str(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|purpose| purpose.as_db_str() == value)
    }
}

#[cfg(test)]
mod purpose_tests {
    use super::ModelCallPurpose;

    #[test]
    fn db_strings_are_unique_and_round_trip() {
        let mut seen: Vec<&'static str> = ModelCallPurpose::ALL
            .into_iter()
            .map(ModelCallPurpose::as_db_str)
            .collect();
        seen.sort_unstable();
        let mut deduped = seen.clone();
        deduped.dedup();
        assert_eq!(seen, deduped, "two purposes must never share a DB literal");
        for purpose in ModelCallPurpose::ALL {
            assert_eq!(
                ModelCallPurpose::from_db_str(purpose.as_db_str()),
                Some(purpose)
            );
        }
    }

    #[test]
    fn unknown_literal_fails_closed() {
        assert_eq!(ModelCallPurpose::from_db_str("PRIVATE_SOMETHING"), None);
        assert_eq!(ModelCallPurpose::from_db_str(""), None);
    }
}
