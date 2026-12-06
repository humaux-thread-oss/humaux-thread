//! `domain::dataclass` — `DataClass`, the monotonic safety lattice that cuts across Evidence / Observation / Memory /
//!   MemoryRollup / RetrievalCard / Query (§7.5.1), and its sole combinator `join_data_class` (§7.5.1 "唯一组合函数").
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::consolidation_reasoner, adapters::context_repo, adapters::contribution_execution_repo, adapters::contribution_reasoner, adapters::coord_task_repo, adapters::distill_reasoner, adapters::evidence_repo, adapters::operation_receipt, adapters::projection_worker, adapters::qdrant, adapters::retrieval_query_reservation, adapters::stream_repo, billing-worker::creem_egress, domain::egress, domain::source, gateway::bootstrap, gateway::mcp_application, gateway::remember, humaux-local-secret-scan, projection::card, projection::note_chunks, retrieval-provider::adapters, tests]
//! Invariants: []
//! Spec: Baseline §7.5; §7.5.1; §78.2

use std::fmt;

/// §7.5.1: Keep discriminants in lattice order because derived `Ord` governs the join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataClass {
    Public = 0,
    Internal = 1,
    /// §7.5: Default grade for ordinary tenant or user memory.
    Private = 2,
    Sensitive = 3,
    /// §7.5.1: Unclassifiable data is secret material and cannot be sent to external retrieval (§7.5).
    SecretMaterial = 4,
}

impl DataClass {
    pub const ALL: [DataClass; 5] = [
        DataClass::Public,
        DataClass::Internal,
        DataClass::Private,
        DataClass::Sensitive,
        DataClass::SecretMaterial,
    ];

    /// §78.2: Wire labels must match the `private.evidence_objects.data_class` CHECK constraint.
    pub const fn as_str(self) -> &'static str {
        match self {
            DataClass::Public => "PUBLIC",
            DataClass::Internal => "INTERNAL",
            DataClass::Private => "PRIVATE",
            DataClass::Sensitive => "SENSITIVE",
            DataClass::SecretMaterial => "SECRET_MATERIAL",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    pub fn parse_or_secret(s: &str) -> Self {
        Self::parse(s).unwrap_or(DataClass::SecretMaterial)
    }
}

impl fmt::Display for DataClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// §7.5.1: An empty basis fails closed to secret material because it cannot establish a lower grade.
pub fn join_data_class<I: IntoIterator<Item = DataClass>>(xs: I) -> DataClass {
    xs.into_iter().max().unwrap_or(DataClass::SecretMaterial)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_order_matches_spec() {
        use DataClass::*;
        let ascending = [Public, Internal, Private, Sensitive, SecretMaterial];
        for w in ascending.windows(2) {
            assert!(w[0] < w[1], "{:?} must be strictly below {:?}", w[0], w[1]);
        }
    }

    #[test]
    fn as_str_round_trips_through_parse() {
        for class in DataClass::ALL {
            assert_eq!(DataClass::parse(class.as_str()), Some(class));
        }
    }

    /// §78.2: The DB comparison lives in `crates/adapters/tests/disclosure_ledger.rs`.
    #[test]
    fn as_str_literals_are_stable() {
        let wire: Vec<&str> = DataClass::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            wire,
            vec![
                "PUBLIC",
                "INTERNAL",
                "PRIVATE",
                "SENSITIVE",
                "SECRET_MATERIAL"
            ]
        );
    }

    #[test]
    fn parse_or_secret_fails_closed_on_unrecognized_input() {
        assert_eq!(
            DataClass::parse_or_secret("nonsense"),
            DataClass::SecretMaterial
        );
        assert_eq!(DataClass::parse_or_secret(""), DataClass::SecretMaterial);
        for class in DataClass::ALL {
            assert_eq!(DataClass::parse_or_secret(class.as_str()), class);
        }
    }

    #[test]
    fn parse_rejects_unknown_and_lowercase() {
        assert_eq!(DataClass::parse("Public"), None);
        assert_eq!(DataClass::parse("unknown"), None);
        assert_eq!(DataClass::parse(""), None);
    }

    #[test]
    fn join_is_monotone_over_every_pair() {
        for a in DataClass::ALL {
            for b in DataClass::ALL {
                let joined = join_data_class([a, b]);
                assert!(
                    joined >= a && joined >= b,
                    "join({a:?}, {b:?}) = {joined:?}"
                );
                assert_eq!(joined, a.max(b));
            }
        }
    }

    #[test]
    fn join_of_all_five_is_secret_material() {
        assert_eq!(join_data_class(DataClass::ALL), DataClass::SecretMaterial);
    }

    #[test]
    fn join_single_element_is_identity() {
        for class in DataClass::ALL {
            assert_eq!(join_data_class([class]), class);
        }
    }

    #[test]
    fn join_of_empty_is_fail_closed_not_public() {
        assert_eq!(
            join_data_class(std::iter::empty()),
            DataClass::SecretMaterial
        );
    }

    #[test]
    fn secret_material_is_unreachable_via_join() {
        for other in DataClass::ALL {
            assert_eq!(
                join_data_class([DataClass::SecretMaterial, other]),
                DataClass::SecretMaterial,
                "joining SecretMaterial with {other:?} must not downgrade it"
            );
            assert_eq!(
                join_data_class([other, DataClass::SecretMaterial]),
                DataClass::SecretMaterial
            );
        }
    }
}
