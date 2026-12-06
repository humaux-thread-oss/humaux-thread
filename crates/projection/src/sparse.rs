//! `projection::sparse` — the local BM25 lane's authorization filter and its policy-skip decision (§17.6 standard path:
//!   the Qdrant cluster's built-in `qdrant/bm25`, processed inside the Data Cell, never an external Managed Retrieval
//!   Provider).
//! Depends-on: crates=[humaux-domain]; services=[]; env=[]; modules=[domain::identity, projection::dense]
//! Called-by: [application::recall_read, tests]
//! Invariants: [the filter an Executed lane carries is `build_dense_filter` with the caller's narrowing — with none it is
//!   tenant + the §6.1.2 visibility disjunction, never wider than the AuthorizationScope; the gateway sends the
//!   unnarrowed one as `params.idf.corpus`, so Qdrant counts document frequencies over the authorized universe only and
//!   other users' private term frequencies never affect ranking (§17.2, ADR-0083 D-A / V5); the policy skip is the one
//!   branch that does not run the lane, and it has no fallback]
//! Spec: Baseline §17.2; §6.1.1; §17.6; §3; §78.3; ADR-0083 D-A; D-E
//!
//! Adapter-owned Qdrant I/O keeps BM25 and corpus IDF outside this pure projection (§3, §78.3, ADR-0083 D-E).

use crate::dense::{DenseQueryFilter, FieldMatch, build_dense_filter};
use humaux_domain::identity::AuthorizationScope;

/// §17.6 policy skips use lane status so §52 error codes retain their terminal and degradation roles.
#[derive(Debug, Clone, PartialEq)]
pub enum SparseLane {
    Executed { filter: DenseQueryFilter },
    SkippedByPolicy,
}

impl SparseLane {
    pub fn as_str(&self) -> &'static str {
        match self {
            SparseLane::Executed { .. } => "EXECUTED",
            SparseLane::SkippedByPolicy => "SKIPPED_BY_POLICY",
        }
    }
}

/// §17.1 requires tenant and visibility predicates even when the caller supplies no query narrowing.
pub fn build_sparse_lane(
    scope: &AuthorizationScope,
    narrow_by: &[FieldMatch],
    local_text_processing_allowed: bool,
) -> SparseLane {
    if !local_text_processing_allowed {
        return SparseLane::SkippedByPolicy;
    }
    SparseLane::Executed {
        filter: build_dense_filter(scope, narrow_by),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, WorkspaceId};

    fn scope() -> AuthorizationScope {
        AuthorizationScope::new(
            TenantId::new(),
            PrincipalId::new(),
            None,
            BoundedSet::new(Vec::<WorkspaceId>::new()).unwrap(),
        )
    }

    #[test]
    fn build_sparse_lane_skipped_by_policy_when_local_text_processing_disallowed() {
        let lane = build_sparse_lane(&scope(), &[], false);
        assert_eq!(lane, SparseLane::SkippedByPolicy);
        assert_eq!(lane.as_str(), "SKIPPED_BY_POLICY");
    }

    #[test]
    fn build_sparse_lane_executes_and_reuses_dense_filter_shape() {
        let s = scope();
        let SparseLane::Executed { filter } = build_sparse_lane(&s, &[], true) else {
            panic!("expected Executed");
        };
        assert_eq!(
            filter.as_condition(),
            build_dense_filter(&s, &[]).as_condition()
        );
    }
}
