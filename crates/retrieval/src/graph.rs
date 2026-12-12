//! `retrieval::graph` — Defines the consumer contract for the bounded association lane.
//! Depends-on: crates=[humaux-contracts, humaux-domain]; services=[]; env=[];
//!   modules=[domain::authority, domain::error, domain::identity]
//! Called-by: []
//! Invariants: [bounded truncation implies incomplete; at most two paths per item]
//! Spec: §26; §78.1; ADR-0130; ADR-0134

use std::future::Future;
use std::pin::Pin;

use humaux_domain::authority::MemoryId;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;

pub type GraphExpansionFuture<'a, Path> =
    Pin<Box<dyn Future<Output = Result<GraphExpansion<Path>, ErrorCode>> + Send + 'a>>;

/// Association results are candidates for final M08 hydration and cannot prove strict recall coverage.
pub trait GraphExpansionPort: Send + Sync {
    type Path: Send;

    fn expand<'a>(
        &'a self,
        authorization: &'a AuthorizationScope,
        seeds: &'a [MemoryId],
    ) -> GraphExpansionFuture<'a, Self::Path>;
}

/// A completed call can yield an empty leg, a partial leg, or a complete leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphExpansion<Path> {
    Expanded(GraphLeg<Path>),
    /// Admission skipped the traversal, such as when all global slots were occupied.
    Skipped,
    /// The timed-out traversal supplied no usable leg.
    TimedOut,
}

/// One memory candidate with room for up to two paths for hydration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphItem<Path> {
    pub memory_id: MemoryId,
    pub paths: [Option<Path>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphTruncationReason {
    Seeds,
    Depth,
    Neighbors,
    OutputNodes,
    States,
    CandidateEdges,
    WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphLeg<Path> {
    pub items: Vec<GraphItem<Path>>,
    pub truncation_reason: Option<GraphTruncationReason>,
    pub layers_scanned: u32,
}

impl<Path> GraphLeg<Path> {
    /// A capped leg carries no full-impact or shortest-path guarantee.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.truncation_reason.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_contracts::config_registry::GraphExpansionConfig;
    use std::collections::BTreeMap;

    #[test]
    fn g_m28_6_protocol_caps_cannot_report_complete() {
        let config = GraphExpansionConfig::resolve(&BTreeMap::new()).expect("D8 default config");
        assert_eq!(
            config,
            GraphExpansionConfig {
                max_seeds: 12,
                max_depth: 4,
                max_neighbors_per_expansion: 16,
                max_output_nodes: 256,
                max_states: 512,
                max_candidate_edges: 768,
                wall_budget_ms: 75,
                max_active_queries: 4,
                shadow_sample_rate: 0.0,
            }
        );
        for (key, value) in [
            ("graph.online.max_neighbors_per_expansion", "17"),
            ("graph.online.max_states", "513"),
            ("graph.online.wall_budget_ms", "0"),
            ("graph.online.max_active_queries", "5"),
            ("graph.online.shadow_sample_rate", "NaN"),
        ] {
            let error = GraphExpansionConfig::resolve(&[(key.to_owned(), value.to_owned())].into())
                .expect_err("outside D8 bounds");
            assert_eq!(error.entry_name, key);
        }

        let mut leg = GraphLeg {
            items: vec![GraphItem {
                memory_id: MemoryId::parse("00000000-0000-7000-8000-000000000001").unwrap(),
                paths: [Some("first"), Some("second")],
            }],
            truncation_reason: None,
            layers_scanned: 1,
        };
        assert!(leg.complete());
        for reason in [
            GraphTruncationReason::Seeds,
            GraphTruncationReason::Depth,
            GraphTruncationReason::Neighbors,
            GraphTruncationReason::OutputNodes,
            GraphTruncationReason::States,
            GraphTruncationReason::CandidateEdges,
            GraphTruncationReason::WallTime,
        ] {
            leg.truncation_reason = Some(reason);
            assert!(!leg.complete(), "capped leg reported complete: {reason:?}");
        }
    }
}
