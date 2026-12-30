//! `retrieval::graph` — Bounded association types and the consumer contract for online graph expansion.
//! Depends-on: crates=[humaux-contracts, humaux-domain]; services=[]; env=[];
//!   modules=[domain::authority, domain::error, domain::identity, domain::ids, domain::subject]
//! Called-by: [adapters::graph_expansion_repo, application::graph_expansion_port, gateway::recall, retrieval::envelope, tests]
//! Invariants: [bounded truncation implies incomplete; at most two paths per item; skipped, empty, and timed-out legs carry no graph weight]
//! Spec: §26; §78.1; ADR-0130; ADR-0134; ADR-0146

use std::future::Future;
use std::pin::Pin;

use humaux_domain::authority::MemoryId;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::{ProjectId, TaskId};
use humaux_domain::subject::SubjectId;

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
#[derive(Debug, PartialEq, Eq)]
pub enum GraphExpansion<Path> {
    Expanded(GraphLegProtocol<Path>),
    /// Admission skipped the traversal, such as when all global slots were occupied.
    Skipped,
    /// The timed-out traversal supplied no usable leg.
    TimedOut,
}

/// Protocol-half item retained for the M28-12 consumer contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphItemProtocol<Path> {
    pub memory_id: MemoryId,
    pub paths: [Option<Path>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphTruncationReasonProtocol {
    Seeds,
    Depth,
    Neighbors,
    OutputNodes,
    States,
    CandidateEdges,
    WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphLegProtocol<Path> {
    pub items: Vec<GraphItemProtocol<Path>>,
    pub truncation_reason: Option<GraphTruncationReasonProtocol>,
    pub layers_scanned: u32,
}

impl<Path> GraphLegProtocol<Path> {
    /// A capped leg carries no full-impact or shortest-path guarantee.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.truncation_reason.is_none()
    }
}

/// ADR-0146 starting maxima. Constructors reject 0 and any value above these caps.
pub const MAX_SEEDS: u32 = 12;
pub const MAX_DEPTH: u32 = 4;
pub const MAX_NEIGHBORS_PER_EXPANSION: u32 = 16;
pub const MAX_OUTPUT_NODES: u32 = 256;
pub const MAX_TRAVERSAL_STATES: u32 = 512;
pub const MAX_CANDIDATE_EDGES: u32 = 768;
pub const WALL_BUDGET_MS: u32 = 75;
pub const MAX_CONCURRENT_QUERIES: u32 = 4;
pub const MAX_PATHS_PER_ITEM: usize = 2;

/// Fail-closed online graph budget. Every field is in `1..=` its ADR-0146 cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphExpansionBudget {
    pub max_seeds: u32,
    pub max_depth: u32,
    pub max_neighbors_per_expansion: u32,
    pub max_output_nodes: u32,
    pub max_traversal_states: u32,
    pub max_candidate_edges: u32,
    pub wall_budget_ms: u32,
    pub max_concurrent_queries: u32,
}

impl GraphExpansionBudget {
    #[must_use]
    pub const fn adr_defaults() -> Self {
        Self {
            max_seeds: MAX_SEEDS,
            max_depth: MAX_DEPTH,
            max_neighbors_per_expansion: MAX_NEIGHBORS_PER_EXPANSION,
            max_output_nodes: MAX_OUTPUT_NODES,
            max_traversal_states: MAX_TRAVERSAL_STATES,
            max_candidate_edges: MAX_CANDIDATE_EDGES,
            wall_budget_ms: WALL_BUDGET_MS,
            max_concurrent_queries: MAX_CONCURRENT_QUERIES,
        }
    }

    /// Accepts a budget only when every cap is in range.
    pub fn checked(self) -> Result<Self, ErrorCode> {
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), ErrorCode> {
        let checks = [
            (self.max_seeds, MAX_SEEDS),
            (self.max_depth, MAX_DEPTH),
            (
                self.max_neighbors_per_expansion,
                MAX_NEIGHBORS_PER_EXPANSION,
            ),
            (self.max_output_nodes, MAX_OUTPUT_NODES),
            (self.max_traversal_states, MAX_TRAVERSAL_STATES),
            (self.max_candidate_edges, MAX_CANDIDATE_EDGES),
            (self.wall_budget_ms, WALL_BUDGET_MS),
            (self.max_concurrent_queries, MAX_CONCURRENT_QUERIES),
        ];
        if checks
            .iter()
            .any(|(value, cap)| *value == 0 || *value > *cap)
        {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(())
    }
}

impl Default for GraphExpansionBudget {
    fn default() -> Self {
        Self::adr_defaults()
    }
}

/// Typed graph node. Identity stays in the domain newtypes that wrap UUID values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GraphNodeId {
    Memory(MemoryId),
    Subject(SubjectId),
    Project(ProjectId),
    Task(TaskId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphPathStep {
    pub from: GraphNodeId,
    pub to: GraphNodeId,
}

/// One witnessed walk. A capped search never labels a path as shortest or full-impact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphPath {
    pub steps: Vec<GraphPathStep>,
}

impl GraphPath {
    pub fn from_nodes(nodes: &[GraphNodeId]) -> Result<Self, ErrorCode> {
        if nodes.len() < 2 {
            return Err(ErrorCode::InvalidInput);
        }
        let steps = nodes
            .windows(2)
            .map(|pair| GraphPathStep {
                from: pair[0],
                to: pair[1],
            })
            .collect();
        Ok(Self { steps })
    }

    #[must_use]
    pub fn nodes(&self) -> Vec<GraphNodeId> {
        let mut nodes = Vec::with_capacity(self.steps.len() + 1);
        if let Some(first) = self.steps.first() {
            nodes.push(first.from);
        }
        nodes.extend(self.steps.iter().map(|step| step.to));
        nodes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphTruncationReason {
    None,
    SeedCap,
    DepthCap,
    NeighborCap,
    OutputNodeCap,
    TraversalStateCap,
    CandidateEdgeCap,
    WallTimeout,
    SlotSaturated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphLegStatus {
    Completed,
    Empty,
    Truncated,
    TimedOut,
    SkippedNoSlot,
}

/// One output memory with at most two paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphItem {
    pub memory_id: MemoryId,
    pub paths: Vec<GraphPath>,
}

impl GraphItem {
    pub fn new(memory_id: MemoryId, paths: Vec<GraphPath>) -> Result<Self, ErrorCode> {
        if paths.len() > MAX_PATHS_PER_ITEM {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self { memory_id, paths })
    }
}

/// Bounded expansion result. `complete` is true only for an uncapped completed or empty leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphLeg {
    pub status: GraphLegStatus,
    pub items: Vec<GraphItem>,
    pub paths: Vec<Vec<GraphPath>>,
    pub complete: bool,
    pub truncation_reason: GraphTruncationReason,
    pub layers_scanned: u32,
}

impl GraphLeg {
    pub fn skipped_no_slot() -> Self {
        Self {
            status: GraphLegStatus::SkippedNoSlot,
            items: Vec::new(),
            paths: Vec::new(),
            complete: false,
            truncation_reason: GraphTruncationReason::SlotSaturated,
            layers_scanned: 0,
        }
    }

    pub fn timed_out(layers_scanned: u32) -> Self {
        Self {
            status: GraphLegStatus::TimedOut,
            items: Vec::new(),
            paths: Vec::new(),
            complete: false,
            truncation_reason: GraphTruncationReason::WallTimeout,
            layers_scanned,
        }
    }

    pub fn empty(layers_scanned: u32) -> Self {
        Self {
            status: GraphLegStatus::Empty,
            items: Vec::new(),
            paths: Vec::new(),
            complete: true,
            truncation_reason: GraphTruncationReason::None,
            layers_scanned,
        }
    }

    /// Builds a leg and rejects any combination that would claim completeness after a cap.
    pub fn try_new(
        status: GraphLegStatus,
        items: Vec<GraphItem>,
        truncation_reason: GraphTruncationReason,
        layers_scanned: u32,
    ) -> Result<Self, ErrorCode> {
        if items
            .iter()
            .any(|item| item.paths.len() > MAX_PATHS_PER_ITEM)
        {
            return Err(ErrorCode::InvalidInput);
        }
        let complete = truncation_reason == GraphTruncationReason::None
            && matches!(status, GraphLegStatus::Completed | GraphLegStatus::Empty);
        let leg = Self {
            status,
            paths: items.iter().map(|item| item.paths.clone()).collect(),
            items,
            complete,
            truncation_reason,
            layers_scanned,
        };
        leg.check_invariants()?;
        Ok(leg)
    }

    pub fn check_invariants(&self) -> Result<(), ErrorCode> {
        let complete_ok = self.truncation_reason == GraphTruncationReason::None
            && matches!(
                self.status,
                GraphLegStatus::Completed | GraphLegStatus::Empty
            );
        if self.complete != complete_ok {
            return Err(ErrorCode::InvalidInput);
        }
        if self.paths.len() != self.items.len() {
            return Err(ErrorCode::InvalidInput);
        }
        if self
            .items
            .iter()
            .zip(self.paths.iter())
            .any(|(item, paths)| item.paths != *paths || item.paths.len() > MAX_PATHS_PER_ITEM)
        {
            return Err(ErrorCode::InvalidInput);
        }
        match self.status {
            GraphLegStatus::SkippedNoSlot
                if self.truncation_reason != GraphTruncationReason::SlotSaturated
                    || !self.items.is_empty() =>
            {
                Err(ErrorCode::InvalidInput)
            }
            GraphLegStatus::TimedOut
                if self.truncation_reason != GraphTruncationReason::WallTimeout
                    || !self.items.is_empty() =>
            {
                Err(ErrorCode::InvalidInput)
            }
            GraphLegStatus::Empty if !self.items.is_empty() => Err(ErrorCode::InvalidInput),
            GraphLegStatus::Truncated if self.truncation_reason == GraphTruncationReason::None => {
                Err(ErrorCode::InvalidInput)
            }
            GraphLegStatus::Completed
                if self.truncation_reason != GraphTruncationReason::None
                    || self.items.is_empty() =>
            {
                Err(ErrorCode::InvalidInput)
            }
            _ => Ok(()),
        }
    }

    /// Empty, skipped, and timed-out legs contribute no graph fusion weight.
    #[must_use]
    pub fn has_graph_weight(&self) -> bool {
        !matches!(
            self.status,
            GraphLegStatus::Empty | GraphLegStatus::SkippedNoSlot | GraphLegStatus::TimedOut
        )
    }

    /// A capped result carries no shortest-path or full-impact guarantee.
    #[must_use]
    pub const fn claims_shortest_path(&self) -> bool {
        false
    }

    #[must_use]
    pub const fn claims_full_impact(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_contracts::config_registry::GraphExpansionConfig;
    use std::collections::BTreeMap;

    fn memory(n: u8) -> MemoryId {
        MemoryId::parse(&format!("00000000-0000-7000-8000-0000000000{n:02x}")).unwrap()
    }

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

        let mut leg = GraphLegProtocol {
            items: vec![GraphItemProtocol {
                memory_id: MemoryId::parse("00000000-0000-7000-8000-000000000001").unwrap(),
                paths: [Some("first"), Some("second")],
            }],
            truncation_reason: None,
            layers_scanned: 1,
        };
        assert!(leg.complete());
        for reason in [
            GraphTruncationReasonProtocol::Seeds,
            GraphTruncationReasonProtocol::Depth,
            GraphTruncationReasonProtocol::Neighbors,
            GraphTruncationReasonProtocol::OutputNodes,
            GraphTruncationReasonProtocol::States,
            GraphTruncationReasonProtocol::CandidateEdges,
            GraphTruncationReasonProtocol::WallTime,
        ] {
            leg.truncation_reason = Some(reason);
            assert!(!leg.complete(), "capped leg reported complete: {reason:?}");
        }
    }

    #[test]
    fn budget_defaults_match_adr_0146_and_reject_zero_or_over_cap() {
        let budget = GraphExpansionBudget::adr_defaults();
        assert_eq!(budget.max_seeds, 12);
        assert_eq!(budget.max_depth, 4);
        assert_eq!(budget.max_neighbors_per_expansion, 16);
        assert_eq!(budget.max_output_nodes, 256);
        assert_eq!(budget.max_traversal_states, 512);
        assert_eq!(budget.max_candidate_edges, 768);
        assert_eq!(budget.wall_budget_ms, 75);
        assert_eq!(budget.max_concurrent_queries, 4);
        assert!(budget.validate().is_ok());

        assert_eq!(
            GraphExpansionBudget {
                max_seeds: 0,
                ..GraphExpansionBudget::adr_defaults()
            }
            .checked(),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            GraphExpansionBudget {
                max_seeds: 13,
                ..GraphExpansionBudget::adr_defaults()
            }
            .checked(),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            GraphExpansionBudget {
                wall_budget_ms: 76,
                ..GraphExpansionBudget::adr_defaults()
            }
            .checked(),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            GraphExpansionBudget {
                max_concurrent_queries: 5,
                ..GraphExpansionBudget::adr_defaults()
            }
            .checked(),
            Err(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn two_path_cap_is_enforced() {
        let a = GraphNodeId::Memory(memory(1));
        let b = GraphNodeId::Memory(memory(2));
        let path = GraphPath::from_nodes(&[a, b]).unwrap();
        assert!(GraphItem::new(memory(2), vec![path.clone(), path.clone()]).is_ok());
        assert_eq!(
            GraphItem::new(memory(2), vec![path.clone(), path.clone(), path]),
            Err(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn status_truncation_and_complete_stay_in_parity() {
        let completed = GraphLeg::try_new(
            GraphLegStatus::Completed,
            vec![GraphItem::new(memory(2), Vec::new()).unwrap()],
            GraphTruncationReason::None,
            1,
        )
        .unwrap();
        assert!(completed.complete);
        assert!(completed.has_graph_weight());
        assert!(!completed.claims_shortest_path());
        assert!(!completed.claims_full_impact());

        let empty = GraphLeg::empty(1);
        assert!(empty.complete);
        assert!(!empty.has_graph_weight());

        let truncated = GraphLeg::try_new(
            GraphLegStatus::Truncated,
            vec![GraphItem::new(memory(2), Vec::new()).unwrap()],
            GraphTruncationReason::NeighborCap,
            2,
        )
        .unwrap();
        assert!(!truncated.complete);
        assert!(truncated.has_graph_weight());

        let timed_out = GraphLeg::timed_out(1);
        assert!(!timed_out.complete);
        assert!(!timed_out.has_graph_weight());
        assert_eq!(
            timed_out.truncation_reason,
            GraphTruncationReason::WallTimeout
        );

        let skipped = GraphLeg::skipped_no_slot();
        assert!(!skipped.complete);
        assert!(!skipped.has_graph_weight());
        assert_eq!(
            skipped.truncation_reason,
            GraphTruncationReason::SlotSaturated
        );

        let mut broken = truncated.clone();
        broken.complete = true;
        assert_eq!(broken.check_invariants(), Err(ErrorCode::InvalidInput));
    }
}
