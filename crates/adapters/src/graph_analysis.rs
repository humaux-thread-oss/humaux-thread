//! `adapters::graph_analysis` — ADR-0147 bounded offline graph analysis on petgraph 0.8.3.
//! Depends-on: crates=[hex, petgraph, sha2, uuid]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::graph_snapshot_repo, tests]
//! Invariants: [single thread; nodes and edges are sorted before graph construction; oversized inputs return Incomplete and never claim completeness; WCC, cycle detection, and bounded reachability only]
//! Spec: ADR-0147

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use petgraph::algo::is_cyclic_directed;
use petgraph::graph::{DiGraph, NodeIndex, UnGraph};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Target working-set cap from ADR-0147.
pub const WORKING_SET_CAP_BYTES: u64 = 512 * 1024 * 1024;

const NODE_BYTES: u64 = 256;
const EDGE_BYTES: u64 = 128;
const GRAPH_OVERHEAD_BYTES: u64 = 1_048_576;

/// One authorized graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GraphNode {
    /// Closed member kind wire (`MEMORY` / `SUBJECT` / `PROJECT` / `TASK`).
    pub kind: &'static str,
    /// Stable node id.
    pub id: Uuid,
}

/// One authorized directed edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GraphEdge {
    /// Source node.
    pub src: GraphNode,
    /// Destination node.
    pub dst: GraphNode,
}

/// Configurable pre-load budget targeting the 512 MiB working-set cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphAnalysisBudget {
    /// Maximum estimated bytes.
    pub max_bytes: u64,
    /// Maximum node count.
    pub max_nodes: usize,
    /// Maximum edge count.
    pub max_edges: usize,
    /// Maximum BFS depth for bounded reachability.
    pub max_path_depth: usize,
}

impl Default for GraphAnalysisBudget {
    fn default() -> Self {
        Self {
            max_bytes: WORKING_SET_CAP_BYTES,
            max_nodes: 100_000,
            max_edges: 400_000,
            max_path_depth: 8,
        }
    }
}

/// Completeness of one analysis pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisCompleteness {
    /// Inputs fit the budget and analysis finished.
    Complete,
    /// Inputs exceeded the budget; analysis did not claim completeness.
    Incomplete,
}

/// One weakly connected community, members sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedCommunity {
    /// Zero-based ordinal after sorting by the smallest member.
    pub ordinal: i32,
    /// Sorted members.
    pub members: Vec<GraphNode>,
    /// SHA-256 of the canonical member list.
    pub summary_digest: String,
}

/// Deterministic analysis result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphAnalysis {
    /// Completeness of this pass.
    pub completeness: AnalysisCompleteness,
    /// Sorted unique nodes.
    pub nodes: Vec<GraphNode>,
    /// Sorted unique edges.
    pub edges: Vec<GraphEdge>,
    /// Communities from weakly connected components.
    pub communities: Vec<AnalyzedCommunity>,
    /// Whether the directed graph contains a cycle.
    pub has_cycle: bool,
    /// Bounded reachable pair count from the first sorted node.
    pub reachable_pairs: usize,
    /// SHA-256 of the canonical analysis manifest.
    pub manifest_sha256: String,
}

/// Capacity refusal with the measured input size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityRefusal {
    /// Node count that exceeded the budget.
    pub node_count: usize,
    /// Edge count that exceeded the budget.
    pub edge_count: usize,
    /// Estimated working-set bytes.
    pub estimated_bytes: u64,
}

/// Estimate working-set bytes before loading a petgraph.
pub fn estimate_bytes(node_count: usize, edge_count: usize) -> u64 {
    GRAPH_OVERHEAD_BYTES
        + (node_count as u64).saturating_mul(NODE_BYTES)
        + (edge_count as u64).saturating_mul(EDGE_BYTES)
}

/// Return a refusal when the pre-load budget is exceeded.
pub fn check_capacity(
    node_count: usize,
    edge_count: usize,
    budget: GraphAnalysisBudget,
) -> Result<(), CapacityRefusal> {
    let estimated_bytes = estimate_bytes(node_count, edge_count);
    if node_count > budget.max_nodes
        || edge_count > budget.max_edges
        || estimated_bytes > budget.max_bytes
    {
        Err(CapacityRefusal {
            node_count,
            edge_count,
            estimated_bytes,
        })
    } else {
        Ok(())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical_nodes(nodes: &[GraphNode]) -> Vec<GraphNode> {
    let mut out: Vec<GraphNode> = nodes.to_vec();
    out.sort();
    out.dedup();
    out
}

fn canonical_edges(edges: &[GraphEdge], nodes: &BTreeSet<GraphNode>) -> Vec<GraphEdge> {
    let mut out: Vec<GraphEdge> = edges
        .iter()
        .copied()
        .filter(|edge| nodes.contains(&edge.src) && nodes.contains(&edge.dst))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn member_digest(members: &[GraphNode]) -> String {
    let mut buf = Vec::new();
    for member in members {
        buf.extend_from_slice(member.kind.as_bytes());
        buf.push(0);
        buf.extend_from_slice(member.id.as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)
}

fn manifest_digest(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    communities: &[AnalyzedCommunity],
    has_cycle: bool,
    reachable_pairs: usize,
    fixed_seed: i64,
    completeness: AnalysisCompleteness,
) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"petgraph_wcc_v1\n");
    buf.extend_from_slice(fixed_seed.to_string().as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(match completeness {
        AnalysisCompleteness::Complete => b"COMPLETE\n",
        AnalysisCompleteness::Incomplete => b"INCOMPLETE\n",
    });
    buf.extend_from_slice(if has_cycle {
        b"cycle=1\n"
    } else {
        b"cycle=0\n"
    });
    buf.extend_from_slice(format!("reach={reachable_pairs}\n").as_bytes());
    for node in nodes {
        buf.extend_from_slice(node.kind.as_bytes());
        buf.push(0);
        buf.extend_from_slice(node.id.as_bytes());
        buf.push(b'\n');
    }
    for edge in edges {
        buf.extend_from_slice(edge.src.kind.as_bytes());
        buf.push(0);
        buf.extend_from_slice(edge.src.id.as_bytes());
        buf.push(b'>');
        buf.extend_from_slice(edge.dst.kind.as_bytes());
        buf.push(0);
        buf.extend_from_slice(edge.dst.id.as_bytes());
        buf.push(b'\n');
    }
    for community in communities {
        buf.extend_from_slice(community.summary_digest.as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)
}

fn incomplete_result(
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
    fixed_seed: i64,
) -> GraphAnalysis {
    let manifest_sha256 = manifest_digest(
        &nodes,
        &edges,
        &[],
        false,
        0,
        fixed_seed,
        AnalysisCompleteness::Incomplete,
    );
    GraphAnalysis {
        completeness: AnalysisCompleteness::Incomplete,
        nodes,
        edges,
        communities: Vec::new(),
        has_cycle: false,
        reachable_pairs: 0,
        manifest_sha256,
    }
}

fn index_map(nodes: &[GraphNode]) -> BTreeMap<GraphNode, usize> {
    nodes
        .iter()
        .copied()
        .enumerate()
        .map(|(idx, node)| (node, idx))
        .collect()
}

fn weakly_connected(nodes: &[GraphNode], edges: &[GraphEdge]) -> Vec<Vec<GraphNode>> {
    let mut graph = UnGraph::<usize, ()>::new_undirected();
    let indices: Vec<NodeIndex> = (0..nodes.len()).map(|idx| graph.add_node(idx)).collect();
    let lookup = index_map(nodes);
    for edge in edges {
        let src = lookup[&edge.src];
        let dst = lookup[&edge.dst];
        graph.add_edge(indices[src], indices[dst], ());
    }
    let mut seen = vec![false; nodes.len()];
    let mut communities = Vec::new();
    for start in 0..nodes.len() {
        if seen[start] {
            continue;
        }
        let mut stack = vec![start];
        let mut members = Vec::new();
        seen[start] = true;
        while let Some(idx) = stack.pop() {
            members.push(nodes[idx]);
            for neighbor in graph.neighbors(indices[idx]) {
                let next = graph[neighbor];
                if !seen[next] {
                    seen[next] = true;
                    stack.push(next);
                }
            }
        }
        members.sort();
        communities.push(members);
    }
    communities.sort_by(|left, right| left[0].cmp(&right[0]));
    communities
}

fn directed_cycle_and_reach(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    max_path_depth: usize,
) -> (bool, usize) {
    let mut graph = DiGraph::<usize, ()>::new();
    let indices: Vec<NodeIndex> = (0..nodes.len()).map(|idx| graph.add_node(idx)).collect();
    let lookup = index_map(nodes);
    for edge in edges {
        graph.add_edge(indices[lookup[&edge.src]], indices[lookup[&edge.dst]], ());
    }
    let has_cycle = is_cyclic_directed(&graph);
    if nodes.is_empty() {
        return (has_cycle, 0);
    }
    let start = indices[0];
    let mut reachable = 0;
    let mut queue = VecDeque::from([(start, 0usize)]);
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    while let Some((node, depth)) = queue.pop_front() {
        if depth >= max_path_depth {
            continue;
        }
        for neighbor in graph.neighbors(node) {
            let next = graph[neighbor];
            if !seen[next] {
                seen[next] = true;
                reachable += 1;
                queue.push_back((neighbor, depth + 1));
            }
        }
    }
    (has_cycle, reachable)
}

/// Analyze authorized nodes and edges with a fixed seed and a pre-load budget.
pub fn analyze_authorized_graph(
    nodes: &[GraphNode],
    edges: &[GraphEdge],
    budget: GraphAnalysisBudget,
    fixed_seed: i64,
) -> GraphAnalysis {
    let nodes = canonical_nodes(nodes);
    let node_set: BTreeSet<GraphNode> = nodes.iter().copied().collect();
    let edges = canonical_edges(edges, &node_set);
    if check_capacity(nodes.len(), edges.len(), budget).is_err() {
        return incomplete_result(nodes, edges, fixed_seed);
    }
    let raw_communities = weakly_connected(&nodes, &edges);
    let communities = raw_communities
        .into_iter()
        .enumerate()
        .map(|(ordinal, members)| AnalyzedCommunity {
            ordinal: ordinal as i32,
            summary_digest: member_digest(&members),
            members,
        })
        .collect::<Vec<_>>();
    let (has_cycle, reachable_pairs) =
        directed_cycle_and_reach(&nodes, &edges, budget.max_path_depth);
    let manifest_sha256 = manifest_digest(
        &nodes,
        &edges,
        &communities,
        has_cycle,
        reachable_pairs,
        fixed_seed,
        AnalysisCompleteness::Complete,
    );
    GraphAnalysis {
        completeness: AnalysisCompleteness::Complete,
        nodes,
        edges,
        communities,
        has_cycle,
        reachable_pairs,
        manifest_sha256,
    }
}
