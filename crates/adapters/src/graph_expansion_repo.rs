//! `adapters::graph_expansion_repo` — PostgreSQL bounded BFS for ADR-0146 online graph expansion.
//! Depends-on: crates=[async-trait, humaux-application, humaux-contracts, humaux-domain, humaux-retrieval, sqlx, uuid];
//!   services=[PostgreSQL(role_gateway) r=[private.memory_records, private.memory_subjects, private.project_subject_relations,
//!   private.project_subject_relation_evidence, private.project_task_relations, private.project_task_relation_evidence,
//!   private.subject_relations, private.subject_relation_evidence, private.subjects, private.evidence_objects]
//!   x=[private.memory_in_project, private.visibility_allowed]]; env=[];
//!   modules=[adapters::attribution_repo, adapters::postgres, adapters::read_materialize, application::graph_expansion_port,
//!   contracts::config_registry, domain::attribution, domain::authority, domain::error, domain::ids, domain::subject, retrieval::envelope, retrieval::graph]
//! Called-by: [gateway::recall, tests]
//! Invariants: [one REPEATABLE READ READ ONLY gateway transaction; one advisory slot; hidden nodes cannot bridge; mentions and code edges are not traversed]
//! Spec: ADR-0146; ADR-0145; ADR-0130; ADR-0134

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Instant;

use async_trait::async_trait;
use humaux_application::graph_expansion_port::{GraphExpansionPort, GraphExpansionRequest};
use humaux_contracts::config_registry::GraphExpansionConfig;
use humaux_domain::attribution::{MemoryAttribution, ProjectLink};
use humaux_domain::authority::MemoryId;
use humaux_domain::error::ErrorCode;
use humaux_domain::ids::{ProjectId, TaskId};
use humaux_domain::subject::SubjectId;
use humaux_retrieval::envelope::graph_expand_capped_degradation;
use humaux_retrieval::graph::{
    GraphExpansionBudget, GraphItem, GraphLeg, GraphLegStatus, GraphNodeId, GraphPath,
    GraphTruncationReason, MAX_PATHS_PER_ITEM,
};
use sqlx::Row;
use uuid::Uuid;

use crate::attribution_repo::read_memory_attribution;
use crate::postgres::RuntimeDbPool;
use crate::read_materialize::final_memory_ids_in_txn;

/// Advisory-lock namespace for the cross-process graph expansion slots (`M28B`).
pub const GRAPH_EXPANSION_SLOT_NAMESPACE: i32 = 0x4D32_3842;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// `role_gateway` reader that expands authorized fact edges inside one read snapshot.
pub struct GraphExpansionRepo<'a> {
    pool: &'a RuntimeDbPool,
}

impl<'a> GraphExpansionRepo<'a> {
    #[must_use]
    pub fn new(pool: &'a RuntimeDbPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GraphExpansionPort for GraphExpansionRepo<'_> {
    async fn expand(&self, req: &GraphExpansionRequest) -> Result<GraphLeg, ErrorCode> {
        req.budget.validate()?;
        let Some(user_id) = req.authorization.user_id() else {
            return Err(ErrorCode::Forbidden);
        };
        let mut txn = self
            .pool
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(db_error)?;
        set_authorization_local(&mut txn, req.authorization.tenant_id().0, user_id.0).await?;
        if !acquire_slot(&mut txn, req.budget.max_concurrent_queries).await? {
            let _ = txn.rollback().await;
            return Ok(emit_graph_leg(GraphLeg::skipped_no_slot()));
        }
        let started = Instant::now();
        match expand_in_txn(&mut txn, req, started).await {
            Ok(leg) => {
                txn.commit().await.map_err(db_error)?;
                Ok(emit_graph_leg(leg))
            }
            Err(ExpandFail::TimedOut(layers)) => {
                let _ = txn.rollback().await;
                Ok(emit_graph_leg(GraphLeg::timed_out(layers)))
            }
            Err(ExpandFail::Code(code)) => {
                let timed_out = cancelled_by_wall_budget(&mut txn, &req.budget, started).await;
                let _ = txn.rollback().await;
                if timed_out {
                    Ok(emit_graph_leg(GraphLeg::timed_out(0)))
                } else {
                    Err(code)
                }
            }
        }
    }
}

fn emit_graph_leg(leg: GraphLeg) -> GraphLeg {
    let _ = graph_expand_capped_degradation(&leg);
    leg
}

/// ADR-0146 shadow sample rate. Default stays 0 until E-M28-1 and owner approval.
#[must_use]
pub fn graph_shadow_sample_rate() -> f64 {
    GraphExpansionConfig::resolve(&BTreeMap::new())
        .map(|config| config.shadow_sample_rate)
        .unwrap_or(0.0)
}

/// Deterministic shadow sample. Rate 0, negative, and NaN skip; rate 1 always samples.
#[must_use]
pub fn should_sample_shadow(sample_rate: f64, seed_key: u64) -> bool {
    if !sample_rate.is_finite() || sample_rate <= 0.0 {
        return false;
    }
    if sample_rate >= 1.0 {
        return true;
    }
    shadow_sample_unit(seed_key) < sample_rate
}

fn shadow_sample_unit(seed_key: u64) -> f64 {
    let mut mixed = seed_key.wrapping_add(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    (mixed >> 11) as f64 / ((1_u64 << 53) as f64)
}

fn mix_shadow_bytes(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

/// Hash tenant, seed ids, and valid-at so the same request always samples the same way.
#[must_use]
pub fn shadow_sample_key(req: &GraphExpansionRequest) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325;
    mix_shadow_bytes(&mut hash, req.authorization.tenant_id().0.as_bytes());
    for id in &req.seed_memory_ids {
        mix_shadow_bytes(&mut hash, id.as_bytes());
    }
    mix_shadow_bytes(&mut hash, &req.valid_at.unix_timestamp().to_le_bytes());
    hash
}

/// Metrics-only shadow expansion. Unsampled requests record nothing and never return a serving leg.
pub async fn observe_shadow_graph_expansion(
    pool: &RuntimeDbPool,
    req: &GraphExpansionRequest,
    sample_rate: f64,
) -> Result<(), ErrorCode> {
    if !should_sample_shadow(sample_rate, shadow_sample_key(req)) {
        return Ok(());
    }
    let _ = GraphExpansionRepo::new(pool).expand(req).await?;
    Ok(())
}

enum ExpandFail {
    TimedOut(u32),
    Code(ErrorCode),
}

impl From<ErrorCode> for ExpandFail {
    fn from(code: ErrorCode) -> Self {
        Self::Code(code)
    }
}

fn db_error(error: sqlx::Error) -> ErrorCode {
    if is_statement_timeout(&error) {
        return ErrorCode::DependencyUnavailable;
    }
    match error {
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("42501") => ErrorCode::Forbidden,
            Some("57014") => ErrorCode::DependencyUnavailable,
            _ => ErrorCode::DependencyUnavailable,
        },
        _ => ErrorCode::DependencyUnavailable,
    }
}

fn is_statement_timeout(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(db) if db.code().as_deref() == Some("57014")
    )
}

fn is_aborted_transaction(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(db) if db.code().as_deref() == Some("25P02")
    )
}

/// Shared M08 gates collapse SQLSTATE into `ErrorCode`, so a cancelled statement is recovered here.
async fn cancelled_by_wall_budget(
    txn: &mut Txn<'_>,
    budget: &GraphExpansionBudget,
    started: Instant,
) -> bool {
    if remaining_ms(budget, started) <= 0 {
        return true;
    }
    let elapsed = started.elapsed().as_millis() as i64;
    if elapsed + 5 < i64::from(budget.wall_budget_ms) {
        return false;
    }
    match sqlx::query("SELECT 1").execute(&mut **txn).await {
        Err(error) => is_statement_timeout(&error) || is_aborted_transaction(&error),
        Ok(_) => false,
    }
}

async fn set_authorization_local(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<(), ErrorCode> {
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn acquire_slot(txn: &mut Txn<'_>, slots: u32) -> Result<bool, ErrorCode> {
    for slot in 0..slots {
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, $2)")
            .bind(GRAPH_EXPANSION_SLOT_NAMESPACE)
            .bind(slot as i32)
            .fetch_one(&mut **txn)
            .await
            .map_err(db_error)?;
        if acquired {
            return Ok(true);
        }
    }
    Ok(false)
}

fn remaining_ms(budget: &GraphExpansionBudget, started: Instant) -> i64 {
    let elapsed = started.elapsed().as_millis() as i64;
    i64::from(budget.wall_budget_ms) - elapsed
}

async fn arm_timeout(
    txn: &mut Txn<'_>,
    budget: &GraphExpansionBudget,
    started: Instant,
    layers: u32,
) -> Result<(), ExpandFail> {
    let remaining = remaining_ms(budget, started);
    if remaining <= 0 {
        return Err(ExpandFail::TimedOut(layers));
    }
    let sql = format!("SET LOCAL statement_timeout = '{remaining}ms'");
    sqlx::query(&sql)
        .execute(&mut **txn)
        .await
        .map_err(|error| {
            if is_statement_timeout(&error) {
                ExpandFail::TimedOut(layers)
            } else {
                ExpandFail::Code(db_error(error))
            }
        })?;
    Ok(())
}

#[derive(Clone)]
struct Walk {
    node: GraphNodeId,
    path: Vec<GraphNodeId>,
    depth: u32,
}

async fn expand_in_txn(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    started: Instant,
) -> Result<GraphLeg, ExpandFail> {
    let budget = req.budget;
    arm_timeout(txn, &budget, started, 0).await?;
    let (seeds, seed_capped) = visible_seeds(txn, req).await?;
    if seeds.is_empty() {
        return Ok(GraphLeg::empty(0));
    }

    let mut visited: HashSet<NodeKey> = HashSet::new();
    let mut frontier: VecDeque<Walk> = VecDeque::new();
    let mut items: HashMap<Uuid, Vec<GraphPath>> = HashMap::new();
    let mut candidate_edges = 0_u32;
    let mut states = 0_u32;
    let mut layers_scanned = 0_u32;
    let seed_ids: HashSet<Uuid> = seeds.iter().map(|id| id.0).collect();

    let mut truncation = admit_seeds(
        &seeds,
        &mut visited,
        &mut states,
        &mut frontier,
        budget.max_traversal_states,
    );

    while !frontier.is_empty() && truncation == GraphTruncationReason::None {
        arm_timeout(txn, &budget, started, layers_scanned).await?;
        let layer: Vec<Walk> = frontier.drain(..).collect();
        let neighbors = match layer_neighbors(txn, req, &layer, &budget).await {
            Err(ExpandFail::TimedOut(_)) => return Err(ExpandFail::TimedOut(layers_scanned)),
            other => other?,
        };
        layers_scanned = layers_scanned.saturating_add(1);
        truncation = walk_layer(
            txn,
            req,
            &layer,
            &neighbors,
            &seed_ids,
            &mut SearchState {
                items: &mut items,
                visited: &mut visited,
                states: &mut states,
                frontier: &mut frontier,
                candidate_edges: &mut candidate_edges,
            },
        )
        .await?;
    }

    recheck_and_build(txn, req, items, truncation, layers_scanned, seed_capped).await
}

fn admit_seeds(
    seeds: &[MemoryId],
    visited: &mut HashSet<NodeKey>,
    states: &mut u32,
    frontier: &mut VecDeque<Walk>,
    state_cap: u32,
) -> GraphTruncationReason {
    for seed in seeds {
        let node = GraphNodeId::Memory(*seed);
        if !admit_state(visited, states, node, state_cap) {
            return GraphTruncationReason::TraversalStateCap;
        }
        frontier.push_back(Walk {
            node,
            path: vec![node],
            depth: 0,
        });
    }
    GraphTruncationReason::None
}

struct SearchState<'a> {
    items: &'a mut HashMap<Uuid, Vec<GraphPath>>,
    visited: &'a mut HashSet<NodeKey>,
    states: &'a mut u32,
    frontier: &'a mut VecDeque<Walk>,
    candidate_edges: &'a mut u32,
}

async fn walk_layer(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    layer: &[Walk],
    neighbors: &HashMap<NodeKey, Vec<GraphNodeId>>,
    seed_ids: &HashSet<Uuid>,
    state: &mut SearchState<'_>,
) -> Result<GraphTruncationReason, ExpandFail> {
    let budget = req.budget;
    let mut neighbor_capped = false;
    for walk in layer {
        let found = neighbors
            .get(&node_key(walk.node))
            .cloned()
            .unwrap_or_default();
        if found.len() as u32 > budget.max_neighbors_per_expansion {
            neighbor_capped = true;
        }
        for next in found
            .into_iter()
            .take(budget.max_neighbors_per_expansion as usize)
        {
            let step = advance_neighbor(txn, req, walk, next, seed_ids, state).await?;
            if step != GraphTruncationReason::None {
                return Ok(step);
            }
        }
    }
    if neighbor_capped {
        Ok(GraphTruncationReason::NeighborCap)
    } else {
        Ok(GraphTruncationReason::None)
    }
}

async fn advance_neighbor(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    walk: &Walk,
    next: GraphNodeId,
    seed_ids: &HashSet<Uuid>,
    state: &mut SearchState<'_>,
) -> Result<GraphTruncationReason, ExpandFail> {
    let budget = req.budget;
    *state.candidate_edges = state.candidate_edges.saturating_add(1);
    if *state.candidate_edges > budget.max_candidate_edges {
        return Ok(GraphTruncationReason::CandidateEdgeCap);
    }
    if next == walk.node || walk.path.contains(&next) {
        return Ok(GraphTruncationReason::None);
    }
    let next_depth = walk.depth.saturating_add(1);
    if next_depth > budget.max_depth {
        return Ok(GraphTruncationReason::DepthCap);
    }
    let mut path = walk.path.clone();
    path.push(next);
    if record_output(next, &path, seed_ids, state.items, budget.max_output_nodes)? {
        return Ok(GraphTruncationReason::OutputNodeCap);
    }
    if state.visited.contains(&node_key(next)) {
        return Ok(GraphTruncationReason::None);
    }
    if !admit_state(
        state.visited,
        state.states,
        next,
        budget.max_traversal_states,
    ) {
        return Ok(GraphTruncationReason::TraversalStateCap);
    }
    if next_depth < budget.max_depth {
        state.frontier.push_back(Walk {
            node: next,
            path,
            depth: next_depth,
        });
        return Ok(GraphTruncationReason::None);
    }
    if node_has_unseen_neighbor(txn, req, next, &path, &budget).await? {
        return Ok(GraphTruncationReason::DepthCap);
    }
    Ok(GraphTruncationReason::None)
}

fn record_output(
    next: GraphNodeId,
    path: &[GraphNodeId],
    seed_ids: &HashSet<Uuid>,
    items: &mut HashMap<Uuid, Vec<GraphPath>>,
    max_output_nodes: u32,
) -> Result<bool, ExpandFail> {
    let GraphNodeId::Memory(memory_id) = next else {
        return Ok(false);
    };
    if seed_ids.contains(&memory_id.0) {
        return Ok(false);
    }
    let paths = items.entry(memory_id.0).or_default();
    if paths.len() < MAX_PATHS_PER_ITEM {
        let built = GraphPath::from_nodes(path).map_err(ExpandFail::Code)?;
        if !paths.iter().any(|existing| existing == &built) {
            paths.push(built);
        }
    }
    if items.len() as u32 > max_output_nodes {
        items.remove(&memory_id.0);
        return Ok(true);
    }
    Ok(false)
}

async fn visible_seeds(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
) -> Result<(Vec<MemoryId>, bool), ExpandFail> {
    let mut unique = Vec::new();
    for id in &req.seed_memory_ids {
        if !unique.contains(id) {
            unique.push(*id);
        }
    }
    let visible = final_memory_ids_in_txn(txn, &req.authorization, &unique)
        .await
        .map_err(ExpandFail::Code)?;
    let visible: HashSet<Uuid> = visible.into_iter().collect();
    let mut seeds = Vec::new();
    for id in unique {
        if visible.contains(&id) {
            seeds.push(MemoryId(id));
        }
    }
    let seed_capped = seeds.len() > req.budget.max_seeds as usize;
    seeds.truncate(req.budget.max_seeds as usize);
    Ok((seeds, seed_capped))
}

fn admit_state(
    visited: &mut HashSet<NodeKey>,
    states: &mut u32,
    node: GraphNodeId,
    cap: u32,
) -> bool {
    let key = node_key(node);
    if visited.contains(&key) {
        return true;
    }
    if *states >= cap {
        return false;
    }
    visited.insert(key);
    *states = states.saturating_add(1);
    true
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum NodeKey {
    Memory(Uuid),
    Subject(Uuid),
    Project(Uuid),
    Task(Uuid),
}

fn node_key(node: GraphNodeId) -> NodeKey {
    match node {
        GraphNodeId::Memory(id) => NodeKey::Memory(id.0),
        GraphNodeId::Subject(id) => NodeKey::Subject(id.0),
        GraphNodeId::Project(id) => NodeKey::Project(id.0),
        GraphNodeId::Task(id) => NodeKey::Task(id.0),
    }
}

fn append_projects(entry: &mut Vec<GraphNodeId>, links: &[ProjectLink]) {
    for link in links {
        let project = GraphNodeId::Project(link.project_id);
        if !entry.contains(&project) {
            entry.push(project);
        }
    }
}

fn parse_node(kind: &str, id: Uuid) -> Option<GraphNodeId> {
    match kind {
        "memory" => Some(GraphNodeId::Memory(MemoryId(id))),
        "subject" => Some(GraphNodeId::Subject(SubjectId(id))),
        "project" => Some(GraphNodeId::Project(ProjectId(id))),
        "task" => Some(GraphNodeId::Task(TaskId(id))),
        _ => None,
    }
}

fn kind_of(node: GraphNodeId) -> &'static str {
    match node {
        GraphNodeId::Memory(_) => "memory",
        GraphNodeId::Subject(_) => "subject",
        GraphNodeId::Project(_) => "project",
        GraphNodeId::Task(_) => "task",
    }
}

fn id_of(node: GraphNodeId) -> Uuid {
    match node {
        GraphNodeId::Memory(id) => id.0,
        GraphNodeId::Subject(id) => id.0,
        GraphNodeId::Project(id) => id.0,
        GraphNodeId::Task(id) => id.0,
    }
}

const LAYER_SQL: &str = r#"
WITH frontier AS (
    SELECT kind, id
    FROM unnest($1::text[], $2::uuid[]) AS f(kind, id)
)
SELECT f.kind AS from_kind, f.id AS from_id, n.kind AS to_kind, n.id AS to_id
FROM frontier f
CROSS JOIN LATERAL (
    SELECT kind, id
    FROM (
        SELECT 'subject'::text AS kind, ms.subject_id AS id
        FROM private.memory_subjects ms
        WHERE f.kind = 'memory'
          AND ms.tenant_id = $3
          AND ms.memory_id = f.id
          AND ms.relation = 'ABOUT'
        UNION ALL
        SELECT 'memory', ms.memory_id
        FROM private.memory_subjects ms
        WHERE f.kind = 'subject'
          AND ms.tenant_id = $3
          AND ms.subject_id = f.id
          AND ms.relation = 'ABOUT'
        UNION ALL
        SELECT 'memory', m.memory_id
        FROM private.memory_records m
        WHERE f.kind = 'project'
          AND m.tenant_id = $3
          AND private.memory_in_project($3, m.memory_id, f.id)
        UNION ALL
        SELECT 'subject', CASE WHEN r.src_id = f.id THEN r.dst_id ELSE r.src_id END
        FROM private.subject_relations r
        WHERE f.kind = 'subject'
          AND r.tenant_id = $3
          AND (r.src_id = f.id OR r.dst_id = f.id)
          AND r.known_during @> $4
          AND r.valid @> $5
          AND ($6::uuid IS NULL OR r.context_id = $6)
          AND (
            SELECT count(*)
            FROM private.subject_relation_evidence e
            JOIN private.evidence_objects o
              ON o.tenant_id = e.tenant_id AND o.evidence_id = e.evidence_id
            WHERE e.tenant_id = r.tenant_id
              AND e.relation_id = r.relation_id
              AND e.revision = r.revision
              AND o.visibility_class IS NOT NULL
              AND o.payload_sha256 IS NOT NULL
              AND o.data_class IS NOT NULL
              AND o.data_class <> 'SECRET_MATERIAL'
              AND COALESCE(private.visibility_allowed(
                    o.visibility_class, true,
                    o.visibility_user_id = $7,
                    o.visibility_workspace_id = ANY($8::uuid[])), false)
          ) = r.dependency_count
        UNION ALL
        SELECT 'project', r.src_id
        FROM private.project_subject_relations r
        WHERE f.kind = 'subject'
          AND r.tenant_id = $3
          AND r.dst_id = f.id
          AND r.known_during @> $4
          AND r.valid @> $5
          AND ($6::uuid IS NULL OR r.context_id = $6)
          AND (
            SELECT count(*)
            FROM private.project_subject_relation_evidence e
            JOIN private.evidence_objects o
              ON o.tenant_id = e.tenant_id AND o.evidence_id = e.evidence_id
            WHERE e.tenant_id = r.tenant_id
              AND e.relation_id = r.relation_id
              AND e.revision = r.revision
              AND o.visibility_class IS NOT NULL
              AND o.payload_sha256 IS NOT NULL
              AND o.data_class IS NOT NULL
              AND o.data_class <> 'SECRET_MATERIAL'
              AND COALESCE(private.visibility_allowed(
                    o.visibility_class, true,
                    o.visibility_user_id = $7,
                    o.visibility_workspace_id = ANY($8::uuid[])), false)
          ) = r.dependency_count
        UNION ALL
        SELECT 'subject', r.dst_id
        FROM private.project_subject_relations r
        WHERE f.kind = 'project'
          AND r.tenant_id = $3
          AND r.src_id = f.id
          AND r.known_during @> $4
          AND r.valid @> $5
          AND ($6::uuid IS NULL OR r.context_id = $6)
          AND (
            SELECT count(*)
            FROM private.project_subject_relation_evidence e
            JOIN private.evidence_objects o
              ON o.tenant_id = e.tenant_id AND o.evidence_id = e.evidence_id
            WHERE e.tenant_id = r.tenant_id
              AND e.relation_id = r.relation_id
              AND e.revision = r.revision
              AND o.visibility_class IS NOT NULL
              AND o.payload_sha256 IS NOT NULL
              AND o.data_class IS NOT NULL
              AND o.data_class <> 'SECRET_MATERIAL'
              AND COALESCE(private.visibility_allowed(
                    o.visibility_class, true,
                    o.visibility_user_id = $7,
                    o.visibility_workspace_id = ANY($8::uuid[])), false)
          ) = r.dependency_count
        UNION ALL
        SELECT 'task', r.dst_id
        FROM private.project_task_relations r
        WHERE f.kind = 'project'
          AND r.tenant_id = $3
          AND r.src_id = f.id
          AND r.known_during @> $4
          AND r.valid @> $5
          AND ($6::uuid IS NULL OR r.context_id = $6)
          AND (
            SELECT count(*)
            FROM private.project_task_relation_evidence e
            JOIN private.evidence_objects o
              ON o.tenant_id = e.tenant_id AND o.evidence_id = e.evidence_id
            WHERE e.tenant_id = r.tenant_id
              AND e.relation_id = r.relation_id
              AND e.revision = r.revision
              AND o.visibility_class IS NOT NULL
              AND o.payload_sha256 IS NOT NULL
              AND o.data_class IS NOT NULL
              AND o.data_class <> 'SECRET_MATERIAL'
              AND COALESCE(private.visibility_allowed(
                    o.visibility_class, true,
                    o.visibility_user_id = $7,
                    o.visibility_workspace_id = ANY($8::uuid[])), false)
          ) = r.dependency_count
        UNION ALL
        SELECT 'project', r.src_id
        FROM private.project_task_relations r
        WHERE f.kind = 'task'
          AND r.tenant_id = $3
          AND r.dst_id = f.id
          AND r.known_during @> $4
          AND r.valid @> $5
          AND ($6::uuid IS NULL OR r.context_id = $6)
          AND (
            SELECT count(*)
            FROM private.project_task_relation_evidence e
            JOIN private.evidence_objects o
              ON o.tenant_id = e.tenant_id AND o.evidence_id = e.evidence_id
            WHERE e.tenant_id = r.tenant_id
              AND e.relation_id = r.relation_id
              AND e.revision = r.revision
              AND o.visibility_class IS NOT NULL
              AND o.payload_sha256 IS NOT NULL
              AND o.data_class IS NOT NULL
              AND o.data_class <> 'SECRET_MATERIAL'
              AND COALESCE(private.visibility_allowed(
                    o.visibility_class, true,
                    o.visibility_user_id = $7,
                    o.visibility_workspace_id = ANY($8::uuid[])), false)
          ) = r.dependency_count
    ) edges
    ORDER BY kind, id
    LIMIT $9
) n
"#;

async fn layer_neighbors(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    layer: &[Walk],
    budget: &GraphExpansionBudget,
) -> Result<HashMap<NodeKey, Vec<GraphNodeId>>, ExpandFail> {
    let mut kinds = Vec::with_capacity(layer.len());
    let mut ids = Vec::with_capacity(layer.len());
    for walk in layer {
        kinds.push(kind_of(walk.node).to_string());
        ids.push(id_of(walk.node));
    }
    let limit = i64::from(budget.max_neighbors_per_expansion) + 1;
    let rows = sqlx::query(LAYER_SQL)
        .bind(&kinds)
        .bind(&ids)
        .bind(req.authorization.tenant_id().0)
        .bind(req.known_at)
        .bind(req.valid_at)
        .bind(req.context_id)
        .bind(req.authorization.user_id().map(|id| id.0))
        .bind(
            req.authorization
                .allowed_workspace_ids()
                .iter()
                .map(|id| id.0)
                .collect::<Vec<_>>(),
        )
        .bind(limit)
        .fetch_all(&mut **txn)
        .await
        .map_err(|error| {
            if is_statement_timeout(&error) {
                ExpandFail::TimedOut(0)
            } else {
                ExpandFail::Code(db_error(error))
            }
        })?;

    let mut out: HashMap<NodeKey, Vec<GraphNodeId>> = HashMap::new();
    let mut memory_candidates = Vec::new();
    for row in rows {
        let from_kind: String = row.try_get("from_kind").map_err(|_| ErrorCode::Internal)?;
        let from_id: Uuid = row.try_get("from_id").map_err(|_| ErrorCode::Internal)?;
        let to_kind: String = row.try_get("to_kind").map_err(|_| ErrorCode::Internal)?;
        let to_id: Uuid = row.try_get("to_id").map_err(|_| ErrorCode::Internal)?;
        let Some(from) = parse_node(&from_kind, from_id) else {
            continue;
        };
        let Some(to) = parse_node(&to_kind, to_id) else {
            continue;
        };
        if let GraphNodeId::Memory(memory) = to {
            memory_candidates.push(memory.0);
        }
        out.entry(node_key(from)).or_default().push(to);
    }

    for walk in layer {
        if let GraphNodeId::Memory(memory) = walk.node {
            let attribution =
                read_memory_attribution(txn, req.authorization.tenant_id().0, memory.0)
                    .await
                    .map_err(|error| {
                        if is_statement_timeout(&error) {
                            ExpandFail::TimedOut(0)
                        } else {
                            ExpandFail::Code(db_error(error))
                        }
                    })?;
            if let MemoryAttribution::Resolved(links) = attribution {
                append_projects(out.entry(node_key(walk.node)).or_default(), &links);
            }
        }
    }

    let visible = final_memory_ids_in_txn(txn, &req.authorization, &memory_candidates)
        .await
        .map_err(ExpandFail::Code)?;
    let visible: HashSet<Uuid> = visible.into_iter().collect();
    for neighbors in out.values_mut() {
        neighbors.retain(|node| match node {
            GraphNodeId::Memory(id) => visible.contains(&id.0),
            _ => true,
        });
        neighbors.sort_by_key(|node| (kind_of(*node), id_of(*node)));
        neighbors.dedup();
    }
    Ok(out)
}

async fn node_has_unseen_neighbor(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    node: GraphNodeId,
    path: &[GraphNodeId],
    budget: &GraphExpansionBudget,
) -> Result<bool, ExpandFail> {
    let walk = Walk {
        node,
        path: path.to_vec(),
        depth: budget.max_depth,
    };
    let neighbors = layer_neighbors(txn, req, &[walk], budget).await?;
    Ok(neighbors
        .get(&node_key(node))
        .into_iter()
        .flatten()
        .any(|next| *next != node && !path.contains(next)))
}

async fn recheck_and_build(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    items: HashMap<Uuid, Vec<GraphPath>>,
    mut truncation: GraphTruncationReason,
    layers_scanned: u32,
    seed_capped: bool,
) -> Result<GraphLeg, ExpandFail> {
    let mut memory_ids = Vec::new();
    let mut subject_ids = Vec::new();
    let mut project_ids = Vec::new();
    let mut task_ids = Vec::new();
    for (memory_id, paths) in &items {
        memory_ids.push(*memory_id);
        for path in paths {
            for node in path.nodes() {
                match node {
                    GraphNodeId::Memory(id) => memory_ids.push(id.0),
                    GraphNodeId::Subject(id) => subject_ids.push(id.0),
                    GraphNodeId::Project(id) => project_ids.push(id.0),
                    GraphNodeId::Task(id) => task_ids.push(id.0),
                }
            }
        }
    }
    memory_ids.sort();
    memory_ids.dedup();
    let visible_memories = final_memory_ids_in_txn(txn, &req.authorization, &memory_ids)
        .await
        .map_err(ExpandFail::Code)?;
    let visible_memories: HashSet<Uuid> = visible_memories.into_iter().collect();
    let visible_subjects = visible_ids(
        txn,
        "SELECT subject_id FROM private.subjects WHERE tenant_id = $1 AND subject_id = ANY($2)",
        req.authorization.tenant_id().0,
        &subject_ids,
    )
    .await?;
    let visible_projects = visible_projects(txn, req, &project_ids).await?;
    let visible_tasks = visible_ids(
        txn,
        "SELECT DISTINCT dst_id FROM private.project_task_relations WHERE tenant_id = $1 AND dst_id = ANY($2)",
        req.authorization.tenant_id().0,
        &task_ids,
    )
    .await?;

    let mut built = Vec::new();
    let mut ordered: Vec<Uuid> = items.keys().copied().collect();
    ordered.sort();
    for memory_id in ordered {
        if !visible_memories.contains(&memory_id) {
            continue;
        }
        let mut kept = Vec::new();
        for path in items.get(&memory_id).into_iter().flatten() {
            let nodes_ok = path.nodes().into_iter().all(|node| match node {
                GraphNodeId::Memory(id) => visible_memories.contains(&id.0),
                GraphNodeId::Subject(id) => visible_subjects.contains(&id.0),
                GraphNodeId::Project(id) => visible_projects.contains(&id.0),
                GraphNodeId::Task(id) => visible_tasks.contains(&id.0),
            });
            if nodes_ok {
                kept.push(path.clone());
            }
        }
        if kept.is_empty() {
            continue;
        }
        built.push(GraphItem::new(MemoryId(memory_id), kept).map_err(ExpandFail::Code)?);
    }
    if built.len() as u32 > req.budget.max_output_nodes {
        built.truncate(req.budget.max_output_nodes as usize);
        truncation = GraphTruncationReason::OutputNodeCap;
    }
    if truncation == GraphTruncationReason::None && seed_capped {
        truncation = GraphTruncationReason::SeedCap;
    }
    let status = if truncation != GraphTruncationReason::None {
        GraphLegStatus::Truncated
    } else if built.is_empty() {
        GraphLegStatus::Empty
    } else {
        GraphLegStatus::Completed
    };
    GraphLeg::try_new(status, built, truncation, layers_scanned).map_err(ExpandFail::Code)
}

async fn visible_ids(
    txn: &mut Txn<'_>,
    sql: &str,
    tenant: Uuid,
    ids: &[Uuid],
) -> Result<HashSet<Uuid>, ExpandFail> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = sqlx::query_scalar::<_, Uuid>(sql)
        .bind(tenant)
        .bind(ids)
        .fetch_all(&mut **txn)
        .await
        .map_err(|error| {
            if is_statement_timeout(&error) {
                ExpandFail::TimedOut(0)
            } else {
                ExpandFail::Code(db_error(error))
            }
        })?;
    Ok(rows.into_iter().collect())
}

async fn visible_projects(
    txn: &mut Txn<'_>,
    req: &GraphExpansionRequest,
    ids: &[Uuid],
) -> Result<HashSet<Uuid>, ExpandFail> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = sqlx::query_scalar::<_, Uuid>(
        "SELECT DISTINCT src_id FROM private.project_subject_relations \
         WHERE tenant_id = $1 AND src_id = ANY($2) \
         UNION \
         SELECT DISTINCT src_id FROM private.project_task_relations \
         WHERE tenant_id = $1 AND src_id = ANY($2)",
    )
    .bind(req.authorization.tenant_id().0)
    .bind(ids)
    .fetch_all(&mut **txn)
    .await
    .map_err(|error| {
        if is_statement_timeout(&error) {
            ExpandFail::TimedOut(0)
        } else {
            ExpandFail::Code(db_error(error))
        }
    })?;
    let mut visible: HashSet<Uuid> = rows.into_iter().collect();
    for project in ids {
        if visible.contains(project) {
            continue;
        }
        for seed in &req.seed_memory_ids {
            let linked: bool = sqlx::query_scalar("SELECT private.memory_in_project($1, $2, $3)")
                .bind(req.authorization.tenant_id().0)
                .bind(seed)
                .bind(project)
                .fetch_one(&mut **txn)
                .await
                .map_err(|error| {
                    if is_statement_timeout(&error) {
                        ExpandFail::TimedOut(0)
                    } else {
                        ExpandFail::Code(db_error(error))
                    }
                })?;
            if linked {
                visible.insert(*project);
                break;
            }
        }
    }
    Ok(visible)
}

#[cfg(test)]
mod tests {
    use super::should_sample_shadow;

    fn sampled(rate: f64) -> usize {
        (0..1000_u64)
            .filter(|key| should_sample_shadow(rate, *key))
            .count()
    }

    #[test]
    fn shadow_sample_rate_is_deterministic_and_proportional() {
        assert_eq!(sampled(0.0), 0);
        assert_eq!(sampled(1.0), 1000);
        let quarter = sampled(0.25);
        assert!(
            (100..=400).contains(&quarter),
            "rate 0.25 sampled {quarter} of 1000 keys"
        );
        assert!(!should_sample_shadow(f64::NAN, 7));
        assert_eq!(
            should_sample_shadow(0.25, 42),
            should_sample_shadow(0.25, 42)
        );
    }
}
