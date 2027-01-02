//! `adapters::graph_snapshot_repo` — ADR-0147 authorized snapshot export, persist, invalidate, serve-time M08 recheck, PostgreSQL pressure yield, and C-M28-6 rollup snapshot pin.
//! Depends-on: crates=[async-trait, hex, humaux-application, humaux-domain, sha2, sqlx]; services=[PostgreSQL(any) r=[private.graph_communities, private.graph_community_members, private.graph_snapshots, private.memory_records, private.memory_subjects, private.subjects, projection.stream_checkpoints] w=[private.graph_communities, private.graph_community_members, private.graph_snapshots] x=[private.graph_snapshot_live_memory_subjects]]; env=[]; modules=[adapters::graph_analysis, adapters::postgres, adapters::read_materialize, application::graph_snapshot_job, domain::error, domain::lifecycle_types]
//! Called-by: [tests]
//! Invariants: [export reads only M08-admitted live memories and live ABOUT subjects; READY requires completeness other than INCOMPLETE; serve-time rechecks every member regardless of nullable acl_epoch; a hidden member leaks no name or released field and suppresses the community summary; pressure yield writes no snapshot and claims no completeness; a rollup pin accepts only a READY snapshot whose completeness is not INCOMPLETE and whose watermark matches the current M09 frontier]
//! Spec: ADR-0147

use humaux_application::graph_snapshot_job::{
    GraphJobBudget, GraphJobOutcome, GraphJobPressure, GraphJobRollupPin, GraphSnapshotJobPort,
};
use humaux_domain::{
    GraphCommunityMemberKind, GraphSnapshotCompleteness, GraphSnapshotScopeKind, GraphSnapshotState,
};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::types::Uuid;

use crate::graph_analysis::{
    AnalysisCompleteness, GraphAnalysisBudget, GraphEdge, GraphNode, analyze_authorized_graph,
    check_capacity,
};
use crate::postgres::ConsolidationDbPool;
use crate::read_materialize::{
    GraphSnapshotAuthorization, Lifecycle, final_memory_ids_about_in_txn,
    graph_snapshot_authorization,
};

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

const ALGORITHM: &str = "petgraph_wcc_v1";
const ALGORITHM_VERSION: &str = "1";
const GRAPH_SLOT_LOCK: i64 = 814_728_011;
const DEFAULT_MAX_ACTIVE_BACKENDS: i64 = 16;
const ROLLUP_PIN_DOMAIN: &[u8] = b"humaux.adr0147.cm28-6.rollup-pin.v1";

/// Why a snapshot job stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphSnapshotJobOutcome {
    /// Another session holds the single graph-analysis advisory lock.
    SkippedBusy,
    /// Pre-load budget refused the input; the snapshot is not READY.
    CapacityRefused {
        /// Snapshot written as INCOMPLETE/STALE.
        snapshot_id: Uuid,
    },
    /// Snapshot reached READY.
    Ready {
        /// New snapshot id.
        snapshot_id: Uuid,
        /// Deterministic manifest digest.
        manifest_sha256: String,
    },
    /// PostgreSQL active-backend pressure reached the configured bound.
    /// The job wrote no snapshot and claims no completeness.
    YieldedBackpressure {
        /// Active backends observed on the current database.
        active_backends: i64,
        /// Configured active-backend bound.
        limit: i64,
    },
}

/// Caller-configured PostgreSQL active-backend pressure bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphSnapshotPressureBudget {
    /// Maximum active backends allowed before the job yields.
    pub max_active_backends: i64,
}

impl Default for GraphSnapshotPressureBudget {
    fn default() -> Self {
        Self {
            max_active_backends: DEFAULT_MAX_ACTIVE_BACKENDS,
        }
    }
}

/// C-M28-6 pin that binds an authorized READY graph snapshot into an M15 rollup manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphSnapshotRollupPin {
    /// Tenant that owns the snapshot.
    pub tenant_id: Uuid,
    /// READY snapshot id.
    pub snapshot_id: Uuid,
    /// USER or WORKSPACE scope kind.
    pub scope_kind: GraphSnapshotScopeKind,
    /// Scope id matching the snapshot row.
    pub scope_id: Uuid,
    /// Snapshot input watermark at pin time.
    pub input_watermark: i64,
    /// Snapshot manifest digest.
    pub manifest_sha256: String,
}

/// One served community after the M08 recheck.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedCommunity {
    /// Community ordinal.
    pub community_ordinal: i32,
    /// Released summary digest; `None` when the community is suppressed.
    pub summary_digest: Option<String>,
    /// Released members. Hidden members are omitted.
    pub members: Vec<ServedMember>,
    /// True when any member failed the current M08/liveness recheck.
    pub suppressed: bool,
}

/// One served member. Hidden members never appear here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedMember {
    /// Member kind.
    pub member_kind: GraphCommunityMemberKind,
    /// Member id.
    pub member_id: Uuid,
    /// Released display field; memories have no name here.
    pub released_name: Option<String>,
}

/// Serve-time snapshot view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedSnapshot {
    /// Snapshot id.
    pub snapshot_id: Uuid,
    /// Snapshot state.
    pub state: GraphSnapshotState,
    /// Communities after the serve-time recheck.
    pub communities: Vec<ServedCommunity>,
}

fn db_error(error: sqlx::Error) -> humaux_domain::error::ErrorCode {
    match error {
        sqlx::Error::RowNotFound => humaux_domain::error::ErrorCode::NotFound,
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("42501") => humaux_domain::error::ErrorCode::Forbidden,
            Some("23503") => humaux_domain::error::ErrorCode::TenantBoundary,
            Some("23505" | "40001" | "40P01" | "55P03" | "23514") => {
                humaux_domain::error::ErrorCode::Conflict
            }
            Some("22023" | "22P02" | "22003") => humaux_domain::error::ErrorCode::InvalidInput,
            _ => humaux_domain::error::ErrorCode::Internal,
        },
        _ => humaux_domain::error::ErrorCode::DependencyUnavailable,
    }
}

async fn set_tenant_local(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
) -> Result<(), humaux_domain::error::ErrorCode> {
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    Ok(())
}

fn snapshot_authorization(
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
) -> Result<GraphSnapshotAuthorization, humaux_domain::error::ErrorCode> {
    match scope_kind {
        GraphSnapshotScopeKind::User => {
            graph_snapshot_authorization(tenant_id, Some(scope_id), None)
        }
        GraphSnapshotScopeKind::Workspace => {
            graph_snapshot_authorization(tenant_id, None, Some(scope_id))
        }
    }
}

async fn current_watermark(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
) -> Result<i64, humaux_domain::error::ErrorCode> {
    let value: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(issued_highwater) FROM projection.stream_checkpoints WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(value.unwrap_or(0))
}

async fn candidate_memory_ids(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
) -> Result<Vec<Uuid>, humaux_domain::error::ErrorCode> {
    let rows = match scope_kind {
        GraphSnapshotScopeKind::User => {
            sqlx::query(
                "SELECT memory_id FROM private.memory_records \
                 WHERE tenant_id = $1 AND (visibility_class = 'TENANT_SHARED' \
                   OR (visibility_class = 'USER_PRIVATE' AND visibility_user_id = $2))",
            )
            .bind(tenant_id)
            .bind(scope_id)
            .fetch_all(&mut **txn)
            .await
        }
        GraphSnapshotScopeKind::Workspace => {
            sqlx::query(
                "SELECT memory_id FROM private.memory_records \
                 WHERE tenant_id = $1 AND (visibility_class = 'TENANT_SHARED' \
                   OR (visibility_class = 'WORKSPACE_SHARED' AND visibility_workspace_id = $2))",
            )
            .bind(tenant_id)
            .bind(scope_id)
            .fetch_all(&mut **txn)
            .await
        }
    }
    .map_err(db_error)?;
    rows.into_iter()
        .map(|row| {
            row.try_get("memory_id")
                .map_err(|_| humaux_domain::error::ErrorCode::Internal)
        })
        .collect()
}

/// Export authorized live graph inputs. Hidden and tombstoned memories never enter the result.
pub async fn export_authorized_inputs(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
) -> Result<(Vec<GraphNode>, Vec<GraphEdge>, i64), humaux_domain::error::ErrorCode> {
    set_tenant_local(txn, tenant_id).await?;
    let authorization = snapshot_authorization(tenant_id, scope_kind, scope_id)?;
    let candidates = candidate_memory_ids(txn, tenant_id, scope_kind, scope_id).await?;
    let admitted = final_memory_ids_about_in_txn(
        txn,
        &authorization,
        &candidates,
        Lifecycle::CURRENT,
        &[],
        None,
    )
    .await?;
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for memory_id in &admitted {
        nodes.push(GraphNode {
            kind: "MEMORY",
            id: *memory_id,
        });
    }
    if !admitted.is_empty() {
        let links = sqlx::query(
            "SELECT memory_id, subject_id \
             FROM private.graph_snapshot_live_memory_subjects($1, $2)",
        )
        .bind(tenant_id)
        .bind(&admitted)
        .fetch_all(&mut **txn)
        .await
        .map_err(db_error)?;
        for row in links {
            let memory_id: Uuid = row
                .try_get("memory_id")
                .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
            let subject_id: Uuid = row
                .try_get("subject_id")
                .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
            nodes.push(GraphNode {
                kind: "SUBJECT",
                id: subject_id,
            });
            edges.push(GraphEdge {
                src: GraphNode {
                    kind: "MEMORY",
                    id: memory_id,
                },
                dst: GraphNode {
                    kind: "SUBJECT",
                    id: subject_id,
                },
            });
        }
    }
    let watermark = current_watermark(txn, tenant_id).await?;
    Ok((nodes, edges, watermark))
}

fn placeholder_digest() -> String {
    hex::encode(Sha256::digest(b"building"))
}

struct BuildingInsert<'a> {
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    watermark: i64,
    fixed_seed: i64,
    completeness: GraphSnapshotCompleteness,
    manifest_sha256: &'a str,
    node_count: i32,
    edge_count: i32,
}

async fn insert_building(
    txn: &mut Txn<'_>,
    row: BuildingInsert<'_>,
) -> Result<Uuid, humaux_domain::error::ErrorCode> {
    sqlx::query_scalar(
        "INSERT INTO private.graph_snapshots(\
            tenant_id,scope_kind,scope_id,input_watermark,valid_at,known_at,\
            algorithm,algorithm_version,fixed_seed,node_count,edge_count,completeness,state,manifest_sha256\
         ) VALUES ($1,$2,$3,$4,now(),now(),$5,$6,$7,$8,$9,$10,'BUILDING',$11) \
         RETURNING snapshot_id",
    )
    .bind(row.tenant_id)
    .bind(row.scope_kind.as_str())
    .bind(row.scope_id)
    .bind(row.watermark)
    .bind(ALGORITHM)
    .bind(ALGORITHM_VERSION)
    .bind(row.fixed_seed)
    .bind(row.node_count)
    .bind(row.edge_count)
    .bind(row.completeness.as_str())
    .bind(row.manifest_sha256)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)
}

async fn persist_communities(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    snapshot_id: Uuid,
    analysis: &crate::graph_analysis::GraphAnalysis,
) -> Result<(), humaux_domain::error::ErrorCode> {
    for community in &analysis.communities {
        let community_id: Uuid = sqlx::query_scalar(
            "INSERT INTO private.graph_communities(\
                tenant_id,snapshot_id,community_ordinal,member_count,summary_digest\
             ) VALUES ($1,$2,$3,$4,$5) RETURNING community_id",
        )
        .bind(tenant_id)
        .bind(snapshot_id)
        .bind(community.ordinal)
        .bind(community.members.len() as i32)
        .bind(&community.summary_digest)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)?;
        for member in &community.members {
            sqlx::query(
                "INSERT INTO private.graph_community_members(\
                    tenant_id,snapshot_id,community_id,member_kind,member_id\
                 ) VALUES ($1,$2,$3,$4,$5)",
            )
            .bind(tenant_id)
            .bind(snapshot_id)
            .bind(community_id)
            .bind(member.kind)
            .bind(member.id)
            .execute(&mut **txn)
            .await
            .map_err(db_error)?;
        }
    }
    Ok(())
}

async fn mark_ready(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    snapshot_id: Uuid,
    analysis: &crate::graph_analysis::GraphAnalysis,
) -> Result<(), humaux_domain::error::ErrorCode> {
    sqlx::query(
        "UPDATE private.graph_snapshots \
         SET state = 'READY', ready_at = now(), node_count = $3, edge_count = $4, \
             community_count = $5, completeness = $6 \
         WHERE tenant_id = $1 AND snapshot_id = $2",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .bind(analysis.nodes.len() as i32)
    .bind(analysis.edges.len() as i32)
    .bind(analysis.communities.len() as i32)
    .bind(GraphSnapshotCompleteness::Complete.as_str())
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(())
}

async fn mark_stale(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    snapshot_id: Uuid,
    reason: &str,
) -> Result<(), humaux_domain::error::ErrorCode> {
    sqlx::query(
        "UPDATE private.graph_snapshots \
         SET state = 'STALE', invalidated_reason = $3 \
         WHERE tenant_id = $1 AND snapshot_id = $2 AND state = 'BUILDING'",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .bind(reason)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// Try the single graph-analysis advisory lock slot.
pub async fn try_graph_snapshot_slot(
    txn: &mut Txn<'_>,
) -> Result<bool, humaux_domain::error::ErrorCode> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(GRAPH_SLOT_LOCK)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)
}

/// Count active backends on the current database.
pub async fn count_active_backends(
    txn: &mut Txn<'_>,
) -> Result<i64, humaux_domain::error::ErrorCode> {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() \
           AND (state = 'active' OR (state IS NULL AND pid = pg_backend_pid()))",
    )
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)
}

fn validate_pressure_budget(
    budget: GraphSnapshotPressureBudget,
) -> Result<(), humaux_domain::error::ErrorCode> {
    if budget.max_active_backends <= 0 {
        return Err(humaux_domain::error::ErrorCode::InvalidInput);
    }
    Ok(())
}

/// Single-concurrency runner: yield when the graph-analysis advisory lock is held.
pub async fn run_bounded_graph_snapshot_job(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphAnalysisBudget,
    fixed_seed: i64,
) -> Result<GraphSnapshotJobOutcome, humaux_domain::error::ErrorCode> {
    if !try_graph_snapshot_slot(txn).await? {
        return Ok(GraphSnapshotJobOutcome::SkippedBusy);
    }
    build_graph_snapshot(txn, tenant_id, scope_kind, scope_id, budget, fixed_seed).await
}

/// Single-concurrency runner that yields before export when PostgreSQL active-backend
/// pressure reaches the configured bound.
pub async fn run_bounded_graph_snapshot_job_with_pressure(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphAnalysisBudget,
    pressure: GraphSnapshotPressureBudget,
    fixed_seed: i64,
) -> Result<GraphSnapshotJobOutcome, humaux_domain::error::ErrorCode> {
    validate_pressure_budget(pressure)?;
    if !try_graph_snapshot_slot(txn).await? {
        return Ok(GraphSnapshotJobOutcome::SkippedBusy);
    }
    let active_backends = count_active_backends(txn).await?;
    if active_backends >= pressure.max_active_backends {
        return Ok(GraphSnapshotJobOutcome::YieldedBackpressure {
            active_backends,
            limit: pressure.max_active_backends,
        });
    }
    build_graph_snapshot(txn, tenant_id, scope_kind, scope_id, budget, fixed_seed).await
}

/// Domain-separated SHA-256 over the base rollup manifest hash and a validated snapshot pin.
pub fn rollup_manifest_hash_with_snapshot_pin(
    base_manifest_hash: &[u8; 32],
    pin: &GraphSnapshotRollupPin,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ROLLUP_PIN_DOMAIN);
    hasher.update(base_manifest_hash);
    hasher.update(pin.tenant_id.as_bytes());
    hasher.update(pin.snapshot_id.as_bytes());
    hasher.update(pin.scope_kind.as_str().as_bytes());
    hasher.update(pin.scope_id.as_bytes());
    hasher.update(pin.input_watermark.to_be_bytes());
    hasher.update(pin.manifest_sha256.as_bytes());
    hasher.finalize().into()
}

/// Fail closed unless `(tenant_id, snapshot_id)` is READY, not INCOMPLETE, scope-matched,
/// and pinned to the current watermark.
pub async fn validate_rollup_snapshot_pin_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<GraphSnapshotRollupPin, humaux_domain::error::ErrorCode> {
    set_tenant_local(txn, tenant_id).await?;
    let row = sqlx::query(
        "SELECT scope_kind, scope_id, input_watermark, completeness, state, manifest_sha256 \
         FROM private.graph_snapshots \
         WHERE tenant_id = $1 AND snapshot_id = $2",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(humaux_domain::error::ErrorCode::NotFound);
    };
    let stored_scope_kind: String = row
        .try_get("scope_kind")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let stored_scope_id: Uuid = row
        .try_get("scope_id")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let input_watermark: i64 = row
        .try_get("input_watermark")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let completeness: String = row
        .try_get("completeness")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let state: String = row
        .try_get("state")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let manifest_sha256: String = row
        .try_get("manifest_sha256")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    if stored_scope_kind != scope_kind.as_str() || stored_scope_id != scope_id {
        return Err(humaux_domain::error::ErrorCode::Conflict);
    }
    if state != GraphSnapshotState::Ready.as_str() {
        return Err(humaux_domain::error::ErrorCode::Conflict);
    }
    if completeness == GraphSnapshotCompleteness::Incomplete.as_str() {
        return Err(humaux_domain::error::ErrorCode::Conflict);
    }
    let watermark = current_watermark(txn, tenant_id).await?;
    if input_watermark != watermark {
        return Err(humaux_domain::error::ErrorCode::Conflict);
    }
    Ok(GraphSnapshotRollupPin {
        tenant_id,
        snapshot_id,
        scope_kind,
        scope_id,
        input_watermark,
        manifest_sha256,
    })
}

async fn begin_consolidation_txn(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
) -> Result<Txn<'_>, humaux_domain::error::ErrorCode> {
    // dep: PostgreSQL(any) — begin the cloud-host snapshot transaction.
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    set_tenant_local(&mut txn, tenant_id).await?;
    Ok(txn)
}

/// Default analysis bounds as `(max_bytes, max_nodes, max_edges, max_path_depth)`.
pub fn default_graph_job_budget_fields() -> (u64, usize, usize, usize) {
    let budget = GraphAnalysisBudget::default();
    (
        budget.max_bytes,
        budget.max_nodes,
        budget.max_edges,
        budget.max_path_depth,
    )
}

/// Default PostgreSQL active-backend pressure bound.
pub fn default_graph_pressure_limit() -> i64 {
    GraphSnapshotPressureBudget::default().max_active_backends
}

/// Cloud-host snapshot job on [`ConsolidationDbPool`]: pressure yield, then bounded analysis.
/// Returns `(kind, snapshot_id, manifest_sha256, active_backends, limit)` so the worker
/// composition root never names adapter DTOs. `kind` is 0 busy, 1 capacity, 2 ready, 3 yield.
pub async fn run_graph_snapshot_job_on_pool(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    scope: (GraphSnapshotScopeKind, Uuid),
    budget: (u64, usize, usize, usize),
    max_active_backends: i64,
    fixed_seed: i64,
) -> Result<(u8, Option<Uuid>, Option<String>, i64, i64), humaux_domain::error::ErrorCode> {
    let (scope_kind, scope_id) = scope;
    let (max_bytes, max_nodes, max_edges, max_path_depth) = budget;
    let mut txn = begin_consolidation_txn(pool, tenant_id).await?;
    let outcome = run_bounded_graph_snapshot_job_with_pressure(
        &mut txn,
        tenant_id,
        scope_kind,
        scope_id,
        GraphAnalysisBudget {
            max_bytes,
            max_nodes,
            max_edges,
            max_path_depth,
        },
        GraphSnapshotPressureBudget {
            max_active_backends,
        },
        fixed_seed,
    )
    .await;
    match outcome {
        Ok(value) => {
            txn.commit().await.map_err(db_error)?;
            Ok(match value {
                GraphSnapshotJobOutcome::SkippedBusy => (0, None, None, 0, 0),
                GraphSnapshotJobOutcome::CapacityRefused { snapshot_id } => {
                    (1, Some(snapshot_id), None, 0, 0)
                }
                GraphSnapshotJobOutcome::Ready {
                    snapshot_id,
                    manifest_sha256,
                } => (2, Some(snapshot_id), Some(manifest_sha256), 0, 0),
                GraphSnapshotJobOutcome::YieldedBackpressure {
                    active_backends,
                    limit,
                } => (3, None, None, active_backends, limit),
            })
        }
        Err(code) => {
            let _ = txn.rollback().await;
            Err(code)
        }
    }
}

#[async_trait::async_trait]
impl GraphSnapshotJobPort for ConsolidationDbPool {
    async fn run_job(
        &self,
        tenant_id: Uuid,
        scope_kind: GraphSnapshotScopeKind,
        scope_id: Uuid,
        budget: GraphJobBudget,
        pressure: GraphJobPressure,
        fixed_seed: i64,
    ) -> Result<GraphJobOutcome, humaux_domain::error::ErrorCode> {
        let (kind, snapshot_id, manifest_sha256, active_backends, limit) =
            run_graph_snapshot_job_on_pool(
                self,
                tenant_id,
                (scope_kind, scope_id),
                (
                    budget.max_bytes,
                    budget.max_nodes,
                    budget.max_edges,
                    budget.max_path_depth,
                ),
                pressure.max_active_backends,
                fixed_seed,
            )
            .await?;
        match kind {
            0 => Ok(GraphJobOutcome::SkippedBusy),
            1 => Ok(GraphJobOutcome::CapacityRefused {
                snapshot_id: snapshot_id.ok_or(humaux_domain::error::ErrorCode::Internal)?,
            }),
            2 => Ok(GraphJobOutcome::Ready {
                snapshot_id: snapshot_id.ok_or(humaux_domain::error::ErrorCode::Internal)?,
                manifest_sha256: manifest_sha256
                    .ok_or(humaux_domain::error::ErrorCode::Internal)?,
            }),
            3 => Ok(GraphJobOutcome::YieldedBackpressure {
                active_backends,
                limit,
            }),
            _ => Err(humaux_domain::error::ErrorCode::Internal),
        }
    }

    async fn pin_for_rollup(
        &self,
        tenant_id: Uuid,
        scope_kind: GraphSnapshotScopeKind,
        scope_id: Uuid,
        snapshot_id: Uuid,
    ) -> Result<GraphJobRollupPin, humaux_domain::error::ErrorCode> {
        let (tenant_id, snapshot_id, scope_kind, scope_id, input_watermark, manifest_sha256) =
            pin_snapshot_for_rollup_on_pool(self, tenant_id, scope_kind, scope_id, snapshot_id)
                .await?;
        Ok(GraphJobRollupPin {
            tenant_id,
            snapshot_id,
            scope_kind,
            scope_id,
            input_watermark,
            manifest_sha256,
        })
    }
}

/// Cloud-host C-M28-6 pin lookup on [`ConsolidationDbPool`].
/// Returns pin fields so the worker composition root never names adapter DTOs.
pub async fn pin_snapshot_for_rollup_on_pool(
    pool: &ConsolidationDbPool,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<(Uuid, Uuid, GraphSnapshotScopeKind, Uuid, i64, String), humaux_domain::error::ErrorCode>
{
    let mut txn = begin_consolidation_txn(pool, tenant_id).await?;
    let pin =
        validate_rollup_snapshot_pin_in_txn(&mut txn, tenant_id, scope_kind, scope_id, snapshot_id)
            .await;
    match pin {
        Ok(value) => {
            txn.commit().await.map_err(db_error)?;
            Ok((
                value.tenant_id,
                value.snapshot_id,
                value.scope_kind,
                value.scope_id,
                value.input_watermark,
                value.manifest_sha256,
            ))
        }
        Err(code) => {
            let _ = txn.rollback().await;
            Err(code)
        }
    }
}

/// Export, analyze, and persist one snapshot under the caller's tenant RLS context.
pub async fn build_graph_snapshot(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphAnalysisBudget,
    fixed_seed: i64,
) -> Result<GraphSnapshotJobOutcome, humaux_domain::error::ErrorCode> {
    let (nodes, edges, watermark) =
        export_authorized_inputs(txn, tenant_id, scope_kind, scope_id).await?;
    if let Err(refusal) = check_capacity(nodes.len(), edges.len(), budget) {
        let snapshot_id = insert_building(
            txn,
            BuildingInsert {
                tenant_id,
                scope_kind,
                scope_id,
                watermark,
                fixed_seed,
                completeness: GraphSnapshotCompleteness::Incomplete,
                manifest_sha256: &placeholder_digest(),
                node_count: refusal.node_count as i32,
                edge_count: refusal.edge_count as i32,
            },
        )
        .await?;
        mark_stale(txn, tenant_id, snapshot_id, "CAPACITY_REFUSED").await?;
        return Ok(GraphSnapshotJobOutcome::CapacityRefused { snapshot_id });
    }
    let analysis = analyze_authorized_graph(&nodes, &edges, budget, fixed_seed);
    if analysis.completeness == AnalysisCompleteness::Incomplete {
        let snapshot_id = insert_building(
            txn,
            BuildingInsert {
                tenant_id,
                scope_kind,
                scope_id,
                watermark,
                fixed_seed,
                completeness: GraphSnapshotCompleteness::Incomplete,
                manifest_sha256: &analysis.manifest_sha256,
                node_count: analysis.nodes.len() as i32,
                edge_count: analysis.edges.len() as i32,
            },
        )
        .await?;
        mark_stale(txn, tenant_id, snapshot_id, "CAPACITY_REFUSED").await?;
        return Ok(GraphSnapshotJobOutcome::CapacityRefused { snapshot_id });
    }
    let snapshot_id = insert_building(
        txn,
        BuildingInsert {
            tenant_id,
            scope_kind,
            scope_id,
            watermark,
            fixed_seed,
            completeness: GraphSnapshotCompleteness::Complete,
            manifest_sha256: &analysis.manifest_sha256,
            node_count: analysis.nodes.len() as i32,
            edge_count: analysis.edges.len() as i32,
        },
    )
    .await?;
    persist_communities(txn, tenant_id, snapshot_id, &analysis).await?;
    mark_ready(txn, tenant_id, snapshot_id, &analysis).await?;
    Ok(GraphSnapshotJobOutcome::Ready {
        snapshot_id,
        manifest_sha256: analysis.manifest_sha256,
    })
}

/// Mark READY/BUILDING snapshots STALE when the M09 watermark or authorized inputs moved.
pub async fn invalidate_stale_snapshots(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    budget: GraphAnalysisBudget,
) -> Result<u64, humaux_domain::error::ErrorCode> {
    set_tenant_local(txn, tenant_id).await?;
    let watermark = current_watermark(txn, tenant_id).await?;
    let (nodes, edges, _) = export_authorized_inputs(txn, tenant_id, scope_kind, scope_id).await?;
    let rows = sqlx::query(
        "SELECT snapshot_id, input_watermark, manifest_sha256, fixed_seed \
         FROM private.graph_snapshots \
         WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 AND state IN ('BUILDING','READY')",
    )
    .bind(tenant_id)
    .bind(scope_kind.as_str())
    .bind(scope_id)
    .fetch_all(&mut **txn)
    .await
    .map_err(db_error)?;
    let mut changed = 0;
    for row in rows {
        let snapshot_id: Uuid = row
            .try_get("snapshot_id")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let stored_watermark: i64 = row
            .try_get("input_watermark")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let stored_manifest: String = row
            .try_get("manifest_sha256")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let fixed_seed: i64 = row
            .try_get("fixed_seed")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let reason = if stored_watermark != watermark {
            Some("WATERMARK_MISMATCH")
        } else {
            let analysis = analyze_authorized_graph(&nodes, &edges, budget, fixed_seed);
            if analysis.manifest_sha256 != stored_manifest {
                Some("INPUT_CHANGED")
            } else {
                None
            }
        };
        if let Some(reason) = reason {
            sqlx::query(
                "UPDATE private.graph_snapshots \
                 SET state = 'STALE', invalidated_reason = $3 \
                 WHERE tenant_id = $1 AND snapshot_id = $2",
            )
            .bind(tenant_id)
            .bind(snapshot_id)
            .bind(reason)
            .execute(&mut **txn)
            .await
            .map_err(db_error)?;
            changed += 1;
        }
    }
    Ok(changed)
}

async fn memory_visible(
    txn: &mut Txn<'_>,
    authorization: &GraphSnapshotAuthorization,
    memory_id: Uuid,
) -> Result<bool, humaux_domain::error::ErrorCode> {
    let admitted = final_memory_ids_about_in_txn(
        txn,
        authorization,
        &[memory_id],
        Lifecycle::CURRENT,
        &[],
        None,
    )
    .await?;
    Ok(admitted.contains(&memory_id))
}

async fn subject_live(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    subject_id: Uuid,
    authorization: &GraphSnapshotAuthorization,
) -> Result<Option<String>, humaux_domain::error::ErrorCode> {
    let row = sqlx::query(
        "SELECT display_name, merged_into FROM private.subjects \
         WHERE tenant_id = $1 AND subject_id = $2",
    )
    .bind(tenant_id)
    .bind(subject_id)
    .fetch_optional(&mut **txn)
    .await;
    let Ok(Some(row)) = row else {
        return Ok(None);
    };
    let merged: Option<Uuid> = row
        .try_get("merged_into")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    if merged.is_some() {
        return Ok(None);
    }
    let linked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT memory_id FROM private.memory_subjects \
         WHERE tenant_id = $1 AND subject_id = $2 AND relation = 'ABOUT'",
    )
    .bind(tenant_id)
    .bind(subject_id)
    .fetch_all(&mut **txn)
    .await
    .unwrap_or_default();
    if linked.is_empty() {
        return Ok(None);
    }
    let admitted =
        final_memory_ids_about_in_txn(txn, authorization, &linked, Lifecycle::CURRENT, &[], None)
            .await?;
    if admitted.is_empty() {
        return Ok(None);
    }
    let name: String = row
        .try_get("display_name")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    Ok(Some(name))
}

async fn serve_one_community(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    snapshot_id: Uuid,
    community: sqlx::postgres::PgRow,
    authorization: &GraphSnapshotAuthorization,
) -> Result<ServedCommunity, humaux_domain::error::ErrorCode> {
    let community_id: Uuid = community
        .try_get("community_id")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let ordinal: i32 = community
        .try_get("community_ordinal")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let digest: String = community
        .try_get("summary_digest")
        .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
    let members = sqlx::query(
        "SELECT member_kind, member_id FROM private.graph_community_members \
         WHERE tenant_id = $1 AND snapshot_id = $2 AND community_id = $3 \
         ORDER BY member_kind, member_id",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .bind(community_id)
    .fetch_all(&mut **txn)
    .await
    .map_err(db_error)?;
    let mut released = Vec::new();
    let mut hidden = false;
    for member in members {
        let kind_wire: String = member
            .try_get("member_kind")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let member_id: Uuid = member
            .try_get("member_id")
            .map_err(|_| humaux_domain::error::ErrorCode::Internal)?;
        let kind = GraphCommunityMemberKind::parse(&kind_wire)
            .ok_or(humaux_domain::error::ErrorCode::Internal)?;
        match kind {
            GraphCommunityMemberKind::Memory => {
                if memory_visible(txn, authorization, member_id).await? {
                    released.push(ServedMember {
                        member_kind: kind,
                        member_id,
                        released_name: None,
                    });
                } else {
                    hidden = true;
                }
            }
            GraphCommunityMemberKind::Subject => {
                match subject_live(txn, tenant_id, member_id, authorization).await? {
                    Some(name) => released.push(ServedMember {
                        member_kind: kind,
                        member_id,
                        released_name: Some(name),
                    }),
                    None => hidden = true,
                }
            }
            GraphCommunityMemberKind::Project | GraphCommunityMemberKind::Task => {
                hidden = true;
            }
        }
    }
    if hidden {
        Ok(ServedCommunity {
            community_ordinal: ordinal,
            summary_digest: None,
            members: Vec::new(),
            suppressed: true,
        })
    } else {
        Ok(ServedCommunity {
            community_ordinal: ordinal,
            summary_digest: Some(digest),
            members: released,
            suppressed: false,
        })
    }
}

/// Serve a READY snapshot after rechecking every member against current M08 visibility.
pub async fn serve_ready_snapshot(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    scope_kind: GraphSnapshotScopeKind,
    scope_id: Uuid,
    snapshot_id: Uuid,
) -> Result<ServedSnapshot, humaux_domain::error::ErrorCode> {
    set_tenant_local(txn, tenant_id).await?;
    let authorization = snapshot_authorization(tenant_id, scope_kind, scope_id)?;
    let state: String = sqlx::query_scalar(
        "SELECT state FROM private.graph_snapshots \
         WHERE tenant_id = $1 AND snapshot_id = $2 AND scope_kind = $3 AND scope_id = $4",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .bind(scope_kind.as_str())
    .bind(scope_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    let state =
        GraphSnapshotState::parse(&state).ok_or(humaux_domain::error::ErrorCode::Internal)?;
    if state != GraphSnapshotState::Ready {
        return Ok(ServedSnapshot {
            snapshot_id,
            state,
            communities: Vec::new(),
        });
    }
    let communities = sqlx::query(
        "SELECT community_id, community_ordinal, summary_digest \
         FROM private.graph_communities \
         WHERE tenant_id = $1 AND snapshot_id = $2 \
         ORDER BY community_ordinal",
    )
    .bind(tenant_id)
    .bind(snapshot_id)
    .fetch_all(&mut **txn)
    .await
    .map_err(db_error)?;
    let mut served = Vec::new();
    for community in communities {
        served.push(
            serve_one_community(txn, tenant_id, snapshot_id, community, &authorization).await?,
        );
    }
    Ok(ServedSnapshot {
        snapshot_id,
        state,
        communities: served,
    })
}

#[cfg(test)]
mod port_tests {
    use super::*;

    #[test]
    fn graph_job_defaults_match_existing_adapter_bounds() {
        let budget = GraphJobBudget::default();
        assert_eq!(
            (
                budget.max_bytes,
                budget.max_nodes,
                budget.max_edges,
                budget.max_path_depth
            ),
            default_graph_job_budget_fields()
        );
        assert_eq!(
            GraphJobPressure::default().max_active_backends,
            default_graph_pressure_limit()
        );
    }

    #[test]
    fn consolidation_pool_implements_graph_snapshot_port() {
        fn check<T: GraphSnapshotJobPort>() {}
        check::<ConsolidationDbPool>();
    }
}
