//! `adapters::attribution_repo` — M29's implementation of M07's attribution port: rungs A1 (the Evidence's declared
//!   project) and A3 (the verified task run's CONTAINS projects) of the §6.1.4 memory → project ladder; and the one
//!   reader of a memory's live attribution (M29 T07).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx]; services=[PostgreSQL(any) r=[coord.task_runs, coord.tasks, coord.workspace_unfiled_projects,
//!   private.evidence_objects, private.evidence_projects, private.evidence_task_runs, private.memory_projects_live, private.memory_records,
//!   private.project_subject_relations, private.project_task_relations, private.subject_relations, private.subjects] w=[private.evidence_projects, private.memory_projects] x=[private.declared_project_visible, private.project_ancestors, private.read_continuity_project_storage_v1, private.read_project_rollup]]; env=[]; modules=[adapters::memory_repo, adapters::read_materialize, adapters::retrieve, application::recall_read,
//!   domain::attribution, domain::authority, domain::continuity, domain::error, domain::identity, domain::ids, domain::relation]
//! Called-by: [adapters::remember, gateway::bootstrap, private-worker::bootstrap, private-worker::route_providers, tests]
//! Invariants: [runs only through the door's single port call, in the caller's transaction, under the caller's role
//!   and RLS; every row is deterministic (N09 R1) and carries its rule and decision Evidence (N09 R6); no rung holding
//!   writes nothing, never a default or a most-recent guess (N09 R3); imports no provider, inference, embedding or
//!   HTTP code (xtask G-N09-1); the reader reads only `private.memory_projects_live`, and it is the one non-test
//!   reader of that view (xtask m29_attribution_reader)]
//! Spec: Baseline §6.1.4; §78.2; ADR-0078
//!
//! Both rungs read the Memory's attribution Evidence, which the door resolves from
//! [`crate::memory_repo::AttributionSource`]: the PRIMARY Evidence, or a confirmed candidate's source Evidence. They
//! never copy its task-run carrier. An Evidence the caller cannot see under RLS grounds nothing, so the Memory stays
//! unresolved.
//!
//! Rollups are not Memories: they live in `private.memory_rollups`, never reach the door, and stay unattributed in the
//! first slice. A3' (`correction@1`) is the M29 supersede trigger's (T06b), not this port's.

use humaux_domain::error::ErrorCode;
use humaux_domain::ids::WorkspaceId;

use crate::read_materialize::{ExperienceSource, ExperienceSourceReader};

use std::collections::{BTreeMap, BTreeSet, HashMap};

use humaux_application::recall_read::{
    GatedProjectAttribution, MaterializedItem, RecallProjectContext, RecallProjectRelation,
};
use humaux_domain::attribution::{self, ProjectLink, RuleId, SourceKind};
use humaux_domain::authority::{EvidenceId, MemoryId};
use humaux_domain::continuity::ProjectId;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::TenantId;
use humaux_domain::relation::RelationKind;
use sqlx::types::Uuid;

use crate::memory_repo::MemoryAttribution;
use crate::retrieve::ProjectAttributionReadPort;

/// Proof that [`resolve_declared_project_in_txn`] found the project visible inside the caller's transaction (ADR-0078
/// D-D rung A1). The field is private, so that function is the only constructor; neither `Copy` nor `Clone`, so one
/// resolution backs at most one [`insert_evidence_project_in_txn`] row, as [`crate::coord_repo::VerifiedTaskRun`] does for the carrier.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DeclaredProject(ProjectId);

/// ADR-0078 D-D rung A1 (§6.1.4): resolves a `remember.put` `project_id` before the first write, as §6.1.3 resolves
/// subject ids. `Ok(None)` is every refusal: 0254's `private.declared_project_visible` answers one `false` for an
/// unknown, another tenant's, archived or not-visible project, so the caller returns one `INVALID_INPUT` and the
/// response is no existence oracle. `auth` is the receipt transaction's route-narrowed scope (ADR-0078 D-D route
/// narrowing): a workspace-routed put passes that one workspace, so a project in another workspace the caller is
/// authorized for is refused too. The transaction's `humaux.tenant_id` must already be `auth`'s tenant
/// (the reader raises 42501 otherwise).
pub(crate) async fn resolve_declared_project_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    auth: &AuthorizationScope,
    project: ProjectId,
) -> Result<Option<DeclaredProject>, sqlx::Error> {
    let workspaces: Vec<Uuid> = auth
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect();
    let visible: bool = sqlx::query_scalar("SELECT private.declared_project_visible($1, $2, $3)")
        .bind(auth.tenant_id().0)
        .bind(project.0)
        .bind(workspaces)
        .fetch_one(&mut **txn)
        .await?;
    Ok(visible.then_some(DeclaredProject(project)))
}

/// ADR-0078 D-D rung A1: the one `INSERT INTO private.evidence_projects` statement (xtask G-T06c-3); `pub(crate)` keeps
/// its callers inside this crate, and 0254 grants INSERT to `role_gateway` only. `declared` is taken by value: it is
/// the proof that [`resolve_declared_project_in_txn`] passed in this same transaction. `evidence_id` is the Evidence
/// this transaction just wrote; the tenant-leg FKs and the FORCE RLS policy refuse a project or an Evidence outside
/// `tenant_id`.
pub(crate) async fn insert_evidence_project_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: TenantId,
    declared: DeclaredProject,
    evidence_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO private.evidence_projects (tenant_id, evidence_id, project_id, source_kind) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id.0)
    .bind(evidence_id)
    .bind(declared.0.0)
    .bind(SourceKind::Declared.as_str())
    .execute(&mut **txn)
    .await
    .map(|_| ())
}

/// The M29 attribution ladder (A1, then A3). Stateless: each composition root holds one and lends it to the door.
#[derive(Debug, Clone, Copy)]
pub struct AttributionLadder;

/// A1 (ADR-0078 D-D): every project the attribution Evidence declares becomes a `DECLARED` / `declared@1` row whose
/// decision Evidence is that Evidence.
const A1_DECLARED: &str = "INSERT INTO private.memory_projects \
       (tenant_id, memory_id, project_id, relation, source_kind, rule_id_ver, decision_evidence_id) \
     SELECT ep.tenant_id, $2, ep.project_id, 'ATTRIBUTED_TO', $4, $5, ep.evidence_id \
       FROM private.evidence_projects ep \
      WHERE ep.tenant_id = $1 AND ep.evidence_id = $3 \
        AND ep.source_kind = $4";

/// A3 (ADR-0078 D-D): the attribution Evidence's verified task run (`evidence_task_runs`, T04c) names a task; every project
/// whose current relation to that task (the highest revision per `relation_id`, §6.1.4 ①) is CONTAINS and valid at the
/// Evidence's `occurred_at` becomes an `INHERITED` / `task_run@1` row. REFERENCES never counts. N09 R3: an Evidence
/// without `occurred_at` has no occurrence time to test, so A3 does not hold and nothing is written (unresolved). A
/// project A1 already wrote keeps its A1 row (the lower rung wins; the conflict target is the primary key). The row
/// records its ground, the task and the `occurred_at` tested (0255 ⑥): a relation correction revokes by them without
/// reading the Evidence again.
const A3_TASK_RUN: &str = "INSERT INTO private.memory_projects \
       (tenant_id, memory_id, project_id, relation, source_kind, rule_id_ver, decision_evidence_id, \
        derived_task_id, derived_occurred_at) \
     SELECT etr.tenant_id, $2, cur.src_id, 'ATTRIBUTED_TO', $4, $5, etr.evidence_id, tr.task_id, e.occurred_at \
       FROM private.evidence_task_runs etr \
       JOIN private.evidence_objects e ON e.tenant_id = etr.tenant_id AND e.evidence_id = etr.evidence_id \
       JOIN coord.task_runs tr ON tr.tenant_id = etr.tenant_id AND tr.task_run_id = etr.task_run_id \
       JOIN LATERAL ( \
         SELECT DISTINCT ON (ptr.relation_id) ptr.src_id, ptr.relation_kind, ptr.valid \
           FROM private.project_task_relations ptr \
          WHERE ptr.tenant_id = tr.tenant_id AND ptr.dst_id = tr.task_id \
          ORDER BY ptr.relation_id, ptr.revision DESC) cur ON true \
      WHERE etr.tenant_id = $1 AND etr.evidence_id = $3 \
        AND cur.relation_kind = $6 \
        AND e.occurred_at IS NOT NULL AND cur.valid @> e.occurred_at \
     ON CONFLICT (tenant_id, memory_id, project_id) DO NOTHING";

#[async_trait::async_trait]
impl MemoryAttribution for AttributionLadder {
    async fn link_memory_projects(
        &self,
        txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant_id: Uuid,
        memory_id: Uuid,
        evidence_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(A1_DECLARED)
            .bind(tenant_id)
            .bind(memory_id)
            .bind(evidence_id)
            .bind(SourceKind::Declared.as_str())
            .bind(RuleId::Declared1.as_str())
            .execute(&mut **txn)
            .await?;
        sqlx::query(A3_TASK_RUN)
            .bind(tenant_id)
            .bind(memory_id)
            .bind(evidence_id)
            .bind(SourceKind::Inherited.as_str())
            .bind(RuleId::TaskRun1.as_str())
            .bind(RelationKind::Contains.as_str())
            .execute(&mut **txn)
            .await?;
        Ok(())
    }
}

/// ADR-0078 D-D reader (T07). The view owns the live-link predicate.
const READ_LIVE: &str = "SELECT memory_id, project_id, source_kind, rule_id_ver, decision_evidence_id, inherited_from_memory_id \
       FROM private.memory_projects_live \
      WHERE tenant_id = $1 AND memory_id = ANY($2::uuid[]) \
      ORDER BY memory_id, project_id";

type LiveRow = (Uuid, Uuid, String, String, Uuid, Option<Uuid>);

async fn read_live(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    memory_ids: &[Uuid],
) -> Result<Vec<LiveRow>, sqlx::Error> {
    sqlx::query_as(READ_LIVE)
        .bind(tenant_id)
        .bind(memory_ids)
        .fetch_all(&mut **txn)
        .await
}

/// The attribution the read path reports for `memory_id` (REQ §3.4): its live links, ordered by project, or
/// [`attribution::MemoryAttribution::Unresolved`] when it has none.
///
/// A memory that never had a link and one whose every link was revoked both read `Unresolved`: REQ §3.4 reports
/// "unresolved" and does not tell the two apart. A memory the caller cannot see under RLS reads the same.
///
/// Runs in the caller's transaction, under the caller's role and RLS: the view is `security_invoker`, and
/// `role_gateway` is the one role holding SELECT on it (§6.2.2), so the caller installs `humaux.tenant_id` and
/// `humaux.user_id` first.
///
/// # Errors
/// The `sqlx` error of the read. A `source_kind` or `rule_id_ver` outside the Rust closed sets is a column decode
/// error (§78.2), never a default.
pub async fn read_memory_attribution(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    memory_id: Uuid,
) -> Result<attribution::MemoryAttribution, sqlx::Error> {
    let rows = read_live(txn, tenant_id, &[memory_id]).await?;
    let links = rows
        .into_iter()
        .map(|(_, project, kind, rule, decision, from)| {
            Ok(ProjectLink {
                project_id: ProjectId(project),
                source_kind: SourceKind::parse(&kind)
                    .ok_or_else(|| outside_closed_set("source_kind", &kind))?,
                rule_id_ver: RuleId::parse(&rule)
                    .ok_or_else(|| outside_closed_set("rule_id_ver", &rule))?,
                decision_evidence_id: EvidenceId(decision),
                inherited_from_memory_id: from.map(MemoryId),
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(if links.is_empty() {
        attribution::MemoryAttribution::Unresolved
    } else {
        attribution::MemoryAttribution::Resolved(links)
    })
}

pub const RECALL_PROJECT_READER: ProjectAttributionReadPort =
    ProjectAttributionReadPort(|txn, scope, context, items| {
        Box::pin(read_recall_projects(txn, scope, context, items))
    });

const READ_RECALL_PROJECTS: &str = r#"
    WITH RECURSIVE candidate_target AS (
        SELECT COALESCE($5::uuid, (
            SELECT task.project_id FROM coord.tasks AS task
            WHERE task.tenant_id = $1 AND task.task_id = $6
        )) AS project_id
    ), declarations AS (
        SELECT evidence_id, project_id
        FROM private.evidence_projects
        WHERE tenant_id = $1 AND evidence_id = ANY($3::uuid[]) AND source_kind = 'DECLARED'
    ), sources AS (
        SELECT unnest($2::uuid[]) AS project_id UNION SELECT project_id FROM declarations
    ), requested AS (
        SELECT project_id FROM sources
        UNION SELECT project_id FROM candidate_target WHERE project_id IS NOT NULL
    ), visible AS MATERIALIZED (
        SELECT project_id FROM requested
        WHERE private.declared_project_visible($1, project_id, $4)
          AND NOT EXISTS (
            SELECT 1 FROM coord.workspace_unfiled_projects AS unfiled
            WHERE unfiled.tenant_id = $1 AND unfiled.project_id = requested.project_id
          )
    ), target AS (
        SELECT visible.project_id FROM candidate_target JOIN visible USING (project_id)
    ), visible_edges AS MATERIALIZED (
        SELECT visible.project_id AS origin, ancestor.project_id, ancestor.parent_id
        FROM target CROSS JOIN visible
        CROSS JOIN LATERAL private.project_ancestors($1, visible.project_id, $4) AS ancestor
    ), reachable AS (
        SELECT origin, project_id, parent_id FROM visible_edges WHERE origin = project_id
        UNION
        SELECT edge.origin, edge.project_id, edge.parent_id
        FROM reachable
        JOIN visible_edges AS edge ON edge.origin = reachable.origin
                                  AND edge.project_id = reachable.parent_id
    ), lineage AS MATERIALIZED (
        SELECT origin, array_agg(project_id) AS ancestors FROM reachable GROUP BY origin
    )
    SELECT source.project_id,
           CASE WHEN source.project_id = target.project_id THEN 'same'
                WHEN related.ancestors && current_lineage.ancestors THEN 'related'
                WHEN target.project_id IS NOT NULL THEN 'other'
           END,
           (SELECT child->>'title'
              FROM jsonb_array_elements(
                    private.read_project_rollup($1, source.project_id, 'PROJECT', $4)->'children'
              ) AS child
             WHERE child->>'project_id' = source.project_id::text),
           ARRAY(SELECT evidence_id FROM declarations WHERE project_id = source.project_id)
    FROM sources AS source JOIN visible USING (project_id)
    LEFT JOIN target ON TRUE
    LEFT JOIN lineage AS related ON related.origin = source.project_id
    LEFT JOIN lineage AS current_lineage ON current_lineage.origin = target.project_id
    ORDER BY source.project_id
    "#;

async fn read_recall_projects(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: &AuthorizationScope,
    context: RecallProjectContext,
    items: &[MaterializedItem],
) -> Result<GatedProjectAttribution, sqlx::Error> {
    let mut result = GatedProjectAttribution::default();
    if items.is_empty() {
        return Ok(result);
    }
    let mut memory_ids = Vec::new();
    let mut evidence_ids = Vec::new();
    for item in items {
        match item {
            MaterializedItem::Memory { memory_id, .. } => memory_ids.push(*memory_id),
            MaterializedItem::TemporaryEvidence { evidence_id, .. }
            | MaterializedItem::ArtifactUnavailable { evidence_id, .. } => {
                evidence_ids.push(*evidence_id)
            }
        }
    }
    let tenant = scope.tenant_id().0;
    let live = read_live(txn, tenant, &memory_ids).await?;
    let project_ids: Vec<_> = live
        .iter()
        .map(|row| row.1)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let workspaces: Vec<_> = scope
        .allowed_workspace_ids()
        .iter()
        .map(|id| id.0)
        .collect();
    let visible: Vec<(Uuid, Option<String>, String, Vec<Uuid>)> =
        sqlx::query_as(READ_RECALL_PROJECTS)
            .bind(tenant)
            .bind(&project_ids)
            .bind(&evidence_ids)
            .bind(&workspaces)
            .bind(context.project_id)
            .bind(context.task_id)
            .fetch_all(&mut **txn)
            .await?;
    let mut titles = BTreeMap::new();
    for (project, relation, title, declarations) in visible {
        if let Some(relation) = relation {
            let relation = match relation.as_str() {
                "same" => RecallProjectRelation::Same,
                "related" => RecallProjectRelation::Related,
                "other" => RecallProjectRelation::Other,
                _ => return Err(outside_closed_set("relation", &relation)),
            };
            result.relations.insert(project, relation);
        }
        for evidence in declarations {
            result
                .evidence_projects
                .entry(evidence)
                .or_default()
                .push((project, title.clone()));
        }
        titles.insert(project, title);
    }
    for (memory, project, ..) in live {
        if let Some(title) = titles.get(&project) {
            result
                .memory_projects
                .entry(memory)
                .or_default()
                .push((project, title.clone()));
        }
    }
    Ok(result)
}

pub const EXPERIENCE_SOURCE_READER: ExperienceSourceReader =
    ExperienceSourceReader(|txn, scope, workspace, ids| {
        Box::pin(experience_source_display(txn, scope, workspace, ids))
    });

async fn experience_source_display(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: &AuthorizationScope,
    workspace: WorkspaceId,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, ExperienceSource>, ErrorCode> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let tenant = scope.tenant_id().0;
    let live = read_live(txn, tenant, ids)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let (memories, projects): (Vec<_>, Vec<_>) = live
        .into_iter()
        .map(|(memory, project, ..)| (memory, project))
        .unzip();
    sqlx::query(
        "SELECT set_config('humaux.workspace_id', $1, true), set_config('humaux.principal_id', $2, true)",
    )
    .bind(Uuid::nil().to_string())
    .bind(scope.principal().0.to_string())
    .execute(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let rows = sqlx::query_as::<_, (Uuid, Option<String>, Option<String>, Option<String>, bool)>(
        EXPERIENCE_SOURCE_DISPLAY,
    )
    .bind(tenant)
    .bind(memories)
    .bind(projects)
    .bind([workspace.0])
    .bind(scope.principal().0)
    .bind(scope.user_id().map(|user| user.0))
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(rows
        .into_iter()
        .map(|(id, project, business, channel, technical)| {
            (
                id,
                ExperienceSource {
                    project,
                    business,
                    channel,
                    technical,
                },
            )
        })
        .collect())
}

const EXPERIENCE_SOURCE_DISPLAY: &str = r#"
        WITH links AS MATERIALIZED (
            SELECT memory_id, (array_agg(DISTINCT project_id))[1] AS project_id
            FROM unnest($2::uuid[], $3::uuid[]) AS live(memory_id, project_id)
            GROUP BY memory_id
            HAVING count(DISTINCT project_id) = 1
        ), serves AS (
            SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.valid
            FROM private.project_subject_relations r
            WHERE r.tenant_id = $1 AND r.relation_kind = 'SERVES'
              AND r.src_id IN (SELECT project_id FROM links)
            ORDER BY r.relation_id, r.revision DESC
        ), owns AS (
            SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.valid
            FROM private.subject_relations r
            WHERE r.tenant_id = $1 AND r.relation_kind = 'OWNED_BY'
              AND r.src_id IN (SELECT dst_id FROM serves)
            ORDER BY r.relation_id, r.revision DESC
        ), businesses AS (
            SELECT s.src_id, min(b.display_name) AS name
            FROM serves s
            JOIN private.subjects root ON root.tenant_id = $1 AND root.subject_id = s.dst_id
                AND root.merged_into IS NULL AND root.kind IN ('BRAND', 'BUSINESS')
            LEFT JOIN owns o ON root.kind = 'BRAND' AND o.src_id = root.subject_id AND o.valid @> now()
            JOIN private.subjects b ON b.tenant_id = $1 AND b.kind = 'BUSINESS' AND b.merged_into IS NULL
                AND b.subject_id = CASE root.kind WHEN 'BUSINESS' THEN root.subject_id ELSE o.dst_id END
            WHERE s.valid @> now()
            GROUP BY s.src_id
            HAVING count(DISTINCT b.subject_id) = 1
        )
        SELECT link.memory_id, NULLIF(btrim(project.context->>'title'), ''),
               NULLIF(btrim(business.name), ''), project.context->>'channel_key',
               EXISTS (
                   SELECT 1
                   FROM private.read_continuity_project_storage_v1($1, link.project_id, $4[1], $5, $6, $4) facet
                   JOIN private.memory_records m ON m.tenant_id = $1 AND m.memory_id = link.memory_id
                   WHERE facet.facet_kind IN ('CODE', 'TESTS', 'CONFIG', 'MIGRATIONS')
                     AND facet.slot_state = 'CURRENT' AND facet.selected_is_latest AND facet.body_hash_closed
                     AND facet.memory_links_exact AND facet.evidence_links_exact
                     AND facet.memory_source_ids = ARRAY[link.memory_id]
                     AND cardinality(facet.evidence_source_ids) = 0
                     AND facet.memory_source_hashes[1] = sha256(convert_to(m.content::text, 'UTF8'))
               )
        FROM links link
        CROSS JOIN LATERAL (
            SELECT private.read_project_rollup($1, link.project_id, 'PROJECT', $4)
                   #> '{children,0}' AS context
        ) project
        LEFT JOIN businesses business ON business.src_id = link.project_id
        WHERE project.context IS NOT NULL
        "#;

fn outside_closed_set(column: &str, value: &str) -> sqlx::Error {
    sqlx::Error::ColumnDecode {
        index: column.to_owned(),
        source: format!("{value:?} is outside the Rust closed set (§78.2)").into(),
    }
}
