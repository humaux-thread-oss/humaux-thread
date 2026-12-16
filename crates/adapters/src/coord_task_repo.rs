//! `adapters::coord_task_repo` — M18's task→project authority: the one writer of `coord.tasks.project_id`, which in the
//!   same transaction closes and opens the Project CONTAINS Task revisions that mirror it (ADR-0102 D-A, D-C).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, serde, serde_json, sqlx];
//!   services=[PostgreSQL(role_gateway) r=[control.private_reasoning_domains, private.project_task_relations]
//!   w=[coord.tasks, coord.workspace_unfiled_projects] x=[coord.customer_binding_confirmation,
//!   coord.revoke_moved_task_customer_binding, private.declared_project_visible, private.register_continuity_project]];
//!   env=[]; modules=[adapters::evidence_repo, adapters::postgres, adapters::relation_repo, application::coordination,
//!   domain::continuity, domain::coordination, domain::dataclass, domain::error, domain::evidence,
//!   domain::identity, domain::ids, domain::relation]
//! Called-by: [adapters::coord_repo, tests]
//! Invariants: [coord.tasks.project_id is written only here: the INSERT by insert_task_in_txn, the UPDATE by
//!   set_task_project_in_txn; a move checks visibility of every affected project before writing, closes all other
//!   current or future CONTAINS edges and opens the destination at one DB-clock instant taken under the task lock;
//!   every CONTAINS revision goes through relation_repo::append_contains_revision from one call site (xtask
//!   m18_task_project_sole_writer); an Unfiled project carries no CONTAINS edge (N09 R3, never a default); provenance
//!   (decided_by, factual and authorization Evidence) is the caller's on a move; Owner confirmation commits
//!   its Evidence with the consumed receipt and bindings; every rejection is an
//!   existing ErrorCode]
//! Spec: Baseline §6.1.4; §30; §52; ADR-0078 D-C; ADR-0101 D-B; ADR-0102 D-A; ADR-0102 D-C; ADR-0102 D-D; ADR-0141
//!
//! Both doors run in the caller's transaction, under the caller's role (`role_gateway`) and RLS: the caller has already
//! installed `humaux.tenant_id` and `humaux.user_id` (`coord_repo::submit` does, through `set_authorization_local`),
//! owns COMMIT, and runs at READ COMMITTED.
//!
//! The Unfiled project of a workspace is the marker row of `coord.workspace_unfiled_projects` (0289), registered lazily
//! through `private.register_continuity_project` (the project row plus its 15 facet slots, 0136) by the first task
//! submit of that workspace.
//!
//! Rejections (§52, no new variant):
//! - a submit scope that does not hold exactly one workspace: [`ErrorCode::InvalidInput`];
//! - a source or target project that is unknown, another tenant's, outside the scope's workspaces or ARCHIVED, and an
//!   absent task: [`ErrorCode::NotFound`] (0254 ②: one answer for all of them, no existence oracle);
//! - a relation write the kernel refuses (0249, 0253): [`ErrorCode::InvalidInput`] / [`ErrorCode::Conflict`];
//! - PG failure: [`ErrorCode::DependencyUnavailable`].

use std::{ops::Bound, time::Duration};

use humaux_application::coordination::{
    CustomerBindingCommit, CustomerBindingDraft, CustomerBindingPreview, CustomerBindingReceipt,
    CustomerBindingSession, TaskCustomerConfirmationPort,
};
use humaux_domain::continuity::ProjectId;
use humaux_domain::coordination::{TaskKind, TaskState};
use humaux_domain::dataclass::DataClass;
use humaux_domain::error::ErrorCode;
use humaux_domain::evidence::{EvidenceOriginClass, payload_sha256};
use humaux_domain::identity::{AuthorizationScope, VisibilityClass};
use humaux_domain::ids::{TaskId, WorkspaceId};
use humaux_domain::relation::{
    DecidedBy, RawRange, RelationEdge, RelationId, RelationKind, RelationPair, Timestamp, Validity,
};
use sqlx::types::Uuid;

use crate::{
    evidence_repo::{NewEvidence, OccurredAt, insert_evidence_in_txn},
    postgres::RuntimeDbPool,
    relation_repo::{self, Provenance},
};

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// ADR-0102 D-D: the title of every workspace's Unfiled project. Identity is the marker row, never this text.
const UNFILED_TITLE: &str = "Unfiled";

struct ConfirmationCall<'a> {
    tenant_id: Uuid,
    request: &'a str,
    ttl: Option<i32>,
    receipt_id: Option<Uuid>,
    evidence_id: Option<Uuid>,
}

async fn customer_binding_confirmation<T: serde::de::DeserializeOwned + Send + Unpin + 'static>(
    txn: &mut Txn<'_>,
    session: CustomerBindingSession<'_>,
    call: ConfirmationCall<'_>,
) -> Result<T, ErrorCode> {
    let idle = i32::try_from(session.policy.idle_ttl.as_secs()).map_err(|_| ErrorCode::Internal)?;
    let result: sqlx::types::Json<T> = sqlx::query_scalar(
        "SELECT coord.customer_binding_confirmation($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(session.verified.user_id.0)
    .bind(session.verified.session_id.0)
    .bind(session.secret.cookie_value())
    .bind(idle)
    .bind(call.tenant_id)
    .bind(call.request)
    .bind(call.ttl)
    .bind(call.receipt_id)
    .bind(call.evidence_id)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(result.0)
}

#[async_trait::async_trait]
impl TaskCustomerConfirmationPort for RuntimeDbPool {
    async fn preview(
        &self,
        session: CustomerBindingSession<'_>,
        tenant_id: Uuid,
        draft: CustomerBindingDraft,
        ttl: Duration,
    ) -> Result<CustomerBindingPreview, ErrorCode> {
        let request = serde_json::to_string(&draft).map_err(|_| ErrorCode::Internal)?;
        let ttl = i32::try_from(ttl.as_secs()).map_err(|_| ErrorCode::Internal)?;
        // dep: PostgreSQL(role_gateway) — ADR-0141 Owner confirmation boundary
        let mut txn = self.pool().begin().await.map_err(db_error)?;
        let preview = customer_binding_confirmation(
            &mut txn,
            session,
            ConfirmationCall {
                tenant_id,
                request: &request,
                ttl: Some(ttl),
                receipt_id: None,
                evidence_id: None,
            },
        )
        .await?;
        txn.commit().await.map_err(db_error)?;
        Ok(preview)
    }

    async fn confirm(
        &self,
        session: CustomerBindingSession<'_>,
        receipt: &CustomerBindingReceipt,
    ) -> Result<CustomerBindingCommit, ErrorCode> {
        let user_id = session.verified.user_id.0;
        let tenant_id = receipt.intent.tenant_id;
        let request = serde_json::to_string(&receipt.intent).map_err(|_| ErrorCode::Internal)?;
        // dep: PostgreSQL(role_gateway) — ADR-0141 Owner confirmation boundary
        let mut txn = self.pool().begin().await.map_err(db_error)?;
        sqlx::query("SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)")
            .bind(tenant_id.to_string())
            .bind(user_id.to_string())
            .execute(&mut *txn)
            .await
            .map_err(db_error)?;
        let domain = sqlx::query_scalar(
            "SELECT reasoning_domain_id FROM control.private_reasoning_domains
              WHERE tenant_id = $1 AND owner_user_id = $2 AND status = 'ACTIVE'
              ORDER BY created_at, reasoning_domain_id LIMIT 1",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(&mut *txn)
        .await
        .map_err(db_error)?
        .ok_or(ErrorCode::Forbidden)?;
        let digest = payload_sha256(request.as_bytes());
        let evidence_id = insert_evidence_in_txn(
            &mut txn,
            &NewEvidence {
                tenant_id,
                payload_sha256: &digest,
                data_class: DataClass::Internal,
                origin_class: EvidenceOriginClass::UserConfirmed,
                origin_principal_id: Some(user_id),
                origin_connector_id: None,
                visibility_class: VisibilityClass::UserPrivate,
                visibility_user_id: Some(user_id),
                visibility_workspace_id: None,
                reasoning_domain_id: domain,
                occurred_at: OccurredAt::DatabaseClock,
            },
        )
        .await
        .map_err(db_error)?;
        let result = customer_binding_confirmation(
            &mut txn,
            session,
            ConfirmationCall {
                tenant_id,
                request: &request,
                ttl: None,
                receipt_id: Some(receipt.receipt_id),
                evidence_id: Some(evidence_id),
            },
        )
        .await?;
        match result {
            CustomerBindingCommit::Applied => txn.commit().await,
            _ => txn.rollback().await,
        }
        .map_err(db_error)?;
        Ok(result)
    }
}

/// §52 mapping for this module's statements: a lost race or serialization failure is `CONFLICT`, a refused value
/// (FK, CHECK, invalid argument) is `INVALID_INPUT`, a refused context is `FORBIDDEN`.
fn db_error(error: sqlx::Error) -> ErrorCode {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some("23505" | "40001" | "40P01") => ErrorCode::Conflict,
        Some("23503" | "23514" | "22023") => ErrorCode::InvalidInput,
        Some("42501") => ErrorCode::Forbidden,
        _ => ErrorCode::DependencyUnavailable,
    }
}

/// The only workspace of `scope`. A submit names no project, so the scope the guard admitted (narrowed to the
/// credential's bound workspace or the request's) is the only thing that places the task; zero or several is
/// `INVALID_INPUT`, never a guess.
fn sole_workspace(scope: &AuthorizationScope) -> Result<WorkspaceId, ErrorCode> {
    let mut workspaces = scope.allowed_workspace_ids().iter();
    match (workspaces.next(), workspaces.next()) {
        (Some(only), None) => Ok(*only),
        _ => Err(ErrorCode::InvalidInput),
    }
}

/// ADR-0102 D-D: the Unfiled project of the scope's only workspace, registered on first use. The registration (project
/// row, 15 facet slots) and the marker row are written in the caller's transaction, so a rolled-back submit leaves
/// neither. A transaction-scoped advisory lock keyed by (tenant, workspace) makes two first submits of one workspace
/// take turns: the second one's fresh statement then sees the committed marker.
pub(crate) async fn unfiled_project_in_txn(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
) -> Result<ProjectId, ErrorCode> {
    let workspace = sole_workspace(scope)?.0;
    let tenant = scope.tenant_id().0;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("unfiled-project:{tenant}:{workspace}"))
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT project_id FROM coord.workspace_unfiled_projects WHERE tenant_id = $1 AND workspace_id = $2",
    )
    .bind(tenant)
    .bind(workspace)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    if let Some(project) = existing {
        return Ok(ProjectId(project));
    }
    // 0136: the registration door asserts the continuity GUCs against its own arguments.
    sqlx::query(
        "SELECT set_config('humaux.workspace_id', $1, true), set_config('humaux.principal_id', $2, true)",
    )
    .bind(workspace.to_string())
    .bind(scope.principal().0.to_string())
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    let project = ProjectId::new();
    sqlx::query("SELECT private.register_continuity_project($1, $2, $3, $4, $5, $6)")
        .bind(tenant)
        .bind(workspace)
        .bind(project.0)
        .bind(scope.principal().0)
        .bind(scope.user_id().map(|user| user.0))
        .bind(UNFILED_TITLE)
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO coord.workspace_unfiled_projects (tenant_id, workspace_id, project_id) VALUES ($1, $2, $3)",
    )
    .bind(tenant)
    .bind(workspace)
    .bind(project.0)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(project)
}

/// Inserts a task in `SUBMITTED` (§30.1) under the scope's tenant in `project`, carrying the wire's `description`
/// (ADR-0078 Q10). The one `INSERT` of `coord.tasks` (ADR-0102 D-A); a task born in a non-Unfiled project would also need
/// its CONTAINS edge, so `coord_repo::submit` only ever passes the Unfiled project of [`unfiled_project_in_txn`].
pub(crate) async fn insert_task_in_txn(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    title: &str,
    description: &str,
    project: ProjectId,
) -> Result<TaskId, ErrorCode> {
    let task_id: Uuid = sqlx::query_scalar(
        "INSERT INTO coord.tasks (tenant_id, title, description, state, project_id, kind) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING task_id",
    )
    .bind(scope.tenant_id().0)
    .bind(title)
    .bind(description)
    .bind(TaskState::Submitted.as_db_str())
    .bind(project.0)
    .bind(TaskKind::Work.as_db_str())
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(TaskId(task_id))
}

/// One CONTAINS segment as the raw range [`Validity::new`] validates.
fn range((start, end): (i64, Option<i64>)) -> RawRange {
    (
        Bound::Included(Timestamp::Micros(start)),
        end.map_or(Bound::Unbounded, |end| {
            Bound::Excluded(Timestamp::Micros(end))
        }),
    )
}

/// The `project CONTAINS task` edge.
fn contains_edge(project: Uuid, task: TaskId) -> RelationEdge {
    RelationEdge {
        src_id: project,
        kind: RelationKind::Contains,
        dst_id: task.0,
    }
}

/// Whether `project` is a workspace's Unfiled project (the marker row, ADR-0102 D-D).
async fn is_unfiled(txn: &mut Txn<'_>, tenant: Uuid, project: Uuid) -> Result<bool, ErrorCode> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects WHERE tenant_id = $1 AND project_id = $2)",
    )
    .bind(tenant)
    .bind(project)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)
}

/// The relation id of `project CONTAINS task`: the edge's revision-1 row is unique (0252), so an edge keeps one id for
/// life and moving a task back to a project reopens the same relation.
async fn contains_relation(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    project: Uuid,
    task: TaskId,
) -> Result<Option<RelationId>, ErrorCode> {
    let relation: Option<Uuid> = sqlx::query_scalar(
        "SELECT relation_id FROM private.project_task_relations \
         WHERE tenant_id = $1 AND src_id = $2 AND dst_id = $3 AND relation_kind = $4 AND revision = 1",
    )
    .bind(tenant)
    .bind(project)
    .bind(task.0)
    .bind(RelationKind::Contains.as_str())
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(relation.map(RelationId))
}

/// The one call of `relation_repo::append_contains_revision` (ADR-0102 D-C: xtask `m18_task_project_sole_writer` asserts
/// `== 1`), shared by the close and the open step.
async fn append_edge(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation: RelationId,
    expected_revision: i64,
    valid: &Validity,
    provenance: &Provenance<'_>,
) -> Result<(), ErrorCode> {
    relation_repo::append_contains_revision(
        txn,
        edge,
        relation,
        expected_revision,
        valid,
        provenance,
    )
    .await
    .map(|_revision| ())
}

/// Step 4: ends every segment of the old edge that still reaches `at`. A project without an edge (a legacy row) or an
/// edge already over before `at` has nothing to close; the move itself then re-establishes the invariant on the new
/// side. A backfilled edge may end in the future (0289 takes any CONTAINS whose valid contains `now()`), so a finite
/// end after `at` is cut too, or A3 would read the old project next to the new one.
async fn close_edge(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    project: Uuid,
    task: TaskId,
    at: i64,
    provenance: &Provenance<'_>,
) -> Result<(), ErrorCode> {
    let Some(relation) = contains_relation(txn, tenant, project, task).await? else {
        return Ok(());
    };
    let current = relation_repo::current_revision(txn, RelationPair::ProjectTask, relation)
        .await?
        .ok_or(ErrorCode::Internal)?;
    let segments = current.valid.segments();
    if segments
        .iter()
        .all(|&(_, end)| end.is_some_and(|end| end <= at))
    {
        return Ok(());
    }
    // A segment that starts at or after `at` would end empty or reversed: it is dropped, not cut.
    let ranges: Vec<RawRange> = segments
        .iter()
        .filter_map(|&(start, end)| match end {
            Some(end) if end <= at => Some(range((start, Some(end)))),
            _ if start >= at => None,
            _ => Some(range((start, Some(at)))),
        })
        .collect();
    let valid = Validity::new(&ranges)?;
    append_edge(
        txn,
        &contains_edge(project, task),
        relation,
        current.revision,
        &valid,
        provenance,
    )
    .await
}

/// Step 5: opens `[at, ∞)` on the new edge, as a further revision of the edge's own relation when it exists (a task
/// that came back to this project) and as relation revision 1 otherwise.
async fn open_edge(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    project: Uuid,
    task: TaskId,
    at: i64,
    provenance: &Provenance<'_>,
) -> Result<(), ErrorCode> {
    let (relation, expected_revision, mut ranges) =
        if let Some(relation) = contains_relation(txn, tenant, project, task).await? {
            let current = relation_repo::current_revision(txn, RelationPair::ProjectTask, relation)
                .await?
                .ok_or(ErrorCode::Internal)?;
            let ranges: Vec<RawRange> = current
                .valid
                .segments()
                .iter()
                .copied()
                .map(range)
                .collect();
            (relation, current.revision, ranges)
        } else {
            (RelationId::new(), 0, Vec::new())
        };
    ranges.push(range((at, None)));
    let valid = Validity::new(&ranges)?;
    append_edge(
        txn,
        &contains_edge(project, task),
        relation,
        expected_revision,
        &valid,
        provenance,
    )
    .await
}

/// ADR-0102 D-A: moves `task` to `project`. Writes `coord.tasks.project_id` and, in this one transaction, ends all
/// other CONTAINS edges and opens the destination at the same DB-clock instant `t`, preserving A3 attribution
/// (`valid @> occurred_at`, 0252) before `t`. The caller owns COMMIT;
/// provenance (`decided_by`, `factual_evidence_ids`, `authorization_evidence_id`) passes through to the relation
/// kernel unchanged and this door mints no Evidence (0253).
///
/// In order:
/// 1. `project` must pass `private.declared_project_visible` for the scope's workspaces, else `NOT_FOUND` (an ARCHIVED
///    project fails it too, 0254 ②);
/// 2. the task row is read `FOR UPDATE`; a task already in `project` is `Ok` and nothing is written;
/// 3. the current project must pass the same visibility check, else `NOT_FOUND`; no write precedes either check;
/// 4. `t` is one `clock_timestamp()` read after the lock: the close's upper bound and the open's lower bound;
/// 5. check visibility of every other source reaching or starting after `t` before closing any of them;
/// 6. the new edge is opened at `t` (skipped when `project` is an Unfiled project: Unfiled carries no CONTAINS);
/// 7. ADR-0141: the placement update advances both versions and revokes the old project's binding under
///    the same lock, so a move out and back cannot make an earlier confirmation current again.
///
/// Two concurrent moves of one task take turns on the row lock, and the second one reads the project the first
/// committed, so a task never has two open CONTAINS edges. The relation_repo.rs:116 precondition (§6.1.4) requires
/// both endpoints to be visible before a revision is written, including the source whose CONTAINS edge is closed.
// ponytail: no topology guard until parent_task_id has a writer (ADR-0101 D-B); take TOPOLOGY_GUARD_CLASS then.
// ponytail: an ARCHIVED source refuses too (declared_project_visible requires ACTIVE, 0254:42); a rescue path for tasks in archived projects needs an owner definer.
pub async fn set_task_project_in_txn(
    txn: &mut Txn<'_>,
    scope: &AuthorizationScope,
    task: TaskId,
    project: ProjectId,
    decided_by: &DecidedBy,
    factual_evidence_ids: &[Uuid],
    authorization_evidence_id: Uuid,
) -> Result<(), ErrorCode> {
    let tenant = scope.tenant_id().0;
    let workspaces: Vec<Uuid> = scope
        .allowed_workspace_ids()
        .iter()
        .map(|workspace| workspace.0)
        .collect();
    if !project_visible(txn, tenant, project.0, &workspaces).await? {
        return Err(ErrorCode::NotFound);
    }
    let current: Uuid = sqlx::query_scalar(
        "SELECT project_id FROM coord.tasks WHERE tenant_id = $1 AND task_id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(task.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::NotFound)?;
    if current == project.0 {
        return Ok(());
    }
    if !project_visible(txn, tenant, current, &workspaces).await? {
        return Err(ErrorCode::NotFound);
    }
    // 0289 backfills only current membership. Even an Unfiled task can have future A3 sources.
    let (at, sources): (i64, Vec<Uuid>) = sqlx::query_as(
        "WITH instant AS (SELECT clock_timestamp() AS t),
              latest AS (
                SELECT DISTINCT ON (relation_id) src_id, relation_kind, valid
                  FROM private.project_task_relations
                 WHERE tenant_id = $1 AND dst_id = $2
                 ORDER BY relation_id, revision DESC)
         SELECT (extract(epoch FROM instant.t) * 1000000)::bigint,
                ARRAY(SELECT src_id FROM latest
                       WHERE relation_kind = $3 AND src_id <> $4
                         AND valid && tstzmultirange(tstzrange(instant.t, NULL, '[)')))
           FROM instant",
    )
    .bind(tenant)
    .bind(task.0)
    .bind(RelationKind::Contains.as_str())
    .bind(project.0)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?;
    for &source in &sources {
        if source != current && !project_visible(txn, tenant, source, &workspaces).await? {
            return Err(ErrorCode::NotFound);
        }
    }
    let provenance = Provenance {
        decided_by,
        proposed_by: None,
        factual_evidence_ids,
        authorization_evidence_id,
    };
    for source in sources {
        close_edge(txn, tenant, source, task, at, &provenance).await?;
    }
    if !is_unfiled(txn, tenant, project.0).await? {
        open_edge(txn, tenant, project.0, task, at, &provenance).await?;
    }
    sqlx::query(
        "UPDATE coord.tasks SET project_id = $3,
           task_project_version = task_project_version + 1,
           customer_binding_version = customer_binding_version + 1
         WHERE tenant_id = $1 AND task_id = $2",
    )
    .bind(tenant)
    .bind(task.0)
    .bind(project.0)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    sqlx::query("SELECT coord.revoke_moved_task_customer_binding($1, $2)")
        .bind(tenant)
        .bind(task.0)
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    Ok(())
}

/// §6.1.4: both relation endpoints require the ACTIVE project predicate in the caller's workspace scope (0254).
async fn project_visible(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    project: Uuid,
    workspaces: &[Uuid],
) -> Result<bool, ErrorCode> {
    sqlx::query_scalar("SELECT private.declared_project_visible($1, $2, $3)")
        .bind(tenant)
        .bind(project)
        .bind(workspaces)
        .fetch_one(&mut **txn)
        .await
        .map_err(db_error)
}
