//! `adapters::read_materialize` — Final PostgreSQL body materialization after authorization and token-ledger
//!   validation.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, humaux-projection, humaux-retrieval, serde_json, sha2, sqlx, time]; services=[PostgreSQL(role_gateway) r=[coord.task_customer_bindings, coord.task_runs, coord.tasks, coord.workspace_unfiled_projects, ops.jobs, ops.outbox, private.events, private.evidence_objects, private.evidence_subjects, private.evidence_task_runs, private.identity_note_materializations, private.memory_applicability, private.memory_evidence, private.memory_records, private.memory_subjects, private.note_heads, private.memory_text_v, private.project_subject_relations, private.subject_relations, private.subject_roles, private.subjects, projection.stream_log] x=[private.explicit_experience_sources, private.declared_project_visible, private.memory_in_project, private.project_ancestors, private.read_project_rollup]]; env=[]; modules=[adapters::context_repo, adapters::postgres, adapters::private_projection_registry, adapters::read_gate, adapters::retrieve, adapters::selection_repo, adapters::stream_repo, application::recall_read, domain::affect_read, domain::authority, domain::error, domain::identity, domain::ids, domain::memory, domain::note, domain::selection, domain::subject, projection::serving, projection::stream, retrieval::completeness, retrieval::envelope, retrieval::signals]
//! Called-by: [adapters::brief_read, adapters::affect_repo, adapters::applicability_repo, adapters::attribution_repo, adapters::context_repo, adapters::continuity_read, adapters::exact_census, adapters::graph_expansion_repo, adapters::graph_snapshot_repo, adapters::grep_repo, adapters::operation_receipt, adapters::retrieve, gateway::bootstrap, tests]
//! Invariants: [read-only on role_gateway under RLS; an invisible or unknown source is NotFound/Forbidden, never
//!   partially materialized; a PG error is DependencyUnavailable; the recall/context entry points take no
//!   [`Lifecycle`] and always run [`Lifecycle::CURRENT`] (ADR-0067 D-J2)]
//! Spec: §9; §21.5; §23.3; ADR-0067 D-J2; ADR-0111 D-A/D-C/D-D

use std::collections::{BTreeSet, HashMap, HashSet};

use humaux_application::recall_read::{
    CrossBusinessCandidates, CrossBusinessIndexRoute, CrossBusinessIndexedCandidates,
    CrossBusinessLookup, CrossBusinessReference, CrossBusinessReferenceReadPort,
    CrossBusinessTaskLease, RecallServingFrontier,
};
use humaux_domain::affect_read::AffectReadFilter;
use humaux_domain::authority::MemoryId;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TaskId, TenantId, UserId, WorkspaceId};
use humaux_domain::memory::MemoryType;
use humaux_domain::note::NoteKind;
use humaux_domain::subject::SubjectId;
use humaux_projection::serving::StreamFamily;
use humaux_projection::stream::StreamKey;
use humaux_retrieval::{completeness::FreshnessClass, signals::compute_freshness};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::context_repo::{set_authorization_local, visibility_from_row};
use crate::postgres::RuntimeDbPool;
use crate::private_projection_registry::read_private_memory_points_in_txn;
use crate::read_gate::{
    BACKING_CLOSURE_SQL, ReadAuthorization, readable_memory_ids, visibility_readable,
};
use crate::retrieve::{
    OverlayCandidate, lookup_overlay_in_txn, read_lookup_frontier_in_txn,
    refused_evidence_sources_in_txn,
};

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// Re-checks the candidate IDs against the affect source in the caller's authorization snapshot.
pub type AffectMatchReadPort = for<'a, 'tx> fn(
    &'a mut Txn<'tx>,
    Uuid,
    &'a [Uuid],
    &'a AffectReadFilter,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<HashSet<Uuid>, sqlx::Error>> + Send + 'a>,
>;

type AffectRead<'a> = (&'a AffectReadFilter, AffectMatchReadPort);

pub(crate) struct CustomerContext {
    excluded_subjects: Vec<Uuid>,
    require_complete_closure: bool,
}

struct SubjectIdentity {
    id: Uuid,
    head: Option<Uuid>,
    customer_root: bool,
    has_role: bool,
}

async fn customer_identities_in_txn(
    txn: &mut Txn<'_>,
    tenant: Uuid,
) -> Result<Vec<SubjectIdentity>, ErrorCode> {
    let rows = sqlx::query_as::<_, (Uuid, Option<Uuid>, bool, bool)>(
        r#"
        WITH RECURSIVE identities(subject_id, head_id) AS (
            SELECT subject_id, subject_id FROM private.subjects
            WHERE tenant_id = $1 AND merged_into IS NULL
            UNION ALL
            SELECT child.subject_id, parent.head_id
            FROM private.subjects child JOIN identities parent ON child.merged_into = parent.subject_id
            WHERE child.tenant_id = $1
        ), customer_roles AS (
            SELECT subject_id FROM private.subject_roles WHERE tenant_id = $1 AND role = 'CUSTOMER'
        ), customers AS (
            SELECT DISTINCT i.head_id FROM identities i JOIN customer_roles r USING (subject_id)
        )
        SELECT s.subject_id, i.head_id, c.head_id IS NOT NULL, r.subject_id IS NOT NULL
        FROM private.subjects s LEFT JOIN identities i USING (subject_id)
        LEFT JOIN customers c ON c.head_id = i.head_id
        LEFT JOIN customer_roles r USING (subject_id)
        WHERE s.tenant_id = $1
        "#,
    )
    .bind(tenant)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(rows
        .into_iter()
        .map(|(id, head, customer_root, has_role)| SubjectIdentity {
            id,
            head,
            customer_root,
            has_role,
        })
        .collect())
}

pub(crate) async fn customer_context_in_txn(
    txn: &mut Txn<'_>,
    tenant: Uuid,
    subjects: &[SubjectId],
) -> Result<Option<CustomerContext>, ErrorCode> {
    if subjects.is_empty() {
        return Ok(None);
    }
    let rows = customer_identities_in_txn(txn, tenant).await?;
    let mut current = None;
    for row in &rows {
        if !subjects.contains(&SubjectId(row.id)) {
            continue;
        }
        let head = row.head.ok_or(ErrorCode::Forbidden)?;
        if row.customer_root
            && current
                .replace(head)
                .is_some_and(|existing| existing != head)
        {
            return Err(ErrorCode::Forbidden);
        }
    }
    Ok(current.map(|head| CustomerContext::for_head(&rows, Some(head))))
}

struct StartupBindingRow {
    target: StartupReferenceTarget,
    title: Option<String>,
    customer: Option<Uuid>,
    identities: Option<Vec<Uuid>>,
    customer_roles: Option<Vec<Uuid>>,
}

pub(crate) async fn startup_customer_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    context: RecallProjectContext,
    declared_subjects: &[SubjectId],
) -> Result<Option<(StartupReferenceTarget, Option<String>, CustomerContext)>, ErrorCode> {
    resolve_startup_customer_in_txn(txn, authorization, context, declared_subjects, None).await
}

async fn resolve_startup_customer_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    context: RecallProjectContext,
    declared_subjects: &[SubjectId],
    missing_target: Option<ErrorCode>,
) -> Result<Option<(StartupReferenceTarget, Option<String>, CustomerContext)>, ErrorCode> {
    let tenant = authorization.tenant_id().0;
    let workspaces: Vec<_> = authorization
        .allowed_workspace_ids()
        .iter()
        .map(|id| id.0)
        .collect();
    let row = sqlx::query(
        r#"
        SELECT target.project_id, t.title, t.task_project_version, t.customer_binding_version,
               b.customer_subject_id, b.identity_subject_ids, b.customer_role_subject_ids,
               (b.task_id IS NULL OR (b.confirmed_project_id = target.project_id
                                    AND b.binding_version = t.customer_binding_version)) IS TRUE AS binding_current
        FROM (SELECT $2::uuid AS task_id, $3::uuid AS project_id) request
        LEFT JOIN coord.tasks t ON t.tenant_id = $1 AND t.task_id = request.task_id
        LEFT JOIN coord.task_customer_bindings b ON b.tenant_id = t.tenant_id AND b.task_id = t.task_id
        CROSS JOIN LATERAL (SELECT COALESCE(t.project_id, request.project_id) AS project_id) target
        WHERE (request.task_id IS NULL OR t.project_id IS NOT NULL)
          AND (request.project_id IS NULL OR request.project_id = target.project_id)
          AND private.declared_project_visible($1, target.project_id, $4)
          AND NOT EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects u
                          WHERE u.tenant_id = $1 AND u.project_id = target.project_id)
        "#,
    )
    .bind(tenant)
    .bind(context.task_id)
    .bind(context.project_id)
    .bind(workspaces)
    .fetch_optional(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let Some(row) = row else {
        return missing_target.map_or(Ok(None), Err);
    };
    if !row.get::<bool, _>("binding_current") {
        return Ok(None);
    }
    let binding = StartupBindingRow {
        target: StartupReferenceTarget {
            project_id: row.get("project_id"),
            task: context.task_id.map(|task_id| StartupTaskVersion {
                task_id,
                project_version: row.get("task_project_version"),
                binding_version: row.get("customer_binding_version"),
            }),
        },
        title: row.get("title"),
        customer: row.get("customer_subject_id"),
        identities: row.get("identity_subject_ids"),
        customer_roles: row.get("customer_role_subject_ids"),
    };
    if binding.customer.is_none() && !declared_subjects.is_empty() {
        return Ok(None);
    }
    let rows = customer_identities_in_txn(txn, tenant).await?;
    if let Some(customer) = binding.customer {
        let identity_scope: HashSet<_> = rows
            .iter()
            .filter(|row| row.head == Some(customer))
            .map(|row| row.id)
            .collect();
        let role_scope: HashSet<_> = rows
            .iter()
            .filter(|row| row.head == Some(customer) && row.has_role)
            .map(|row| row.id)
            .collect();
        if role_scope.is_empty()
            || binding
                .identities
                .unwrap_or_default()
                .into_iter()
                .collect::<HashSet<_>>()
                != identity_scope
            || binding
                .customer_roles
                .unwrap_or_default()
                .into_iter()
                .collect::<HashSet<_>>()
                != role_scope
            || !declared_subjects
                .iter()
                .all(|subject| identity_scope.contains(&subject.0))
        {
            return Ok(None);
        }
    }
    Ok(Some((
        binding.target,
        binding.title,
        CustomerContext {
            require_complete_closure: true,
            ..CustomerContext::for_head(&rows, binding.customer)
        },
    )))
}

impl CustomerContext {
    fn for_head(rows: &[SubjectIdentity], head: Option<Uuid>) -> Self {
        Self {
            excluded_subjects: rows
                .iter()
                .filter_map(|row| {
                    (row.head.is_none() || (row.customer_root && row.head != head))
                        .then_some(row.id)
                })
                .collect(),
            require_complete_closure: false,
        }
    }

    pub(crate) async fn eligible(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
        ids: &[Uuid],
        memory: bool,
    ) -> Result<HashSet<Uuid>, ErrorCode> {
        self.qualify(txn, tenant, ids, memory, true).await
    }

    pub(crate) async fn eligible_context_lane(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
        ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, ErrorCode> {
        self.qualify(txn, tenant, ids, true, false).await
    }

    async fn qualify(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
        ids: &[Uuid],
        memory: bool,
        check_sources: bool,
    ) -> Result<HashSet<Uuid>, ErrorCode> {
        if ids.is_empty() {
            return Ok(HashSet::new());
        }
        let closure = self.read_closure(txn, tenant, ids, memory).await?;
        if self.require_complete_closure && closure.iter().any(|(_, _, verified, _)| !verified) {
            return Err(ErrorCode::Forbidden);
        }
        Ok(closure
            .into_iter()
            .filter_map(|(root, customer, _, source)| {
                (customer && (!check_sources || source)).then_some(root)
            })
            .collect())
    }

    pub(crate) async fn read_closure(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
        ids: &[Uuid],
        memory: bool,
    ) -> Result<Vec<(Uuid, bool, bool, bool)>, ErrorCode> {
        // The lifecycle log retains correction edges even when the predecessor is hidden by RLS.
        // Independent rollup rows are not projection candidates on this route.
        let sql = format!(
            r#"
            {BACKING_CLOSURE_SQL}
            SELECT c.root,
                   bool_and(node.verified AND node.customer_allowed),
                   bool_and(node.verified),
                   bool_and(node.source_allowed)
            FROM closure c
            LEFT JOIN private.memory_records m ON c.is_memory AND m.tenant_id = $1 AND m.memory_id = c.id
            LEFT JOIN private.evidence_objects e ON NOT c.is_memory AND e.tenant_id = $1 AND e.evidence_id = c.id
            CROSS JOIN LATERAL (
                SELECT CASE WHEN c.is_memory THEN
                    m.memory_id IS NOT NULL
                    AND EXISTS (SELECT 1 FROM private.memory_evidence me WHERE me.memory_id = c.id)
                ELSE e.evidence_id IS NOT NULL END AS verified,
                CASE WHEN c.is_memory THEN
                    NOT EXISTS (SELECT 1 FROM private.memory_subjects s
                                WHERE s.tenant_id = $1 AND s.memory_id = c.id AND s.subject_id = ANY($4))
                ELSE
                    NOT EXISTS (SELECT 1 FROM private.evidence_subjects s
                                    WHERE s.tenant_id = $1 AND s.evidence_id = c.id AND s.subject_id = ANY($4))
                END AS customer_allowed,
                (c.is_memory OR COALESCE(e.data_class <> 'SECRET_MATERIAL', false)) AS source_allowed
            ) node
            GROUP BY c.root
            "#,
        );
        sqlx::query_as::<_, (Uuid, bool, bool, bool)>(&sql)
            .bind(tenant)
            .bind(ids)
            .bind(memory)
            .bind(&self.excluded_subjects)
            .fetch_all(&mut **txn)
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)
    }
}

const STARTUP_REFERENCE_IDS_SQL: &str = r#"
        WITH target AS (
            SELECT $3::uuid AS project_id
            WHERE private.declared_project_visible($1, $3, $4)
              AND NOT EXISTS (
                SELECT 1 FROM coord.workspace_unfiled_projects u
                WHERE u.tenant_id = $1 AND u.project_id = $3
              )
        ), current_serves AS (
            SELECT DISTINCT ON (relation_id) src_id, dst_id, valid
            FROM private.project_subject_relations
            WHERE tenant_id = $1 AND relation_kind = 'SERVES'
              AND private.declared_project_visible($1, src_id, $4)
            ORDER BY relation_id, revision DESC
        ), current_owns AS (
            SELECT DISTINCT ON (relation_id) src_id, dst_id, valid
            FROM private.subject_relations
            WHERE tenant_id = $1 AND relation_kind = 'OWNED_BY'
              AND src_id IN (SELECT dst_id FROM current_serves WHERE valid @> now())
            ORDER BY relation_id, revision DESC
        ), project_business AS (
            SELECT DISTINCT serves.src_id AS project_id,
                   CASE subject.kind WHEN 'BUSINESS' THEN subject.subject_id ELSE business.subject_id END AS business_id
            FROM current_serves serves
            JOIN private.subjects subject ON subject.tenant_id = $1 AND subject.subject_id = serves.dst_id
              AND subject.merged_into IS NULL AND subject.kind IN ('BUSINESS', 'BRAND')
            LEFT JOIN current_owns owns ON subject.kind = 'BRAND' AND owns.src_id = subject.subject_id
              AND owns.valid @> now()
            LEFT JOIN private.subjects business ON business.tenant_id = $1 AND business.subject_id = owns.dst_id
              AND business.kind = 'BUSINESS' AND business.merged_into IS NULL
            WHERE serves.valid @> now()
        ), project_match AS (
            SELECT p.project_id,
                   private.read_project_rollup($1, p.project_id, 'PROJECT', $4)
                       #>> '{children,0,channel_key}' AS channel_key,
                   array_agg(p.business_id) AS business_ids
            FROM project_business p WHERE p.business_id IS NOT NULL
            GROUP BY p.project_id
        ), target_subjects AS (
            SELECT DISTINCT ON (relation_id) relation_kind, dst_id, valid
            FROM private.project_subject_relations
            WHERE tenant_id = $1 AND src_id = $3
            ORDER BY relation_id, revision DESC
        )
        SELECT m.memory_id FROM private.memory_records m CROSS JOIN target
        WHERE m.tenant_id = $1 AND m.memory_id = ANY($2)
          AND (
              m.memory_type IN ('LESSON', 'REJECTION') OR m.note_kind = 'fix'
              OR (m.memory_type = 'PROCEDURE' AND (EXISTS (
                  SELECT 1 FROM project_match source
                  JOIN project_match current_project ON current_project.project_id = target.project_id
                  WHERE source.channel_key = current_project.channel_key
                    AND cardinality(source.business_ids) = 1
                    AND source.business_ids = current_project.business_ids
                    AND private.memory_in_project($1, m.memory_id, source.project_id)
              ) OR EXISTS (
                  SELECT 1 FROM private.memory_applicability ap
                  JOIN private.evidence_objects proof ON proof.tenant_id = ap.tenant_id
                    AND proof.evidence_id = ap.decision_evidence_id
                  WHERE ap.tenant_id = $1 AND ap.memory_id = m.memory_id AND ap.status = 'APPROVED'
                    AND ap.qualifiers = '{"implementation_languages":[],"exclusions":[]}'::jsonb
                    AND (ap.scope = 'UNIVERSAL'
                      OR (ap.scope = 'CHANNEL_GENERIC' AND ap.channel_key =
                          (private.read_project_rollup($1, $3, 'PROJECT', $4) #>> '{children,0,channel_key}'))
                      OR (ap.scope = 'PRODUCT_SPECIFIC' AND EXISTS (
                          SELECT 1 FROM target_subjects r
                          JOIN private.subjects s ON s.tenant_id = $1 AND s.subject_id = r.dst_id
                          WHERE r.dst_id = ap.product_subject_id AND r.valid @> now()
                            AND r.relation_kind IN ('TARGETS', 'SERVES')
                            AND s.kind IN ('PRODUCT', 'BRAND') AND s.merged_into IS NULL
                      )))
                    AND (ap.project_scope = 'EXACT' OR (ap.project_scope = 'SUBTREE' AND EXISTS (
                        SELECT 1 FROM private.project_ancestors($1, $3, $4) ancestor
                        WHERE private.memory_in_project($1, m.memory_id, ancestor.project_id)
                    )))
                    AND proof.data_class <> 'SECRET_MATERIAL'
                    AND NOT EXISTS (
                        SELECT 1 FROM ops.outbox ob JOIN projection.stream_log sl
                          ON sl.tenant_id = ob.tenant_id AND sl.commit_seq = ob.commit_seq
                        WHERE ob.tenant_id = $1 AND ob.evidence_id = proof.evidence_id
                          AND sl.state = 'TOMBSTONED'
                    )
              )))
          )
        "#;

pub(crate) async fn startup_reference_ids_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    project_id: Uuid,
    ids: &[Uuid],
) -> Result<HashSet<Uuid>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let workspaces: Vec<_> = authorization
        .allowed_workspace_ids()
        .iter()
        .map(|id| id.0)
        .collect();
    let qualified = sqlx::query_scalar(STARTUP_REFERENCE_IDS_SQL)
        .bind(authorization.tenant_id().0)
        .bind(ids)
        .bind(project_id)
        .bind(workspaces)
        .fetch_all(&mut **txn)
        .await?;
    Ok(qualified.into_iter().collect())
}

struct CrossBusinessReadTarget {
    authorization: AuthorizationScope,
    task: StartupReferenceTarget,
    customer: CustomerContext,
    lease: CrossBusinessTaskLease,
}

async fn cross_business_lookup_target(
    txn: &mut Txn<'_>,
    lookup: &CrossBusinessLookup<'_>,
    expected_lease: Option<CrossBusinessTaskLease>,
) -> Result<Option<CrossBusinessReadTarget>, ErrorCode> {
    let authorization = lookup.authorization.narrow(lookup.workspace)?;
    if authorization.user_id().is_none() {
        return Err(ErrorCode::Forbidden);
    }
    set_authorization_local(txn, &authorization).await?;
    let principal = authorization.principal();
    let (run_id, fencing_token) = sqlx::query_as::<_, (Uuid, i64)>(
        "SELECT run.task_run_id, run.fencing_token
           FROM coord.task_runs run
           JOIN coord.tasks task USING (tenant_id, task_id)
          WHERE run.tenant_id = $1 AND run.task_id = $2 AND run.lease_owner = $3
            AND run.finished_at IS NULL AND run.lease_expires_at > clock_timestamp()
            AND run.fencing_token = task.fencing_seq",
    )
    .bind(authorization.tenant_id().0)
    .bind(lookup.task_id)
    .bind(principal.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?
    .ok_or(ErrorCode::Forbidden)?;
    let lease = CrossBusinessTaskLease {
        principal,
        run_id,
        fencing_token,
    };
    if expected_lease.is_some_and(|expected| expected != lease) {
        return Err(ErrorCode::Forbidden);
    }
    let resolved = resolve_startup_customer_in_txn(
        txn,
        &authorization,
        RecallProjectContext {
            project_id: None,
            task_id: Some(lookup.task_id),
        },
        lookup.declared_subjects,
        Some(ErrorCode::Forbidden),
    )
    .await?;
    Ok(resolved.map(|(task, _, customer)| CrossBusinessReadTarget {
        authorization,
        task,
        customer,
        lease,
    }))
}

async fn cross_business_sources_in_txn(
    txn: &mut Txn<'_>,
    lookup: &CrossBusinessLookup<'_>,
    target: &CrossBusinessReadTarget,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, bool>, ErrorCode> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let readable = final_memory_ids_in_txn(txn, &target.authorization, ids).await?;
    let declared: Vec<_> = lookup
        .declared_subjects
        .iter()
        .map(|subject| subject.0)
        .collect();
    let rows = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT memory_id, mask_source
           FROM private.explicit_experience_sources($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(target.authorization.tenant_id().0)
    .bind(target.lease.principal.0)
    .bind(lookup.workspace.0)
    .bind(lookup.task_id)
    .bind(target.lease.run_id)
    .bind(target.lease.fencing_token)
    .bind(declared)
    .bind(readable)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(rows.into_iter().collect())
}

pub(crate) struct ExperienceSource {
    pub(crate) project: Option<String>,
    pub(crate) business: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) technical: bool,
}

type ReadExperienceSources = for<'a, 'tx> fn(
    &'a mut Txn<'tx>,
    &'a AuthorizationScope,
    WorkspaceId,
    &'a [Uuid],
) -> humaux_application::recall_read::BoxFuture<
    'a,
    Result<HashMap<Uuid, ExperienceSource>, sqlx::Error>,
>;

#[derive(Clone, Copy)]
pub struct ExperienceSourceReader(pub(crate) ReadExperienceSources);

pub type ExperienceReaderFactory =
    for<'a> fn(&'a RuntimeDbPool, ExperienceSourceReader) -> PostgresExperienceReader<'a>;

pub struct PostgresExperienceReader<'a> {
    pool: &'a RuntimeDbPool,
    source_reader: ExperienceSourceReader,
}

impl<'a> PostgresExperienceReader<'a> {
    pub const FACTORY: ExperienceReaderFactory =
        |pool, source_reader| PostgresExperienceReader::new(pool, source_reader);

    pub fn new(pool: &'a RuntimeDbPool, source_reader: ExperienceSourceReader) -> Self {
        Self {
            pool,
            source_reader,
        }
    }
}

async fn cross_business_closure_in_txn(
    txn: &mut Txn<'_>,
    customer: &CustomerContext,
    tenant: Uuid,
    ids: &[Uuid],
    memory: bool,
) -> Result<HashSet<Uuid>, ErrorCode> {
    Ok(customer
        .read_closure(txn, tenant, ids, memory)
        .await?
        .into_iter()
        .filter_map(|(id, allowed, verified, visible)| {
            (allowed && verified && visible).then_some(id)
        })
        .collect())
}

impl RuntimeDbPool {
    async fn begin_cross_business_read(&self) -> Result<Txn<'_>, ErrorCode> {
        // dep: PostgreSQL(role_gateway) — ADR-0096 uses separate candidate and final snapshots.
        let mut txn = self
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *txn)
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(txn)
    }
}

#[async_trait::async_trait]
impl CrossBusinessReferenceReadPort for PostgresExperienceReader<'_> {
    async fn qualify_indexed_references(
        &self,
        lookup: &CrossBusinessLookup<'_>,
        route: &CrossBusinessIndexRoute<'_>,
    ) -> Result<Option<CrossBusinessIndexedCandidates>, ErrorCode> {
        let mut txn = self.pool.begin_cross_business_read().await?;
        let target = cross_business_lookup_target(&mut txn, lookup, None).await?;
        let frontier = if let Some(token) = route.consistency_token {
            let authorization = lookup.authorization.narrow(lookup.workspace)?;
            read_lookup_frontier_in_txn(
                &mut txn,
                token,
                &authorization,
                route.family,
                route.projection_version,
            )
            .await?
        } else {
            None
        };
        let Some(target) = target else {
            if route.consistency_token.is_some() {
                return Err(ErrorCode::ProjectionLag);
            }
            return Ok(None);
        };
        let points = if let Some(projection_version) = route.projection_version {
            read_private_memory_points_in_txn(
                &mut txn,
                &target.authorization,
                route.family,
                projection_version,
                route.embedding_version,
                None,
            )
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?
        } else {
            Vec::new()
        };
        let ids: Vec<_> = points
            .iter()
            .map(|point| point.memory_id.0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let sources = cross_business_sources_in_txn(&mut txn, lookup, &target, &ids).await?;
        txn.commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(Some(CrossBusinessIndexedCandidates {
            frontier,
            point_to_memory: points
                .into_iter()
                .filter(|point| sources.contains_key(&point.memory_id.0))
                .map(|point| (point.point_id.as_uuid(), point.memory_id.0))
                .collect(),
            candidates: CrossBusinessCandidates {
                target: target.task,
                task_lease: target.lease,
                eligible_ids: sources.into_keys().collect(),
            },
        }))
    }

    async fn qualify_before_ranking(
        &self,
        lookup: &CrossBusinessLookup<'_>,
        memory_ids: &[Uuid],
    ) -> Result<Option<CrossBusinessCandidates>, ErrorCode> {
        let mut txn = self.pool.begin_cross_business_read().await?;
        let Some(target) = cross_business_lookup_target(&mut txn, lookup, None).await? else {
            return Ok(None);
        };
        let sources = cross_business_sources_in_txn(&mut txn, lookup, &target, memory_ids).await?;
        txn.commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(Some(CrossBusinessCandidates {
            target: target.task,
            task_lease: target.lease,
            eligible_ids: sources.into_keys().collect(),
        }))
    }

    async fn read_ranked_references(
        &self,
        lookup: &CrossBusinessLookup<'_>,
        candidates: &CrossBusinessCandidates,
        ranked_ids: &[Uuid],
    ) -> Result<Vec<CrossBusinessReference>, ErrorCode> {
        self.read_cross_business_ranked(lookup, candidates, ranked_ids, None)
            .await
    }

    async fn read_ranked_indexed_references(
        &self,
        lookup: &CrossBusinessLookup<'_>,
        route: &CrossBusinessIndexRoute<'_>,
        batch: &CrossBusinessIndexedCandidates,
        ranked_ids: &[Uuid],
    ) -> Result<Vec<CrossBusinessReference>, ErrorCode> {
        let strict = route.consistency_token.map(|token| {
            let frontier = batch
                .frontier
                .clone()
                .filter(|_| !batch.point_to_memory.is_empty());
            (token, route.family, frontier)
        });
        self.read_cross_business_ranked(lookup, &batch.candidates, ranked_ids, strict)
            .await
    }
}

impl PostgresExperienceReader<'_> {
    async fn read_cross_business_ranked(
        &self,
        lookup: &CrossBusinessLookup<'_>,
        candidates: &CrossBusinessCandidates,
        ranked_ids: &[Uuid],
        strict: Option<(&str, &StreamFamily, Option<RecallServingFrontier>)>,
    ) -> Result<Vec<CrossBusinessReference>, ErrorCode> {
        let mut txn = self.pool.begin_cross_business_read().await?;
        let Some(target) =
            cross_business_lookup_target(&mut txn, lookup, Some(candidates.task_lease))
                .await?
                .filter(|current| current.task == candidates.target)
        else {
            if strict.is_some() {
                return Err(ErrorCode::ProjectionLag);
            }
            return Ok(Vec::new());
        };
        let ranked: Vec<_> = dedup(ranked_ids.iter().copied())
            .into_iter()
            .filter(|id| candidates.eligible_ids.contains(id))
            .collect();
        let sources = cross_business_sources_in_txn(&mut txn, lookup, &target, &ranked).await?;
        if let Some((token, family, frontier)) = strict {
            let overlay =
                lookup_overlay_in_txn(&mut txn, token, &target.authorization, family, frontier)
                    .await?;
            let tenant = target.authorization.tenant_id().0;
            let evidence = dedup(overlay.iter().map(|entry| entry.evidence_id));
            let eligible_evidence =
                cross_business_closure_in_txn(&mut txn, &target.customer, tenant, &evidence, false)
                    .await?;
            let uncovered = dedup(
                overlay
                    .into_iter()
                    .filter(|entry| eligible_evidence.contains(&entry.evidence_id))
                    .flat_map(|entry| entry.memory_ids)
                    .filter(|id| !sources.contains_key(id)),
            );
            // ADR-0134: an unranked eligible write cannot be certified by a later index read.
            if !cross_business_sources_in_txn(&mut txn, lookup, &target, &uncovered)
                .await?
                .is_empty()
            {
                return Err(ErrorCode::ProjectionLag);
            }
        }
        let displayable: Vec<_> = sources
            .iter()
            .filter_map(|(&id, &mask_source)| (!mask_source).then_some(id))
            .collect();
        let mut display = (self.source_reader.0)(
            &mut txn,
            &target.authorization,
            lookup.workspace,
            &displayable,
        )
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        let ids: Vec<_> = sources.keys().copied().collect();
        let mut texts: HashMap<_, _> = sqlx::query_as::<_, (Uuid, String, OffsetDateTime)>(
            "SELECT m.memory_id, t.body, m.created_at
            FROM private.memory_records m JOIN private.memory_text_v t USING (tenant_id, memory_id)
            WHERE m.tenant_id = $1 AND m.memory_id = ANY($2) AND NULLIF(btrim(t.body), '') IS NOT NULL",
        )
        .bind(target.authorization.tenant_id().0)
        .bind(ids)
        .fetch_all(&mut *txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
        .into_iter()
        .map(|(id, excerpt, recorded_at)| (id, (excerpt, recorded_at)))
        .collect();
        txn.commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(ranked
            .into_iter()
            .filter_map(|id| {
                let (mut excerpt, recorded_at) = texts.remove(&id)?;
                let (mut source_project, mut source_business) = (None, None);
                if let Some(source) = display.remove(&id) {
                    source_project = source.project;
                    source_business = source.business;
                    let mut context = Vec::new();
                    if let Some(channel) = source.channel {
                        context.push(format!("渠道：{channel}"));
                    }
                    if source.technical {
                        context.push("领域：技术".to_owned());
                    }
                    if !context.is_empty() {
                        excerpt = format!("来源上下文 · {}\n{excerpt}", context.join(" · "));
                    }
                }
                Some(CrossBusinessReference {
                    excerpt,
                    recorded_at,
                    source_project,
                    source_business,
                    verification: "未核验",
                })
            })
            .collect())
    }
}

use humaux_application::recall_read::{
    ItemFreshness, MaterializationSnapshot, MaterializedBodies, MaterializedItem,
    RecallProjectContext, StartupReferenceTarget, StartupTaskVersion,
};

fn item_freshness(row: &sqlx::postgres::PgRow) -> Result<ItemFreshness, ErrorCode> {
    let kind: String = row
        .try_get("memory_type")
        .map_err(|_| ErrorCode::Internal)?;
    let kind = MemoryType::parse_wire(&kind).ok_or(ErrorCode::Internal)?;
    let evidence: Option<OffsetDateTime> = row
        .try_get("latest_evidence_at")
        .map_err(|_| ErrorCode::Internal)?;
    let now: OffsetDateTime = row
        .try_get("freshness_now")
        .map_err(|_| ErrorCode::Internal)?;
    let signal = compute_freshness(kind, evidence.map(Into::into), now.into(), None, None);
    Ok(ItemFreshness {
        class: signal.class,
        policy_id: Some(signal.policy_id),
        policy_version: Some(signal.policy_version),
        latest_evidence_at: evidence
            .map(|at| {
                at.format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_| ErrorCode::Internal)
            })
            .transpose()?,
        state_age_seconds: signal.state_age_seconds,
    })
}

// §21.5 / ADR-0111 D-C: non-Memory items have no per-MemoryType policy.
fn overlay_freshness(row: &sqlx::postgres::PgRow) -> Result<ItemFreshness, ErrorCode> {
    let evidence: Option<OffsetDateTime> = row
        .try_get("occurred_at")
        .map_err(|_| ErrorCode::Internal)?;
    let now: OffsetDateTime = row
        .try_get("freshness_now")
        .map_err(|_| ErrorCode::Internal)?;
    Ok(ItemFreshness {
        class: FreshnessClass::Unknown,
        policy_id: None,
        policy_version: None,
        latest_evidence_at: evidence
            .map(|at| {
                at.format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_| ErrorCode::Internal)
            })
            .transpose()?,
        state_age_seconds: evidence.and_then(|at| u64::try_from((now - at).whole_seconds()).ok()),
    })
}

fn dedup<T: std::hash::Hash + Eq + Copy>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(*item))
        .collect()
}

fn effective_authorization(
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    key: &StreamKey,
) -> Result<AuthorizationScope, ErrorCode> {
    if key.tenant_id != authorization.tenant_id()
        || expected_family.tenant_id != authorization.tenant_id()
        || key.tenant_id != expected_family.tenant_id
        || key.scope_kind != expected_family.scope_kind
        || key.scope_id != expected_family.scope_id
        || key.domain != expected_family.domain
        || key.projection_kind != expected_family.projection_kind
    {
        return Err(ErrorCode::Forbidden);
    }
    match key.scope_kind.as_str() {
        "tenant" if key.scope_id == authorization.tenant_id().0 => Ok(authorization.clone()),
        "workspace" => authorization.narrow(WorkspaceId(key.scope_id)),
        _ => Err(ErrorCode::Forbidden),
    }
}

/// [`Lifecycle::sql`]'s text. `{t}` = the `memory_records` alias, `{s}` = the bound `text[]` of statuses,
/// `{a}` = the bound archive mode. Each status keeps its §59.1 G59-4 pairing with `superseded_by`; an unknown
/// archive mode matches nothing (fail-closed).
// ponytail: the archive CASE on a bound parameter may defeat the `archived_at IS NULL` partial index under generic
// plans (ADR-0067 D-J2 "Possible plan cost"), split per-mode statements or force a custom plan when the
// `enumerate_scale` bar regresses.
const LIFECYCLE_SQL: &str = "((({t}.status = 'active' AND {t}.superseded_by IS NULL \
        AND 'active' = ANY(${s}::text[])) \
     OR ({t}.status = 'superseded' AND {t}.superseded_by IS NOT NULL \
        AND 'superseded' = ANY(${s}::text[]))) \
    AND (CASE ${a}::text WHEN 'exclude' THEN {t}.archived_at IS NULL \
                         WHEN 'only' THEN {t}.archived_at IS NOT NULL \
                         WHEN 'include' THEN true \
                         ELSE false END))";

/// The selection as one SQL conjunct over `alias`, with the statuses bound at `$first` and the archive mode at
/// `$first + 1` ([`Self::status_wires`], [`Self::archive_wire`]). `alias` is server-owned text, never input.
pub(crate) fn lifecycle_sql(alias: &str, first: u8) -> String {
    LIFECYCLE_SQL
        .replace("{t}", alias)
        .replace("{s}", &first.to_string())
        .replace("{a}", &(first + 1).to_string())
}

/// Returns only Memory ids that may enter a final materialization in this transaction.
///
/// This is the shared final eligibility gate: `can_read`, lifecycle, secret backing sources,
/// and tombstoned backing Evidence. It deliberately returns ids rather than content so callers
/// creating a snapshot manifest do not load and discard every Memory body. Current versions only
/// ([`Lifecycle::CURRENT`]): the recall/context face of the gate takes no selection (ADR-0067 D-J2).
pub(crate) async fn final_memory_ids_in_txn(
    txn: &mut Txn<'_>,
    authorization: &impl ReadAuthorization,
    candidates: &[Uuid],
) -> Result<Vec<Uuid>, ErrorCode> {
    final_memory_ids_about_in_txn(
        txn,
        authorization.read_gate_scope(),
        candidates,
        Lifecycle::CURRENT,
        &[],
        None,
    )
    .await
}

/// [`final_memory_ids_in_txn`] plus the §6.1.3 / ADR-0029 D-A subject re-check: when
/// `subject_ids` is non-empty, only memories linked (`private.memory_subjects`, read under the
/// caller's RLS) to at least one of them survive. Qdrant's `subject_ids` payload prefilter is
/// never trusted on its own — this is the authoritative membership test, in the same shared
/// gate the [`Lifecycle`] selection lives in. Empty `subject_ids` = no subject narrowing.
///
/// §8.5.1 / ADR-0030 D-D: `affect` is the explicit affect query, re-checked here per annotation
/// on the read-time effective intensity (Qdrant's flat-array prefilter is an over-approximation
/// across annotations and cannot compute decay). ONE extra round trip for the whole candidate
/// set (`affect_repo::AFFECTS_FOR_MEMORIES_SQL`), never a per-row query. `None` = unscoped.
///
/// ADR-0067 D-J2: `lifecycle` is the read's typed selection (recall/context reach this gate only through
/// [`final_memory_ids_in_txn`] / [`materialize_final_bodies_about_in_txn`], which pass [`Lifecycle::CURRENT`]).
/// `revoked`/`expired` (L-6), secret backing and tombstoned Evidence stay excluded under every selection.
pub(crate) async fn final_memory_ids_about_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    candidates: &[Uuid],
    lifecycle: Lifecycle,
    subject_ids: &[SubjectId],
    affect: Option<AffectRead<'_>>,
) -> Result<Vec<Uuid>, ErrorCode> {
    final_memory_ids_with_readable_in_txn(
        txn,
        authorization,
        candidates,
        lifecycle,
        subject_ids,
        affect,
    )
    .await
    .map(|(survivors, _)| survivors)
}

/// ADR-0071 D-C: the `can_read` set ([`readable_memory_ids`]) the shared final gate computed over its candidates,
/// in the caller's transaction. Only [`final_memory_ids_with_readable_in_txn`] constructs it, so a census handed one
/// narrows by a set the gate itself produced — never by an arbitrary id list.
pub struct GateReadable(HashSet<Uuid>);

impl GateReadable {
    /// Whether the gate found `memory_id` readable.
    pub(crate) fn contains(&self, memory_id: &Uuid) -> bool {
        self.0.contains(memory_id)
    }
}

/// [`final_memory_ids_about_in_txn`], also handing back the [`GateReadable`] set it computed over `candidates`.
/// ADR-0071 D-C: `memory.enumerate`'s mint passes it to its §22.1 census, whose candidates are a subset of these in
/// the same snapshot.
pub(crate) async fn final_memory_ids_with_readable_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    candidates: &[Uuid],
    lifecycle: Lifecycle,
    subject_ids: &[SubjectId],
    affect: Option<AffectRead<'_>>,
) -> Result<(Vec<Uuid>, GateReadable), ErrorCode> {
    let readable = readable_memory_ids(txn, authorization, candidates).await?;
    let subject_filter: Option<Vec<Uuid>> =
        (!subject_ids.is_empty()).then(|| subject_ids.iter().map(|s| s.0).collect());
    // $1 tenant, $2 candidates, $3 subject filter, $4/$5 the ADR-0067 D-J2 lifecycle (statuses, archive mode).
    let sql = format!(
        r#"
        SELECT m.memory_id
        FROM private.memory_records AS m
        WHERE m.tenant_id = $1
          AND m.memory_id = ANY($2)
          -- ADR-0067 D-J2 (Q3/ADR-0024 D-C for the archive mode): one bound lifecycle selection.
          AND {lifecycle}
          -- §6.1.3/ADR-0029 D-A: subject any-of re-check (NULL = not subject-scoped).
          AND ($3::uuid[] IS NULL OR EXISTS (
              SELECT 1
              FROM private.memory_subjects AS ms
              WHERE ms.tenant_id = m.tenant_id
                AND ms.memory_id = m.memory_id
                AND ms.subject_id = ANY($3::uuid[])
          ))
          -- ADR-0071 D-A: the secret-backed and the tombstoned memories among the candidates, each one uncorrelated
          -- set the planner hashes once (`memory_evidence.memory_id` is NOT NULL, so NOT IN is the exact anti-join).
          -- Both are bounded by $2, so a small read never pays for the tenant's whole history; the tenant legs bind
          -- $1, which `m.tenant_id = $1` above already fixes.
          AND m.memory_id NOT IN (
              SELECT me.memory_id
              FROM private.memory_evidence AS me
              JOIN private.evidence_objects AS source
                ON source.evidence_id = me.evidence_id
               AND source.tenant_id = $1
              WHERE me.memory_id = ANY($2)
                AND source.data_class = 'SECRET_MATERIAL'
          )
          AND m.memory_id NOT IN (
              SELECT me.memory_id
              FROM private.memory_evidence AS me
              JOIN ops.outbox AS ob
                ON ob.tenant_id = $1
               AND ob.evidence_id = me.evidence_id
              JOIN projection.stream_log AS sl
                ON sl.tenant_id = ob.tenant_id
               AND sl.commit_seq = ob.commit_seq
              WHERE me.memory_id = ANY($2)
                AND sl.state = 'TOMBSTONED'
          )
        "#,
        lifecycle = lifecycle_sql("m", 4),
    );
    let rows = sqlx::query(&sql)
        .bind(authorization.tenant_id().0)
        .bind(candidates)
        .bind(subject_filter)
        .bind(lifecycle.status_wires())
        .bind(lifecycle.archive_wire())
        .fetch_all(&mut **txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let eligible = rows
        .into_iter()
        .map(|row| row.try_get("memory_id").map_err(|_| ErrorCode::Internal))
        .collect::<Result<HashSet<Uuid>, ErrorCode>>()?;
    let mut survivors: Vec<Uuid> = candidates
        .iter()
        .filter(|id| readable.contains(id) && eligible.contains(id))
        .copied()
        .collect();
    if let Some((filter, read_matching)) = affect {
        let matching = read_matching(txn, authorization.tenant_id().0, &survivors, filter)
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        survivors.retain(|id| matching.contains(id));
    }
    Ok((survivors, GateReadable(readable)))
}

async fn load_memories(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    candidates: &[Uuid],
    lifecycle: Lifecycle,
    subject_ids: &[SubjectId],
    affect: Option<AffectRead<'_>>,
    customer: Option<&CustomerContext>,
) -> Result<Vec<(Uuid, serde_json::Value, ItemFreshness)>, ErrorCode> {
    let mut eligible = final_memory_ids_about_in_txn(
        txn,
        authorization,
        candidates,
        lifecycle,
        subject_ids,
        affect,
    )
    .await?;
    if let Some(customer) = customer {
        let qualified = customer
            .eligible(txn, authorization.tenant_id().0, &eligible, true)
            .await?;
        eligible.retain(|id| qualified.contains(id));
    }
    // ADR-0085 D-A (M07 D1): the two text keys are resolved by `private.memory_text_v`, the one place a Memory's text
    // is resolved; every other key stays the row's own. A non-object `content` (the `memory.correct` bare-string
    // shape) has no text keys to replace and is returned unchanged; the view resolves none for it either.
    let rows = sqlx::query(
        r#"
        SELECT m.memory_id, m.content, mt.title, mt.body, m.memory_type,
               backing.latest_evidence_at, CURRENT_TIMESTAMP AS freshness_now
        FROM private.memory_records AS m
        LEFT JOIN private.memory_text_v AS mt
          ON mt.tenant_id = m.tenant_id
         AND mt.memory_id = m.memory_id
        -- §9 / ADR-0111: bounded by returned ids; missing Evidence time remains unknown.
        LEFT JOIN LATERAL (
            SELECT max(source.occurred_at) AS latest_evidence_at
            FROM private.memory_evidence AS me
            JOIN private.evidence_objects AS source
              ON source.evidence_id = me.evidence_id AND source.tenant_id = m.tenant_id
            WHERE me.memory_id = m.memory_id
        ) AS backing ON true
        WHERE m.tenant_id = $1
          AND m.memory_id = ANY($2)
        "#,
    )
    .bind(authorization.tenant_id().0)
    .bind(&eligible)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let mut values = HashMap::with_capacity(rows.len());
    for row in rows {
        let memory_id: Uuid = row.try_get("memory_id").map_err(|_| ErrorCode::Internal)?;
        let mut content: serde_json::Value =
            row.try_get("content").map_err(|_| ErrorCode::Internal)?;
        let title: Option<String> = row.try_get("title").map_err(|_| ErrorCode::Internal)?;
        let body: Option<String> = row.try_get("body").map_err(|_| ErrorCode::Internal)?;
        if let Some(object) = content.as_object_mut() {
            // No fallback to the row's own keys (ADR-0085 D-A): a NULL from the view means no text, so the key is
            // absent rather than the base column resurfacing.
            match title {
                Some(title) => {
                    object.insert("title".to_owned(), serde_json::Value::String(title));
                }
                None => {
                    object.remove("title");
                }
            }
            match body {
                Some(body) => {
                    object.insert("key_claim".to_owned(), serde_json::Value::String(body));
                }
                None => {
                    object.remove("key_claim");
                }
            }
        }
        values.insert(memory_id, (content, item_freshness(&row)?));
    }
    eligible
        .into_iter()
        .map(|id| {
            values
                .remove(&id)
                .map(|(content, freshness)| (id, content, freshness))
                .ok_or(ErrorCode::Internal)
        })
        .collect::<Result<_, _>>()
}

struct RecheckedOverlay {
    freshness: ItemFreshness,
    evidence_id: Uuid,
    stream_seq: i64,
    projection_state: ProcessingState,
    temporary_state: Option<ProcessingState>,
    evidence_kind: String,
    payload: Option<serde_json::Value>,
    linked_memory_ids: Vec<Uuid>,
}

#[derive(Clone, Copy)]
enum OverlayScope {
    Recall,
    Context(Option<TaskId>),
}

const OVERLAY_SQL: &str = r#"
        WITH requested(stream_seq, evidence_id) AS (
            SELECT * FROM UNNEST($7::bigint[], $8::uuid[])
        )
        SELECT sl.stream_seq,
               sl.state,
               ob.evidence_id,
               eo.evidence_kind,
               eo.visibility_class,
               eo.visibility_user_id,
               eo.visibility_workspace_id,
               CASE WHEN eo.evidence_kind = 'EVENT' THEN eo.occurred_at END AS occurred_at,
               CURRENT_TIMESTAMP AS freshness_now,
               distill.evidence_processing_state,
               event.payload
        FROM projection.stream_log AS sl
        JOIN ops.outbox AS ob
          ON ob.tenant_id = sl.tenant_id
         AND ob.commit_seq = sl.commit_seq
        JOIN requested AS requested
          ON requested.stream_seq = sl.stream_seq
         AND requested.evidence_id = ob.evidence_id
        JOIN private.evidence_objects AS eo
          ON eo.evidence_id = ob.evidence_id
         AND eo.tenant_id = sl.tenant_id
        LEFT JOIN LATERAL (
            SELECT CASE
                     WHEN intake.status = 'PROCESSING' THEN 'PROCESSING'
                     WHEN intake.status = 'PENDING' THEN CASE
                       WHEN job.status = 'WAITING_KEY' THEN 'WAITING_KEY'
                       WHEN job.status = 'RETRY_WAIT'
                         OR (job.status = 'PENDING' AND job.next_retry_at > CURRENT_TIMESTAMP)
                       THEN 'RETRY_WAIT'
                       ELSE 'ISSUED'
                     END
                   END AS evidence_processing_state
            FROM ops.outbox AS intake
            JOIN projection.stream_log AS original
              ON original.tenant_id = intake.tenant_id
             AND original.commit_seq = intake.commit_seq
             AND original.stream_seq = intake.stream_seq
            LEFT JOIN ops.jobs AS job
              ON job.tenant_id = intake.tenant_id
             AND job.job_type = 'DERIVED_DISTILL'
             AND job.idempotency_key = 'derived-work:DERIVED_DISTILL:' || intake.evidence_id::text
            WHERE $11
              AND intake.tenant_id = eo.tenant_id
              AND intake.evidence_id = eo.evidence_id
              AND intake.event_type = 'EVIDENCE_ACCEPTED'
              AND original.scope_kind = sl.scope_kind
              AND original.scope_id = sl.scope_id
              AND original.domain = sl.domain
              AND original.projection_kind = sl.projection_kind
              AND original.projection_version = sl.projection_version
              AND original.stream_seq <= sl.stream_seq
              AND original.state <> 'TOMBSTONED'
            ORDER BY original.stream_seq
            LIMIT 1
        ) AS distill ON true
        LEFT JOIN private.events AS event ON event.event_id = eo.evidence_id
        WHERE sl.tenant_id = $1
          AND sl.scope_kind = $2
          AND sl.scope_id = $3
          AND sl.domain = $4
          AND sl.projection_kind = $5
          AND sl.projection_version = $6
          AND sl.state <> 'TOMBSTONED'
          AND eo.data_class <> 'SECRET_MATERIAL'
          -- §6.1.3/ADR-0029 D-A: subject any-of re-check for the overlay (NULL = not scoped).
          AND ($9::uuid[] IS NULL OR EXISTS (
              SELECT 1
              FROM private.evidence_subjects AS es
              WHERE es.tenant_id = eo.tenant_id
                AND es.evidence_id = eo.evidence_id
                AND es.subject_id = ANY($9::uuid[])
          ))
          -- ADR-0138: the immutable association witnesses task admission at write time.
          AND ($10::uuid IS NULL OR EXISTS (
              SELECT 1
              FROM private.evidence_task_runs AS association
              JOIN coord.task_runs AS run
                ON run.tenant_id = association.tenant_id
               AND run.task_run_id = association.task_run_id
              JOIN coord.tasks AS task
                ON task.tenant_id = run.tenant_id AND task.task_id = run.task_id
              WHERE association.tenant_id = eo.tenant_id
                AND association.evidence_id = eo.evidence_id
                AND run.task_id = $10
                AND ($2 <> 'workspace'
                     OR private.declared_project_visible(task.tenant_id, task.project_id, ARRAY[$3]::uuid[]))
          ))
        ORDER BY sl.stream_seq, ob.evidence_id
        "#;

pub(crate) async fn context_customer_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    task: Option<TaskId>,
) -> Result<CustomerContext, ErrorCode> {
    // ADR-0141: only a current M18 binding opens customer scope. Ineligible roots
    // are omitted individually so they cannot displace verified Context material.
    if let Some(task) = task
        && let Some((_, _, mut customer)) = startup_customer_in_txn(
            txn,
            authorization,
            RecallProjectContext {
                task_id: Some(task.0),
                project_id: None,
            },
            &[],
        )
        .await?
    {
        customer.require_complete_closure = false;
        return Ok(customer);
    }
    let identities = customer_identities_in_txn(txn, authorization.tenant_id().0).await?;
    Ok(CustomerContext::for_head(&identities, None))
}

/// Re-checks the RYW overlay under the caller's RLS snapshot. `subject_ids` (§6.1.3 / ADR-0029
/// D-A) is the same any-of scope the memory gate applies: when non-empty, an overlay Evidence
/// rides in only if `private.evidence_subjects` declares it about one of those subjects —
/// otherwise a subject-scoped recall carrying a consistency_token would return the raw body of
/// a just-written Evidence about someone else as `temporary_evidence`. Applied here, in the one
/// overlay loader, so every caller of the shared gate inherits it.
async fn load_overlay(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    key: &StreamKey,
    input: &[OverlayCandidate],
    subject_ids: &[SubjectId],
    scope: OverlayScope,
    customer: Option<&CustomerContext>,
) -> Result<Vec<RecheckedOverlay>, ErrorCode> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut requested = dedup(input.iter().map(|item| (item.stream_seq, item.evidence_id)));
    if let Some(customer) = customer {
        let evidence_ids = dedup(requested.iter().map(|(_, id)| *id));
        let qualified = customer
            .eligible(txn, authorization.tenant_id().0, &evidence_ids, false)
            .await?;
        requested.retain(|(_, id)| qualified.contains(id));
    }
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let subject_filter: Option<Vec<Uuid>> =
        (!subject_ids.is_empty()).then(|| subject_ids.iter().map(|s| s.0).collect());
    let seqs = requested.iter().map(|(seq, _)| *seq).collect::<Vec<_>>();
    let evidence_ids = requested.iter().map(|(_, id)| *id).collect::<Vec<_>>();
    let task_id = match scope {
        OverlayScope::Recall | OverlayScope::Context(None) => None,
        OverlayScope::Context(Some(task)) => Some(task.0),
    };
    let rows = sqlx::query(OVERLAY_SQL)
        .bind(key.tenant_id.0)
        .bind(&key.scope_kind)
        .bind(key.scope_id)
        .bind(&key.domain)
        .bind(&key.projection_kind)
        .bind(&key.projection_version)
        .bind(seqs)
        .bind(evidence_ids)
        .bind(subject_filter)
        .bind(task_id)
        .bind(matches!(scope, OverlayScope::Context(_)))
        .fetch_all(&mut **txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let visibility = visibility_from_row(&row)?;
        if !visibility_readable(authorization, &visibility) {
            continue;
        }
        let state: String = row.try_get("state").map_err(|_| ErrorCode::Internal)?;
        let projection_state = ProcessingState::parse(&state).map_err(|_| ErrorCode::Internal)?;
        let temporary_state = match scope {
            OverlayScope::Recall => Some(projection_state),
            OverlayScope::Context(_) => {
                let state: Option<String> = row
                    .try_get("evidence_processing_state")
                    .map_err(|_| ErrorCode::Internal)?;
                state
                    .as_deref()
                    .map(ProcessingState::parse)
                    .transpose()
                    .map_err(|_| ErrorCode::Internal)?
            }
        };
        out.push(RecheckedOverlay {
            freshness: overlay_freshness(&row)?,
            evidence_id: row
                .try_get("evidence_id")
                .map_err(|_| ErrorCode::Internal)?,
            stream_seq: row.try_get("stream_seq").map_err(|_| ErrorCode::Internal)?,
            projection_state,
            temporary_state,
            evidence_kind: row
                .try_get("evidence_kind")
                .map_err(|_| ErrorCode::Internal)?,
            payload: row.try_get("payload").map_err(|_| ErrorCode::Internal)?,
            linked_memory_ids: Vec::new(),
        });
    }
    let evidence_ids = out.iter().map(|item| item.evidence_id).collect::<Vec<_>>();
    let mut links = load_links(txn, authorization, &evidence_ids).await?;
    for item in &mut out {
        item.linked_memory_ids = links.remove(&item.evidence_id).unwrap_or_default();
    }
    Ok(out)
}

async fn load_links(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    evidence_ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Uuid>>, ErrorCode> {
    let rows = sqlx::query(
        r#"
        SELECT me.evidence_id, me.memory_id
        FROM private.memory_evidence AS me
        JOIN private.memory_records AS m
          ON m.memory_id = me.memory_id
         AND m.tenant_id = $1
         AND m.status = 'active'
         AND m.superseded_by IS NULL
        WHERE me.evidence_id = ANY($2)
        ORDER BY me.evidence_id, me.memory_id
        "#,
    )
    .bind(authorization.tenant_id().0)
    .bind(evidence_ids)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let memory_ids = dedup(
        rows.iter()
            .map(|row| row.try_get("memory_id").map_err(|_| ErrorCode::Internal))
            .collect::<Result<Vec<Uuid>, ErrorCode>>()?,
    );
    let readable = readable_memory_ids(txn, authorization, &memory_ids).await?;
    let mut result = HashMap::<Uuid, Vec<Uuid>>::new();
    for row in rows {
        let memory_id = row.try_get("memory_id").map_err(|_| ErrorCode::Internal)?;
        if readable.contains(&memory_id) {
            let evidence_id = row
                .try_get("evidence_id")
                .map_err(|_| ErrorCode::Internal)?;
            result.entry(evidence_id).or_default().push(memory_id);
        }
    }
    for ids in result.values_mut() {
        *ids = dedup(ids.iter().copied());
    }
    Ok(result)
}

async fn snapshot(txn: &mut Txn<'_>) -> Result<MaterializationSnapshot, ErrorCode> {
    let row = sqlx::query(
        r#"
        SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint AS seq,
               pg_current_snapshot()::text AS token
        "#,
    )
    .fetch_one(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let token: String = row.try_get("token").map_err(|_| ErrorCode::Internal)?;
    Ok(MaterializationSnapshot {
        context_snapshot_seq: row.try_get("seq").map_err(|_| ErrorCode::Internal)?,
        snapshot_token_sha256: Sha256::digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    })
}

pub async fn materialize_final_bodies(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_ids: &[Uuid],
    overlay: &[OverlayCandidate],
) -> Result<MaterializedBodies, ErrorCode> {
    let _ = effective_authorization(authorization, expected_family, validated_key)?;
    // dep: PostgreSQL(role_gateway) — transaction entry for `materialize_final_bodies`
    let mut txn = pool
        .pool()
        .begin()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let bodies = materialize_final_bodies_in_txn(
        &mut txn,
        authorization,
        expected_family,
        validated_key,
        memory_ids,
        overlay,
    )
    .await?;
    txn.commit()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(bodies)
}

/// Materializes one trusted Memory id through a caller-owned repeatable-read transaction.
///
/// This keeps the final body policy in [`materialize_final_bodies_in_txn`]: tenant and
/// visibility gates, active/supersession lifecycle, secret backing-source exclusion, and
/// tombstoned Evidence exclusion all stay in that single implementation. An absent final
/// Memory row intentionally maps to the object-level `NOT_FOUND` result.
///
/// ADR-0067 D-H / D-J2: `include_history` (memory.get) also admits the exact version asked for when it is
/// `superseded`; archived rows are always admitted here (ADR-0024 D-C); every other gate conjunct is unchanged.
pub(crate) async fn materialize_one_memory_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_id: MemoryId,
    include_history: bool,
) -> Result<MaterializedBodies, ErrorCode> {
    let bodies = materialize_final_bodies_gated_in_txn(
        txn,
        authorization,
        expected_family,
        validated_key,
        &[memory_id.0],
        &[],
        Lifecycle::for_get(include_history),
        &[],
        None,
        OverlayScope::Recall,
        None,
    )
    .await?;
    match bodies.items.as_slice() {
        [] => return Err(ErrorCode::NotFound),
        [
            MaterializedItem::Memory {
                memory_id: actual, ..
            },
        ] if *actual == memory_id.0 => {}
        _ => return Err(ErrorCode::Internal),
    }
    Ok(bodies)
}

/// Materializes final bodies through a caller-owned repeatable-read transaction, current versions only
/// ([`Lifecycle::CURRENT`]).
///
/// The trusted StreamFamily and complete StreamKey are revalidated before any
/// query. Callers establish repeatable-read before their first query; authorized manifest
/// creation may use read-write mode without changing the final body policy.
pub(crate) async fn materialize_final_bodies_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_ids: &[Uuid],
    overlay: &[OverlayCandidate],
) -> Result<MaterializedBodies, ErrorCode> {
    materialize_final_bodies_about_in_txn(
        txn,
        authorization,
        expected_family,
        validated_key,
        memory_ids,
        overlay,
        &[],
        None,
        None,
    )
    .await
}

pub(crate) async fn materialize_context_bodies_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    verified_key: &StreamKey,
    memory_ids: &[Uuid],
    overlay: &[OverlayCandidate],
    (task_id, customer): (Option<TaskId>, &CustomerContext),
) -> Result<MaterializedBodies, ErrorCode> {
    materialize_final_bodies_gated_in_txn(
        txn,
        authorization,
        expected_family,
        verified_key,
        memory_ids,
        overlay,
        Lifecycle::CURRENT,
        &[],
        None,
        OverlayScope::Context(task_id),
        Some(customer),
    )
    .await
}

/// ADR-0067 D-J2: the `memory.enumerate` page bodies under the request's [`Lifecycle`] (no overlay, no subject or
/// affect re-check — the manifest predicate already carried those axes).
pub(crate) async fn materialize_selected_bodies_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_ids: &[Uuid],
    lifecycle: Lifecycle,
) -> Result<MaterializedBodies, ErrorCode> {
    materialize_final_bodies_gated_in_txn(
        txn,
        authorization,
        expected_family,
        validated_key,
        memory_ids,
        &[],
        lifecycle,
        &[],
        None,
        OverlayScope::Recall,
        None,
    )
    .await
}

/// [`materialize_final_bodies_in_txn`] with the §6.1.3 / ADR-0029 D-A subject any-of re-check
/// applied at the shared final-eligibility gate — to the candidate memories, to the memories an
/// overlay item links, and to the overlay Evidence items themselves (via
/// `private.evidence_subjects` in [`load_overlay`]): a not-yet-projected write about someone
/// else never rides in on the RYW overlay, neither as a linked memory nor as raw
/// `temporary_evidence`.
///
/// §8.5.1 / ADR-0030 D-D: with an `affect` filter the overlay's raw Evidence items are dropped
/// too — an Evidence has no affect rows (affects hang on memories), so it can never satisfy the
/// filter; the memories it links still enter the candidate set and pass the same gate.
///
/// Recall's face of the gate: always [`Lifecycle::CURRENT`] (Q3/ADR-0024 D-C, ADR-0067 D-J2).
#[allow(clippy::too_many_arguments)] // One gate, two more axes (subject, affect).
pub(crate) async fn materialize_final_bodies_about_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_ids: &[Uuid],
    overlay: &[OverlayCandidate],
    subject_ids: &[SubjectId],
    affect: Option<AffectRead<'_>>,
    customer: Option<&CustomerContext>,
) -> Result<MaterializedBodies, ErrorCode> {
    materialize_final_bodies_gated_in_txn(
        txn,
        authorization,
        expected_family,
        validated_key,
        memory_ids,
        overlay,
        Lifecycle::CURRENT,
        subject_ids,
        affect,
        OverlayScope::Recall,
        customer,
    )
    .await
}

/// The one body of every final-body read, with the ADR-0067 D-J2 [`Lifecycle`] of the shared gate.
#[allow(clippy::too_many_arguments)] // the gate's axes, one call per read route
async fn materialize_final_bodies_gated_in_txn(
    txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    authorization: &AuthorizationScope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    memory_ids: &[Uuid],
    overlay: &[OverlayCandidate],
    lifecycle: Lifecycle,
    subject_ids: &[SubjectId],
    affect: Option<AffectRead<'_>>,
    scope: OverlayScope,
    customer: Option<&CustomerContext>,
) -> Result<MaterializedBodies, ErrorCode> {
    let authorization = effective_authorization(authorization, expected_family, validated_key)?;
    set_authorization_local(txn, &authorization).await?;
    let mut overlay = load_overlay(
        txn,
        &authorization,
        validated_key,
        overlay,
        subject_ids,
        scope,
        customer,
    )
    .await?;
    let candidate_ids = dedup(
        memory_ids.iter().copied().chain(
            overlay
                .iter()
                .flat_map(|item| item.linked_memory_ids.iter().copied()),
        ),
    );
    let memories = load_memories(
        txn,
        &authorization,
        &candidate_ids,
        lifecycle,
        subject_ids,
        affect,
        customer,
    )
    .await?;
    if affect.is_some() {
        overlay.clear();
    }
    let readable_memory_ids = memories
        .iter()
        .map(|(id, _, _)| *id)
        .collect::<HashSet<_>>();
    for item in &mut overlay {
        item.linked_memory_ids
            .retain(|id| readable_memory_ids.contains(id));
    }
    let mut freshness: HashMap<_, _> = memories
        .iter()
        .map(|(id, _, reading)| (*id, reading.clone()))
        .collect();
    let mut items = memories
        .into_iter()
        .map(|(memory_id, content, _)| MaterializedItem::Memory { memory_id, content })
        .collect::<Vec<_>>();
    for item in overlay {
        let RecheckedOverlay {
            freshness: reading,
            evidence_id,
            stream_seq,
            projection_state,
            temporary_state,
            evidence_kind,
            payload,
            linked_memory_ids,
        } = item;
        freshness.insert(evidence_id, reading);
        match (evidence_kind.as_str(), payload, temporary_state) {
            ("EVENT", Some(payload), Some(state)) => {
                items.push(MaterializedItem::TemporaryEvidence {
                    evidence_id,
                    stream_seq,
                    processing_state: state,
                    payload,
                    linked_memory_ids,
                });
            }
            ("EVENT", None, _) if matches!(scope, OverlayScope::Recall) => {
                return Err(ErrorCode::Internal);
            }
            _ => items.push(MaterializedItem::ArtifactUnavailable {
                evidence_id,
                stream_seq,
                processing_state: projection_state,
                linked_memory_ids,
            }),
        }
    }
    let snapshot = snapshot(txn).await?;
    Ok(MaterializedBodies {
        snapshot,
        items,
        freshness,
    })
}

/// ADR-0067 D-D / D-J: `memory_id → note_kind` and `memory_id → note_id` for the notes among `ids`, under the
/// transaction's RLS. A non-note Memory (`note_kind IS NULL`) has no entry; a value outside [`NoteKind`] is the 0235
/// CHECK drifting, so `Internal`.
pub(crate) async fn memory_note_kinds_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> Result<(HashMap<Uuid, NoteKind>, HashMap<Uuid, Uuid>), ErrorCode> {
    let mut kinds = HashMap::new();
    let mut note_ids = HashMap::new();
    if ids.is_empty() {
        return Ok((kinds, note_ids));
    }
    let rows = sqlx::query(
        "SELECT memory_id, note_kind, note_id FROM private.memory_records \
         WHERE tenant_id = $1 AND memory_id = ANY($2) AND note_kind IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    for row in &rows {
        let memory_id: Uuid = row.try_get("memory_id").map_err(|_| ErrorCode::Internal)?;
        let wire: String = row.try_get("note_kind").map_err(|_| ErrorCode::Internal)?;
        let note_id: Uuid = row.try_get("note_id").map_err(|_| ErrorCode::Internal)?;
        kinds.insert(
            memory_id,
            NoteKind::parse_wire(&wire).ok_or(ErrorCode::Internal)?,
        );
        note_ids.insert(memory_id, note_id);
    }
    Ok((kinds, note_ids))
}

/// ADR-0067 D-J2: `memory_id → "active" | "superseded"` and the archived ids among `ids`, under the transaction's RLS —
/// the per-item lifecycle a `memory.enumerate` page reports. A status outside the two (L-6) is a gate bypass, so
/// `Internal`.
pub(crate) async fn memory_versions_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> Result<(HashMap<Uuid, &'static str>, HashSet<Uuid>), ErrorCode> {
    let mut statuses = HashMap::new();
    let mut archived = HashSet::new();
    if ids.is_empty() {
        return Ok((statuses, archived));
    }
    let rows = sqlx::query(
        "SELECT memory_id, status, archived_at IS NOT NULL AS archived FROM private.memory_records \
         WHERE tenant_id = $1 AND memory_id = ANY($2)",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    for row in &rows {
        let memory_id: Uuid = row.try_get("memory_id").map_err(|_| ErrorCode::Internal)?;
        let status: String = row.try_get("status").map_err(|_| ErrorCode::Internal)?;
        let status = match status.as_str() {
            "active" => "active",
            "superseded" => "superseded",
            _ => return Err(ErrorCode::Internal),
        };
        statuses.insert(memory_id, status);
        if row
            .try_get::<bool, _>("archived")
            .map_err(|_| ErrorCode::Internal)?
        {
            archived.insert(memory_id);
        }
    }
    Ok((statuses, archived))
}

/// ADR-0067 D-H: `derivation_strategy` of a Memory with no identity contract. Every such Memory reaches the store
/// through the semantic path whose §16.1 processor kind is `distill_reasoner::DISTILL_PROCESSOR_KIND`.
const NON_NOTE_DERIVATION: &str = "distill";

/// Reads [`MemoryHistory`] for a Memory the final gate already admitted in this RR snapshot, under the caller's RLS
/// (installed by that gate), so a missing row is an invariant break (`Internal`), never an existence oracle.
pub(crate) async fn memory_history_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    memory_id: MemoryId,
) -> Result<MemoryHistory, ErrorCode> {
    let row = sqlx::query(
        r#"
        SELECT m.status,
               m.superseded_by,
               m.asserted_at,
               m.authority_class,
               eo.evidence_id AS primary_evidence_id,
               eo.origin_class,
               event.event_kind,
               contract.strategy,
               contract.body_sha256
        FROM private.memory_records AS m
        LEFT JOIN LATERAL (
            SELECT me.evidence_id
            FROM private.memory_evidence AS me
            WHERE me.memory_id = m.memory_id
              AND me.role = 'PRIMARY'
            ORDER BY me.ordinal, me.evidence_id
            LIMIT 1
        ) AS primary_link ON true
        LEFT JOIN private.evidence_objects AS eo
          ON eo.evidence_id = primary_link.evidence_id
         AND eo.tenant_id = m.tenant_id
        LEFT JOIN private.events AS event ON event.event_id = eo.evidence_id
        LEFT JOIN private.identity_note_materializations AS contract
          ON contract.tenant_id = m.tenant_id
         AND contract.output_memory_id = m.memory_id
        WHERE m.tenant_id = $1
          AND m.memory_id = $2
        "#,
    )
    .bind(authorization.tenant_id().0)
    .bind(memory_id.0)
    .fetch_optional(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?
    .ok_or(ErrorCode::Internal)?;
    let status: String = row.try_get("status").map_err(|_| ErrorCode::Internal)?;
    let status = match status.as_str() {
        "active" => "active",
        "superseded" => "superseded",
        _ => return Err(ErrorCode::Internal),
    };
    let successor: Option<Uuid> = row
        .try_get("superseded_by")
        .map_err(|_| ErrorCode::Internal)?;
    // ADR-0067 D-H: a reference the caller may not read is omitted, never named.
    let superseded_by = match successor {
        Some(next) => readable_memory_ids(txn, authorization, &[next])
            .await?
            .contains(&next)
            .then_some(next),
        None => None,
    };
    let strategy: Option<String> = row.try_get("strategy").map_err(|_| ErrorCode::Internal)?;
    Ok(MemoryHistory {
        memory_id: memory_id.0,
        status,
        superseded_by,
        provenance: MemoryProvenance {
            primary_evidence_id: row
                .try_get("primary_evidence_id")
                .map_err(|_| ErrorCode::Internal)?,
            event_kind: row.try_get("event_kind").map_err(|_| ErrorCode::Internal)?,
            origin: row
                .try_get("origin_class")
                .map_err(|_| ErrorCode::Internal)?,
            derivation_strategy: strategy.unwrap_or_else(|| NON_NOTE_DERIVATION.to_owned()),
            asserted_at: row
                .try_get("asserted_at")
                .map_err(|_| ErrorCode::Internal)?,
            authority_class: row
                .try_get("authority_class")
                .map_err(|_| ErrorCode::Internal)?,
            body_sha256: row
                .try_get("body_sha256")
                .map_err(|_| ErrorCode::Internal)?,
        },
    })
}

use crate::context_repo::{
    EnumerationFilter, body_ids, canonical_scope, continuation_bound, frozen_census_in_txn,
    grounding_from_facts, materialized_identity, mint_segment_in_txn,
    stream_pipeline_counts_in_txn,
};

use crate::selection_repo::fetch_authorized_snapshot_page_in_txn;
use crate::stream_repo::{Frontier, close_ledger_in_txn, ledger_frontier_in_txn};

/// Reads grounding facts for a Memory already admitted by final materialization.
///
/// The preceding body read has already performed the Memory-plus-all-Evidence authorization
/// gate. A missing row in this same RR snapshot is therefore an invariant break, rather than
/// a second observable existence oracle. `lifecycle` is the same selection that body read made (ADR-0067 D-H,
/// D-J2), so the two never disagree about one row.
async fn direct_get_grounding_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    memory_id: MemoryId,
    lifecycle: Lifecycle,
) -> Result<GroundingBlock, ErrorCode> {
    // $1 tenant, $2 memory id, $3/$4 the lifecycle (statuses, archive mode).
    let sql = format!(
        r#"
        SELECT EXISTS(
                   SELECT 1
                   FROM private.memory_evidence AS me
                   WHERE me.memory_id = m.memory_id
                     AND me.grounding_mode = 'LIVE'
               ) AS has_live,
               EXISTS(
                   SELECT 1
                   FROM private.memory_evidence AS me
                   WHERE me.memory_id = m.memory_id
                     AND me.grounding_mode = 'LIVE'
                     AND me.recorded_version IS NULL
               ) AS has_live_unversioned
        FROM private.memory_records AS m
        WHERE m.tenant_id = $1
          AND m.memory_id = $2
          AND {lifecycle}
        "#,
        lifecycle = lifecycle_sql("m", 3),
    );
    let row = sqlx::query(&sql)
        .bind(authorization.tenant_id().0)
        .bind(memory_id.0)
        .bind(lifecycle.status_wires())
        .bind(lifecycle.archive_wire())
        .fetch_optional(&mut **txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?
        .ok_or(ErrorCode::Internal)?;
    let grounding = grounding_from_facts(
        row.try_get("has_live").map_err(|_| ErrorCode::Internal)?,
        row.try_get("has_live_unversioned")
            .map_err(|_| ErrorCode::Internal)?,
    );
    Ok(GroundingBlock::tally([grounding.read_view()]))
}

/// ADR-0067 D-J2: `private.note_heads` resolves a note to its head under the tenant RLS GUC of `txn` (migration 0236:
/// the head row's policy is tenant-only; visibility, forget and lifecycle are the final gate's). An unknown note is
/// `NOT_FOUND`.
async fn note_head_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    note_id: Uuid,
) -> Result<MemoryId, ErrorCode> {
    let head: Option<Uuid> = sqlx::query_scalar(
        "SELECT head_memory_id FROM private.note_heads WHERE tenant_id = $1 AND note_id = $2",
    )
    .bind(tenant_id)
    .bind(note_id)
    .fetch_optional(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    head.map(MemoryId).ok_or(ErrorCode::NotFound)
}

/// Everything one `memory.get` snapshot reads except its projection-side reading: the body, grounding, subject links,
/// note identity and history that [`begin_get_snapshot`] reads under one RR transaction. The reading itself is the one
/// thing the two doors differ in, so it is attached last by [`GetRead::with_reading`].
struct GetRead {
    bodies: MaterializedBodies,
    grounding: GroundingBlock,
    subjects: HashMap<Uuid, Vec<Uuid>>,
    archived: bool,
    note_kinds: HashMap<Uuid, NoteKind>,
    note_ids: HashMap<Uuid, Uuid>,
    history: Option<MemoryHistory>,
}

impl GetRead {
    /// The finished [`MaterializedMemory`], carrying the reading taken in the same transaction. The enumerate-only
    /// fields are empty: a get names its one item, it does not page (ADR-0067 D-J2).
    fn with_reading<L>(self, ledger: L) -> MaterializedMemory<L> {
        MaterializedMemory {
            bodies: self.bodies,
            ledger,
            grounding: self.grounding,
            subjects: self.subjects,
            archived: self.archived,
            archived_ids: HashSet::new(),
            statuses: HashMap::new(),
            note_kinds: self.note_kinds,
            note_ids: self.note_ids,
            history: self.history,
        }
    }
}

/// Opens the RR READ ONLY snapshot of one `memory.get` and reads everything but the projection side. The transaction
/// is handed back uncommitted so the caller reads its reading in the same snapshot.
async fn begin_get_snapshot(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    scope: &Scope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    target: MemoryGetTarget,
    include_history: bool,
) -> Result<(Txn<'static>, GetRead), ErrorCode> {
    let (read_authorization, _) = canonical_scope(authorization, scope)?;
    materialized_identity(scope, expected_family, validated_key)?;
    let mut txn = pool
        .pool()
        // dep: PostgreSQL(any) — opens a PostgreSQL transaction
        .begin()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *txn)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let memory_id = match target {
        MemoryGetTarget::Memory(memory_id) => memory_id,
        MemoryGetTarget::Note(note_id) => {
            set_authorization_local(&mut txn, &read_authorization).await?;
            note_head_in_txn(&mut txn, authorization.tenant_id().0, note_id).await?
        }
    };
    let bodies = materialize_one_memory_in_txn(
        &mut txn,
        authorization,
        expected_family,
        validated_key,
        memory_id,
        include_history,
    )
    .await?;
    if refused_evidence_sources_in_txn(
        &mut txn,
        &read_authorization,
        scope.workspace_id.map(|id| id.0),
        &[memory_id.0],
        &[],
    )
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?
    .contains(&memory_id.0)
    {
        return Err(ErrorCode::NotFound);
    }
    let grounding = direct_get_grounding_in_txn(
        &mut txn,
        authorization,
        memory_id,
        Lifecycle::for_get(include_history),
    )
    .await?;
    // Q3/ADR-0024 D-C: memory.get surfaces `archived:true` (unlike recall/context, which
    // exclude archived rows). The body read above already gated visibility/lifecycle, so a
    // missing row here is an invariant break in the same RR snapshot, not an existence oracle.
    // ADR-0067 L-6: the enumerate path's second, fail-closed lifecycle layer, here too — the
    // admitted version must be `active`, or `superseded` with `include_history`; a `revoked` /
    // `expired` row (or a superseded one without history) got past the final gate: `Internal`.
    let (statuses, archived_ids) =
        memory_versions_in_txn(&mut txn, authorization.tenant_id().0, &[memory_id.0]).await?;
    let admitted = match statuses.get(&memory_id.0).copied() {
        Some("active") => true,
        Some("superseded") => include_history,
        _ => false,
    };
    if !admitted {
        return Err(ErrorCode::Internal);
    }
    let archived = archived_ids.contains(&memory_id.0);
    let subjects =
        memory_subjects_in_txn(&mut txn, authorization.tenant_id().0, &[memory_id.0]).await?;
    let (note_kinds, note_ids) =
        memory_note_kinds_in_txn(&mut txn, authorization.tenant_id().0, &[memory_id.0]).await?;
    // ADR-0067 D-H: read in the same RR snapshot the body gate just admitted the row in.
    let history = if include_history {
        Some(memory_history_in_txn(&mut txn, &read_authorization, memory_id).await?)
    } else {
        None
    };
    let read = GetRead {
        bodies,
        grounding,
        subjects,
        archived,
        note_kinds,
        note_ids,
        history,
    };
    Ok((txn, read))
}

/// [`materialize_memory_get_versioned`] for either [`MemoryGetTarget`], reading the stream ledger closure: O(stream)
/// in `projection.stream_point_ledger` and `stream_log`. `memory.get` no longer calls it (ADR-0110 D-A:
/// [`materialize_memory_get_frontier_target`]); it stays for the closure-reading callers and their tests. A note
/// resolves to its head in the same RR snapshot, then runs exactly the version read: a head that fails the final gate
/// (forgotten, tombstoned, revoked, invisible) is `NOT_FOUND`, never an older version. `include_history` with a note
/// targets the head.
async fn materialize_memory_get_target_snapshot(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    scope: &Scope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    target: MemoryGetTarget,
    include_history: bool,
) -> Result<MaterializedMemory, ErrorCode> {
    let (mut txn, read) = begin_get_snapshot(
        pool,
        authorization,
        scope,
        expected_family,
        validated_key,
        target,
        include_history,
    )
    .await?;
    let ledger = close_ledger_in_txn(&mut txn, validated_key, authorization)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    txn.commit()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(read.with_reading(ledger))
}

/// ADR-0110 D-A: the `memory.get` door. Everything [`materialize_memory_get_target`] reads, but the projection side is
/// the stream frontier, one primary-key lookup on `stream_checkpoints` in the same RR snapshot
/// ([`ledger_frontier_in_txn`]): never the closure, `stream_log`, the point ledger or an index count. The PostgreSQL
/// read stays authoritative (§15.5). `None` in `ledger` means the stream has no checkpoint row; callers report that
/// through [`frontier_pipeline_block`], never as a zero frontier (§23.1④).
async fn materialize_memory_get_frontier_target_snapshot(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    scope: &Scope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    target: MemoryGetTarget,
    include_history: bool,
) -> Result<MaterializedMemory<Option<Frontier>>, ErrorCode> {
    let (mut txn, read) = begin_get_snapshot(
        pool,
        authorization,
        scope,
        expected_family,
        validated_key,
        target,
        include_history,
    )
    .await?;
    let frontier = ledger_frontier_in_txn(&mut txn, validated_key)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    txn.commit()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(read.with_reading(frontier))
}

fn enumeration_fingerprint(
    authorization: &AuthorizationScope,
    scope: &Scope,
    subject_id: Option<Uuid>,
    notes: &NoteEnumerationFilter,
) -> String {
    let workspace = scope
        .workspace_id
        .map(|id| id.0.to_string())
        .unwrap_or_default();
    let user = authorization
        .user_id()
        .map(|id| id.0.to_string())
        .unwrap_or_default();
    // The subject filter is part of the predicate identity (empty segment when absent), so a
    // cursor minted under one filter never pages another manifest.
    let subject = subject_id.map(|id| id.to_string()).unwrap_or_default();
    let mut identity = format!(
        "{AUTHORIZED_MEMORY_ENUMERATION_V1}:{}:{}:{}:{subject}",
        authorization.principal().0,
        user,
        workspace
    );
    // ADR-0067 D-G: the note axes are part of the predicate identity too. Appended only when set, so the segment
    // count tells a filtered identity from an unfiltered one and existing cursors keep their fingerprint.
    if let Some(segment) = notes.fingerprint_segment() {
        identity.push(':');
        identity.push_str(&segment);
    }
    // ADR-0067 D-J2: likewise the history selection, appended only when it is not the default.
    if let Some(segment) = notes.history_segment() {
        identity.push(':');
        identity.push_str(&segment);
    }
    query_fingerprint(&identity, authorization.tenant_id().0)
}

/// §6.1.3 (ADR-0028 D-D): linked subject ids for each of `ids`, in link order, under the
/// transaction's RLS (`private.memory_subjects` is visible exactly where its memory is).
async fn memory_subjects_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Uuid>>, ErrorCode> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT memory_id, subject_id FROM private.memory_subjects \
         WHERE tenant_id = $1 AND memory_id = ANY($2) \
         ORDER BY memory_id, created_at, subject_id",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut **txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    let mut out: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for row in rows {
        let memory_id: Uuid = row.try_get("memory_id").map_err(|_| ErrorCode::Internal)?;
        let subject_id: Uuid = row.try_get("subject_id").map_err(|_| ErrorCode::Internal)?;
        out.entry(memory_id).or_default().push(subject_id);
    }
    Ok(out)
}

fn validate_enumeration_params(params: &MemoryEnumerationParams<'_>) -> Result<(), ErrorCode> {
    if !(1..=100).contains(&params.page_size)
        || params.manifest_cap == 0
        || !(1..=86_400).contains(&params.ttl.as_secs())
        || params.ttl.subsec_nanos() != 0
        || params.mac_key.is_empty()
        || params
            .cursor
            .is_some_and(|cursor| cursor.is_empty() || cursor.len() > 1024)
    {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

async fn page_grounding_in_txn(
    txn: &mut Txn<'_>,
    authorization: &AuthorizationScope,
    ids: &[Uuid],
    lifecycle: Lifecycle,
) -> Result<GroundingBlock, ErrorCode> {
    let mut result = GroundingBlock::tally([]);
    for id in ids {
        let block =
            direct_get_grounding_in_txn(txn, authorization, MemoryId(*id), lifecycle).await?;
        result.current += block.current;
        result.recheck_required += block.recheck_required;
        result.unresolved += block.unresolved;
        result.cannot_establish += block.cannot_establish;
        result.not_judged += block.not_judged;
        result.revokes_current_truth_assumption += block.revokes_current_truth_assumption;
    }
    Ok(result)
}

/// Materializes an authorization-bound immutable Memory page whose EXACT predicate also carries the ADR-0067 D-G
/// note axes (`notes`), in the manifest SQL, the census and the fingerprint alike.
#[allow(clippy::too_many_lines)] // ADR-0028 D-D: the exact enumeration predicate now carries the subject_id filter inside the same manifest SQL + fingerprint; splitting it would separate the predicate from the completeness classification it must stay honest with.
async fn materialize_memory_enumeration_filtered_snapshot(
    pool: &RuntimeDbPool,
    authorization: &AuthorizationScope,
    scope: &Scope,
    expected_family: &StreamFamily,
    validated_key: &StreamKey,
    params: MemoryEnumerationParams<'_>,
    notes: &NoteEnumerationFilter,
) -> Result<MaterializedMemoryPage, ErrorCode> {
    validate_enumeration_params(&params)?;
    notes.validate()?;
    let (authorization, scope) = canonical_scope(authorization, scope)?;
    materialized_identity(&scope, expected_family, validated_key)?;
    let fingerprint = enumeration_fingerprint(&authorization, &scope, params.subject_id, notes);
    // ADR-0062 D-K: a cursor standing at the end of a capped manifest opens the next segment. The segment bound is
    // read (one statement) before the transaction mode is chosen, because a new segment mints and needs READ WRITE.
    let cursor = params
        .cursor
        .map(|encoded| Cursor::decode(encoded).map_err(|_| ErrorCode::InvalidInput))
        .transpose()?;
    let mint = match &cursor {
        None => Some(None),
        Some(cursor) => {
            continuation_bound(pool, &authorization, cursor, &fingerprint, params.mac_key)
                .await?
                .map(Some)
        }
    };
    let mut txn = pool
        .pool()
        // dep: PostgreSQL(any) — opens a PostgreSQL transaction
        .begin()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    sqlx::query(if mint.is_some() {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ WRITE"
    } else {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    })
    .execute(&mut *txn)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    set_authorization_local(&mut txn, &authorization).await?;
    let (page, frozen_census) = match (mint, &cursor) {
        (None, Some(cursor)) => {
            let page = fetch_authorized_snapshot_page_in_txn(
                &mut txn,
                authorization.tenant_id().0,
                cursor,
                &fingerprint,
                params.page_size as i64,
                params.mac_key,
            )
            .await?;
            // §22.1: a later page's denominator is the one frozen WITH the manifest (migration
            // 0165). Re-counting here would pair a younger snapshot's total with frozen items.
            let census =
                frozen_census_in_txn(&mut txn, authorization.tenant_id().0, page.snapshot_id)
                    .await?;
            (page, census)
        }
        (Some(before_id), _) => {
            let filter = EnumerationFilter {
                subject_id: params.subject_id,
                before_id,
                notes,
            };
            mint_segment_in_txn(
                &mut txn,
                &authorization,
                &scope,
                validated_key,
                &params,
                &fingerprint,
                filter,
            )
            .await?
        }
        // `mint` is `None` only for a cursor call.
        (None, None) => return Err(ErrorCode::Internal),
    };
    let expected: HashSet<_> = page.items.iter().copied().collect();
    if expected.len() != page.items.len() {
        return Err(ErrorCode::Internal);
    }
    // ADR-0067 D-J2: a later page re-validates under the request's selection, which the cursor fingerprint binds.
    let bodies = materialize_selected_bodies_in_txn(
        &mut txn,
        &authorization,
        expected_family,
        validated_key,
        &page.items,
        notes.lifecycle,
    )
    .await?;
    let materialized = body_ids(&bodies);
    if materialized.len() != bodies.items.len()
        || materialized.iter().any(|id| !expected.contains(id))
        || materialized.iter().collect::<HashSet<_>>().len() != materialized.len()
    {
        return Err(ErrorCode::Internal);
    }
    if materialized.len() != page.items.len() {
        return Err(ErrorCode::NotFound);
    }
    let grounding =
        page_grounding_in_txn(&mut txn, &authorization, &page.items, notes.lifecycle).await?;
    let subjects =
        memory_subjects_in_txn(&mut txn, authorization.tenant_id().0, &page.items).await?;
    let (note_kinds, note_ids) =
        memory_note_kinds_in_txn(&mut txn, authorization.tenant_id().0, &page.items).await?;
    let (statuses, archived_ids) =
        memory_versions_in_txn(&mut txn, authorization.tenant_id().0, &page.items).await?;
    let ledger = close_ledger_in_txn(&mut txn, validated_key, &authorization)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    // §23.3④: read in the same transaction as the ledger whose `expected` they are compared
    // against. `None` census ⇒ no counts either (see `MaterializedMemoryPage::census`).
    let census = match scope.workspace_id {
        Some(_) => Some(EnumerationCensus {
            census: frozen_census.as_ref().map_or_else(
                humaux_retrieval::completeness::CensusResult::failed,
                |census| census.for_page(page.items.len()),
            ),
            pipeline: stream_pipeline_counts_in_txn(&mut txn, validated_key).await?,
        }),
        None => None,
    };
    txn.commit()
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
    Ok(MaterializedMemoryPage {
        snapshot_id: page.snapshot_id,
        next_cursor: page.next_cursor.map(|cursor| cursor.encode()),
        memory: MaterializedMemory {
            bodies,
            ledger,
            grounding,
            subjects,
            // The single-item flag is memory.get's; a page reports its archived rows per item (ADR-0067 D-J2).
            archived: false,
            archived_ids,
            statuses,
            note_kinds,
            note_ids,
            history: None,
        },
        census,
    })
}

#[async_trait::async_trait]
impl MemoryGetReadPort for RuntimeDbPool {
    async fn get_target(
        &self,
        request: MaterializeMemoryGetTargetRequest<'_>,
    ) -> Result<MaterializedMemory, ErrorCode> {
        materialize_memory_get_target_snapshot(
            self,
            request.authorization,
            request.scope,
            request.expected_family,
            request.validated_key,
            request.target,
            request.include_history,
        )
        .await
    }
    async fn get_frontier(
        &self,
        request: MaterializeMemoryGetFrontierTargetRequest<'_>,
    ) -> Result<MaterializedMemory<Option<Frontier>>, ErrorCode> {
        materialize_memory_get_frontier_target_snapshot(
            self,
            request.authorization,
            request.scope,
            request.expected_family,
            request.validated_key,
            request.target,
            request.include_history,
        )
        .await
    }
}

#[async_trait::async_trait]
impl MemoryEnumerationReadPort for RuntimeDbPool {
    async fn enumerate_filtered(
        &self,
        request: MaterializeMemoryEnumerationFilteredRequest<'_>,
    ) -> Result<MaterializedMemoryPage, ErrorCode> {
        materialize_memory_enumeration_filtered_snapshot(
            self,
            request.authorization,
            request.scope,
            request.expected_family,
            request.validated_key,
            request.params,
            request.notes,
        )
        .await
    }
}

use humaux_application::recall_read::*;

pub use humaux_application::recall_read::Lifecycle;
use humaux_domain::{
    ids::Scope,
    selection::{AUTHORIZED_MEMORY_ENUMERATION_V1, Cursor, query_fingerprint},
};
use humaux_retrieval::envelope::GroundingBlock;

/// ADR-0147 scope handle. The snapshot repo names this alias, not identity types.
pub(crate) type GraphSnapshotAuthorization = AuthorizationScope;

/// ADR-0147: build the M08 scope for one USER or WORKSPACE graph snapshot.
/// `user_id` and `workspace_id` are exclusive; the snapshot repo never names identity types.
pub(crate) fn graph_snapshot_authorization(
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    workspace_id: Option<Uuid>,
) -> Result<GraphSnapshotAuthorization, ErrorCode> {
    let workspaces = match workspace_id {
        Some(id) => BoundedSet::new([WorkspaceId(id)])?,
        None => BoundedSet::new(Vec::<WorkspaceId>::new())?,
    };
    Ok(AuthorizationScope::new(
        TenantId(tenant_id),
        PrincipalId::new(),
        user_id.map(UserId),
        workspaces,
    ))
}
