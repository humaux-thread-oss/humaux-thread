//! `adapters::exact_census` — §22.1 EXACT enumeration census: the physical IO behind `completeness::CensusResult`.
//! Depends-on: crates=[humaux-application, humaux-domain, humaux-projection, humaux-retrieval, sqlx]; services=[PostgreSQL(any) r=[ops.outbox, private.evidence_objects, private.memory_evidence, private.memory_records, private.memory_subjects, projection.stream_log, public.pool] x=[private.memory_in_project]]; env=[]; modules=[adapters::context_repo, adapters::postgres, adapters::read_gate, adapters::read_materialize, application::recall_read, domain::continuity, domain::error, domain::identity, domain::ids, projection::stream, retrieval::completeness, retrieval::predicate_registry]
//! Called-by: [adapters::context_repo, tests]
//! Invariants: [total, returned items and the probe snapshot come from ONE REPEATABLE READ transaction (§22.1); total
//!   is its own count(*), never the recall length; a census failure is trigger 4 (Internal), never a guessed total;
//!   the project axis (ADR-0110 D-F) is the one conjunct here that names private.memory_in_project, appended as the
//!   same text with the same bind to the count, items and secret statements and absent (no placeholder, no bind) when
//!   the call names no project; this module never reads private.memory_projects or its live view; a project the
//!   caller cannot see, or that does not exist, yields total 0 under the predicate's invoker rights and the caller's
//!   RLS, and the census never learns why]
//! Spec: Baseline §22.4; §22.1; §23.4; §23.1; §60; ADR-0062 D-K; ADR-0067 D-G, D-J2; ADR-0078 D-D; ADR-0110 D-F
//!
//! §23.4: apply the same tombstone overlay to the denominator and items so deletion is visible before physical purge.

use std::collections::BTreeSet;

use humaux_domain::continuity::ProjectId;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::ids::WorkspaceId;
use humaux_projection::stream::StreamKey;
use humaux_retrieval::completeness::{CensusResult, ExactEnumeration};
use humaux_retrieval::predicate_registry::PredicateEntry;
use sqlx::types::Uuid;
use sqlx::{Acquire, Row};

use crate::context_repo::set_authorization_local;
use crate::postgres::RuntimeDbPool;
use crate::read_gate::readable_memory_ids;
use crate::read_materialize::GateReadable;
use crate::read_materialize::lifecycle_sql;
use humaux_application::recall_read::Lifecycle;
use humaux_application::recall_read::NoteEnumerationFilter;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// §22.4 trigger 3: a mixed scope has no single table whose indexes can be probed.
fn scope_table(scope: &str) -> Option<(&str, &str)> {
    let from = scope.split(" WHERE ").next()?.trim();
    let (schema, table) = from.split_once('.')?;
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    (ident(schema) && ident(table)).then_some((schema, table))
}

/// ADR-0006 / §20.2: probe partial predicates too because a required column can be indexed in the WHERE clause.
pub async fn probe_predicate_inputs(
    pool: &RuntimeDbPool,
    entry: &PredicateEntry,
) -> Result<(BTreeSet<String>, BTreeSet<String>), ErrorCode> {
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(|_| ErrorCode::Internal)?;

    let mut indexed: BTreeSet<String> = BTreeSet::new();
    let mut scopes: BTreeSet<String> = BTreeSet::new();

    if let Some((schema, table)) = scope_table(entry.enumerable_scope()) {
        let table_exists: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = $1 AND table_name = $2)",
        )
        .bind(schema)
        .bind(table)
        .fetch_one(&mut *txn)
        .await
        .map_err(|_| ErrorCode::Internal)?
        .try_get(0)
        .map_err(|_| ErrorCode::Internal)?;

        if table_exists {
            scopes.insert(entry.enumerable_scope().to_string());
            for col in entry.required_columns() {
                let covered: bool = sqlx::query(
                    "SELECT EXISTS ( \
                       SELECT 1 FROM pg_index i \
                       JOIN pg_class c ON c.oid = i.indrelid \
                       JOIN pg_namespace n ON n.oid = c.relnamespace \
                       WHERE n.nspname = $1 AND c.relname = $2 \
                         AND ( \
                           EXISTS (SELECT 1 FROM pg_attribute a \
                                   WHERE a.attrelid = c.oid \
                                     AND a.attnum = ANY(i.indkey) \
                                     AND a.attname = $3) \
                           OR COALESCE(pg_get_expr(i.indpred, i.indrelid), '') \
                              ~ ('\\m' || $3 || '\\M') \
                         ) \
                     )",
                )
                .bind(schema)
                .bind(table)
                .bind(col)
                .fetch_one(&mut *txn)
                .await
                .map_err(|_| ErrorCode::Internal)?
                .try_get(0)
                .map_err(|_| ErrorCode::Internal)?;
                if covered {
                    indexed.insert(col.clone());
                }
            }
        }
    }

    txn.commit().await.map_err(|_| ErrorCode::Internal)?;
    Ok((indexed, scopes))
}

/// §22.1: order item IDs deterministically so equal snapshots compare bytewise.
#[derive(Debug, Clone, PartialEq)]
pub struct ExactCensusOutcome {
    pub census: CensusResult,
    pub returned_ids: Vec<Uuid>,
}

/// ADR-0071 D-A: use the stream's tombstoned IDs as one uncorrelated set over a non-null key.
const NOT_TOMBSTONED: &str = "memory_records.memory_id NOT IN ( \
   SELECT me.memory_id FROM private.memory_evidence me \
   JOIN ops.outbox ob ON ob.evidence_id = me.evidence_id AND ob.tenant_id = $1 \
   JOIN projection.stream_log sl \
     ON sl.tenant_id = ob.tenant_id AND sl.scope_kind = $3 AND sl.scope_id = $4 \
    AND sl.domain = $5 AND sl.projection_kind = $6 AND sl.projection_version = $7 \
    AND sl.commit_seq = ob.commit_seq \
   WHERE sl.state = 'TOMBSTONED')";

/// ADR-0067 D-J2: match final materialization's lifecycle so EXACT never counts rows it cannot materialize.
const ACTIVE_FINAL: Lifecycle = Lifecycle::ACTIVE_FINAL;

const AUTHORIZED_CANDIDATE: &str = "memory_records.memory_id = ANY($8)";

// NULL subject=不限制；非 NULL 为 EXACT 轴过滤（§6.1.3 / ADR-0028）
/// §22.1 / ADR-0028 D-D: apply the subject filter before counting so the coverage uses the scoped denominator.
const SUBJECT_SCOPED: &str = "(${n}::uuid IS NULL OR EXISTS ( \
   SELECT 1 FROM private.memory_subjects ms \
   WHERE ms.tenant_id = memory_records.tenant_id \
     AND ms.memory_id = memory_records.memory_id AND ms.subject_id = ${n}))";

fn subject_scoped(placeholder: u8) -> String {
    SUBJECT_SCOPED.replace("{n}", &placeholder.to_string())
}

/// ADR-0062 D-K: count below the manifest segment bound so continuation pages report their own universe.
const BEFORE_BOUNDED: &str = "(${n}::uuid IS NULL OR memory_records.memory_id < ${n})";

fn before_bounded(placeholder: u8) -> String {
    BEFORE_BOUNDED.replace("{n}", &placeholder.to_string())
}

const IN_PROJECT: &str = "private.memory_in_project($1, memory_records.memory_id, ${n}::uuid)";

/// ADR-0110 D-F: omit both placeholder and bind when no project is named to preserve the unscoped SQL.
fn project_scoped(project: Option<ProjectId>, placeholder: u8) -> String {
    project.map_or_else(String::new, |_| {
        format!(
            " AND {}",
            IN_PROJECT.replace("{n}", &placeholder.to_string())
        )
    })
}

fn bind_project<'q>(
    query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    project: Option<ProjectId>,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    match project {
        Some(project) => query.bind(project.0),
        None => query,
    }
}

/// ADR-0067 D-G: SQL NULL occurrence times fall outside every bounded window.
const NOTE_KIND_IN: &str = "(${n}::text[] IS NULL OR memory_records.note_kind = ANY(${n}))";
const OCCURRED_SINCE: &str = "(${n}::timestamptz IS NULL OR memory_records.occurred_at >= ${n})";
const OCCURRED_UNTIL: &str = "(${n}::timestamptz IS NULL OR memory_records.occurred_at < ${n})";
const NOTE_ID_IS: &str = "(${n}::uuid IS NULL OR memory_records.note_id = ${n})";

/// §22.1: build one predicate for the candidate and census statements so both faces use the same note bounds.
pub(crate) fn note_axes(first: u8) -> String {
    format!(
        "{} AND {} AND {} AND {} AND {}",
        NOTE_KIND_IN.replace("{n}", &first.to_string()),
        OCCURRED_SINCE.replace("{n}", &(first + 1).to_string()),
        OCCURRED_UNTIL.replace("{n}", &(first + 2).to_string()),
        NOTE_ID_IS.replace("{n}", &(first + 3).to_string()),
        lifecycle_sql("memory_records", first + 4),
    )
}

pub(crate) fn bind_note_axes<'q>(
    query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    notes: &NoteEnumerationFilter,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    query
        .bind(notes.kind_wires())
        .bind(notes.occurred_since)
        .bind(notes.occurred_until)
        .bind(notes.note_id)
        .bind(notes.lifecycle.status_wires())
        .bind(notes.lifecycle.archive_wire())
}

/// §18 / §22.1: secret-linked rows stay in `total` and leave `returned` so the coverage deduction is explicit.
const SECRET_LINKED: &str = "memory_records.memory_id IN ( \
   SELECT me2.memory_id FROM private.memory_evidence me2 \
   JOIN private.evidence_objects eo ON eo.evidence_id = me2.evidence_id \
   WHERE me2.memory_id = ANY($8) AND eo.data_class = 'SECRET_MATERIAL')";

fn bind_readout<'q>(
    sql: &'q str,
    args: &CensusArgs<'q>,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    bind_project(
        bind_note_axes(
            sqlx::query(sql)
                .bind(args.tenant_id)
                .bind(args.workspace_id)
                .bind(&args.stream.scope_kind)
                .bind(args.stream.scope_id)
                .bind(&args.stream.domain)
                .bind(&args.stream.projection_kind)
                .bind(&args.stream.projection_version)
                .bind(args.authorized_ids)
                .bind(args.subject_id)
                .bind(args.before_id),
            args.notes,
        ),
        args.project_id,
    )
}

async fn census_count(txn: &mut Txn<'_>, sql: &str, args: &CensusArgs<'_>) -> sqlx::Result<i64> {
    bind_readout(sql, args)
        .fetch_one(&mut **txn)
        .await?
        .try_get(0)
}

struct CensusArgs<'a> {
    tenant_id: Uuid,
    workspace_id: Uuid,
    stream: &'a StreamKey,
    authorized_ids: &'a [Uuid],
    subject_id: Option<Uuid>,
    before_id: Option<Uuid>,
    notes: &'a NoteEnumerationFilter,
    project_id: Option<ProjectId>,
}

struct CandidateQuery<'a> {
    authorization: &'a AuthorizationScope,
    workspace_id: WorkspaceId,
    stream: &'a StreamKey,
    scope: &'a str,
    predicate: &'a str,
    subject_id: Option<Uuid>,
    before_id: Option<Uuid>,
    notes: &'a NoteEnumerationFilter,
    readable: Option<&'a GateReadable>,
}

async fn authorized_candidate_ids(
    txn: &mut Txn<'_>,
    query: &CandidateQuery<'_>,
) -> Result<Vec<Uuid>, ErrorCode> {
    let candidates_sql = format!(
        "SELECT memory_id FROM {} AND ({}) AND {NOT_TOMBSTONED} AND {} AND {} \
         AND {} ORDER BY memory_id",
        query.scope,
        query.predicate,
        subject_scoped(8),
        before_bounded(9),
        note_axes(10),
    );
    let candidates: Vec<Uuid> = match bind_note_axes(
        sqlx::query(&candidates_sql)
            .bind(query.authorization.tenant_id().0)
            .bind(query.workspace_id.0)
            .bind(&query.stream.scope_kind)
            .bind(query.stream.scope_id)
            .bind(&query.stream.domain)
            .bind(&query.stream.projection_kind)
            .bind(&query.stream.projection_version)
            .bind(query.subject_id)
            .bind(query.before_id),
        query.notes,
    )
    .fetch_all(&mut **txn)
    .await
    {
        Ok(rows) => rows
            .iter()
            .map(|row| row.try_get::<Uuid, _>("memory_id"))
            .collect::<Result<_, _>>()
            .map_err(|_| ErrorCode::Internal)?,
        Err(_) => return Err(ErrorCode::Internal),
    };
    let mut authorized_ids: Vec<_> = match query.readable {
        Some(readable) => candidates
            .into_iter()
            .filter(|id| readable.contains(id))
            .collect(),
        None => readable_memory_ids(txn, query.authorization, &candidates)
            .await?
            .into_iter()
            .collect(),
    };
    authorized_ids.sort_unstable();
    Ok(authorized_ids)
}

/// §22.1: share the axes text so total, items and secret deductions describe one universe.
struct ReadoutSql {
    total: String,
    ids: String,
    secret: String,
}

fn readout_sql(scope: &str, predicate: &str, project: Option<ProjectId>) -> ReadoutSql {
    let axes = format!(
        "{} AND {} AND {}{}",
        subject_scoped(9),
        before_bounded(10),
        note_axes(11),
        project_scoped(project, 17)
    );
    ReadoutSql {
        total: format!(
            "SELECT count(*) FROM {scope} AND ({predicate}) AND {NOT_TOMBSTONED} \
             AND {AUTHORIZED_CANDIDATE} AND {axes}"
        ),
        ids: format!(
            "SELECT memory_id FROM {scope} AND ({predicate}) AND {NOT_TOMBSTONED} \
             AND {AUTHORIZED_CANDIDATE} AND {axes} AND NOT ({SECRET_LINKED}) ORDER BY memory_id"
        ),
        secret: format!(
            "SELECT count(*) FROM {scope} AND ({predicate}) AND {NOT_TOMBSTONED} \
             AND {AUTHORIZED_CANDIDATE} AND {axes} AND {SECRET_LINKED}"
        ),
    }
}

async fn census_readout(
    txn: &mut Txn<'_>,
    scope: &str,
    predicate: &str,
    args: &CensusArgs<'_>,
) -> Result<(i64, Vec<Uuid>, i64), ErrorCode> {
    let sql = readout_sql(scope, predicate, args.project_id);
    let total = census_count(txn, &sql.total, args)
        .await
        .map_err(|_| ErrorCode::Internal)?;

    let ids: Vec<Uuid> = bind_readout(&sql.ids, args)
        .fetch_all(&mut **txn)
        .await
        .map_err(|_| ErrorCode::Internal)?
        .iter()
        .map(|row| row.try_get::<Uuid, _>("memory_id"))
        .collect::<Result<_, _>>()
        .map_err(|_| ErrorCode::Internal)?;

    let excluded_secret = census_count(txn, &sql.secret, args)
        .await
        .map_err(|_| ErrorCode::Internal)?;
    Ok((total, ids, excluded_secret))
}

/// §50: only server-owned SQL fragments may reach these fields because the census interpolates them.
pub struct CensusInputs<'a> {
    // 随 readout 上线的身份；空串不可构造（§22.0）
    pub predicate_id: &'a str,
    pub enumerable_scope: &'a str,
    pub sql_predicate: &'a str,
    pub authorization: &'a AuthorizationScope,
    pub workspace: WorkspaceId,
    pub stream: &'a StreamKey,
    pub subject_id: Option<Uuid>,
    pub before_id: Option<Uuid>,
    pub notes: &'a NoteEnumerationFilter,
    pub project_id: Option<ProjectId>,
    /// ADR-0071 D-C: intersect with the shared gate's authorized IDs so a mismatch cannot widen the census.
    pub readable: Option<&'a GateReadable>,
}

/// §22.1: use the caller's snapshot and RLS context so the census describes the same items.
/// §22.4: isolate statement failures with a savepoint so the caller can still return a degraded envelope.
pub(crate) async fn census_in_txn(
    txn: &mut Txn<'_>,
    inputs: &CensusInputs<'_>,
) -> Result<ExactCensusOutcome, ErrorCode> {
    if inputs.stream.tenant_id != inputs.authorization.tenant_id()
        || inputs.stream.scope_kind != "workspace"
        || inputs.stream.scope_id != inputs.workspace.0
    {
        return Err(ErrorCode::Forbidden);
    }
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut sp = txn.begin().await.map_err(|_| ErrorCode::Internal)?;
    let readout = census_readout_in_savepoint(&mut sp, inputs).await;
    match readout {
        Ok(readout) => {
            sp.commit().await.map_err(|_| ErrorCode::Internal)?;
            Ok(readout)
        }
        Err(()) => {
            let _ = sp.rollback().await;
            Ok(ExactCensusOutcome {
                census: CensusResult::failed(),
                returned_ids: Vec::new(),
            })
        }
    }
}

async fn census_readout_in_savepoint(
    sp: &mut Txn<'_>,
    inputs: &CensusInputs<'_>,
) -> Result<ExactCensusOutcome, ()> {
    let candidate_query = CandidateQuery {
        authorization: inputs.authorization,
        workspace_id: inputs.workspace,
        stream: inputs.stream,
        scope: inputs.enumerable_scope,
        predicate: inputs.sql_predicate,
        subject_id: inputs.subject_id,
        before_id: inputs.before_id,
        notes: inputs.notes,
        readable: inputs.readable,
    };
    let authorized_ids = authorized_candidate_ids(sp, &candidate_query)
        .await
        .map_err(|_| ())?;
    let args = CensusArgs {
        tenant_id: inputs.authorization.tenant_id().0,
        workspace_id: inputs.workspace.0,
        stream: inputs.stream,
        authorized_ids: &authorized_ids,
        subject_id: inputs.subject_id,
        before_id: inputs.before_id,
        notes: inputs.notes,
        project_id: inputs.project_id,
    };
    let (total, ids, excluded_secret) =
        census_readout(sp, inputs.enumerable_scope, inputs.sql_predicate, &args)
            .await
            .map_err(|_| ())?;

    let total = u64::try_from(total).map_err(|_| ())?;
    let excluded = u64::try_from(excluded_secret).map_err(|_| ())?;
    let returned = ids.len() as u64;
    let enumeration =
        ExactEnumeration::new(inputs.predicate_id, total, returned, excluded).map_err(|_| ())?;
    Ok(ExactCensusOutcome {
        census: CensusResult::enumerated(enumeration),
        returned_ids: ids,
    })
}

pub async fn exact_enumerate(
    pool: &RuntimeDbPool,
    entry: &PredicateEntry,
    authorization: &AuthorizationScope,
    requested_workspace: WorkspaceId,
    stream: &StreamKey,
) -> Result<ExactCensusOutcome, ErrorCode> {
    exact_enumerate_in_project(
        pool,
        entry,
        authorization,
        requested_workspace,
        stream,
        None,
    )
    .await
}

/// ADR-0110 D-F: the project predicate narrows the shared snapshot so returned IDs remain inside the counted universe.
/// §50: interpolate only registry-owned SQL fragments and bind caller-supplied project IDs.
/// §22.4: census statement failures become a verdict so only transaction failures reach the caller as `Internal`.
pub async fn exact_enumerate_in_project(
    pool: &RuntimeDbPool,
    entry: &PredicateEntry,
    authorization: &AuthorizationScope,
    requested_workspace: WorkspaceId,
    stream: &StreamKey,
    project_id: Option<ProjectId>,
) -> Result<ExactCensusOutcome, ErrorCode> {
    let authorization = authorization.narrow(requested_workspace)?;
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(|_| ErrorCode::Internal)?;
    // §22.1: set isolation before the first snapshot because PostgreSQL rejects a later change.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *txn)
        .await
        .map_err(|_| ErrorCode::Internal)?;
    set_authorization_local(&mut txn, &authorization).await?;

    let registry_axes = NoteEnumerationFilter {
        lifecycle: ACTIVE_FINAL,
        ..NoteEnumerationFilter::default()
    };
    let outcome = census_in_txn(
        &mut txn,
        &CensusInputs {
            predicate_id: entry.predicate_id(),
            enumerable_scope: entry.enumerable_scope(),
            sql_predicate: entry.sql_predicate(),
            authorization: &authorization,
            workspace: requested_workspace,
            stream,
            subject_id: None,
            before_id: None,
            notes: &registry_axes,
            project_id,
            readable: None,
        },
    )
    .await;
    match outcome {
        Ok(outcome) => {
            txn.commit().await.map_err(|_| ErrorCode::Internal)?;
            Ok(outcome)
        }
        Err(error) => {
            let _ = txn.commit().await;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AUTHORIZED_CANDIDATE, NOT_TOMBSTONED, ProjectId, SECRET_LINKED, before_bounded, note_axes,
        project_scoped, readout_sql, scope_table, subject_scoped,
    };

    const SCOPE: &str = "private.memory_records WHERE memory_records.tenant_id = $1";
    const CALL: &str = "private.memory_in_project($1, memory_records.memory_id, $17::uuid)";

    #[test]
    fn project_less_readout_sql_is_the_pre_d_f_text() {
        let subject = format!(
            "{} AND {} AND {}",
            subject_scoped(9),
            before_bounded(10),
            note_axes(11)
        );
        let got = readout_sql(SCOPE, "true", None);
        let head = format!(
            "FROM {SCOPE} AND (true) AND {NOT_TOMBSTONED} AND {AUTHORIZED_CANDIDATE} AND {subject}"
        );
        assert_eq!(got.total, format!("SELECT count(*) {head}"));
        assert_eq!(
            got.ids,
            format!("SELECT memory_id {head} AND NOT ({SECRET_LINKED}) ORDER BY memory_id")
        );
        assert_eq!(
            got.secret,
            format!("SELECT count(*) {head} AND {SECRET_LINKED}")
        );
        assert_eq!(project_scoped(None, 17), "");
    }

    #[test]
    fn project_axis_is_one_predicate_call_on_all_three_statements() {
        let project = ProjectId::new();
        assert_eq!(project_scoped(Some(project), 17), format!(" AND {CALL}"));
        let got = readout_sql(SCOPE, "true", Some(project));
        for (face, sql) in [
            ("total", &got.total),
            ("ids", &got.ids),
            ("secret", &got.secret),
        ] {
            assert_eq!(sql.matches(CALL).count(), 1, "{face}: one project conjunct");
            assert!(
                !sql.contains("memory_projects"),
                "{face}: no attribution read"
            );
        }
    }

    #[test]
    fn scope_table_parses_the_registry_shape_and_rejects_mixed_scopes() {
        assert_eq!(
            scope_table("private.memory_records WHERE visibility_workspace_id = $1"),
            Some(("private", "memory_records"))
        );
        assert_eq!(
            scope_table("private.memory_records JOIN public.pool USING (x) WHERE y = $1"),
            None
        );
        assert_eq!(scope_table("no_schema_qualifier WHERE x = $1"), None);
        assert_eq!(
            scope_table("private.memory_records; DROP TABLE x WHERE a = $1"),
            None
        );
    }
}
