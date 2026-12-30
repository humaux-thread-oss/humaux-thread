//! `adapters::relation_repo` — SQL half of the §6.1.4 relation kernel (ADR-0078 D-C, M29 T05): the one revision
//!   writer and the one current-revision reader for every relation pair, plus the ADR-0145 bi-temporal writer
//!   and as-of reader over migration 0372.
//! Depends-on: crates=[humaux-domain, sqlx]; services=[PostgreSQL(role_gateway)
//!   r=[private.assertion_conflict_events, private.assertion_contexts, private.evidence_objects,
//!   private.project_subject_relation_evidence, private.project_subject_relations,
//!   private.project_task_relation_evidence, private.project_task_relations, private.relation_predicates,
//!   private.subject_relation_evidence, private.subject_relations]
//!   w=[private.assertion_conflict_events, private.assertion_contexts, private.project_subject_relation_evidence,
//!   private.project_subject_relations, private.project_task_relation_evidence, private.project_task_relations,
//!   private.subject_relation_evidence, private.subject_relations]
//!   x=[private.visibility_allowed]]; env=[];
//!   modules=[domain::error, domain::lifecycle_types, domain::relation]
//! Called-by: [adapters::coord_task_repo, tests]
//! Invariants: [one implementation for all pairs (the pair selects the table, nothing else differs); a write is
//!   exactly one INSERT of revision = expected_revision + 1 in the caller's transaction; the tenant is the session's
//!   humaux.tenant_id, the same value RLS checks; a Project-Task CONTAINS revision is written by
//!   append_contains_revision alone (crate-private, one production call site, in coord_task_repo) and refused by
//!   append_revision and append_bitemporal_revision_in_txn before any SQL; a 23P01 exclusion rolls back to a
//!   savepoint and records STRUCTURAL_BLOCKED without aborting the caller transaction; as-of reads admit a
//!   revision only when every factual evidence child is visible]
//! Spec: Baseline §6.1.4; §52; ADR-0078 D-C; ADR-0102 D-C; ADR-0145 D5; ADR-0145 D6; ADR-0145 D7
//!
//! Every function runs in the caller's transaction under its role and RLS: the caller has already installed the
//! authorization context (`humaux.tenant_id`). Whitelist, contiguity, edge immutability, factual Evidence and
//! decider membership are enforced once, by the guard trigger (0249, replaced by 0252 and 0253), the authorisation
//! Evidence by 0253's FK and CHECK; all surface here as [`ErrorCode`]s.

use std::ops::Bound;

use humaux_domain::error::ErrorCode;
use humaux_domain::relation::{
    AsOfQuery, AssertionConflictEvent, AssertionContextId, BiTemporalRevisionInput,
    BiTemporalValidity, DecidedBy, ModelRef, RelationEdge, RelationId, RelationKind, RelationPair,
    Timestamp, Validity,
};
use humaux_domain::{
    AssertionConflictKind, AssertionConflictStatus, AssertionContextKind, RelationTimeMode,
};
use sqlx::Row;
use sqlx::types::Uuid;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// Constraint name the 0249 guard raises when `expected_revision` is ahead of the relation's current revision.
const REVISION_CONTIGUOUS: &str = "relation_revision_contiguous";

/// One stored revision of a relation (§6.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationRevision {
    /// The relation this revision belongs to.
    pub relation_id: RelationId,
    /// 1-based revision number; the highest one is the current state.
    pub revision: i64,
    /// The relation's edge (identical in every revision).
    pub edge: RelationEdge,
    /// Valid time; empty = retracted.
    pub valid: Validity,
    /// Who decided this revision.
    pub decided_by: DecidedBy,
    /// Provenance only, never authority.
    pub proposed_by: Option<ModelRef>,
    /// Factual evidence.
    pub factual_evidence_ids: Vec<Uuid>,
    /// Authorisation evidence, kept apart from the factual evidence.
    pub authorization_evidence_id: Uuid,
}

/// The write target per pair, spelled as a full `INSERT INTO` phrase so the dep map witnesses the write.
fn insert_into(pair: RelationPair) -> &'static str {
    match pair {
        RelationPair::ProjectTask => "INSERT INTO private.project_task_relations",
        RelationPair::ProjectSubject => "INSERT INTO private.project_subject_relations",
        RelationPair::SubjectSubject => "INSERT INTO private.subject_relations",
    }
}

fn table(pair: RelationPair) -> &'static str {
    match pair {
        RelationPair::ProjectTask => "private.project_task_relations",
        RelationPair::ProjectSubject => "private.project_subject_relations",
        RelationPair::SubjectSubject => "private.subject_relations",
    }
}

/// The provenance columns of one revision (§6.1.4 ⑦), grouped so the two writers share one private body without a
/// second long argument list.
#[derive(Debug, Clone, Copy)]
pub struct Provenance<'a> {
    /// Who decided this revision.
    pub decided_by: &'a DecidedBy,
    /// Provenance only, never authority.
    pub proposed_by: Option<&'a ModelRef>,
    /// Factual evidence.
    pub factual_evidence_ids: &'a [Uuid],
    /// Authorisation evidence, kept apart from the factual evidence.
    pub authorization_evidence_id: Uuid,
}

/// §52 mapping for the kernel's statements. A lost race (PK) and a stale-ahead `expected_revision` are both
/// `CONFLICT`: the caller re-reads the current revision. An unknown, invisible or foreign-tenant endpoint or
/// Evidence (FK / guard, both 23503), a `principal:` decider that is no live member here (guard, 23503), a
/// non-whitelisted triple, an edge change and an authorisation Evidence repeated among the factual ones (23514) are
/// `INVALID_INPUT`, with no existence oracle between "missing" and "another tenant's".
fn db_error(error: sqlx::Error) -> ErrorCode {
    match error {
        sqlx::Error::Database(ref db) => match (db.code().as_deref(), db.constraint()) {
            (Some("23505"), _) | (Some("23514"), Some(REVISION_CONTIGUOUS)) => ErrorCode::Conflict,
            (Some("23503" | "23514"), _) => ErrorCode::InvalidInput,
            (Some("42501"), _) => ErrorCode::Forbidden,
            _ => ErrorCode::Internal,
        },
        _ => ErrorCode::DependencyUnavailable,
    }
}

/// §6.1.4 ③ CAS write: appends revision `expected_revision + 1` of `relation_id` (`expected_revision = 0` creates
/// the relation). Returns the new revision number. A concurrent writer with the same `expected_revision` loses on
/// the primary key; both a lost race and an `expected_revision` that is not the current revision are `CONFLICT`.
///
/// Migration 0253 (§6.1.4): `authorization_evidence_id` must be an Evidence of the session tenant;
/// `factual_evidence_ids` must be distinct Evidence the caller can see there and must not contain it; a
/// [`DecidedBy::Principal`] must resolve to an ACTIVE user with an ACTIVE membership in the tenant, the tenant
/// itself ACTIVE (a machine key never decides). Each violation is `INVALID_INPUT`.
///
/// ADR-0102 D-C: a Project-Task `CONTAINS` edge is refused here with `INVALID_INPUT` before any SQL; its one writer is
/// `coord_task_repo::set_task_project_in_txn` through `append_contains_revision`. `REFERENCES` and every other
/// kind stay free.
///
/// Precondition (§6.1.4, design v0.2 §15.2): the caller has verified that both endpoints of `edge` are visible in
/// its authorised workspaces before calling. This function checks tenant scope only (`coord.tasks` has no workspace
/// column).
#[allow(clippy::too_many_arguments)] // ADR-0078 D-C: the revision columns, one argument each.
pub async fn append_revision(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation_id: RelationId,
    expected_revision: i64,
    valid: &Validity,
    decided_by: &DecidedBy,
    proposed_by: Option<&ModelRef>,
    factual_evidence_ids: &[Uuid],
    authorization_evidence_id: Uuid,
) -> Result<i64, ErrorCode> {
    if edge.kind == RelationKind::Contains {
        return Err(ErrorCode::InvalidInput);
    }
    let provenance = Provenance {
        decided_by,
        proposed_by,
        factual_evidence_ids,
        authorization_evidence_id,
    };
    write_revision(
        txn,
        edge,
        relation_id,
        expected_revision,
        valid,
        &provenance,
    )
    .await
}

/// ADR-0102 D-A / D-C: the CAS write of a Project-Task `CONTAINS` revision, same contract as [`append_revision`]. Crate
/// private: `coord_task_repo::set_task_project_in_txn` is its one production caller (xtask `m18_task_project_sole_writer`
/// asserts `== 1`). Any other kind is `INVALID_INPUT` before any SQL.
pub(crate) async fn append_contains_revision(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation_id: RelationId,
    expected_revision: i64,
    valid: &Validity,
    provenance: &Provenance<'_>,
) -> Result<i64, ErrorCode> {
    if edge.kind != RelationKind::Contains {
        return Err(ErrorCode::InvalidInput);
    }
    write_revision(txn, edge, relation_id, expected_revision, valid, provenance).await
}

/// The one INSERT of a revision, shared by both writers so there is no second SQL string for a pair's table.
async fn write_revision(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation_id: RelationId,
    expected_revision: i64,
    valid: &Validity,
    provenance: &Provenance<'_>,
) -> Result<i64, ErrorCode> {
    if expected_revision < 0 {
        return Err(ErrorCode::InvalidInput);
    }
    let revision = expected_revision
        .checked_add(1)
        .ok_or(ErrorCode::InvalidInput)?;
    let (starts, ends): (Vec<i64>, Vec<Option<i64>>) = valid.segments().iter().copied().unzip();
    // Exact µs -> timestamptz: whole seconds through to_timestamp, the remainder as an interval (no float rounding).
    let sql = format!(
        "{} (tenant_id, relation_id, revision, src_id, dst_id, relation_kind, valid, decided_by, \
         proposed_by, factual_evidence_ids, authorization_evidence_id) \
         VALUES (NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, \
         (SELECT coalesce(range_agg(tstzrange( \
            to_timestamp(s / 1000000) + (s % 1000000) * interval '1 microsecond', \
            to_timestamp(e / 1000000) + (e % 1000000) * interval '1 microsecond', '[)')), '{{}}') \
            FROM unnest($6::bigint[], $7::bigint[]) AS v(s, e)), \
         $8, $9, $10, $11)",
        insert_into(edge.kind.pair())
    );
    sqlx::query(&sql)
        .bind(relation_id.0)
        .bind(revision)
        .bind(edge.src_id)
        .bind(edge.dst_id)
        .bind(edge.kind.as_str())
        .bind(starts)
        .bind(ends)
        .bind(provenance.decided_by.to_wire())
        .bind(provenance.proposed_by.map(ModelRef::to_wire))
        .bind(provenance.factual_evidence_ids)
        .bind(provenance.authorization_evidence_id)
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;
    Ok(revision)
}

/// §6.1.4 ①: the current state of `relation_id` in `pair` (its highest revision) under the caller's tenant, or
/// `None` when the relation does not exist or is not visible. A stored value this module cannot parse is
/// `INTERNAL`.
pub async fn current_revision(
    txn: &mut Txn<'_>,
    pair: RelationPair,
    relation_id: RelationId,
) -> Result<Option<RelationRevision>, ErrorCode> {
    let sql = format!(
        "SELECT r.revision, r.src_id, r.dst_id, r.relation_kind, r.decided_by, r.proposed_by, \
                r.factual_evidence_ids, r.authorization_evidence_id, \
                array(SELECT (extract(epoch FROM lower(x)) * 1000000)::bigint FROM unnest(r.valid) x \
                      ORDER BY lower(x)) AS starts, \
                array(SELECT (extract(epoch FROM upper(x)) * 1000000)::bigint FROM unnest(r.valid) x \
                      ORDER BY lower(x)) AS ends \
           FROM {} r \
          WHERE r.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND r.relation_id = $1 \
          ORDER BY r.revision DESC LIMIT 1",
        table(pair)
    );
    let Some(row) = sqlx::query(&sql)
        .bind(relation_id.0)
        .fetch_optional(&mut **txn)
        .await
        .map_err(db_error)?
    else {
        return Ok(None);
    };
    let read = |_: sqlx::Error| ErrorCode::Internal;
    let kind: String = row.try_get("relation_kind").map_err(read)?;
    let decided_by: String = row.try_get("decided_by").map_err(read)?;
    let proposed_by: Option<String> = row.try_get("proposed_by").map_err(read)?;
    let starts: Vec<i64> = row.try_get("starts").map_err(read)?;
    let ends: Vec<Option<i64>> = row.try_get("ends").map_err(read)?;
    let ranges: Vec<_> = starts
        .into_iter()
        .zip(ends)
        .map(|(s, e)| {
            (
                Bound::Included(Timestamp::Micros(s)),
                e.map_or(Bound::Unbounded, |e| Bound::Excluded(Timestamp::Micros(e))),
            )
        })
        .collect();
    Ok(Some(RelationRevision {
        relation_id,
        revision: row.try_get("revision").map_err(read)?,
        edge: RelationEdge {
            src_id: row.try_get("src_id").map_err(read)?,
            kind: RelationKind::parse(&kind).ok_or(ErrorCode::Internal)?,
            dst_id: row.try_get("dst_id").map_err(read)?,
        },
        valid: Validity::new(&ranges).map_err(|_| ErrorCode::Internal)?,
        decided_by: DecidedBy::parse(&decided_by).ok_or(ErrorCode::Internal)?,
        proposed_by: proposed_by
            .as_deref()
            .map(|p| ModelRef::parse(p).ok_or(ErrorCode::Internal))
            .transpose()?,
        factual_evidence_ids: row.try_get("factual_evidence_ids").map_err(read)?,
        authorization_evidence_id: row.try_get("authorization_evidence_id").map_err(read)?,
    }))
}

const BITEMPORAL_SAVEPOINT: &str = "relation_bitemporal_insert";

/// Outcome of [`append_bitemporal_revision_in_txn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BiTemporalWriteOutcome {
    /// The revision and its evidence children were inserted.
    Appended {
        /// New revision number.
        revision: i64,
    },
    /// A `23P01` exclusion blocked the write; the conflict event is durable in the caller transaction.
    ConflictBlocked {
        /// Idempotent conflict event id.
        conflict_event_id: Uuid,
        /// Exclusion constraint name stored as `detail_code`.
        detail_code: String,
    },
}

/// One as-of revision, including the 0372 bi-temporal columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiTemporalRelationRevision {
    /// The relation this revision belongs to.
    pub relation_id: RelationId,
    /// 1-based revision number.
    pub revision: i64,
    /// The relation's edge.
    pub edge: RelationEdge,
    /// Known valid time, unknown, or retraction.
    pub validity: BiTemporalValidity,
    /// Who decided this revision.
    pub decided_by: DecidedBy,
    /// Provenance only, never authority.
    pub proposed_by: Option<ModelRef>,
    /// Factual evidence.
    pub factual_evidence_ids: Vec<Uuid>,
    /// Authorisation evidence.
    pub authorization_evidence_id: Uuid,
    /// Assertion context.
    pub context_id: AssertionContextId,
    /// Known-from (`recorded_at`) in microseconds, or a special timestamp.
    pub recorded_at: Timestamp,
    /// Close-once known-to, if closed.
    pub known_to: Option<Timestamp>,
    /// Declared factual-evidence dependency count.
    pub dependency_count: i32,
}

fn pair_wire(pair: RelationPair) -> &'static str {
    match pair {
        RelationPair::ProjectTask => "PROJECT_TASK",
        RelationPair::ProjectSubject => "PROJECT_SUBJECT",
        RelationPair::SubjectSubject => "SUBJECT_SUBJECT",
    }
}

fn evidence_table(pair: RelationPair) -> &'static str {
    match pair {
        RelationPair::ProjectTask => "private.project_task_relation_evidence",
        RelationPair::ProjectSubject => "private.project_subject_relation_evidence",
        RelationPair::SubjectSubject => "private.subject_relation_evidence",
    }
}

fn evidence_insert(pair: RelationPair) -> &'static str {
    match pair {
        RelationPair::ProjectTask => "INSERT INTO private.project_task_relation_evidence",
        RelationPair::ProjectSubject => "INSERT INTO private.project_subject_relation_evidence",
        RelationPair::SubjectSubject => "INSERT INTO private.subject_relation_evidence",
    }
}

fn finite_micros(ts: Timestamp) -> Result<i64, ErrorCode> {
    match ts {
        Timestamp::Micros(t) => Ok(t),
        Timestamp::NegInfinity | Timestamp::Infinity => Err(ErrorCode::InvalidInput),
    }
}

fn timestamp_sql(param: &str) -> String {
    format!("(to_timestamp({param} / 1000000) + ({param} % 1000000) * interval '1 microsecond')")
}

fn is_exclusion(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23P01") => {
            Some(db.constraint().unwrap_or("exclusion_violation").to_string())
        }
        _ => None,
    }
}

fn parse_time_mode(s: &str) -> Option<RelationTimeMode> {
    RelationTimeMode::ALL
        .into_iter()
        .find(|mode| mode.as_str() == s)
}

fn parse_conflict_kind(s: &str) -> Option<AssertionConflictKind> {
    AssertionConflictKind::ALL
        .into_iter()
        .find(|kind| kind.as_str() == s)
}

fn parse_conflict_status(s: &str) -> Option<AssertionConflictStatus> {
    AssertionConflictStatus::ALL
        .into_iter()
        .find(|status| status.as_str() == s)
}

fn validity_from_row(
    valid_is_null: bool,
    starts: Vec<i64>,
    ends: Vec<Option<i64>>,
) -> Result<BiTemporalValidity, ErrorCode> {
    if valid_is_null {
        return Ok(BiTemporalValidity::Unknown);
    }
    let ranges: Vec<_> = starts
        .into_iter()
        .zip(ends)
        .map(|(s, e)| {
            (
                Bound::Included(Timestamp::Micros(s)),
                e.map_or(Bound::Unbounded, |e| Bound::Excluded(Timestamp::Micros(e))),
            )
        })
        .collect();
    Ok(BiTemporalValidity::Known(
        Validity::new(&ranges).map_err(|_| ErrorCode::Internal)?,
    ))
}

async fn select_context(
    txn: &mut Txn<'_>,
    kind: AssertionContextKind,
    scope_id: Option<Uuid>,
) -> Result<Option<AssertionContextId>, ErrorCode> {
    let row = sqlx::query(
        "SELECT context_id FROM private.assertion_contexts \
          WHERE tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND context_kind = $1 \
            AND scope_id IS NOT DISTINCT FROM $2 \
          ORDER BY created_at, context_id LIMIT 1",
    )
    .bind(kind.as_str())
    .bind(scope_id)
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?;
    Ok(row.map(|r| AssertionContextId(r.get("context_id"))))
}

/// Idempotently returns the tenant's `TENANT_GLOBAL` assertion context, inserting it when absent.
pub async fn ensure_tenant_global_context_in_txn(
    txn: &mut Txn<'_>,
) -> Result<AssertionContextId, ErrorCode> {
    if let Some(id) = select_context(txn, AssertionContextKind::TenantGlobal, None).await? {
        return Ok(id);
    }
    sqlx::query(
        "INSERT INTO private.assertion_contexts (tenant_id, context_kind, scope_id) \
         VALUES (NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, 'TENANT_GLOBAL', NULL) \
         ON CONFLICT (tenant_id) WHERE context_kind = 'TENANT_GLOBAL' DO NOTHING",
    )
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    select_context(txn, AssertionContextKind::TenantGlobal, None)
        .await?
        .ok_or(ErrorCode::Internal)
}

/// Idempotently returns a `WORKSPACE` or `PROJECT` assertion context for `scope_id`.
pub async fn ensure_scoped_context_in_txn(
    txn: &mut Txn<'_>,
    kind: AssertionContextKind,
    scope_id: Uuid,
) -> Result<AssertionContextId, ErrorCode> {
    if kind == AssertionContextKind::TenantGlobal {
        return Err(ErrorCode::InvalidInput);
    }
    if let Some(id) = select_context(txn, kind, Some(scope_id)).await? {
        return Ok(id);
    }
    sqlx::query(
        "INSERT INTO private.assertion_contexts (tenant_id, context_kind, scope_id) \
         SELECT NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2 \
          WHERE NOT EXISTS ( \
            SELECT 1 FROM private.assertion_contexts c \
             WHERE c.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
               AND c.context_kind = $1 AND c.scope_id = $2)",
    )
    .bind(kind.as_str())
    .bind(scope_id)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    select_context(txn, kind, Some(scope_id))
        .await?
        .ok_or(ErrorCode::Internal)
}

async fn lookup_predicate(
    txn: &mut Txn<'_>,
    kind: RelationKind,
) -> Result<(bool, RelationTimeMode), ErrorCode> {
    let row = sqlx::query(
        "SELECT single_valued, time_mode FROM private.relation_predicates WHERE relation_kind = $1",
    )
    .bind(kind.as_str())
    .fetch_optional(&mut **txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::InvalidInput)?;
    let time_mode = parse_time_mode(row.try_get("time_mode").map_err(|_| ErrorCode::Internal)?)
        .ok_or(ErrorCode::Internal)?;
    Ok((
        row.try_get("single_valued")
            .map_err(|_| ErrorCode::Internal)?,
        time_mode,
    ))
}

async fn record_structural_conflict(
    txn: &mut Txn<'_>,
    pair: RelationPair,
    relation_id: RelationId,
    revision: i64,
    detail_code: &str,
) -> Result<BiTemporalWriteOutcome, ErrorCode> {
    sqlx::query(
        "INSERT INTO private.assertion_conflict_events ( \
            tenant_id, relation_pair, relation_id, revision, conflict_kind, resolution_status, detail_code) \
         VALUES (NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2, $3, \
                 'STRUCTURAL_BLOCKED', 'OPEN', $4) \
         ON CONFLICT (tenant_id, relation_pair, relation_id, revision, conflict_kind) DO NOTHING",
    )
    .bind(pair_wire(pair))
    .bind(relation_id.0)
    .bind(revision)
    .bind(detail_code)
    .execute(&mut **txn)
    .await
    .map_err(db_error)?;
    let conflict_event_id: Uuid = sqlx::query(
        "SELECT conflict_event_id FROM private.assertion_conflict_events \
          WHERE tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND relation_pair = $1 AND relation_id = $2 AND revision = $3 \
            AND conflict_kind = 'STRUCTURAL_BLOCKED'",
    )
    .bind(pair_wire(pair))
    .bind(relation_id.0)
    .bind(revision)
    .fetch_one(&mut **txn)
    .await
    .map_err(db_error)?
    .try_get("conflict_event_id")
    .map_err(|_| ErrorCode::Internal)?;
    Ok(BiTemporalWriteOutcome::ConflictBlocked {
        conflict_event_id,
        detail_code: detail_code.to_string(),
    })
}

/// ADR-0145 D5–D7: appends one bi-temporal revision and its evidence children in the caller's transaction.
/// `CONTAINS` is refused before SQL. A `23P01` exclusion rolls back to a savepoint, records
/// `STRUCTURAL_BLOCKED`, and returns [`BiTemporalWriteOutcome::ConflictBlocked`].
pub async fn append_bitemporal_revision_in_txn(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation_id: RelationId,
    expected_revision: i64,
    input: &BiTemporalRevisionInput,
) -> Result<BiTemporalWriteOutcome, ErrorCode> {
    if edge.kind == RelationKind::Contains {
        return Err(ErrorCode::InvalidInput);
    }
    if expected_revision < 0 {
        return Err(ErrorCode::InvalidInput);
    }
    let revision = expected_revision
        .checked_add(1)
        .ok_or(ErrorCode::InvalidInput)?;
    let (single_valued, time_mode) = lookup_predicate(txn, edge.kind).await?;
    if single_valued != edge.kind.single_valued() || time_mode != edge.kind.time_mode() {
        return Err(ErrorCode::InvalidInput);
    }
    input
        .validity
        .clone()
        .admit(time_mode)
        .map_err(|_| ErrorCode::InvalidInput)?;
    i32::try_from(input.factual_evidence_ids.len()).map_err(|_| ErrorCode::InvalidInput)?;
    let pair = edge.kind.pair();
    sqlx::query(&format!("SAVEPOINT {BITEMPORAL_SAVEPOINT}"))
        .execute(&mut **txn)
        .await
        .map_err(db_error)?;

    let insert_result = insert_bitemporal_row(
        txn,
        edge,
        relation_id,
        revision,
        input,
        single_valued,
        time_mode,
    )
    .await;
    match insert_result {
        Ok(()) => {
            sqlx::query(&format!("RELEASE SAVEPOINT {BITEMPORAL_SAVEPOINT}"))
                .execute(&mut **txn)
                .await
                .map_err(db_error)?;
            Ok(BiTemporalWriteOutcome::Appended { revision })
        }
        Err(error) => {
            sqlx::query(&format!("ROLLBACK TO SAVEPOINT {BITEMPORAL_SAVEPOINT}"))
                .execute(&mut **txn)
                .await
                .map_err(db_error)?;
            sqlx::query(&format!("RELEASE SAVEPOINT {BITEMPORAL_SAVEPOINT}"))
                .execute(&mut **txn)
                .await
                .map_err(db_error)?;
            if let Some(detail_code) = is_exclusion(&error) {
                return record_structural_conflict(txn, pair, relation_id, revision, &detail_code)
                    .await;
            }
            Err(db_error(error))
        }
    }
}

async fn insert_bitemporal_row(
    txn: &mut Txn<'_>,
    edge: &RelationEdge,
    relation_id: RelationId,
    revision: i64,
    input: &BiTemporalRevisionInput,
    single_valued: bool,
    time_mode: RelationTimeMode,
) -> Result<(), sqlx::Error> {
    let pair = edge.kind.pair();
    let dependency_count = i32::try_from(input.factual_evidence_ids.len())
        .map_err(|_| sqlx::Error::Protocol("factual evidence count exceeds i32".into()))?;
    match &input.validity {
        BiTemporalValidity::Unknown => {
            let sql = format!(
                "{} (tenant_id, relation_id, revision, src_id, dst_id, relation_kind, valid, decided_by, \
                 proposed_by, factual_evidence_ids, authorization_evidence_id, context_id, single_valued, \
                 time_mode, dependency_count) \
                 VALUES (NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, \
                 NULL, $6, $7, $8, $9, $10, $11, $12, $13)",
                insert_into(pair)
            );
            sqlx::query(&sql)
                .bind(relation_id.0)
                .bind(revision)
                .bind(edge.src_id)
                .bind(edge.dst_id)
                .bind(edge.kind.as_str())
                .bind(input.decided_by.to_wire())
                .bind(input.proposed_by.as_ref().map(ModelRef::to_wire))
                .bind(&input.factual_evidence_ids)
                .bind(input.authorization_evidence_id)
                .bind(input.context_id.0)
                .bind(single_valued)
                .bind(time_mode.as_str())
                .bind(dependency_count)
                .execute(&mut **txn)
                .await?;
        }
        BiTemporalValidity::Known(valid) => {
            let (starts, ends): (Vec<i64>, Vec<Option<i64>>) =
                valid.segments().iter().copied().unzip();
            let sql = format!(
                "{} (tenant_id, relation_id, revision, src_id, dst_id, relation_kind, valid, decided_by, \
                 proposed_by, factual_evidence_ids, authorization_evidence_id, context_id, single_valued, \
                 time_mode, dependency_count) \
                 VALUES (NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, \
                 (SELECT coalesce(range_agg(tstzrange( \
                    to_timestamp(s / 1000000) + (s % 1000000) * interval '1 microsecond', \
                    to_timestamp(e / 1000000) + (e % 1000000) * interval '1 microsecond', '[)')), '{{}}') \
                    FROM unnest($6::bigint[], $7::bigint[]) AS v(s, e)), \
                 $8, $9, $10, $11, $12, $13, $14, $15)",
                insert_into(pair)
            );
            sqlx::query(&sql)
                .bind(relation_id.0)
                .bind(revision)
                .bind(edge.src_id)
                .bind(edge.dst_id)
                .bind(edge.kind.as_str())
                .bind(starts)
                .bind(ends)
                .bind(input.decided_by.to_wire())
                .bind(input.proposed_by.as_ref().map(ModelRef::to_wire))
                .bind(&input.factual_evidence_ids)
                .bind(input.authorization_evidence_id)
                .bind(input.context_id.0)
                .bind(single_valued)
                .bind(time_mode.as_str())
                .bind(dependency_count)
                .execute(&mut **txn)
                .await?;
        }
    }
    if !input.factual_evidence_ids.is_empty() {
        let child_sql = format!(
            "{} (tenant_id, relation_id, revision, evidence_id) \
             SELECT NULLIF(current_setting('humaux.tenant_id', true), '')::uuid, $1, $2, e.evidence_id \
               FROM unnest($3::uuid[]) AS e(evidence_id)",
            evidence_insert(pair)
        );
        sqlx::query(&child_sql)
            .bind(relation_id.0)
            .bind(revision)
            .bind(&input.factual_evidence_ids)
            .execute(&mut **txn)
            .await?;
    }
    Ok(())
}

/// Close-once `known_to` update under the narrow `UPDATE (known_to)` grant.
pub async fn close_known_to_in_txn(
    txn: &mut Txn<'_>,
    pair: RelationPair,
    relation_id: RelationId,
    revision: i64,
    known_to: Timestamp,
) -> Result<(), ErrorCode> {
    let known_to_micros = finite_micros(known_to)?;
    if revision < 1 {
        return Err(ErrorCode::InvalidInput);
    }
    let sql = format!(
        "UPDATE {} SET known_to = {} \
          WHERE tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND relation_id = $2 AND revision = $3 AND known_to IS NULL \
            AND {} >= recorded_at",
        table(pair),
        timestamp_sql("$1"),
        timestamp_sql("$1")
    );
    let result = sqlx::query(&sql)
        .bind(known_to_micros)
        .bind(relation_id.0)
        .bind(revision)
        .execute(&mut **txn)
        .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => Ok(()),
        Ok(_) => {
            let row = sqlx::query(&format!(
                "SELECT known_to IS NOT NULL AS closed, \
                        ({} < recorded_at) AS too_early \
                   FROM {} \
                  WHERE tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
                    AND relation_id = $2 AND revision = $3",
                timestamp_sql("$1"),
                table(pair)
            ))
            .bind(known_to_micros)
            .bind(relation_id.0)
            .bind(revision)
            .fetch_optional(&mut **txn)
            .await
            .map_err(db_error)?;
            match row {
                Some(r) if r.try_get::<bool, _>("too_early").unwrap_or(false) => {
                    Err(ErrorCode::InvalidInput)
                }
                Some(_) => Err(ErrorCode::Conflict),
                None => Err(ErrorCode::Conflict),
            }
        }
        Err(error) => match error {
            sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23514") => {
                Err(ErrorCode::InvalidInput)
            }
            other => Err(db_error(other)),
        },
    }
}

/// Caller visibility for [`list_as_of_in_txn`]. An empty workspace list admits no
/// `WORKSPACE_SHARED` evidence.
#[derive(Debug, Clone, Copy)]
pub struct AsOfVisibility<'a> {
    /// Calling user. `USER_PRIVATE` evidence counts only when this matches the owner.
    pub user_id: Option<Uuid>,
    /// Workspaces the caller may read. Empty means no workspace-shared evidence is visible.
    pub allowed_workspace_ids: &'a [Uuid],
}

/// As-of read: `known_during` contains `known_at`, known non-empty `valid` contains `valid_at`, and every
/// factual evidence child is live and visible under `private.visibility_allowed`.
pub async fn list_as_of_in_txn(
    txn: &mut Txn<'_>,
    pair: RelationPair,
    query: &AsOfQuery,
    visibility: AsOfVisibility<'_>,
) -> Result<Vec<BiTemporalRelationRevision>, ErrorCode> {
    let valid_at = finite_micros(query.valid_at)?;
    let known_at = finite_micros(query.known_at)?;
    let sql = format!(
        "SELECT r.relation_id, r.revision, r.src_id, r.dst_id, r.relation_kind, r.decided_by, r.proposed_by, \
                r.factual_evidence_ids, r.authorization_evidence_id, r.context_id, r.dependency_count, \
                (r.valid IS NULL) AS valid_is_null, \
                (extract(epoch FROM r.recorded_at) * 1000000)::bigint AS recorded_micros, \
                CASE WHEN r.known_to IS NULL THEN NULL \
                     ELSE (extract(epoch FROM r.known_to) * 1000000)::bigint END AS known_to_micros, \
                array(SELECT (extract(epoch FROM lower(x)) * 1000000)::bigint FROM unnest(r.valid) x \
                      ORDER BY lower(x)) AS starts, \
                array(SELECT (extract(epoch FROM upper(x)) * 1000000)::bigint FROM unnest(r.valid) x \
                      ORDER BY lower(x)) AS ends \
           FROM {} r \
          WHERE r.tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND r.known_during @> {} \
            AND r.valid IS NOT NULL \
            AND NOT isempty(r.valid) \
            AND r.valid @> {} \
            AND ($3::uuid IS NULL OR r.context_id = $3) \
            AND ( \
              SELECT count(*) FROM {} c \
              JOIN private.evidence_objects e \
                ON e.tenant_id = c.tenant_id AND e.evidence_id = c.evidence_id \
             WHERE c.tenant_id = r.tenant_id AND c.relation_id = r.relation_id AND c.revision = r.revision \
               AND e.visibility_class IS NOT NULL \
               AND e.payload_sha256 IS NOT NULL \
               AND e.data_class IS NOT NULL \
               AND e.data_class <> 'SECRET_MATERIAL' \
               AND COALESCE(private.visibility_allowed( \
                     e.visibility_class, true, \
                     e.visibility_user_id = $5, \
                     e.visibility_workspace_id = ANY($4::uuid[])), false) \
            ) = r.dependency_count \
          ORDER BY r.relation_id, r.revision",
        table(pair),
        timestamp_sql("$1"),
        timestamp_sql("$2"),
        evidence_table(pair)
    );
    let rows = sqlx::query(&sql)
        .bind(known_at)
        .bind(valid_at)
        .bind(query.context_id.map(|id| id.0))
        .bind(visibility.allowed_workspace_ids)
        .bind(visibility.user_id)
        .fetch_all(&mut **txn)
        .await
        .map_err(db_error)?;
    let read = |_: sqlx::Error| ErrorCode::Internal;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: String = row.try_get("relation_kind").map_err(read)?;
        let decided_by: String = row.try_get("decided_by").map_err(read)?;
        let proposed_by: Option<String> = row.try_get("proposed_by").map_err(read)?;
        let starts: Vec<i64> = row.try_get("starts").map_err(read)?;
        let ends: Vec<Option<i64>> = row.try_get("ends").map_err(read)?;
        let known_to_micros: Option<i64> = row.try_get("known_to_micros").map_err(read)?;
        out.push(BiTemporalRelationRevision {
            relation_id: RelationId(row.try_get("relation_id").map_err(read)?),
            revision: row.try_get("revision").map_err(read)?,
            edge: RelationEdge {
                src_id: row.try_get("src_id").map_err(read)?,
                kind: RelationKind::parse(&kind).ok_or(ErrorCode::Internal)?,
                dst_id: row.try_get("dst_id").map_err(read)?,
            },
            validity: validity_from_row(row.try_get("valid_is_null").map_err(read)?, starts, ends)?,
            decided_by: DecidedBy::parse(&decided_by).ok_or(ErrorCode::Internal)?,
            proposed_by: proposed_by
                .as_deref()
                .map(|p| ModelRef::parse(p).ok_or(ErrorCode::Internal))
                .transpose()?,
            factual_evidence_ids: row.try_get("factual_evidence_ids").map_err(read)?,
            authorization_evidence_id: row.try_get("authorization_evidence_id").map_err(read)?,
            context_id: AssertionContextId(row.try_get("context_id").map_err(read)?),
            recorded_at: Timestamp::Micros(row.try_get("recorded_micros").map_err(read)?),
            known_to: known_to_micros.map(Timestamp::Micros),
            dependency_count: row.try_get("dependency_count").map_err(read)?,
        });
    }
    Ok(out)
}

/// Lists append-only conflict events for one relation in `pair`.
pub async fn list_conflict_events_in_txn(
    txn: &mut Txn<'_>,
    pair: RelationPair,
    relation_id: RelationId,
) -> Result<Vec<AssertionConflictEvent>, ErrorCode> {
    let rows = sqlx::query(
        "SELECT conflict_event_id, revision, conflict_kind, resolution_status, detail_code \
           FROM private.assertion_conflict_events \
          WHERE tenant_id = NULLIF(current_setting('humaux.tenant_id', true), '')::uuid \
            AND relation_pair = $1 AND relation_id = $2 \
          ORDER BY created_at, conflict_event_id",
    )
    .bind(pair_wire(pair))
    .bind(relation_id.0)
    .fetch_all(&mut **txn)
    .await
    .map_err(db_error)?;
    let read = |_: sqlx::Error| ErrorCode::Internal;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: String = row.try_get("conflict_kind").map_err(read)?;
        let status: String = row.try_get("resolution_status").map_err(read)?;
        out.push(AssertionConflictEvent {
            conflict_event_id: row.try_get("conflict_event_id").map_err(read)?,
            relation_pair: pair,
            relation_id,
            revision: row.try_get("revision").map_err(read)?,
            conflict_kind: parse_conflict_kind(&kind).ok_or(ErrorCode::Internal)?,
            resolution_status: parse_conflict_status(&status).ok_or(ErrorCode::Internal)?,
            detail_code: row.try_get("detail_code").map_err(read)?,
        });
    }
    Ok(out)
}
