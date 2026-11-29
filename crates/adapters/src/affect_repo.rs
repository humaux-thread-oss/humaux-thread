//! `adapters::affect_repo` — SQL half of the §8.5.1 affect annotation axis (ADR-0030, card E1): the ONE write path
//!   onto `private.memory_affects` ([`annotate`]) and the ONE set-based read ([`AFFECTS_FOR_MEMORIES_SQL`] /
//!   [`affects_for_memories_in_txn`]) every reader shares — the PG hydrate re-check (`read_materialize`), the
//!   projection worker's payload build, and `memory.get` / `memory.enumerate` / the recall rerank.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, humaux-projection, sqlx, time]; services=[PostgreSQL(any) r=[private.memory_evidence, private.memory_records] w=[private.evidence_affects, private.memory_affects]]; env=[]; modules=[adapters::confirm_token_repo, adapters::memory_governance_repo, adapters::postgres, adapters::read_materialize, adapters::remember, adapters::stream_repo, adapters::subject_repo, application::affect, application::lifecycle_execution, domain::affect, domain::affect_read, domain::authority, domain::error, domain::identity, domain::ids, domain::subject, projection::stream]
//! Called-by: [adapters::distill_repo, adapters::memory_governance_repo, adapters::remember, gateway::bootstrap, maintenance::bootstrap, maintenance::rebuild_cli, retrieval-worker::main, tests]
//! Invariants: [affect rows are INSERT-only through the one row issuer insert_rows (declared rows via insert_in_txn,
//!   inferred DISTILL rows via insert_inferred_in_txn) and never decayed on write; the one read lets an EXPLICIT row
//!   shadow every DISTILL row of its memory; everything runs under
//!   the caller's role + RLS, so another tenant's memory is NOT_FOUND like an unknown id; a PG error propagates as
//!   ErrorCode, no fallback; the annotate re-projection ticket lands on the memory's home stream (ADR-0057 D-M)]
//! Spec: Baseline §60; ADR-0057; ADR-0058
//!
//! Rows are immutable (0156 owner trigger; no UPDATE/DELETE grant): a write is INSERT-only through
//! the ONE row issuer `insert_rows` — declared rows through [`insert_in_txn`]
//! (`memory.annotate_affect` on its own transaction, `memory.correct` inside `correct_atomically`,
//! `remember.put` inside `remember_in_txn` onto the 0157 `evidence_affects` carrier), inferred rows
//! through [`insert_inferred_in_txn`] (the distill hop's write transaction, ADR-0058 D-P; that
//! transaction's outbox DONE flip is the projection ticket) — and, for an annotated live memory, ends with one `MEMORY_LIFECYCLE` ticket on the memory's home stream (ADR-0057 D-M; the §60 issuer
//! `stream_repo::issue_ticket_in_txn`, verbatim — the same ticket `memory.supersede`/`restore`/`archive` issue) so the worker
//! re-projects the SAME deterministic point with the fresh affect payload. Decay is never
//! written: [`observed`] derives `effective_intensity(now)` from the raw row at read time.
//!
//! Every statement runs under the caller's role + RLS: another tenant's memory is not there, so
//! annotating it fails exactly like an unknown id (`NOT_FOUND`); an unknown `target_subject`
//! (id or key) is `INVALID_INPUT` through `subject_repo`'s own rule-1/2 resolver — never an
//! auto-registration (mirrors card 8).

use std::future::Future;
use std::pin::Pin;

use humaux_domain::affect::{
    AffectAnnotation, AffectFilter, AffectKind, AffectOrigin, AffectTargetScope,
    AffectTargetScopeKind, BasisPoints, EmotionLabel, INFERRED_CONFIDENCE_CEILING_BP, MoodHalfLife,
};
use humaux_domain::affect_read::AffectIndexRow;
use humaux_domain::authority::MemoryId;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_domain::subject::{SubjectDeclaration, SubjectId};
use humaux_projection::stream::StreamKey;
use sqlx::Row;
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::confirm_token_repo;
use crate::postgres::RuntimeDbPool;
use crate::remember;
use crate::stream_repo;
use crate::subject_repo;

type Txn<'c> = sqlx::Transaction<'c, sqlx::Postgres>;

/// Application-owned affect DTOs and read-time derivation (§8.5.1; ADR-0130).
pub use humaux_application::affect::{AffectRow, AnnotateDone, observed};

/// Application-owned annotation input (§8.5.1).
pub use humaux_application::remember::AffectInput;

fn db_error(error: sqlx::Error) -> ErrorCode {
    match error {
        sqlx::Error::RowNotFound => ErrorCode::NotFound,
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("42501") => ErrorCode::Forbidden,
            Some("23503") => ErrorCode::TenantBoundary,
            // 55000: the ADR-0053 PROVISIONING write gate — reachable since ADR-0054 lands the
            // annotate ticket on the request's own pair (a definite, rolled-back refusal).
            Some("23505" | "40001" | "40P01" | "55P03" | "23514" | "55000") => ErrorCode::Conflict,
            Some("22023" | "22P02" | "22003") => ErrorCode::InvalidInput,
            _ => ErrorCode::Internal,
        },
        _ => ErrorCode::DependencyUnavailable,
    }
}

/// The ONE read statement: every affect row of every memory in `$2`, one round trip whatever the
/// candidate count (the card E1 speed goal; `tests/memory_affects.rs` pins it to one table scan).
/// Ordered so a memory's annotations come back in write order.
///
/// ADR-0058 D-P (explicit remains authoritative): a memory's `DISTILL` (inferred) rows are dropped
/// when that memory has any `EXPLICIT` row — decided by a window over the SAME single scan, so the
/// recall filter, the mood rerank, `memory.get` and the projection payload all see one answer.
pub const AFFECTS_FOR_MEMORIES_SQL: &str = "SELECT affect_id, memory_id, evidence_id, affect_kind, label, valence_bp, arousal_bp, \
            dominance_bp, intensity_bp, confidence_bp, target_subject_id, target_scope_kind, \
            target_scope_id, observed_at, half_life_seconds \
     FROM (SELECT affect_id, memory_id, evidence_id, affect_kind, label, valence_bp, arousal_bp, \
                  dominance_bp, intensity_bp, confidence_bp, target_subject_id, target_scope_kind, \
                  target_scope_id, observed_at, half_life_seconds, created_at, origin, \
                  bool_or(origin = 'EXPLICIT') OVER (PARTITION BY memory_id) AS has_explicit \
           FROM private.memory_affects \
           WHERE tenant_id = $1 AND memory_id = ANY($2)) a \
     WHERE a.origin = 'EXPLICIT' OR NOT a.has_explicit \
     ORDER BY memory_id, created_at, affect_id";

fn decode_error(what: &str) -> sqlx::Error {
    sqlx::Error::Decode(format!("memory_affects.{what}: value outside the closed set").into())
}

fn row_to_affect(row: &sqlx::postgres::PgRow) -> Result<AffectRow, sqlx::Error> {
    let kind: String = row.try_get("affect_kind")?;
    let label: Option<String> = row.try_get("label")?;
    let scope_kind: Option<String> = row.try_get("target_scope_kind")?;
    let scope_id: Option<Uuid> = row.try_get("target_scope_id")?;
    let bp_signed = |name: &str| -> Result<Option<BasisPoints>, sqlx::Error> {
        row.try_get::<Option<i16>, _>(name)?
            .map(|v| BasisPoints::signed(v).map_err(|_| decode_error(name)))
            .transpose()
    };
    let bp_unit = |name: &str| -> Result<BasisPoints, sqlx::Error> {
        BasisPoints::unit(row.try_get::<i16, _>(name)?).map_err(|_| decode_error(name))
    };
    let half_life_seconds: Option<i32> = row.try_get("half_life_seconds")?;
    Ok(AffectRow {
        affect_id: row.try_get("affect_id")?,
        memory_id: row.try_get("memory_id")?,
        evidence_id: row.try_get("evidence_id")?,
        annotation: AffectAnnotation {
            kind: AffectKind::parse(&kind).ok_or_else(|| decode_error("affect_kind"))?,
            label: label
                .map(|l| EmotionLabel::parse(&l).ok_or_else(|| decode_error("label")))
                .transpose()?,
            valence: bp_signed("valence_bp")?,
            arousal: bp_signed("arousal_bp")?,
            dominance: bp_signed("dominance_bp")?,
            intensity: bp_unit("intensity_bp")?,
            confidence: bp_unit("confidence_bp")?,
            target_subject: row
                .try_get::<Option<Uuid>, _>("target_subject_id")?
                .map(SubjectId),
            target_scope: match (scope_kind, scope_id) {
                (Some(kind), Some(id)) => Some(AffectTargetScope {
                    kind: AffectTargetScopeKind::parse(&kind)
                        .ok_or_else(|| decode_error("target_scope_kind"))?,
                    id,
                }),
                _ => None,
            },
        },
        observed_at: row.try_get("observed_at")?,
        half_life: half_life_seconds
            .map(|s| {
                u64::try_from(s)
                    .ok()
                    .and_then(|s| MoodHalfLife::new(std::time::Duration::from_secs(s)).ok())
                    .ok_or_else(|| decode_error("half_life_seconds"))
            })
            .transpose()?,
    })
}

/// [`AFFECTS_FOR_MEMORIES_SQL`] in the caller's transaction (its role + RLS: the gateway's
/// tenant snapshot, the retrieval worker's headless read arc). Empty input ⇒ no query.
pub async fn affects_for_memories_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    memory_ids: &[Uuid],
) -> Result<Vec<AffectRow>, sqlx::Error> {
    if memory_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query(AFFECTS_FOR_MEMORIES_SQL)
        .bind(tenant_id)
        .bind(memory_ids)
        .fetch_all(&mut **txn)
        .await?
        .iter()
        .map(row_to_affect)
        .collect()
}

/// Supplies the projector's raw index views under the caller's transaction and RLS.
pub fn read_projection_affects<'a>(
    txn: &'a mut Txn<'_>,
    tenant_id: Uuid,
    memory_id: Uuid,
) -> Pin<Box<dyn Future<Output = Result<Vec<AffectIndexRow>, sqlx::Error>> + Send + 'a>> {
    Box::pin(async move {
        let rows = affects_for_memories_in_txn(txn, tenant_id, &[memory_id]).await?;
        Ok(rows
            .into_iter()
            .map(|row| row.annotation.index_view())
            .collect())
    })
}

/// Binds the affect query and decay policy to recall's same-snapshot re-check.
pub const RECALL_AFFECT_READER: crate::read_materialize::AffectMatchReadPort =
    |txn, tenant_id, memory_ids, filter| {
        Box::pin(async move {
            let rows = affects_for_memories_in_txn(txn, tenant_id, memory_ids).await?;
            Ok(humaux_application::affect::memories_matching(
                &AffectFilter::from_read_view(filter),
                &observed(&rows, OffsetDateTime::now_utc()),
            ))
        })
    };

/// [`affects_for_memories_in_txn`] on its own read-only transaction under `auth` (memory.get /
/// memory.enumerate item enrichment, the recall mood rerank).
pub async fn affects_for_memories(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    memory_ids: &[Uuid],
) -> Result<Vec<AffectRow>, ErrorCode> {
    if memory_ids.is_empty() {
        return Ok(Vec::new());
    }
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    confirm_token_repo::set_authorization_local(&mut txn, auth).await?;
    let rows = affects_for_memories_in_txn(&mut txn, auth.tenant_id().0, memory_ids)
        .await
        .map_err(db_error)?;
    txn.rollback().await.map_err(db_error)?;
    Ok(rows)
}

/// Which row the sole affect issuer writes: a memory's own annotation (`memory_affects`, the
/// `memory.annotate_affect` / `memory.correct` paths) or the write-side carrier declared at
/// `remember.put` (`evidence_affects`, copied onto every memory born from that Evidence by the
/// 0157 `memory_evidence` PRIMARY trigger).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AffectParent {
    Memory(Uuid),
    Evidence,
}

/// Rules 1/2 for every input's `target_subject` through the sole resolver, in the caller's
/// transaction and BEFORE any write: unknown ⇒ `INVALID_INPUT`, never auto-registered. Returns
/// the resolved id per input (same order), ready for [`insert_in_txn`].
pub async fn resolve_targets_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    inputs: &[AffectInput],
) -> Result<Vec<Option<Uuid>>, ErrorCode> {
    let mut targets = Vec::with_capacity(inputs.len());
    for input in inputs {
        let target = match (input.annotation.target_subject, &input.target_subject_key) {
            (None, None) => None,
            (Some(_), Some(_)) => return Err(ErrorCode::InvalidInput),
            (id, key) => {
                let declaration = SubjectDeclaration::new(
                    id.into_iter().collect(),
                    key.iter().cloned().collect(),
                )?;
                let resolved =
                    subject_repo::resolve_declaration_in_txn(txn, tenant_id, &declaration).await?;
                Some(resolved.first().ok_or(ErrorCode::InvalidInput)?.subject_id)
            }
        };
        targets.push(target);
    }
    Ok(targets)
}

/// The declared-affect entry onto `memory_affects` / `evidence_affects`: `targets` come from
/// [`resolve_targets_in_txn`] (same length, same order); `mood_half_life` is the frozen policy
/// stamped onto every MOOD row (`None` with a MOOD input ⇒ `DEPENDENCY_UNAVAILABLE`: the
/// deployment has not declared the policy). Rows are [`AffectOrigin::Explicit`]. INSERT-only;
/// nothing here commits.
pub async fn insert_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    parent: AffectParent,
    evidence_id: Uuid,
    inputs: &[AffectInput],
    targets: &[Option<Uuid>],
    mood_half_life: Option<MoodHalfLife>,
) -> Result<Vec<Uuid>, ErrorCode> {
    insert_rows(
        txn,
        tenant_id,
        parent,
        evidence_id,
        inputs,
        targets,
        mood_half_life,
        AffectOrigin::Explicit,
    )
    .await
}

/// ADR-0058 D-P: the distill hop's inferred affects of ONE memory it just inserted, in the hop's
/// write transaction. Only an untargeted `EMOTION` (event-bound, no half-life) whose confidence is
/// at most [`INFERRED_CONFIDENCE_CEILING_BP`] is accepted — anything else is `INVALID_INPUT`, never
/// clamped (the parser already refused it; the store CHECK refuses it a third time). Rows are
/// [`AffectOrigin::Distill`].
pub async fn insert_inferred_in_txn(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    memory_id: Uuid,
    evidence_id: Uuid,
    inferred: &[AffectAnnotation],
) -> Result<Vec<Uuid>, ErrorCode> {
    let mut inputs = Vec::with_capacity(inferred.len());
    for annotation in inferred {
        if annotation.kind != AffectKind::Emotion
            || annotation.target_subject.is_some()
            || annotation.target_scope.is_some()
            || annotation.confidence.get() > INFERRED_CONFIDENCE_CEILING_BP
        {
            return Err(ErrorCode::InvalidInput);
        }
        inputs.push(AffectInput {
            annotation: annotation.clone(),
            observed_at: None,
            target_subject_key: None,
        });
    }
    insert_rows(
        txn,
        tenant_id,
        AffectParent::Memory(memory_id),
        evidence_id,
        &inputs,
        &vec![None; inputs.len()],
        None,
        AffectOrigin::Distill,
    )
    .await
}

/// The ONE row issuer onto `memory_affects` / `evidence_affects` behind [`insert_in_txn`] and
/// [`insert_inferred_in_txn`]. `evidence_affects` has no origin column: an Evidence-carried affect
/// is declared by construction, so a non-EXPLICIT row on that arm inserts nothing and fails.
#[allow(
    clippy::too_many_arguments,
    reason = "the row issuer's inputs are exactly the row's parents, its values and its origin"
)]
async fn insert_rows(
    txn: &mut Txn<'_>,
    tenant_id: Uuid,
    parent: AffectParent,
    evidence_id: Uuid,
    inputs: &[AffectInput],
    targets: &[Option<Uuid>],
    mood_half_life: Option<MoodHalfLife>,
    origin: AffectOrigin,
) -> Result<Vec<Uuid>, ErrorCode> {
    if inputs.len() != targets.len() {
        return Err(ErrorCode::Internal);
    }
    let sql = match parent {
        AffectParent::Memory(_) => {
            "INSERT INTO private.memory_affects \
               (tenant_id, memory_id, affect_kind, label, valence_bp, arousal_bp, dominance_bp, \
                intensity_bp, confidence_bp, evidence_id, target_subject_id, target_scope_kind, \
                target_scope_id, observed_at, half_life_seconds, origin) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, coalesce($14, now()), $15, $16) \
             RETURNING affect_id"
        }
        AffectParent::Evidence => {
            "INSERT INTO private.evidence_affects \
               (tenant_id, affect_kind, label, valence_bp, arousal_bp, dominance_bp, \
                intensity_bp, confidence_bp, evidence_id, target_subject_id, target_scope_kind, \
                target_scope_id, observed_at, half_life_seconds) \
             SELECT $1, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, coalesce($14, now()), $15 \
             WHERE $2::uuid IS NULL AND $16::text = 'EXPLICIT' /* no memory yet: same 16 binds as the memory arm */ \
             RETURNING affect_id"
        }
    };
    let memory_id = match parent {
        AffectParent::Memory(id) => Some(id),
        AffectParent::Evidence => None,
    };
    let mut affect_ids = Vec::with_capacity(inputs.len());
    for (input, target_subject) in inputs.iter().zip(targets) {
        let a = &input.annotation;
        let half_life_seconds: Option<i32> = match a.kind {
            AffectKind::Emotion => None,
            AffectKind::Mood => Some(
                i32::try_from(
                    mood_half_life
                        .ok_or(ErrorCode::DependencyUnavailable)?
                        .duration()
                        .as_secs(),
                )
                .map_err(|_| ErrorCode::InvalidInput)?,
            ),
        };
        let affect_id: Uuid = sqlx::query_scalar(sql)
            .bind(tenant_id)
            .bind(memory_id)
            .bind(a.kind.as_str())
            .bind(a.label.map(EmotionLabel::as_str))
            .bind(a.valence.map(BasisPoints::get))
            .bind(a.arousal.map(BasisPoints::get))
            .bind(a.dominance.map(BasisPoints::get))
            .bind(a.intensity.get())
            .bind(a.confidence.get())
            .bind(evidence_id)
            .bind(*target_subject)
            .bind(a.target_scope.map(|s| s.kind.as_str()))
            .bind(a.target_scope.map(|s| s.id))
            .bind(input.observed_at)
            .bind(half_life_seconds)
            .bind(origin.as_str())
            .fetch_one(&mut **txn)
            .await
            .map_err(db_error)?;
        affect_ids.push(affect_id);
    }
    Ok(affect_ids)
}

/// `memory.annotate_affect` (ADR-0030 D-C) — appends `inputs` to the visible, active head memory
/// `memory_id` in one transaction and issues one `MEMORY_LIFECYCLE` re-projection ticket bound
/// to the memory's PRIMARY Evidence (also the rows' provenance `evidence_id`), on the memory's
/// home stream (`memory_governance_repo::home_stream`; `stream` is the request's, the fallback
/// for a never-projected memory and the source of tenant / domain / kind / version). Refusals, in
/// order and with nothing written: unknown / another tenant's / archived-but-invisible memory
/// ⇒ `NOT_FOUND`; a superseded or non-active version ⇒ `CONFLICT` (annotate the head); unknown
/// `target_subject` id/key ⇒ `INVALID_INPUT`. `mood_half_life` is the frozen policy stamped onto
/// every MOOD row.
pub async fn annotate(
    pool: &RuntimeDbPool,
    auth: &AuthorizationScope,
    stream: &StreamKey,
    memory_id: MemoryId,
    inputs: &[AffectInput],
    mood_half_life: MoodHalfLife,
) -> Result<AnnotateDone, ErrorCode> {
    if inputs.is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    let tenant_id = auth.tenant_id().0;
    // dep: PostgreSQL(any) — opens a PostgreSQL transaction
    let mut txn = pool.pool().begin().await.map_err(db_error)?;
    // ADR-0054 D-B: the write-scope recheck (principal + its one workspace) inside this txn.
    confirm_token_repo::set_write_authorization_local(&mut txn, auth).await?;

    let head: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT status, superseded_by FROM private.memory_records \
         WHERE tenant_id = $1 AND memory_id = $2",
    )
    .bind(tenant_id)
    .bind(memory_id.0)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db_error)?;
    let (status, superseded_by) = head.ok_or(ErrorCode::NotFound)?;
    if status != "active" || superseded_by.is_some() {
        return Err(ErrorCode::Conflict);
    }
    let evidence_id: Uuid = sqlx::query_scalar(
        "SELECT evidence_id FROM private.memory_evidence WHERE memory_id = $1 \
         ORDER BY (role = 'PRIMARY') DESC, ordinal ASC LIMIT 1",
    )
    .bind(memory_id.0)
    .fetch_optional(&mut *txn)
    .await
    .map_err(db_error)?
    .ok_or(ErrorCode::NotFound)?;

    let targets = resolve_targets_in_txn(&mut txn, tenant_id, inputs).await?;
    let affect_ids = insert_in_txn(
        &mut txn,
        tenant_id,
        AffectParent::Memory(memory_id.0),
        evidence_id,
        inputs,
        &targets,
        Some(mood_half_life),
    )
    .await?;

    // Re-projection: the payload's affect fields are written only when the worker (re)projects
    // the row — same mechanism as 0155's back-fill and every governance write.
    // ADR-0057 D-M (W3): on the memory's home stream, not the request's — a W2-routed ticket
    // would write a duplicate point into W2's family that no later W1 retire ever reaches.
    let stream = crate::memory_governance_repo::home_stream(&mut txn, stream, evidence_id).await?;
    let stream_repo::TicketIssued {
        commit_seq,
        stream_seq,
    } = stream_repo::issue_ticket_in_txn(
        &mut txn,
        &stream,
        evidence_id,
        remember::MEMORY_LIFECYCLE,
        None,
    )
    .await
    .map_err(db_error)?;
    txn.commit().await.map_err(db_error)?;
    Ok(AnnotateDone {
        memory_id: memory_id.0,
        affect_ids,
        stream_seq,
        commit_seq,
    })
}

pub type AffectStoreFactory = for<'a> fn(&'a RuntimeDbPool) -> PostgresAffectStore<'a>;
pub const AFFECT_STORE_FACTORY: AffectStoreFactory = |pool| PostgresAffectStore::new(pool);

/// PG implementation of the §8.5.1 affect read/write boundary (ADR-0130).
pub struct PostgresAffectStore<'a> {
    pool: &'a RuntimeDbPool,
}

impl<'a> PostgresAffectStore<'a> {
    /// Assemble the existing PG affect store over `pool`.
    #[must_use]
    pub fn new(pool: &'a RuntimeDbPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl humaux_application::affect::AffectStore for PostgresAffectStore<'_> {
    async fn affects_for_memories(
        &self,
        auth: &AuthorizationScope,
        memory_ids: &[Uuid],
    ) -> Result<Vec<AffectRow>, ErrorCode> {
        affects_for_memories(self.pool, auth, memory_ids).await
    }

    async fn annotate(
        &self,
        auth: &AuthorizationScope,
        stream: &humaux_application::lifecycle_execution::LifecycleStream,
        memory_id: MemoryId,
        inputs: &[AffectInput],
        mood_half_life: MoodHalfLife,
    ) -> Result<AnnotateDone, ErrorCode> {
        let stream = StreamKey::new(
            humaux_domain::ids::TenantId(stream.tenant_id),
            stream.scope_kind.clone(),
            stream.scope_id,
            stream.domain.clone(),
            stream.projection_kind.clone(),
            stream.projection_version.clone(),
        );
        annotate(self.pool, auth, &stream, memory_id, inputs, mood_half_life).await
    }
}
