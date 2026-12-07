//! `adapters::scheduler` — §32.0 Distributed Scheduler Leadership + §32.1 Scheduler Singleton/Failover Gate
//!   (G32-1/G80-38).
//! Depends-on: crates=[serde_json, sqlx]; services=[PostgreSQL(role_gateway) w=[ops.jobs, ops.scheduler_leases]];
//!   env=[]; modules=[adapters::postgres]
//! Called-by: [tests]
//! Invariants: [a periodic enqueue needs both the logical lease (one INSERT into ops.scheduler_leases, 23505 =
//!   HeldByOther) and the ops.jobs idempotency constraint (§32.1); a dead replica simply stops racing]
//! Spec: Baseline §32.1; §80.1
//!
//! §32.1 scopes leases to one tick so survivors can contend for the next tick after a replica dies (G32-1/G80-38).

use sqlx::Row;
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use crate::postgres::RuntimeDbPool;

/// §52 keeps scheduler SQL failures adapter-local to preserve the closed domain error taxonomy.
#[derive(Debug)]
pub enum SchedulerError {
    Db(sqlx::Error),
}

impl From<sqlx::Error> for SchedulerError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "scheduler DB error: {e}"),
        }
    }
}

impl std::error::Error for SchedulerError {}

/// §32.1 requires replicas to agree on the key for a tick while preserving subsecond distinctions (G32-1).
pub fn idempotency_key(schedule_id: &str, planned_at: OffsetDateTime) -> String {
    let mut hasher = DefaultHasher::new();
    schedule_id.hash(&mut hasher);
    planned_at.unix_timestamp_nanos().hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[derive(Debug, Clone)]
pub struct DueSchedule {
    pub schedule_id: String,
    pub planned_at: OffsetDateTime,
    pub tenant_id: Uuid,
    pub job_type: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Copy)]
pub struct DueTick<'a> {
    pub schedule_id: &'a str,
    pub planned_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseOutcome {
    Won,
    HeldByOther,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued { job_id: Uuid },
    AlreadyEnqueued,
}

/// §32.0/§32.1 uses a plain INSERT because either unique constraint from migration 0008 can report a duplicate as `23505`.
async fn claim_lease(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: &str,
    ttl_seconds: i64,
    tick: DueTick<'_>,
    key: &str,
) -> Result<LeaseOutcome, SchedulerError> {
    let result = sqlx::query(
        "INSERT INTO ops.scheduler_leases \
             (schedule_id, planned_at, idempotency_key, leader_owner, lease_expires_at) \
         VALUES ($1, $2, $3, $4, now() + ($5 || ' seconds')::interval)",
    )
    .bind(tick.schedule_id)
    .bind(tick.planned_at)
    .bind(key)
    .bind(owner)
    .bind(ttl_seconds.to_string())
    .execute(&mut **tx)
    .await;

    match result {
        Ok(_) => Ok(LeaseOutcome::Won),
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23505") => {
            Ok(LeaseOutcome::HeldByOther)
        }
        Err(e) => Err(e.into()),
    }
}

/// §32.1 relies on migration 0044's single-column unique index to prevent duplicate jobs even if lease election fails (G32-1).
async fn insert_job_idempotent(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    job_type: &str,
    key: &str,
    payload: &serde_json::Value,
) -> Result<EnqueueOutcome, SchedulerError> {
    let row = sqlx::query(
        "INSERT INTO ops.jobs (tenant_id, job_type, idempotency_key, payload) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (idempotency_key) DO NOTHING \
         RETURNING job_id",
    )
    .bind(tenant_id)
    .bind(job_type)
    .bind(key)
    .bind(payload)
    .fetch_optional(&mut **tx)
    .await?;

    Ok(match row {
        Some(r) => EnqueueOutcome::Enqueued {
            job_id: r.try_get("job_id")?,
        },
        None => EnqueueOutcome::AlreadyEnqueued,
    })
}

pub async fn claim_and_enqueue(
    pool: &RuntimeDbPool,
    owner: &str,
    ttl_seconds: i64,
    due: &DueSchedule,
) -> Result<Option<EnqueueOutcome>, SchedulerError> {
    let tick = DueTick {
        schedule_id: &due.schedule_id,
        planned_at: due.planned_at,
    };
    let key = idempotency_key(tick.schedule_id, tick.planned_at);
    let outcomes = claim_and_enqueue_batch(
        pool,
        owner,
        ttl_seconds,
        tick,
        due.tenant_id,
        &due.job_type,
        std::iter::once((key.as_str(), &due.payload)),
    )
    .await?;
    Ok(outcomes.and_then(|mut rows| rows.pop()))
}

/// §32.1: A schedule ID identifies one authorized scope, while producer work keys can outlive individual tick leases.
pub async fn claim_and_enqueue_batch<'a>(
    pool: &RuntimeDbPool,
    owner: &str,
    ttl_seconds: i64,
    tick: DueTick<'_>,
    tenant_id: Uuid,
    job_type: &str,
    jobs: impl IntoIterator<Item = (&'a str, &'a serde_json::Value)>,
) -> Result<Option<Vec<EnqueueOutcome>>, SchedulerError> {
    let lease_key = idempotency_key(tick.schedule_id, tick.planned_at);
    // §70.4: Commit the lease and enqueues together so a crash before commit cannot strand a tick.
    // dep: PostgreSQL(role_gateway) — §32.1 atomic tick lease and queue writes.
    let mut tx = pool.pool().begin().await?;
    let lease = claim_lease(&mut tx, owner, ttl_seconds, tick, &lease_key).await?;
    if lease == LeaseOutcome::HeldByOther {
        tx.rollback().await?;
        return Ok(None);
    }

    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    let mut outcomes = Vec::new();
    for (key, payload) in jobs {
        outcomes.push(insert_job_idempotent(&mut tx, tenant_id, job_type, key, payload).await?);
    }
    tx.commit().await?;
    Ok(Some(outcomes))
}

#[cfg(test)]
mod tests {
    //! The database arbitration and failover proof for G32-1/G80-38 lives in `crates/adapters/tests/scheduler_exactly_once.rs`.
    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).expect("valid unix timestamp")
    }

    #[test]
    fn key_differs_by_both_inputs() {
        let k_s1_t1 = idempotency_key("daily-digest", at(1_000));
        let k_s1_t2 = idempotency_key("daily-digest", at(2_000));
        let k_s2_t1 = idempotency_key("weekly-report", at(1_000));
        assert_ne!(
            k_s1_t1, k_s1_t2,
            "same schedule, different planned_at must not collide (§32.1 fault case: key \
             omitting planned_at)"
        );
        assert_ne!(
            k_s1_t1, k_s2_t1,
            "same planned_at, different schedule must not collide (§32.1 fault case: key \
             omitting schedule_id)"
        );
        assert_eq!(k_s1_t1, idempotency_key("daily-digest", at(1_000)));
    }

    #[test]
    fn nanosecond_precision_survives_sub_second_planned_at() {
        let t1 = OffsetDateTime::from_unix_timestamp_nanos(1_000_000_000_000).unwrap();
        let t2 = OffsetDateTime::from_unix_timestamp_nanos(1_000_500_000_000).unwrap();
        assert_ne!(
            idempotency_key("daily-digest", t1),
            idempotency_key("daily-digest", t2),
            "two ticks 500ms apart must not collide — a formula that only hashed whole \
             seconds would reproduce §32.1's named fault"
        );
    }
}
