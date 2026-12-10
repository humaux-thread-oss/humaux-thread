//! `adapters::tests::governance_quota` — the five governance operations drive the four PostgreSQL write transactions (§36).
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-projection, humaux-testkit, serde_json, sqlx];
//!   services=[PostgreSQL(owner) r=[control.quota_leases, control.quota_windows, ops.usage_journal] w=[control.entitlement_grants, control.plans, control.plan_versions] x=[control.write_entitlement_snapshot], PostgreSQL(role_gateway) r=[control.audit_events, control.quota_windows, control.usage_reservations, private.memory_records]]; env=[];
//!   modules=[adapters::attribution_repo, adapters::confirm_token_repo, adapters::memory_governance_repo, adapters::postgres::governance_meter, adapters::postgres, adapters::quota_repo, adapters::quota_reservation_port, adapters::request_guard_repo, adapters::tests::support::governance_ops, adapters::tests::support::operation_receipt_fixture, adapters::tests::support::quota_expiry, domain::audit, domain::authority, domain::confirm, domain::error, domain::evidence, domain::identity, humaux-testkit, projection::stream]
//! Called-by: [cargo-test]
//! Invariants: [the runtime uses the real commercial adapter; each fault rolls back facts, quota, audit and confirmation together]
//! Spec: Baseline §34.0.1; §36; ADR-0130 D5

// Both support modules include the idempotent token-key fixture.
#![allow(clippy::duplicate_mod)]

use std::time::Duration;

use humaux_adapters::{
    confirm_token_repo::ConfirmationClaim,
    memory_governance_repo::{
        self as governance, ArchiveRequest, ArchiveResult, CorrectRequest, LifecycleQuota,
        RestoreRequest, RestoreResult, SupersedeRequest,
        governance_meter::detached_governance_meter_for_mutation,
    },
    postgres::{RuntimeDbPool, commercial_write_quota},
    quota_repo::{self, ReserveResult},
    quota_reservation_port::QuotaReservationPort,
    request_guard_repo::{self, AuditTenant},
};
use humaux_domain::{
    audit::AuditEvent, authority::MemoryId, confirm::DestructiveOp, error::ErrorCode,
    evidence::payload_sha256, identity::AuthorizationScope,
};
use humaux_projection::stream::StreamKey;
use humaux_testkit::run_db_fixture;
use sqlx::types::Uuid;

#[allow(dead_code)]
#[path = "support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

#[allow(dead_code)]
#[path = "support/governance_ops.rs"]
mod governance_ops;

#[path = "support/quota_expiry.rs"]
mod quota_expiry;

use governance_ops::Governor;
use operation_receipt_fixture::{Fixture, Handle, Residue, plain_memory, residue};
use quota_expiry::ExpireSettledQuota;

type GovernanceQuotaState = (Residue, Vec<i64>, String, bool);

fn governance_quota_state(handle: &mut Handle, target: Uuid) -> GovernanceQuotaState {
    let facts = residue(handle);
    let row = handle
        .admin
        .query_one(
            "SELECT ARRAY[
             (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1),
             (SELECT reserved FROM control.quota_windows WHERE tenant_id=$1),
             (SELECT consumed FROM control.quota_windows WHERE tenant_id=$1),
             (SELECT count(*) FROM control.audit_events WHERE tenant_id=$1)
         ], status, archived_at IS NOT NULL
         FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$2",
            &[&handle.tenant_id, &target],
        )
        .expect("read the fixture's business, quota and audit state");
    (facts, row.get(0), row.get(1), row.get(2))
}

async fn execute_confirmed_governance(
    pool: &RuntimeDbPool,
    quota: LifecycleQuota<'_>,
    auth: &AuthorizationScope,
    stream: &StreamKey,
    claim: &ConfirmationClaim,
    (request_id, fingerprint): (Uuid, &str),
    finished_audit: AuditEvent,
) -> Result<(i64, i64), ErrorCode> {
    let request_fingerprint = fingerprint.to_owned();
    let target = MemoryId(claim.target_id);
    let op = claim.op;
    let claim = claim.clone();
    let stream = stream.clone();
    let reservation_ttl = Duration::from_secs(2);
    let undo_window = Duration::from_secs(600);
    let consistency_token_ttl = Duration::from_secs(600);
    match op {
        DestructiveOp::MemorySupersede => {
            let successor = MemoryId(claim.successor_id.expect("supersede binds a successor"));
            let request = SupersedeRequest {
                request_id,
                request_fingerprint,
                reservation_ttl,
                target,
                successor,
                stream,
                claim,
                finished_audit: finished_audit.into(),
                undo_window,
            };
            let result = governance::supersede_atomically(pool, quota, auth, request).await?;
            Ok((result.stream_seq, result.commit_seq))
        }
        DestructiveOp::MemoryRestore => {
            let request = RestoreRequest {
                request_id,
                request_fingerprint,
                reservation_ttl,
                target,
                stream,
                claim,
                finished_audit: finished_audit.into(),
                consistency_token_ttl,
            };
            let RestoreResult::Restored(result) =
                governance::restore_atomically(pool, quota, auth, request).await?
            else {
                panic!("restore refused a valid request")
            };
            Ok((result.stream_seq, result.commit_seq))
        }
        DestructiveOp::MemoryArchive | DestructiveOp::MemoryUnarchive => {
            let request = ArchiveRequest {
                request_id,
                request_fingerprint,
                reservation_ttl,
                target,
                stream,
                claim,
                finished_audit: finished_audit.into(),
                op,
            };
            let ArchiveResult::Done(result) =
                governance::archive_or_unarchive_atomically(pool, quota, auth, request).await?
            else {
                panic!("archive/unarchive refused a valid request")
            };
            Ok((result.stream_seq, result.commit_seq))
        }
        DestructiveOp::MemoryCorrect => {
            let content = serde_json::Value::String("governance correction".into());
            let request = CorrectRequest {
                request_id,
                request_fingerprint,
                reservation_ttl,
                target,
                payload_sha256: payload_sha256(&serde_json::to_vec(&content).unwrap()),
                content,
                stream,
                claim,
                finished_audit: finished_audit.into(),
                undo_window,
                consistency_token_ttl,
                subjects: Default::default(),
                affects: Vec::new(),
                mood_half_life: None,
            };
            let result = governance::correct_atomically(
                pool,
                quota,
                auth,
                request,
                &humaux_adapters::attribution_repo::AttributionLadder,
            )
            .await?;
            Ok((result.stream_seq, result.commit_seq))
        }
        _ => unreachable!("this test drives the four governance transactions"),
    }
}

fn assert_single_governance_commit(
    op: DestructiveOp,
    before: &GovernanceQuotaState,
    after: &GovernanceQuotaState,
) {
    assert_eq!(
        after.0.lifecycle_events,
        before.0.lifecycle_events + 1,
        "{op:?}"
    );
    assert_eq!(
        after.0.consumed_tokens,
        before.0.consumed_tokens + 1,
        "{op:?}"
    );
    assert_eq!(after.0.consumed_bmo, before.0.consumed_bmo + 1, "{op:?}");
    assert_eq!(
        after.0.receipts, before.0.receipts,
        "{op:?} has no operation receipt"
    );
    assert_eq!(
        after.1,
        [
            before.1[0] + 1,
            before.1[1],
            before.1[2] + 1,
            before.1[3] + 3
        ],
        "{op:?}"
    );
}

fn assert_governance_quota_case(
    handle: &mut Handle,
    auth: &AuthorizationScope,
    stream: &StreamKey,
    op: DestructiveOp,
    target: Uuid,
    successor: Uuid,
) {
    let claim = governance_ops::confirm(
        &handle.rt,
        &handle.runtime,
        auth,
        op,
        target,
        (op == DestructiveOp::MemorySupersede).then_some(successor),
    );
    let request_id = Uuid::now_v7();
    let finished_audit = governance_ops::audit(auth, op, request_id, false);
    let duplicate_id = governance_ops::audit(auth, op, Uuid::now_v7(), false);
    handle
        .rt
        .block_on(request_guard_repo::audit_event_insert(
            &handle.runtime,
            AuditTenant::Authenticated(auth),
            &duplicate_id,
        ))
        .expect("seed an audit ID that the final audit cannot insert a second time");
    let fingerprint = governance_ops::fingerprint();
    let execute = |handle: &Handle, quota: &dyn QuotaReservationPort, finished_audit| {
        handle.rt.block_on(execute_confirmed_governance(
            &handle.runtime,
            quota.into(),
            auth,
            stream,
            &claim,
            (request_id, &fingerprint),
            finished_audit,
        ))
    };

    let before = governance_quota_state(handle, target);
    let mut fault = finished_audit.clone();
    fault.event_id = duplicate_id.event_id;
    for (label, quota, audit) in [
        ("final audit", commercial_write_quota(), fault),
        (
            "expiry after settlement",
            &ExpireSettledQuota,
            finished_audit.clone(),
        ),
    ] {
        assert_eq!(
            execute(handle, quota, audit),
            Err(ErrorCode::Conflict),
            "{op:?} {label}"
        );
        assert_eq!(
            governance_quota_state(handle, target),
            before,
            "{op:?} {label} must roll back all writes"
        );
    }

    let success = execute(handle, commercial_write_quota(), finished_audit.clone())
        .expect("the same confirmation and reservation can succeed after rollback");
    let after = governance_quota_state(handle, target);
    assert_single_governance_commit(op, &before, &after);

    let replay = execute(handle, commercial_write_quota(), finished_audit);
    assert_eq!(
        replay,
        if op == DestructiveOp::MemorySupersede {
            Err(ErrorCode::Conflict)
        } else {
            Ok(success)
        },
        "{op:?}"
    );
    assert_eq!(
        governance_quota_state(handle, target),
        after,
        "{op:?} replay writes nothing"
    );
}

#[test]
fn governance_quota_rolls_back_audit_failure_and_expired_lease_and_replays_once() {
    run_db_fixture::<Fixture, _>("governance_quota_atomicity", |mut handle| {
        let governor = Governor::seed(&mut handle.admin, handle.tenant_id);
        governor.join(&mut handle.admin, handle.workspace_id);
        let auth = &governor.scope(handle.workspace_id);
        let target = plain_memory(&mut handle);
        let successor = plain_memory(&mut handle);
        let stream = governance_ops::stream(handle.tenant_id, handle.workspace_id);
        for op in [
            DestructiveOp::MemorySupersede,
            DestructiveOp::MemoryRestore,
            DestructiveOp::MemoryArchive,
            DestructiveOp::MemoryUnarchive,
            DestructiveOp::MemoryCorrect,
        ] {
            assert_governance_quota_case(&mut handle, auth, &stream, op, target, successor);
        }
    });
}

fn seed_governance_lease_plan(handle: &mut Handle) -> Uuid {
    let mut txn = handle.admin.transaction().expect("owner fixture setup");
    txn.query_one(
        "SELECT set_config('humaux.tenant_id',$1,true)",
        &[&handle.tenant_id.to_string()],
    )
    .expect("fixture tenant scope");
    let plan: Uuid = txn.query_one(
        "WITH plan AS (INSERT INTO control.plans(plan_key) VALUES($1) RETURNING plan_id)
         INSERT INTO control.plan_versions
           (plan_id,version,price_cents,billing_interval,entitlement_template,lease_block,valid_from)
         SELECT plan_id,1,0,'month','{}',1,clock_timestamp() FROM plan RETURNING plan_version_id",
        &[&operation_receipt_fixture::pin_fixture_plan_key(handle.tenant_id)],
    ).expect("single-slot plan exercises a cold claim for each operation").get(0);
    let row = txn
        .query_one(
            "INSERT INTO control.entitlement_grants
           (tenant_id,source,source_ref_id,feature,value,bmo_plan_version_id)
         SELECT tenant_id,'PLAN',$2,entitlement_key,
           jsonb_build_object('limit',hard_limit,'period','subscription_period',
             'charge_policy','success_only','period_start',window_start,'period_end',window_end),
           $2
         FROM control.quota_windows WHERE tenant_id=$1 RETURNING grant_id,feature,value",
            &[&handle.tenant_id, &plan],
        )
        .expect("bind plan provenance to the fixture's issued window");
    let grant: Uuid = row.get("grant_id");
    let feature: String = row.get("feature");
    let value: serde_json::Value = row.get("value");
    txn.query_one(
        "SELECT control.write_entitlement_snapshot($1,jsonb_build_object($2::text,$3::jsonb),ARRAY[$4::uuid],clock_timestamp())",
        &[&handle.tenant_id, &feature, &value, &grant],
    ).expect("project the owner-selected BMO plan");
    txn.commit().expect("fixture plan commit");
    plan
}

fn lease_counts(handle: &mut Handle) -> (i64, i64) {
    let row = handle
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM control.quota_leases WHERE tenant_id=$1),
                (SELECT count(*) FROM ops.usage_journal WHERE tenant_id=$1)",
            &[&handle.tenant_id],
        )
        .expect("owner reads the synthetic lease and journal rows");
    (row.get(0), row.get(1))
}

type MeteredGovernanceState = (GovernanceQuotaState, (i64, i64));

fn assert_governance_lease_commit(
    handle: &mut Handle,
    op: DestructiveOp,
    request_id: Uuid,
    plan: Uuid,
    before: &MeteredGovernanceState,
    after: &MeteredGovernanceState,
) {
    let ((before_rows, ..), (leases, journal_rows)) = before;
    let ((after_rows, ..), after_ledger) = after;
    assert_eq!(*after_ledger, (leases + 1, journal_rows + 1), "{op:?}");
    assert_eq!(
        after_rows.lifecycle_events,
        before_rows.lifecycle_events + 1,
        "{op:?}"
    );
    assert_eq!(
        after_rows.consumed_tokens,
        before_rows.consumed_tokens + 1,
        "{op:?}"
    );
    assert_eq!(after_rows.receipts, before_rows.receipts, "{op:?}");
    assert_eq!(after_rows.consumed_bmo, before_rows.consumed_bmo, "{op:?}");
    let journal = handle
        .admin
        .query_one(
            "SELECT j.operation, j.authorization_epoch, l.plan_version_id
         FROM ops.usage_journal j JOIN control.quota_leases l USING (lease_id)
         WHERE j.tenant_id=$1 AND j.operation_id=$2",
            &[&handle.tenant_id, &request_id],
        )
        .expect("committed journal references the proven plan and supplied epoch");
    assert_eq!(journal.get::<_, String>(0), op.operation_key());
    assert_eq!(journal.get::<_, i64>(1), 11);
    assert_eq!(journal.get::<_, Uuid>(2), plan);
}

fn reserve_legacy_governance(
    handle: &Handle,
    auth: &AuthorizationScope,
    op: DestructiveOp,
    id: Uuid,
    fingerprint: &str,
) -> Result<ReserveResult, ErrorCode> {
    handle.rt.block_on(quota_repo::reserve_bmo(
        &handle.runtime,
        auth,
        id,
        op.operation_key(),
        fingerprint,
        Duration::from_secs(60),
    ))
}

fn seed_legacy_governance_charge(
    handle: &Handle,
    auth: &AuthorizationScope,
    op: DestructiveOp,
    fingerprint: &str,
) -> Uuid {
    let id = Uuid::now_v7();
    let ReserveResult::Created(prior) =
        reserve_legacy_governance(handle, auth, op, id, fingerprint)
            .expect("legacy admits a fresh key")
    else {
        panic!("legacy reserved an existing key")
    };
    handle
        .rt
        .block_on(quota_repo::finish_reservation(
            &handle.runtime,
            auth,
            &prior,
            true,
        ))
        .expect("legacy committed the charge");
    id
}

fn assert_governance_lease_case(
    handle: &mut Handle,
    auth: &AuthorizationScope,
    stream: &StreamKey,
    op: DestructiveOp,
    target: Uuid,
    successor: Uuid,
    plan: Uuid,
) {
    let claim = governance_ops::confirm(
        &handle.rt,
        &handle.runtime,
        auth,
        op,
        target,
        (op == DestructiveOp::MemorySupersede).then_some(successor),
    );
    let request_id = Uuid::now_v7();
    let fingerprint = governance_ops::fingerprint();
    let finished_audit = governance_ops::audit(auth, op, request_id, false);
    let execute = |handle: &Handle, id, audit| {
        let detached = detached_governance_meter_for_mutation(&handle.runtime);
        let quota = LifecycleQuota::metered(commercial_write_quota(), &detached, 11);
        handle.rt.block_on(execute_confirmed_governance(
            &handle.runtime,
            quota,
            auth,
            stream,
            &claim,
            (id, &fingerprint),
            audit,
        ))
    };

    let prior_id = seed_legacy_governance_charge(handle, auth, op, &fingerprint);
    let before = (governance_quota_state(handle, target), lease_counts(handle));
    assert_eq!(
        execute(
            handle,
            prior_id,
            governance_ops::audit(auth, op, prior_id, false)
        ),
        Err(ErrorCode::Conflict),
        "G-M04-5: new gateway cannot charge a key already consumed in the old ledger ({op:?})",
    );
    assert_eq!(
        (governance_quota_state(handle, target), lease_counts(handle)),
        before
    );

    let duplicate = governance_ops::audit(auth, op, Uuid::now_v7(), false);
    handle
        .rt
        .block_on(request_guard_repo::audit_event_insert(
            &handle.runtime,
            AuditTenant::Authenticated(auth),
            &duplicate,
        ))
        .expect("seed the final-audit collision");
    let mut fault = finished_audit.clone();
    fault.event_id = duplicate.event_id;
    let before = (governance_quota_state(handle, target), lease_counts(handle));
    assert_eq!(execute(handle, request_id, fault), Err(ErrorCode::Conflict));
    assert_eq!(
        (governance_quota_state(handle, target), lease_counts(handle)),
        before,
        "G-M04-6: cold claim, journal, confirmation and lifecycle write roll back together ({op:?})",
    );

    let done = execute(handle, request_id, finished_audit.clone())
        .expect("retry commits the same confirmation and request after rollback");
    let after = (governance_quota_state(handle, target), lease_counts(handle));
    assert_governance_lease_commit(handle, op, request_id, plan, &before, &after);

    assert!(
        matches!(
            reserve_legacy_governance(handle, auth, op, request_id, &fingerprint),
            Err(ErrorCode::Conflict)
        ),
        "G-M04-5: old gateway cannot reserve a journaled governance key ({op:?})",
    );
    assert_eq!(
        execute(handle, request_id, finished_audit),
        if op == DestructiveOp::MemorySupersede {
            Err(ErrorCode::Conflict)
        } else {
            Ok(done)
        },
        "{op:?} preserves its original replay result",
    );
    assert_eq!(
        (governance_quota_state(handle, target), lease_counts(handle)),
        after,
        "G-M04-5: both replay paths leave business and both ledgers unchanged ({op:?})",
    );
}

#[test]
fn governance_lease_cross_version_replay_and_rollback() {
    run_db_fixture::<Fixture, _>("governance_lease_replay_and_rollback", |mut handle| {
        let governor = Governor::seed(&mut handle.admin, handle.tenant_id);
        governor.join(&mut handle.admin, handle.workspace_id);
        let auth = &governor.scope(handle.workspace_id);
        let target = plain_memory(&mut handle);
        let successor = plain_memory(&mut handle);
        let stream = governance_ops::stream(handle.tenant_id, handle.workspace_id);
        let plan = seed_governance_lease_plan(&mut handle);
        for op in [
            DestructiveOp::MemorySupersede,
            DestructiveOp::MemoryRestore,
            DestructiveOp::MemoryArchive,
            DestructiveOp::MemoryUnarchive,
            DestructiveOp::MemoryCorrect,
        ] {
            assert_governance_lease_case(&mut handle, auth, &stream, op, target, successor, plan);
        }
    });
}
