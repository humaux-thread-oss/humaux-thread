//! `adapters::tests::operation_receipts` — §34.0.1 actual PostgreSQL acceptance for atomic `remember.put` operation
//!   receipts.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, serde_json, sqlx, time, tokio];
//!   services=[PostgreSQL(role_gateway) r=[control.audit_events, control.operation_receipts, control.quota_windows,
//!   control.usage_reservations] w=[control.operation_receipts, ops.outbox, private.events, private.evidence_objects, projection.stream_log]
//!   x=[control.claim_quota_lease, control.finish_memory_get_slot, control.finish_memory_read_slot, control.hold_memory_get_slot, control.hold_memory_read_slot, control.lookup_memory_read_slot, control.read_memory_get_slot],
//!   PostgreSQL(owner) r=[control.audit_events, control.entitlement_snapshots, control.memory_get_lease_slots, control.partition_registry, control.quota_leases, control.usage_reservations, ops.usage_journal] w=[ops.usage_journal]];
//!   env=[]; modules=[adapters::audited_read_quota, adapters::meter, adapters::operation_receipt, adapters::postgres, adapters::postgres::governance_meter, adapters::quota_repo, adapters::quota_reservation_port, adapters::remember, adapters::request_guard_repo,
//!   adapters::tests::support::operation_receipt_fixture, application::read_quota, domain::audit, domain::error, domain::evidence,
//!   domain::identity, domain::ids, domain::lifecycle_types, domain::subject, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [every runtime write uses a real role_gateway login; the owner connection only seeds and removes this
//!   fixture's tenant rows; the request_guard witnesses are #[ignore] lane tests run by xtask serial-lane]
//! Spec: ADR-0047; ADR-0050
//!
//! Every runtime write uses an actual `role_gateway` login. The owner connection exists only
//! to seed and remove this fixture's unique tenant rows; it never masquerades as the gateway.
//!
//! depends-on: Postgres at `HUMAUX_TEST_PG_DSN` + `HUMAUX_GATEWAY_PG_DSN` (read by
//! `support/operation_receipt_fixture.rs`, ADR-0047 D-D); control.operation_receipts and the
//! remember.put business/BMO/audit tables.
//! called-by: `cargo test -p humaux-adapters --test operation_receipts` (chain `adapters_tests`);
//! the `lane(a:request_guard)` witnesses run under `cargo xtask serial-lane` (ADR-0050 D-J).

use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use humaux_adapters::{
    audited_read_quota::{
        MemoryGetLeaseState, MemoryReadOperation, PostgresReadQuota, PostgresReadReservation,
    },
    memory_governance_repo::governance_meter::GOVERNANCE_LIFECYCLE_METER,
    meter::{self, ChargeClass, Lease, OperationIdentity, SpendResult},
    operation_receipt::{self, AtomicRememberRequest},
    postgres::{RuntimeDbPool, commercial_write_quota},
    quota_repo,
    quota_reservation_port::QuotaReservationPort,
    remember::RememberCommand,
    request_guard_repo::{AuditTenant, audit_event_insert, audit_event_insert_in_txn},
};
use humaux_application::read_quota::{ReadQuotaStore, ReadReservationRequest, ReservationLease};
use humaux_domain::{PartitionRegistryKey, QuotaLeaseKind, QuotaLeaseState};
use humaux_domain::{
    audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction},
    error::ErrorCode,
    evidence::{EvidenceOriginClass, payload_sha256},
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{TenantId, UserId, WorkspaceId},
};
use humaux_testkit::run_db_fixture;
use postgres::Client;
use sqlx::{
    Connection, PgConnection, Postgres, Transaction,
    types::{Uuid, time::OffsetDateTime},
};

#[allow(dead_code)]
#[path = "support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

use operation_receipt_fixture::{
    DOMAIN, Fixture, Handle, OPERATION, PROJECTION_KIND, PROJECTION_VERSION,
    seed_receipt_lease_plan,
};

fn finished_audit(handle: &Handle, request_id: Uuid, client_ip: &str) -> AuditEvent {
    let mut metadata = AuditMetadata::new();
    metadata
        .insert("role", "member")
        .expect("allowlisted audit metadata");
    AuditEvent {
        event_id: AuditEventId::new(),
        ts: SystemTime::now(),
        tenant_id: TenantId(handle.tenant_id),
        actor_type: "user".into(),
        actor_id: handle.principal_id.to_string(),
        action: McpAuditAction::McpRequestFinished.as_str().into(),
        resource_type: "mcp".into(),
        resource_id: OPERATION.into(),
        result: "OK".into(),
        request_id: request_id.to_string(),
        trace_id: format!("operation-receipt-{request_id}"),
        client_ip: client_ip.into(),
        user_agent_hash: "operation-receipt-fixture".into(),
        risk_tags: vec!["fixture".into()],
        before_fingerprint: None,
        after_fingerprint: None,
        metadata,
    }
}

#[allow(clippy::too_many_arguments)] // Eight orthogonal receipt axes mirror the persisted command contract.
fn command(
    handle: &Handle,
    content: &str,
    scope_kind: &str,
    scope_id: Uuid,
    visibility_class: &str,
    visibility_user_id: Option<Uuid>,
    visibility_workspace_id: Option<Uuid>,
    expires_at: OffsetDateTime,
) -> RememberCommand {
    RememberCommand {
        tenant_id: handle.tenant_id,
        authorization_user_id: Some(handle.user_id),
        scope_kind: scope_kind.into(),
        scope_id,
        domain: DOMAIN.into(),
        projection_kind: PROJECTION_KIND.into(),
        projection_version: PROJECTION_VERSION.into(),
        consistency_token_expires_at: expires_at,
        batch_id: None,
        payload_sha256: payload_sha256(content.as_bytes()),
        data_class: "INTERNAL".into(),
        origin_class: EvidenceOriginClass::AuthenticatedAgent,
        origin_principal_id: Some(handle.principal_id),
        origin_connector_id: None,
        visibility_class: visibility_class.into(),
        visibility_user_id,
        visibility_workspace_id,
        reasoning_domain_id: handle.reasoning_domain_id,
        occurred_at: None,
        event_kind: "USER_MESSAGE".into(),
        event_payload: serde_json::json!({"content": content}),
        subjects: humaux_domain::subject::SubjectDeclaration::default(),
        affects: Vec::new(),
        mood_half_life: None,
    }
}

fn workspace_request(
    handle: &Handle,
    request_id: Uuid,
    key: &str,
    fingerprint: &str,
    content: &str,
    expires_at: OffsetDateTime,
) -> AtomicRememberRequest {
    AtomicRememberRequest {
        request_id,
        idempotency_key: key.into(),
        request_fingerprint: fingerprint.into(),
        workspace_id: Some(WorkspaceId(handle.workspace_id)),
        reservation_ttl: Duration::from_secs(30),
        replay_ttl: Duration::from_secs(60),
        command: command(
            handle,
            content,
            "workspace",
            handle.workspace_id,
            "WORKSPACE_SHARED",
            None,
            Some(handle.workspace_id),
            expires_at,
        ),
        finished_audit: finished_audit(handle, request_id, "127.0.0.1"),
    }
}

fn counts(handle: &mut Handle) -> (i64, i64, i64, i64, i64, i64) {
    let row = handle
        .admin
        .query_one(
            "SELECT \
               (SELECT count(*) FROM private.evidence_objects WHERE tenant_id=$1), \
               (SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1), \
               (SELECT count(*) FROM ops.outbox WHERE tenant_id=$1), \
               (SELECT count(*) FROM control.operation_receipts WHERE tenant_id=$1), \
               (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1), \
               (SELECT count(*) FROM control.audit_events WHERE tenant_id=$1)",
            &[&handle.tenant_id],
        )
        .expect("owner reads fixture outcomes");
    (
        row.get(0),
        row.get(1),
        row.get(2),
        row.get(3),
        row.get(4),
        row.get(5),
    )
}

/// An owner-only, tenant-filtered trigger that can fail a single write stage.
/// Its RAII cleanup keeps the shared guard database unchanged after this test.
struct FixtureInsertFailureTrigger {
    admin: Client,
    trigger: String,
    function: String,
    table: &'static str,
}

impl Drop for FixtureInsertFailureTrigger {
    fn drop(&mut self) {
        if let Err(error) = self.admin.batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {} ON {}; \
             DROP FUNCTION IF EXISTS private.{}();",
            self.trigger, self.table, self.function
        )) {
            eprintln!("operation receipt fixture trigger cleanup failed: {error}");
        }
    }
}

fn fail_finished_audit_for(handle: &Handle) -> FixtureInsertFailureTrigger {
    let suffix = handle.tenant_id.simple();
    let trigger = format!("operation_receipt_finished_fail_{suffix}");
    let function = format!("operation_receipt_finished_fail_{suffix}");
    let mut admin = handle
        .owner_client()
        .expect("owner creates fixture audit trigger");
    admin
        .batch_execute(&format!(
            "CREATE FUNCTION private.{function}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN \
               IF NEW.tenant_id = '{tenant}'::uuid AND NEW.action = 'MCP_REQUEST_FINISHED' THEN \
                 RAISE EXCEPTION 'fixture final audit reached' USING ERRCODE = '22023'; \
               END IF; \
               RETURN NEW; \
             END; \
             $$; \
             CREATE TRIGGER {trigger} BEFORE INSERT ON control.audit_events \
             FOR EACH ROW EXECUTE FUNCTION private.{function}();",
            tenant = handle.tenant_id,
        ))
        .expect("owner installs tenant-filtered final-audit trigger");
    FixtureInsertFailureTrigger {
        admin,
        trigger,
        function,
        table: "control.audit_events",
    }
}

fn fail_receipt_insert_for(handle: &Handle) -> FixtureInsertFailureTrigger {
    let suffix = handle.tenant_id.simple();
    let trigger = format!("operation_receipt_insert_fail_{suffix}");
    let function = format!("operation_receipt_insert_fail_{suffix}");
    let mut admin = handle
        .owner_client()
        .expect("owner creates fixture receipt trigger");
    admin
        .batch_execute(&format!(
            "CREATE FUNCTION private.{function}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN \
               IF NEW.tenant_id = '{tenant}'::uuid THEN \
                 RAISE EXCEPTION 'fixture receipt insert reached' USING ERRCODE = '22023'; \
               END IF; \
               RETURN NEW; \
             END; \
             $$; \
             CREATE TRIGGER {trigger} BEFORE INSERT ON control.operation_receipts \
             FOR EACH ROW EXECUTE FUNCTION private.{function}();",
            tenant = handle.tenant_id,
        ))
        .expect("owner installs tenant-filtered receipt trigger");
    FixtureInsertFailureTrigger {
        admin,
        trigger,
        function,
        table: "control.operation_receipts",
    }
}

fn wait_for_receipt_insert_lock_wait(
    admin: &mut Client,
    application_name: &str,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let waiting: bool = admin
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity actor \
                   JOIN pg_locks receipt_wait ON receipt_wait.pid=actor.pid \
                     AND receipt_wait.locktype='relation' AND NOT receipt_wait.granted \
                     AND receipt_wait.relation='control.operation_receipts'::regclass \
                 WHERE actor.application_name=$1 AND actor.wait_event_type='Lock' \
                   AND actor.wait_event='relation')",
                &[&application_name],
            )
            .map_err(|error| format!("inspect receipt actor lock wait: {error}"))?
            .get(0);
        if waiting {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "receipt actor {application_name} did not wait within 5s"
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Copy)]
enum HeldDeadline {
    Token,
    Reservation,
}

fn assert_receipt_lock_deadline_rollback(
    handle: &mut Handle,
    reservation_ttl: Duration,
    token_ttl: Duration,
    deadline: HeldDeadline,
) {
    let before = counts(handle);
    let expires_at = OffsetDateTime::now_utc()
        + time::Duration::try_from(token_ttl).expect("test token TTL fits time duration");
    let application_name = format!("receipt-expiry-{}", Uuid::new_v4().simple());
    let actor_dsn = handle.gateway_application_dsn(&application_name);
    let mut request = workspace_request(
        handle,
        Uuid::new_v4(),
        &format!("deadline-{}", Uuid::new_v4()),
        &"2".repeat(64),
        "lock past final deadline",
        expires_at,
    );
    request.reservation_ttl = reservation_ttl;
    let auth = handle.auth.clone();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let (wait, release, actor) = {
        let mut owner_holder = handle.owner_client().expect("actual owner lock holder");
        let mut holder = owner_holder
            .transaction()
            .expect("begin owner receipt-table lock transaction");
        holder
            .batch_execute("LOCK TABLE control.operation_receipts IN SHARE ROW EXCLUSIVE MODE")
            .expect("hold receipt insert relation lock");
        let actor = std::thread::spawn(move || {
            let outcome = (|| -> Result<_, String> {
                let rt = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
                // dep: PostgreSQL(role_gateway) — RuntimeDbPool under test, the runtime role's real pool.
                // dep: PostgreSQL(role_gateway) — opens the role-scoped connection for `assert_receipt_lock_deadline_rollback`
                let pool = rt
                    .block_on(RuntimeDbPool::connect(&actor_dsn))
                    .map_err(|error| error.to_string())?;
                Ok(rt.block_on(operation_receipt::remember_atomically(
                    &pool,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &auth,
                    request,
                )))
            })();
            let _ = done_tx.send(outcome);
        });
        let wait = wait_for_receipt_insert_lock_wait(&mut handle.admin, &application_name);
        match deadline {
            HeldDeadline::Token => {
                while OffsetDateTime::now_utc() < expires_at {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            HeldDeadline::Reservation => {
                std::thread::sleep(reservation_ttl + Duration::from_millis(100));
            }
        }
        (wait, holder.rollback(), actor)
    };
    let completion = done_rx.recv_timeout(Duration::from_secs(5));
    let joined = actor.join();
    assert!(wait.is_ok(), "{wait:?}");
    assert!(release.is_ok(), "release held receipt lock: {release:?}");
    assert!(joined.is_ok(), "receipt actor panicked");
    assert!(matches!(
        completion.expect("receipt actor completed within 5s after lock release"),
        Ok(Err(ErrorCode::Conflict))
    ));
    assert_eq!(
        counts(handle),
        before,
        "final deadline rejection leaves no receipt or BMO/audit/business rows"
    );
}

#[test]
fn successful_write_receipt_quota_audits_and_commit_response_loss_replay() {
    run_db_fixture::<Fixture, _>(
        "successful_write_receipt_quota_audits_and_commit_response_loss_replay",
        |mut handle| {
            handle.seed_current_entitlement_and_window(4);
            let key = format!("commit-response-loss-{}", Uuid::new_v4());
            let fingerprint = "a".repeat(64);
            let first_request_id = Uuid::new_v4();
            let first = handle
                .rt
                .block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        first_request_id,
                        &key,
                        &fingerprint,
                        "committed before response loss",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                ))
                .expect("first atomic write commits");
            assert!(!first.replayed);
            assert_eq!(counts(&mut handle), (1, 1, 1, 1, 1, 3));
            let reservation = handle
                .admin
                .query_one(
                    "SELECT r.status,q.reserved,q.consumed FROM control.usage_reservations r \
                     JOIN control.quota_windows q ON q.tenant_id=r.tenant_id \
                     WHERE r.tenant_id=$1 AND r.request_id=$2",
                    &[&handle.tenant_id, &first_request_id],
                )
                .expect("read committed reservation and quota counters");
            assert_eq!(reservation.get::<_, String>(0), "CONSUMED");
            assert_eq!(reservation.get::<_, i64>(1), 0);
            assert_eq!(reservation.get::<_, i64>(2), 1);

            // Commit-response-loss case: discard `first` as though its successful response was
            // lost, then supply the same logical key with a fresh request id.
            let replay = handle
                .rt
                .block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        Uuid::new_v4(),
                        &key,
                        &fingerprint,
                        "different payload is not a second business write",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                ))
                .expect("same logical key replays its committed result");
            assert!(replay.replayed);
            assert_eq!(replay.accepted.evidence_id, first.accepted.evidence_id);
            assert_eq!(counts(&mut handle), (1, 1, 1, 1, 1, 3));
            assert_eq!(
                handle.rt.block_on(quota_repo::reap_expired(
                    &handle.maintenance,
                    TenantId(handle.tenant_id),
                    10
                )),
                Ok(0),
                "the reaper cannot release a consumed receipt write",
            );
        },
    );
}

#[test]
fn changed_fingerprint_and_bad_visibility_or_workspace_do_not_mutate() {
    run_db_fixture::<Fixture, _>(
        "changed_fingerprint_and_bad_visibility_or_workspace_do_not_mutate",
        |mut handle| {
            handle.seed_current_entitlement_and_window(4);
            let key = format!("receipt-boundary-{}", Uuid::new_v4());
            let fingerprint = "b".repeat(64);
            handle
                .rt
                .block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        Uuid::new_v4(),
                        &key,
                        &fingerprint,
                        "baseline",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                ))
                .expect("baseline commits");
            let committed = counts(&mut handle);

            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        Uuid::new_v4(),
                        &key,
                        &"c".repeat(64),
                        "fingerprint conflict",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                )),
                Err(ErrorCode::Conflict)
            ));

            let private_mismatch = AtomicRememberRequest {
                request_id: Uuid::new_v4(),
                idempotency_key: format!("private-mismatch-{}", Uuid::new_v4()),
                request_fingerprint: "d".repeat(64),
                workspace_id: Some(WorkspaceId(handle.workspace_id)),
                reservation_ttl: Duration::from_secs(30),
                replay_ttl: Duration::from_secs(60),
                command: command(
                    &handle,
                    "private mismatch",
                    "workspace",
                    handle.workspace_id,
                    "USER_PRIVATE",
                    Some(Uuid::new_v4()),
                    None,
                    OffsetDateTime::now_utc() + Duration::from_secs(45),
                ),
                finished_audit: finished_audit(&handle, Uuid::new_v4(), "127.0.0.1"),
            };
            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    private_mismatch,
                )),
                Err(ErrorCode::TenantBoundary)
            ));

            let outside_workspace = Uuid::new_v4();
            let unauthorized = AtomicRememberRequest {
                request_id: Uuid::new_v4(),
                idempotency_key: format!("workspace-widen-{}", Uuid::new_v4()),
                request_fingerprint: "e".repeat(64),
                workspace_id: Some(WorkspaceId(outside_workspace)),
                reservation_ttl: Duration::from_secs(30),
                replay_ttl: Duration::from_secs(60),
                command: command(
                    &handle,
                    "workspace widening",
                    "workspace",
                    outside_workspace,
                    "WORKSPACE_SHARED",
                    None,
                    Some(outside_workspace),
                    OffsetDateTime::now_utc() + Duration::from_secs(45),
                ),
                finished_audit: finished_audit(&handle, Uuid::new_v4(), "127.0.0.1"),
            };
            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    unauthorized,
                )),
                Err(ErrorCode::Forbidden)
            ));
            assert_eq!(counts(&mut handle), committed);
        },
    );
}

#[test]
fn receipt_trigger_and_finished_audit_failures_rollback_every_lane() {
    run_db_fixture::<Fixture, _>(
        "receipt_trigger_and_finished_audit_failures_rollback_every_lane",
        |mut handle| {
            handle.seed_current_entitlement_and_window(4);
            let before = counts(&mut handle);
            let ghost_workspace = Uuid::new_v4();
            let ghost_auth = AuthorizationScope::new(
                TenantId(handle.tenant_id),
                PrincipalId(handle.principal_id),
                Some(UserId(handle.user_id)),
                BoundedSet::new([WorkspaceId(ghost_workspace)])
                    .expect("single trusted fixture scope"),
            );
            let ghost_request_id = Uuid::new_v4();
            let ghost_workspace_request = AtomicRememberRequest {
                request_id: ghost_request_id,
                idempotency_key: format!("missing-workspace-{}", Uuid::new_v4()),
                request_fingerprint: "f".repeat(64),
                workspace_id: Some(WorkspaceId(ghost_workspace)),
                reservation_ttl: Duration::from_secs(30),
                replay_ttl: Duration::from_secs(60),
                command: command(
                    &handle,
                    "workspace route must exist",
                    "workspace",
                    ghost_workspace,
                    "WORKSPACE_SHARED",
                    None,
                    Some(ghost_workspace),
                    OffsetDateTime::now_utc() + Duration::from_secs(45),
                ),
                finished_audit: finished_audit(&handle, ghost_request_id, "127.0.0.1"),
            };
            assert!(
                handle
                    .rt
                    .block_on(operation_receipt::remember_atomically(
                        &handle.runtime,
                        humaux_adapters::postgres::commercial_write_quota(),
                        &ghost_auth,
                        ghost_workspace_request,
                    ))
                    .is_err()
            );
            assert_eq!(
                counts(&mut handle),
                before,
                "nonexistent but requested workspace is rejected before mutation"
            );

            let receipt_insert_request_id = Uuid::new_v4();
            let _receipt_insert_trigger = fail_receipt_insert_for(&handle);
            // This request is otherwise valid. `22023` proves it reached the 0114 receipt
            // INSERT after business, BMO, reservation, and final-audit writes, then rolled all
            // of those writes back with the enclosing transaction.
            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        receipt_insert_request_id,
                        &format!("receipt-insert-failure-{}", Uuid::new_v4()),
                        &"9".repeat(64),
                        "receipt insert fails after all prior writes",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                )),
                Err(ErrorCode::InvalidInput)
            ));
            assert_eq!(
                counts(&mut handle),
                before,
                "receipt INSERT failure rolls back every prior write"
            );

            let audit_request_id = Uuid::new_v4();
            let audit_failure = workspace_request(
                &handle,
                audit_request_id,
                &format!("audit-failure-{}", Uuid::new_v4()),
                &"0".repeat(64),
                "audit fails after business write",
                OffsetDateTime::now_utc() + Duration::from_secs(45),
            );
            let _finished_audit_trigger = fail_finished_audit_for(&handle);
            // The request is valid: the tenant-filtered trigger fails MCP_REQUEST_FINISHED
            // after business and quota writes. This internal audit fault is not bad input.
            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    audit_failure,
                )),
                Err(ErrorCode::Internal)
            ));
            assert_eq!(
                counts(&mut handle),
                before,
                "finished-audit failure rolls back every prior write"
            );
        },
    );
}

#[test]
fn physical_evidence_deletion_keeps_nonreplayable_receipt_tombstone() {
    run_db_fixture::<Fixture, _>(
        "physical_evidence_deletion_keeps_nonreplayable_receipt_tombstone",
        |mut handle| {
            handle.seed_current_entitlement_and_window(2);
            let key = format!("physical-delete-{}", Uuid::new_v4());
            let fingerprint = "1".repeat(64);
            let request_id = Uuid::new_v4();
            let accepted = handle
                .rt
                .block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        request_id,
                        &key,
                        &fingerprint,
                        "will be physically deleted",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                ))
                .expect("write commits");
            let evidence_id = accepted.accepted.evidence_id;
            handle
                .admin
                .execute(
                    "DELETE FROM projection.stream_log sl USING ops.outbox ob \
                     WHERE sl.tenant_id=$1 AND ob.tenant_id=sl.tenant_id \
                       AND ob.commit_seq=sl.commit_seq AND ob.evidence_id=$2",
                    &[&handle.tenant_id, &evidence_id],
                )
                .expect("owner removes dependent stream row through canonical outbox link");
            handle
                .admin
                .execute(
                    "DELETE FROM ops.outbox WHERE tenant_id=$1 AND evidence_id=$2",
                    &[&handle.tenant_id, &evidence_id],
                )
                .expect("owner removes dependent outbox row");
            handle
                .admin
                .execute(
                    "DELETE FROM private.events WHERE event_id=$1",
                    &[&evidence_id],
                )
                .expect("owner removes event subtype");
            handle
                .admin
                .execute(
                    "DELETE FROM private.evidence_objects WHERE evidence_id=$1",
                    &[&evidence_id],
                )
                .expect("owner physically deletes Evidence");
            let tombstone = handle
                .admin
                .query_one(
                    "SELECT count(*), bool_and(evidence_id IS NULL) FROM control.operation_receipts \
                     WHERE tenant_id=$1 AND idempotency_key=$2",
                    &[&handle.tenant_id, &key],
                )
                .expect("read receipt tombstone");
            assert_eq!(tombstone.get::<_, i64>(0), 1);
            assert!(tombstone.get::<_, Option<bool>>(1).unwrap_or(false));
            assert!(matches!(
                handle.rt.block_on(operation_receipt::remember_atomically(
                    &handle.runtime,
                    humaux_adapters::postgres::commercial_write_quota(),
                    &handle.auth,
                    workspace_request(
                        &handle,
                        Uuid::new_v4(),
                        &key,
                        &fingerprint,
                        "must not resurrect deleted Evidence",
                        OffsetDateTime::now_utc() + Duration::from_secs(45),
                    ),
                )),
                Err(ErrorCode::NotFound)
            ));
            let receipt_count: i64 = handle
                .admin
                .query_one(
                    "SELECT count(*) FROM control.operation_receipts WHERE tenant_id=$1",
                    &[&handle.tenant_id],
                )
                .expect("receipt remains after nonreplayable result")
                .get(0);
            assert_eq!(receipt_count, 1);
        },
    );
}

#[test]
#[ignore = "lane(a:request_guard) ADR-0050 D-J: observes a relation-lock wait on the receipt insert, so it needs a per-run database no concurrent chain test writes to; runs in the serial lane on the provisioned request-guard database"]
fn receipt_insert_lock_past_token_deadline_rolls_back_business_bmo_audit_and_receipt() {
    run_db_fixture::<Fixture, _>(
        "receipt_insert_lock_past_token_deadline_rolls_back_business_bmo_audit_and_receipt",
        |mut handle| {
            handle.seed_current_entitlement_and_window(2);
            assert_receipt_lock_deadline_rollback(
                &mut handle,
                Duration::from_secs(30),
                Duration::from_secs(2),
                HeldDeadline::Token,
            );
        },
    );
}

#[test]
#[ignore = "lane(a:request_guard) ADR-0050 D-J: observes a relation-lock wait on the receipt insert, so it needs a per-run database no concurrent chain test writes to; runs in the serial lane on the provisioned request-guard database"]
fn receipt_insert_lock_past_reservation_deadline_rolls_back_while_token_is_valid() {
    run_db_fixture::<Fixture, _>(
        "receipt_insert_lock_past_reservation_deadline_rolls_back_while_token_is_valid",
        |mut handle| {
            handle.seed_current_entitlement_and_window(2);
            assert_receipt_lock_deadline_rollback(
                &mut handle,
                Duration::from_secs(1),
                Duration::from_secs(30),
                HeldDeadline::Reservation,
            );
        },
    );
}

#[test]
#[ignore = "lane(a:request_guard) ADR-0050 D-J: the same-key concurrency witness ADR-0032 relies on (two actors, one committed row); runs in the serial lane on the provisioned request-guard database"]
fn concurrent_same_key_never_commits_two_business_or_bmo_rows() {
    run_db_fixture::<Fixture, _>(
        "concurrent_same_key_never_commits_two_business_or_bmo_rows",
        |mut handle| {
            handle.seed_current_entitlement_and_window(4);
            let key = format!("concurrent-{}", Uuid::new_v4());
            let fingerprint = "3".repeat(64);
            let (ready_tx, ready_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let mut starts = Vec::new();
            let mut actors = Vec::new();
            for ordinal in 0..2 {
                let dsn = handle.gateway_application_dsn(&format!(
                    "receipt-concurrent-{ordinal}-{}",
                    Uuid::new_v4().simple()
                ));
                let auth = handle.auth.clone();
                let request = workspace_request(
                    &handle,
                    Uuid::new_v4(),
                    &key,
                    &fingerprint,
                    &format!("concurrent-{ordinal}"),
                    OffsetDateTime::now_utc() + Duration::from_secs(45),
                );
                let (start_tx, start_rx) = mpsc::sync_channel(0);
                starts.push(start_tx);
                let ready_tx = ready_tx.clone();
                let done_tx = done_tx.clone();
                actors.push(std::thread::spawn(move || {
                    let outcome = (|| -> Result<_, String> {
                        let rt =
                            tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
                        // dep: PostgreSQL(role_gateway) — RuntimeDbPool under test, the runtime role's real pool.
                        // dep: PostgreSQL(role_gateway) — opens the role-scoped connection for `concurrent_same_key_never_commits_two_business_or_bmo_rows`
                        let pool = rt
                            .block_on(RuntimeDbPool::connect(&dsn))
                            .map_err(|error| error.to_string())?;
                        ready_tx
                            .send(())
                            .map_err(|_| "concurrent start coordinator dropped".to_owned())?;
                        start_rx
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| "concurrent actor start timed out".to_owned())?;
                        Ok(rt.block_on(operation_receipt::remember_atomically(
                            &pool,
                            humaux_adapters::postgres::commercial_write_quota(),
                            &auth,
                            request,
                        )))
                    })();
                    let _ = done_tx.send(outcome);
                }));
            }
            let ready: Vec<_> = (0..2)
                .map(|_| ready_rx.recv_timeout(Duration::from_secs(5)))
                .collect();
            for start in starts {
                let _ = start.send(());
            }
            let completed: Vec<_> = (0..2)
                .map(|_| done_rx.recv_timeout(Duration::from_secs(5)))
                .collect();
            let joined: Vec<_> = actors.into_iter().map(|actor| actor.join()).collect();
            assert!(
                ready.iter().all(Result::is_ok),
                "both concurrent actors must become ready within 5s: {ready:?}"
            );
            assert!(
                joined.iter().all(Result::is_ok),
                "every concurrent actor must be joined before fixture teardown"
            );
            let results: Vec<_> = completed
                .into_iter()
                .map(|result| {
                    result
                        .expect("concurrent actor completed within 5s")
                        .expect("concurrent actor setup")
                })
                .collect();
            assert!(
                results
                    .iter()
                    .all(|result| { matches!(result, Ok(_) | Err(ErrorCode::Conflict)) })
            );
            assert!(results.iter().any(Result::is_ok));
            assert_eq!(counts(&mut handle), (1, 1, 1, 1, 1, 3));
        },
    );
}

fn journal_charges(handle: &mut Handle) -> (i64, i64) {
    let row = handle
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM ops.usage_journal WHERE tenant_id=$1),
                (SELECT count(*) FROM control.quota_leases WHERE tenant_id=$1)",
            &[&handle.tenant_id],
        )
        .expect("owner reads fixture charges");
    (row.get(0), row.get(1))
}

fn lease_receipt_write(
    handle: &Handle,
    quota: &dyn QuotaReservationPort,
    request: AtomicRememberRequest,
) -> Result<operation_receipt::AtomicRememberResult, ErrorCode> {
    handle.rt.block_on(operation_receipt::remember_atomically(
        &handle.runtime,
        quota,
        &handle.auth,
        request,
    ))
}

fn assert_rejects_inconsistent_charge_proof(handle: &mut Handle, request: Uuid, old_request: Uuid) {
    let old_charge: Uuid = handle.admin.query_one(
        "SELECT reservation_id FROM control.operation_receipts WHERE tenant_id=$1 AND request_id=$2",
        &[&handle.tenant_id, &old_request],
    ).expect("fixture old receipt has a consumed reservation").get(0);
    let event: Uuid = handle.admin.query_one(
        "SELECT journal_event_id FROM control.operation_receipts WHERE tenant_id=$1 AND request_id=$2",
        &[&handle.tenant_id, &request],
    ).expect("fixture new receipt has a journal charge").get(0);
    for (reservation, journal) in [(Some(old_charge), event), (None, Uuid::new_v4())] {
        let mut txn = handle
            .admin
            .transaction()
            .expect("fixture attempts a receipt proof");
        // dep: PostgreSQL(role_gateway) — exercise the receipt trigger as the synthetic runtime role.
        txn.batch_execute("SET LOCAL ROLE role_gateway")
            .expect("use the runtime role");
        txn.query_one(
            "SELECT set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true)",
            &[&handle.tenant_id.to_string(), &handle.user_id.to_string()],
        )
        .unwrap();
        let err=txn.execute(
            "INSERT INTO control.operation_receipts
              (tenant_id,principal_id,operation,idempotency_key,request_fingerprint,user_id,workspace_id,
               request_id,reservation_id,evidence_id,scope_kind,scope_id,domain,projection_kind,
               projection_version,stream_seq,commit_seq,audit_event_id,replay_expires_at,journal_event_id)
             SELECT tenant_id,principal_id,operation,'wrong-proof',request_fingerprint,user_id,workspace_id,
               request_id,$3,evidence_id,scope_kind,scope_id,domain,projection_kind,
               projection_version,stream_seq,commit_seq,audit_event_id,replay_expires_at,$4
               FROM control.operation_receipts WHERE tenant_id=$1 AND request_id=$2",
            &[&handle.tenant_id,&request,&reservation,&journal],
        ).expect_err("ambiguous and mismatched charge proofs must fail");
        assert_eq!(
            err.code(),
            Some(&postgres::error::SqlState::CHECK_VIOLATION)
        );
    }
}

fn assert_matching_journal_receipt(handle: &mut Handle, request: Uuid, plan: Uuid) {
    let note = handle
        .admin
        .query_one(
            "SELECT r.reservation_id IS NULL, j.authorization_epoch, l.plan_version_id
         FROM control.operation_receipts r
         JOIN ops.usage_journal j ON (j.tenant_id,j.event_id,j.occurred_at) =
              (r.tenant_id,r.journal_event_id,r.journal_occurred_at)
         JOIN control.quota_leases l ON l.lease_id=j.lease_id
         WHERE r.tenant_id=$1 AND r.request_id=$2",
            &[&handle.tenant_id, &request],
        )
        .expect("receipt has exactly its journal proof");
    assert!(note.get::<_, bool>(0));
    assert_eq!(note.get::<_, i64>(1), 37);
    assert_eq!(note.get::<_, Uuid>(2), plan);
}

#[test]
fn journal_receipt_replays_both_versions_and_rolls_back() {
    run_db_fixture::<Fixture, _>("journal_receipt_replay_and_rollback", |mut handle| {
        handle.seed_current_entitlement_and_window(6);
        let original = |handle: &Handle, key: &str, fingerprint: &str| {
            workspace_request(
                handle,
                Uuid::new_v4(),
                key,
                fingerprint,
                "synthetic receipt body",
                OffsetDateTime::now_utc() + Duration::from_secs(45),
            )
        };
        let fp = "a".repeat(64);
        let legacy_request = original(&handle, "legacy-receipt", &fp);
        let first = lease_receipt_write(&handle, commercial_write_quota(), legacy_request.clone())
            .expect("old caller commits a consumed reservation and receipt");
        let plan = seed_receipt_lease_plan(&mut handle, 1);
        let new_quota =
            || GOVERNANCE_LIFECYCLE_METER.for_confirmed_write(commercial_write_quota(), 37);
        let legacy_replay = lease_receipt_write(
            &handle,
            new_quota().as_ref(),
            original(&handle, "legacy-receipt", &fp),
        )
        .expect("new caller replays the old receipt before checking the lease");
        assert!(legacy_replay.replayed);
        assert_eq!(
            legacy_replay.accepted.evidence_id,
            first.accepted.evidence_id
        );

        let request = original(&handle, "journal-receipt", &fp);
        let before = (counts(&mut handle), journal_charges(&mut handle));
        {
            let _failure = fail_receipt_insert_for(&handle);
            assert!(matches!(
                lease_receipt_write(&handle, new_quota().as_ref(), request.clone()),
                Err(ErrorCode::InvalidInput)
            ));
        }
        assert_eq!(
            (counts(&mut handle), journal_charges(&mut handle)),
            before,
            "G-M04-6: failed receipt insertion rolls back every durable row and the cold claim"
        );

        let committed = lease_receipt_write(&handle, new_quota().as_ref(), request.clone())
            .expect("the original request can safely retry after rollback");
        let evidence = committed.accepted.evidence_id;
        drop(committed);
        let state = (counts(&mut handle), journal_charges(&mut handle));
        assert_eq!(state.1, (1, 1));
        assert_matching_journal_receipt(&mut handle, request.request_id, plan);
        assert_rejects_inconsistent_charge_proof(
            &mut handle,
            request.request_id,
            legacy_request.request_id,
        );

        assert!(
            matches!(
                handle.rt.block_on(quota_repo::reserve_bmo(
                    &handle.runtime,
                    &handle.auth,
                    request.request_id,
                    OPERATION,
                    &fp,
                    Duration::from_secs(30)
                )),
                Err(ErrorCode::Conflict)
            ),
            "G-M04-5: old reservation cannot charge the journaled request UUID"
        );
        let replay = lease_receipt_write(
            &handle,
            commercial_write_quota(),
            original(&handle, "journal-receipt", &fp),
        )
        .expect("old caller replays a journal receipt with a fresh HTTP request UUID");
        assert!(replay.replayed);
        assert_eq!(replay.accepted.evidence_id, evidence);
        assert!(matches!(
            lease_receipt_write(
                &handle,
                new_quota().as_ref(),
                original(&handle, "journal-receipt", &"b".repeat(64))
            ),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(
            (counts(&mut handle), journal_charges(&mut handle)),
            state,
            "G-M04-5: compatible replay and changed-fingerprint refusal add no business or quota rows"
        );
        assert_receipt_charge_immutable(&mut handle, request.request_id);
    });
}

fn assert_receipt_charge_immutable(handle: &mut Handle, request_id: Uuid) {
    // dep: PostgreSQL(owner) — prove the receipt charge is immutable in the synthetic database.
    let changed_charge = handle.admin.execute(
        "UPDATE ops.usage_journal SET authorization_epoch=authorization_epoch+1
         WHERE tenant_id=$1 AND operation_id=$2",
        &[&handle.tenant_id, &request_id],
    );
    assert_eq!(
        changed_charge
            .expect_err("a receipt's charge identity is immutable")
            .code(),
        Some(&postgres::error::SqlState::CHECK_VIOLATION)
    );
}

#[derive(Clone, Copy)]
struct GetLease {
    // None exercises the 0357 signatures without an operation argument.
    operation: Option<&'static str>,
    id: Uuid,
    boot: Uuid,
    lease: Lease,
}

fn memory_get_compat_lease(handle: &mut Handle) -> (Uuid, GetLease) {
    handle.seed_current_entitlement_and_window(8);
    let plan = seed_receipt_lease_plan(handle, 2);
    let id = Uuid::new_v4();
    let boot = Uuid::new_v4();
    let lease = handle
        .rt
        .block_on(meter::claim(
            &handle.runtime,
            &handle.auth,
            id,
            boot,
            plan,
            Duration::from_secs(30),
        ))
        .expect("a published plan provides committed slot capacity");
    (
        plan,
        GetLease {
            operation: None,
            id,
            boot,
            lease,
        },
    )
}

#[test]
fn memory_get_compat_legacy_first_excludes_lease_hold() {
    run_db_fixture::<Fixture, _>("memory_get_legacy_first", |mut handle| {
        let (plan, lease) = memory_get_compat_lease(&mut handle);
        let old_request = Uuid::new_v4();
        assert!(reserve_legacy_get(&handle, old_request, "memory.get").is_ok());
        assert_eq!(get_charge_rows(&mut handle, old_request), (1, 0, 0));
        assert!(matches!(
            insert_get_hold(&handle, old_request, plan),
            Err(ErrorCode::Conflict)
        ));
        assert!(matches!(
            spend_get_slot(&handle, &lease.lease, old_request, 0),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(get_charge_rows(&mut handle, old_request), (1, 0, 0));
    });
}

#[test]
fn memory_get_compat_lease_hold_first_excludes_legacy_before_and_after_journal() {
    run_db_fixture::<Fixture, _>("memory_get_lease_hold_first", |mut handle| {
        let (plan, lease) = memory_get_compat_lease(&mut handle);
        let new_request = Uuid::new_v4();
        commit_get_hold(&handle, new_request, plan, &lease, 0)
            .expect("the lease hold audit commits");
        assert_eq!(get_charge_rows(&mut handle, new_request), (0, 1, 0));
        assert!(
            matches!(
                reserve_legacy_get(&handle, new_request, "memory.get"),
                Err(ErrorCode::Conflict)
            ),
            "legacy reserve is refused in the committed hold / no-journal interval"
        );
        assert!(matches!(
            insert_get_hold(&handle, new_request, plan),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(get_charge_rows(&mut handle, new_request), (0, 1, 0));

        let (state, event, transitioned) =
            finish_get_hold(&handle, new_request, plan, (&lease, 0), true, true)
                .expect("the matching audit and journal commit");
        assert_eq!(state, "CONSUMED");
        assert!(event.is_some() && transitioned);
        assert!(matches!(
            reserve_legacy_get(&handle, new_request, "memory.get"),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(get_charge_rows(&mut handle, new_request), (0, 1, 1));
        assert!(reserve_legacy_get(&handle, Uuid::new_v4(), "memory.enumerate").is_ok());
    });
}

fn get_reserved_audit(handle: &Handle, request: Uuid, operation: &str) -> AuditEvent {
    let mut audit = finished_audit(handle, request, "127.0.0.1");
    audit.actor_type = "SERVICE_CREDENTIAL".into();
    audit.action = McpAuditAction::McpQuotaReserved.as_str().into();
    audit.resource_type = "MCP_OPERATION".into();
    audit.resource_id = operation.into();
    audit.metadata = AuditMetadata::new();
    audit
}

fn reserve_legacy_get(
    handle: &Handle,
    request: Uuid,
    operation: &str,
) -> Result<PostgresReadReservation, ErrorCode> {
    handle
        .rt
        .block_on(PostgresReadQuota::new(&handle.runtime, false).reserve(
            &handle.auth,
            fixture_read_request(operation, &"a".repeat(64)),
            &get_reserved_audit(handle, request, operation),
        ))
}

fn fixture_read_request<'a>(
    operation: &'a str,
    fingerprint: &'a str,
) -> ReadReservationRequest<'a> {
    ReadReservationRequest {
        operation,
        fingerprint,
        authorization_epoch: 0,
        ttl: Duration::from_secs(30),
        timeout: Duration::from_secs(30),
    }
}

#[test]
fn memory_read_deployed_operation_check_matches_rust() {
    run_db_fixture::<Fixture, _>("memory_read_operation_check", |mut handle| {
        let definition: String = handle
            .admin
            .query_one(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid=to_regclass($1) AND conname='memory_get_lease_slots_operation_check'",
                &[&"control.memory_get_lease_slots"],
            )
            .unwrap()
            .get(0);
        let database: std::collections::BTreeSet<_> =
            definition.split('\'').skip(1).step_by(2).collect();
        let rust = MemoryReadOperation::ALL
            .map(MemoryReadOperation::as_str)
            .into_iter()
            .collect();
        assert_eq!(database, rust, "{definition}");
    });
}

#[test]
fn memory_get_deployed_state_check_matches_rust() {
    run_db_fixture::<Fixture, _>("memory_get_state_check", |mut handle| {
        let definition: String = handle
            .admin
            .query_one(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid=to_regclass($1) AND conname='memory_get_lease_slots_state_check'",
                &[&"control.memory_get_lease_slots"],
            )
            .unwrap()
            .get(0);
        let database: std::collections::BTreeSet<_> =
            definition.split('\'').skip(1).step_by(2).collect();
        let rust = MemoryGetLeaseState::ALL
            .map(MemoryGetLeaseState::as_str)
            .into_iter()
            .collect();
        assert_eq!(database, rust, "{definition}");
    });
}

fn deployed_column_closed_set(client: &mut Client, table: &str, column: &str, expected: &[&str]) {
    let defs: Vec<String> = client
        .query(
            "SELECT pg_get_constraintdef(c.oid)
             FROM pg_constraint c
             JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
             WHERE c.conrelid = $1::text::regclass AND c.contype = 'c' AND a.attname = $2",
            &[&table, &column],
        )
        .unwrap_or_else(|error| panic!("CHECK {table}.{column}: {error}"))
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    let expected: std::collections::BTreeSet<_> = expected.iter().copied().collect();
    let matched = defs.iter().any(|def| {
        let literals: std::collections::BTreeSet<_> = def.split('\'').skip(1).step_by(2).collect();
        literals == expected
    });
    assert!(
        matched,
        "{table}.{column} deployed CHECK literals must equal {expected:?}; saw {defs:?}"
    );
}

#[test]
fn quota_lease_closed_sets_match_pg_catalog() {
    run_db_fixture::<Fixture, _>("quota_lease_closed_sets_match_pg_catalog", |mut handle| {
        deployed_column_closed_set(
            &mut handle.admin,
            "control.quota_leases",
            "kind",
            &QuotaLeaseKind::ALL.map(QuotaLeaseKind::as_str),
        );
        deployed_column_closed_set(
            &mut handle.admin,
            "control.quota_leases",
            "state",
            &QuotaLeaseState::ALL.map(QuotaLeaseState::as_str),
        );
    });
}

#[test]
fn partition_registry_table_key_matches_pg_catalog() {
    run_db_fixture::<Fixture, _>(
        "partition_registry_table_key_matches_pg_catalog",
        |mut handle| {
            let definition: String = handle
                .admin
                .query_one(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint
                 WHERE conrelid = 'control.partition_registry'::regclass
                   AND conname = 'partition_registry_table_key' AND convalidated",
                    &[],
                )
                .unwrap()
                .get(0);
            let database: std::collections::BTreeSet<_> =
                definition.split('\'').skip(1).step_by(2).collect();
            let rust = PartitionRegistryKey::ALL
                .map(PartitionRegistryKey::as_str)
                .into_iter()
                .collect();
            assert_eq!(database, rust, "{definition}");
        },
    );
}

#[test]
fn memory_get_rust_store_without_projected_plan_uses_legacy_reservation_and_audit() {
    run_db_fixture::<Fixture, _>("memory_get_without_projected_plan", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        let plan: Option<Uuid> = handle
            .admin
            .query_one(
                "SELECT bmo_plan_version_id FROM control.entitlement_snapshots WHERE tenant_id=$1",
                &[&handle.tenant_id],
            )
            .expect("fixture has quota facts without a projected plan")
            .get(0);
        assert_eq!(plan, None);

        let store = PostgresReadQuota::new(&handle.runtime, true);
        let request = Uuid::new_v4();
        let reserved = get_reserved_audit(&handle, request, "memory.get");
        let reservation = handle
            .rt
            .block_on(store.reserve(
                &handle.auth,
                fixture_read_request("memory.get", &"a".repeat(64)),
                &reserved,
            ))
            .expect("the legacy reservation and its audit commit");
        assert!(matches!(&reservation, PostgresReadReservation::Legacy(_)));
        assert_eq!(get_charge_rows(&mut handle, request), (1, 0, 0));
        let audits: i64 = handle
            .admin
            .query_one(
                "SELECT count(*) FROM control.audit_events WHERE tenant_id=$1 AND request_id=$2
                   AND resource_type='MCP_OPERATION' AND resource_id='memory.get'
                   AND action='MCP_QUOTA_RESERVED'",
                &[&handle.tenant_id, &request.to_string()],
            )
            .expect("read the audit for the same legacy reservation request")
            .get(0);
        assert_eq!(audits, 1);
    });
}

#[test]
fn memory_get_rust_store_settles_and_reuses_the_only_released_slot() {
    run_db_fixture::<Fixture, _>("memory_get_rust_store", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        seed_receipt_lease_plan(&mut handle, 1);
        let store = PostgresReadQuota::new(&handle.runtime, true);
        let first = Uuid::new_v4();
        let next = Uuid::new_v4();
        let fingerprint = "a".repeat(64);
        let request = fixture_read_request("memory.get", &fingerprint);
        let reserved = get_reserved_audit(&handle, first, "memory.get");
        let mut finished = get_reserved_audit(&handle, first, "memory.get");
        finished.action = McpAuditAction::McpRequestFinished.as_str().into();
        finished.result = ErrorCode::NotFound.as_str().into();
        let hold = handle
            .rt
            .block_on(store.reserve(
                &handle.auth,
                fixture_read_request("memory.get", &fingerprint),
                &reserved,
            ))
            .expect("first hold commits");
        let PostgresReadReservation::Leased {
            hold: reserved_slot,
            ..
        } = &hold
        else {
            panic!("the projected plan supplies a lease slot");
        };
        let valid_for = hold.valid_for();
        assert_eq!(valid_for, reserved_slot.valid_for());
        assert!(!valid_for.is_zero() && valid_for <= request.ttl);
        assert!(
            !handle
                .rt
                .block_on(store.settle(
                    &handle.auth,
                    Some(&hold),
                    false,
                    &finished,
                    request.timeout,
                ))
                .expect("release commits")
        );

        let reserved = get_reserved_audit(&handle, next, "memory.get");
        let mut finished = get_reserved_audit(&handle, next, "memory.get");
        finished.action = McpAuditAction::McpRequestFinished.as_str().into();
        let hold = handle
            .rt
            .block_on(store.reserve(
                &handle.auth,
                fixture_read_request("memory.get", &fingerprint),
                &reserved,
            ))
            .expect("the released last slot is available");
        assert!(matches!(&hold, PostgresReadReservation::Leased { .. }));
        assert!(
            handle
                .rt
                .block_on(
                    store.settle(&handle.auth, Some(&hold), true, &finished, request.timeout,)
                )
                .expect("matching terminal audit and journal commit")
        );

        let actual = handle.admin.query_one(
            "SELECT count(*) FILTER (WHERE state='RELEASED'), count(*) FILTER (WHERE state='CONSUMED'),
                    count(DISTINCT (lease_id,slot))
               FROM control.memory_get_lease_slots WHERE tenant_id=$1", &[&handle.tenant_id],
        ).unwrap();
        assert_eq!(
            (
                actual.get::<_, i64>(0),
                actual.get::<_, i64>(1),
                actual.get::<_, i64>(2)
            ),
            (1, 1, 1)
        );
        assert_eq!(get_charge_rows(&mut handle, first), (0, 1, 0));
        assert_eq!(get_charge_rows(&mut handle, next), (0, 1, 1));
    });
}

fn insert_get_hold(handle: &Handle, request: Uuid, plan: Uuid) -> Result<AuditEventId, ErrorCode> {
    let mut audit = get_reserved_audit(handle, request, "memory.get");
    audit.metadata.insert("plan", plan.to_string()).unwrap();
    handle.rt.block_on(audit_event_insert(
        &handle.runtime,
        AuditTenant::Authenticated(&handle.auth),
        &audit,
    ))
}

fn get_slot_audit(
    handle: &Handle,
    request: Uuid,
    plan: Uuid,
    action: McpAuditAction,
) -> AuditEvent {
    let mut audit = get_reserved_audit(handle, request, "memory.get");
    audit.action = action.as_str().into();
    audit.metadata.insert("plan", plan.to_string()).unwrap();
    audit
}

async fn bind_get_fixture(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('humaux.tenant_id',$1,true)")
        .bind(auth.tenant_id().0.to_string())
        .execute(&mut **txn)
        .await?;
    Ok(())
}

async fn hold_get_slot_in_txn(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
    request: Uuid,
    lease: &GetLease,
    slot: i32,
    audit_id: AuditEventId,
) -> Result<Uuid, sqlx::Error> {
    bind_get_fixture(txn, auth).await?;
    let query = if let Some(operation) = lease.operation {
        sqlx::query_scalar(
            "SELECT plan_version_id FROM control.hold_memory_read_slot($2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$1)",
        ).bind(operation)
    } else {
        sqlx::query_scalar(
            "SELECT plan_version_id FROM control.hold_memory_get_slot($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
    };
    query
        .bind(auth.tenant_id().0)
        .bind(request)
        .bind(auth.principal().0)
        .bind(0_i64)
        .bind("a".repeat(64))
        .bind(lease.id)
        .bind(lease.boot)
        .bind(1_i64) // These probes only claim fresh boot-fenced leases.
        .bind(lease.lease.window_start)
        .bind(slot)
        .bind(audit_id.0)
        .fetch_one(&mut **txn)
        .await
}

fn commit_get_hold(
    handle: &Handle,
    request: Uuid,
    plan: Uuid,
    lease: &GetLease,
    slot: i32,
) -> Result<(), sqlx::Error> {
    let mut audit = get_slot_audit(handle, request, plan, McpAuditAction::McpQuotaReserved);
    if let Some(operation) = lease.operation {
        audit.resource_id = operation.into();
    }
    let dsn = handle.gateway_application_dsn("memory-get-durable-hold");
    handle.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — the future read admission uses one real transaction.
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        // dep: PostgreSQL(role_gateway) — reserve the exact slot and write its audit before commit.
        let mut txn = conn.begin().await.unwrap();
        assert_eq!(
            hold_get_slot_in_txn(&mut txn, &handle.auth, request, lease, slot, audit.event_id)
                .await?,
            plan
        );
        audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(&handle.auth), &audit)
            .await
            .unwrap();
        txn.commit().await
    })
}

type GetSettlement = (String, Option<Uuid>, bool);

fn finish_get_hold(
    handle: &Handle,
    request: Uuid,
    plan: Uuid,
    (lease, slot): (&GetLease, i32),
    consume: bool,
    write_audit: bool,
) -> Result<GetSettlement, sqlx::Error> {
    let action = if consume {
        McpAuditAction::McpQuotaConsumed
    } else {
        McpAuditAction::McpQuotaReleased
    };
    let mut audit = get_slot_audit(handle, request, plan, action);
    if let Some(operation) = lease.operation {
        audit.resource_id = operation.into();
    }
    let dsn = handle.gateway_application_dsn("memory-get-durable-finish");
    handle.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — complete a committed hold in another runtime session.
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        // dep: PostgreSQL(role_gateway) — write one quota audit only for a successful transition.
        let mut txn = conn.begin().await.unwrap();
        bind_get_fixture(&mut txn, &handle.auth).await?;
        let query = if let Some(operation) = lease.operation {
            sqlx::query_as(
                "SELECT state,event_id,transitioned FROM control.finish_memory_read_slot(
                  $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$1)",
            )
            .bind(operation)
        } else {
            sqlx::query_as(
                "SELECT state,event_id,transitioned FROM control.finish_memory_get_slot(
                  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
            )
        };
        let outcome: GetSettlement = query
            .bind(handle.tenant_id)
            .bind(request)
            .bind(handle.principal_id)
            .bind(0_i64)
            .bind("a".repeat(64))
            .bind(lease.id)
            .bind(lease.boot)
            .bind(1_i64)
            .bind(lease.lease.window_start)
            .bind(slot)
            .bind(consume)
            .bind(audit.event_id.0)
            .fetch_one(&mut *txn)
            .await?;
        if outcome.2 && write_audit {
            audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(&handle.auth), &audit)
                .await
                .unwrap();
        }
        txn.commit().await?;
        Ok(outcome)
    })
}

fn read_get_hold(
    handle: &Handle,
    request: Uuid,
    epoch: i64,
) -> Option<(String, Option<Uuid>, bool)> {
    read_slot_as(handle, request, epoch, None).unwrap()
}

fn read_slot_as(
    handle: &Handle,
    request: Uuid,
    epoch: i64,
    operation: Option<&str>,
) -> Result<Option<GetSettlement>, sqlx::Error> {
    let dsn = handle.gateway_application_dsn("memory-get-durable-readback");
    handle.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — reconcile a request on a new connection after commit.
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        // dep: PostgreSQL(role_gateway) — serializes the trusted status read with the original decision.
        let mut txn = conn.begin().await.unwrap();
        bind_get_fixture(&mut txn, &handle.auth).await.unwrap();
        let query = if let Some(name) = operation {
            sqlx::query_as(
                "SELECT state,event_id,reusable FROM control.lookup_memory_read_slot($2,$3,$4,$5,$6,$1)",
            ).bind(name)
        } else {
            sqlx::query_as(
                "SELECT state,event_id,reusable FROM control.read_memory_get_slot($1,$2,$3,$4,$5)",
            )
        };
        let row = query
        .bind(handle.tenant_id)
        .bind(request)
        .bind(handle.principal_id)
        .bind(epoch)
        .bind("a".repeat(64))
        .fetch_optional(&mut *txn)
        .await?;
        txn.commit().await.unwrap();
        Ok(row)
    })
}

fn get_sqlstate<T: std::fmt::Debug>(outcome: Result<T, sqlx::Error>) -> String {
    outcome
        .expect_err("expected the database to reject the transition")
        .as_database_error()
        .and_then(|error| error.code())
        .expect("PostgreSQL SQLSTATE")
        .into_owned()
}

fn spend_get_slot(
    handle: &Handle,
    lease: &Lease,
    request: Uuid,
    slot: i32,
) -> Result<SpendResult, ErrorCode> {
    spend_read_slot(handle, lease, request, slot, "memory.get")
}

fn spend_read_slot(
    handle: &Handle,
    lease: &Lease,
    request: Uuid,
    slot: i32,
    operation: &str,
) -> Result<SpendResult, ErrorCode> {
    let dsn = handle.gateway_application_dsn("memory-get-lease-spend");
    handle.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — the actual journal door in its own settlement transaction.
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        let mut txn = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('humaux.tenant_id',$1,true)")
            .bind(handle.tenant_id.to_string())
            .execute(&mut *txn)
            .await
            .unwrap();
        let result = meter::spend_in_txn(
            &mut txn,
            &handle.auth,
            &lease.slot(slot).unwrap(),
            OperationIdentity {
                id: request,
                name: operation,
                fingerprint: &"a".repeat(64),
                authorization_epoch: 0,
            },
            ChargeClass::Ordinary,
        )
        .await;
        if result.is_ok() {
            txn.commit().await.unwrap();
        } else {
            txn.rollback().await.unwrap();
        }
        result
    })
}

fn get_charge_rows(handle: &mut Handle, request: Uuid) -> (i64, i64, i64) {
    read_charge_rows(handle, request, "memory.get")
}

fn read_charge_rows(handle: &mut Handle, request: Uuid, operation: &str) -> (i64, i64, i64) {
    // dep: PostgreSQL(owner) — inspect legacy reservation, committed hold and journal for one request.
    let row = handle.admin.query_one(
        "SELECT (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1 AND request_id=$2),
           (SELECT count(*) FROM control.audit_events WHERE tenant_id=$1 AND request_id=$2::uuid::text
             AND resource_id=$3 AND action='MCP_QUOTA_RESERVED' AND metadata ? 'plan'),
           (SELECT count(*) FROM ops.usage_journal WHERE tenant_id=$1 AND operation_id=$2)",
        &[&handle.tenant_id,&request,&operation],
    ).unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[test]
fn memory_read_lease_excludes_historical_and_cross_operation_keys() {
    run_db_fixture::<Fixture, _>("memory_read_operation_keys", |mut handle| {
        let (plan, get) = memory_get_compat_lease(&mut handle);
        let enumerate = GetLease {
            operation: Some("memory.enumerate"),
            ..get
        };
        let historical = Uuid::new_v4();
        insert_get_hold(&handle, historical, plan).unwrap();
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, historical, plan, &enumerate, 0)),
            "40001"
        );
        assert!(matches!(
            reserve_legacy_get(&handle, historical, "memory.enumerate"),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(get_charge_rows(&mut handle, historical), (0, 1, 0));

        let request = Uuid::new_v4();
        let unsupported = GetLease {
            operation: Some("artifact.list"),
            ..get
        };
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, request, plan, &unsupported, 0)),
            "22023"
        );
        commit_get_hold(&handle, request, plan, &get, 0).unwrap();
        assert_eq!(
            get_sqlstate(read_slot_as(&handle, request, 0, enumerate.operation)),
            "40001"
        );
        assert_eq!(
            get_sqlstate(finish_get_hold(
                &handle,
                request,
                plan,
                (&enumerate, 0),
                true,
                true
            )),
            "40001"
        );
        assert!(matches!(
            reserve_legacy_get(&handle, request, "memory.enumerate"),
            Err(ErrorCode::Conflict)
        ));
        let settled = finish_get_hold(&handle, request, plan, (&get, 0), true, true).unwrap();
        assert_eq!(
            read_get_hold(&handle, request, 0),
            Some(("CONSUMED".into(), settled.1, false))
        );
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, request, plan, &enumerate, 1)),
            "40001"
        );
        assert_eq!(get_charge_rows(&mut handle, request), (0, 1, 1));
    });
}

#[test]
fn memory_enumerate_hold_rejects_a_get_audit_in_the_same_transaction() {
    run_db_fixture::<Fixture, _>("memory_read_wrong_audit", |mut handle| {
        let (plan, mut lease) = memory_get_compat_lease(&mut handle);
        lease.operation = Some("memory.enumerate");
        let request = Uuid::new_v4();
        let get = get_slot_audit(&handle, request, plan, McpAuditAction::McpQuotaReserved);
        let dsn = handle.gateway_application_dsn("memory-read-wrong-audit");
        handle.rt.block_on(async {
            // dep: PostgreSQL(role_gateway) — only the operation differs from the reserved identity.
            let mut conn = PgConnection::connect(&dsn).await.unwrap();
            let mut txn = conn.begin().await.unwrap();
            hold_get_slot_in_txn(&mut txn, &handle.auth, request, &lease, 0, get.event_id)
                .await
                .unwrap();
            let error =
                audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(&handle.auth), &get)
                    .await
                    .unwrap_err();
            assert_eq!(error, ErrorCode::Conflict);
            txn.rollback().await.unwrap();
        });
        assert_eq!(
            read_slot_as(&handle, request, 0, lease.operation).unwrap(),
            None
        );
        assert_eq!(get_charge_rows(&mut handle, request), (0, 0, 0));
    });
}

#[test]
fn memory_enumerate_lease_rolls_back_releases_and_replays_once() {
    run_db_fixture::<Fixture, _>("memory_enumerate_lease_replay", |mut handle| {
        let (plan, get) = memory_get_compat_lease(&mut handle);
        let operation = "memory.enumerate";
        let enumerate = GetLease {
            operation: Some(operation),
            ..get
        };
        let first = Uuid::new_v4();
        commit_get_hold(&handle, first, plan, &enumerate, 0).unwrap();
        assert_eq!(
            spend_read_slot(&handle, &enumerate.lease, first, 0, operation),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(get_sqlstate(read_slot_as(&handle, first, 0, None)), "40001");
        assert_eq!(
            get_sqlstate(finish_get_hold(&handle, first, plan, (&get, 0), true, true)),
            "40001"
        );
        assert!(matches!(
            insert_get_hold(&handle, first, plan),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(
            read_slot_as(&handle, first, 1, enumerate.operation).unwrap(),
            None
        );
        for consume in [true, false] {
            assert_eq!(
                get_sqlstate(finish_get_hold(
                    &handle,
                    first,
                    plan,
                    (&enumerate, 0),
                    consume,
                    false
                )),
                "23514"
            );
            assert_eq!(
                read_slot_as(&handle, first, 0, enumerate.operation).unwrap(),
                Some(("HELD".into(), None, false))
            );
            assert_eq!(read_charge_rows(&mut handle, first, operation), (0, 1, 0));
        }
        assert_eq!(
            finish_get_hold(&handle, first, plan, (&enumerate, 0), false, true).unwrap(),
            ("RELEASED".into(), None, true)
        );
        assert_eq!(
            read_slot_as(&handle, first, 0, enumerate.operation).unwrap(),
            Some(("RELEASED".into(), None, true))
        );
        assert_eq!(
            finish_get_hold(&handle, first, plan, (&enumerate, 0), true, true).unwrap(),
            ("RELEASED".into(), None, false)
        );
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, first, plan, &get, 0)),
            "40001"
        );
        for name in ["memory.get", operation] {
            assert!(matches!(
                reserve_legacy_get(&handle, first, name),
                Err(ErrorCode::Conflict)
            ));
        }

        let next = Uuid::new_v4();
        commit_get_hold(&handle, next, plan, &enumerate, 0).unwrap();
        let (state, event, changed) =
            finish_get_hold(&handle, next, plan, (&enumerate, 0), true, true).unwrap();
        assert_eq!(state, "CONSUMED");
        assert!(event.is_some() && changed);
        assert_eq!(
            finish_get_hold(&handle, next, plan, (&enumerate, 0), true, true).unwrap(),
            (state, event, false)
        );
        assert_eq!(
            read_slot_as(&handle, next, 0, enumerate.operation).unwrap(),
            Some(("CONSUMED".into(), event, false))
        );
        assert_eq!(
            get_sqlstate(finish_get_hold(&handle, next, plan, (&get, 0), true, true)),
            "40001"
        );
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, next, plan, &get, 1)),
            "40001"
        );
        assert_eq!(read_charge_rows(&mut handle, first, operation), (0, 1, 0));
        assert_eq!(read_charge_rows(&mut handle, next, operation), (0, 1, 1));
    });
}

const PG19_READ_OPERATIONS: [&str; 6] = [
    "memory.grep",
    "context.assemble",
    "continuity.get",
    "experience_lookup.lookup",
    "recall.search",
    "artifact.get",
];

fn assert_pg19_read_operation_conflicts(operation: &'static str) {
    run_db_fixture::<Fixture, _>("pg19_read_operation_conflicts", |mut handle| {
        handle.seed_current_entitlement_and_window(8);
        let no_plan = Uuid::new_v4();
        let no_plan_audit = get_reserved_audit(&handle, no_plan, operation);
        let no_plan_result =
            handle
                .rt
                .block_on(PostgresReadQuota::new(&handle.runtime, true).reserve(
                    &handle.auth,
                    fixture_read_request(operation, &"a".repeat(64)),
                    &no_plan_audit,
                ));
        assert!(matches!(
            no_plan_result,
            Ok(PostgresReadReservation::Legacy(_))
        ));
        assert_eq!(read_charge_rows(&mut handle, no_plan, operation), (1, 0, 0));

        let plan = seed_receipt_lease_plan(&mut handle, 2);
        let id = Uuid::new_v4();
        let boot = Uuid::new_v4();
        let capacity = handle
            .rt
            .block_on(meter::claim(
                &handle.runtime,
                &handle.auth,
                id,
                boot,
                plan,
                Duration::from_secs(30),
            ))
            .unwrap();
        let lease = GetLease {
            operation: Some(operation),
            id,
            boot,
            lease: capacity,
        };
        let other = PG19_READ_OPERATIONS
            .iter()
            .copied()
            .find(|name| *name != operation)
            .unwrap();
        let conflicting = GetLease {
            operation: Some(other),
            ..lease
        };

        assert_pg19_release_conflicts(&mut handle, plan, &lease, &conflicting, other);
        assert_pg19_consume_replay(&mut handle, plan, &lease, &conflicting);
    });
}

fn assert_pg19_release_conflicts(
    handle: &mut Handle,
    plan: Uuid,
    lease: &GetLease,
    conflicting: &GetLease,
    other: &str,
) {
    let operation = lease.operation.unwrap();
    let released = Uuid::new_v4();
    commit_get_hold(handle, released, plan, lease, 0).unwrap();
    assert_eq!(
        get_sqlstate(commit_get_hold(handle, released, plan, conflicting, 1)),
        "40001"
    );
    assert_eq!(
        get_sqlstate(commit_get_hold(handle, released, plan, lease, 1)),
        "40001"
    );
    assert_eq!(
        get_sqlstate(read_slot_as(handle, released, 0, Some(other))),
        "40001"
    );
    assert_eq!(
        spend_read_slot(handle, &lease.lease, released, 1, "memory.pin"),
        Err(ErrorCode::Conflict)
    );
    assert_eq!(matching_pin_spends(handle, released, plan, lease.id, 1), 0);
    assert_eq!(
        get_sqlstate(finish_get_hold(
            handle,
            released,
            plan,
            (conflicting, 0),
            false,
            true
        )),
        "40001"
    );
    assert_eq!(
        get_sqlstate(finish_get_hold(
            handle,
            released,
            plan,
            (lease, 0),
            false,
            false
        )),
        "23514"
    );
    assert_eq!(
        read_slot_as(handle, released, 0, lease.operation).unwrap(),
        Some(("HELD".into(), None, false))
    );
    assert_eq!(read_charge_rows(handle, released, operation), (0, 1, 0));
    assert_eq!(
        finish_get_hold(handle, released, plan, (lease, 0), false, true).unwrap(),
        ("RELEASED".into(), None, true)
    );
    assert_eq!(
        finish_get_hold(handle, released, plan, (lease, 0), false, true).unwrap(),
        ("RELEASED".into(), None, false)
    );
    assert_eq!(
        get_sqlstate(commit_get_hold(handle, released, plan, conflicting, 1)),
        "40001"
    );
    assert!(matches!(
        reserve_legacy_get(handle, released, other),
        Err(ErrorCode::Conflict)
    ));
    assert_eq!(read_charge_rows(handle, released, operation), (0, 1, 0));
}

fn assert_pg19_consume_replay(
    handle: &mut Handle,
    plan: Uuid,
    lease: &GetLease,
    conflicting: &GetLease,
) {
    let operation = lease.operation.unwrap();
    let consumed = Uuid::new_v4();
    commit_get_hold(handle, consumed, plan, lease, 0).unwrap();
    let first = finish_get_hold(handle, consumed, plan, (lease, 0), true, true).unwrap();
    assert_eq!(first.0, "CONSUMED");
    assert!(first.1.is_some() && first.2);
    assert_eq!(
        finish_get_hold(handle, consumed, plan, (lease, 0), true, true).unwrap(),
        (first.0, first.1, false)
    );
    assert_eq!(
        get_sqlstate(finish_get_hold(
            handle,
            consumed,
            plan,
            (conflicting, 1),
            true,
            true
        )),
        "40001"
    );
    assert_eq!(
        get_sqlstate(commit_get_hold(handle, consumed, plan, conflicting, 1)),
        "40001"
    );
    assert_eq!(read_charge_rows(handle, consumed, operation), (0, 1, 1));
    assert!(matches!(
        reserve_legacy_get(handle, consumed, operation),
        Err(ErrorCode::Conflict)
    ));
    assert_eq!(read_charge_rows(handle, consumed, operation), (0, 1, 1));

    let pin_first = Uuid::new_v4();
    assert!(matches!(
        spend_read_slot(handle, &lease.lease, pin_first, 1, "memory.pin"),
        Ok(SpendResult::Inserted(_))
    ));
    assert_eq!(
        get_sqlstate(commit_get_hold(handle, pin_first, plan, lease, 0)),
        "40001"
    );
    assert_eq!(read_charge_rows(handle, pin_first, operation), (0, 0, 1));
    assert_eq!(matching_pin_spends(handle, pin_first, plan, lease.id, 1), 1);
}

macro_rules! pg19_read_operation_test {
    ($name:ident, $operation:literal) => {
        #[test]
        fn $name() {
            assert_pg19_read_operation_conflicts($operation);
        }
    };
}

pg19_read_operation_test!(
    pg19_memory_grep_conflicts_settlement_and_legacy,
    "memory.grep"
);
pg19_read_operation_test!(
    pg19_context_assemble_conflicts_settlement_and_legacy,
    "context.assemble"
);
pg19_read_operation_test!(
    pg19_continuity_get_conflicts_settlement_and_legacy,
    "continuity.get"
);
pg19_read_operation_test!(
    pg19_experience_lookup_conflicts_settlement_and_legacy,
    "experience_lookup.lookup"
);
pg19_read_operation_test!(
    pg19_recall_search_conflicts_settlement_and_legacy,
    "recall.search"
);
pg19_read_operation_test!(
    pg19_artifact_get_conflicts_settlement_and_legacy,
    "artifact.get"
);

#[test]
fn memory_enumerate_consumed_excludes_legacy_grep() {
    assert_enumerate_excludes_grep(MemoryGetLeaseState::Consumed);
}

#[test]
fn memory_enumerate_held_excludes_legacy_grep() {
    assert_enumerate_excludes_grep(MemoryGetLeaseState::Held);
}

#[test]
fn memory_enumerate_released_excludes_legacy_grep() {
    assert_enumerate_excludes_grep(MemoryGetLeaseState::Released);
}

fn assert_enumerate_excludes_grep(state: MemoryGetLeaseState) {
    run_db_fixture::<Fixture, _>("enumerate_then_grep", |mut handle| {
        let (plan, mut lease) = memory_get_compat_lease(&mut handle);
        let operation = "memory.enumerate";
        lease.operation = Some(operation);
        let request = Uuid::new_v4();
        commit_get_hold(&handle, request, plan, &lease, 0).unwrap();
        let consumed = state == MemoryGetLeaseState::Consumed;
        if state != MemoryGetLeaseState::Held {
            let (_, _, changed) =
                finish_get_hold(&handle, request, plan, (&lease, 0), consumed, true).unwrap();
            assert!(changed);
        }
        let (stored, event, _) = read_slot_as(&handle, request, 0, lease.operation)
            .unwrap()
            .expect("committed enumerate slot");
        assert_eq!(stored, state.as_str());
        assert_eq!(event.is_some(), consumed);
        let before = (0, 1, i64::from(consumed));
        assert_eq!(read_charge_rows(&mut handle, request, operation), before);

        let other = Uuid::new_v4();
        assert!(matches!(
            reserve_legacy_get(&handle, other, "memory.grep"),
            Ok(PostgresReadReservation::Legacy(r)) if r.request_id() == other
        ));
        assert_eq!(
            read_charge_rows(&mut handle, other, "memory.grep"),
            (1, 0, 0)
        );

        let outcome =
            reserve_legacy_get(&handle, request, "memory.grep").map(
                |reservation| match reservation {
                    PostgresReadReservation::Legacy(r) => {
                        assert_eq!(r.request_id(), request);
                        "Legacy"
                    }
                    PostgresReadReservation::Leased { .. } => "Leased",
                },
            );
        let after = read_charge_rows(&mut handle, request, operation);
        assert_eq!(
            (outcome, after),
            (Err(ErrorCode::Conflict), before),
            "memory.enumerate {} then same-key memory.grep: result, (legacy reservations, plan audits, journal)",
            state.as_str()
        );
    });
}

#[test]
fn memory_grep_legacy_reservation_excludes_enumerate_lease() {
    run_db_fixture::<Fixture, _>("grep_then_enumerate", |mut handle| {
        let (plan, mut lease) = memory_get_compat_lease(&mut handle);
        lease.operation = Some("memory.enumerate");
        let request = Uuid::new_v4();
        assert!(matches!(
            reserve_legacy_get(&handle, request, "memory.grep"),
            Ok(PostgresReadReservation::Legacy(_))
        ));
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, request, plan, &lease, 0)),
            "40001"
        );
        assert_eq!(
            read_charge_rows(&mut handle, request, "memory.enumerate"),
            (1, 0, 0)
        );
    });
}

#[test]
fn memory_enumerate_overlap_excludes_legacy_grep_in_both_orders() {
    assert_read_overlap(Some("memory.enumerate"), "memory.grep");
}

#[test]
fn memory_enumerate_held_excludes_pin_on_another_slot() {
    assert_enumerate_excludes_pin(MemoryGetLeaseState::Held);
}

#[test]
fn memory_enumerate_released_excludes_pin_on_another_slot() {
    assert_enumerate_excludes_pin(MemoryGetLeaseState::Released);
}

fn enumerate_pin_lease(handle: &mut Handle) -> (Uuid, GetLease) {
    let (plan, mut lease) = memory_get_compat_lease(handle);
    assert_eq!(lease.lease.granted_slots, 2);
    lease.operation = Some("memory.enumerate");
    (plan, lease)
}

fn assert_enumerate_excludes_pin(state: MemoryGetLeaseState) {
    run_db_fixture::<Fixture, _>("enumerate_then_pin", |mut handle| {
        let (plan, lease) = enumerate_pin_lease(&mut handle);
        let request = Uuid::new_v4();
        commit_get_hold(&handle, request, plan, &lease, 0).unwrap();
        let released = state == MemoryGetLeaseState::Released;
        if released {
            assert!(
                finish_get_hold(&handle, request, plan, (&lease, 0), false, true)
                    .unwrap()
                    .2
            );
        }
        let before = read_slot_as(&handle, request, 0, lease.operation).unwrap();
        assert_eq!(before, Some((state.as_str().to_owned(), None, released)));
        assert_eq!(
            read_charge_rows(&mut handle, request, "memory.enumerate"),
            (0, 1, 0)
        );
        let result = spend_read_slot(&handle, &lease.lease, request, 1, "memory.pin");
        let after = read_slot_as(&handle, request, 0, lease.operation).unwrap();
        let rows = read_charge_rows(&mut handle, request, "memory.enumerate");
        let pins = matching_pin_spends(&mut handle, request, plan, lease.id, 1);
        assert_eq!(
            (result, after, rows, pins),
            (Err(ErrorCode::Conflict), before, (0, 1, 0), 0),
            "{state:?} enumerate slot 0 then same-key pin slot 1: result, read, rows, matching pin"
        );
    });
}

fn matching_pin_spends(
    handle: &mut Handle,
    request: Uuid,
    plan: Uuid,
    lease: Uuid,
    slot: i32,
) -> i64 {
    // dep: PostgreSQL(owner) — distinguish the exact pin from any unrelated journal row.
    handle.admin.query_one(
        "SELECT count(*) FROM ops.usage_journal j JOIN control.quota_leases l
           USING (tenant_id,lease_id,window_start)
         WHERE j.tenant_id=$1 AND j.operation_id=$2 AND j.operation='memory.pin'
           AND j.principal_id=$3 AND j.authorization_epoch=0 AND j.request_fingerprint=repeat('a',64)
           AND l.plan_version_id=$4 AND j.lease_id=$5 AND j.slot=$6 AND j.charge_class='ORDINARY'",
        &[&handle.tenant_id, &request, &handle.principal_id, &plan, &lease, &slot],
    ).unwrap().get(0)
}

#[test]
fn memory_pin_excludes_same_key_enumerate_on_another_slot() {
    run_db_fixture::<Fixture, _>("pin_then_enumerate", |mut handle| {
        let (plan, lease) = enumerate_pin_lease(&mut handle);
        let request = Uuid::new_v4();
        assert!(matches!(
            spend_read_slot(&handle, &lease.lease, request, 1, "memory.pin"),
            Ok(SpendResult::Inserted(_))
        ));
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, request, plan, &lease, 0)),
            "40001"
        );
        assert_eq!(
            read_charge_rows(&mut handle, request, "memory.enumerate"),
            (0, 0, 1)
        );
        assert_eq!(
            matching_pin_spends(&mut handle, request, plan, lease.id, 1),
            1
        );
    });
}

#[test]
fn memory_enumerate_release_allows_fresh_pin_keys_on_both_slots() {
    run_db_fixture::<Fixture, _>("enumerate_fresh_pin", |mut handle| {
        let (plan, lease) = enumerate_pin_lease(&mut handle);
        let request = Uuid::new_v4();
        commit_get_hold(&handle, request, plan, &lease, 0).unwrap();
        for slot in [1, 0] {
            if slot == 0 {
                assert!(
                    finish_get_hold(&handle, request, plan, (&lease, 0), false, true)
                        .unwrap()
                        .2
                );
            }
            let fresh = Uuid::new_v4();
            assert!(matches!(
                spend_read_slot(&handle, &lease.lease, fresh, slot, "memory.pin"),
                Ok(SpendResult::Inserted(_))
            ));
            assert_eq!(
                matching_pin_spends(&mut handle, fresh, plan, lease.id, slot),
                1
            );
        }
        assert_eq!(
            read_charge_rows(&mut handle, request, "memory.enumerate"),
            (0, 1, 0)
        );
    });
}

#[test]
fn memory_enumerate_blocks_concurrent_pin_on_another_slot() {
    assert_pin_read_overlap(true);
}

#[test]
fn memory_pin_blocks_concurrent_enumerate_on_another_slot() {
    assert_pin_read_overlap(false);
}

async fn cross_slot_attempt(
    txn: &mut Transaction<'_, Postgres>,
    auth: &AuthorizationScope,
    request: Uuid,
    lease: GetLease,
    plan: Uuid,
    audit: &AuditEvent,
    read: bool,
) -> Result<(), ErrorCode> {
    if read {
        match hold_get_slot_in_txn(txn, auth, request, &lease, 0, audit.event_id).await {
            Ok(issued) => assert_eq!(issued, plan),
            Err(error) => {
                assert_eq!(get_sqlstate::<()>(Err(error)), "40001");
                return Err(ErrorCode::Conflict);
            }
        }
        audit_event_insert_in_txn(txn, AuditTenant::Authenticated(auth), audit)
            .await
            .unwrap();
    } else {
        bind_get_fixture(txn, auth).await.unwrap();
        let spent = meter::spend_in_txn(
            txn,
            auth,
            &lease.lease.slot(1).unwrap(),
            OperationIdentity {
                id: request,
                name: "memory.pin",
                fingerprint: &"a".repeat(64),
                authorization_epoch: 0,
            },
            ChargeClass::Ordinary,
        )
        .await?;
        assert!(matches!(spent, SpendResult::Inserted(_)));
    }
    Ok(())
}

fn assert_pin_read_overlap(read_first: bool) {
    run_db_fixture::<Fixture, _>("enumerate_pin_overlap", |mut handle| {
        let (plan, lease) = enumerate_pin_lease(&mut handle);
        let request = Uuid::new_v4();
        let mut audit = get_slot_audit(&handle, request, plan, McpAuditAction::McpQuotaReserved);
        audit.resource_id = "memory.enumerate".into();
        let dsn = handle.gateway_application_dsn("cross-slot-writer");
        // dep: PostgreSQL(role_gateway) — keep the winning transaction open until the waiter is observed.
        let mut writer = handle.rt.block_on(PgConnection::connect(&dsn)).unwrap();
        // dep: PostgreSQL(role_gateway) — both admission paths must hold the winning key until commit.
        let mut txn = handle.rt.block_on(writer.begin()).unwrap();
        let pid = handle.rt.block_on(async {
            let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *txn)
                .await
                .unwrap();
            cross_slot_attempt(
                &mut txn,
                &handle.auth,
                request,
                lease,
                plan,
                &audit,
                read_first,
            )
            .await
            .unwrap();
            pid
        });
        assert_eq!(
            read_charge_rows(&mut handle, request, "memory.enumerate"),
            (0, 0, 0)
        );
        let waiter = format!("cross-slot-{}", request.simple());
        let dsn = handle.gateway_application_dsn(&waiter);
        let auth = handle.auth.clone();
        let contender = handle.rt.spawn(async move {
            // dep: PostgreSQL(role_gateway) — commit a successful contender to expose any second owner.
            let mut conn = PgConnection::connect(&dsn).await.unwrap();
            let mut txn = conn.begin().await.unwrap();
            let result =
                cross_slot_attempt(&mut txn, &auth, request, lease, plan, &audit, !read_first)
                    .await;
            if result.is_ok() {
                txn.commit().await.unwrap();
            } else {
                txn.rollback().await.unwrap();
            }
            result
        });
        let wait = wait_for_memory_get_blocker(&mut handle.admin, &waiter, pid);
        handle.rt.block_on(txn.commit()).unwrap();
        let outcome = handle.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), contender)
                .await
                .unwrap()
                .unwrap()
        });
        let rows = read_charge_rows(&mut handle, request, "memory.enumerate");
        let pins = matching_pin_spends(&mut handle, request, plan, lease.id, 1);
        let expected = if read_first { (0, 1, 0) } else { (0, 0, 1) };
        assert_eq!(
            (wait.as_deref(), outcome, rows, pins),
            (
                Some("advisory"),
                Err(ErrorCode::Conflict),
                expected,
                i64::from(!read_first)
            ),
            "read_first={read_first}: blocker, contender, durable rows, matching pin"
        );
    });
}

#[test]
fn memory_enumerate_without_a_plan_and_other_reads_stay_legacy() {
    run_db_fixture::<Fixture, _>("memory_read_legacy_routing", |mut handle| {
        handle.seed_current_entitlement_and_window(8);
        for (operation, leased) in [
            ("memory.enumerate", false),
            ("memory.grep", false),
            ("artifact.list", false),
            ("memory.enumerate", true),
        ] {
            if operation == "artifact.list" {
                seed_receipt_lease_plan(&mut handle, 1);
            }
            let request = Uuid::new_v4();
            let store = PostgresReadQuota::new(&handle.runtime, true);
            let audit = get_reserved_audit(&handle, request, operation);
            let fingerprint = "a".repeat(64);
            let input = fixture_read_request(operation, &fingerprint);
            assert!(matches!(
                handle
                    .rt
                    .block_on(store.reserve_memory_get(&handle.auth, &input, &audit)),
                Err(ErrorCode::InvalidInput)
            ));
            let result = handle
                .rt
                .block_on(store.reserve(&handle.auth, input, &audit))
                .unwrap();
            if leased {
                assert!(matches!(result, PostgresReadReservation::Leased { .. }));
                assert_eq!(read_charge_rows(&mut handle, request, operation), (0, 1, 0));
                continue;
            }
            assert!(matches!(result, PostgresReadReservation::Legacy(_)));
            assert_eq!(read_charge_rows(&mut handle, request, operation), (1, 0, 0));
        }
    });
}

#[test]
fn memory_get_durable_historical_hold_fences_legacy_without_owning_a_slot() {
    run_db_fixture::<Fixture, _>("memory_get_historical_hold", |mut handle| {
        let (plan, lease) = memory_get_compat_lease(&mut handle);
        let request = Uuid::new_v4();
        insert_get_hold(&handle, request, plan).unwrap();
        assert_eq!(read_get_hold(&handle, request, 0), None);
        assert_eq!(
            spend_get_slot(&handle, &lease.lease, request, 1),
            Err(ErrorCode::Conflict)
        );
        let mut released = get_slot_audit(&handle, request, plan, McpAuditAction::McpQuotaReleased);
        released.result = ErrorCode::DependencyUnavailable.as_str().into();
        handle
            .rt
            .block_on(audit_event_insert(
                &handle.runtime,
                AuditTenant::Authenticated(&handle.auth),
                &released,
            ))
            .expect("the historic audit remains readable without a typed hold");
        assert_eq!(
            spend_get_slot(&handle, &lease.lease, request, 0),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, request, plan, &lease, 0)),
            "40001"
        );
        assert!(matches!(
            reserve_legacy_get(&handle, request, "memory.get"),
            Err(ErrorCode::Conflict)
        ));
        assert_eq!(get_charge_rows(&mut handle, request), (0, 1, 0));
        println!(
            "0357 rejects both 882c24d3 arms: an unbound alternative slot and a request with a committed RELEASED audit produce no charge"
        );
    });
}

#[test]
fn memory_get_durable_release_allows_only_another_request_to_reuse_the_slot() {
    run_db_fixture::<Fixture, _>("memory_get_terminal_release", |mut handle| {
        let (plan, lease) = memory_get_compat_lease(&mut handle);
        let first = Uuid::new_v4();
        let next = Uuid::new_v4();
        commit_get_hold(&handle, first, plan, &lease, 0).unwrap();
        let unsigned = get_slot_audit(&handle, first, plan, McpAuditAction::McpQuotaReleased);
        assert!(
            handle
                .rt
                .block_on(audit_event_insert(
                    &handle.runtime,
                    AuditTenant::Authenticated(&handle.auth),
                    &unsigned,
                ))
                .is_err(),
            "a terminal audit cannot advance the held row on its own"
        );
        assert_eq!(
            finish_get_hold(&handle, first, plan, (&lease, 0), false, true).unwrap(),
            ("RELEASED".into(), None, true)
        );
        let released = read_get_hold(&handle, first, 0);
        assert_eq!(released, Some(("RELEASED".into(), None, true)));
        assert_eq!(read_get_hold(&handle, first, 1), None);
        assert_eq!(
            get_sqlstate(commit_get_hold(&handle, first, plan, &lease, 0)),
            "40001"
        );
        assert_eq!(
            spend_get_slot(&handle, &lease.lease, first, 0),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(
            finish_get_hold(&handle, first, plan, (&lease, 0), true, true).unwrap(),
            ("RELEASED".into(), None, false)
        );
        assert_eq!(get_charge_rows(&mut handle, first), (0, 1, 0));

        commit_get_hold(&handle, next, plan, &lease, 0).unwrap();
        assert_eq!(
            read_get_hold(&handle, first, 0),
            Some(("RELEASED".into(), None, false))
        );
        assert_eq!(
            spend_get_slot(&handle, &lease.lease, next, 1),
            Err(ErrorCode::Conflict)
        );
        assert_eq!(
            get_sqlstate(finish_get_hold(
                &handle,
                next,
                plan,
                (&lease, 1),
                true,
                true
            )),
            "40001"
        );
        let (state, event, changed) =
            finish_get_hold(&handle, next, plan, (&lease, 0), true, true).unwrap();
        assert_eq!((state.as_str(), changed), ("CONSUMED", true));
        assert!(event.is_some());
        assert_eq!(
            read_get_hold(&handle, next, 0),
            Some(("CONSUMED".into(), event, false))
        );
        assert_eq!(
            finish_get_hold(&handle, next, plan, (&lease, 0), true, true).unwrap(),
            ("CONSUMED".into(), event, false)
        );
        assert_eq!(
            finish_get_hold(&handle, next, plan, (&lease, 0), false, true).unwrap(),
            ("CONSUMED".into(), event, false)
        );
        assert_eq!(get_charge_rows(&mut handle, next), (0, 1, 1));
        let terminal_counts = handle.admin.query_one(
            "SELECT count(*) FILTER (WHERE request_id=$2::uuid::text AND action='MCP_QUOTA_RELEASED'),
                    count(*) FILTER (WHERE request_id=$3::uuid::text AND action='MCP_QUOTA_CONSUMED')
             FROM control.audit_events WHERE tenant_id=$1 AND resource_id='memory.get' AND metadata ? 'plan'",
            &[&handle.tenant_id, &first, &next],
        ).unwrap();
        assert_eq!(
            (
                terminal_counts.get::<_, i64>(0),
                terminal_counts.get::<_, i64>(1)
            ),
            (1, 1)
        );
        println!(
            "0357 rejects the 882c24d3 release arm: the released request adds zero journal rows; the next request reuses its released slot once"
        );
    });
}

#[test]
fn memory_get_durable_audit_failure_rolls_back_hold_and_settlement() {
    run_db_fixture::<Fixture, _>("memory_get_durable_audit_failure", |mut handle| {
        let (plan, lease) = memory_get_compat_lease(&mut handle);
        let request = Uuid::new_v4();
        let dsn = handle.gateway_application_dsn("memory-get-no-reserved-audit");
        let no_audit = handle.rt.block_on(async {
            // dep: PostgreSQL(role_gateway) — prove commit rejects the hold without its audit.
            let mut conn = PgConnection::connect(&dsn).await.unwrap();
            // dep: PostgreSQL(role_gateway) — observe the actual deferred-constraint failure.
            let mut txn = conn.begin().await.unwrap();
            hold_get_slot_in_txn(
                &mut txn,
                &handle.auth,
                request,
                &lease,
                0,
                AuditEventId::new(),
            )
            .await
            .unwrap();
            txn.commit().await
        });
        assert_eq!(get_sqlstate(no_audit), "23514");
        assert_eq!(read_get_hold(&handle, request, 0), None);
        assert_eq!(get_charge_rows(&mut handle, request), (0, 0, 0));
        commit_get_hold(&handle, request, plan, &lease, 0).unwrap();
        for consume in [true, false] {
            assert_eq!(
                get_sqlstate(finish_get_hold(
                    &handle,
                    request,
                    plan,
                    (&lease, 0),
                    consume,
                    false
                )),
                "23514"
            );
            assert_eq!(
                read_get_hold(&handle, request, 0),
                Some(("HELD".into(), None, false))
            );
            assert_eq!(get_charge_rows(&mut handle, request), (0, 1, 0));
        }
        // A retry after losing the response reconciles against the original durable identity.
        let (state, event, changed) =
            finish_get_hold(&handle, request, plan, (&lease, 0), true, true).unwrap();
        assert_eq!((state.as_str(), changed), ("CONSUMED", true));
        assert_eq!(
            read_get_hold(&handle, request, 0),
            Some(("CONSUMED".into(), event, false))
        );
        assert_eq!(get_charge_rows(&mut handle, request), (0, 1, 1));
    });
}

fn wait_for_memory_get_blocker(admin: &mut Client, name: &str, blocker: i32) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let row = admin
            .query_opt(
                "SELECT wait_event FROM pg_stat_activity
                 WHERE application_name=$1 AND wait_event_type='Lock'
                   AND $2=ANY(pg_blocking_pids(pid))",
                &[&name, &blocker],
            )
            .unwrap();
        if let Some(row) = row {
            return Some(row.get(0));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn memory_get_durable_competing_requests_cannot_both_hold_the_last_slot() {
    run_db_fixture::<Fixture, _>("memory_get_typed_slot_overlap", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        let plan = seed_receipt_lease_plan(&mut handle, 1);
        let id = Uuid::new_v4();
        let boot = Uuid::new_v4();
        let lease = handle
            .rt
            .block_on(meter::claim(
                &handle.runtime,
                &handle.auth,
                id,
                boot,
                plan,
                Duration::from_secs(30),
            ))
            .unwrap();
        assert_eq!(lease.granted_slots, 1);
        let lease = GetLease {
            operation: None,
            id,
            boot,
            lease,
        };
        let first = Uuid::new_v4();
        let next = Uuid::new_v4();
        let a = get_slot_audit(&handle, first, plan, McpAuditAction::McpQuotaReserved);
        let b = get_slot_audit(&handle, next, plan, McpAuditAction::McpQuotaReserved);
        let waiter_name = format!("memory-get-typed-contender-{}", first.simple());
        let dsn = handle.gateway_application_dsn(&waiter_name);
        // dep: PostgreSQL(role_gateway) — hold the exact slot on an independent session.
        let mut writer = handle
            .rt
            .block_on(PgConnection::connect(
                &handle.gateway_application_dsn("memory-get-typed-holder"),
            ))
            .unwrap();
        // dep: PostgreSQL(role_gateway) — keep the ownership uncommitted until the contender waits.
        let mut txn = handle.rt.block_on(writer.begin()).unwrap();
        let writer_pid = handle.rt.block_on(async {
            let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *txn)
                .await
                .unwrap();
            assert_eq!(
                hold_get_slot_in_txn(&mut txn, &handle.auth, first, &lease, 0, a.event_id)
                    .await
                    .unwrap(),
                plan
            );
            audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(&handle.auth), &a)
                .await
                .unwrap();
            pid
        });
        let auth = handle.auth.clone();
        let contender = handle.rt.spawn(async move {
            // dep: PostgreSQL(role_gateway) — compete with a different trusted request for slot zero.
            let mut conn = PgConnection::connect(&dsn).await.unwrap();
            // dep: PostgreSQL(role_gateway) — this contender must wait for the first slot decision.
            let mut txn = conn.begin().await.unwrap();
            hold_get_slot_in_txn(&mut txn, &auth, next, &lease, 0, b.event_id).await
        });
        let wait = wait_for_memory_get_blocker(&mut handle.admin, &waiter_name, writer_pid);
        handle.rt.block_on(txn.commit()).unwrap();
        let outcome = handle.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), contender)
                .await
                .unwrap()
                .unwrap()
        });
        assert_eq!(wait.as_deref(), Some("advisory"));
        assert_eq!(get_sqlstate(outcome), "23505");
        assert_eq!(
            read_get_hold(&handle, first, 0),
            Some(("HELD".into(), None, false))
        );
        assert_eq!(read_get_hold(&handle, next, 0), None);
        assert_eq!(get_charge_rows(&mut handle, first), (0, 1, 0));
        assert_eq!(get_charge_rows(&mut handle, next), (0, 0, 0));
        println!(
            "0357 one last slot: independent requests overlap; advisory wait; one committed HELD and no journal"
        );
    });
}

#[test]
fn memory_get_overlap_same_request_waits_in_both_orders() {
    assert_read_overlap(None, "memory.get");
}

#[test]
fn memory_enumerate_overlap_excludes_legacy_in_both_orders() {
    for legacy in ["memory.get", "memory.enumerate"] {
        assert_read_overlap(Some("memory.enumerate"), legacy);
    }
}

fn assert_read_overlap(operation: Option<&'static str>, legacy_name: &'static str) {
    let name = operation.unwrap_or("memory.get");
    for lease_first in [false, true] {
        run_db_fixture::<Fixture, _>("memory_get_same_request_overlap", |mut handle| {
            let (plan, mut lease) = memory_get_compat_lease(&mut handle);
            lease.operation = operation;
            let request = Uuid::new_v4();
            let legacy = get_reserved_audit(&handle, request, legacy_name);
            let mut hold = get_reserved_audit(&handle, request, name);
            hold.metadata.insert("plan", plan.to_string()).unwrap();
            let owner = AuditTenant::Authenticated(&handle.auth);
            let writer_name = format!("memory-get-winner-{}", request.simple());
            let waiter_name = format!("memory-get-contender-{}", request.simple());
            // dep: PostgreSQL(role_gateway) — hold an actual uncommitted read admission.
            let mut writer = handle
                .rt
                .block_on(PgConnection::connect(
                    &handle.gateway_application_dsn(&writer_name),
                ))
                .unwrap();
            // dep: PostgreSQL(role_gateway) — preserve the writer's request lock until observed.
            let mut txn = handle.rt.block_on(writer.begin()).unwrap();
            let writer_pid = handle.rt.block_on(async {
                let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *txn)
                    .await
                    .unwrap();
                if !lease_first {
                    let reserved = quota_repo::reserve_bmo_in_txn(
                        &mut txn,
                        &handle.auth,
                        request,
                        legacy_name,
                        &"a".repeat(64),
                        Duration::from_secs(30),
                    )
                    .await
                    .unwrap();
                    assert!(matches!(reserved, quota_repo::ReserveResult::Created(_)));
                } else if operation.is_some() {
                    assert_eq!(
                        hold_get_slot_in_txn(
                            &mut txn,
                            &handle.auth,
                            request,
                            &lease,
                            0,
                            hold.event_id
                        )
                        .await
                        .unwrap(),
                        plan
                    );
                }
                let audit = if lease_first { &hold } else { &legacy };
                audit_event_insert_in_txn(&mut txn, owner, audit)
                    .await
                    .unwrap();
                pid
            });
            assert_eq!(read_charge_rows(&mut handle, request, name), (0, 0, 0));

            let dsn = handle.gateway_application_dsn(&waiter_name);
            let auth = handle.auth.clone();
            let contender = handle.rt.spawn(async move {
                // dep: PostgreSQL(role_gateway) — independent connection competing on the same request.
                let pool = RuntimeDbPool::connect(&dsn).await.unwrap();
                if lease_first {
                    return PostgresReadQuota::new(&pool, false)
                        .reserve(
                            &auth,
                            fixture_read_request(legacy_name, &"a".repeat(64)),
                            &legacy,
                        )
                        .await
                        .map(|_| ());
                }
                if operation.is_some() {
                    hold.metadata = AuditMetadata::new();
                    return PostgresReadQuota::new(&pool, true)
                        .reserve(&auth, fixture_read_request(name, &"a".repeat(64)), &hold)
                        .await
                        .map(|_| ());
                }
                audit_event_insert(&pool, AuditTenant::Authenticated(&auth), &hold)
                    .await
                    .map(|_| ())
            });
            let wait = wait_for_memory_get_blocker(&mut handle.admin, &waiter_name, writer_pid);
            handle.rt.block_on(txn.commit()).unwrap();
            let outcome = handle.rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), contender)
                    .await
                    .unwrap()
                    .unwrap()
            });
            assert_eq!(wait.as_deref(), Some("advisory"));
            assert_eq!(outcome, Err(ErrorCode::Conflict));
            let rows = if lease_first { (0, 1, 0) } else { (1, 0, 0) };
            assert_eq!(read_charge_rows(&mut handle, request, name), rows);
            println!(
                "{name} vs {legacy_name} mixed overlap lease_first={lease_first}: advisory wait on writer, Conflict after commit, durable rows={rows:?}"
            );
        });
    }
}

#[test]
fn memory_get_overlap_last_unit_excludes_legacy_reserve() {
    run_db_fixture::<Fixture, _>("memory_get_last_unit_overlap", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        let plan = seed_receipt_lease_plan(&mut handle, 1);
        let request = Uuid::new_v4();
        let other_request = Uuid::new_v4();
        let mut hold = get_reserved_audit(&handle, request, "memory.get");
        hold.metadata.insert("plan", plan.to_string()).unwrap();
        let legacy = get_reserved_audit(&handle, other_request, "memory.get");
        let waiter_name = format!("memory-get-capacity-{}", request.simple());
        // dep: PostgreSQL(role_gateway) — use the lease claim door and RESERVED audit in one transaction.
        let mut writer = handle
            .rt
            .block_on(PgConnection::connect(
                &handle.gateway_application_dsn("memory-get-last-unit-writer"),
            ))
            .unwrap();
        // dep: PostgreSQL(role_gateway) — keep the last unit uncommitted while the old path waits.
        let mut txn = handle.rt.block_on(writer.begin()).unwrap();
        let writer_pid = handle.rt.block_on(async {
            let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *txn)
                .await
                .unwrap();
            audit_event_insert_in_txn(&mut txn, AuditTenant::Authenticated(&handle.auth), &hold)
                .await
                .unwrap();
            let slots: i32 = sqlx::query_scalar(
                "SELECT granted_slots FROM control.claim_quota_lease($1,$2,$3,$4,$5)",
            )
            .bind(handle.tenant_id)
            .bind(Uuid::new_v4())
            .bind(Uuid::new_v4())
            .bind(30_000_i32)
            .bind(plan)
            .fetch_one(&mut *txn)
            .await
            .unwrap();
            assert_eq!(slots, 1);
            pid
        });
        assert_eq!(get_charge_rows(&mut handle, request), (0, 0, 0));
        let dsn = handle.gateway_application_dsn(&waiter_name);
        let auth = handle.auth.clone();
        let contender = handle.rt.spawn(async move {
            // dep: PostgreSQL(role_gateway) — legacy request uses a separate connection.
            let pool = RuntimeDbPool::connect(&dsn).await.unwrap();
            PostgresReadQuota::new(&pool, false)
                .reserve(
                    &auth,
                    fixture_read_request("memory.get", &"a".repeat(64)),
                    &legacy,
                )
                .await
                .map(|_| ())
        });
        let wait = wait_for_memory_get_blocker(&mut handle.admin, &waiter_name, writer_pid);
        handle.rt.block_on(txn.commit()).unwrap();
        let outcome = handle.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), contender)
                .await
                .unwrap()
                .unwrap()
        });
        assert_eq!(wait.as_deref(), Some("transactionid"));
        assert_eq!(outcome, Err(ErrorCode::QuotaExhausted));
        assert_eq!(get_charge_rows(&mut handle, request), (0, 1, 0));
        assert_eq!(get_charge_rows(&mut handle, other_request), (0, 0, 0));
        println!(
            "memory.get last unit: quota-window transaction wait, QuotaExhausted after commit, one hold and zero journal rows"
        );
    });
}

#[test]
#[ignore = "lane(a:request_guard) ADR-0050 D-J: observes a receipt relation-lock wait in the dedicated request-guard database"]
fn mixed_receipt_writers_share_a_held_request_key() {
    for journal_first in [false, true] {
        run_db_fixture::<Fixture, _>("mixed_receipt_writer_lock", |mut handle| {
            handle.seed_current_entitlement_and_window(4);
            seed_receipt_lease_plan(&mut handle, 2);
            let key = format!("mixed-{}", Uuid::new_v4());
            let request = |handle: &Handle, id| {
                workspace_request(
                    handle,
                    id,
                    &key,
                    &"a".repeat(64),
                    "synthetic mixed receipt",
                    OffsetDateTime::now_utc() + Duration::from_secs(45),
                )
            };
            let app_name = format!("mixed-receipt-{}", Uuid::new_v4().simple());
            let dsn = handle.gateway_application_dsn(&app_name);
            let winning = request(&handle, Uuid::new_v4());
            let retry = request(&handle, Uuid::new_v4());
            let auth = handle.auth.clone();
            let mut owner = handle.owner_client().expect("actual owner lock holder");
            let mut holder = owner.transaction().unwrap();
            holder
                .batch_execute("LOCK TABLE control.operation_receipts IN SHARE ROW EXCLUSIVE MODE")
                .unwrap();
            let actor = std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — connect the independently authenticated receipt writer.
                let pool = rt.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let legacy = commercial_write_quota();
                let metered = GOVERNANCE_LIFECYCLE_METER.for_confirmed_write(legacy, 37);
                let quota = if journal_first {
                    metered.as_ref()
                } else {
                    legacy
                };
                rt.block_on(operation_receipt::remember_atomically(
                    &pool, quota, &auth, winning,
                ))
            });
            let wait = wait_for_receipt_insert_lock_wait(&mut handle.admin, &app_name);
            let legacy = commercial_write_quota();
            let metered = GOVERNANCE_LIFECYCLE_METER.for_confirmed_write(legacy, 37);
            let quota = if journal_first {
                legacy
            } else {
                metered.as_ref()
            };
            let refused = handle.rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    operation_receipt::remember_atomically(
                        &handle.runtime,
                        quota,
                        &handle.auth,
                        retry.clone(),
                    ),
                )
                .await
            });
            holder.rollback().unwrap();
            let winner = actor.join().unwrap().expect("winner commits after release");
            assert!(wait.is_ok(), "real PG receipt relation wait: {wait:?}");
            assert!(
                matches!(refused, Ok(Err(ErrorCode::Conflict))),
                "overlapping opposite-version request must yield Conflict"
            );
            assert!(!winner.replayed);
            let replay = lease_receipt_write(&handle, quota, retry)
                .expect("the same key replays after release");
            assert!(replay.replayed);
            assert_eq!(winner.accepted.evidence_id, replay.accepted.evidence_id);
            let rows = counts(&mut handle);
            assert_eq!(
                (rows.0, rows.1, rows.2, rows.3, rows.4),
                (1, 1, 1, 1, i64::from(!journal_first))
            );
            assert_eq!(journal_charges(&mut handle).0, i64::from(journal_first));
            println!(
                "mixed writer overlap: journal_first={journal_first}; real relation wait observed; contender Conflict; single receipt and charge"
            );
        });
    }
}

#[test]
fn memory_get_slow_precheck_can_use_the_remaining_reservation_budget() {
    run_db_fixture::<Fixture, _>("memory_get_slow_precheck", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        seed_receipt_lease_plan(&mut handle, 1);
        let request_id = Uuid::new_v4();
        let audit = get_reserved_audit(&handle, request_id, "memory.get");
        let mut owner = handle
            .owner_client()
            .expect("isolated precheck lock holder");
        let mut lock = owner.transaction().expect("fixture lock transaction");
        let holder: i32 = lock
            .query_one(
                "SELECT pg_backend_pid(), pg_advisory_xact_lock(
                    hashtextextended('quota-request:' || $1::uuid || ':' || $2::uuid, 0))",
                &[&handle.tenant_id, &request_id],
            )
            .expect("hold exactly the precheck request lock")
            .get(0);
        let reader = format!("read-precheck-{}", request_id.simple());
        let dsn = handle.gateway_application_dsn(&reader);
        let auth = handle.auth.clone();
        let budget = Duration::from_secs(2);
        let contender = handle.rt.spawn(async move {
            // dep: PostgreSQL(role_gateway) — a distinct gateway connection runs the precheck.
            let pool = RuntimeDbPool::connect(&dsn).await.unwrap();
            let store = PostgresReadQuota::new(&pool, true);
            let fingerprint = "a".repeat(64);
            let mut request = fixture_read_request("memory.get", &fingerprint);
            request.timeout = budget;
            let started = Instant::now();
            let result = store.reserve_memory_get(&auth, &request, &audit).await;
            (result.map(|hold| hold.is_some()), started.elapsed())
        });
        let blocked = wait_for_memory_get_blocker(&mut handle.admin, &reader, holder);
        let delay = Duration::from_millis(200);
        if blocked.as_deref() == Some("advisory") {
            std::thread::sleep(delay);
        }
        lock.rollback().expect("release the isolated precheck lock");
        let (result, elapsed) = handle.rt.block_on(contender).expect("precheck task");
        println!(
            "memory.get timed precheck: pg_wait={blocked:?} elapsed={elapsed:?} budget={budget:?} result={result:?}"
        );
        assert_eq!(blocked.as_deref(), Some("advisory"));
        assert_eq!(result, Ok(true));
        assert!(
            elapsed >= delay && elapsed < budget,
            "{elapsed:?} / {budget:?}"
        );
        assert_eq!(get_charge_rows(&mut handle, request_id), (0, 1, 0));
    });
}

fn assert_memory_get_shared_commit_deadline(settle: bool) {
    run_db_fixture::<Fixture, _>("memory_get_commit_deadline", |mut handle| {
        handle.seed_current_entitlement_and_window(1);
        seed_receipt_lease_plan(&mut handle, 1);
        let store = PostgresReadQuota::new(&handle.runtime, true);
        let request_id = Uuid::new_v4();
        let reserved = get_reserved_audit(&handle, request_id, "memory.get");
        let mut finished = get_reserved_audit(&handle, request_id, "memory.get");
        finished.action = McpAuditAction::McpRequestFinished.as_str().into();
        let fingerprint = "a".repeat(64);
        let mut request = fixture_read_request("memory.get", &fingerprint);
        let hold = settle.then(|| {
            handle
                .rt
                .block_on(store.reserve(
                    &handle.auth,
                    fixture_read_request("memory.get", &fingerprint),
                    &reserved,
                ))
                .expect("the reservation commits before testing settlement")
        });
        request.timeout = Duration::from_secs(1);
        let (mutation, state) = if settle {
            ("UPDATE", "CONSUMED")
        } else {
            ("INSERT", "HELD")
        };
        let trigger = format!("m04_deadline_{}", handle.tenant_id.simple());
        let mut owner = handle
            .owner_client()
            .expect("isolated deferred fault connection");
        owner.batch_execute(&format!(
                "CREATE FUNCTION private.{trigger}() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN PERFORM pg_sleep(1.5); RETURN NULL; END $$;
                 CREATE CONSTRAINT TRIGGER {trigger} AFTER {mutation} ON control.memory_get_lease_slots
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.tenant_id = '{}' AND NEW.state='{state}')
                 EXECUTE FUNCTION private.{trigger}();",
                handle.tenant_id,
            )).expect("delay this synthetic tenant's COMMIT response, after the business transition");

        let _delay = FixtureInsertFailureTrigger {
            admin: owner,
            trigger: trigger.clone(),
            function: trigger,
            table: "control.memory_get_lease_slots",
        };
        let started = Instant::now();
        let result = if let Some(hold) = &hold {
            handle.rt.block_on(store.settle(
                &handle.auth,
                Some(hold),
                true,
                &finished,
                request.timeout,
            ))
        } else {
            handle
                .rt
                .block_on(store.reserve_memory_get(&handle.auth, &request, &reserved))
                .map(|hold| hold.is_some())
        };
        let elapsed = started.elapsed();
        let durable = read_get_hold(&handle, request_id, 0);
        println!(
            "memory.get commit deadline: settle={settle} elapsed={elapsed:?} budget={:?} result={result:?} durable={durable:?}",
            request.timeout
        );
        assert_eq!(result, Err(ErrorCode::DependencyUnavailable));
        assert!(
            elapsed >= request.timeout && elapsed < Duration::from_millis(1_450),
            "{elapsed:?}"
        );
        let (actual, event, reusable) = durable.expect("the delayed COMMIT eventually persisted");
        assert_eq!(
            (actual.as_str(), event.is_some(), reusable),
            (state, settle, false)
        );
        assert_eq!(
            get_charge_rows(&mut handle, request_id),
            (0, 1, i64::from(settle))
        );
    });
}

#[test]
fn memory_get_reserve_commit_readback_uses_the_remaining_deadline() {
    assert_memory_get_shared_commit_deadline(false);
}

#[test]
fn memory_get_settle_commit_readback_uses_the_remaining_deadline() {
    assert_memory_get_shared_commit_deadline(true);
}
