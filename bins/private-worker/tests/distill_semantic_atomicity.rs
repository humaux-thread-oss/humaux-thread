//! CORE D09, #69 and ADR-0067 D-E/F: semantic fan-out is atomic; identity notes keep their body.

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use humaux_adapters::attribution_repo::AttributionLadder;
use humaux_adapters::distill_reasoner::DistillReasoner;
use humaux_adapters::distill_repo::DistillRuntime;
use humaux_adapters::memory_repo::MemoryAttribution;
use humaux_adapters::note_repo::NoteIntake;
use humaux_adapters::operation_receipt::{self, AtomicRememberRequest, NOTE_OPERATION};
use humaux_adapters::postgres::{PrivateWorkerDbPool, commercial_write_quota};
use humaux_adapters::remember::RememberCommand;
use humaux_domain::audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction};
use humaux_domain::evidence::{EvidenceOriginClass, payload_sha256};
use humaux_domain::ids::{TenantId, WorkspaceId};
use humaux_domain::note::{DEFAULT_AUTHORITY, NoteBody, NoteKind, note_title};
use humaux_private_worker::distill::{self, DistillDispatchReport};
use humaux_testkit::{
    DbFixtureSkipReason, DbIntegrationFixture, disposable::require_disposable, run_db_fixture,
};
use postgres::Row;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

#[path = "support/dispatch_fence.rs"]
mod dispatch_fence;
#[allow(dead_code)]
#[path = "support/distill_lane.rs"]
mod distill_lane;
#[allow(dead_code)]
#[path = "support/live_minimax.rs"]
mod live_minimax;
#[allow(dead_code)]
#[path = "support/live_provider.rs"]
mod live_provider;
#[allow(dead_code)]
#[path = "../../../crates/adapters/tests/support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

use operation_receipt_fixture::{Fixture, Handle};

const SOURCE: &str = "  Cafe\u{301} closes at six.\r\nBuild runners use ARM64.\t ";
const FIRST: &str = "Café closes at six.";
const SECOND: &str = "Build runners use ARM64.";
const FACTS: [&str; 2] = [FIRST, SECOND];

struct DisposableFixture;

impl DbIntegrationFixture for DisposableFixture {
    type Handle = Handle;

    fn isolate() -> Result<Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        let mut admin = postgres::Client::connect(&dsn, postgres::NoTls)
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        require_disposable(&mut admin).map_err(DbFixtureSkipReason::IsolationSetupFailed)?;
        Fixture::isolate()
    }
}

fn request(
    h: &Handle,
    operation: &str,
    event_kind: &str,
    payload: serde_json::Value,
) -> AtomicRememberRequest {
    let request_id = Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    AtomicRememberRequest {
        request_id,
        idempotency_key: request_id.to_string(),
        request_fingerprint: hex::encode(Sha256::digest(request_id.as_bytes())),
        workspace_id: Some(WorkspaceId(h.workspace_id)),
        reservation_ttl: Duration::from_secs(30),
        replay_ttl: Duration::from_secs(60),
        command: RememberCommand {
            tenant_id: h.tenant_id,
            authorization_user_id: Some(h.user_id),
            scope_kind: "workspace".into(),
            scope_id: h.workspace_id,
            domain: "private_memory".into(),
            projection_kind: "PRIVATE_MEMORY".into(),
            projection_version: "v1".into(),
            consistency_token_expires_at: now + Duration::from_secs(45),
            batch_id: None,
            payload_sha256: payload_sha256(&serde_json::to_vec(&payload).unwrap()),
            data_class: "INTERNAL".into(),
            origin_class: EvidenceOriginClass::AuthenticatedAgent,
            origin_principal_id: Some(h.principal_id),
            origin_connector_id: None,
            visibility_class: "WORKSPACE_SHARED".into(),
            visibility_user_id: None,
            visibility_workspace_id: Some(h.workspace_id),
            reasoning_domain_id: h.reasoning_domain_id,
            occurred_at: Some(now),
            event_kind: event_kind.into(),
            event_payload: payload,
            subjects: Default::default(),
            affects: Vec::new(),
            mood_half_life: None,
        },
        finished_audit: AuditEvent {
            event_id: AuditEventId::new(),
            ts: SystemTime::now(),
            tenant_id: TenantId(h.tenant_id),
            actor_type: "user".into(),
            actor_id: h.principal_id.to_string(),
            action: McpAuditAction::McpRequestFinished.as_str().into(),
            resource_type: "mcp".into(),
            resource_id: operation.into(),
            result: "OK".into(),
            request_id: request_id.to_string(),
            trace_id: format!("d09-{request_id}"),
            client_ip: "127.0.0.1".into(),
            user_agent_hash: "d09-synthetic".into(),
            risk_tags: vec!["fixture".into()],
            before_fingerprint: None,
            after_fingerprint: None,
            metadata: AuditMetadata::new(),
        },
    }
}

fn seed_lane(h: &mut Handle) -> (postgres::Client, PrivateWorkerDbPool) {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").unwrap();
    let fence = dispatch_fence::open(&mut h.admin, &dsn).unwrap();
    h.seed_current_entitlement_and_window(8);
    distill_lane::seed_admission_lane(
        &mut h.admin,
        h.tenant_id,
        h.user_id,
        h.reasoning_domain_id,
        "d09-synthetic",
        &live_minimax::descriptor(),
    );
    let dsn = distill_lane::dsn_as_role(&dsn, "role_private_worker");
    (
        fence,
        h.rt.block_on(PrivateWorkerDbPool::connect(&dsn)).unwrap(),
    )
}

fn dispatch(
    h: &Handle,
    pool: &PrivateWorkerDbPool,
    attribution: impl MemoryAttribution + Copy,
    facts: &[&str],
) -> (DistillDispatchReport, u32) {
    let memories: Vec<_> = facts.iter().map(|content| json!({
        "content": content, "memory_type": "Fact", "class": "PrivateKnowledge", "confidence": 0.9,
    })).collect();
    let response = json!({"memories": memories}).to_string();
    let provider = distill_lane::FakeProvider::new(vec![&response]);
    let routes = distill_lane::routes(&provider);
    let config = distill_lane::dispatch_config("d09-worker", 30.0);
    let reasoner =
        DistillReasoner::new(pool, &routes, distill_lane::contribution_config()).unwrap();
    let runtime = DistillRuntime::new(
        pool,
        reasoner,
        &config,
        attribution,
        distill::candidate_ttl_seconds,
        |pool, tenant, call, rejected, seconds| {
            Box::pin(humaux_private_worker::observe_route_health(
                pool, tenant, call, rejected, seconds,
            ))
        },
    );
    (
        h.rt.block_on(distill::dispatch_pass(&runtime, &config))
            .unwrap(),
        provider.calls(),
    )
}

#[derive(Clone, Copy)]
struct FailSecond<'a>(&'a Mutex<Vec<Uuid>>);

#[async_trait::async_trait]
impl MemoryAttribution for FailSecond<'_> {
    async fn link_memory_projects(
        &self,
        txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant: Uuid,
        memory: Uuid,
        evidence: Uuid,
    ) -> Result<(), sqlx::Error> {
        AttributionLadder
            .link_memory_projects(txn, tenant, memory, evidence)
            .await?;
        let mut written = self.0.lock().unwrap();
        written.push(memory);
        if written.len() == 2 {
            return Err(sqlx::Error::Protocol(
                "D09 injected after the second PRIMARY link".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Footprint {
    memories: i64,
    evidence: i64,
    primary_links: i64,
    live_identities: i64,
    anchors: i64,
    points: i64,
}

fn footprint(h: &mut Handle) -> Footprint {
    let row = h.admin.query_one(
        "SELECT (SELECT count(*) FROM private.memory_records WHERE tenant_id=$1),
                (SELECT count(*) FROM private.evidence_objects WHERE tenant_id=$1),
                (SELECT count(*) FROM private.memory_evidence me JOIN private.evidence_objects e
                     ON e.evidence_id=me.evidence_id WHERE e.tenant_id=$1 AND me.role='PRIMARY'),
                (SELECT count(*) FROM private.memory_version_anchors WHERE tenant_id=$1 AND live_derivation_identity IS NOT NULL),
                (SELECT count(*) FROM private.memory_version_anchors WHERE tenant_id=$1),
                (SELECT count(*) FROM projection.private_memory_points WHERE tenant_id=$1)",
        &[&h.tenant_id],
    ).unwrap();
    Footprint {
        memories: row.get(0),
        evidence: row.get(1),
        primary_links: row.get(2),
        live_identities: row.get(3),
        anchors: row.get(4),
        points: row.get(5),
    }
}

fn ticket(h: &mut Handle, evidence: Uuid) -> (i64, i64, String, String) {
    let row = h
        .admin
        .query_one(
            "SELECT s.stream_seq, s.commit_seq, s.state, o.status
           FROM projection.stream_log s JOIN ops.outbox o USING (tenant_id, commit_seq)
          WHERE o.tenant_id=$1 AND o.evidence_id=$2",
            &[&h.tenant_id, &evidence],
        )
        .unwrap();
    let total: i64 = h
        .admin
        .query_one(
            "SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1",
            &[&h.tenant_id],
        )
        .unwrap()
        .get(0);
    assert_eq!(
        total, 1,
        "D09 must retain exactly the original source ticket"
    );
    (row.get(0), row.get(1), row.get(2), row.get(3))
}

fn assert_semantic_outputs(h: &mut Handle, evidence: Uuid) {
    let rows = h.admin.query(
        "SELECT m.content->>'key_claim', m.epistemic_status, m.content->>'representation', m.xmin::text,
                a.live_derivation_identity
           FROM private.memory_records m JOIN private.memory_evidence l USING (memory_id)
           JOIN private.evidence_objects e ON e.evidence_id=l.evidence_id AND e.tenant_id=m.tenant_id
           JOIN private.memory_version_anchors a ON a.tenant_id=m.tenant_id AND a.memory_id=m.memory_id
          WHERE m.tenant_id=$1 AND e.evidence_id=$2 AND l.role='PRIMARY' AND m.memory_type='FACT'",
        &[&h.tenant_id, &evidence],
    ).unwrap();
    let mut claims: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
    claims.sort_unstable();
    assert_eq!(claims, [SECOND, FIRST], "D09 semantic facts");
    let [a, b] = rows.as_slice() else {
        unreachable!()
    };
    assert_eq!(
        a.get::<_, String>(3),
        b.get::<_, String>(3),
        "D09 single publication transaction"
    );
    let identities: Vec<Vec<u8>> = rows.iter().map(|r| r.get(4)).collect();
    assert!(identities.iter().all(|i| i.len() == 32));
    assert_ne!(
        identities[0], identities[1],
        "D09 distinct derivation identities"
    );
    for row in rows {
        assert_eq!(row.get::<_, String>(1), "INTERPRETATION");
        assert_eq!(row.get::<_, Option<String>>(2), None);
    }
}

fn remember(h: &Handle) -> Uuid {
    h.rt.block_on(operation_receipt::remember_atomically(
        &h.runtime,
        commercial_write_quota(),
        &h.auth,
        request(h, "remember.put", "USER_MESSAGE", json!({"text": SOURCE})),
    ))
    .unwrap()
    .accepted
    .evidence_id
}

#[test]
fn semantic_multi_fact_commits_both_outputs() {
    run_db_fixture::<DisposableFixture, _>("d09_semantic_multi_fact", |mut h| {
        let (_fence, pool) = seed_lane(&mut h);
        let evidence = remember(&h);
        let (report, calls) = dispatch(&h, &pool, AttributionLadder, &FACTS);
        assert_semantic_outputs(&mut h, evidence);
        assert_eq!((report.completed, calls), (1, 1), "{report:?}");
    });
}

#[test]
fn semantic_second_write_rolls_back_then_retries_as_one_commit() {
    run_db_fixture::<DisposableFixture, _>("d09_semantic_atomicity", |mut h| {
        let (_fence, pool) = seed_lane(&mut h);
        let evidence = remember(&h);
        let before = footprint(&mut h);
        assert_eq!(
            before,
            Footprint {
                memories: 0,
                evidence: 1,
                primary_links: 0,
                live_identities: 0,
                anchors: 0,
                points: 0
            }
        );
        let original_ticket = ticket(&mut h, evidence);
        assert_eq!(
            (&*original_ticket.2, &*original_ticket.3),
            ("ISSUED", "PENDING")
        );

        let written = Mutex::new(Vec::new());
        let (fault, calls) = dispatch(&h, &pool, FailSecond(&written), &FACTS);
        assert_eq!(footprint(&mut h), before, "D09 second write rollback");
        assert_eq!(
            written.into_inner().unwrap().len(),
            2,
            "D09 second write reached the fault"
        );
        assert_eq!(
            (fault.completed, fault.memories, calls),
            (0, 0, 1),
            "{fault:?}"
        );
        assert_eq!(
            ticket(&mut h, evidence),
            original_ticket,
            "D09 held projection ticket"
        );
        assert_eq!(
            h.admin
                .execute(
                    "UPDATE ops.jobs SET next_retry_at=clock_timestamp()
              WHERE tenant_id=$1 AND payload->>'evidence_id'=$2 AND job_type='DERIVED_DISTILL'
                AND status='RETRY_WAIT' AND last_error_class='WORKER_DB_ERROR'",
                    &[&h.tenant_id, &evidence.to_string()],
                )
                .unwrap(),
            1,
            "D09 worker must record the injected database failure"
        );

        let (recovered, calls) = dispatch(&h, &pool, AttributionLadder, &FACTS);
        assert_eq!(
            (recovered.completed, recovered.memories, calls),
            (1, 2, 1),
            "{recovered:?}"
        );
        assert_semantic_outputs(&mut h, evidence);
        assert_eq!(
            footprint(&mut h),
            Footprint {
                memories: 2,
                evidence: 1,
                primary_links: 2,
                live_identities: 2,
                anchors: 2,
                points: 0
            }
        );
        assert_eq!(
            ticket(&mut h, evidence),
            (
                original_ticket.0,
                original_ticket.1,
                "ISSUED".into(),
                "DONE".into()
            )
        );
    });
}

fn assert_verbatim(row: &Row, id: Uuid) {
    assert_eq!(row.get::<_, Uuid>(0), id);
    assert_eq!(
        row.get::<_, String>(1).as_bytes(),
        SOURCE.as_bytes(),
        "D09 verbatim body bytes"
    );
    assert_eq!(row.get::<_, String>(2), "verbatim_assertion");
    assert_eq!(row.get::<_, String>(3), "SOURCE_REPORTED");
    assert_eq!(
        row.get::<_, Vec<u8>>(4),
        Sha256::digest(SOURCE.as_bytes()).to_vec()
    );
}

#[test]
fn verbatim_note_preserves_bytes_and_refuses_a_stray_distill_job() {
    run_db_fixture::<DisposableFixture, _>("d09_verbatim_exception", |mut h| {
        let (_fence, pool) = seed_lane(&mut h);
        let body = NoteBody::new(SOURCE).unwrap();
        let note =
            h.rt.block_on(operation_receipt::note_put_atomically(
                &h.runtime,
                commercial_write_quota(),
                &h.auth,
                request(&h, NOTE_OPERATION, "MANUAL_NOTE", json!(SOURCE)),
                NoteIntake {
                    kind: NoteKind::Note,
                    title: note_title(None, &body).unwrap(),
                    body,
                    requested: DEFAULT_AUTHORITY,
                },
                &AttributionLadder,
            ))
            .unwrap();
        let evidence = note.accepted.evidence_id;
        let memory = note.memory_id.unwrap();
        let snapshot = footprint(&mut h);
        assert_eq!(
            snapshot,
            Footprint {
                memories: 1,
                evidence: 1,
                primary_links: 1,
                live_identities: 0,
                anchors: 1,
                points: 0
            }
        );
        let queued: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM ops.jobs WHERE tenant_id=$1 AND job_type='DERIVED_DISTILL'",
                &[&h.tenant_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(queued, 0, "D09 identity intake must not enqueue distill");

        let job: Uuid = h.admin.query_one(
            "INSERT INTO ops.jobs (tenant_id, job_type, status, next_retry_at, idempotency_key, payload)
             VALUES ($1, 'DERIVED_DISTILL', 'PENDING', clock_timestamp(), 'derived-work:DERIVED_DISTILL:' || $2::uuid::text,
                     jsonb_build_object('schema_version', 1, 'reasoning_domain_id', $3::uuid::text, 'evidence_id', $2::uuid::text))
             RETURNING job_id",
            &[&h.tenant_id, &evidence, &h.reasoning_domain_id],
        ).unwrap().get(0);
        let (report, calls) = dispatch(&h, &pool, AttributionLadder, &FACTS);
        assert_eq!(
            (report.completed, calls),
            (1, 0),
            "D09 stray job must settle without inference: {report:?}"
        );
        let status: String = h
            .admin
            .query_one("SELECT status FROM ops.jobs WHERE job_id=$1", &[&job])
            .unwrap()
            .get(0);
        assert_eq!(status, "DONE");
        assert_eq!(
            footprint(&mut h),
            snapshot,
            "D09 verbatim remains exactly one Memory"
        );
        let row = h.admin.query_one(
            "SELECT m.memory_id, m.content->>'key_claim', m.content->>'representation', m.epistemic_status, c.body_sha256
               FROM private.memory_records m JOIN private.identity_note_materializations c
                 ON c.output_memory_id=m.memory_id AND c.tenant_id=m.tenant_id
               JOIN private.memory_evidence l ON l.memory_id=m.memory_id AND l.evidence_id=c.evidence_id
              WHERE c.tenant_id=$1 AND c.evidence_id=$2 AND l.role='PRIMARY'",
            &[&h.tenant_id, &evidence],
        ).unwrap();
        assert_verbatim(&row, memory);
    });
}
