//! `private-worker::tests::distill_semantic_atomicity` — CORE D09 PostgreSQL verification of atomic multi-fact publication and verbatim note intake.
//! Depends-on: crates=[async-trait, hex, humaux-adapters, humaux-domain, humaux-testkit, postgres, serde_json, sha2, sqlx, time, uuid];
//!   services=[PostgreSQL(owner) r=[ops.outbox, private.distill_candidates, private.evidence_objects, private.identity_note_materializations, private.memory_evidence,
//!   private.memory_records, private.memory_version_anchors, private.observations, private.processing_runs, projection.private_memory_points, projection.stream_log]
//!   w=[control.private_reasoning_domains, control.tenants, ops.jobs, ops.provider_slots], PostgreSQL(role_gateway) r=[private.observations],
//!   PostgreSQL(role_maintenance) r=[ops.outbox, projection.stream_log] w=[projection.stream_log], PostgreSQL(role_private_worker)];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::attribution_repo, adapters::distill_reasoner, adapters::distill_repo, adapters::memory_repo,
//!   adapters::note_repo, adapters::operation_receipt, adapters::postgres, adapters::remember, adapters::tests::support::operation_receipt_fixture,
//!   domain::audit, domain::evidence, domain::ids, domain::note, humaux-testkit, private-worker::bootstrap, private-worker::distill,
//!   private-worker::tests::support::dispatch_fence, private-worker::tests::support::distill_lane, private-worker::tests::support::live_minimax,
//!   private-worker::tests::support::live_provider, testkit::disposable, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [disposable PostgreSQL only, key-free provider, a failed second write leaves the source ticket held, contracted notes do not enter inference]
//! Spec: Baseline §8.5; ADR-0058; ADR-0067; ADR-0092

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use humaux_adapters::attribution_repo::AttributionLadder;
use humaux_adapters::distill_reasoner::DistillReasoner;
use humaux_adapters::distill_repo::DistillRuntime;
use humaux_adapters::memory_repo::MemoryAttribution;
use humaux_adapters::note_repo::NoteIntake;
use humaux_adapters::operation_receipt::{
    self, AtomicRememberRequest, AtomicRememberResult, NOTE_OPERATION,
};
use humaux_adapters::postgres::{PrivateWorkerDbPool, commercial_write_quota};
use humaux_adapters::remember::RememberCommand;
use humaux_domain::audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction};
use humaux_domain::evidence::{EvidenceOriginClass, payload_sha256};
use humaux_domain::ids::{TenantId, WorkspaceId};
use humaux_domain::note::{DEFAULT_AUTHORITY, NoteBody, NoteKind, note_title};
use humaux_private_worker::distill::{self, DistillDispatchReport};
use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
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
        // dep: PostgreSQL(owner) — verify the fixture target before creating tenant rows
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

struct PurgeLane {
    admin: postgres::Client,
    tenant: Uuid,
}

impl Drop for PurgeLane {
    fn drop(&mut self) {
        let result = (|| {
            self.admin.execute(
                "UPDATE ops.provider_slots SET job_id=NULL, claim_generation=NULL, bound_until=NULL
                  WHERE job_id IN (SELECT job_id FROM ops.jobs WHERE tenant_id=$1)",
                &[&self.tenant],
            ).map_err(|err| err.to_string())?;
            let sql = purge_tenant_fixture_sql(&self.tenant.to_string())?;
            self.admin
                .batch_execute(&sql)
                .map_err(|err| err.to_string())
        })();
        if let Err(err) = result {
            eprintln!("D09 fixture purge failed for {}: {err}", self.tenant);
        }
    }
}

fn seed_lane(h: &mut Handle) -> (postgres::Client, PrivateWorkerDbPool, PurgeLane) {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").unwrap();
    let fence = dispatch_fence::open(&mut h.admin, &dsn).unwrap();
    h.admin
        .execute(
            "UPDATE control.tenants SET name=$2 WHERE tenant_id=$1",
            &[&h.tenant_id, &format!("e2e-fixture d09 {}", h.tenant_id)],
        )
        .unwrap();
    let purge = PurgeLane {
        // dep: PostgreSQL(owner) — fixture teardown must survive assertion failures
        admin: postgres::Client::connect(&dsn, postgres::NoTls).unwrap(),
        tenant: h.tenant_id,
    };
    h.admin.execute(
        "UPDATE control.private_reasoning_domains SET owner_user_id=$2 WHERE reasoning_domain_id=$1",
        &[&h.reasoning_domain_id, &h.user_id],
    ).unwrap();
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
        // dep: PostgreSQL(role_private_worker) — exercise the #69 signer under its runtime role
        h.rt.block_on(PrivateWorkerDbPool::connect(&dsn)).unwrap(),
        purge,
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
    dispatch_replies(h, pool, attribution, vec![&response])
}

fn dispatch_replies(
    h: &Handle,
    pool: &PrivateWorkerDbPool,
    attribution: impl MemoryAttribution + Copy,
    replies: Vec<&str>,
) -> (DistillDispatchReport, u32) {
    let provider = distill_lane::FakeProvider::new(replies);
    let routes = distill_lane::routes(&provider);
    let config = distill_lane::dispatch_config("d09-worker", 30.0);
    let reasoner =
        DistillReasoner::new(pool, &routes, distill_lane::contribution_config()).unwrap();
    let runtime = DistillRuntime::new(
        pool,
        reasoner,
        &config,
        attribution,
        || Ok(60),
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
    observations: i64,
}

fn footprint(h: &mut Handle) -> Footprint {
    let row = h.admin.query_one(
        "SELECT (SELECT count(*) FROM private.memory_records WHERE tenant_id=$1),
                (SELECT count(*) FROM private.evidence_objects WHERE tenant_id=$1),
                (SELECT count(*) FROM private.memory_evidence me JOIN private.evidence_objects e
                     ON e.evidence_id=me.evidence_id WHERE e.tenant_id=$1 AND me.role='PRIMARY'),
                (SELECT count(*) FROM private.memory_version_anchors WHERE tenant_id=$1 AND live_derivation_identity IS NOT NULL),
                (SELECT count(*) FROM private.memory_version_anchors WHERE tenant_id=$1),
                (SELECT count(*) FROM projection.private_memory_points WHERE tenant_id=$1),
                (SELECT count(*) FROM private.observations WHERE tenant_id=$1)",
        &[&h.tenant_id],
    ).unwrap();
    Footprint {
        memories: row.get(0),
        evidence: row.get(1),
        primary_links: row.get(2),
        live_identities: row.get(3),
        anchors: row.get(4),
        points: row.get(5),
        observations: row.get(6),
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
    remember_request(
        h,
        request(h, "remember.put", "USER_MESSAGE", json!({"text": SOURCE})),
    )
    .accepted
    .evidence_id
}

fn remember_request(h: &Handle, request: AtomicRememberRequest) -> AtomicRememberResult {
    h.rt.block_on(operation_receipt::remember_atomically(
        &h.runtime,
        commercial_write_quota(),
        &h.auth,
        request,
    ))
    .unwrap()
}

struct ExpectedObservation {
    evidence: Uuid,
    revision: Vec<u8>,
    raw: &'static str,
    claim: &'static str,
    put: AtomicRememberRequest,
}

fn assert_observation_closure(h: &mut Handle, expected: &[ExpectedObservation]) {
    let rows = h.admin.query(
        "SELECT o.evidence_id, o.source_revision, e.payload_sha256, r.evidence_payload_sha256,
                l.recorded_version, o.raw_payload, o.payload_sha256, o.content,
                m.content->>'key_claim', o.processor = r.processor_kind AND o.model = r.model_id
                    AND r.processor_version <> '' AND r.prompt_version <> '' AND r.model_revision <> ''
                    AND r.completed_at IS NOT NULL AND r.output_count = 1 AS complete_run,
                r.output_digest, a.live_derivation_identity,
                (SELECT count(*) FROM private.memory_evidence WHERE memory_id = m.memory_id)
         FROM private.observations o
         JOIN private.evidence_objects e USING (tenant_id, evidence_id)
         JOIN private.processing_runs r USING (tenant_id, evidence_id, processing_run_id)
         JOIN private.memory_records m USING (tenant_id, memory_id)
         JOIN private.memory_evidence l USING (evidence_id, memory_id)
         JOIN private.memory_version_anchors a USING (tenant_id, memory_id)
         WHERE o.tenant_id=$1 AND l.role='PRIMARY' AND l.grounding_mode='IMMUTABLE'",
        &[&h.tenant_id],
    ).unwrap();
    let mut actual_sources: Vec<Uuid> = rows.iter().map(|row| row.get(0)).collect();
    let mut expected_sources: Vec<Uuid> = expected.iter().map(|entry| entry.evidence).collect();
    actual_sources.sort_unstable();
    expected_sources.sort_unstable();
    assert_eq!(actual_sources, expected_sources, "D08 exact source closure");
    for source in expected {
        let ExpectedObservation {
            evidence,
            revision,
            raw,
            claim,
            ..
        } = source;
        let row = rows
            .iter()
            .find(|r| r.get::<_, Uuid>(0) == *evidence)
            .unwrap();
        assert_eq!(
            row.get::<_, Vec<u8>>(1),
            *revision,
            "D08 observation source revision for {evidence}"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(2),
            *revision,
            "D08 Evidence payload SHA"
        );
        assert_eq!(
            row.get::<_, Vec<Vec<u8>>>(3),
            std::slice::from_ref(revision),
            "D08 processing run basis"
        );
        assert_eq!(
            row.get::<_, String>(4),
            hex::encode(revision),
            "D08 Memory recorded version"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(5),
            raw.as_bytes(),
            "D08 observation original bytes for {evidence}"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(6),
            Sha256::digest(raw.as_bytes()).to_vec(),
            "D08 observation payload SHA"
        );
        assert_eq!(
            row.get::<_, serde_json::Value>(7),
            serde_json::from_str::<serde_json::Value>(raw).unwrap()
        );
        assert_eq!(row.get::<_, String>(8), *claim);
        assert!(
            row.get::<_, bool>(9),
            "D08 processor, model and prompt versions"
        );
        assert_eq!(
            row.get::<_, Vec<u8>>(10),
            Sha256::digest(format!("{{\"memories\":[{raw}]}}")).to_vec()
        );
        assert_eq!(row.get::<_, Vec<u8>>(11).len(), 32);
        assert_eq!(row.get::<_, i64>(12), 1, "D08 exactly one primary source");
    }
}

fn gateway_observation_bytes(
    txn: &mut postgres::Transaction<'_>,
    tenant: Uuid,
    actor: Uuid,
) -> Vec<Vec<u8>> {
    // dep: PostgreSQL(role_gateway) — scope the disposable fixture to the gateway reader.
    txn.batch_execute("SET LOCAL ROLE role_gateway").unwrap();
    txn.query_one(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
        &[&tenant.to_string(), &actor.to_string()],
    )
    .unwrap();
    txn.query(
        "SELECT raw_payload FROM private.observations WHERE tenant_id = $1 ORDER BY raw_payload",
        &[&tenant],
    )
    .unwrap()
    .iter()
    .map(|row| row.get(0))
    .collect()
}

fn assert_observation_access(h: &mut Handle, peer: Uuid, expected_bytes: &[Vec<u8>]) {
    let mut txn = h.admin.transaction().unwrap();
    assert_eq!(
        gateway_observation_bytes(&mut txn, h.tenant_id, h.user_id),
        expected_bytes,
        "D08 source owner reads the original bytes"
    );
    assert!(
        gateway_observation_bytes(&mut txn, h.tenant_id, peer).is_empty(),
        "D08 another user cannot read the observation bytes"
    );
    txn.rollback().unwrap();
}

const D08_ORIGINAL_INPUTS: [(&str, &str, &str); 2] = [
    (
        r#"{"text":"D08 independent source A"}"#,
        r#"{ "confidence":0.90, "content":"  Cafe\u0301 closes at six.  ", "memory_type":"Fact", "class":"PrivateKnowledge" }"#,
        FIRST,
    ),
    (
        r#"{"text":"D08 independent source B"}"#,
        r#"{"class":"PrivateKnowledge", "memory_type":"Fact", "content":"Runners use ARM64.", "confidence": 9e-1}"#,
        "Runners use ARM64.",
    ),
];

const D08_ALTERNATE_INPUTS: [(&str, &str, &str); 2] = [
    (
        r#"{"text":"Evening handover moved to desk 7."}"#,
        r#"{ "content":"The night team uses desk 7.", "confidence":9.0e-1, "class":"PrivateKnowledge", "memory_type":"Fact" }"#,
        "The night team uses desk 7.",
    ),
    (
        r#"{"text":"The Montréal office labels every sample batch."}"#,
        r#"{"memory_type":"Fact", "confidence":0.900, "content":"Sample batches carry an ID.", "class":"PrivateKnowledge"}"#,
        "Sample batches carry an ID.",
    ),
];

fn check_d08_observations(name: &str, inputs: [(&'static str, &'static str, &'static str); 2], attribution: impl MemoryAttribution + Copy) {
    run_db_fixture::<DisposableFixture, _>(name, |mut h| {
        let (_fence, pool, _purge) = seed_lane(&mut h);
        let peer = h.seed_peer_user();
        let mut expected = Vec::new();
        let mut dispatch_counts = Vec::new();
        for (source, raw, claim) in inputs {
            let payload = serde_json::from_str(source).expect("D08 fixture source JSON");
            let revision = Sha256::digest(source.as_bytes()).to_vec();
            let mut put = request(&h, "remember.put", "USER_MESSAGE", payload);
            put.command.visibility_class = "USER_PRIVATE".into();
            put.command.visibility_user_id = Some(h.user_id);
            put.command.visibility_workspace_id = None;
            let evidence = remember_request(&h, put.clone()).accepted.evidence_id;
            let reply = format!("{{\"memories\":[{raw}]}}");
            let (report, calls) = dispatch_replies(&h, &pool, attribution, vec![&reply]);
            dispatch_counts.push((report.completed, report.memories, calls));
            expected.push(ExpectedObservation {
                evidence,
                revision,
                raw,
                claim,
                put,
            });
        }

        assert_observation_closure(&mut h, &expected);
        assert_eq!(dispatch_counts, [(1, 1, 1), (1, 1, 1)]);

        let before_replay = footprint(&mut h);
        assert_eq!(
            (
                before_replay.evidence,
                before_replay.memories,
                before_replay.observations
            ),
            (2, 2, 2)
        );
        for source in expected {
            let replay = remember_request(&h, source.put);
            assert!(replay.replayed);
            assert_eq!(replay.accepted.evidence_id, source.evidence);
        }
        let (replay, calls) = dispatch_replies(&h, &pool, AttributionLadder, vec![]);
        assert_eq!((replay.claimed, calls), (0, 0));
        assert_eq!(
            footprint(&mut h),
            before_replay,
            "D08 idempotent replay adds no rows"
        );

        let mut expected_bytes = inputs.map(|(_, raw, _)| raw.as_bytes().to_vec());
        expected_bytes.sort_unstable();
        assert_observation_access(&mut h, peer, &expected_bytes);
    });
}

#[test]
fn d08_distill_observations_pin_each_source_and_exact_candidate_bytes() {
    check_d08_observations("d08_observation_payloads", D08_ORIGINAL_INPUTS, AttributionLadder);
}

#[test]
fn d08_distill_observations_pin_alternate_sources_and_exact_candidate_bytes() {
    check_d08_observations("d08_observation_alternate_payloads", D08_ALTERNATE_INPUTS, AttributionLadder);
}

#[test]
fn d08_rejected_observation_retains_bytes_under_source_visibility() {
    run_db_fixture::<DisposableFixture, _>("d08_rejected_observation", |mut h| {
        let (_fence, pool, _purge) = seed_lane(&mut h);
        let peer = h.seed_peer_user();
        let payload = json!({"text": "D08 independent refused source"});
        let mut put = request(&h, "remember.put", "USER_MESSAGE", payload);
        put.command.visibility_class = "USER_PRIVATE".into();
        put.command.visibility_user_id = Some(h.user_id);
        put.command.visibility_workspace_id = None;
        let evidence = remember_request(&h, put).accepted.evidence_id;
        let raw = r#"{ "memory_type": "Fact", "class": "UserCorrection", "content": "Too much authority", "confidence": 0.90 }"#;
        let reply = format!("{{\"memories\":[{raw}]}}");
        let (report, calls) = dispatch_replies(&h, &pool, AttributionLadder, vec![&reply]);
        assert_eq!(
            (report.completed, report.memories, report.rejected, calls),
            (1, 0, 1, 1),
            "{report:?}"
        );
        let row = h.admin.query_one(
            "SELECT o.raw_payload, o.payload_sha256, o.memory_id FROM private.observations o
             JOIN private.distill_candidates c ON c.tenant_id = o.tenant_id
                AND c.source_evidence_id = o.evidence_id AND c.candidate_id = o.rejected_candidate_id
             WHERE o.tenant_id = $1 AND o.evidence_id = $2 AND c.rejection_reason = 'origin_authority_ceiling'",
            &[&h.tenant_id, &evidence],
        ).expect("D08 observation retained with its rejected candidate");
        assert_eq!(row.get::<_, Vec<u8>>(0), raw.as_bytes());
        assert_eq!(row.get::<_, Vec<u8>>(1), Sha256::digest(raw).to_vec());
        assert_eq!(row.get::<_, Option<Uuid>>(2), None);
        assert_observation_access(&mut h, peer, &[raw.as_bytes().to_vec()]);
        let mut txn = h.admin.transaction().unwrap();
        txn.query_one(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&h.tenant_id.to_string()],
        )
        .unwrap();
        // dep: PostgreSQL(role_maintenance) — §37 tombstone transition in the disposable fixture.
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .unwrap();
        assert_eq!(
            txn.execute(
                "UPDATE projection.stream_log AS stream SET state = 'TOMBSTONED'
             FROM ops.outbox AS outbox WHERE outbox.tenant_id = $1 AND outbox.evidence_id = $2
               AND stream.tenant_id = outbox.tenant_id AND stream.commit_seq = outbox.commit_seq",
                &[&h.tenant_id, &evidence],
            )
            .unwrap(),
            1
        );
        assert!(
            gateway_observation_bytes(&mut txn, h.tenant_id, h.user_id).is_empty(),
            "D08 source tombstone hides rejected observation bytes from its owner"
        );
        txn.rollback().unwrap();
    });
}

#[test]
fn d09_semantic_multi_fact_commits_both_outputs() {
    run_db_fixture::<DisposableFixture, _>("d09_semantic_multi_fact", |mut h| {
        let (_fence, pool, _purge) = seed_lane(&mut h);
        let evidence = remember(&h);
        let (report, calls) = dispatch(&h, &pool, AttributionLadder, &FACTS);
        assert_semantic_outputs(&mut h, evidence);
        assert_eq!((report.completed, calls), (1, 1), "{report:?}");
    });
}

#[test]
fn d09_semantic_second_write_rolls_back_then_retries_as_one_commit() {
    run_db_fixture::<DisposableFixture, _>("d09_semantic_atomicity", |mut h| {
        let (_fence, pool, _purge) = seed_lane(&mut h);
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
                points: 0,
                observations: 0,
            }
        );
        let original_ticket = ticket(&mut h, evidence);
        assert_eq!(
            (&*original_ticket.2, &*original_ticket.3),
            ("ISSUED", "PENDING")
        );

        let written = Mutex::new(Vec::new());
        let (fault, calls) = dispatch(&h, &pool, FailSecond(&written), &FACTS);
        assert_eq!(
            footprint(&mut h).observations,
            0,
            "D08 failed write leaves no observations"
        );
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
                AND status='PENDING' AND attempt=1 AND last_error_class='WORKER_DB_ERROR'",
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
                points: 0,
                observations: 2,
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
fn d09_verbatim_note_preserves_bytes_and_refuses_a_stray_distill_job() {
    run_db_fixture::<DisposableFixture, _>("d09_verbatim_exception", |mut h| {
        let (_fence, pool, _purge) = seed_lane(&mut h);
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
                points: 0,
                observations: 0,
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


#[derive(Clone, Copy)]
struct SelectP2Mutation(&'static str);

#[async_trait::async_trait]
impl MemoryAttribution for SelectP2Mutation {
    async fn link_memory_projects(
        &self,
        txn: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant: Uuid,
        memory: Uuid,
        evidence: Uuid,
    ) -> Result<(), sqlx::Error> {
        AttributionLadder.link_memory_projects(txn, tenant, memory, evidence).await?;
        sqlx::query("SELECT set_config('humaux.p2_mutation', $1, true)")
            .bind(self.0)
            .execute(&mut **txn)
            .await?;
        Ok(())
    }
}

#[test]
fn p2_d08_revision_original() {
    check_d08_observations("p2_d08_revision_original", D08_ORIGINAL_INPUTS, SelectP2Mutation("revision"));
}

#[test]
fn p2_d08_revision_alternate() {
    check_d08_observations("p2_d08_revision_alternate", D08_ALTERNATE_INPUTS, SelectP2Mutation("revision"));
}

#[test]
fn p2_d08_raw_original() {
    check_d08_observations("p2_d08_raw_original", D08_ORIGINAL_INPUTS, SelectP2Mutation("raw"));
}

#[test]
fn p2_d08_raw_alternate() {
    check_d08_observations("p2_d08_raw_alternate", D08_ALTERNATE_INPUTS, SelectP2Mutation("raw"));
}

#[test]
fn p2_d08_closure_original() {
    check_d08_observations("p2_d08_closure_original", D08_ORIGINAL_INPUTS, SelectP2Mutation("closure"));
}

#[test]
fn p2_d08_closure_alternate() {
    check_d08_observations("p2_d08_closure_alternate", D08_ALTERNATE_INPUTS, SelectP2Mutation("closure"));
}
