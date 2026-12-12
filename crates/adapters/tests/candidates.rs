//! `adapters::tests::candidates` — G-M15-1/G-M15-2 selection, manifest CAS and isolation through role_gateway.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-testkit, postgres, serde_json, sha2, sqlx, uuid]; services=[PostgreSQL(owner) r=[control.audit_events, control.quota_windows, control.usage_reservations, ops.outbox, private.memory_evidence, projection.stream_log] w=[private.events], PostgreSQL(role_gateway) r=[control.audit_events, private.events, private.memory_evidence, private.curation_candidates, private.curation_candidate_targets, private.memory_records, ops.memory_lifecycle_events, control.confirm_tokens] w=[private.memory_records] x=[ops.append_memory_lifecycle, private.curation_transition_allowed]]; env=[]; modules=[adapters::candidate_repo, adapters::confirm_token_repo, adapters::postgres, adapters::tests::support::operation_receipt_fixture, application::curation, application::lifecycle_execution, application::recall_read, domain::audit, domain::authority, domain::confirm, domain::error, domain::identity, domain::ids, domain::knowledge, humaux-testkit, projection::serving]
//! Called-by: [cargo-test]
//! Invariants: [exact counts and sets; owner only seeds fixture data; operations and observations use gateway login]
//! Spec: Baseline §6.1.4; §11.6; §78.2; §79.2; ADR-0113

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

use humaux_adapters::{
    candidate_repo::{self, CandidateFailure, Proposal, TargetRevision},
    confirm_token_repo,
    postgres::commercial_write_quota,
};
use humaux_application::{
    curation::FrozenSelection,
    lifecycle_execution::{
        LifecycleAudit, LifecycleConfirmation, LifecycleStream, SupersedeOutcome, SupersedeRequest,
        curation_supersede_sha256,
    },
    recall_read::{MaterializedItem, MemoryEnumerationParams, materialize_memory_enumeration},
};
use humaux_domain::{
    audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction},
    authority::{AuthorityStatus, MemoryId},
    confirm::{DestructiveOp, RISK_TAG_CONFIRMATION_MINTED},
    error::ErrorCode,
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{Scope, TenantId, UserId, WorkspaceId},
    knowledge::{CANDIDATE_TRANSITIONS, CandidateKind, CandidateState},
};
use humaux_projection::serving::StreamFamily;
use humaux_testkit::run_db_fixture;
use postgres::Transaction;
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;
use operation_receipt_fixture::{
    DOMAIN, Fixture, Handle, PROJECTION_KIND, PROJECTION_VERSION, Residue,
    SyntheticCredentialScopes, plain_memory, residue,
};

fn auth(handle: &mut Handle) -> AuthorizationScope {
    let key = handle
        .seed_synthetic_service_credential(
            SyntheticCredentialScopes::RememberWrite,
            &Uuid::new_v4().to_string(),
            "candidate-fixture",
            &[7; 32],
        )
        .api_key_id;
    AuthorizationScope::new(
        TenantId(handle.tenant_id),
        PrincipalId(key),
        Some(UserId(handle.user_id)),
        BoundedSet::new([WorkspaceId(handle.workspace_id)]).expect("one workspace"),
    )
}

fn proposal(targets: Vec<Uuid>) -> Proposal {
    Proposal {
        proposed_by: "rule:fixture@1".into(),
        kind: CandidateKind::DuplicateGroup,
        payload_hash: [3; 32],
        score: 1.0,
        targets,
    }
}

const MANIFEST: &[u8] = br#"{"rule":"synthetic-D12","version":1}"#;
const MANIFEST_SHA: [u8; 32] = [
    0x84, 0xf0, 0xbe, 0x05, 0x17, 0x9c, 0x66, 0xdc, 0xf0, 0x1d, 0x53, 0xc3, 0x8c, 0x86, 0x0f, 0xf1,
    0x40, 0x8e, 0x0a, 0xa6, 0x0c, 0x27, 0x3b, 0xdc, 0x7c, 0x66, 0x79, 0x37, 0x89, 0xd6, 0x76, 0xa7,
];

fn seed_frozen_candidate(
    h: &mut Handle,
    admitted: &AuthorizationScope,
    manifest: &[u8],
) -> (Uuid, TargetRevision) {
    let target = h.seed_workspace_visible_context_record().memory_id;
    let id = propose_frozen(h, admitted, vec![target], Sha256::digest(manifest).into());
    (
        id,
        TargetRevision {
            memory_id: target,
            status: AuthorityStatus::Active,
            lifecycle_head: None,
        },
    )
}

fn propose_frozen(
    h: &Handle,
    admitted: &AuthorizationScope,
    targets: Vec<Uuid>,
    payload_hash: [u8; 32],
) -> Uuid {
    h.rt.block_on(candidate_repo::propose(
        &h.runtime,
        admitted,
        &Proposal {
            payload_hash,
            ..proposal(targets)
        },
    ))
    .expect("propose frozen fixture")
}

#[test]
fn d12_rejects_changed_target_id() {
    run_db_fixture::<Fixture, _>("d12_target", |mut h| {
        let admitted = auth(&mut h);
        let (id, target) = seed_frozen_candidate(&mut h, &admitted, MANIFEST);
        let alternate = h.seed_workspace_visible_context_record();
        let changed = TargetRevision {
            memory_id: alternate.memory_id,
            ..target
        };
        let frozen = FrozenSelection::new(&admitted, id, vec![changed], MANIFEST_SHA);
        assert_eq!(
            h.rt.block_on(candidate_repo::select_frozen(
                &h.runtime, &admitted, &frozen
            )),
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_stale_target",
            }),
            "D12 frozen target ID mismatch"
        );
    });
}

#[test]
fn d12_rejects_changed_target_revision() {
    run_db_fixture::<Fixture, _>("d12_revision", |mut h| {
        let admitted = auth(&mut h);
        let (id, target) = seed_frozen_candidate(&mut h, &admitted, MANIFEST);
        let changed = TargetRevision {
            lifecycle_head: Some(Uuid::new_v4()),
            ..target
        };
        let frozen = FrozenSelection::new(&admitted, id, vec![changed], MANIFEST_SHA);
        assert_eq!(
            h.rt.block_on(candidate_repo::select_frozen(
                &h.runtime, &admitted, &frozen
            )),
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_stale_target",
            }),
            "D12 frozen lifecycle head mismatch"
        );
    });
}

#[test]
fn d12_rejects_changed_manifest_sha() {
    run_db_fixture::<Fixture, _>("d12_manifest", |mut h| {
        let admitted = auth(&mut h);
        let changed_manifest = br#"{"rule":"synthetic-D12","version":2}"#;
        let (id, target) = seed_frozen_candidate(&mut h, &admitted, changed_manifest);
        let frozen = FrozenSelection::new(&admitted, id, vec![target], MANIFEST_SHA);
        assert_eq!(
            h.rt.block_on(candidate_repo::select_frozen(
                &h.runtime, &admitted, &frozen
            )),
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_stale_payload",
            }),
            "D12 frozen manifest SHA mismatch"
        );
    });
}

#[test]
fn d12_rejects_changed_execution_principal() {
    run_db_fixture::<Fixture, _>("d12_principal", |mut h| {
        let admitted = auth(&mut h);
        let (id, target) = seed_frozen_candidate(&mut h, &admitted, MANIFEST);
        let other = auth(&mut h);
        let visible =
            h.rt.block_on(candidate_repo::list(&h.runtime, &other))
                .expect("alternate credential is authorized in the same workspace");
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].candidate_id, id);
        let frozen = FrozenSelection::new(&admitted, id, vec![target], MANIFEST_SHA);
        assert_eq!(
            h.rt.block_on(candidate_repo::select_frozen(&h.runtime, &other, &frozen)),
            Err(CandidateFailure {
                code: ErrorCode::Forbidden,
                reason: "candidate_execution_scope_mismatch",
            }),
            "D12 alternate execution principal"
        );
    });
}

#[test]
fn d12_frozen_selection_leaves_formal_read_and_state_unchanged() {
    run_db_fixture::<Fixture, _>("d12_candidate_only", |mut h| {
        h.assert_gateway_login();
        let admitted = auth(&mut h);
        let target = TargetRevision {
            memory_id: h.seed_workspace_visible_context_record().memory_id,
            status: AuthorityStatus::Active,
            lifecycle_head: None,
        };
        let control = plain_memory(&mut h);
        let before_propose = formal_memories(&h, &admitted, "D12 before propose");
        assert_formal_ids(&before_propose, [target.memory_id, control]);
        let mut client = h.gateway_client().expect("read through role_gateway");
        assert_candidate_counts(&mut session(&mut client, &admitted, h.workspace_id), [0, 0]);

        let id = propose_frozen(&h, &admitted, vec![target.memory_id], MANIFEST_SHA);
        let before = snapshot(&h, &admitted, id);
        let frozen = FrozenSelection::new(&admitted, id, vec![target], MANIFEST_SHA);
        let row =
            h.rt.block_on(candidate_repo::select_frozen(
                &h.runtime, &admitted, &frozen,
            ))
            .expect("the admitted execution scope gets exactly the frozen proposal");
        assert_eq!(row.candidate_id, id);
        assert_eq!(row.state, CandidateState::Proposed);
        assert_eq!(row.targets, vec![target]);
        assert_eq!(row.payload_hash, MANIFEST_SHA);
        assert_eq!(snapshot(&h, &admitted, id), before);
        assert_eq!(
            formal_memories(&h, &admitted, "D12 after freeze"),
            before_propose
        );
    });
}

fn formal_memories(
    h: &Handle,
    admitted: &AuthorizationScope,
    stage: &str,
) -> Vec<MaterializedItem> {
    let scope = Scope {
        tenant_id: admitted.tenant_id(),
        user_id: admitted.user_id(),
        workspace_id: Some(WorkspaceId(h.workspace_id)),
        repository_id: None,
        task_id: None,
        run_id: None,
        agent_id: None,
    };
    let family = StreamFamily::new(
        scope.tenant_id,
        "workspace",
        h.workspace_id,
        DOMAIN,
        PROJECTION_KIND,
    );
    let page =
        h.rt.block_on(materialize_memory_enumeration(
            &h.runtime,
            admitted,
            &scope,
            &family,
            &family.with_version(PROJECTION_VERSION),
            MemoryEnumerationParams {
                cursor: None,
                page_size: 10,
                ttl: Duration::from_secs(60),
                manifest_cap: 10,
                mac_key: Uuid::new_v4().as_bytes(),
                subject_id: None,
            },
        ))
        .unwrap_or_else(|error| panic!("{stage}: formal memory.enumerate: {error:?}"));
    assert_eq!(page.next_cursor, None, "{stage}: fixture fits one page");
    let total = page
        .census
        .as_ref()
        .and_then(|c| c.census.enumeration())
        .map(|c| c.total());
    let items = page.memory.bodies.items;
    assert_eq!(
        total,
        Some(items.len() as u64),
        "{stage}: exact authorized census"
    );
    items
}

fn assert_formal_ids<const N: usize>(items: &[MaterializedItem], mut expected: [Uuid; N]) {
    let mut actual: Vec<_> = items
        .iter()
        .map(|item| match item {
            MaterializedItem::Memory { memory_id, .. } => *memory_id,
            other => panic!("unexpected formal item: {other:?}"),
        })
        .collect();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected, "complete authorized Memory IDs");
}

fn session<'a>(
    client: &'a mut postgres::Client,
    auth: &AuthorizationScope,
    workspace: Uuid,
) -> Transaction<'a> {
    let mut txn = client.transaction().expect("gateway transaction");
    txn.query_one("SELECT set_config('humaux.tenant_id',$1,true),set_config('humaux.user_id',$2,true),set_config('humaux.candidate_workspace_id',$3,true)",
        &[&auth.tenant_id().0.to_string(), &auth.user_id().expect("user").0.to_string(), &workspace.to_string()]).expect("session scope");
    txn
}

fn snapshot(handle: &Handle, auth: &AuthorizationScope, id: Uuid) -> Vec<String> {
    let mut client = handle.gateway_client().expect("actual gateway login");
    let mut txn = session(&mut client, auth, handle.workspace_id);
    let memory: String = txn
        .query_one(
            "SELECT json_agg(m ORDER BY m.memory_id)::text FROM private.memory_records m JOIN private.curation_candidate_targets t ON t.memory_id=m.memory_id WHERE t.candidate_id=$1",
            &[&id],
        )
        .expect("memory row")
        .get(0);
    let candidate: String = txn
        .query_one(
            "SELECT row_to_json(c)::text FROM private.curation_candidates c WHERE candidate_id=$1",
            &[&id],
        )
        .expect("candidate row")
        .get(0);
    let targets: String = txn.query_one("SELECT json_agg(t ORDER BY memory_id)::text FROM private.curation_candidate_targets t WHERE candidate_id=$1", &[&id]).expect("target rows").get(0);
    let events: i64 = txn
        .query_one("SELECT count(*) FROM ops.memory_lifecycle_events", &[])
        .expect("event count")
        .get(0);
    let tokens: i64 = txn
        .query_one("SELECT count(*) FROM control.confirm_tokens", &[])
        .expect("token count")
        .get(0);
    vec![
        memory,
        candidate,
        targets,
        events.to_string(),
        tokens.to_string(),
    ]
}

fn assert_candidate_counts(txn: &mut Transaction<'_>, expected: [i64; 2]) {
    for (table, want) in [
        ("curation_candidates", expected[0]),
        ("curation_candidate_targets", expected[1]),
    ] {
        let count: i64 = txn
            .query_one(&format!("SELECT count(*) FROM private.{table}"), &[])
            .expect("scoped candidate table count")
            .get(0);
        assert_eq!(count, want, "RLS table {table}");
    }
}

fn archive_target(handle: &Handle, auth: &AuthorizationScope, target: Uuid) {
    let mut client = handle
        .gateway_client()
        .expect("actual gateway archive fixture");
    let mut txn = session(&mut client, auth, handle.workspace_id);
    let event: Uuid = txn.query_one(
        "SELECT ops.append_memory_lifecycle($1,'MEMORY',$2,'ARCHIVE','USER_ARCHIVE',$3,NULL,NULL,NULL,NULL,$4,'candidate-revision-fixture',NULL,NULL)",
        &[&auth.tenant_id().0,&target,&auth.principal().0,&Uuid::new_v4().to_string()],
    ).expect("real lifecycle append door").get(0);
    let affected=txn.execute(
        "UPDATE private.memory_records SET archived_at=clock_timestamp(),lifecycle_head_event_id=$2 WHERE memory_id=$1",
        &[&target,&event],
    ).expect("archive fixture and stamp its head atomically");
    assert_eq!(affected, 1);
    txn.commit().expect("commit changed target revision");
}

const SUPERSEDE: DestructiveOp = DestructiveOp::MemorySupersede;

struct FrozenPair {
    scope: AuthorizationScope,
    id: Uuid,
    target: MemoryId,
    successor: MemoryId,
    manifest: [u8; 32],
}

impl FrozenPair {
    fn seed(h: &mut Handle) -> Self {
        let (scope, target, successor) = Self::seed_operands(h);
        Self::propose(h, scope, target, successor)
    }

    fn seed_operands(h: &mut Handle) -> (AuthorizationScope, MemoryId, MemoryId) {
        h.assert_gateway_login();
        h.seed_current_entitlement_and_window(20);
        let scope = auth(h);
        let target = MemoryId(plain_memory(h));
        let successor = MemoryId(plain_memory(h));
        (scope, target, successor)
    }

    fn propose(
        h: &Handle,
        scope: AuthorizationScope,
        target: MemoryId,
        successor: MemoryId,
    ) -> Self {
        let manifest = Sha256::digest(
            [
                target.0.as_bytes().as_slice(),
                successor.0.as_bytes().as_slice(),
            ]
            .concat(),
        )
        .into();
        let id = propose_frozen(h, &scope, vec![target.0, successor.0], manifest);
        Self {
            scope,
            id,
            target,
            successor,
            manifest,
        }
    }

    fn approval(
        &self,
        h: &Handle,
        [target, successor]: [MemoryId; 2],
        digest: Option<[u8; 32]>,
    ) -> (LifecycleConfirmation, Uuid) {
        let nonce_sha256 = Sha256::digest(Uuid::new_v4().as_bytes()).into();
        let mint = AuditEvent {
            event_id: AuditEventId::new(),
            ts: SystemTime::now(),
            tenant_id: self.scope.tenant_id(),
            actor_type: "SERVICE_CREDENTIAL".into(),
            actor_id: self.scope.principal().0.to_string(),
            action: McpAuditAction::McpRequestFinished.as_str().into(),
            resource_type: "MCP_OPERATION".into(),
            resource_id: SUPERSEDE.operation_key().into(),
            result: "OK".into(),
            request_id: Uuid::new_v4().to_string(),
            trace_id: String::new(),
            client_ip: "127.0.0.1".into(),
            user_agent_hash: String::new(),
            risk_tags: vec![RISK_TAG_CONFIRMATION_MINTED.into()],
            before_fingerprint: None,
            after_fingerprint: None,
            metadata: AuditMetadata::new(),
        };
        h.rt.block_on(confirm_token_repo::mint_with_audit(
            &h.runtime,
            &self.scope,
            SUPERSEDE,
            target.0,
            Some(successor.0),
            Duration::from_secs(600),
            nonce_sha256,
            digest,
            &mint,
        ))
        .expect("mock user approval through the real confirmation store");
        (
            LifecycleConfirmation {
                op: SUPERSEDE,
                target_id: target.0,
                successor_id: Some(successor.0),
                nonce_sha256,
                request_sha256: digest,
            },
            mint.event_id.0,
        )
    }

    fn approve_pair(&self, h: &Handle) -> (LifecycleConfirmation, Uuid) {
        self.approval(
            h,
            [self.target, self.successor],
            Some(curation_supersede_sha256(
                &self.scope,
                self.id,
                self.target,
                self.successor,
                &self.manifest,
            )),
        )
    }

    fn command(&self, h: &Handle, claim: LifecycleConfirmation) -> SupersedeRequest {
        let request_id = Uuid::new_v4();
        SupersedeRequest {
            request_id,
            request_fingerprint: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            reservation_ttl: Duration::from_secs(30),
            target: MemoryId(claim.target_id),
            successor: MemoryId(claim.successor_id.expect("supersede successor")),
            stream: LifecycleStream {
                tenant_id: h.tenant_id,
                scope_kind: "workspace".into(),
                scope_id: h.workspace_id,
                domain: DOMAIN.into(),
                projection_kind: PROJECTION_KIND.into(),
                projection_version: PROJECTION_VERSION.into(),
            },
            claim,
            finished_audit: LifecycleAudit {
                event_id: AuditEventId::new().0,
                ts: SystemTime::now(),
                tenant_id: h.tenant_id,
                actor_type: "SERVICE_CREDENTIAL".into(),
                actor_id: self.scope.principal().0.to_string(),
                action: McpAuditAction::McpRequestFinished.as_str().into(),
                resource_type: "MCP_OPERATION".into(),
                resource_id: SUPERSEDE.operation_key().into(),
                result: "OK".into(),
                request_id: request_id.to_string(),
                trace_id: String::new(),
                client_ip: "127.0.0.1".into(),
                user_agent_hash: String::new(),
                risk_tags: Vec::new(),
                before_fingerprint: None,
                after_fingerprint: None,
                metadata: Vec::new(),
            },
            undo_window: Duration::from_secs(600),
        }
    }

    fn execute(
        &self,
        h: &Handle,
        command: SupersedeRequest,
    ) -> Result<SupersedeOutcome, CandidateFailure> {
        h.rt.block_on(candidate_repo::supersede_frozen(
            &h.runtime,
            commercial_write_quota(),
            &self.scope,
            &self.frozen(),
            command,
        ))
    }

    fn frozen(&self) -> FrozenSelection<'_> {
        let targets = [self.target, self.successor].map(|operand| TargetRevision {
            memory_id: operand.0,
            status: AuthorityStatus::Active,
            lifecycle_head: None,
        });
        FrozenSelection::new(&self.scope, self.id, targets.into(), self.manifest)
    }

    fn state(&self, h: &Handle) -> (String, String) {
        let mut client = h.gateway_client().expect("read through role_gateway");
        let mut txn = session(&mut client, &self.scope, h.workspace_id);
        let row = txn.query_one(
            "SELECT m.status,c.state FROM private.memory_records m, private.curation_candidates c
             WHERE m.memory_id=$1 AND c.candidate_id=$2", &[&self.target.0, &self.id],
        ).expect("read the exact target and candidate");
        (row.get(0), row.get(1))
    }

    fn durable_rows(&self, h: &mut Handle) -> (Vec<String>, Residue, Vec<i64>) {
        let formal = snapshot(h, &self.scope, self.id);
        let residue = residue(h);
        let counters = h.admin.query_one(
            "SELECT ARRAY[
               (SELECT count(*) FROM control.audit_events WHERE tenant_id=$1),
               (SELECT count(*) FROM control.usage_reservations WHERE tenant_id=$1),
               (SELECT coalesce(sum(reserved),0)::bigint FROM control.quota_windows WHERE tenant_id=$1),
               (SELECT coalesce(sum(consumed),0)::bigint FROM control.quota_windows WHERE tenant_id=$1),
               (SELECT count(*) FROM ops.outbox WHERE tenant_id=$1),
               (SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1)
             ]", &[&h.tenant_id],
        ).expect("inspect isolated transactional residue").get(0);
        (formal, residue, counters)
    }
}

#[test]
fn d13_m07_reads_same_audit_state_and_original() {
    run_db_fixture::<Fixture, _>("d13_commit", |mut h| {
        let (scope, target, successor) = FrozenPair::seed_operands(&mut h);
        let control = plain_memory(&mut h);
        let original = "synthetic original\nwith an exact second line";
        let evidence: Uuid = h
            .admin
            .query_one(
                "INSERT INTO private.events (event_id,event_kind,payload)
             SELECT evidence_id,'USER_MESSAGE',jsonb_build_object('content',$2::text)
             FROM private.memory_evidence WHERE memory_id=$1 AND role='PRIMARY' RETURNING event_id",
                &[&target.0, &original],
            )
            .expect("owner seeds the original event body")
            .get(0);
        let before_propose = formal_memories(&h, &scope, "D13 before propose");
        assert_formal_ids(&before_propose, [target.0, successor.0, control]);
        let mut client = h.gateway_client().expect("read through role_gateway");
        assert_candidate_counts(&mut session(&mut client, &scope, h.workspace_id), [0, 0]);

        let pair = FrozenPair::propose(&h, scope, target, successor);
        let selected =
            h.rt.block_on(candidate_repo::select_frozen(
                &h.runtime,
                &pair.scope,
                &pair.frozen(),
            ))
            .expect("select the actual frozen pair");
        assert_eq!(
            (selected.candidate_id, selected.state),
            (pair.id, CandidateState::Proposed)
        );
        assert_eq!(pair.state(&h), ("active".into(), "PROPOSED".into()));
        assert_eq!(
            formal_memories(&h, &pair.scope, "D13 after freeze"),
            before_propose
        );

        let (claim, _) = pair.approve_pair(&h);
        let command = pair.command(&h, claim);
        let audit_id = command.finished_audit.event_id;
        let request_id = command.request_id.to_string();
        let fingerprint = command.request_fingerprint.clone();
        let outcome = pair.execute(&h, command).expect("real M07 supersede");
        assert_eq!(pair.state(&h), ("superseded".into(), "ACCEPTED".into()));

        let mut client = h.gateway_client().expect("new gateway readback");
        let mut txn = session(&mut client, &pair.scope, h.workspace_id);
        let audit = txn.query_opt(
            "SELECT audit_event_id FROM control.audit_events WHERE tenant_id=$1 AND request_id=$2
               AND actor_id=$3 AND action='MCP_REQUEST_FINISHED' AND resource_id=$4 AND result='OK'",
            &[&h.tenant_id, &request_id, &pair.scope.principal().0.to_string(), &SUPERSEDE.operation_key()],
        ).expect("read committed M07 audit").map(|row| row.get::<_, Uuid>(0));
        assert_eq!(
            audit,
            Some(audit_id),
            "D13 formal write requires its finished audit"
        );
        let row = txn.query_one(
            "SELECT l.replacement_memory_id,l.stream_seq,l.commit_seq,e.event_id,e.payload->>'content'
             FROM private.memory_records m
             JOIN ops.memory_lifecycle_events l ON l.event_id=m.lifecycle_head_event_id
             JOIN private.memory_evidence me ON me.memory_id=m.memory_id AND me.role='PRIMARY'
             JOIN private.events e ON e.event_id=me.evidence_id
             WHERE m.memory_id=$1 AND l.request_fingerprint=$2 AND l.actor_principal_id=$3",
            &[&pair.target.0, &fingerprint, &pair.scope.principal().0],
        ).expect("same M07 lifecycle and original source");
        assert_eq!(row.get::<_, Uuid>(0), pair.successor.0);
        assert_eq!(row.get::<_, i64>(1), outcome.stream_seq);
        assert_eq!(row.get::<_, i64>(2), outcome.commit_seq);
        assert_eq!(row.get::<_, Uuid>(3), evidence);
        assert_eq!(row.get::<_, String>(4), original);

        let after_commit = formal_memories(&h, &pair.scope, "D13 after commit");
        assert_formal_ids(&after_commit, [pair.successor.0, control]);
        let mut expected = before_propose;
        expected.retain(|item| !matches!(item, MaterializedItem::Memory { memory_id, .. } if *memory_id == pair.target.0));
        assert_eq!(
            after_commit, expected,
            "D13 only supersession changes the formal set"
        );
    });
}

#[test]
fn d13_unbound_confirmation_cannot_change_formal_state() {
    run_db_fixture::<Fixture, _>("d13_wrong_confirm", |mut h| {
        let pair = FrozenPair::seed(&mut h);
        let (claim, _) = pair.approval(&h, [pair.target, pair.successor], None);
        let before = pair.durable_rows(&mut h);
        let result = pair.execute(&h, pair.command(&h, claim));
        assert_eq!(pair.state(&h).0, "active", "D13 unconfirmed target changed");
        assert_eq!(
            result,
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_confirmation_mismatch"
            })
        );
        assert_eq!(pair.durable_rows(&mut h), before);
    });
}

#[test]
fn d13_request_operands_must_equal_frozen_candidate_targets() {
    run_db_fixture::<Fixture, _>("d13_operand_binding", |mut h| {
        let pair = FrozenPair::seed(&mut h);
        let other_target = MemoryId(plain_memory(&mut h));
        let other_successor = MemoryId(plain_memory(&mut h));
        let memory_ids = [
            pair.target.0,
            pair.successor.0,
            other_target.0,
            other_successor.0,
        ];
        let memory_rows = |h: &Handle| -> Vec<String> {
            let mut client = h.gateway_client().expect("read through role_gateway");
            let mut txn = session(&mut client, &pair.scope, h.workspace_id);
            txn.query_one(
                "SELECT ARRAY(SELECT row_to_json(m)::text FROM private.memory_records m
                 WHERE m.memory_id = ANY($1) ORDER BY m.memory_id)",
                &[&&memory_ids[..]],
            )
            .expect("read all four operand rows")
            .get(0)
        };
        let command = |h: &Handle, target, successor| {
            let digest =
                curation_supersede_sha256(&pair.scope, pair.id, target, successor, &pair.manifest);
            let (claim, _) = pair.approval(h, [target, successor], Some(digest));
            pair.command(h, claim)
        };

        let before_memories = memory_rows(&h);
        assert_eq!(before_memories.len(), 4);
        for (case, target, successor) in [
            ("replaced target", other_target, pair.successor),
            ("replaced successor", pair.target, other_successor),
            ("replaced both operands", other_target, other_successor),
        ] {
            let request = command(&h, target, successor);
            let before = pair.durable_rows(&mut h);
            assert_eq!(
                pair.execute(&h, request),
                Err(CandidateFailure {
                    code: ErrorCode::Conflict,
                    reason: "candidate_operand_mismatch",
                }),
                "{case}"
            );
            assert_eq!(pair.durable_rows(&mut h), before, "{case}");
            assert_eq!(memory_rows(&h), before_memories, "{case}");
        }

        let mut frozen_order = [pair.target, pair.successor];
        frozen_order.sort_unstable_by_key(|operand| operand.0);
        let [successor, target] = frozen_order;
        let request = command(&h, target, successor);
        let before = pair.durable_rows(&mut h);
        pair.execute(&h, request)
            .expect("same operands in reverse frozen order");
        assert_eq!(pair.state(&h).1, "ACCEPTED");
        let after = pair.durable_rows(&mut h);
        assert_eq!(after.1.consumed_tokens, before.1.consumed_tokens + 1);
        assert_eq!(after.1.lifecycle_events, before.1.lifecycle_events + 1);
    });
}

#[test]
fn d13_stale_revision_cannot_change_formal_state() {
    run_db_fixture::<Fixture, _>("d13_stale_target", |mut h| {
        let pair = FrozenPair::seed(&mut h);
        let (claim, _) = pair.approve_pair(&h);
        archive_target(&h, &pair.scope, pair.target.0);
        let before = pair.durable_rows(&mut h);
        let result = pair.execute(&h, pair.command(&h, claim));
        assert_eq!(
            pair.state(&h).0,
            "active",
            "D13 old target revision written"
        );
        assert_eq!(
            result,
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_stale_target"
            })
        );
        assert_eq!(pair.durable_rows(&mut h), before);
    });
}

#[test]
fn d13_audit_failure_rolls_back_then_replay_leaves_no_residue() {
    run_db_fixture::<Fixture, _>("d13_atomic_commit", |mut h| {
        let pair = FrozenPair::seed(&mut h);
        let (claim, mint_audit_id) = pair.approve_pair(&h);
        let (other_claim, _) = pair.approve_pair(&h);
        let mut command = pair.command(&h, claim);
        let nonce = command.claim.nonce_sha256;
        let digest = command.claim.request_sha256;
        let audit_id = command.finished_audit.event_id;
        command.finished_audit.event_id = mint_audit_id;
        let before = pair.durable_rows(&mut h);
        let before_tokens = token_rows(&h, &pair.scope);
        assert_eq!(before_tokens.len(), 2);
        assert_eq!(before_tokens[&nonce].0, None);
        assert_eq!(before_tokens[&other_claim.nonce_sha256].0, None);
        let result = pair.execute(&h, command);
        assert_eq!(
            pair.state(&h),
            ("active".into(), "PROPOSED".into()),
            "D13 audit failure committed part of the write"
        );
        assert_eq!(
            result,
            Err(CandidateFailure {
                code: ErrorCode::Conflict,
                reason: "candidate_lifecycle_refused"
            })
        );
        assert_eq!(pair.durable_rows(&mut h), before);
        assert_eq!(
            token_rows(&h, &pair.scope),
            before_tokens,
            "D13 audit rollback restores the original nonce"
        );

        let same_token = || LifecycleConfirmation {
            op: SUPERSEDE,
            target_id: pair.target.0,
            successor_id: Some(pair.successor.0),
            nonce_sha256: nonce,
            request_sha256: digest,
        };
        let mut retry = pair.command(&h, same_token());
        retry.finished_audit.event_id = audit_id;
        pair.execute(&h, retry)
            .expect("confirmation survives audit rollback");
        let committed = pair.durable_rows(&mut h);
        assert_eq!(committed.1.consumed_tokens, before.1.consumed_tokens + 1);
        assert_eq!(committed.1.lifecycle_events, before.1.lifecycle_events + 1);
        assert_eq!(pair.state(&h), ("superseded".into(), "ACCEPTED".into()));
        let committed_tokens = token_rows(&h, &pair.scope);
        assert!(
            committed_tokens[&nonce].0.is_some(),
            "D13 committed nonce has consumed_at"
        );
        let mut expected_tokens = before_tokens;
        expected_tokens
            .get_mut(&nonce)
            .expect("original nonce")
            .0
            .clone_from(&committed_tokens[&nonce].0);
        assert_eq!(
            committed_tokens, expected_tokens,
            "only the original nonce's consumed_at changes"
        );

        assert_direct_nonce_conflict(&h, &pair.scope, &same_token());
        assert_eq!(token_rows(&h, &pair.scope), committed_tokens);
        assert_eq!(pair.durable_rows(&mut h), committed);
        println!(
            "D13 nonce: two unconsumed before execution and after audit rollback; only original consumed on commit; direct retry Conflict, transaction usable, zero writes"
        );

        let replay = pair.execute(&h, pair.command(&h, same_token()));
        assert_eq!(
            replay,
            Err(CandidateFailure {
                code: ErrorCode::Forbidden,
                reason: "candidate_unavailable"
            })
        );
        assert_eq!(pair.durable_rows(&mut h), committed);
    });
}

fn assert_direct_nonce_conflict(
    h: &Handle,
    scope: &AuthorizationScope,
    claim: &LifecycleConfirmation,
) {
    h.rt.block_on(async {
        let mut connection = PgConnection::connect(&h.gateway_application_dsn("p2_r160_nonce"))
            .await
            .expect("connect actual gateway login");
        // dep: PostgreSQL(role_gateway) — ADR-0018 caller-owned confirmation transaction
        let mut txn = connection
            .begin()
            .await
            .expect("begin direct consume transaction");
        let result = confirm_token_repo::consume_in_txn(
            &mut txn,
            scope,
            &confirm_token_repo::ConfirmationClaim {
                op: claim.op,
                target_id: claim.target_id,
                successor_id: claim.successor_id,
                nonce_sha256: claim.nonce_sha256,
                request_sha256: claim.request_sha256,
            },
        )
        .await;
        // ADR-0018: the owner trigger also maps to Conflict, but its SQL error aborts the transaction.
        let transaction_usable = matches!(
            sqlx::query_scalar::<_, bool>("SELECT true")
                .fetch_one(&mut *txn)
                .await,
            Ok(true)
        );
        assert_eq!(
            (result, transaction_usable),
            (Err(ErrorCode::Conflict), true),
            "D13 token retry must conflict without aborting the gateway transaction"
        );
        txn.commit().await.expect("commit the zero-write retry");
    });
}

fn token_rows(
    h: &Handle,
    scope: &AuthorizationScope,
) -> BTreeMap<[u8; 32], (Option<String>, serde_json::Value)> {
    let mut client = h
        .gateway_client()
        .expect("read token rows through role_gateway");
    let mut txn = session(&mut client, scope, h.workspace_id);
    txn.query(
        "SELECT nonce_sha256, consumed_at::text, to_jsonb(t) - 'consumed_at'
         FROM control.confirm_tokens t WHERE tenant_id=$1",
        &[&h.tenant_id],
    )
    .expect("read the full token rows")
    .into_iter()
    .map(|row| {
        let nonce: Vec<u8> = row.get(0);
        (
            nonce.try_into().expect("32-byte nonce hash"),
            (row.get(1), row.get(2)),
        )
    })
    .collect()
}

fn stale(reason: &'static str) -> Result<CandidateState, CandidateFailure> {
    Err(CandidateFailure {
        code: ErrorCode::Conflict,
        reason,
    })
}

#[test]
fn g_m15_2_decide_accept_never_applies_and_payload_cas() {
    run_db_fixture::<Fixture, _>("g_m15_2_accept", |mut h| {
        h.assert_gateway_login();
        let a = auth(&mut h);
        let target = h.seed_workspace_visible_context_record().memory_id;
        let other = h.seed_workspace_visible_context_record().memory_id;
        let p = proposal(vec![target, other]);
        let id =
            h.rt.block_on(candidate_repo::propose(&h.runtime, &a, &p))
                .expect("propose");
        let before = snapshot(&h, &a, id);
        assert_eq!(
            h.rt.block_on(candidate_repo::decide(
                &h.runtime,
                &a,
                id,
                &[4; 32],
                CandidateState::Accepted
            )),
            stale("candidate_stale_payload")
        );
        assert_eq!(snapshot(&h, &a, id), before, "STALE writes nothing");
        assert_eq!(
            h.rt.block_on(candidate_repo::decide(
                &h.runtime,
                &a,
                id,
                &p.payload_hash,
                CandidateState::Accepted
            )),
            Ok(CandidateState::Accepted)
        );
        {
            let mut client = h.gateway_client().expect("synthetic fault gateway login");
            let mut txn = session(&mut client, &a, h.workspace_id);
            txn.query_one(
                "UPDATE private.memory_records SET status='revoked' WHERE tenant_id=$1 AND memory_id=$2 RETURNING memory_id",
                &[&h.tenant_id, &target],
            )
            .expect("inject formal status change for exactly one synthetic target");
            txn.commit().expect("commit synthetic status fault");
        }
        let after = snapshot(&h, &a, id);
        assert_eq!(
            (&after[0], &after[2..]),
            (&before[0], &before[2..]),
            "G-M15-2: target row/snapshots unchanged; zero new events or tokens"
        );
        let rows =
            h.rt.block_on(candidate_repo::list(&h.runtime, &a))
                .expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].proposed_by, p.proposed_by);
        assert_eq!(rows[0].score.to_bits(), p.score.to_bits());
        let mut expected_targets = vec![
            candidate_repo::TargetRevision {
                memory_id: target,
                status: humaux_domain::authority::AuthorityStatus::Active,
                lifecycle_head: None,
            },
            candidate_repo::TargetRevision {
                memory_id: other,
                status: humaux_domain::authority::AuthorityStatus::Active,
                lifecycle_head: None,
            },
        ];
        expected_targets.sort_by_key(|revision| revision.memory_id);
        assert_eq!(rows[0].targets, expected_targets);
        assert_eq!(
            (rows[0].candidate_id, rows[0].state),
            (id, CandidateState::Accepted)
        );
        assert_eq!(
            h.rt.block_on(candidate_repo::decide(
                &h.runtime,
                &a,
                id,
                &p.payload_hash,
                CandidateState::Rejected
            )),
            Err(CandidateFailure {
                code: ErrorCode::InvalidInput,
                reason: "candidate_transition_invalid"
            })
        );
        assert_eq!(snapshot(&h, &a, id), after);
    });
}

#[test]
fn g_m15_2_decide_archived_revision_is_stale_without_updated_at_change() {
    run_db_fixture::<Fixture, _>("g_m15_2_archive", |mut h| {
        let a = auth(&mut h);
        let record = h.seed_workspace_visible_context_record();
        let p = proposal(vec![record.memory_id]);
        let id =
            h.rt.block_on(candidate_repo::propose(&h.runtime, &a, &p))
                .expect("propose");
        let before = snapshot(&h, &a, id);
        archive_target(&h, &a, record.memory_id);
        let archived = snapshot(&h, &a, id);
        let old: serde_json::Value = serde_json::from_str(&before[0]).expect("before JSON");
        let new: serde_json::Value = serde_json::from_str(&archived[0]).expect("after JSON");
        assert_eq!(old[0]["archived_at"], serde_json::Value::Null);
        assert!(new[0]["archived_at"].is_string());
        assert_eq!((before[3].as_str(), archived[3].as_str()), ("0", "1"));
        assert_eq!(new[0]["updated_at"], old[0]["updated_at"]);
        assert_eq!(new[0]["status"], old[0]["status"]);
        assert_ne!(
            new[0]["lifecycle_head_event_id"],
            old[0]["lifecycle_head_event_id"]
        );
        assert_eq!(
            h.rt.block_on(candidate_repo::decide(
                &h.runtime,
                &a,
                id,
                &p.payload_hash,
                CandidateState::Accepted
            )),
            stale("candidate_stale_target")
        );
        assert_eq!(snapshot(&h, &a, id), archived, "STALE writes nothing");
    });
}

#[test]
fn g_m15_1_gateway_tenant_workspace_isolation() {
    run_db_fixture::<Fixture, _>("g_m15_1_isolation", |mut h| {
        let first = auth(&mut h);
        let target = h.seed_workspace_visible_context_record().memory_id;
        let p = proposal(vec![target]);
        let id =
            h.rt.block_on(candidate_repo::propose(&h.runtime, &first, &p))
                .expect("propose");
        let original_user = h.user_id;
        h.user_id = h.seed_peer_user();
        let peer = auth(&mut h);
        assert_eq!(
            h.rt.block_on(candidate_repo::list(&h.runtime, &peer))
                .expect("other user")
                .len(),
            0
        );
        {
            let mut client = h.gateway_client().expect("gateway peer RLS");
            let mut txn = session(&mut client, &peer, h.workspace_id);
            assert_candidate_counts(&mut txn, [0, 0]);
        }
        h.user_id = original_user;
        let original = h.workspace_id;
        h.workspace_id = h.seed_workspace();
        let second = auth(&mut h);
        assert_eq!(
            h.rt.block_on(candidate_repo::list(&h.runtime, &second))
                .expect("other workspace")
                .len(),
            0
        );
        assert_eq!(
            h.rt.block_on(candidate_repo::decide(
                &h.runtime,
                &second,
                id,
                &p.payload_hash,
                CandidateState::Accepted
            )),
            Err(CandidateFailure {
                code: ErrorCode::Forbidden,
                reason: "candidate_unavailable"
            })
        );
        assert_eq!(
            h.rt.block_on(candidate_repo::propose(&h.runtime, &second, &p)),
            Err(CandidateFailure {
                code: ErrorCode::Forbidden,
                reason: "candidate_target_unavailable"
            })
        );
        h.workspace_id = original;
        let mut client = h.gateway_client().expect("gateway");
        {
            let mut other = session(
                &mut client,
                &second,
                second
                    .allowed_workspace_ids()
                    .iter()
                    .next()
                    .expect("workspace")
                    .0,
            );
            assert_candidate_counts(&mut other, [0, 0]);
        }
        let mut txn = session(&mut client, &first, original);
        assert_candidate_counts(&mut txn, [1, 1]);
        txn.query_one(
            "SELECT set_config('humaux.tenant_id',$1,true)",
            &[&Uuid::new_v4().to_string()],
        )
        .expect("other tenant");
        assert_candidate_counts(&mut txn, [0, 0]);
    });
}

#[test]
fn candidate_closed_sets_and_transition_cartesian_product_match_database() {
    use std::collections::BTreeSet;
    run_db_fixture::<Fixture, _>("g_m15_contract", |mut h| {
        let a = auth(&mut h);
        let mut client = h.gateway_client().expect("gateway");
        let mut txn = session(&mut client, &a, h.workspace_id);
        let kinds: BTreeSet<_> = CandidateKind::ALL
            .iter()
            .map(|x| x.wire().to_owned())
            .collect();
        let states: BTreeSet<_> = CandidateState::ALL
            .iter()
            .map(|x| x.wire().to_owned())
            .collect();
        assert_eq!(kinds.len(), 9);
        assert_eq!(states.len(), 5);
        for (constraint, expected) in [
            ("curation_candidate_kind", kinds),
            ("curation_candidate_state", states),
        ] {
            let actual: BTreeSet<String>=txn.query("SELECT (regexp_matches(pg_get_constraintdef(oid), '''([^'']+)''', 'g'))[1] FROM pg_constraint WHERE conrelid='private.curation_candidates'::regclass AND conname=$1",&[&constraint]).expect("CHECK closed set").into_iter().map(|row|row.get(0)).collect();
            assert_eq!(actual, expected, "DB and Rust exact set both ways");
        }
        let expected: BTreeSet<_> = CANDIDATE_TRANSITIONS
            .iter()
            .map(|(from, to)| (from.wire().to_owned(), to.wire().to_owned()))
            .collect();
        assert_eq!(
            expected,
            BTreeSet::from([
                ("PROPOSED".to_owned(), "ACCEPTED".to_owned()),
                ("PROPOSED".to_owned(), "REJECTED".to_owned()),
                ("PROPOSED".to_owned(), "EXPIRED".to_owned()),
            ])
        );
        let mut actual = BTreeSet::new();
        let mut cells = 0;
        for from in CandidateState::ALL {
            for to in CandidateState::ALL {
                let allowed: bool = txn
                    .query_one(
                        "SELECT private.curation_transition_allowed($1,$2)",
                        &[&from.wire(), &to.wire()],
                    )
                    .expect("transition predicate")
                    .get(0);
                if allowed {
                    actual.insert((from.wire().to_owned(), to.wire().to_owned()));
                }
                cells += 1;
            }
        }
        assert_eq!(cells, 25);
        assert_eq!(actual, expected);
    });
}
