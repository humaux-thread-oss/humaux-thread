//! `adapters::tests::forget_confirm` — ADR-0092 D-B/D-C round-2 atomicity and scope isolation, on disposable PG.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-retrieval, humaux-testkit, postgres, serde_json, sqlx, tokio]; services=[PostgreSQL(owner) r=[control.audit_events, ops.commit_seq_seq] w=[control.api_keys, control.confirm_tokens, control.deletion_requests, control.deletion_targets, ops.deletion_plan_steps, ops.memory_lifecycle_events, ops.outbox, private.evidence_objects, private.memory_evidence, private.memory_records, projection.embedding_fingerprints, projection.rebuild_runs, projection.rebuild_tickets, projection.stream_checkpoints, projection.stream_log] x=[control.deletion_request_accept], PostgreSQL(role_gateway), PostgreSQL(role_maintenance), PostgreSQL(role_migration_owner)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::attribution_repo, adapters::confirm_token_repo, adapters::exact_census, adapters::forget_repo, adapters::grep_repo, adapters::memory_governance_repo, adapters::postgres, adapters::read_materialize, adapters::tests::support::operation_receipt_fixture, application::confirm, application::forget, application::recall_read, domain::audit, domain::authority, domain::confirm, domain::context, domain::error, domain::evidence, domain::identity, domain::ids, domain::subject, humaux-testkit, projection::serving, projection::stream, retrieval::predicate_registry, testkit::disposable]
//! Called-by: [cargo-test]
//! Invariants: [refusals leave token/request/lifecycle/stream state unchanged; accept re-judges the frozen roots, never the closure, under its own scope (#346); behavioral reads use role_gateway; mint receipt observed by fixture owner; exact ids and counts; fixture writes require disposable PG]
//! Spec: Baseline §37.2; §33.10 rule 9; §41.2; §78.2; ADR-0092 D-B/D-C; G-M19-2; G-M19-3; G-M19-17; G-DOC-13; #346

use humaux_adapters::confirm_token_repo::ConfirmationClaim;
use humaux_adapters::forget_repo;
use humaux_adapters::forget_repo::ForgetRepoError;
use humaux_adapters::forget_repo::FrozenDeletion;
use humaux_adapters::grep_repo::GrepQuery;
use humaux_adapters::grep_repo::grep;
use humaux_adapters::read_materialize::materialize_final_bodies;
use humaux_application::confirm::{ConfirmationMint, ConfirmationMintPort};
use humaux_application::forget::{DeletionScopeKind, confirmation_digest};
use humaux_application::recall_read::Lifecycle;
use humaux_application::recall_read::MaterializedItem;
use humaux_application::recall_read::MemoryEnumerationParams;
use humaux_application::recall_read::NoteEnumerationFilter;
use humaux_application::recall_read::assemble_materialized;
use humaux_application::recall_read::materialize_memory_enumeration;
use humaux_application::recall_read::materialize_memory_enumeration_filtered;
use humaux_application::recall_read::materialize_memory_get;
use humaux_domain::{
    audit::{AuditEvent, AuditEventId, AuditMetadata, McpAuditAction},
    authority::MemoryId,
    confirm::{ConfirmToken, DestructiveOp, RISK_TAG_CONFIRMATION_MINTED},
    context::ContextBudget,
    error::ErrorCode,
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{Scope, TenantId, UserId, WorkspaceId},
};
use humaux_projection::{serving::StreamFamily, stream::StreamKey};
use humaux_testkit::disposable::require_disposable;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use serde_json::json;
use sqlx::Connection;
use sqlx::types::Uuid;
use std::collections::BTreeSet;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime};

#[allow(dead_code)]
#[path = "support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;
use operation_receipt_fixture::{
    DOMAIN, Handle, PROJECTION_KIND, PROJECTION_VERSION, SyntheticCredentialScopes,
};
const TOKEN: &str = "m19confirmtoken";
const MAC_KEY: &[u8] = b"synthetic-m19-confirm-fixture-key";

struct Fixture;
struct TestHandle(Handle);
impl std::ops::Deref for TestHandle {
    type Target = Handle;
    fn deref(&self) -> &Handle {
        &self.0
    }
}
impl std::ops::DerefMut for TestHandle {
    fn deref_mut(&mut self) -> &mut Handle {
        &mut self.0
    }
}
impl DbIntegrationFixture for Fixture {
    type Handle = TestHandle;
    fn isolate() -> Result<TestHandle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — §37 disposable database guard before fixture writes
        let mut client = postgres::Client::connect(&dsn, postgres::NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        require_disposable(&mut client).unwrap_or_else(|e| panic!("{e}"));
        let mut handle = operation_receipt_fixture::Fixture::isolate()?;
        let key_hash = [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
        let credential = handle.seed_synthetic_service_credential(
            SyntheticCredentialScopes::RememberWrite,
            &Uuid::new_v4().to_string(),
            "m19-confirm-fixture-only",
            &key_hash,
        );
        handle.principal_id = credential.api_key_id;
        handle.auth = AuthorizationScope::new(
            TenantId(handle.tenant_id),
            PrincipalId(credential.api_key_id),
            Some(UserId(handle.user_id)),
            BoundedSet::new([WorkspaceId(handle.workspace_id)]).expect("one fixture workspace"),
        );
        Ok(TestHandle(handle))
    }
}
impl Drop for TestHandle {
    fn drop(&mut self) {
        let tenant = self.0.tenant_id;
        for sql in [
            "DELETE FROM projection.rebuild_tickets WHERE tenant_id=$1",
            "DELETE FROM projection.rebuild_runs WHERE tenant_id=$1",
            "DELETE FROM ops.deletion_plan_steps WHERE tenant_id=$1",
            "DELETE FROM control.deletion_targets WHERE tenant_id=$1",
            "DELETE FROM control.deletion_requests WHERE tenant_id=$1",
            "DELETE FROM control.confirm_tokens WHERE tenant_id=$1",
            "DELETE FROM ops.memory_lifecycle_events WHERE tenant_id=$1",
        ] {
            self.0
                .admin
                .execute(sql, &[&tenant])
                .expect("cleanup own deletion fixture rows");
        }
        self.0
            .admin
            .execute(
                "DELETE FROM projection.embedding_fingerprints WHERE embedding_version=$1",
                &[&tenant.to_string()],
            )
            .expect("cleanup fingerprint");
    }
}

#[test]
fn confirmation_mint_port_rolls_back_token_when_audit_insert_conflicts() {
    run_db_fixture::<Fixture, _>("confirm_mint_audit_conflict_rollback", |mut h| {
        let op = DestructiveOp::MemoryForget;
        let target_id = Uuid::new_v4();
        let audit = AuditEvent {
            event_id: AuditEventId::new(),
            ts: SystemTime::now(),
            tenant_id: h.auth.tenant_id(),
            actor_type: "SERVICE_CREDENTIAL".into(),
            actor_id: h.auth.principal().0.to_string(),
            action: McpAuditAction::McpRequestFinished.as_str().into(),
            resource_type: "MCP_OPERATION".into(),
            resource_id: op.operation_key().into(),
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
        let mint = |nonce_sha256| ConfirmationMint {
            authorization: &h.auth,
            op,
            target_id,
            successor_id: None,
            ttl: Duration::from_secs(600),
            nonce_sha256,
            request_sha256: None,
            finished_audit: &audit,
        };
        let port: &dyn ConfirmationMintPort = &h.runtime;
        let mut committed_nonce = [0_u8; 32];
        committed_nonce[..16].copy_from_slice(h.tenant_id.as_bytes());
        let mut rejected_nonce = committed_nonce;
        rejected_nonce[31] = 1;
        let expires_at =
            h.rt.block_on(port.mint_confirmation(mint(committed_nonce)))
                .expect("commit token and finished audit");
        assert!(SystemTime::from(expires_at) > audit.ts);

        // ADR-0139: PostgreSQL rejects the repeated audit primary key after inserting a fresh nonce.
        assert_eq!(
            h.rt.block_on(port.mint_confirmation(mint(rejected_nonce))),
            Err(ErrorCode::Conflict)
        );

        let tenant_id = h.tenant_id;
        // dep: PostgreSQL(owner) — read both persisted sides of the mint transaction.
        let rows = h
            .admin
            .query_one(
                "SELECT
               (SELECT array_agg(nonce_sha256) FROM control.confirm_tokens WHERE tenant_id = $1),
               (SELECT count(*) FROM control.audit_events
                 WHERE tenant_id = $1 AND audit_event_id = $2 AND risk_tags @> ARRAY[$3::text])",
                &[&tenant_id, &audit.event_id.0, &RISK_TAG_CONFIRMATION_MINTED],
            )
            .expect("read committed token and audit rows");
        assert_eq!(
            rows.get::<_, Vec<Vec<u8>>>(0),
            vec![committed_nonce.to_vec()]
        );
        assert_eq!(rows.get::<_, i64>(1), 1);
    });
}

/// What one op returned for the two seeded memories.
#[derive(Default)]
struct Seen {
    /// Memories the op admitted.
    ids: BTreeSet<Uuid>,
    /// Every count the op reported about its result, by name.
    counts: Vec<(&'static str, u64)>,
    /// Everything the op returned that could carry a body, id or snippet.
    text: String,
    /// `memory.get` only: the code of each id it refused.
    refused: Vec<(Uuid, ErrorCode)>,
}

impl Seen {
    fn absorb(&mut self, items: &[MaterializedItem]) {
        for item in items {
            if let MaterializedItem::Memory { memory_id, .. } = item {
                self.ids.insert(*memory_id);
            }
        }
        self.text.push_str(&format!("{items:?}"));
    }

    fn count(&mut self, name: &'static str, value: i64) {
        self.counts.push((
            name,
            u64::try_from(value).expect("a count is never negative"),
        ));
    }
}

struct World {
    /// Two readable backing Evidence rows.
    ctrl: Uuid,
    /// Two backing Evidence rows, the second unreadable to the caller until flipped.
    gated: Uuid,
    scope: Scope,
    family: StreamFamily,
    key: StreamKey,
}

type Op = fn(&World, &Handle) -> Seen;

const OPS: [(&str, Op); 7] = [
    ("memory.get", op_get),
    ("memory.enumerate", op_enumerate),
    ("memory.grep", op_grep),
    ("recall materialize", op_recall_materialize),
    ("context.assemble", op_context),
    ("enumerate history", op_history),
    ("EXACT ids", op_exact),
];

fn op_get(world: &World, handle: &Handle) -> Seen {
    let mut seen = Seen::default();
    for id in [world.ctrl, world.gated] {
        match handle.rt.block_on(materialize_memory_get(
            &handle.runtime,
            &handle.auth,
            &world.scope,
            &world.family,
            &world.key,
            MemoryId(id),
        )) {
            Ok(memory) => seen.absorb(&memory.bodies.items),
            Err(code) => seen.refused.push((id, code)),
        }
    }
    seen
}

fn op_enumerate(world: &World, handle: &Handle) -> Seen {
    let page = handle
        .rt
        .block_on(materialize_memory_enumeration(
            &handle.runtime,
            &handle.auth,
            &world.scope,
            &world.family,
            &world.key,
            MemoryEnumerationParams {
                cursor: None,
                page_size: 100,
                ttl: Duration::from_secs(60),
                manifest_cap: 1000,
                mac_key: MAC_KEY,
                subject_id: None,
            },
        ))
        .expect("enumerate succeeds for the caller's own workspace");
    let mut seen = Seen::default();
    seen.absorb(&page.memory.bodies.items);
    let total = page
        .census
        .as_ref()
        .expect("enumeration census")
        .census
        .enumeration()
        .expect("exact enumeration")
        .total();
    seen.counts.push(("census total", total));
    seen
}

fn op_grep(_world: &World, handle: &Handle) -> Seen {
    let query = GrepQuery::new(TOKEN, Lifecycle::CURRENT, 100, None, None).expect("grep query");
    let page = handle
        .rt
        .block_on(grep(
            &handle.runtime,
            &handle.auth,
            WorkspaceId(handle.workspace_id),
            &query,
        ))
        .expect("grep succeeds for the caller's own workspace");
    let mut seen = Seen::default();
    for hit in &page.items {
        seen.ids.insert(hit.memory_id);
        seen.text.push_str(&format!("{hit:?}"));
    }
    seen.count("matching lines", page.total_matching_lines);
    seen.count("matching memories", page.total_memories);
    seen
}

fn op_recall_materialize(world: &World, handle: &Handle) -> Seen {
    let bodies = handle
        .rt
        .block_on(materialize_final_bodies(
            &handle.runtime,
            &handle.auth,
            &world.family,
            &world.key,
            &[world.ctrl, world.gated],
            &[],
        ))
        .expect("final bodies");
    let mut seen = Seen::default();
    seen.absorb(&bodies.items);
    seen
}

fn op_context(world: &World, handle: &Handle) -> Seen {
    let context = handle
        .rt
        .block_on(assemble_materialized(
            &handle.runtime,
            &handle.auth,
            &world.scope,
            ContextBudget::new(2_048, 1_024).expect("budget"),
            &world.family,
            &world.key,
        ))
        .expect("context assembles for the caller's own workspace");
    let mut seen = Seen::default();
    seen.absorb(&context.bodies.items);
    for item in context
        .handoff
        .mandatory
        .iter()
        .chain(&context.handoff.pinned)
    {
        seen.ids
            .insert(Uuid::parse_str(&item.memory_id).expect("handoff memory id"));
    }
    seen.counts.push((
        "mandatory expected",
        context.handoff.counts.mandatory_expected,
    ));
    seen.counts.push((
        "mandatory returned",
        context.handoff.counts.mandatory_returned,
    ));
    seen.counts.push((
        "mandatory missing",
        context.handoff.counts.mandatory_missing,
    ));
    seen.text
        .push_str(&serde_json::to_string(&context.handoff).expect("handoff serializes"));
    seen
}

fn op_history(world: &World, handle: &Handle) -> Seen {
    let notes = NoteEnumerationFilter {
        lifecycle: Lifecycle::for_enumerate(Some(&["active", "superseded"]), Some("include"))
            .expect("history"),
        ..NoteEnumerationFilter::default()
    };
    let page = handle
        .rt
        .block_on(materialize_memory_enumeration_filtered(
            &handle.runtime,
            &handle.auth,
            &world.scope,
            &world.family,
            &world.key,
            MemoryEnumerationParams {
                cursor: None,
                page_size: 100,
                ttl: Duration::from_secs(60),
                manifest_cap: 1000,
                mac_key: MAC_KEY,
                subject_id: None,
            },
            &notes,
        ))
        .expect("history enumeration");
    let mut seen = Seen::default();
    seen.absorb(&page.memory.bodies.items);
    seen.counts.push((
        "history census",
        page.census
            .expect("census")
            .census
            .enumeration()
            .expect("exact")
            .total(),
    ));
    seen
}

fn op_exact(world: &World, handle: &Handle) -> Seen {
    use humaux_retrieval::predicate_registry::{PredicateRow, load_registry};
    let entries = load_registry(vec![PredicateRow {
        predicate_id: "m19-fixture".into(),
        sql_predicate: "TRUE".into(),
        required_columns: vec!["memory_id".into()],
        enumerable_scope:
            "private.memory_records WHERE tenant_id = $1 AND visibility_workspace_id = $2".into(),
        surface_patterns: vec!["m19-fixture".into()],
        owner_module: "M19".into(),
    }])
    .expect("registry");
    assert_eq!(entries.len(), 1);
    let out = handle
        .rt
        .block_on(humaux_adapters::exact_census::exact_enumerate(
            &handle.runtime,
            &entries[0],
            &handle.auth,
            WorkspaceId(handle.workspace_id),
            &world.key,
        ))
        .expect("EXACT census");
    Seen {
        ids: out.returned_ids.into_iter().collect(),
        ..Seen::default()
    }
}

fn seed(handle: &mut Handle) -> World {
    let tenant = handle.tenant_id;
    let ws = handle.workspace_id;
    handle.admin.execute(
        "INSERT INTO projection.stream_checkpoints (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,serving) VALUES ($1,'workspace',$2,$3,$4,$5,false)",
        &[&tenant,&ws,&DOMAIN,&PROJECTION_KIND,&PROJECTION_VERSION],
    ).expect("checkpoint");
    let content = json!({"title": "M19 confirmation fixture", "key_claim": TOKEN});
    let ctrl = handle.seed_workspace_visible_context_record_with_content(&content);
    let gated = handle.seed_workspace_visible_context_record_with_content(&content);
    let family = StreamFamily::new(TenantId(tenant), "workspace", ws, DOMAIN, PROJECTION_KIND);
    World {
        ctrl: ctrl.memory_id,
        gated: gated.memory_id,
        scope: Scope {
            tenant_id: TenantId(tenant),
            user_id: Some(UserId(handle.user_id)),
            workspace_id: Some(WorkspaceId(ws)),
            repository_id: None,
            task_id: None,
            run_id: None,
            agent_id: None,
        },
        key: family.with_version(PROJECTION_VERSION),
        family,
    }
}

fn primary(h: &mut Handle, memory: Uuid) -> Uuid {
    h.admin
        .query_one(
            "SELECT evidence_id FROM private.memory_evidence WHERE memory_id=$1 AND role='PRIMARY'",
            &[&memory],
        )
        .expect("primary")
        .get(0)
}

fn check(world: &World, handle: &Handle, expected: BTreeSet<Uuid>) {
    for (name, op) in OPS {
        let seen = op(world, handle);
        assert_eq!(seen.ids, expected, "{name}");
        for (count, value) in seen.counts {
            let want = if count == "mandatory missing" {
                0
            } else {
                expected.len() as u64
            };
            assert_eq!(value, want, "{name}: {count}");
        }
        if name == "memory.get" {
            let absent: Vec<_> = [world.ctrl, world.gated]
                .into_iter()
                .filter(|id| !expected.contains(id))
                .map(|id| (id, ErrorCode::NotFound))
                .collect();
            assert_eq!(seen.refused, absent);
        }
    }
}

fn root_visibility(h: &mut Handle, root: Uuid, private: bool) {
    let (user, workspace) = if private {
        (Some(h.user_id), None)
    } else {
        (None, Some(h.workspace_id))
    };
    let class = if private {
        "USER_PRIVATE"
    } else {
        "WORKSPACE_SHARED"
    };
    assert_eq!(
        h.admin.execute(
            "UPDATE private.evidence_objects SET visibility_class=$2, visibility_user_id=$3, visibility_workspace_id=$4, origin_principal_id=$5 WHERE evidence_id=$1",
            &[&root, &class, &user, &workspace, &h.auth.principal().0],
        ).expect("set fixture root scope"),
        1
    );
}

fn freeze(h: &Handle, root: Uuid, evidence: bool) -> FrozenDeletion {
    h.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — §33.10 caller transaction with session authorization
        let mut connection =
            sqlx::PgConnection::connect(&h.gateway_application_dsn("forget_confirm"))
                .await
                .expect("gateway connection");
        // dep: PostgreSQL(role_gateway) — the same caller-owned transaction
        let mut txn = connection.begin().await.expect("begin");
        let frozen = if evidence {
            forget_repo::freeze_evidence_closure_in_txn(&mut txn, &h.auth, &[root]).await
        } else {
            forget_repo::freeze_memory_in_txn(&mut txn, &h.auth, root).await
        }
        .expect("freeze");
        txn.commit().await.expect("commit freeze");
        frozen
    })
}

fn token(
    h: &mut Handle,
    request: &FrozenDeletion,
    scope: DeletionScopeKind,
    manifest: [u8; 32],
) -> ConfirmationClaim {
    let (user, workspace) = (h.user_id, h.workspace_id);
    token_for(h, (user, workspace), request, scope, manifest)
}

/// A round-one token minted for `(user, workspace)`, the pair the accept-time scope will carry.
fn token_for(
    h: &mut Handle,
    (user, workspace): (Uuid, Uuid),
    request: &FrozenDeletion,
    scope: DeletionScopeKind,
    manifest: [u8; 32],
) -> ConfirmationClaim {
    let mut nonce = [0u8; 32];
    nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    let digest = ConfirmToken::from_bytes(nonce).sha256();
    let intent = confirmation_digest(scope, &manifest);
    h.admin.execute(
        "INSERT INTO control.confirm_tokens (tenant_id,user_id,operation,target_id,nonce_sha256,expires_at,workspace_id,request_sha256) VALUES ($1,$2,'memory.forget',$3,$4,clock_timestamp()+interval '1 hour',$5,$6)",
        &[&h.tenant_id,&user,&request.request_id,&&digest[..],&workspace,&&intent[..]],
    ).expect("seed a round-one token");
    ConfirmationClaim {
        op: DestructiveOp::MemoryForget,
        target_id: request.request_id,
        successor_id: None,
        nonce_sha256: digest,
        request_sha256: Some(intent),
    }
}

fn accept(
    h: &Handle,
    request: &FrozenDeletion,
    claim: Option<&ConfirmationClaim>,
) -> Result<(), ForgetRepoError> {
    accept_as(h, &h.auth, request, claim)
}

/// Round 2 under `auth`, a caller-owned `role_gateway` transaction rolled back on any refusal.
fn accept_as(
    h: &Handle,
    auth: &AuthorizationScope,
    request: &FrozenDeletion,
    claim: Option<&ConfirmationClaim>,
) -> Result<(), ForgetRepoError> {
    h.rt.block_on(async {
        // dep: PostgreSQL(role_gateway) — §33.10 caller transaction with session authorization
        let mut connection =
            sqlx::PgConnection::connect(&h.gateway_application_dsn("forget_confirm"))
                .await
                .expect("gateway connection");
        // dep: PostgreSQL(role_gateway) — the same caller-owned transaction
        let mut txn = connection.begin().await.expect("begin");
        let result = forget_repo::accept_in_txn(&mut txn, auth, request.request_id, claim).await;
        if result.is_ok() {
            txn.commit().await.expect("commit accept");
        } else {
            txn.rollback().await.expect("rollback refusal");
        }
        result
    })
}

/// A fresh credential of `user` bound to `workspace`, and the request scope narrowed to that one workspace (ADR-0054 D-B).
fn scope_in(h: &mut Handle, user: Uuid, workspace: Uuid) -> AuthorizationScope {
    let home = (h.user_id, h.workspace_id);
    (h.user_id, h.workspace_id) = (user, workspace);
    let key_hash = [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat();
    let credential = h.seed_synthetic_service_credential(
        SyntheticCredentialScopes::RememberWrite,
        &Uuid::new_v4().to_string(),
        "m19-confirm-fixture-only",
        &key_hash,
    );
    (h.user_id, h.workspace_id) = home;
    AuthorizationScope::new(
        TenantId(h.tenant_id),
        PrincipalId(credential.api_key_id),
        Some(UserId(user)),
        BoundedSet::new([WorkspaceId(workspace)]).expect("one workspace"),
    )
}

fn footprint(h: &mut Handle) -> (i64, i64, i64, i64, i64) {
    let row = h.admin.query_one(
        "SELECT (SELECT count(*) FROM control.confirm_tokens WHERE tenant_id=$1 AND consumed_at IS NOT NULL), (SELECT count(*) FROM control.deletion_requests WHERE tenant_id=$1 AND logical_deleted_at IS NOT NULL), (SELECT count(*) FROM ops.memory_lifecycle_events WHERE tenant_id=$1), (SELECT count(*) FROM private.memory_records WHERE tenant_id=$1 AND status='revoked'), (SELECT count(*) FROM projection.stream_log WHERE tenant_id=$1 AND state='TOMBSTONED')",
        &[&h.tenant_id],
    ).expect("write footprint");
    (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
}

#[test]
fn g_m19_2_refusals_write_nothing() {
    run_db_fixture::<Fixture, _>("g_m19_2_refusals_write_nothing", |mut h| {
        let world = seed(&mut h);
        let request = freeze(&h, world.gated, false);
        let before = footprint(&mut h);
        assert_eq!(before, (0, 0, 0, 0, 0));
        assert!(matches!(
            accept(&h, &request, None),
            Err(ForgetRepoError::Refused {
                code: ErrorCode::Conflict,
                reason: "confirmation_required"
            })
        ));
        assert_eq!(footprint(&mut h), before);
        for (scope, manifest) in [
            (DeletionScopeKind::Memory, [7u8; 32]),
            (DeletionScopeKind::EvidenceClosure, request.manifest_hash),
        ] {
            let bad = token(&mut h, &request, scope, manifest);
            assert!(matches!(
                accept(&h, &request, Some(&bad)),
                Err(ForgetRepoError::Refused {
                    code: ErrorCode::Conflict,
                    reason: "confirmation_binding"
                })
            ));
            assert_eq!(footprint(&mut h), before);
        }
    });
}

#[test]
fn g_m19_2_closure_grew_is_refused_before_writes() {
    run_db_fixture::<Fixture, _>("g_m19_2_closure_grew_is_refused_before_writes", |mut h| {
        let world = seed(&mut h);
        let root = primary(&mut h, world.gated);
        root_visibility(&mut h, root, true);
        let request = freeze(&h, root, true);
        let claim = token(
            &mut h,
            &request,
            DeletionScopeKind::EvidenceClosure,
            request.manifest_hash,
        );
        h.admin.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')", &[&world.ctrl,&root]).expect("closure grows");
        assert!(matches!(
            accept(&h, &request, Some(&claim)),
            Err(ForgetRepoError::Refused {
                code: ErrorCode::Conflict,
                reason: "manifest_changed"
            })
        ));
        let mut presented = ConfirmationClaim {
            request_sha256: None,
            ..claim
        };
        assert!(matches!(
            h.rt.block_on(forget_repo::accept_previewed(
                &h.runtime,
                &h.auth,
                request.request_id,
                &mut presented,
            )),
            Err(ForgetRepoError::Refused {
                code: ErrorCode::Conflict,
                reason: "manifest_changed"
            })
        ));
        assert_eq!(
            presented.request_sha256,
            Some(confirmation_digest(
                DeletionScopeKind::EvidenceClosure,
                &request.manifest_hash
            )),
        );
        assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        check(&world, &h, BTreeSet::from([world.ctrl, world.gated]));
    });
}

#[test]
fn g_m19_3_memory_forget_keeps_shared_evidence_survivor() {
    run_db_fixture::<Fixture, _>(
        "g_m19_3_memory_forget_keeps_shared_evidence_survivor",
        |mut h| {
            let world = seed(&mut h);
            let shared = primary(&mut h, world.ctrl);
            h.admin.execute("UPDATE private.memory_evidence SET evidence_id=$2 WHERE memory_id=$1 AND role='PRIMARY'", &[&world.gated,&shared]).expect("shared Evidence");
            check(&world, &h, BTreeSet::from([world.ctrl, world.gated]));
            let request = freeze(&h, world.gated, false);
            let claim = token(
                &mut h,
                &request,
                DeletionScopeKind::Memory,
                request.manifest_hash,
            );
            accept(&h, &request, Some(&claim)).expect("MEMORY accept");
            check(&world, &h, BTreeSet::from([world.ctrl]));
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
            let tenant = h.tenant_id;
            let events: Vec<(Uuid,String,String)> = h.admin.query("SELECT memory_id,op,reason_code FROM ops.memory_lifecycle_events WHERE tenant_id=$1", &[&tenant]).expect("events").iter().map(|r|(r.get(0),r.get(1),r.get(2))).collect();
            assert_eq!(
                events,
                vec![(world.gated, "TOMBSTONE".into(), "USER_DELETE".into())]
            );
            assert!(accept(&h, &request, Some(&claim)).is_err());
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
        },
    );
}
/// Makes `memory` private to a freshly seeded peer, so the fixture user's session can neither see nor write it.
fn hide_from_user(h: &mut Handle, memory: Uuid) {
    let peer = h.seed_peer_user();
    h.admin.execute("UPDATE private.memory_records SET visibility_class='USER_PRIVATE',visibility_user_id=$2,visibility_workspace_id=NULL WHERE memory_id=$1", &[&memory,&peer]).expect("Memory private to the peer");
}

/// #346: the user is a member of two workspaces; a request frozen from W1 must not be accepted by a W2-narrowed scope.
fn accept_from_another_workspace_is_refused(name: &'static str, evidence: bool) {
    run_db_fixture::<Fixture, _>(name, move |mut h| {
        let world = seed(&mut h);
        let (root, scope) = if evidence {
            (
                primary(&mut h, world.gated),
                DeletionScopeKind::EvidenceClosure,
            )
        } else {
            (world.gated, DeletionScopeKind::Memory)
        };
        if evidence {
            root_visibility(&mut h, root, true);
        }
        let request = freeze(&h, root, evidence);
        let user = h.user_id;
        let away = h.seed_workspace();
        let away_scope = scope_in(&mut h, user, away);
        let claim = token_for(&mut h, (user, away), &request, scope, request.manifest_hash);
        if evidence {
            root_visibility(&mut h, root, false);
        }
        assert!(matches!(
            accept_as(&h, &away_scope, &request, Some(&claim)),
            Err(ForgetRepoError::Refused {
                code: ErrorCode::NotFound,
                reason: "root_unreadable"
            })
        ));
        assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
        check(&world, &h, BTreeSet::from([world.ctrl, world.gated]));
        if evidence {
            root_visibility(&mut h, root, true);
        }
        let home = token(&mut h, &request, scope, request.manifest_hash);
        accept(&h, &request, Some(&home)).expect("the request's own workspace still accepts");
        assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
        check(&world, &h, BTreeSet::from([world.ctrl]));
    });
}

#[test]
fn g_346_memory_request_from_another_workspace_is_refused() {
    accept_from_another_workspace_is_refused(
        "g_346_memory_request_from_another_workspace_is_refused",
        false,
    );
}

#[test]
fn g_346_evidence_request_from_another_workspace_is_refused() {
    accept_from_another_workspace_is_refused(
        "g_346_evidence_request_from_another_workspace_is_refused",
        true,
    );
}

#[test]
fn g_346_another_user_in_the_same_workspace_is_refused() {
    run_db_fixture::<Fixture, _>(
        "g_346_another_user_in_the_same_workspace_is_refused",
        |mut h| {
            let world = seed(&mut h);
            let request = freeze(&h, world.gated, false);
            let peer = h.seed_peer_user();
            let workspace = h.workspace_id;
            let peer_scope = scope_in(&mut h, peer, workspace);
            let claim = token_for(
                &mut h,
                (peer, workspace),
                &request,
                DeletionScopeKind::Memory,
                request.manifest_hash,
            );
            assert!(matches!(
                accept_as(&h, &peer_scope, &request, Some(&claim)),
                Err(ForgetRepoError::Refused {
                    code: ErrorCode::NotFound,
                    ..
                })
            ));
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 0));
            check(&world, &h, BTreeSet::from([world.ctrl, world.gated]));
        },
    );
}

#[test]
fn g_346_closure_with_an_unreadable_derived_memory_is_accepted() {
    run_db_fixture::<Fixture, _>(
        "g_346_closure_with_an_unreadable_derived_memory_is_accepted",
        |mut h| {
            let world = seed(&mut h);
            hide_from_user(&mut h, world.ctrl);
            let root = primary(&mut h, world.gated);
            h.admin.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')", &[&world.ctrl,&root]).expect("derived input");
            root_visibility(&mut h, root, true);
            let request = freeze(&h, root, true);
            assert_eq!(request.targets.len(), 2);
            let claim = token(
                &mut h,
                &request,
                DeletionScopeKind::EvidenceClosure,
                request.manifest_hash,
            );
            accept(&h, &request, Some(&claim)).expect("requester's visible closure is accepted");
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 0));
            let hidden: String = h
                .admin
                .query_one(
                    "SELECT status FROM private.memory_records WHERE memory_id=$1",
                    &[&world.ctrl],
                )
                .expect("unreadable dependent survives")
                .get(0);
            assert_eq!(hidden, "active");
        },
    );
}

/// Runs one `UPDATE ... SET status` as `role_migration_owner` whose session user is the fixture user, then rolls back.
fn owner_sets_status(h: &mut Handle, memory: Uuid, status: &str) -> Result<u64, postgres::Error> {
    let (tenant, user) = (h.tenant_id, h.user_id);
    let mut txn = h.admin.transaction()?;
    // dep: PostgreSQL(role_migration_owner) — the accept door's definer identity, to probe its WITH CHECK arm
    txn.batch_execute("SET LOCAL ROLE role_migration_owner")?;
    txn.query_one(
        "SELECT set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true)",
        &[&tenant.to_string(), &user.to_string()],
    )?;
    txn.execute(
        "UPDATE private.memory_records SET status=$3 WHERE tenant_id=$1 AND memory_id=$2",
        &[&tenant, &memory, &status],
    )
}

#[test]
fn g_346_owner_arm_is_revoke_only() {
    run_db_fixture::<Fixture, _>("g_346_owner_arm_is_revoke_only", |mut h| {
        let world = seed(&mut h);
        hide_from_user(&mut h, world.ctrl);
        let refused = owner_sets_status(&mut h, world.ctrl, "active")
            .expect_err("an invisible row may not stay live under the owner");
        assert_eq!(
            refused.as_db_error().map(|e| e.code().code()),
            Some("42501")
        );
        assert_eq!(
            owner_sets_status(&mut h, world.ctrl, "revoked").expect("revoking is admitted"),
            1
        );
    });
}

#[test]
fn g_346_gateway_cannot_revoke_an_invisible_memory() {
    run_db_fixture::<Fixture, _>(
        "g_346_gateway_cannot_revoke_an_invisible_memory",
        |mut h| {
            let world = seed(&mut h);
            hide_from_user(&mut h, world.ctrl);
            let updated = h.rt.block_on(async {
                // dep: PostgreSQL(role_gateway) — §33.10 caller transaction with session authorization
                let mut connection =
                    sqlx::PgConnection::connect(&h.gateway_application_dsn("forget_confirm"))
                        .await
                        .expect("gateway connection");
                // dep: PostgreSQL(role_gateway) — the same caller-owned transaction
                let mut txn = connection.begin().await.expect("begin");
                sqlx::query("SELECT set_config('humaux.tenant_id',$1,true), set_config('humaux.user_id',$2,true)")
                    .bind(h.tenant_id.to_string())
                    .bind(h.user_id.to_string())
                    .execute(&mut *txn)
                    .await
                    .expect("session");
                let done = sqlx::query(
                    "UPDATE private.memory_records SET status='revoked' WHERE tenant_id=$1 AND memory_id=$2",
                )
                .bind(h.tenant_id)
                .bind(world.ctrl)
                .execute(&mut *txn)
                .await
                .expect("gateway UPDATE runs");
                txn.rollback().await.expect("rollback");
                done.rows_affected()
            });
            assert_eq!(updated, 0, "USING hides the row from the gateway");
            let status: String = h
                .admin
                .query_one(
                    "SELECT status FROM private.memory_records WHERE memory_id=$1",
                    &[&world.ctrl],
                )
                .expect("status")
                .get(0);
            assert_eq!(status, "active");
        },
    );
}

fn seed_ticket(h: &mut Handle, evidence: Uuid, seq: i64, event: &str) -> i64 {
    let commit: i64 = h
        .admin
        .query_one("SELECT nextval('ops.commit_seq_seq')", &[])
        .expect("commit sequence")
        .get(0);
    h.admin.execute(
        "INSERT INTO projection.stream_log (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq,state,settled_at) VALUES ($1,'workspace',$2,$3,$4,$5,$6,$7,'DONE',now())",
        &[&h.tenant_id,&h.workspace_id,&DOMAIN,&PROJECTION_KIND,&PROJECTION_VERSION,&seq,&commit],
    ).expect("seed original ticket");
    h.admin.execute("INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id,status) VALUES ($1,$2,$3,$4,$5,'DONE')", &[&h.tenant_id,&commit,&seq,&event,&evidence]).expect("seed outbox");
    h.admin.execute("UPDATE projection.stream_checkpoints SET issued_highwater=$3 WHERE tenant_id=$1 AND scope_id=$2", &[&h.tenant_id,&h.workspace_id,&seq]).expect("highwater");
    commit
}

fn seed_generation(h: &mut Handle, commit: i64) {
    let version = h.tenant_id.to_string();
    let fingerprint: Vec<u8> = h
        .admin
        .query_one("SELECT sha256(uuid_send($1::uuid))", &[&h.tenant_id])
        .expect("fingerprint")
        .get(0);
    h.admin.execute(
        "INSERT INTO projection.embedding_fingerprints (fingerprint_sha256,embedding_version,provider,model_id,model_revision,dimension,task_type,preprocessing_version,projection_contract_version,dtype,normalization,distance) VALUES ($1,$2,'fixture','fixture','fixture',4,'document','fixture','fixture','float32','l2','Cosine')",
        &[&fingerprint,&version],
    ).expect("fingerprint row");
    let run: Uuid = h.admin.query_one(
        "INSERT INTO projection.rebuild_runs (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,generation,fingerprint_sha256,boundary_seq) VALUES ($1,'workspace',$2,$3,$4,$5,2,$6,3) RETURNING run_id",
        &[&h.tenant_id,&h.workspace_id,&DOMAIN,&PROJECTION_KIND,&PROJECTION_VERSION,&fingerprint],
    ).expect("generation run").get(0);
    h.admin.execute(
        "INSERT INTO projection.stream_log (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq,state) VALUES ($1,'workspace',$2,$3,$4,$5,4,$6,'ISSUED')",
        &[&h.tenant_id,&h.workspace_id,&DOMAIN,&PROJECTION_KIND,&PROJECTION_VERSION,&commit],
    ).expect("generation ticket");
    h.admin.execute(
        "INSERT INTO projection.rebuild_tickets (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,generation,commit_seq,run_id) VALUES ($1,'workspace',$2,$3,$4,$5,4,2,$6,$7)",
        &[&h.tenant_id,&h.workspace_id,&DOMAIN,&PROJECTION_KIND,&PROJECTION_VERSION,&commit,&run],
    ).expect("ticket attribution");
    h.admin.execute("UPDATE projection.stream_checkpoints SET issued_highwater=4 WHERE tenant_id=$1 AND scope_id=$2", &[&h.tenant_id,&h.workspace_id]).expect("highwater");
}

#[test]
fn g_doc_13_supporting_evidence_accept_tombstones_generation_and_keeps_primary_survivor() {
    run_db_fixture::<Fixture, _>(
        "g_doc_13_supporting_evidence_accept_tombstones_generation_and_keeps_primary_survivor",
        |mut h| {
            let world = seed(&mut h);
            let x = primary(&mut h, world.ctrl);
            let r = primary(&mut h, world.gated);
            h.admin.execute("UPDATE private.memory_evidence SET evidence_id=$2 WHERE memory_id=$1 AND role='PRIMARY'", &[&world.gated,&x]).expect("M PRIMARY X");
            h.admin.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'SUPPORTING','SNAPSHOT')", &[&world.gated,&r]).expect("M SUPPORTING R");
            seed_ticket(&mut h, x, 1, "EVIDENCE_ACCEPTED");
            let commit = seed_ticket(&mut h, r, 2, "EVIDENCE_ACCEPTED");
            seed_ticket(&mut h, r, 3, "MEMORY_LIFECYCLE");
            seed_generation(&mut h, commit);
            root_visibility(&mut h, r, true);
            check(&world, &h, BTreeSet::from([world.ctrl, world.gated]));
            let request = freeze(&h, r, true);
            assert_eq!(request.targets.len(), 2);
            assert_eq!(
                request.targets.iter().copied().collect::<BTreeSet<_>>(),
                BTreeSet::from([
                    humaux_application::forget::DeletionTarget {
                        kind: humaux_application::forget::DeletionTargetKind::Evidence,
                        id: r
                    },
                    humaux_application::forget::DeletionTarget {
                        kind: humaux_application::forget::DeletionTargetKind::Memory,
                        id: world.gated
                    },
                ])
            );
            let claim = token(
                &mut h,
                &request,
                DeletionScopeKind::EvidenceClosure,
                request.manifest_hash,
            );
            accept(&h, &request, Some(&claim))
                .expect("EVIDENCE_CLOSURE accept must pass the 0278 owner arm, not SQLSTATE 23514");
            check(&world, &h, BTreeSet::from([world.ctrl]));
            assert_eq!(footprint(&mut h), (1, 1, 1, 1, 3));
            let tenant = h.tenant_id;
            let states: Vec<(i64,String)> = h.admin.query("SELECT stream_seq,state FROM projection.stream_log WHERE tenant_id=$1 ORDER BY stream_seq", &[&tenant]).expect("states").iter().map(|r|(r.get(0),r.get(1))).collect();
            assert_eq!(
                states,
                vec![
                    (1, "DONE".into()),
                    (2, "TOMBSTONED".into()),
                    (3, "TOMBSTONED".into()),
                    (4, "TOMBSTONED".into())
                ]
            );
        },
    );
}

#[test]
fn owner_arm_keeps_gateway_update_refused_and_maintenance_tombstone_working() {
    run_db_fixture::<Fixture, _>(
        "owner_arm_keeps_gateway_update_refused_and_maintenance_tombstone_working",
        |mut h| {
            let world = seed(&mut h);
            let root = primary(&mut h, world.ctrl);
            seed_ticket(&mut h, root, 1, "EVIDENCE_ACCEPTED");
            h.rt.block_on(async {
                // dep: PostgreSQL(role_gateway) — §33.10 caller transaction with session authorization
                let mut connection =
                    sqlx::PgConnection::connect(&h.gateway_application_dsn("forget_confirm"))
                        .await
                        .expect("gateway connection");
                // dep: PostgreSQL(role_gateway) — the same caller-owned transaction
                let mut txn = connection.begin().await.expect("begin");
                sqlx::query("SELECT set_config('humaux.tenant_id',$1,true)")
                    .bind(h.tenant_id.to_string())
                    .execute(&mut *txn)
                    .await
                    .expect("tenant");
                let error = sqlx::query(
                    "UPDATE projection.stream_log SET state='TOMBSTONED' WHERE tenant_id=$1",
                )
                .bind(h.tenant_id)
                .execute(&mut *txn)
                .await
                .expect_err("gateway direct UPDATE refused");
                assert_eq!(
                    error
                        .as_database_error()
                        .expect("database error")
                        .code()
                        .as_deref(),
                    Some("42501")
                );
                txn.rollback().await.expect("rollback");
            });
            assert!(
                h.rt.block_on(forget_repo::tombstone(&h.maintenance, &world.key, 1))
                    .expect("maintenance path")
            );
            assert_eq!(footprint(&mut h), (0, 0, 0, 0, 1));
        },
    );
}

#[test]
fn g59_4_confirm_refuses_retained_incoming_edge() {
    run_db_fixture::<Fixture, _>("g59_4_confirm_refuses_retained_incoming_edge", |mut h| {
        let world = seed(&mut h);
        set_version_edge(&mut h, world.ctrl, world.gated);
        let request = freeze(&h, world.gated, false);
        assert_version_edge_refusal(&mut h, &world, &request);
    });
}

#[test]
fn g59_4_confirm_refuses_outgoing_edge_added_after_freeze() {
    run_db_fixture::<Fixture, _>(
        "g59_4_confirm_refuses_outgoing_edge_added_after_freeze",
        |mut h| {
            let world = seed(&mut h);
            let request = freeze(&h, world.gated, false);
            set_version_edge(&mut h, world.gated, world.ctrl);
            assert_version_edge_refusal(&mut h, &world, &request);
        },
    );
}

fn set_version_edge(h: &mut Handle, from: Uuid, to: Uuid) {
    let updated = h.admin.execute(
        "UPDATE private.memory_records SET status='superseded',superseded_by=$3,superseded_at=clock_timestamp() WHERE tenant_id=$1 AND memory_id=$2",
        &[&h.tenant_id, &from, &to],
    ).expect("fixture version edge");
    assert_eq!(updated, 1);
}

fn version_refusal_state(
    h: &mut Handle,
    world: &World,
    request: &FrozenDeletion,
    claim: &ConfirmationClaim,
) -> postgres::Row {
    h.admin.query_one(
            "SELECT
                (SELECT jsonb_agg(to_jsonb(m) ORDER BY memory_id)
                   FROM private.memory_records m WHERE tenant_id=$1 AND memory_id IN ($2,$3)),
                (SELECT to_jsonb(r) FROM control.deletion_requests r WHERE tenant_id=$1 AND deletion_request_id=$4),
                (SELECT to_jsonb(t) FROM control.confirm_tokens t WHERE tenant_id=$1 AND nonce_sha256=$5),
                (SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)) FROM ops.memory_lifecycle_events e WHERE tenant_id=$1),
                (SELECT count(*) FROM ops.deletion_plan_steps WHERE tenant_id=$1)",
            &[&h.tenant_id, &world.gated, &world.ctrl, &request.request_id, &&claim.nonce_sha256[..]],
    ).expect("version edge refusal state")
}

fn assert_version_edge_refusal(h: &mut Handle, world: &World, request: &FrozenDeletion) {
    let claim = token(h, request, DeletionScopeKind::Memory, request.manifest_hash);
    let before = version_refusal_state(h, world, request, &claim);
    let result = accept(h, request, Some(&claim));
    assert!(
        matches!(
            result,
            Err(ForgetRepoError::Refused {
                code: ErrorCode::Conflict,
                reason: "accept_refused"
            })
        ),
        "G59-4 confirm must refuse a version edge before accepting: {result:?}"
    );
    let after = version_refusal_state(h, world, request, &claim);
    assert_confirm_state_unchanged(&before, &after);
}

fn assert_confirm_state_unchanged(before: &postgres::Row, after: &postgres::Row) {
    for (column, state) in [
        "memory rows and superseded_by",
        "request acceptance",
        "token consumption",
        "lifecycle receipts",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            after.get::<_, Option<serde_json::Value>>(column),
            before.get::<_, Option<serde_json::Value>>(column),
            "G59-4 refusal changed {state}"
        );
    }
    assert_eq!(after.get::<_, i64>(4), 0, "refusal started physical work");
}

#[test]
fn r62_confirm_rechecks_revoked_write_credential() {
    run_db_fixture::<Fixture, _>("r62_confirm_rechecks_revoked_write_credential", |mut h| {
        let world = seed(&mut h);
        let request = freeze(&h, world.gated, false);
        let claim = token(
            &mut h,
            &request,
            DeletionScopeKind::Memory,
            request.manifest_hash,
        );
        let (tenant, principal, user) = (h.tenant_id, h.principal_id, h.user_id);
        assert_eq!(
            h.admin
                .execute(
                    "UPDATE control.api_keys SET status='REVOKED',revoked_at=clock_timestamp()
                  WHERE tenant_id=$1 AND api_key_id=$2 AND user_id=$3",
                    &[&tenant, &principal, &user],
                )
                .unwrap(),
            1
        );
        let before = version_refusal_state(&mut h, &world, &request, &claim);
        let error = r62_confirm_sql_refusal(&h, &request, &claim, &user.to_string());
        let db = error.as_db_error().unwrap();
        assert_eq!(
            (db.code().code(), db.message()),
            ("28000", "write_scope_stale")
        );
        let after = version_refusal_state(&mut h, &world, &request, &claim);
        assert_confirm_state_unchanged(&before, &after);
    });
}

#[test]
fn r62_confirm_refuses_missing_session_identity() {
    run_db_fixture::<Fixture, _>("r62_confirm_refuses_missing_session_identity", |mut h| {
        let world = seed(&mut h);
        let request = freeze(&h, world.gated, false);
        let claim = token(
            &mut h,
            &request,
            DeletionScopeKind::Memory,
            request.manifest_hash,
        );
        let before = version_refusal_state(&mut h, &world, &request, &claim);
        let error = r62_confirm_sql_refusal(&h, &request, &claim, "");
        let db = error.as_db_error().unwrap();
        assert_eq!(
            (db.code().code(), db.message()),
            ("42501", "deletion_request_accept: no_session_identity")
        );
        let after = version_refusal_state(&mut h, &world, &request, &claim);
        assert_confirm_state_unchanged(&before, &after);
    });
}

fn r62_confirm_sql_refusal(
    h: &Handle,
    request: &FrozenDeletion,
    claim: &ConfirmationClaim,
    user: &str,
) -> postgres::Error {
    // dep: PostgreSQL(role_gateway) — ADR-0092 D-B exercise the SQL write gate after the adapter prechecks
    let mut conn = postgres::Client::connect(
        &h.gateway_application_dsn("r62-confirm-sql-scope"),
        postgres::NoTls,
    )
    .unwrap();
    // dep: PostgreSQL(role_gateway) — bind the same scope as ordinary confirm
    let mut txn = conn.transaction().unwrap();
    txn.query_one(
        "SELECT set_config('humaux.tenant_id',$1,true),set_config('humaux.user_id',$2,true)",
        &[&h.tenant_id.to_string(), &user],
    )
    .unwrap();
    let digest = claim.request_sha256.unwrap();
    let error = txn
        .query_one(
            "SELECT control.deletion_request_accept($1,$2,$3,$4,$5,$6)",
            &[
                &request.request_id,
                &&claim.nonce_sha256[..],
                &claim.op.operation_key(),
                &&digest[..],
                &h.workspace_id,
                &h.principal_id,
            ],
        )
        .expect_err("SQL confirm must refuse the caller");
    txn.rollback().unwrap();
    error
}

async fn confirm_with_backend_pid(
    dsn: &str,
    auth: &AuthorizationScope,
    request_id: Uuid,
    claim: &ConfirmationClaim,
    pid_tx: Sender<i32>,
) -> Result<(), ForgetRepoError> {
    // dep: PostgreSQL(role_gateway) — ADR-0092 D-A interleaving witness
    let mut connection = sqlx::PgConnection::connect(dsn).await.unwrap();
    // dep: PostgreSQL(role_gateway) — ADR-0092 D-A interleaving witness
    let mut txn = connection.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *txn)
        .await
        .unwrap();
    pid_tx.send(pid).unwrap();
    let result = forget_repo::accept_in_txn(&mut txn, auth, request_id, Some(claim)).await;
    if result.is_ok() {
        txn.commit().await.unwrap();
    } else {
        txn.rollback().await.unwrap();
    }
    result
}

fn observe_confirm_wait(
    admin: &mut postgres::Client,
    writer_pid: i32,
    accept_pid: i32,
    result: &Receiver<Result<(), ForgetRepoError>>,
) -> (Option<Result<(), ForgetRepoError>>, bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(result) = result.try_recv() {
            return (Some(result), false);
        }
        if admin
            .query_one(
                "SELECT $1=ANY(pg_blocking_pids($2))",
                &[&writer_pid, &accept_pid],
            )
            .unwrap()
            .get::<_, bool>(0)
        {
            return (None, true);
        }
        std::thread::yield_now();
    }
    (None, false)
}

#[test]
fn r62_confirm_waits_for_incoming_edge_then_refuses_without_writes() {
    run_db_fixture::<Fixture, _>(
        "r62_confirm_waits_for_incoming_edge_then_refuses_without_writes",
        |mut h| {
            let world = seed(&mut h);
            let request = freeze(&h, world.gated, false);
            let claim = token(
                &mut h,
                &request,
                DeletionScopeKind::Memory,
                request.manifest_hash,
            );
            let before = version_refusal_state(&mut h, &world, &request, &claim);
            // dep: PostgreSQL(role_gateway) — ADR-0092 D-A interleaving witness
            let mut publisher = postgres::Client::connect(
                &h.gateway_application_dsn("r62-incoming"),
                postgres::NoTls,
            )
            .unwrap();
            let mut incoming = publisher.transaction().unwrap();
            let writer_pid: i32 = incoming
                .query_one("SELECT pg_backend_pid()", &[])
                .unwrap()
                .get(0);
            incoming.query_one("SELECT set_config('humaux.tenant_id',$1,true),set_config('humaux.user_id',$2,true)",
                           &[&h.tenant_id.to_string(), &h.user_id.to_string()]).unwrap();
            assert_eq!(
                incoming
                    .execute(
                        "UPDATE private.memory_records SET status='superseded',superseded_by=$3
              WHERE tenant_id=$1 AND memory_id=$2",
                        &[&h.tenant_id, &world.ctrl, &world.gated],
                    )
                    .unwrap(),
                1
            );
            let dsn = h.gateway_application_dsn("r62-confirm");
            let auth = h.auth.clone();
            let request_id = request.request_id;
            let (pid_tx, pid_rx) = mpsc::channel();
            let (result_tx, result_rx) = mpsc::channel();
            let (result, waited) = std::thread::scope(|scope| {
                let claim = &claim;
                scope.spawn(move || {
                    let rt = tokio::runtime::Runtime::new().unwrap();
                    let result = rt.block_on(confirm_with_backend_pid(
                        &dsn, &auth, request_id, claim, pid_tx,
                    ));
                    result_tx.send(result).unwrap();
                });
                let accept_pid = pid_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let (early, waited) =
                    observe_confirm_wait(&mut h.admin, writer_pid, accept_pid, &result_rx);
                incoming.commit().unwrap();
                (
                    early
                        .unwrap_or_else(|| result_rx.recv_timeout(Duration::from_secs(5)).unwrap()),
                    waited,
                )
            });
            assert!(
                matches!(
                    result,
                    Err(ForgetRepoError::Refused {
                        code: ErrorCode::Conflict,
                        reason: "accept_refused"
                    })
                ),
                "confirm accepted the committed incoming edge: {result:?}"
            );
            assert!(waited, "confirm did not wait for the incoming transaction");
            let after = version_refusal_state(&mut h, &world, &request, &claim);
            for column in 1..=3 {
                assert_eq!(
                    before.get::<_, Option<serde_json::Value>>(column),
                    after.get::<_, Option<serde_json::Value>>(column),
                    "confirm refusal changed request, token or lifecycle state (column {column})"
                );
            }
            let pointers = h
                .admin
                .query_one(
                    "SELECT (SELECT superseded_by FROM private.memory_records WHERE memory_id=$1),
                    (SELECT superseded_by FROM private.memory_records WHERE memory_id=$2)",
                    &[&world.ctrl, &world.gated],
                )
                .unwrap();
            assert_eq!(pointers.get::<_, Option<Uuid>>(0), Some(world.gated));
            assert_eq!(pointers.get::<_, Option<Uuid>>(1), None);
            assert_eq!(after.get::<_, i64>(4), 0, "refusal started physical work");
        },
    );
}

#[test]
fn g_m19_17_confirmation_operations_match_rust_db_check_and_catalog_exactly() {
    run_db_fixture::<Fixture, _>(
        "g_m19_17_confirmation_operations_match_rust_db_check_and_catalog_exactly",
        |mut h| {
            let rust: BTreeSet<_> = DestructiveOp::ALL
                .iter()
                .map(|op| op.operation_key().to_owned())
                .collect();
            assert_eq!(DestructiveOp::ALL.len(), 14);
            assert_eq!(rust.len(), 14);
            let rows = h.admin.query("SELECT (regexp_matches(pg_get_constraintdef(oid), '''([^'']+)''', 'g'))[1] FROM pg_constraint WHERE conrelid='control.confirm_tokens'::regclass AND conname='confirm_tokens_operation_closed_set'", &[]).expect("closed CHECK");
            let db: BTreeSet<String> = rows.iter().map(|r| r.get(0)).collect();
            assert_eq!(rows.len(), 14);
            assert_eq!(db, rust, "G-M19-17 DB CHECK");
            let schema: serde_json::Value = serde_json::from_str(include_str!(
                "../../../contracts/mcp/memory.output.schema.json"
            ))
            .expect("catalog");
            let values = schema["$defs"]["ConfirmationRequired"]["properties"]["operation"]["enum"]
                .as_array()
                .expect("enum");
            assert_eq!(values.len(), 14);
            let catalog: BTreeSet<_> = values
                .iter()
                .map(|v| v.as_str().expect("key").to_owned())
                .collect();
            assert_eq!(catalog, rust, "G-M19-17 catalog");
        },
    );
}

#[test]
fn gauge_counts_memory_targets_without_any_stream_tombstone() {
    run_db_fixture::<Fixture, _>(
        "gauge_counts_memory_targets_without_any_stream_tombstone",
        |mut h| {
            let world = seed(&mut h);
            let request = freeze(&h, world.gated, false);
            let claim = token(
                &mut h,
                &request,
                DeletionScopeKind::Memory,
                request.manifest_hash,
            );
            accept(&h, &request, Some(&claim)).expect("MEMORY accept");
            h.admin.execute("UPDATE control.deletion_requests SET logical_deleted_at=now()-interval '1 hour' WHERE deletion_request_id=$1", &[&request.request_id]).expect("age request");
            assert_eq!(
                h.rt.block_on(forget_repo::tombstoned_unpurged_over_sla(
                    &h.maintenance,
                    h.tenant_id,
                    Duration::from_secs(60)
                ))
                .expect("gauge"),
                1
            );
            h.rt.block_on(forget_repo::record_step(
                &h.maintenance,
                h.tenant_id,
                request.request_id,
                humaux_application::forget::DeletionStep::QdrantPoints,
                "DONE",
                None,
            ))
            .expect("purge receipt");
            assert_eq!(
                h.rt.block_on(forget_repo::tombstoned_unpurged_over_sla(
                    &h.maintenance,
                    h.tenant_id,
                    Duration::from_secs(60)
                ))
                .expect("gauge"),
                0
            );
        },
    );
}

fn gov_audit(h: &Handle, op: DestructiveOp, request_id: Uuid, minted: bool) -> AuditEvent {
    AuditEvent {
        event_id: AuditEventId::new(),
        ts: SystemTime::now(),
        tenant_id: h.auth.tenant_id(),
        actor_type: "SERVICE_CREDENTIAL".into(),
        actor_id: h.auth.principal().0.to_string(),
        action: McpAuditAction::McpRequestFinished.as_str().into(),
        resource_type: "MCP_OPERATION".into(),
        resource_id: op.operation_key().into(),
        result: "OK".into(),
        request_id: request_id.to_string(),
        trace_id: String::new(),
        client_ip: "127.0.0.1".into(),
        user_agent_hash: String::new(),
        risk_tags: if minted {
            vec![RISK_TAG_CONFIRMATION_MINTED.into()]
        } else {
            Vec::new()
        },
        before_fingerprint: None,
        after_fingerprint: None,
        metadata: AuditMetadata::new(),
    }
}

fn mint_gov_claim(
    h: &Handle,
    op: DestructiveOp,
    target: Uuid,
    successor: Option<Uuid>,
) -> ConfirmationClaim {
    let mut nonce_sha256 = [0_u8; 32];
    nonce_sha256[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    nonce_sha256[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    h.rt.block_on(humaux_adapters::confirm_token_repo::mint_with_audit(
        &h.runtime,
        &h.auth,
        op,
        target,
        successor,
        Duration::from_secs(600),
        nonce_sha256,
        None,
        &gov_audit(h, op, Uuid::new_v4(), true),
    ))
    .expect("mint governance confirm token");
    ConfirmationClaim {
        op,
        target_id: target,
        successor_id: successor,
        nonce_sha256,
        request_sha256: None,
    }
}

fn run_correct(
    h: &Handle,
    stream: &StreamKey,
    target: Uuid,
    body: &str,
) -> Result<humaux_adapters::memory_governance_repo::CorrectDone, ErrorCode> {
    let op = DestructiveOp::MemoryCorrect;
    let claim = mint_gov_claim(h, op, target, None);
    let request_id = Uuid::now_v7();
    let content = json!({"title": "M19 corrected", "key_claim": body});
    let bytes = serde_json::to_vec(&content).expect("serialize correction");
    h.rt.block_on(humaux_adapters::memory_governance_repo::correct_atomically(
        &h.runtime,
        humaux_adapters::postgres::commercial_write_quota(),
        &h.auth,
        humaux_adapters::memory_governance_repo::CorrectRequest {
            request_id,
            request_fingerprint: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            reservation_ttl: Duration::from_secs(30),
            target: MemoryId(target),
            content,
            payload_sha256: humaux_domain::evidence::payload_sha256(&bytes),
            stream: stream.clone(),
            claim,
            finished_audit: gov_audit(h, op, request_id, false).into(),
            undo_window: Duration::from_secs(86_400),
            consistency_token_ttl: Duration::from_secs(600),
            subjects: humaux_domain::subject::SubjectDeclaration::default(),
            affects: Vec::new(),
            mood_half_life: None,
        },
        &humaux_adapters::attribution_repo::AttributionLadder,
    ))
}

fn run_supersede(
    h: &Handle,
    stream: &StreamKey,
    target: Uuid,
    successor: Uuid,
) -> Result<humaux_adapters::memory_governance_repo::SupersedeOutcome, ErrorCode> {
    let op = DestructiveOp::MemorySupersede;
    let claim = mint_gov_claim(h, op, target, Some(successor));
    let request_id = Uuid::now_v7();
    h.rt.block_on(
        humaux_adapters::memory_governance_repo::supersede_atomically(
            &h.runtime,
            humaux_adapters::postgres::commercial_write_quota(),
            &h.auth,
            humaux_adapters::memory_governance_repo::SupersedeRequest {
                request_id,
                request_fingerprint: format!(
                    "{}{}",
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple()
                ),
                reservation_ttl: Duration::from_secs(30),
                target: MemoryId(target),
                successor: MemoryId(successor),
                stream: stream.clone(),
                claim,
                finished_audit: gov_audit(h, op, request_id, false).into(),
                undo_window: Duration::from_secs(86_400),
            },
        ),
    )
}

/// DOD-011: correction, supersession, and tombstone each produce exact active/history visibility.
#[test]
fn dod_011_correction_supersession_and_tombstone_lifecycle() {
    run_db_fixture::<Fixture, _>("dod_011_correction_supersession_tombstone", |mut h| {
        h.seed_current_entitlement_and_window(100_000);
        let world = seed(&mut h);
        let content = json!({"title": "M19 DOD-011", "key_claim": TOKEN});
        let to_correct = h
            .seed_workspace_visible_context_record_with_content(&content)
            .memory_id;
        let to_tombstone = h
            .seed_workspace_visible_context_record_with_content(&content)
            .memory_id;

        // 1) Correction creates a visible successor and marks the original superseded.
        let corrected = run_correct(&h, &world.key, to_correct, TOKEN).expect("correct succeeds");
        let corrected_id = corrected.new_memory_id.0;
        assert_ne!(corrected_id, to_correct);

        // 2) Supersession hides the target from active views while preserving history.
        run_supersede(&h, &world.key, world.gated, world.ctrl).expect("supersede succeeds");

        // 3) Tombstone removes the target from active, history, grep, and EXACT census views.
        let req = freeze(&h, to_tombstone, false);
        let claim = token(&mut h, &req, DeletionScopeKind::Memory, req.manifest_hash);
        accept(&h, &req, Some(&claim)).expect("tombstone accept succeeds");

        let active_expected = BTreeSet::from([world.ctrl, corrected_id]);
        assert_eq!(op_enumerate(&world, &h).ids, active_expected);
        assert_eq!(op_grep(&world, &h).ids, active_expected);
        assert_eq!(op_exact(&world, &h).ids, active_expected);

        let history = op_history(&world, &h).ids;
        assert!(history.contains(&world.ctrl) && history.contains(&corrected_id));
        assert!(
            history.contains(&world.gated),
            "superseded remains in history"
        );
        assert!(
            history.contains(&to_correct),
            "corrected original remains in history"
        );
        assert!(
            !history.contains(&to_tombstone),
            "tombstoned is absent even from history"
        );
    });
}

/// DOD-011 negative control: a tombstoned memory refuses both correction and supersession,
/// and a consumed tombstone confirm token cannot be replayed.
#[test]
fn dod_011_fault_tombstoned_memory_refuses_supersede_and_correction() {
    run_db_fixture::<Fixture, _>("dod_011_fault_tombstone_refusals", |mut h| {
        h.seed_current_entitlement_and_window(100_000);
        let world = seed(&mut h);
        let req = freeze(&h, world.gated, false);
        let claim = token(&mut h, &req, DeletionScopeKind::Memory, req.manifest_hash);
        accept(&h, &req, Some(&claim)).expect("tombstone accept");

        // Replaying the consumed confirm token must fail closed.
        assert!(
            accept(&h, &req, Some(&claim)).is_err(),
            "consumed tombstone confirm token must not replay"
        );

        let tenant_id = h.tenant_id;
        let before_count: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM private.memory_records WHERE tenant_id = $1",
                &[&tenant_id],
            )
            .expect("count memories")
            .get(0);

        // Neither supersede nor correct may mutate a tombstoned memory.
        assert_eq!(
            run_supersede(&h, &world.key, world.gated, world.ctrl).err(),
            Some(ErrorCode::Conflict)
        );
        assert_eq!(
            run_correct(&h, &world.key, world.gated, "should not write").err(),
            Some(ErrorCode::Conflict)
        );

        let after_count: i64 = h
            .admin
            .query_one(
                "SELECT count(*) FROM private.memory_records WHERE tenant_id = $1",
                &[&tenant_id],
            )
            .expect("count memories after refusals")
            .get(0);
        assert_eq!(before_count, after_count, "refused correction wrote no row");
    });
}
