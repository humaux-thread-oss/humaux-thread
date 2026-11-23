//! `adapters::context_repo::g8031_snapshot_tests` — G80-31 real double-read harness; no public production hooks.
//! Depends-on: crates=[humaux-application, humaux-domain, humaux-projection, humaux-retrieval, postgres, serde_json, sqlx, time, tokio, uuid]; services=[PostgreSQL(owner) r=[ops.outbox, private.evidence_objects, projection.stream_checkpoints], PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::context_repo, adapters::postgres, adapters::remember, adapters::retrieve, adapters::tests::support::g8031_snapshot_fixture, application::recall_read, domain::context, domain::error, domain::evidence, domain::identity, domain::ids, projection::serving, projection::stream, retrieval::envelope, retrieval::handoff]
//! Called-by: [adapters::context_repo]
//! Invariants: [exporter stays alive; import precedes every read; complete token and bytes are checked]
//! Spec: ADR-0047; ADR-0050; Baseline §57.1
use super::ClosedFrozenReads;
use super::g8031_snapshot_fixture::{
    Fixture, authorization_for, budget, scope_for, seed_for_evidence, seed_many, setup,
};
use crate::postgres::RuntimeDbPool;
use crate::remember::{RememberAccepted, RememberCommand, remember};
use crate::retrieve::initialize_fixture_token_keys;
use humaux_application::recall_read::{
    ContextAssemblyReadPort, ContextReadRequest, MaterializedContext, MaterializedItem,
    ProcessingState,
};
use humaux_domain::context::ContextBudget;
use humaux_domain::error::ErrorCode;
use humaux_domain::evidence::{EvidenceOriginClass, payload_sha256};
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{Scope, TaskId, UserId, WorkspaceId};
use humaux_projection::{serving::StreamFamily, stream::StreamKey};
use humaux_retrieval::envelope::build_projection_block;
use humaux_retrieval::handoff::{Handoff, assemble};
use postgres::{Client, NoTls};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use uuid::Uuid;

/// Each call opens and commits an independent real runtime transaction. The production
/// helper installs authorization GUCs and applies the usual tenant/RLS selectors.
async fn imported_read(dsn: &str, tenant: Uuid, snapshot: &str, import: bool) -> Handoff {
    // dep: PostgreSQL(role_gateway) — real runtime role connection.
    let pool = RuntimeDbPool::connect(dsn).await.expect("runtime pool");
    // dep: PostgreSQL(any) — independent caller-owned RR transaction.
    let mut tx = pool.pool().begin().await.expect("independent reader begin");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("reader RR before queries");
    // Server-produced snapshot ID, still validate before using SQL literal syntax.
    assert!(!snapshot.is_empty() && snapshot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
    if import {
        sqlx::query(&format!("SET TRANSACTION SNAPSHOT '{snapshot}'"))
            .execute(&mut *tx)
            .await
            .expect("snapshot import before first SELECT");
    }
    eprintln!("G8031 reader import={import} snapshot={snapshot} acknowledged before helper");
    let frozen =
        super::fetch_frozen_in_txn(&mut tx, &authorization_for(tenant), &scope_for(tenant))
            .await
            .expect("real production frozen read");
    let row: (String, i32, String, Option<String>) = sqlx::query_as(
        "SELECT pg_current_snapshot()::text, pg_backend_pid(), current_setting('server_version'), pg_current_xact_id_if_assigned()::text",
    ).fetch_one(&mut *tx).await.expect("reader identity receipt");
    eprintln!(
        "G8031 reader raw={} pid={} version={} xid={:?} hash={}",
        row.0, row.1, row.2, row.3, frozen.snapshot_token_sha256
    );
    tx.commit().await.expect("reader commit acknowledgement");
    let handoff = assemble(ClosedFrozenReads(frozen), budget());
    pool.pool().close().await;
    handoff
}

/// Migrated from the g80_31_handoff integration binary: two real independent reads,
/// now explicitly sharing the exporter snapshot even across a completed XID.
#[test]
fn same_snapshot_assembles_byte_identical_handoffs_with_the_constraint_present() {
    let Some(mut f) = setup() else { return };
    let constraint = seed_many(&mut f, "ProjectConstraint", 1)[0];
    let noise = seed_many(&mut f, "PrivateKnowledge", 200);
    let mut exporter = f.admin.transaction().expect("exporter begin");
    exporter
        .batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .expect("exporter RR");
    let snapshot: String = exporter
        .query_one("SELECT pg_export_snapshot()", &[])
        .expect("snapshot export")
        .get(0);
    let raw: String = exporter
        .query_one("SELECT pg_current_snapshot()::text", &[])
        .expect("exporter raw token")
        .get(0);
    eprintln!("G8031 exporter snapshot={snapshot} raw={raw} alive through both readers");
    let rt = tokio::runtime::Runtime::new().expect("rt");
    let h1 = rt.block_on(imported_read(&f.dsn, f.tenant_id, &snapshot, true));
    // Synchronous SQL receipts establish ordering, not wall-clock sleeps.
    let owner = std::env::var("HUMAUX_TEST_PG_DSN").expect("owner configured by setup");
    // dep: PostgreSQL(owner) — controlled XID allocator, no fixture-row mutation.
    let mut actor = Client::connect(&owner, NoTls).expect("controlled actor connection");
    let mut actor_tx = actor.transaction().expect("actor begin");
    let xid: String = actor_tx
        .query_one("SELECT pg_current_xact_id()::text", &[])
        .expect("explicit XID allocation")
        .get(0);
    actor_tx
        .commit()
        .expect("actor commit acknowledgement between reads");
    eprintln!("G8031 actor xid={xid} committed between independent readers; fixture untouched");
    // Both independent reads import the same still-live exported snapshot.
    let h2 = rt.block_on(imported_read(&f.dsn, f.tenant_id, &snapshot, true));
    exporter
        .commit()
        .expect("exporter release only after both readers commit");
    eprintln!("G8031 exporter released after second reader commit");
    // Full-token precondition, preserved before every byte/business assertion.
    assert_eq!(
        h1.snapshot_token_sha256, h2.snapshot_token_sha256,
        "G8031 imported snapshot token precondition"
    );

    // §57.1 Phase 8 前半：逐字节相同。
    assert_eq!(
        h1.canonical_bytes(),
        h2.canonical_bytes(),
        "同一快照两次装配必须逐字节相同（G80-31）"
    );
    assert_eq!(h1.sha256(), h2.sha256());

    // 后半（G25-1 的 e2e 面）：constraint 在，200 噪声一条都不进。
    let ids: Vec<String> = h1.mandatory.iter().map(|i| i.memory_id.clone()).collect();
    assert!(
        ids.contains(&constraint.to_string()),
        "ProjectConstraint 必须在 mandatory 里"
    );
    for n in &noise {
        assert!(
            !ids.contains(&n.to_string()),
            "PrivateKnowledge 噪声不得进 mandatory（选取是机械 authority 规则）"
        );
    }
    assert_eq!(h1.counts.mandatory_returned, 1);
    assert!(!h1.counts.overflow);
}

struct StrictContext {
    authorization: AuthorizationScope,
    scope: Scope,
    family: StreamFamily,
    key: StreamKey,
    reasoning_domain_id: Uuid,
}

impl StrictContext {
    fn new(f: &mut Fixture) -> Self {
        initialize_fixture_token_keys();
        let user_id = f.seed_strict_member();
        let mut scope = scope_for(f.tenant_id);
        scope.user_id = Some(UserId(user_id));
        let authorization = AuthorizationScope::new(
            scope.tenant_id,
            PrincipalId(user_id),
            scope.user_id,
            BoundedSet::new([]).expect("tenant fixture has no workspace"),
        );
        let family = StreamFamily::new(
            scope.tenant_id,
            "tenant",
            f.tenant_id,
            "knowledge",
            "ingest",
        );
        let key = family.with_version("v1");
        let reasoning_domain_id = f
            .admin
            .query_one(
                "SELECT reasoning_domain_id FROM private.evidence_objects WHERE evidence_id=$1",
                &[&f.evidence_id],
            )
            .expect("fixture reasoning domain")
            .get(0);
        Self {
            authorization,
            scope,
            family,
            key,
            reasoning_domain_id,
        }
    }

    fn in_workspace(f: &mut Fixture, workspace: Uuid) -> Self {
        let mut ctx = Self::new(f);
        let user = ctx.scope.user_id.expect("fixture user");
        f.grant_context_workspace(workspace, user.0);
        let workspace = WorkspaceId(workspace);
        ctx.scope.workspace_id = Some(workspace);
        ctx.authorization = AuthorizationScope::new(
            ctx.scope.tenant_id,
            PrincipalId(user.0),
            Some(user),
            BoundedSet::new([workspace]).expect("one authorized workspace"),
        );
        ctx.family = StreamFamily::new(
            ctx.scope.tenant_id,
            "workspace",
            workspace.0,
            "knowledge",
            "ingest",
        );
        ctx.key = ctx.family.with_version("v1");
        ctx
    }

    async fn write(&self, pool: &RuntimeDbPool, key: &StreamKey) -> RememberAccepted {
        let body = format!("strict context fixture {}", Uuid::new_v4());
        self.write_class(pool, key, "INTERNAL", &body).await
    }

    async fn write_class(
        &self,
        pool: &RuntimeDbPool,
        key: &StreamKey,
        data_class: &str,
        body: &str,
    ) -> RememberAccepted {
        remember(
            pool,
            RememberCommand {
                tenant_id: self.scope.tenant_id.0,
                authorization_user_id: self.scope.user_id.map(|user| user.0),
                scope_kind: key.scope_kind.clone(),
                scope_id: key.scope_id,
                domain: key.domain.clone(),
                projection_kind: key.projection_kind.clone(),
                projection_version: key.projection_version.clone(),
                consistency_token_expires_at: OffsetDateTime::now_utc() + Duration::from_secs(600),
                batch_id: None,
                payload_sha256: payload_sha256(body.as_bytes()),
                data_class: data_class.into(),
                origin_class: EvidenceOriginClass::DirectUserInput,
                origin_principal_id: None,
                origin_connector_id: None,
                visibility_class: "TENANT_SHARED".into(),
                visibility_user_id: None,
                visibility_workspace_id: None,
                reasoning_domain_id: self.reasoning_domain_id,
                occurred_at: None,
                event_kind: "USER_MESSAGE".into(),
                event_payload: serde_json::json!({"content": body}),
                subjects: Default::default(),
                affects: Vec::new(),
                mood_half_life: None,
            },
        )
        .await
        .expect("issue a real committed write receipt")
    }

    async fn read(
        &self,
        pool: &RuntimeDbPool,
        token: Option<&str>,
        family: &StreamFamily,
    ) -> Result<MaterializedContext, ErrorCode> {
        self.read_budget(pool, token, family, budget()).await
    }

    async fn read_budget(
        &self,
        pool: &RuntimeDbPool,
        token: Option<&str>,
        family: &StreamFamily,
        budget: ContextBudget,
    ) -> Result<MaterializedContext, ErrorCode> {
        pool.assemble_context(ContextReadRequest {
            authorization: &self.authorization,
            scope: &self.scope,
            budget: budget.into(),
            expected_family: family,
            validated_key: &family.with_version("v1"),
            consistency_token: token,
        })
        .await
    }
}

async fn strict_gateway(dsn: &str) -> RuntimeDbPool {
    // dep: PostgreSQL(role_gateway) — run the staged contract with the production read role.
    RuntimeDbPool::connect(dsn).await.expect("gateway")
}

fn assembled_ids(context: &MaterializedContext) -> Vec<Uuid> {
    context
        .bodies
        .items
        .iter()
        .map(|item| match item {
            MaterializedItem::Memory { memory_id, .. } => *memory_id,
            _ => panic!("the Context content lane must contain only Memory"),
        })
        .collect()
}

#[test]
fn strict_context_evidence_processing_is_independent_of_lifecycle_tickets() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let completed = rt.block_on(ctx.write_class(&pool, &ctx.key, "INTERNAL", "completed"));
    f.set_evidence_processing(completed.evidence_id, "DONE");
    f.seed_context_lifecycle_ticket(completed.evidence_id);
    let pending = rt.block_on(ctx.write_class(&pool, &ctx.key, "INTERNAL", "pending"));
    let result = rt
        .block_on(ctx.read(&pool, Some(&pending.consistency_token), &ctx.family))
        .expect("covered Context");
    assert_eq!(
        result
            .bodies
            .recent_evidence
            .iter()
            .map(|item| item.evidence_id)
            .collect::<Vec<_>>(),
        [pending.evidence_id],
        "FIX-773 completed Evidence with pending lifecycle work must be omitted"
    );
    assert_eq!(
        result.bodies.recent_evidence[0].processing_state,
        ProcessingState::Issued
    );
    assert_eq!(
        result.bodies.recent_evidence[0].payload,
        serde_json::json!({"content":"pending"})
    );
    assert!(assembled_ids(&result).is_empty());
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_evidence_processing_ignores_pending_lifecycle_state() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let processing = rt.block_on(ctx.write_class(&pool, &ctx.key, "INTERNAL", "processing"));
    f.set_evidence_processing(processing.evidence_id, "PROCESSING");
    f.seed_context_lifecycle_ticket(processing.evidence_id);
    let later = rt.block_on(ctx.write(&pool, &ctx.key));
    let result = rt
        .block_on(ctx.read(&pool, Some(&later.consistency_token), &ctx.family))
        .expect("covered Context");
    let evidence = &result.bodies.recent_evidence;
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[1].evidence_id, processing.evidence_id);
    assert_eq!(
        evidence[1].processing_state,
        ProcessingState::Processing,
        "FIX-773 actual processing state must come from Evidence intake"
    );
    assert_eq!(
        evidence[1].payload,
        serde_json::json!({"content":"processing"})
    );
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_evidence_processing_preserves_correction_memory() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let correction = rt.block_on(ctx.write(&pool, &ctx.key));
    // A correction writes Memory immediately and has only a lifecycle carrier.
    f.model_context_correction(correction.evidence_id);
    let replacement = seed_for_evidence(&mut f, correction.evidence_id, "UserCorrection", 1)[0];
    let token = Some(correction.consistency_token.as_str());
    let active = rt
        .block_on(ctx.read(&pool, token, &ctx.family))
        .expect("correction");
    assert_eq!(assembled_ids(&active), [replacement]);
    assert!(active.bodies.recent_evidence.is_empty());
    f.archive_context_memory(replacement);
    let archived = rt
        .block_on(ctx.read(&pool, token, &ctx.family))
        .expect("archived correction");
    assert!(assembled_ids(&archived).is_empty());
    assert!(
        archived.bodies.recent_evidence.is_empty(),
        "FIX-773 archived correction must not fall back to raw Evidence"
    );
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_evidence_processing_respects_original_tombstone() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let revoked = rt.block_on(ctx.write(&pool, &ctx.key));
    f.seed_context_lifecycle_ticket(revoked.evidence_id);
    f.tombstone_context_intake(revoked.evidence_id);
    let live = rt.block_on(ctx.write(&pool, &ctx.key));
    let result = rt
        .block_on(ctx.read(&pool, Some(&live.consistency_token), &ctx.family))
        .expect("tombstone proves suppression");
    assert_eq!(
        result
            .bodies
            .recent_evidence
            .iter()
            .map(|item| item.evidence_id)
            .collect::<Vec<_>>(),
        [live.evidence_id],
        "FIX-773 original tombstone suppresses raw Evidence despite a pending lifecycle ticket"
    );
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_evidence_processing_preserves_unequal_tenant_counts() {
    let Some(mut first) = setup() else { return };
    let mut second = first.additional_context_tenant();
    let a = StrictContext::new(&mut first);
    let b = StrictContext::new(&mut second);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&first.dsn));
    let a1 = rt.block_on(a.write(&pool, &a.key));
    first.set_evidence_processing(a1.evidence_id, "DONE");
    let a2 = rt.block_on(a.write(&pool, &a.key));
    let b1 = rt.block_on(b.write(&pool, &b.key));
    let b2 = rt.block_on(b.write(&pool, &b.key));
    for (ctx, token, ids) in [
        (&a, &a2.consistency_token, vec![a2.evidence_id]),
        (
            &b,
            &b2.consistency_token,
            vec![b2.evidence_id, b1.evidence_id],
        ),
    ] {
        let actual = rt
            .block_on(ctx.read(&pool, Some(token), &ctx.family))
            .expect("tenant Context");
        assert_eq!(
            actual
                .bodies
                .recent_evidence
                .iter()
                .map(|item| item.evidence_id)
                .collect::<Vec<_>>(),
            ids,
            "FIX-773 independent Evidence identities and unequal counts per tenant"
        );
    }
    assert_eq!(
        rt.block_on(a.read(&pool, Some(&b2.consistency_token), &a.family))
            .err(),
        Some(ErrorCode::Forbidden)
    );
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_assembly_shares_budget_and_preserves_handoff() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let mandatory = seed_many(&mut f, "ProjectConstraint", 1)[0];
    let distilled = rt.block_on(ctx.write(&pool, &ctx.key));
    let memory = seed_for_evidence(&mut f, distilled.evidence_id, "PrivateKnowledge", 1)[0];
    let latest = rt.block_on(ctx.write_class(&pool, &ctx.key, "INTERNAL", "recent"));
    let token = Some(latest.consistency_token.as_str());

    let wide = rt
        .block_on(ctx.read(&pool, token, &ctx.family))
        .expect("strict wide");
    assert_eq!(assembled_ids(&wide), [mandatory, memory]);
    let [recent] = wide.bodies.recent_evidence.as_slice() else {
        panic!("only the unmaterialized Evidence belongs in recent_evidence")
    };
    assert_eq!(recent.evidence_id, latest.evidence_id);
    assert_eq!(recent.processing_state, ProcessingState::Issued);
    assert_eq!(recent.payload, serde_json::json!({"content":"recent"}));
    assert_eq!(wide.handoff.mandatory.len(), 1);
    assert_eq!(wide.handoff.mandatory[0].memory_id, mandatory.to_string());
    assert!(wide.handoff.pinned.is_empty());
    assert!(!wide.supplements_truncated());

    // The frozen row costs 7 tokens in PostgreSQL. The supplemental bodies cost 5 and 7.
    // With 7 left they each fit alone, but they cannot share the result.
    let tight = ContextBudget::new(14, 7).expect("fixture budget");
    let tight = rt
        .block_on(ctx.read_budget(&pool, token, &ctx.family, tight))
        .expect("strict tight");
    assert_eq!(
        assembled_ids(&tight),
        [mandatory],
        "supplements share the remaining budget"
    );
    assert_eq!(
        tight.bodies.recent_evidence[0].evidence_id,
        latest.evidence_id
    );
    assert!(tight.supplements_truncated());
    let overflow = ContextBudget::new(6, 6).expect("overflow budget");
    let overflow = rt
        .block_on(ctx.read_budget(&pool, token, &ctx.family, overflow))
        .expect("strict overflow");
    assert!(overflow.handoff.counts.overflow);
    assert!(assembled_ids(&overflow).is_empty());
    assert!(overflow.bodies.recent_evidence.is_empty());
    assert!(!overflow.supplements_truncated());
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_grounding_covers_only_returned_recent_memory() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let mut memory_ids = Vec::new();
    let mut receipt = None;
    for (mode, version) in [
        ("LIVE", None),
        ("LIVE", Some("fixture-v1")),
        ("SNAPSHOT", None),
    ] {
        let ticket = rt.block_on(ctx.write(&pool, &ctx.key));
        let memory = seed_for_evidence(&mut f, ticket.evidence_id, "PrivateKnowledge", 1)[0];
        f.set_context_grounding_edge(memory, ticket.evidence_id, mode, version);
        memory_ids.push(memory);
        receipt = Some(ticket.consistency_token);
    }
    let wide = rt
        .block_on(ctx.read(&pool, receipt.as_deref(), &ctx.family))
        .expect("strict recent Memory");
    memory_ids.reverse();
    assert_eq!(assembled_ids(&wide), memory_ids);
    assert_eq!(wide.grounding.recheck_required, 1);
    assert_eq!(wide.grounding.revokes_current_truth_assumption, 1);
    assert_eq!(wide.grounding.not_judged, 1);
    assert_eq!(wide.grounding.current, 1);
    assert!(wide.handoff.mandatory.is_empty());
    assert!(wide.handoff.pinned.is_empty());
    assert!(wide.handoff.needs_verification.is_empty());
    assert!(wide.handoff.not_judged.is_empty());

    let tight = ContextBudget::new(7, 7).expect("one recent Memory fits");
    let tight = rt
        .block_on(ctx.read_budget(&pool, receipt.as_deref(), &ctx.family, tight))
        .expect("strict clipped recent Memory");
    assert_eq!(assembled_ids(&tight), memory_ids[..1]);
    assert!(tight.supplements_truncated());
    assert_eq!(tight.grounding.current, 1);
    assert_eq!(tight.grounding.not_judged, 0);
    assert_eq!(tight.grounding.recheck_required, 0);
    assert_eq!(tight.grounding.revokes_current_truth_assumption, 0);
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_assembly_omits_gated_evidence_entirely() {
    let Some(mut f) = setup() else { return };
    let workspace = f.seed_context_workspace();
    let other_workspace = f.seed_context_workspace();
    let mut ctx = StrictContext::in_workspace(&mut f, workspace);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    // The authorized body and each disallowed body fit alone. Any newer decoy
    // charged to the shared supplemental budget would crowd the allowed body out.
    let budget = ContextBudget::new(5, 5).expect("one small body");
    let [
        allowed,
        foreign,
        withheld,
        secret,
        cross_workspace,
        unlinked,
    ] = [
        ("INTERNAL", "allow"),
        ("INTERNAL", "other"),
        ("INTERNAL", "withheld"),
        ("SECRET_MATERIAL", "secret"),
        ("INTERNAL", "cross"),
        ("INTERNAL", "unlinked"),
    ]
    .map(|(class, body)| rt.block_on(ctx.write_class(&pool, &ctx.key, class, body)));
    let task = f.associate_context_task(
        workspace,
        &[
            allowed.evidence_id,
            withheld.evidence_id,
            secret.evidence_id,
        ],
    );
    let other = f.associate_context_task(workspace, &[foreign.evidence_id]);
    let cross = f.associate_context_task(other_workspace, &[cross_workspace.evidence_id]);
    f.withhold_context_body(withheld.evidence_id);
    let token = Some(unlinked.consistency_token.as_str());
    for (task, expected) in [
        (task, vec![allowed.evidence_id]),
        (other, vec![foreign.evidence_id]),
        (cross, Vec::new()),
    ] {
        ctx.scope.task_id = Some(TaskId(task));
        let result = rt
            .block_on(ctx.read_budget(&pool, token, &ctx.family, budget))
            .expect("scoped task context");
        let actual: Vec<_> = result
            .bodies
            .recent_evidence
            .iter()
            .map(|entry| entry.evidence_id)
            .collect();
        assert_eq!(
            actual, expected,
            "only the authorized workspace/task body fits"
        );
        assert!(assembled_ids(&result).is_empty());
        assert!(
            !result.supplements_truncated(),
            "gates do not consume the narrow budget"
        );
    }
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_assembly_separates_terminal_lag_from_diagnostics() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let accepted = rt.block_on(ctx.write(&pool, &ctx.key));
    let token = Some(accepted.consistency_token.as_str());
    f.age_context_ticket();
    let strict = rt
        .block_on(ctx.read(&pool, token, &ctx.family))
        .expect("old ticket with proven coverage succeeds");
    assert_eq!(
        strict.bodies.recent_evidence[0].evidence_id,
        accepted.evidence_id
    );
    assert_projection_lag_diagnostics(&strict);
    f.remove_strict_anchor(accepted.evidence_id);
    assert_eq!(
        rt.block_on(ctx.read(&pool, token, &ctx.family)).err(),
        Some(ErrorCode::ProjectionLag),
        "unproven strict receipt is a terminal error with no successful assembly"
    );
    let permissive = rt
        .block_on(ctx.read(&pool, None, &ctx.family))
        .expect("permissive lag returns context");
    assert!(permissive.bodies.recent_evidence.is_empty());
    assert_projection_lag_diagnostics(&permissive);
    rt.block_on(pool.pool().close());
}

fn assert_projection_lag_diagnostics(result: &MaterializedContext) {
    let age = result
        .ledger
        .points()
        .oldest_pending_age_secs
        .expect("pending age");
    assert!(age >= 60, "fixture independently owes projection work");
    let lag = |threshold| {
        build_projection_block(&result.ledger, None, Duration::from_secs(threshold))
            .degradations
            .into_iter()
            .any(|code| code.line_format() == "PROJECTION_LAG")
    };
    assert!(!lag(age));
    assert!(lag(age - 1));
}

#[test]
fn strict_context_pg_requires_original_anchor_through_issued_sequence() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let earlier = rt.block_on(ctx.write(&pool, &ctx.key));
    let latest = rt.block_on(ctx.write(&pool, &ctx.key));
    let token = Some(latest.consistency_token.as_str());

    let sequence: Vec<i64> = f
        .admin
        .query(
            "SELECT stream_seq FROM ops.outbox WHERE tenant_id=$1 ORDER BY stream_seq",
            &[&f.tenant_id],
        )
        .expect("independent outbox witness")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(sequence, [1, 2]);
    let served: bool = f
        .admin
        .query_one(
            "SELECT serving FROM projection.stream_checkpoints WHERE tenant_id=$1",
            &[&f.tenant_id],
        )
        .expect("read stream serving state")
        .get(0);
    assert!(!served, "strict proof must run without a serving index");
    assert!(rt.block_on(ctx.read(&pool, token, &ctx.family)).is_ok());

    f.remove_strict_anchor(earlier.evidence_id);
    assert_eq!(
        rt.block_on(ctx.read(&pool, token, &ctx.family)).err(),
        Some(ErrorCode::ProjectionLag),
        "an exact token anchor alone does not prove the preceding original slot",
    );
    assert!(rt.block_on(ctx.read(&pool, None, &ctx.family)).is_ok());
    rt.block_on(pool.pool().close());
}

#[test]
fn strict_context_pg_receipt_cannot_select_another_family() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let other = StreamFamily::new(
        ctx.scope.tenant_id,
        "tenant",
        f.tenant_id,
        "other",
        "ingest",
    );
    let receipt = rt.block_on(ctx.write(&pool, &other.with_version("v1")));
    let token = Some(receipt.consistency_token.as_str());
    rt.block_on(ctx.write(&pool, &ctx.key));
    assert!(
        rt.block_on(ctx.read(&pool, token, &other)).is_ok(),
        "receipt is valid in its own family"
    );
    assert_eq!(
        rt.block_on(ctx.read(&pool, token, &ctx.family)).err(),
        Some(ErrorCode::Forbidden),
        "the route family must be independent of the receipt",
    );
    assert_eq!(
        rt.block_on(ctx.read(&pool, Some("malformed"), &ctx.family))
            .err(),
        Some(ErrorCode::InvalidInput),
    );
    rt.block_on(pool.pool().close());
}

fn hold_context_proof(f: &mut Fixture) -> i64 {
    let tenant = f.tenant_id;
    let name = format!("g80_context_proof_{}", tenant.simple());
    let lock = i64::from_be_bytes(tenant.as_bytes()[..8].try_into().expect("uuid prefix"));
    f.admin
        .batch_execute(&format!(
            "CREATE FUNCTION private.{name}() RETURNS boolean LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock({lock}); RETURN true; END; $$;
         CREATE POLICY {name} ON ops.outbox AS RESTRICTIVE FOR SELECT
           TO role_gateway USING (CASE WHEN tenant_id = '{tenant}'::uuid
             THEN private.{name}() ELSE true END)"
        ))
        .expect("install fixture-tenant proof barrier");
    f.strict_proof_barrier = Some(name);
    f.admin
        .query_one("SELECT pg_advisory_lock($1)", &[&lock])
        .expect("hold proof barrier");
    lock
}

fn wait_for_context_proof(admin: &mut Client) -> Result<bool, postgres::Error> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if admin
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_locks waiting JOIN pg_locks held
                    ON waiting.locktype='advisory' AND waiting.classid=held.classid
                   AND waiting.objid=held.objid AND waiting.objsubid=held.objsubid
                 JOIN pg_stat_activity actor ON actor.pid=waiting.pid
                 WHERE held.pid=pg_backend_pid() AND held.locktype='advisory'
                   AND held.granted AND NOT waiting.granted
                   AND position('LEFT JOIN ops.outbox ob' in actor.query) > 0)",
                &[],
            )?
            .get(0)
        {
            return Ok(true);
        }
        std::thread::yield_now();
    }
    Ok(false)
}

#[test]
fn strict_context_evidence_processing_is_pinned_by_proof() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let write = rt.block_on(ctx.write(&pool, &ctx.key));
    let lock = hold_context_proof(&mut f);
    let reader = rt.spawn(async move {
        let token = Some(write.consistency_token.as_str());
        let old = ctx.read(&pool, token, &ctx.family).await;
        let fresh = ctx.read(&pool, token, &ctx.family).await;
        pool.pool().close().await;
        [old, fresh]
    });
    let waited = wait_for_context_proof(&mut f.admin);
    if matches!(waited, Ok(true)) {
        f.set_evidence_processing(write.evidence_id, "DONE");
    }
    let unlock = f.admin.query_one("SELECT pg_advisory_unlock($1)", &[&lock]);
    let pair = rt.block_on(async { tokio::time::timeout(Duration::from_secs(15), reader).await });
    assert!(unlock.expect("release proof barrier").get::<_, bool>(0));
    assert!(
        waited.expect("observe PG lock wait"),
        "proof must pin a snapshot before settle"
    );
    let [old, fresh] = pair
        .expect("bounded reads")
        .expect("reader task")
        .map(|result| result.expect("covered Context"));
    assert_eq!(
        old.bodies
            .recent_evidence
            .first()
            .map(|item| item.evidence_id),
        Some(write.evidence_id),
        "FIX-773 in-flight state must use the snapshot pinned by proof"
    );
    assert!(
        fresh.bodies.recent_evidence.is_empty(),
        "a fresh request sees settlement"
    );
}

#[test]
fn strict_context_pg_proof_and_bodies_share_snapshot() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let token = rt.block_on(ctx.write(&pool, &ctx.key)).consistency_token;
    let memory_id = seed_many(&mut f, "ProjectConstraint", 1)[0];
    let lock = hold_context_proof(&mut f);
    let reader = rt.spawn(async move {
        let old = ctx.read(&pool, Some(&token), &ctx.family).await;
        let fresh = ctx.read(&pool, None, &ctx.family).await;
        pool.pool().close().await;
        [old, fresh]
    });
    // The body changes after the proof has taken its snapshot and before selectors run.
    let waited = wait_for_context_proof(&mut f.admin);
    let update = if matches!(waited, Ok(true)) {
        f.update_strict_body(memory_id)
    } else {
        Ok(0)
    };
    let unlock = f.admin.query_one("SELECT pg_advisory_unlock($1)", &[&lock]);
    let pair = rt.block_on(async { tokio::time::timeout(Duration::from_secs(15), reader).await });
    assert!(unlock.expect("release proof barrier").get::<_, bool>(0));
    assert!(
        waited.expect("observe PG lock wait"),
        "interval proof did not reach the outbox barrier"
    );
    assert_eq!(
        update.expect("commit a body change while proof is paused"),
        1
    );
    let results = pair.expect("bounded snapshot read").expect("reader task");

    let [old_body, fresh_body] = results.map(|result| {
        let result = result.expect("same-snapshot Context assembly");
        assert_eq!(
            result.handoff.snapshot_token_sha256,
            result.bodies.snapshot.snapshot_token_sha256
        );
        let [
            MaterializedItem::Memory {
                memory_id: id,
                content,
            },
        ] = result.bodies.items.as_slice()
        else {
            panic!("expected exactly the fixture constraint")
        };
        assert_eq!(*id, memory_id);
        content.clone()
    });
    assert_eq!(
        old_body["fixture"], "g80_31_handoff",
        "body must use the snapshot pinned by proof"
    );
    assert_eq!(
        fresh_body["fixture"], "during proof",
        "new request must see the committed body"
    );
}
