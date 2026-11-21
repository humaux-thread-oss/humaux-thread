//! `adapters::context_repo::g8031_snapshot_tests` — G80-31 real double-read harness; no public production hooks.
//! Depends-on: crates=[humaux-application, humaux-domain, humaux-projection, humaux-retrieval, postgres, serde_json, sqlx, time, tokio, uuid]; services=[PostgreSQL(owner) r=[ops.outbox, private.evidence_objects, projection.stream_checkpoints] w=[control.memberships, control.users, ops.outbox, private.memory_records], PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::context_repo, adapters::postgres, adapters::remember, adapters::retrieve, adapters::tests::support::g8031_snapshot_fixture, application::recall_read, domain::error, domain::evidence, domain::identity, domain::ids, projection::serving, projection::stream, retrieval::handoff]
//! Called-by: [adapters::context_repo]
//! Invariants: [exporter stays alive; import precedes every read; complete token and bytes are checked]
//! Spec: ADR-0047; ADR-0050; Baseline §57.1
use super::ClosedFrozenReads;
use super::g8031_snapshot_fixture::{
    Fixture, authorization_for, budget, scope_for, seed_many, setup,
};
use crate::postgres::RuntimeDbPool;
use crate::remember::{RememberAccepted, RememberCommand, remember};
use crate::retrieve::initialize_fixture_token_keys;
use humaux_application::recall_read::{
    ContextAssemblyReadPort, ContextReadRequest, MaterializedContext, MaterializedItem,
};
use humaux_domain::error::ErrorCode;
use humaux_domain::evidence::{EvidenceOriginClass, payload_sha256};
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{Scope, UserId};
use humaux_projection::{serving::StreamFamily, stream::StreamKey};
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
        let user_id = f
            .admin
            .query_one(
                "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
                &[],
            )
            .expect("fixture user")
            .get(0);
        f.strict_user_id = Some(user_id);
        f.admin
            .execute(
                "INSERT INTO control.memberships(tenant_id,user_id,role,state)
                 VALUES ($1,$2,'member','ACTIVE')",
                &[&f.tenant_id, &user_id],
            )
            .expect("fixture membership");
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

    async fn write(&self, pool: &RuntimeDbPool, key: &StreamKey) -> RememberAccepted {
        let body = format!("strict context fixture {}", Uuid::new_v4());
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
                data_class: "INTERNAL".into(),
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
        pool.assemble_context(ContextReadRequest {
            authorization: &self.authorization,
            scope: &self.scope,
            budget: budget().into(),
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

    assert_eq!(
        f.admin
            .execute(
                "DELETE FROM ops.outbox WHERE tenant_id=$1 AND evidence_id=$2",
                &[&f.tenant_id, &earlier.evidence_id],
            )
            .expect("remove the earlier fixture anchor"),
        1
    );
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

fn hold_context_selector(f: &mut Fixture) -> i64 {
    let tenant = f.tenant_id;
    let name = format!("g80_context_proof_{}", tenant.simple());
    let lock = i64::from_be_bytes(tenant.as_bytes()[..8].try_into().expect("uuid prefix"));
    f.admin
        .batch_execute(&format!(
            "CREATE FUNCTION private.{name}() RETURNS boolean LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock({lock}); RETURN true; END; $$;
         CREATE POLICY {name} ON private.memory_records AS RESTRICTIVE FOR SELECT
           TO role_gateway USING (CASE WHEN tenant_id = '{tenant}'::uuid
             THEN private.{name}() ELSE true END)"
        ))
        .expect("install fixture-tenant selector barrier");
    f.direct_get_barrier = Some(name);
    f.admin
        .query_one("SELECT pg_advisory_lock($1)", &[&lock])
        .expect("hold selector barrier");
    lock
}

fn wait_for_context_selector(admin: &mut Client) -> Result<bool, postgres::Error> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if admin
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_locks waiting JOIN pg_locks held
                    ON waiting.locktype='advisory' AND waiting.classid=held.classid
                   AND waiting.objid=held.objid AND waiting.objsubid=held.objsubid
                 WHERE held.pid=pg_backend_pid() AND held.locktype='advisory'
                   AND held.granted AND NOT waiting.granted)",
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
fn strict_context_pg_proof_and_bodies_share_snapshot() {
    let Some(mut f) = setup() else { return };
    let ctx = StrictContext::new(&mut f);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let pool = rt.block_on(strict_gateway(&f.dsn));
    let token = rt.block_on(ctx.write(&pool, &ctx.key)).consistency_token;
    let memory_id = seed_many(&mut f, "ProjectConstraint", 1)[0];
    let lock = hold_context_selector(&mut f);
    let reader = rt.spawn(async move {
        let old = ctx.read(&pool, Some(&token), &ctx.family).await;
        let fresh = ctx.read(&pool, None, &ctx.family).await;
        pool.pool().close().await;
        [old, fresh]
    });
    let waited = wait_for_context_selector(&mut f.admin);
    let update = if matches!(waited, Ok(true)) {
        f.admin.execute(
            "UPDATE private.memory_records SET content='{\"fixture\":\"after proof\"}'::jsonb
                 WHERE tenant_id=$1 AND memory_id=$2",
            &[&f.tenant_id, &memory_id],
        )
    } else {
        Ok(0)
    };
    let unlock = f.admin.query_one("SELECT pg_advisory_unlock($1)", &[&lock]);
    let pair = rt.block_on(async { tokio::time::timeout(Duration::from_secs(15), reader).await });
    assert!(unlock.expect("release selector barrier").get::<_, bool>(0));
    assert!(
        waited.expect("observe PG lock wait"),
        "selector did not wait after proof"
    );
    assert_eq!(update.expect("commit a body change after proof"), 1);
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
        fresh_body["fixture"], "after proof",
        "new request must see the committed body"
    );
}
