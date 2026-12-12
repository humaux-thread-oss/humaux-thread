//! `adapters::tests::memory_evidence_grounding` — T-card integration test for
//!   `migrations/0100_memory_evidence_grounding.sql` — §8.8's two per-edge columns on `private.memory_evidence`,
//!   against a real Postgres.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-retrieval, humaux-testkit, postgres, serde_json, sqlx, tokio, uuid]; services=[PostgreSQL(owner)
//!   r=[ops.jobs] w=[control.memberships, control.private_reasoning_domains, control.tenants, control.users,
//!   control.workspace_memberships, control.workspaces, ops.jobs, ops.scheduler_leases, private.events, private.evidence_objects,
//!   private.memory_evidence, private.memory_records], PostgreSQL(role_gateway)]; env=[HUMAUX_TEST_PG_DSN, HUMAUX_ROLE_PASSWORD_GATEWAY]; modules=[adapters::memory_repo, adapters::postgres, adapters::scheduler, application::recall_read, domain::authority, domain::error, domain::grounding, domain::identity, domain::ids, humaux-testkit, projection::serving, retrieval::envelope]
//! Called-by: [cargo-test]
//! Invariants: [a default-written memory_evidence edge reads back LIVE with no version and derives RECHECK_REQUIRED,
//!   never CURRENT; the DB CHECK literals equal the Rust closed set (§78.2); an isolation setup failure is a fixture
//!   error]
//! Spec: Baseline §8.8; §78.2; §79.2
//!
//! Three things only a live DB can settle, none of which `domain::grounding`'s own
//! `#[cfg(test)]` fixtures A–H can see (they compare compiled Rust against compiled Rust):
//!
//! 1. **The DEFAULT's semantics, not just its value.** Every `INSERT INTO
//!    private.memory_evidence` in this tree still lists only `(memory_id, evidence_id, role)`,
//!    so today's writers get the column's default. That row must read back as a LIVE edge with
//!    no recorded version, and *that pair* must derive `RECHECK_REQUIRED` — the grounding debt
//!    §8.8 wants for a row that cannot prove it is still on the same source version — never a
//!    free `CURRENT`.
//! 2. **§78.2 DB-vs-Rust reconciliation.** The CHECK's literal set vs
//!    [`GroundingMode`]'s variants, pulled from `pg_get_constraintdef` so a migration drifting
//!    the constraint out from under the Rust enum is caught. Same shape as
//!    `disclosure_ledger.rs::wire_strings_match_live_db_check_constraints`.
//! 3. **That the CHECK actually bites**, rather than merely appearing in the catalog.
//!
//! Three-state skip (§79.2): no DSN, unreachable DB, or migration 0100 not applied each print
//! a visible SKIP naming the missing object — none of them passes silently.

use std::{collections::BTreeMap, num::NonZeroU32};

use humaux_adapters::{
    memory_repo::{
        GROUNDING_RECHECK_JOB, GroundingCensus, LiveGroundingEdge, LiveGroundingScan,
        grounding_census_in_txn, live_grounding_edges_in_txn,
    },
    postgres::RuntimeDbPool,
    scheduler::{DueTick, EnqueueOutcome, claim_and_enqueue_batch},
};
use humaux_application::recall_read::{MemoryGetTarget, materialize_memory_get_frontier_target};
use humaux_domain::{
    authority::MemoryId,
    error::ErrorCode,
    grounding::{
        EdgeOutcome, GroundingEdge, GroundingInputs, GroundingMode, GroundingResolveError,
        GroundingStateKind, GroundingVersionToken, derive_grounding_state,
    },
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{Scope, TenantId, UserId, WorkspaceId},
};
use humaux_projection::serving::StreamFamily;
use humaux_retrieval::envelope::GroundingBlock;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, role_login_dsn, run_db_fixture};
use postgres::{Client, NoTls};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "support/governance_ops.rs"]
mod governance_ops;

/// The DB wire value for one [`GroundingMode`]. Exhaustive `match` on purpose: it is the one
/// place a fourth Rust variant breaks the build, forcing whoever adds it to also extend
/// [`ALL_MODES`] and ship the migration that widens the CHECK.
///
/// SCREAMING_SNAKE per §8.8's own state definitions and §11.10's census sentence ("重新
/// resolve 所有 `LIVE` grounding edge"); migration 0100 carries the same reasoning.
fn wire(mode: GroundingMode) -> &'static str {
    match mode {
        GroundingMode::Live => "LIVE",
        GroundingMode::Snapshot => "SNAPSHOT",
        GroundingMode::Immutable => "IMMUTABLE",
    }
}

/// Every variant of [`GroundingMode`] — the Rust side of the §78.2 comparison below.
const ALL_MODES: [GroundingMode; 3] = [
    GroundingMode::Live,
    GroundingMode::Snapshot,
    GroundingMode::Immutable,
];

/// Inverse of [`wire`]. Panics on an unknown value rather than defaulting: a row carrying a
/// mode this build does not know about is precisely the drift the §78.2 test guards, and
/// silently coercing it to `Live` would hide that at the one place it becomes observable.
fn mode_from_wire(raw: &str) -> GroundingMode {
    ALL_MODES
        .into_iter()
        .find(|m| wire(*m) == raw)
        .unwrap_or_else(|| panic!("unknown grounding_mode wire value in DB: {raw:?}"))
}

struct Handle {
    admin: Client,
    tenant_id: Uuid,
    reasoning_domain_id: Uuid,
    evidence_id: Uuid,
    memory_id: Uuid,
    census_users: Vec<Uuid>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // Best-effort cleanup (repo CLAUDE.md hard rule ④), same shape as
        // `processing_runs_fingerprint_rerun.rs`'s `Handle::drop`. `memory_evidence` rows go
        // with their Memory (`ON DELETE CASCADE`, 0004③).
        // Card-31 pattern (card 33 leak fix): the seeded PRIMARY memory_evidence link
        // enqueues a DERIVED_* job (0164 trigger). Jobs go first, in one batch with the data rows, and
        // a failure is printed; the tenant row goes in a separate best-effort batch, so a refused tenant
        // delete (append-only audit rows, a missed child table) can no longer roll the job delete back.
        if let Err(error) = self.admin.batch_execute(&format!(
            "DELETE FROM ops.jobs WHERE tenant_id = '{0}'; \
             DELETE FROM private.memory_records WHERE tenant_id = '{0}'; \
             DELETE FROM private.events WHERE event_id IN \
               (SELECT evidence_id FROM private.evidence_objects WHERE tenant_id = '{0}'); \
             DELETE FROM private.evidence_objects WHERE tenant_id = '{0}'; \
             DELETE FROM control.private_reasoning_domains WHERE tenant_id = '{0}';",
            self.tenant_id,
        )) {
            eprintln!(
                "memory_evidence_grounding cleanup failed for tenant {}: {error}",
                self.tenant_id
            );
        }
        if !self.census_users.is_empty() {
            let cleanup = self.admin.batch_execute(&format!(
                "DELETE FROM control.workspaces WHERE tenant_id = '{0}';
                 DELETE FROM control.memberships WHERE tenant_id = '{0}';",
                self.tenant_id,
            ));
            if let Err(error) = cleanup.and_then(|()| {
                self.admin.execute(
                    "DELETE FROM control.users WHERE user_id = ANY($1)",
                    &[&self.census_users],
                )
            }) {
                eprintln!("D07 scope cleanup failed for {}: {error}", self.tenant_id);
            }
        }
        let _ = self.admin.batch_execute(&format!(
            "DELETE FROM control.tenants WHERE tenant_id = '{0}';
             DELETE FROM ops.scheduler_leases WHERE schedule_id = '{1}';",
            self.tenant_id,
            d07_schedule_id(self.tenant_id),
        ));
    }
}

struct MemoryEvidenceGroundingFixture;

impl DbIntegrationFixture for MemoryEvidenceGroundingFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — opens the admin fixture connection on HUMAUX_TEST_PG_DSN
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;

        let migrated: bool = admin
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
                   WHERE table_schema = 'private' AND table_name = 'memory_evidence' \
                     AND column_name = 'grounding_mode')",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !migrated {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "private.memory_evidence.grounding_mode does not exist (migration \
                 0100_memory_evidence_grounding not applied) — run `cargo xtask migrate` \
                 against HUMAUX_TEST_PG_DSN first"
                    .to_string(),
            ));
        }

        seed(admin).map_err(DbFixtureSkipReason::IsolationSetupFailed)
    }
}

fn seed(mut admin: Client) -> Result<Handle, String> {
    let tenant_id: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
            &[&"memory_evidence_grounding.rs throwaway tenant"],
        )
        .map_err(|e| e.to_string())?
        .get(0);
    let reasoning_domain_id: Uuid = admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains (tenant_id, name) \
             VALUES ($1, 'memory_evidence_grounding.rs domain') RETURNING reasoning_domain_id",
            &[&tenant_id],
        )
        .map_err(|e| e.to_string())?
        .get(0);
    let evidence_id = seed_evidence(&mut admin, tenant_id, reasoning_domain_id)?;
    let memory_id = seed_memory(&mut admin, tenant_id, evidence_id)?;
    Ok(Handle {
        admin,
        tenant_id,
        reasoning_domain_id,
        evidence_id,
        memory_id,
        census_users: Vec::new(),
    })
}

fn seed_evidence(
    admin: &mut Client,
    tenant_id: Uuid,
    reasoning_domain_id: Uuid,
) -> Result<Uuid, String> {
    let evidence_id: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects \
               (tenant_id, evidence_kind, payload_sha256, data_class, origin_class, \
                visibility_class, reasoning_domain_id) \
             VALUES ($1, 'EVENT', $2, 'INTERNAL', 'DirectUserInput', 'TENANT_SHARED', $3) \
             RETURNING evidence_id",
            &[&tenant_id, &vec![0u8; 32], &reasoning_domain_id],
        )
        .map_err(|e| e.to_string())?
        .get(0);
    admin
        .execute(
            "INSERT INTO private.events (event_id, event_kind, payload) \
             VALUES ($1, 'USER_MESSAGE', '{}'::jsonb)",
            &[&evidence_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(evidence_id)
}

fn seed_memory(admin: &mut Client, tenant_id: Uuid, evidence_id: Uuid) -> Result<Uuid, String> {
    // §8.6's orphan-Memory check is DEFERRABLE INITIALLY DEFERRED — the link must land in the
    // *same* transaction as the Memory, which per-statement autocommit would not give.
    let mut txn = admin.transaction().map_err(|e| e.to_string())?;
    let memory_id: Uuid = txn
        .query_one(
            "INSERT INTO private.memory_records \
               (tenant_id, memory_type, content, visibility_class, \
                authority_class, confidence, status, asserted_at) \
             VALUES ($1, 'NOTE', '{}'::jsonb, 'TENANT_SHARED', \
                     'PrivateKnowledge', 0.9, 'active', now()) \
             RETURNING memory_id",
            &[&tenant_id],
        )
        .map_err(|e| e.to_string())?
        .get(0);
    txn.execute(
        "INSERT INTO private.memory_evidence (memory_id, evidence_id, role) \
         VALUES ($1, $2, 'PRIMARY')",
        &[&memory_id, &evidence_id],
    )
    .map_err(|e| e.to_string())?;
    txn.commit().map_err(|e| e.to_string())?;

    Ok(memory_id)
}

/// Reads one edge back as `domain::grounding` sees it.
fn read_edge(handle: &mut Handle, role: &str, outcome: EdgeOutcome) -> GroundingEdge {
    let row = handle
        .admin
        .query_one(
            "SELECT grounding_mode, recorded_version FROM private.memory_evidence \
             WHERE memory_id = $1 AND evidence_id = $2 AND role = $3",
            &[&handle.memory_id, &handle.evidence_id, &role],
        )
        .expect("read back the seeded grounding edge");
    let mode_raw: String = row.get(0);
    let recorded: Option<String> = row.get(1);
    GroundingEdge {
        mode: mode_from_wire(&mode_raw),
        recorded_version: recorded.map(GroundingVersionToken::new),
        outcome,
    }
}

/// An edge written by today's writers — which name no grounding column at all — must come back
/// LIVE with no recorded version, and derive `RECHECK_REQUIRED`: §8.8 does not let a row that
/// cannot prove it is still on the same source version keep the current-truth assumption.
///
/// The `SNAPSHOT`/`IMMUTABLE` defaults this rules out would have gone the other way — excluded
/// from the derivation entirely, hence vacuously `CURRENT` for every legacy edge.
#[test]
fn default_edge_is_live_without_version_and_derives_recheck_required() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "default_edge_is_live_without_version_and_derives_recheck_required",
        |mut handle| {
            let resolved = EdgeOutcome::Resolved(GroundingVersionToken::new("whatever-head-is"));
            let edge = read_edge(&mut handle, "PRIMARY", resolved.clone());

            assert_eq!(edge.mode, GroundingMode::Live, "0100's DEFAULT is 'LIVE'");
            assert_eq!(
                edge.recorded_version, None,
                "a pre-0100 / grounding-unaware writer records no version token"
            );
            assert_eq!(
                derive_grounding_state(GroundingInputs::Edges(&[edge])).kind(),
                GroundingStateKind::RecheckRequired,
                "LIVE + no recorded version must be grounding debt, not a free CURRENT (§8.8)"
            );

            // Positive control: once a version is recorded and the resolver returns the same
            // token, the very same row derives CURRENT — without this, an implementation that
            // answered RECHECK_REQUIRED unconditionally would pass the assertion above.
            handle
                .admin
                .execute(
                    "UPDATE private.memory_evidence SET recorded_version = 'whatever-head-is' \
                     WHERE memory_id = $1 AND evidence_id = $2 AND role = 'PRIMARY'",
                    &[&handle.memory_id, &handle.evidence_id],
                )
                .expect("record a version token on the seeded edge");
            let rebound = read_edge(&mut handle, "PRIMARY", resolved);
            assert_eq!(
                rebound.recorded_version,
                Some(GroundingVersionToken::new("whatever-head-is")),
                "recorded_version round-trips as an opaque string"
            );
            assert_eq!(
                derive_grounding_state(GroundingInputs::Edges(&[rebound])).kind(),
                GroundingStateKind::Current
            );
        },
    );
}

/// §78.2 DB-vs-Rust contract: the CHECK's literal set is [`GroundingMode`]'s variant set.
/// Order-independent — the clause's literal order is not a frozen contract, only the set is.
#[test]
fn grounding_mode_check_matches_rust_enum_wire_strings() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "grounding_mode_check_matches_rust_enum_wire_strings",
        |mut handle| {
            let row = handle
                .admin
                .query_one(
                    "SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint \
                     WHERE conrelid = to_regclass('private.memory_evidence') \
                       AND conname = 'memory_evidence_grounding_mode_check'",
                    &[],
                )
                .expect("memory_evidence_grounding_mode_check not found — 0100 dropped or drifted");
            let def: String = row.get(0);
            let convalidated: bool = row.get(1);
            assert!(
                convalidated,
                "0100's VALIDATE CONSTRAINT step did not run — the CHECK is enforced for new \
                 writes but no existing row was ever verified against it: {def}"
            );

            // Quoted literals sit at the odd positions of a split on `'` (the definition always
            // opens with non-literal SQL text before the first literal).
            let mut actual: Vec<&str> = def.split('\'').skip(1).step_by(2).collect();
            actual.sort_unstable();
            let mut expected: Vec<&str> = ALL_MODES.into_iter().map(wire).collect();
            expected.sort_unstable();
            assert_eq!(
                actual, expected,
                "grounding_mode's CHECK literals drifted from GroundingMode — db def: {def}"
            );
        },
    );
}

/// The CHECK bites at write time, and `recorded_version` really is nullable for a non-LIVE
/// edge (§8.8: SNAPSHOT/IMMUTABLE never participate, so they have nothing to record).
#[test]
fn unknown_mode_is_rejected_while_a_known_one_inserts_without_a_version() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "unknown_mode_is_rejected_while_a_known_one_inserts_without_a_version",
        |mut handle| {
            let rejected = handle.admin.execute(
                "INSERT INTO private.memory_evidence \
                   (memory_id, evidence_id, role, grounding_mode) \
                 VALUES ($1, $2, 'SUPPORTING', 'HISTORIC')",
                &[&handle.memory_id, &handle.evidence_id],
            );
            assert!(
                rejected.is_err(),
                "'HISTORIC' is not a GroundingMode — the CHECK must reject it at write time, \
                 not merely exist in the catalog"
            );

            // Control: the same INSERT with a real mode succeeds, so the rejection above is the
            // constraint discriminating on the value, not the statement failing for some other
            // reason (PK, FK, RLS).
            handle
                .admin
                .execute(
                    "INSERT INTO private.memory_evidence \
                       (memory_id, evidence_id, role, grounding_mode) \
                     VALUES ($1, $2, 'SUPPORTING', 'SNAPSHOT')",
                    &[&handle.memory_id, &handle.evidence_id],
                )
                .expect("a known GroundingMode must insert, with recorded_version left NULL");

            let edge = read_edge(
                &mut handle,
                "SUPPORTING",
                EdgeOutcome::Resolved(GroundingVersionToken::new("head-moved-on")),
            );
            assert_eq!(edge.mode, GroundingMode::Snapshot);
            assert_eq!(edge.recorded_version, None);
            assert_eq!(
                derive_grounding_state(GroundingInputs::Edges(&[edge])).kind(),
                GroundingStateKind::Current,
                "a SNAPSHOT edge is excluded from the derivation however far its source moved"
            );
        },
    );
}

fn ordinary_get(handle: &Handle) -> Result<GroundingBlock, ErrorCode> {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").expect("fixture DSN");
    let gateway_dsn = role_login_dsn(&dsn, "role_gateway", |name| std::env::var(name).ok())
        .expect("fixture gateway role password");
    let tenant_id = TenantId(handle.tenant_id);
    let authorization = AuthorizationScope::new(
        tenant_id,
        PrincipalId::new(),
        None,
        BoundedSet::new([]).expect("empty workspace grants"),
    );
    let scope = Scope {
        tenant_id,
        user_id: None,
        workspace_id: None,
        repository_id: None,
        task_id: None,
        run_id: None,
        agent_id: None,
    };
    let family = StreamFamily::new(
        tenant_id,
        "tenant",
        handle.tenant_id,
        "private_reasoning",
        "context",
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("fixture runtime")
        .block_on(async {
            // dep: PostgreSQL(role_gateway) — opens the runtime pool used by memory.get
            let pool = RuntimeDbPool::connect(&gateway_dsn)
                .await
                .expect("real gateway login");
            materialize_memory_get_frontier_target(
                &pool,
                &authorization,
                &scope,
                &family,
                &family.with_version("fixture-v1"),
                MemoryGetTarget::Memory(MemoryId(handle.memory_id)),
                false,
            )
            .await
            .map(|read| read.grounding)
        })
}

fn set_edge(handle: &mut Handle, mode: GroundingMode, recorded: Option<&str>) {
    set_primary_edge(
        &mut handle.admin,
        handle.memory_id,
        handle.evidence_id,
        mode,
        recorded,
    );
}

fn set_primary_edge(
    admin: &mut Client,
    memory_id: Uuid,
    evidence_id: Uuid,
    mode: GroundingMode,
    recorded: Option<&str>,
) {
    assert_eq!(
        admin
            .execute(
                "UPDATE private.memory_evidence SET grounding_mode = $3, recorded_version = $4
                 WHERE memory_id = $1 AND evidence_id = $2 AND role = 'PRIMARY'",
                &[&memory_id, &evidence_id, &wire(mode), &recorded],
            )
            .expect("update this fixture's persisted edge"),
        1
    );
}

struct D07Edges {
    second_source: Uuid,
    fanout: Uuid,
    missed: Uuid,
    unchanged: Uuid,
}

fn seed_d07_edges(handle: &mut Handle) -> D07Edges {
    let first_source = handle.evidence_id;
    let tenant = handle.tenant_id;
    let second_source = seed_evidence(&mut handle.admin, tenant, handle.reasoning_domain_id)
        .expect("seed second source");
    let fanout = seed_memory(&mut handle.admin, tenant, first_source).expect("seed fanout");
    let immutable = seed_memory(&mut handle.admin, tenant, first_source).expect("seed immutable");
    let missed = seed_memory(&mut handle.admin, tenant, second_source).expect("seed missed event");
    let unchanged = seed_memory(&mut handle.admin, tenant, second_source).expect("seed unchanged");
    for (memory_id, source_id, mode, version) in [
        (handle.memory_id, first_source, GroundingMode::Live, "a1"),
        (fanout, first_source, GroundingMode::Live, "a1"),
        (immutable, first_source, GroundingMode::Immutable, "a1"),
        (missed, second_source, GroundingMode::Live, "b1"),
        (unchanged, second_source, GroundingMode::Live, "b2"),
    ] {
        set_primary_edge(&mut handle.admin, memory_id, source_id, mode, Some(version));
    }
    handle
        .admin
        .execute(
            "INSERT INTO private.memory_evidence
               (memory_id, evidence_id, role, grounding_mode, recorded_version)
             VALUES ($1, $2, 'SUPPORTING', 'LIVE', 'b2')",
            &[&handle.memory_id, &second_source],
        )
        .expect("seed second source on the same memory");
    D07Edges {
        second_source,
        fanout,
        missed,
        unchanged,
    }
}

async fn open_d07_reader() -> PgConnection {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").expect("fixture DSN");
    let gateway_dsn = role_login_dsn(&dsn, "role_gateway", |name| std::env::var(name).ok())
        .expect("fixture gateway role password");
    // dep: PostgreSQL(role_gateway) — use the same RLS role as ordinary_get
    PgConnection::connect(&gateway_dsn)
        .await
        .expect("gateway fixture login")
}
// dep: PostgreSQL(role_gateway) — enforce the §11.10 read-only detection boundary
async fn d07_read_only_txn(conn: &mut PgConnection, tenant: Uuid) -> Transaction<'_, Postgres> {
    let mut txn = conn.begin().await.expect("begin detection transaction");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *txn)
        .await
        .expect("disallow business writes in detection");
    sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *txn)
        .await
        .expect("install authorized tenant scope");
    txn
}

fn expected_live_edge(
    memory_id: Uuid,
    evidence_id: Uuid,
    role: &str,
    version: &str,
) -> LiveGroundingEdge {
    LiveGroundingEdge {
        memory_id,
        evidence_id,
        role: role.into(),
        recorded_version: Some(GroundingVersionToken::new(version)),
    }
}

fn d07_mismatches(
    edges: Vec<LiveGroundingEdge>,
    synthetic_heads: &[(Uuid, &str)],
) -> Vec<(Uuid, GroundingStateKind)> {
    let heads: BTreeMap<_, _> = synthetic_heads.iter().copied().collect();
    let mut per_memory: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for edge in edges {
        per_memory
            .entry(edge.memory_id)
            .or_default()
            .push(GroundingEdge {
                mode: GroundingMode::Live,
                recorded_version: edge.recorded_version,
                outcome: EdgeOutcome::Resolved(GroundingVersionToken::new(
                    heads[&edge.evidence_id],
                )),
            });
    }
    per_memory
        .into_iter()
        .filter_map(|(memory, edges)| {
            let kind = derive_grounding_state(GroundingInputs::Edges(&edges)).kind();
            matches!(
                kind,
                GroundingStateKind::RecheckRequired | GroundingStateKind::Unresolved
            )
            .then_some((memory, kind))
        })
        .collect()
}

#[test]
fn d07_reverse_edges_match_exact_source_and_tenant() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d07_reverse_edges_match_exact_source_and_tenant",
        |mut handle| {
            let rows = seed_d07_edges(&mut handle);
            let foreign =
                MemoryEvidenceGroundingFixture::isolate().expect("foreign tenant fixture");
            tokio::runtime::Runtime::new()
                .expect("fixture runtime")
                .block_on(check_d07_reverse(&handle, &rows, &foreign));
        },
    );
}

async fn check_d07_reverse(handle: &Handle, rows: &D07Edges, foreign: &Handle) {
    let mut conn = open_d07_reader().await;
    let mut txn = d07_read_only_txn(&mut conn, handle.tenant_id).await;
    let first_source = handle.evidence_id;
    let first = live_grounding_edges_in_txn(
        &mut txn,
        handle.tenant_id,
        LiveGroundingScan::Source(first_source),
    )
    .await
    .expect("reverse lookup of the delivered source event");
    let mut expected_first = [
        expected_live_edge(handle.memory_id, first_source, "PRIMARY", "a1"),
        expected_live_edge(rows.fanout, first_source, "PRIMARY", "a1"),
    ];
    expected_first.sort_by_key(|edge| edge.memory_id);
    assert_eq!(first, expected_first, "D07 reverse source-edge mismatch");
    let mut expected_event_targets = [
        (handle.memory_id, GroundingStateKind::RecheckRequired),
        (rows.fanout, GroundingStateKind::RecheckRequired),
    ];
    expected_event_targets.sort_by_key(|(memory, _)| *memory);
    assert_eq!(
        d07_mismatches(first, &[(first_source, "a2")]),
        expected_event_targets
    );

    let second = live_grounding_edges_in_txn(
        &mut txn,
        handle.tenant_id,
        LiveGroundingScan::Source(rows.second_source),
    )
    .await
    .expect("reverse lookup of second source");
    let mut expected_second = [
        expected_live_edge(handle.memory_id, rows.second_source, "SUPPORTING", "b2"),
        expected_live_edge(rows.missed, rows.second_source, "PRIMARY", "b1"),
        expected_live_edge(rows.unchanged, rows.second_source, "PRIMARY", "b2"),
    ];
    expected_second.sort_by_key(|edge| edge.memory_id);
    assert_eq!(second, expected_second, "D07 second-source membership");

    let foreign_source = live_grounding_edges_in_txn(
        &mut txn,
        handle.tenant_id,
        LiveGroundingScan::Source(foreign.evidence_id),
    )
    .await
    .expect("reverse lookup of a foreign source");
    assert!(
        foreign_source.is_empty(),
        "D07 foreign source must be absent"
    );
    txn.commit().await.expect("commit read-only reverse lookup");
}

#[test]
fn m15_3_corrected_memory_ticket_reaches_supporting_live_edge() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "m15_3_corrected_memory_ticket_reaches_supporting_live_edge",
        |mut handle| {
            let tenant = handle.tenant_id;
            let dependent = handle.memory_id;
            let stable_evidence = handle.evidence_id;
            let (source, old_evidence) = d07_seed_pair(&mut handle);
            let governor = governance_ops::Governor::seed(&mut handle.admin, tenant);
            handle.census_users.push(governor.user_id);
            let workspace: Uuid = handle
                .admin
                .query_one(
                    "INSERT INTO control.workspaces (tenant_id, name)
                     VALUES ($1, 'grounding correction fixture') RETURNING workspace_id",
                    &[&tenant],
                )
                .expect("seed the correction workspace")
                .get(0);
            governor.join(&mut handle.admin, workspace);
            for pair in [(dependent, stable_evidence), (source, old_evidence)] {
                d07_bind_visibility(&mut handle, pair, Some(governor.user_id), None);
                set_primary_edge(
                    &mut handle.admin,
                    pair.0,
                    pair.1,
                    GroundingMode::Immutable,
                    None,
                );
            }
            handle
                .admin
                .execute(
                    "UPDATE private.memory_records SET memory_type = 'FACT'
                       WHERE tenant_id = $1 AND memory_id = ANY($2)",
                    &[&tenant, &vec![source, dependent]],
                )
                .expect("seed ordinary FACT operands");
            handle
                .admin
                .execute(
                    "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode)
                     VALUES ($1, $2, 'SUPPORTING', 'LIVE')",
                    &[&dependent, &old_evidence],
                )
                .expect("seed only a SUPPORTING link from D to the old receipt");

            let read_dependent = |admin: &mut Client| {
                let row = admin.query_one(
                    "SELECT mr.status, mr.effective_to::text, mr.superseded_at::text, link.evidence_id
                     FROM private.memory_records mr JOIN private.memory_evidence link USING (memory_id)
                     WHERE mr.tenant_id = $1 AND mr.memory_id = $2 AND link.role = 'PRIMARY'",
                    &[&tenant, &dependent],
                ).expect("read D's business state and PRIMARY Evidence");
                (
                    row.get::<_, String>(0),
                    row.get::<_, Option<String>>(1),
                    row.get::<_, Option<String>>(2),
                    row.get::<_, Uuid>(3),
                )
            };
            let before = read_dependent(&mut handle.admin);
            assert_eq!(before, ("active".into(), None, None, stable_evidence));
            let read_old_receipt = |admin: &mut Client| {
                let row = admin
                    .query_one(
                        "SELECT payload_sha256, payload
                     FROM private.evidence_objects JOIN private.events ON event_id = evidence_id
                     WHERE tenant_id = $1 AND evidence_id = $2",
                        &[&tenant, &old_evidence],
                    )
                    .expect("read the old Evidence receipt and its Event");
                (row.get::<_, Vec<u8>>(0), row.get::<_, serde_json::Value>(1))
            };
            let old_receipt = read_old_receipt(&mut handle.admin);
            let rt = tokio::runtime::Runtime::new().expect("fixture runtime");
            let pool = rt.block_on(d07_scheduler_pool());
            let done = governance_ops::correct(
                &rt,
                &pool,
                &governor.scope(workspace),
                &governance_ops::stream(tenant, workspace),
                source,
                "synthetic source correction",
            )
            .expect("commit the confirmed correction through the gateway role");
            let retire_evidence: Uuid = handle.admin.query_one(
                "SELECT retire.evidence_id
                 FROM private.memory_records src
                 JOIN ops.memory_lifecycle_events event ON event.event_id = src.lifecycle_head_event_id
                 JOIN ops.outbox revise ON (revise.tenant_id, revise.commit_seq) = (event.tenant_id, event.commit_seq)
                 JOIN ops.outbox retire ON retire.tenant_id = revise.tenant_id AND retire.commit_seq <> revise.commit_seq
                 WHERE src.tenant_id = $1 AND src.memory_id = $2 AND src.status = 'superseded'
                   AND src.superseded_by = $3 AND event.memory_id = $2 AND event.op = 'SUPERSEDE'
                   AND event.reason_code = 'USER_CORRECTION' AND event.correction_evidence_id = $4
                   AND revise.event_type = 'MEMORY_LIFECYCLE' AND revise.evidence_id = $4
                   AND retire.event_type = 'MEMORY_LIFECYCLE'",
                &[&tenant, &source, &done.new_memory_id.0, &done.evidence_id],
            ).expect("read the committed correction and its retire ticket").get(0);
            assert_eq!(retire_evidence, old_evidence);
            assert_ne!(retire_evidence, source);
            assert_ne!(retire_evidence, done.evidence_id);
            assert_eq!(read_old_receipt(&mut handle.admin), old_receipt);

            rt.block_on(async {
                let mut conn = open_d07_reader().await;
                let mut txn = d07_read_only_txn(&mut conn, tenant).await;
                sqlx::query("SELECT set_config('humaux.user_id', $1, true)")
                    .bind(governor.user_id.to_string())
                    .execute(&mut *txn)
                    .await
                    .expect("install the correcting user's read scope");
                for (key, expected) in [
                    (
                        retire_evidence,
                        vec![LiveGroundingEdge {
                            memory_id: dependent,
                            evidence_id: retire_evidence,
                            role: "SUPPORTING".into(),
                            recorded_version: None,
                        }],
                    ),
                    (source, vec![]),
                    (done.evidence_id, vec![]),
                ] {
                    let edges = live_grounding_edges_in_txn(
                        &mut txn,
                        tenant,
                        LiveGroundingScan::Source(key),
                    )
                    .await
                    .expect("native exact-Evidence reverse lookup");
                    assert_eq!(edges, expected, "grounding reverse lookup for {key}");
                }
                sqlx::query("SELECT set_config('humaux.user_id', $1, true)")
                    .bind(Uuid::nil().to_string())
                    .execute(&mut *txn)
                    .await
                    .expect("install a scope without the private grant");
                assert!(
                    live_grounding_edges_in_txn(
                        &mut txn,
                        tenant,
                        LiveGroundingScan::Source(retire_evidence)
                    )
                    .await
                    .expect("same-tenant reverse lookup without the private grant")
                    .is_empty()
                );
                txn.commit().await.expect("commit read-only reverse lookup");
            });
            assert_eq!(
                read_dependent(&mut handle.admin),
                before,
                "D's business state changed"
            );
            governance_ops::Governor::cleanup(&mut handle.admin, tenant);
        },
    );
}

#[test]
fn d07_census_recovers_missed_event_and_is_read_only() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d07_census_recovers_missed_event_and_is_read_only",
        |mut handle| {
            let rows = seed_d07_edges(&mut handle);
            let foreign =
                MemoryEvidenceGroundingFixture::isolate().expect("foreign tenant fixture");
            tokio::runtime::Runtime::new()
                .expect("fixture runtime")
                .block_on(check_d07_census(&handle, &rows, &foreign));
        },
    );
}

async fn check_d07_census(handle: &Handle, rows: &D07Edges, foreign: &Handle) {
    let first_source = handle.evidence_id;
    let second_source = rows.second_source;
    let mut expected_edges = [
        expected_live_edge(handle.memory_id, first_source, "PRIMARY", "a1"),
        expected_live_edge(handle.memory_id, second_source, "SUPPORTING", "b2"),
        expected_live_edge(rows.fanout, first_source, "PRIMARY", "a1"),
        expected_live_edge(rows.missed, second_source, "PRIMARY", "b1"),
        expected_live_edge(rows.unchanged, second_source, "PRIMARY", "b2"),
    ];
    expected_edges.sort_by_key(|edge| (edge.memory_id, edge.evidence_id));
    let mut expected_targets = [
        (handle.memory_id, GroundingStateKind::RecheckRequired),
        (rows.fanout, GroundingStateKind::RecheckRequired),
        (rows.missed, GroundingStateKind::RecheckRequired),
    ];
    expected_targets.sort_by_key(|(memory, _)| *memory);
    let mut conn = open_d07_reader().await;
    // §11.10: no source event for second_source is delivered to this detector.
    for pass in 1..=2 {
        let mut txn = d07_read_only_txn(&mut conn, handle.tenant_id).await;
        let census =
            live_grounding_edges_in_txn(&mut txn, handle.tenant_id, LiveGroundingScan::Census)
                .await
                .expect("read complete census");
        assert_eq!(
            census, expected_edges,
            "D07 LIVE census edge mismatch or omission, pass {pass}"
        );
        assert_eq!(
            d07_mismatches(census, &[(first_source, "a2"), (second_source, "b2")]),
            expected_targets,
            "D07 missed-event targets and unchanged-LIVE exclusion, pass {pass}",
        );
        let foreign_census =
            live_grounding_edges_in_txn(&mut txn, foreign.tenant_id, LiveGroundingScan::Census)
                .await
                .expect("query foreign tenant under the local RLS scope");
        assert!(
            foreign_census.is_empty(),
            "D07 caller cannot scan another tenant"
        );
        txn.commit().await.expect("commit read-only census");
    }
    let mut txn = d07_read_only_txn(&mut conn, foreign.tenant_id).await;
    let foreign_edges =
        live_grounding_edges_in_txn(&mut txn, foreign.tenant_id, LiveGroundingScan::Census)
            .await
            .expect("confirm foreign LIVE control row exists in its own scope");
    assert_eq!(
        foreign_edges,
        [LiveGroundingEdge {
            memory_id: foreign.memory_id,
            evidence_id: foreign.evidence_id,
            role: "PRIMARY".into(),
            recorded_version: None,
        }],
        "D07 foreign tenant control and legacy LIVE edge without a recorded version",
    );
    txn.commit().await.expect("commit foreign read-only census");
}

fn d07_schedule_id(tenant: Uuid) -> String {
    format!("grounding-census:{tenant}")
}

fn d07_scope(tenant: Uuid, user: Option<Uuid>, workspaces: &[Uuid]) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId::new(),
        user.map(UserId),
        BoundedSet::new(workspaces.iter().copied().map(WorkspaceId)).expect("fixture scope"),
    )
}

async fn d07_periodic_census(
    scope: &AuthorizationScope,
    resolve: impl AsyncFnMut(Uuid, Option<&GroundingVersionToken>) -> EdgeOutcome,
) -> GroundingCensus {
    let mut reader = open_d07_reader().await;
    // dep: PostgreSQL(role_gateway) — hold one read snapshot across the §11.10 pages.
    let mut txn = reader.begin().await.expect("begin scoped census");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *txn)
        .await
        .expect("install immutable census snapshot");
    let census = grounding_census_in_txn(&mut txn, scope, NonZeroU32::MIN, resolve)
        .await
        .expect("complete census across one-edge pages");
    txn.commit().await.expect("close read snapshot");
    census
}

async fn d07_tick(
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    seconds: i64,
    census: &GroundingCensus,
) -> Option<Vec<EnqueueOutcome>> {
    let tenant = scope.tenant_id().0;
    claim_and_enqueue_batch(
        pool,
        "d07-periodic-fixture",
        30,
        DueTick {
            schedule_id: &d07_schedule_id(tenant),
            planned_at: sqlx::types::time::OffsetDateTime::from_unix_timestamp(seconds).unwrap(),
        },
        tenant,
        GROUNDING_RECHECK_JOB,
        census
            .jobs
            .iter()
            .map(|(key, payload)| (key.as_str(), payload)),
    )
    .await
    .expect("execute periodic tick under role_gateway")
}

async fn d07_scheduler_pool() -> RuntimeDbPool {
    let dsn = std::env::var("HUMAUX_TEST_PG_DSN").expect("fixture DSN");
    let login = role_login_dsn(&dsn, "role_gateway", |name| std::env::var(name).ok())
        .expect("fixture gateway role password");
    // dep: PostgreSQL(role_gateway) — the periodic enqueue uses the normal runtime role.
    RuntimeDbPool::connect(&login)
        .await
        .expect("scheduler fixture login")
}

fn d07_jobs(handle: &mut Handle) -> Vec<(Uuid, String, serde_json::Value)> {
    handle
        .admin
        .query(
            "SELECT job_id, idempotency_key, payload FROM ops.jobs
          WHERE tenant_id = $1 AND job_type = 'GROUNDING_RECHECK' ORDER BY idempotency_key",
            &[&handle.tenant_id],
        )
        .expect("read real GROUNDING_RECHECK rows")
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

fn d07_seed_pair(handle: &mut Handle) -> (Uuid, Uuid) {
    let source = seed_evidence(
        &mut handle.admin,
        handle.tenant_id,
        handle.reasoning_domain_id,
    )
    .expect("seed census evidence");
    let memory = seed_memory(&mut handle.admin, handle.tenant_id, source)
        .expect("seed census memory and PRIMARY");
    (memory, source)
}

fn d07_seed_link(handle: &mut Handle, memory: Uuid, source: Uuid, recorded: &str) {
    handle
        .admin
        .execute(
            "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, recorded_version)
         VALUES ($1, $2, 'SUPPORTING', $3)",
            &[&memory, &source, &recorded],
        )
        .expect("seed another LIVE grounding edge");
}

fn d07_bind_visibility(
    handle: &mut Handle,
    (memory, evidence): (Uuid, Uuid),
    user: Option<Uuid>,
    workspace: Option<Uuid>,
) {
    let visibility = if user.is_some() {
        "USER_PRIVATE"
    } else {
        "WORKSPACE_SHARED"
    };
    let mut txn = handle.admin.transaction().expect("bind fixture visibility");
    txn.execute(
        "UPDATE private.memory_records SET visibility_class = $2, visibility_user_id = $3,
                visibility_workspace_id = $4 WHERE memory_id = $1",
        &[&memory, &visibility, &user, &workspace],
    )
    .expect("bind the memory's fixture visibility");
    txn.execute(
        "UPDATE private.evidence_objects SET visibility_class = $2, visibility_user_id = $3,
                visibility_workspace_id = $4 WHERE evidence_id = $1",
        &[&evidence, &visibility, &user, &workspace],
    )
    .expect("bind the source's fixture visibility");
    txn.commit().expect("commit fixture visibility");
}

fn d07_seed_scope(handle: &mut Handle) -> ([Uuid; 2], [Uuid; 2]) {
    let users = std::array::from_fn(|_| {
        let user: Uuid = handle
            .admin
            .query_one(
                "INSERT INTO control.users (state) VALUES ('ACTIVE') RETURNING user_id",
                &[],
            )
            .expect("seed census user")
            .get(0);
        handle.census_users.push(user);
        user
    });
    handle
        .admin
        .execute(
            "INSERT INTO control.memberships (tenant_id, user_id, role, state)
         VALUES ($1, $2, 'OWNER', 'ACTIVE'), ($1, $3, 'MEMBER', 'ACTIVE')",
            &[&handle.tenant_id, &users[0], &users[1]],
        )
        .expect("seed real tenant membership");
    let workspaces =
        std::array::from_fn(|_| {
            let workspace = handle
                .admin
                .query_one(
                    "INSERT INTO control.workspaces (tenant_id, name)
             VALUES ($1, 'census fixture') RETURNING workspace_id",
                    &[&handle.tenant_id],
                )
                .expect("seed census workspace")
                .get(0);
            handle.admin.execute(
            "INSERT INTO control.workspace_memberships (tenant_id, workspace_id, user_id, role)
             VALUES ($1, $2, $3, 'MEMBER')",
            &[&handle.tenant_id, &workspace, &users[0]],
        ).expect("seed real workspace membership");
            workspace
        });
    (users, workspaces)
}

#[test]
fn d07_periodic_tick_enqueues_missed_event_in_authorized_scope() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d07_periodic_tick_enqueues_missed_event_in_authorized_scope",
        |mut handle| {
            let mut foreign = MemoryEvidenceGroundingFixture::isolate().expect("foreign fixture");
            let (users, workspaces) = d07_seed_scope(&mut handle);
            let private = (handle.memory_id, handle.evidence_id);
            let shared = d07_seed_pair(&mut handle);
            let other_user = d07_seed_pair(&mut handle);
            let other_workspace = d07_seed_pair(&mut handle);
            d07_bind_visibility(&mut handle, private, Some(users[0]), None);
            d07_bind_visibility(&mut handle, shared, None, Some(workspaces[0]));
            d07_bind_visibility(&mut handle, other_user, Some(users[1]), None);
            d07_bind_visibility(&mut handle, other_workspace, None, Some(workspaces[1]));
            set_primary_edge(
                &mut handle.admin,
                private.0,
                private.1,
                GroundingMode::Live,
                Some("head"),
            );
            d07_seed_link(&mut handle, private.0, private.1, "old");

            let error = d07_seed_pair(&mut handle);
            d07_seed_link(&mut handle, error.0, shared.1, "old");
            let partial = d07_seed_pair(&mut handle);
            d07_seed_link(&mut handle, partial.0, other_workspace.1, "old");
            let scope = d07_scope(handle.tenant_id, Some(users[0]), &workspaces[..1]);
            let foreign_source = foreign.evidence_id;
            let census = tokio::runtime::Runtime::new().unwrap().block_on(async {
                let census = d07_periodic_census(&scope, async |source, _| match source {
                    id if id == private.1 => {
                        EdgeOutcome::Resolved(GroundingVersionToken::new("head"))
                    }
                    id if id == error.1 => EdgeOutcome::ResolveFailed(
                        GroundingResolveError::Transient("fixture".into()),
                    ),
                    id if [other_user.1, other_workspace.1, foreign_source].contains(&id) => {
                        panic!("out-of-scope source reached the resolver: {id}")
                    }
                    _ => EdgeOutcome::Missing,
                })
                .await;
                let pool = d07_scheduler_pool().await;
                d07_tick(&pool, &scope, 1, &census)
                    .await
                    .expect("win first tick");
                census
            });
            let jobs = d07_jobs(&mut handle);
            assert!(
                jobs.iter().any(
                    |(_, _, payload)| payload["memory_id"] == private.0.to_string()
                        && payload["reason"] == "RECHECK_REQUIRED"
                        && payload["input_evidence_ids"] == serde_json::json!([private.1])
                ),
                "D07 missed event must enqueue the authorized private Memory from the second role on the next page"
            );
            let rows: BTreeMap<_, _> = jobs
                .iter()
                .map(|(_, _, payload)| {
                    (
                        payload["memory_id"].as_str().unwrap(),
                        payload["reason"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                jobs.len(),
                2,
                "only the two authorized findings yield real jobs"
            );
            assert_eq!(rows.get(shared.0.to_string().as_str()), Some(&"UNRESOLVED"));
            let mut undecided = census.cannot_establish;
            undecided.sort_unstable();
            let mut expected = [error.0, partial.0];
            expected.sort_unstable();
            assert_eq!(
                undecided, expected,
                "resolver error and hidden denominator remain CANNOT_ESTABLISH"
            );
            assert!(
                d07_jobs(&mut foreign).is_empty(),
                "the other tenant must have zero writes"
            );
        },
    );
}

#[test]
fn d07_periodic_tick_excludes_other_users_private_memory() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d07_periodic_tick_excludes_other_users_private_memory",
        |mut handle| {
            let (users, _) = d07_seed_scope(&mut handle);
            let own = (handle.memory_id, handle.evidence_id);
            let other = d07_seed_pair(&mut handle);
            // Keep both sources tenant-shared to isolate Memory visibility (PR #170).
            for ((memory, source), user) in [(own, users[0]), (other, users[1])] {
                assert_eq!(
                    handle
                        .admin
                        .execute(
                            "UPDATE private.memory_records SET visibility_class = 'USER_PRIVATE',
                             visibility_user_id = $2 WHERE memory_id = $1",
                            &[&memory, &user],
                        )
                        .expect("bind the private Memory to its owner"),
                    1
                );
                set_primary_edge(
                    &mut handle.admin,
                    memory,
                    source,
                    GroundingMode::Live,
                    Some("old"),
                );
            }
            assert!(
                d07_jobs(&mut handle).is_empty(),
                "fixture has no prior tick"
            );

            let scope = d07_scope(handle.tenant_id, Some(users[0]), &[]);
            let census = tokio::runtime::Runtime::new().unwrap().block_on(async {
                let census = d07_periodic_census(&scope, async |source, _| {
                    assert_eq!(
                        source, own.1,
                        "the other user's source reached the resolver"
                    );
                    EdgeOutcome::Resolved(GroundingVersionToken::new("new"))
                })
                .await;
                let pool = d07_scheduler_pool().await;
                d07_tick(&pool, &scope, 1, &census)
                    .await
                    .expect("win first tick");
                census
            });
            assert!(
                census.cannot_establish.is_empty(),
                "the other user's Memory must be absent even from undecided findings"
            );
            assert_eq!(
                census.jobs.len(),
                1,
                "only the current user's Memory is in the census"
            );
            let (key, payload) = &census.jobs[0];
            assert_eq!(payload["memory_id"], own.0.to_string());
            assert_eq!(payload["reason"], "RECHECK_REQUIRED");
            assert_eq!(payload["input_evidence_ids"], serde_json::json!([own.1]));
            let jobs = d07_jobs(&mut handle);
            assert_eq!(jobs.len(), 1, "only the current user's Memory is enqueued");
            assert_eq!((&jobs[0].1, &jobs[0].2), (key, payload));
        },
    );
}

fn d07_replay_census(
    scope: &AuthorizationScope,
    changing: Uuid,
    head: &str,
) -> impl std::future::Future<Output = GroundingCensus> {
    d07_periodic_census(scope, async move |source, _| {
        if source == changing {
            EdgeOutcome::Resolved(GroundingVersionToken::new(head))
        } else {
            EdgeOutcome::Missing
        }
    })
}

#[test]
fn d07_periodic_tick_deduplicates_replay_and_replicas() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d07_periodic_tick_deduplicates_replay_and_replicas",
        |mut handle| {
            let memory = handle.memory_id;
            let changing = seed_evidence(
                &mut handle.admin,
                handle.tenant_id,
                handle.reasoning_domain_id,
            )
            .expect("seed a source whose head changes");
            d07_seed_link(&mut handle, memory, changing, "first");
            let scope = d07_scope(handle.tenant_id, None, &[]);
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let pool = runtime.block_on(d07_scheduler_pool());
            let census = runtime.block_on(d07_replay_census(&scope, changing, "first"));
            runtime
                .block_on(d07_tick(&pool, &scope, 1, &census))
                .expect("win initial tick");
            let initial = d07_jobs(&mut handle);
            assert_eq!(initial.len(), 1, "initial fixture admits one job");
            assert_eq!(
                handle
                    .admin
                    .execute(
                        "DELETE FROM ops.jobs WHERE tenant_id = $1 AND job_id = $2",
                        &[&handle.tenant_id, &initial[0].0],
                    )
                    .expect("simulate one missing write for this fixture"),
                1
            );

            let (left, right) = runtime.block_on(async {
                let first = d07_replay_census(&scope, changing, "first").await;
                let second = d07_replay_census(&scope, changing, "first").await;
                tokio::join!(
                    d07_tick(&pool, &scope, 2, &first),
                    d07_tick(&pool, &scope, 3, &second)
                )
            });
            let replayed = d07_jobs(&mut handle);
            assert_eq!(
                replayed.len(),
                1,
                "D07 replay from racing ticks must fill exactly one missing job"
            );
            assert_eq!(
                replayed[0].1, initial[0].1,
                "replay restores the same work key"
            );
            assert_ne!(
                replayed[0].0, initial[0].0,
                "replay inserted a new physical row"
            );
            assert!(matches!(
                (left.as_deref(), right.as_deref()),
                (
                    Some([EnqueueOutcome::Enqueued { .. }]),
                    Some([EnqueueOutcome::AlreadyEnqueued])
                ) | (
                    Some([EnqueueOutcome::AlreadyEnqueued]),
                    Some([EnqueueOutcome::Enqueued { .. }])
                )
            ));
            let (left, right) = runtime.block_on(async {
                let rescanned = d07_replay_census(&scope, changing, "first").await;
                tokio::join!(
                    d07_tick(&pool, &scope, 4, &rescanned),
                    d07_tick(&pool, &scope, 4, &rescanned)
                )
            });
            assert_eq!(
                usize::from(left.is_some()) + usize::from(right.is_some()),
                1,
                "one lease wins the same tick"
            );
            assert_eq!(
                d07_jobs(&mut handle),
                replayed,
                "cross-tick rescans keep the existing row"
            );

            d07_check_new_versions(&mut handle, &runtime, &pool, &scope, changing, &replayed[0]);
        },
    );
}

fn d07_check_new_versions(
    handle: &mut Handle,
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    changing: Uuid,
    replayed: &(Uuid, String, serde_json::Value),
) {
    let changed_source = runtime.block_on(d07_replay_census(scope, changing, "second"));
    runtime
        .block_on(d07_tick(pool, scope, 5, &changed_source))
        .expect("new source version");
    let new_source_jobs = d07_jobs(handle);
    assert_eq!(
        new_source_jobs.len(),
        2,
        "a changed source set admits one new job"
    );
    let source_job = new_source_jobs
        .iter()
        .find(|row| row.0 != replayed.0)
        .unwrap();
    assert_ne!(
        source_job.2["input_version_set_hash"],
        replayed.2["input_version_set_hash"]
    );
    assert_eq!(
        source_job.2["input_memory_version"],
        replayed.2["input_memory_version"]
    );
    assert_eq!(
        handle
            .admin
            .execute(
                "UPDATE private.memory_records SET updated_at = updated_at + interval '1 second'
                 WHERE tenant_id = $1 AND memory_id = $2",
                &[&handle.tenant_id, &handle.memory_id],
            )
            .expect("advance this fixture's Memory version"),
        1
    );
    let changed_memory = runtime.block_on(d07_replay_census(scope, changing, "second"));
    runtime
        .block_on(d07_tick(pool, scope, 6, &changed_memory))
        .expect("new Memory version");
    let new_memory_jobs = d07_jobs(handle);
    assert_eq!(
        new_memory_jobs.len(),
        3,
        "a changed Memory version admits one new job"
    );
    let memory_job = new_memory_jobs
        .iter()
        .find(|row| !new_source_jobs.contains(row))
        .unwrap();
    assert_eq!(
        memory_job.2["input_version_set_hash"],
        source_job.2["input_version_set_hash"]
    );
    assert_ne!(
        memory_job.2["input_memory_version"],
        source_job.2["input_memory_version"]
    );
}

#[test]
fn d06_versioned_live_after_source_change_is_not_current_on_ordinary_get() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d06_versioned_live_after_source_change_is_not_current_on_ordinary_get",
        |mut handle| {
            set_edge(&mut handle, GroundingMode::Live, Some("v1"));
            handle
                .admin
                .batch_execute(
                    "CREATE TEMP TABLE d06_source_revision (version text NOT NULL);
                     INSERT INTO d06_source_revision VALUES ('v1');",
                )
                .expect("seed the synthetic source separately from its recorded version");
            let compare = |handle: &mut Handle| {
                let version: String = handle
                    .admin
                    .query_one("SELECT version FROM d06_source_revision", &[])
                    .expect("read the synthetic source revision")
                    .get(0);
                let edge = read_edge(
                    handle,
                    "PRIMARY",
                    EdgeOutcome::Resolved(GroundingVersionToken::new(version)),
                );
                derive_grounding_state(GroundingInputs::Edges(&[edge])).kind()
            };
            assert_eq!(compare(&mut handle), GroundingStateKind::Current);
            let not_judged = GroundingBlock {
                not_judged: 1,
                ..GroundingBlock::tally([])
            };
            assert_eq!(ordinary_get(&handle), Ok(not_judged));

            assert_eq!(
                handle
                    .admin
                    .execute("UPDATE d06_source_revision SET version = 'v2'", &[])
                    .expect("advance only the source"),
                1
            );
            assert_eq!(
                ordinary_get(&handle),
                Ok(not_judged),
                "changed versioned LIVE must not become CURRENT on ordinary read"
            );
            assert_eq!(
                compare(&mut handle),
                GroundingStateKind::RecheckRequired,
                "the resolved source revision must be compared against the recorded one"
            );

            set_edge(&mut handle, GroundingMode::Live, Some("v2"));
            assert_eq!(compare(&mut handle), GroundingStateKind::Current);
            assert_eq!(ordinary_get(&handle), Ok(not_judged));
        },
    );
}

#[test]
fn d06_immutable_edge_stays_current_on_ordinary_get() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d06_immutable_edge_stays_current_on_ordinary_get",
        |mut handle| {
            set_edge(&mut handle, GroundingMode::Immutable, None);
            assert_eq!(
                ordinary_get(&handle),
                Ok(GroundingBlock {
                    current: 1,
                    ..GroundingBlock::tally([])
                }),
                "IMMUTABLE backing is CURRENT without a recorded version"
            );
            set_edge(&mut handle, GroundingMode::Live, None);
            assert_eq!(ordinary_get(&handle).expect("LIVE read").current, 0);
        },
    );
}

#[test]
fn d06_unversioned_live_revokes_current_truth_on_ordinary_get() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d06_unversioned_live_revokes_current_truth_on_ordinary_get",
        |mut handle| {
            assert_eq!(
                ordinary_get(&handle),
                Ok(GroundingBlock {
                    recheck_required: 1,
                    revokes_current_truth_assumption: 1,
                    ..GroundingBlock::tally([])
                }),
                "unversioned LIVE must revoke the current-truth assumption on ordinary read"
            );
            set_edge(&mut handle, GroundingMode::Immutable, None);
            let original = ordinary_get(&handle).expect("IMMUTABLE read");
            assert_eq!(original.revokes_current_truth_assumption, 0);
        },
    );
}

#[test]
fn d06_withdrawn_backing_evidence_is_not_returned_on_ordinary_get() {
    run_db_fixture::<MemoryEvidenceGroundingFixture, _>(
        "d06_withdrawn_backing_evidence_is_not_returned_on_ordinary_get",
        |mut handle| {
            set_edge(&mut handle, GroundingMode::Immutable, None);
            assert_eq!(ordinary_get(&handle).expect("readable backing").current, 1);

            let set_class = |handle: &mut Handle, class: &str| {
                assert_eq!(
                    handle
                        .admin
                        .execute(
                            "UPDATE private.evidence_objects SET data_class = $2
                             WHERE tenant_id = $1 AND evidence_id = $3",
                            &[&handle.tenant_id, &class, &handle.evidence_id],
                        )
                        .expect("change only this fixture's evidence eligibility"),
                    1
                );
            };
            set_class(&mut handle, "SECRET_MATERIAL");
            assert_eq!(
                ordinary_get(&handle),
                Err(ErrorCode::NotFound),
                "withdrawn backing must suppress the otherwise readable IMMUTABLE Memory"
            );
            set_class(&mut handle, "INTERNAL");
            assert_eq!(ordinary_get(&handle).expect("restored backing").current, 1);
        },
    );
}
