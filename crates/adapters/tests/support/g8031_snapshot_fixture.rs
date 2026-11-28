//! `adapters::tests::support::g8031_snapshot_fixture` — seeds and cleans one G80 tenant; no production entry point.
//! Depends-on: crates=[humaux-domain, humaux-testkit, postgres, serde_json, sqlx, uuid]; services=[PostgreSQL(any) r=[ops.commit_seq_seq] w=[control.memberships, control.private_reasoning_domains, control.tenants, control.workspace_memberships, control.users, control.workspaces, coord.task_runs, coord.tasks, ops.jobs, ops.outbox, ops.selection_snapshot_items, ops.selection_snapshots, private.context_bindings, private.continuity_projects, private.events, private.evidence_objects, private.evidence_task_runs, private.memory_evidence, private.memory_records, private.subject_roles, private.subjects, projection.stream_checkpoints, projection.stream_log], PostgreSQL(owner) x=[coord.change_task_customer_binding], PostgreSQL(role_gateway), PostgreSQL(role_maintenance)]; env=[HUMAUX_TEST_PG_DSN, HUMAUX_GATEWAY_PG_DSN]; modules=[domain::context, domain::identity, domain::ids, humaux-testkit, testkit::fixture_purge]
//! Called-by: [adapters::context_repo, adapters::context_repo::g8031_snapshot_tests, adapters::tests::g80_31_handoff]
//! Invariants: [one fixture per process; full snapshot identity requires explicit import]
//! Spec: ADR-0047; ADR-0050; Baseline §57.1
use humaux_domain::context::ContextBudget;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{Scope, TenantId};
use humaux_testkit::{ExternalDep, fixture_purge::purge_tenant_fixture_sql, skip_or_fail};
use postgres::{Client, NoTls};
use sqlx::postgres::PgConnectOptions;
use std::str::FromStr;
use uuid::Uuid;

pub(crate) const NAME: &str = "g80_31_handoff";
const REQUEST_GUARD_DB: &str = "humaux_thread_request_guard_20260828";

/// Uses the isolated fixture's real gateway LOGIN, never a privileged owner connection that
/// changes role after connecting. Invalid/missing configuration is a testkit skip-or-fail.
fn gateway_dsn() -> Option<String> {
    let Ok(dsn) = std::env::var("HUMAUX_GATEWAY_PG_DSN") else {
        skip_or_fail(
            NAME,
            "missing object: role_gateway PostgreSQL DSN",
            ExternalDep::Postgres,
        );
        return None;
    };
    let Ok(options) = PgConnectOptions::from_str(&dsn) else {
        skip_or_fail(
            NAME,
            "invalid object: role_gateway PostgreSQL DSN",
            ExternalDep::Postgres,
        );
        return None;
    };
    // card 23 (serial lane, class (a)): the target is whatever `HUMAUX_TEST_PG_DSN` names —
    // the repo-wide isolated test database (§79.2) — with the machine-local `61719 /
    // humaux_thread_request_guard_20260828` pair kept as an accepted legacy target. Pinning
    // only that pair made all 11 tests in this file skip on every standard environment while
    // `skip_or_fail` printed SKIP, i.e. a whole file of false green; the identical fix already
    // landed in `support/operation_receipt_fixture.rs` on 2026-09-03 and this is a read of the
    // same rule, not a second one.
    let legacy_target =
        options.get_port() == 61719 && options.get_database() == Some(REQUEST_GUARD_DB);
    let shared_target = std::env::var("HUMAUX_TEST_PG_DSN")
        .ok()
        .and_then(|admin| PgConnectOptions::from_str(&admin).ok())
        .is_some_and(|admin| {
            options.get_port() == admin.get_port() && options.get_database() == admin.get_database()
        });
    if options.get_username() != "role_gateway"
        || options.get_host() != "127.0.0.1"
        || !(legacy_target || shared_target)
        || dsn.contains(['?', '#'])
    {
        skip_or_fail(
            NAME,
            "invalid object: isolated role_gateway fixture DSN",
            ExternalDep::Postgres,
        );
        return None;
    }
    // dep: PostgreSQL(role_gateway) — HUMAUX_GATEWAY_PG_DSN: identity probe: LOGIN, non-superuser, non-bypassrls.
    // dep: PostgreSQL(any) — opens the role-scoped connection for `gateway_dsn`
    let Ok(mut gateway) = Client::connect(&dsn, NoTls) else {
        skip_or_fail(
            NAME,
            "missing object: role_gateway PostgreSQL login",
            ExternalDep::Postgres,
        );
        return None;
    };
    let Ok(role_ok) = gateway.query_one(
        "SELECT current_user='role_gateway' AND session_user='role_gateway' \
         AND NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user)",
        &[],
    ) else {
        skip_or_fail(
            NAME,
            "missing object: role_gateway session identity probe",
            ExternalDep::Postgres,
        );
        return None;
    };
    if !role_ok.get::<_, bool>(0) {
        skip_or_fail(
            NAME,
            "invalid object: role_gateway must be LOGIN, non-superuser, non-bypassrls",
            ExternalDep::Postgres,
        );
        return None;
    }
    Some(dsn)
}

pub(crate) struct Fixture {
    pub(crate) admin: Client,
    pub(crate) tenant_id: Uuid,
    pub(crate) evidence_id: Uuid,
    pub(crate) dsn: String,
    pub(crate) direct_get_barrier: Option<String>,
    pub(crate) strict_proof_barrier: Option<String>,
    strict_user_id: Option<Uuid>,
    has_context_tasks: bool,
    /// Serializes fixture mutations within a process. Snapshot identity is established
    /// separately by the importing transaction harness, not by this mutex.
    _quiet: Option<std::sync::MutexGuard<'static, ()>>,
}

/// One fixture at a time inside this binary — see [`Fixture::_quiet`].
static QUIET: std::sync::Mutex<()> = std::sync::Mutex::new(());

// The integration binary shares this fixture, while the owning-module unit tests
// exercise the staged strict port.
#[allow(dead_code)]
impl Fixture {
    pub(crate) fn additional_context_tenant(&self) -> Self {
        let other = setup_with_lock(None).expect("second tenant inside the same isolated fixture");
        assert_ne!(other.tenant_id, self.tenant_id);
        other
    }

    pub(crate) fn seed_strict_member(&mut self) -> Uuid {
        let id = self
            .admin
            .query_one(
                "INSERT INTO control.users(state) VALUES ('ACTIVE') RETURNING user_id",
                &[],
            )
            .expect("fixture user")
            .get(0);
        self.strict_user_id = Some(id);
        self.admin
            .execute(
                "INSERT INTO control.memberships(tenant_id,user_id,role,state)
                 VALUES ($1,$2,'member','ACTIVE')",
                &[&self.tenant_id, &id],
            )
            .expect("fixture membership");
        id
    }

    pub(crate) fn set_evidence_processing(&mut self, evidence_id: Uuid, status: &str) {
        assert_eq!(
            self.admin
                .query_one(
                    "UPDATE ops.outbox SET status=$3
                 WHERE tenant_id=$1 AND evidence_id=$2 AND event_type='EVIDENCE_ACCEPTED'
                 RETURNING status",
                    &[&self.tenant_id, &evidence_id, &status],
                )
                .expect("set the original Evidence processing fixture")
                .get::<_, String>(0),
            status
        );
    }

    pub(crate) fn seed_context_lifecycle_ticket(&mut self, evidence_id: Uuid) {
        let row = self.admin.query_one(
            "WITH original AS (
                 SELECT sl.* FROM projection.stream_log sl
                 JOIN ops.outbox ob USING (tenant_id, commit_seq, stream_seq)
                 WHERE ob.tenant_id=$1 AND ob.evidence_id=$2 AND ob.event_type='EVIDENCE_ACCEPTED'
             ), checkpoint AS (
                 UPDATE projection.stream_checkpoints c
                 SET issued_highwater=c.issued_highwater + 1 FROM original o
                 WHERE (c.tenant_id,c.scope_kind,c.scope_id,c.domain,c.projection_kind,c.projection_version)
                     = (o.tenant_id,o.scope_kind,o.scope_id,o.domain,o.projection_kind,o.projection_version)
                 RETURNING c.*
             ), ticket AS (
                 INSERT INTO projection.stream_log
                     (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq)
                 SELECT tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,
                        issued_highwater,nextval('ops.commit_seq_seq') FROM checkpoint
                 RETURNING tenant_id,commit_seq,stream_seq,state
             ), carrier AS (
                 INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id)
                 SELECT tenant_id,commit_seq,stream_seq,'MEMORY_LIFECYCLE',$2 FROM ticket
                 RETURNING status
             )
             SELECT ticket.state, carrier.status FROM ticket CROSS JOIN carrier",
            &[&self.tenant_id, &evidence_id],
        ).expect("commit a synthetic pending lifecycle ticket");
        assert_eq!(row.get::<_, String>(0), "ISSUED");
        assert_eq!(row.get::<_, String>(1), "PENDING");
    }

    pub(crate) fn model_context_correction(&mut self, evidence_id: Uuid) {
        let mut txn = self.admin.transaction().expect("correction fixture");
        assert_eq!(
            txn.execute(
                "WITH intake AS (
                     DELETE FROM ops.outbox
                     WHERE tenant_id=$1 AND evidence_id=$2 AND event_type='EVIDENCE_ACCEPTED'
                     RETURNING tenant_id,commit_seq,stream_seq,evidence_id
                 )
                 INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id)
                 SELECT tenant_id,commit_seq,stream_seq,'MEMORY_LIFECYCLE',evidence_id FROM intake",
                &[&self.tenant_id, &evidence_id],
            )
            .expect("correction has a lifecycle carrier"),
            1
        );
        assert_eq!(
            txn.execute(
                "UPDATE private.events SET event_kind='USER_CORRECTION' WHERE event_id=$1",
                &[&evidence_id],
            )
            .expect("correction body"),
            1
        );
        txn.commit().expect("commit correction fixture");
    }

    pub(crate) fn archive_context_memory(&mut self, memory_id: Uuid) {
        assert_eq!(self.admin.execute(
            "UPDATE private.memory_records SET archived_at=now() WHERE tenant_id=$1 AND memory_id=$2",
            &[&self.tenant_id, &memory_id],
        ).expect("archive correction Memory"), 1);
    }

    pub(crate) fn tombstone_context_intake(&mut self, evidence_id: Uuid) {
        let mut txn = self.admin.transaction().expect("tombstone fixture");
        // dep: PostgreSQL(role_maintenance) — production tombstone transition.
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .expect("fixture maintenance role");
        txn.query_one(
            "SELECT set_config('humaux.tenant_id', $1, true)",
            &[&self.tenant_id.to_string()],
        )
        .expect("scope the synthetic tombstone");
        let state: String = txn.query_one(
            "UPDATE projection.stream_log sl SET state='TOMBSTONED' FROM ops.outbox ob
             WHERE ob.tenant_id=$1 AND ob.evidence_id=$2 AND ob.event_type='EVIDENCE_ACCEPTED'
             AND sl.tenant_id=ob.tenant_id AND sl.commit_seq=ob.commit_seq AND sl.stream_seq=ob.stream_seq
             RETURNING sl.state",
            &[&self.tenant_id, &evidence_id],
        ).expect("tombstone original Evidence anchor").get(0);
        assert_eq!(state, "TOMBSTONED");
        txn.commit().expect("commit original ticket tombstone");
    }

    pub(crate) fn remove_strict_anchor(&mut self, evidence_id: Uuid) {
        assert_eq!(
            self.admin
                .execute(
                    "DELETE FROM ops.outbox WHERE tenant_id=$1 AND evidence_id=$2",
                    &[&self.tenant_id, &evidence_id],
                )
                .expect("remove the earlier fixture anchor"),
            1
        );
    }

    pub(crate) fn update_strict_body(&mut self, memory_id: Uuid) -> Result<u64, postgres::Error> {
        self.admin.execute(
            "UPDATE private.memory_records SET content='{\"fixture\":\"during proof\"}'::jsonb
             WHERE tenant_id=$1 AND memory_id=$2",
            &[&self.tenant_id, &memory_id],
        )
    }

    pub(crate) fn set_context_grounding_edge(
        &mut self,
        memory_id: Uuid,
        evidence_id: Uuid,
        mode: &str,
        version: Option<&str>,
    ) {
        let edge = self
            .admin
            .query_one(
                "UPDATE private.memory_evidence SET grounding_mode = $1, recorded_version = $2
                 WHERE memory_id = $3 AND evidence_id = $4
                 RETURNING grounding_mode, recorded_version",
                &[&mode, &version, &memory_id, &evidence_id],
            )
            .expect("set and verify the exact backing edge");
        assert_eq!(edge.get::<_, String>(0), mode);
        assert_eq!(edge.get::<_, Option<String>>(1).as_deref(), version);
    }

    pub(crate) fn seed_context_workspace(&mut self) -> Uuid {
        self.has_context_tasks = true;
        self.admin
            .query_one(
                "INSERT INTO control.workspaces(tenant_id,name) VALUES ($1,'Context fixture')
                 RETURNING workspace_id",
                &[&self.tenant_id],
            )
            .expect("workspace")
            .get(0)
    }

    pub(crate) fn grant_context_workspace(&mut self, workspace: Uuid, user: Uuid) {
        self.admin
            .execute(
                "INSERT INTO control.workspace_memberships(tenant_id,workspace_id,user_id,role,state)
                 VALUES ($1,$2,$3,'MEMBER','ACTIVE')",
                &[&self.tenant_id, &workspace, &user],
            )
            .expect("workspace membership");
    }

    pub(crate) fn associate_context_task(
        &mut self,
        workspace: Uuid,
        evidence_ids: &[Uuid],
    ) -> Uuid {
        let mut txn = self.admin.transaction().expect("task fixture transaction");
        let project: Uuid = txn
            .query_one(
                "INSERT INTO private.continuity_projects(tenant_id,workspace_id,project_id,title)
             VALUES ($1,$2,uuidv7(),'Context fixture') RETURNING project_id",
                &[&self.tenant_id, &workspace],
            )
            .expect("project")
            .get(0);
        let task: Uuid = txn
            .query_one(
                "INSERT INTO coord.tasks(tenant_id,title,project_id)
             VALUES ($1,'Context fixture',$2) RETURNING task_id",
                &[&self.tenant_id, &project],
            )
            .expect("task")
            .get(0);
        let run: Uuid = txn.query_one(
            "INSERT INTO coord.task_runs(tenant_id,task_id) VALUES ($1,$2) RETURNING task_run_id",
            &[&self.tenant_id, &task],
        ).expect("historical run").get(0);
        for evidence_id in evidence_ids {
            txn.execute(
                "INSERT INTO private.evidence_task_runs(tenant_id,evidence_id,task_run_id,fencing_token)
                 VALUES ($1,$2,$3,1)", &[&self.tenant_id, evidence_id, &run],
            ).expect("seed verified-association shape");
        }
        let customer: Uuid = txn.query_one(
            "INSERT INTO private.subjects(tenant_id,kind,display_name) VALUES ($1,'ORGANISATION','Context customer')
             RETURNING subject_id",
            &[&self.tenant_id],
        ).expect("fixture customer").get(0);
        txn.execute(
            "INSERT INTO private.subject_roles (tenant_id,subject_id,role) VALUES ($1,$2,'CUSTOMER')",
            &[&self.tenant_id, &customer],
        ).expect("fixture customer role");
        txn.execute(
            "SELECT set_config('humaux.tenant_id',$1,true)",
            &[&self.tenant_id.to_string()],
        )
        .expect("task binding tenant");
        txn.query_one(
            "SELECT coord.change_task_customer_binding(
                $1,$2,$3,$4,task_project_version,customer_binding_version,$5,$6,$6,$7
             ) FROM coord.tasks WHERE task_id=$2",
            &[
                &self.tenant_id,
                &task,
                &project,
                &vec![workspace],
                &customer,
                &vec![customer],
                &evidence_ids.first().expect("task Evidence"),
            ],
        )
        .expect("confirm the fixture task customer");
        txn.commit().expect("commit task fixtures");
        task
    }

    pub(crate) fn withhold_context_body(&mut self, evidence_id: Uuid) {
        assert_eq!(
            self.admin
                .execute(
                    "DELETE FROM private.events WHERE event_id=$1 AND EXISTS (
                 SELECT 1 FROM private.evidence_objects WHERE evidence_id=$1 AND tenant_id=$2)",
                    &[&evidence_id, &self.tenant_id],
                )
                .expect("withhold synthetic body, retaining its anchor"),
            1
        );
    }

    pub(crate) fn age_context_ticket(&mut self) {
        assert_eq!(
            self.admin
                .execute(
                    "UPDATE projection.stream_log SET issued_at = now() - interval '5 minutes'
             WHERE tenant_id=$1",
                    &[&self.tenant_id],
                )
                .expect("age a synthetic pending ticket"),
            1
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Card-31 pattern (card 33 leak fix): each seeded PRIMARY memory_evidence link enqueued a
        // DERIVED_CONSOLIDATE job (0164 trigger). They are deleted in their own autocommit
        // statement first, so a failure in the transaction below (which ends in the tenant delete)
        // cannot roll the job delete back.
        if let Err(error) = self.admin.execute(
            "DELETE FROM ops.jobs WHERE tenant_id = $1",
            &[&self.tenant_id],
        ) {
            eprintln!(
                "g80 handoff fixture job cleanup failed for tenant {}: {error}",
                self.tenant_id
            );
        }
        let cleanup = (|| -> Result<(), postgres::Error> {
            let mut txn = self.admin.transaction()?;
            if let Some(name) = self.direct_get_barrier.take() {
                txn.batch_execute(&format!(
                    "DROP POLICY IF EXISTS {name} ON private.memory_records; \
                     DROP FUNCTION IF EXISTS private.{name}()"
                ))?;
            }
            if let Some(name) = self.strict_proof_barrier.take() {
                txn.batch_execute(&format!(
                    "DROP POLICY IF EXISTS {name} ON ops.outbox; \
                     DROP FUNCTION IF EXISTS private.{name}()"
                ))?;
            }
            if self.has_context_tasks {
                // This fixture's project cannot be deleted through its normal lifecycle.
                txn.batch_execute(
                    &purge_tenant_fixture_sql(&self.tenant_id.to_string())
                        .expect("canonical fixture tenant"),
                )?;
            } else {
                txn.batch_execute(&format!(
                    "DELETE FROM private.context_bindings WHERE tenant_id = '{0}'; \
             DELETE FROM ops.selection_snapshot_items WHERE tenant_id = '{0}'; \
             DELETE FROM ops.selection_snapshots WHERE tenant_id = '{0}'; \
             DELETE FROM ops.outbox WHERE tenant_id = '{0}'; \
             DELETE FROM projection.stream_log WHERE tenant_id = '{0}'; \
             DELETE FROM projection.stream_checkpoints WHERE tenant_id = '{0}'; \
             DELETE FROM private.memory_evidence WHERE memory_id IN \
               (SELECT memory_id FROM private.memory_records WHERE tenant_id = '{0}'); \
             DELETE FROM private.memory_records WHERE tenant_id = '{0}'; \
             DELETE FROM private.events WHERE event_id IN \
               (SELECT evidence_id FROM private.evidence_objects WHERE tenant_id = '{0}'); \
             DELETE FROM private.evidence_objects WHERE tenant_id = '{0}'; \
             DELETE FROM control.private_reasoning_domains WHERE tenant_id = '{0}'; \
             DELETE FROM control.memberships WHERE tenant_id = '{0}'; \
             DELETE FROM control.tenants WHERE tenant_id = '{0}';",
                    self.tenant_id
                ))?;
            }
            if let Some(user_id) = self.strict_user_id {
                txn.execute("DELETE FROM control.users WHERE user_id = $1", &[&user_id])?;
            }
            txn.commit()
        })();
        if let Err(error) = cleanup {
            if std::thread::panicking() {
                eprintln!("g80 handoff fixture cleanup failed: {error}");
            } else {
                panic!("g80 handoff fixture cleanup failed: {error}");
            }
        }
    }
}

pub(crate) fn setup() -> Option<Fixture> {
    // A test that panicked while holding the lock poisons it; the next fixture is still valid.
    let quiet = QUIET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    setup_with_lock(Some(quiet))
}

fn setup_with_lock(quiet: Option<std::sync::MutexGuard<'static, ()>>) -> Option<Fixture> {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(NAME, "missing object: Postgres DSN", ExternalDep::Postgres);
        return None;
    };
    let Ok(options) = PgConnectOptions::from_str(&dsn) else {
        skip_or_fail(
            NAME,
            "invalid object: owner PostgreSQL DSN",
            ExternalDep::Postgres,
        );
        return None;
    };
    // ADR-0047 D-D / ADR-0050 D-B: the owner DSN *defines* the fixture target (any loopback
    // port/database); only loopback and a query-free DSN are enforced here, because this
    // fixture installs a RESTRICTIVE policy as the owner. Role DSNs must then name the same
    // target (`gateway_dsn`).
    if options.get_host() != "127.0.0.1" || dsn.contains(['?', '#']) {
        skip_or_fail(
            NAME,
            "invalid object: loopback owner fixture DSN",
            ExternalDep::Postgres,
        );
        return None;
    }
    // dep: PostgreSQL(owner) — HUMAUX_TEST_PG_DSN: seeds/cleans the fixture tenant and installs the barrier policy.
    // dep: PostgreSQL(any) — opens the role-scoped connection for `setup`
    let Ok(mut admin) = Client::connect(&dsn, NoTls) else {
        skip_or_fail(NAME, "missing object: live Postgres", ExternalDep::Postgres);
        return None;
    };
    let gateway_dsn = gateway_dsn()?;
    let tenant_id: Uuid = admin
        .query_one(
            "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
            &[&"e2e-fixture g80_31_handoff throwaway tenant"],
        )
        .expect("seed tenant")
        .get(0);
    let reasoning_domain_id: Uuid = admin
        .query_one(
            "INSERT INTO control.private_reasoning_domains (tenant_id, name) \
             VALUES ($1, 'g80_31 domain') RETURNING reasoning_domain_id",
            &[&tenant_id],
        )
        .expect("seed reasoning domain")
        .get(0);
    let evidence_id: Uuid = admin
        .query_one(
            "INSERT INTO private.evidence_objects \
               (tenant_id, evidence_kind, payload_sha256, data_class, origin_class, \
                visibility_class, reasoning_domain_id) \
             VALUES ($1, 'EVENT', $2, 'INTERNAL', 'DirectUserInput', 'TENANT_SHARED', $3) \
             RETURNING evidence_id",
            &[&tenant_id, &vec![0u8; 32], &reasoning_domain_id],
        )
        .expect("seed evidence")
        .get(0);
    admin
        .execute(
            "INSERT INTO private.events (event_id, event_kind, payload) \
             VALUES ($1, 'USER_MESSAGE', '{}'::jsonb)",
            &[&evidence_id],
        )
        .expect("seed event");
    Some(Fixture {
        admin,
        tenant_id,
        evidence_id,
        dsn: gateway_dsn,
        direct_get_barrier: None,
        strict_proof_barrier: None,
        strict_user_id: None,
        has_context_tasks: false,
        _quiet: quiet,
    })
}

/// 批量播 memory（SNAPSHOT 档 evidence，进得了 lane）。返回 id。
pub(crate) fn seed_many(f: &mut Fixture, authority: &str, n: usize) -> Vec<Uuid> {
    seed_for_evidence(f, f.evidence_id, authority, n)
}

pub(crate) fn seed_for_evidence(
    f: &mut Fixture,
    evidence_id: Uuid,
    authority: &str,
    n: usize,
) -> Vec<Uuid> {
    let confidence: f32 = 0.9;
    let mut out = Vec::with_capacity(n);
    let mut txn = f.admin.transaction().expect("begin");
    for _ in 0..n {
        let id: Uuid = txn
            .query_one(
                "INSERT INTO private.memory_records \
                   (tenant_id, memory_type, content, visibility_class, \
                    authority_class, confidence, status, asserted_at) \
                 VALUES ($1, 'NOTE', $2, 'TENANT_SHARED', $3, $4, 'active', now()) \
                 RETURNING memory_id",
                &[
                    &f.tenant_id,
                    &serde_json::json!({"fixture": NAME}),
                    &authority,
                    &confidence,
                ],
            )
            .expect("insert memory")
            .get(0);
        // dep: PostgreSQL(any) — pool/txn query execution
        txn.execute(
            "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode) \
             VALUES ($1, $2, 'PRIMARY', 'SNAPSHOT')",
            &[&id, &evidence_id],
        )
        .expect("link evidence");
        out.push(id);
    }
    txn.commit().expect("commit");
    out
}

pub(crate) fn scope_for(tenant_id: Uuid) -> Scope {
    Scope {
        tenant_id: TenantId(tenant_id),
        user_id: None,
        workspace_id: None,
        repository_id: None,
        task_id: None,
        run_id: None,
        agent_id: None,
    }
}

pub(crate) fn authorization_for(tenant_id: Uuid) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant_id),
        PrincipalId::new(),
        None,
        BoundedSet::new([]).expect("empty workspace grant set"),
    )
}

pub(crate) fn budget() -> ContextBudget {
    // 200 条噪声不进 mandatory（authority 不够），预算给足 constraint。
    ContextBudget::new(1_000_000, 500_000).expect("budget")
}
