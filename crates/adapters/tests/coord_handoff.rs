//! `adapters::tests::coord_handoff` — M18-HANDOFF-1: `coordinate.handoff` seals one run, publishes one facet and
//!   yields the lease in a single PG transaction (ADR-0109 `run_yield(HANDOFF)`, ADR-0143 §3 / G05-H1).
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, serde_json, tokio, uuid];
//!   services=[PostgreSQL(owner) r=[coord.handoffs, coord.task_runs, coord.tasks, private.continuity_facet_versions]
//!   w=[control.private_reasoning_domains, control.tenants, control.workspaces, coord.task_runs, private.evidence_objects,
//!   private.memory_evidence, private.memory_records], PostgreSQL(role_gateway)];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::coord_repo, adapters::coord_task_repo,
//!   adapters::postgres, application::coordination, domain::coordination, domain::error,
//!   domain::identity, domain::ids, humaux-testkit, testkit::fixture_purge]
//! Called-by: [cargo-test]
//! Invariants: [each handle owns throwaway tenants and purges them on drop; the Tokio runtime that opened the
//!   gateway pool stays alive for every pool query; a same-intent retry returns the original seal and does not
//!   publish a second facet; a failed facet publish rolls back the seal and leaves the run open]
//! Spec: ADR-0094 D-A; ADR-0109; ADR-0143 §3; §30.2; §79.2

use std::time::Duration;

use humaux_adapters::coord_repo::{self, ClaimedTaskRun};
use humaux_adapters::coord_task_repo;
use humaux_adapters::postgres::{PoolSettings, RuntimeDbPool};
use humaux_application::coordination::{
    HandoffCommand, HandoffEvidenceSource, HandoffFacetPublish, HandoffMemorySource, HandoffReceipt,
};
use humaux_domain::coordination::{FencingToken, TaskRunId};
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TaskId, TenantId, WorkspaceId};
use humaux_testkit::fixture_purge::purge_tenant_fixture_sql;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls};
use serde_json::json;
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(300);

fn dsn_as_role(admin_dsn: &str, role: &str) -> String {
    let sep = if admin_dsn.contains('?') { '&' } else { '?' };
    format!("{admin_dsn}{sep}options=-c%20role%3D{role}")
}

struct Handle {
    rt: tokio::runtime::Runtime,
    gateway: RuntimeDbPool,
    admin: Client,
    tenants: Vec<Uuid>,
    tenant_id: Uuid,
    workspace_id: Uuid,
    memory_id: Uuid,
    memory_hash: [u8; 32],
}

impl Drop for Handle {
    fn drop(&mut self) {
        for tenant_id in &self.tenants {
            let purged = purge_tenant_fixture_sql(&tenant_id.to_string())
                .and_then(|sql| self.admin.batch_execute(&sql).map_err(|e| e.to_string()));
            if let Err(error) = purged {
                eprintln!("coord_handoff cleanup failed for tenant {tenant_id}: {error}");
            }
        }
    }
}

struct HandoffFixture;

impl DbIntegrationFixture for HandoffFixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let dsn =
            std::env::var("HUMAUX_TEST_PG_DSN").map_err(|_| DbFixtureSkipReason::NoDatabaseUrl)?;
        // dep: PostgreSQL(owner) — fixture setup, catalog witnesses, and tenant purge
        let mut admin = Client::connect(&dsn, NoTls)
            .map_err(|e| DbFixtureSkipReason::ConnectFailed(e.to_string()))?;
        let sealed: bool = admin
            .query_one(
                "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('coord.handoffs')
                                 AND attname = 'idempotency_key' AND NOT attisdropped)",
                &[],
            )
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
            .get(0);
        if !sealed {
            return Err(DbFixtureSkipReason::IsolationSetupFailed(
                "missing object: coord.handoffs.idempotency_key (migration 0369)".to_string(),
            ));
        }
        let tenant_id = insert_tenant(&mut admin)?;
        let workspace_id = insert_workspace(&mut admin, tenant_id)?;
        let (memory_id, memory_hash) = seed_memory(&mut admin, tenant_id)?;
        let gateway_dsn = dsn_as_role(&dsn, "role_gateway");
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        let gateway = rt
            // dep: PostgreSQL(role_gateway) — the fixture pool that owns every adapter call
            .block_on(RuntimeDbPool::connect_with(
                &gateway_dsn,
                &PoolSettings {
                    max_connections: 4,
                    min_connections: 0,
                    acquire_timeout: Duration::from_secs(10),
                    idle_timeout: Duration::from_secs(60),
                    max_lifetime: Duration::from_secs(600),
                    statement_timeout: Duration::from_secs(30),
                    idle_in_transaction_timeout: Duration::from_secs(30),
                    application_name: "coord_handoff".to_owned(),
                },
            ))
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
        Ok(Handle {
            rt,
            gateway,
            admin,
            tenants: vec![tenant_id],
            tenant_id,
            workspace_id,
            memory_id,
            memory_hash,
        })
    }
}

fn insert_tenant(admin: &mut Client) -> Result<Uuid, DbFixtureSkipReason> {
    admin
        .query_one(
            "INSERT INTO control.tenants (name) VALUES ($1) RETURNING tenant_id",
            &[&"e2e-fixture coord_handoff.rs throwaway tenant"],
        )
        .map(|row| row.get(0))
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))
}

fn insert_workspace(admin: &mut Client, tenant_id: Uuid) -> Result<Uuid, DbFixtureSkipReason> {
    admin
        .query_one(
            "INSERT INTO control.workspaces (tenant_id, name) VALUES ($1, 'w') RETURNING workspace_id",
            &[&tenant_id],
        )
        .map(|row| row.get(0))
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))
}

fn seed_memory(
    admin: &mut Client,
    tenant_id: Uuid,
) -> Result<(Uuid, [u8; 32]), DbFixtureSkipReason> {
    let domain = Uuid::now_v7();
    let memory = Uuid::now_v7();
    let evidence = Uuid::now_v7();
    let evidence_hash = vec![0x5a_u8; 32];
    let content = json!({"continuity": "handoff source"});
    admin
        .batch_execute("BEGIN")
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?;
    let seeded = (|| {
        admin.execute(
            "INSERT INTO control.private_reasoning_domains(reasoning_domain_id,tenant_id,name) \
             VALUES($1,$2,'w1')",
            &[&domain, &tenant_id],
        )?;
        admin.execute(
            "INSERT INTO private.evidence_objects( \
              evidence_id,tenant_id,evidence_kind,payload_sha256,data_class,origin_class, \
              visibility_class,reasoning_domain_id) \
             VALUES($1,$2,'EVENT',$3,'PRIVATE','AuthenticatedAgent','TENANT_SHARED',$4)",
            &[&evidence, &tenant_id, &evidence_hash, &domain],
        )?;
        admin.execute(
            "INSERT INTO private.memory_records( \
              memory_id,tenant_id,memory_type,content,visibility_class,authority_class, \
              confidence,status,asserted_at) \
             VALUES($1,$2,'DECISION',$3,'TENANT_SHARED','ProjectDecision',1,'active',now())",
            &[&memory, &tenant_id, &content],
        )?;
        admin.execute(
            "INSERT INTO private.memory_evidence(memory_id,evidence_id,role,grounding_mode) \
             VALUES($1,$2,'SUPPORTING','IMMUTABLE')",
            &[&memory, &evidence],
        )?;
        Ok::<(), postgres::Error>(())
    })();
    match seeded {
        Ok(()) => admin
            .batch_execute("COMMIT")
            .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?,
        Err(error) => {
            let _ = admin.batch_execute("ROLLBACK");
            return Err(DbFixtureSkipReason::IsolationSetupFailed(error.to_string()));
        }
    }
    let hash: Vec<u8> = admin
        .query_one(
            "SELECT sha256(convert_to(content::text,'UTF8')) FROM private.memory_records WHERE memory_id=$1",
            &[&memory],
        )
        .map_err(|e| DbFixtureSkipReason::IsolationSetupFailed(e.to_string()))?
        .get(0);
    let memory_hash: [u8; 32] = hash.try_into().map_err(|_| {
        DbFixtureSkipReason::IsolationSetupFailed("memory content hash width".to_string())
    })?;
    Ok((memory, memory_hash))
}

fn scope_in(tenant: Uuid, workspace: Uuid, principal: Uuid) -> AuthorizationScope {
    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(principal),
        None,
        BoundedSet::new([WorkspaceId(workspace)]).expect("one workspace"),
    )
}

fn claimed(handle: &mut Handle, scope: &AuthorizationScope) -> (TaskId, ClaimedTaskRun, Uuid) {
    let task = handle
        .rt
        .block_on(coord_repo::submit(
            &handle.gateway,
            scope,
            "coord_handoff",
            "coord_handoff description",
        ))
        .expect("submit");
    let run = handle
        .rt
        .block_on(coord_repo::claim(&handle.gateway, scope, task, TTL))
        .expect("claim");
    let project_id: Uuid = handle
        .admin
        .query_one(
            "SELECT project_id FROM coord.tasks WHERE task_id = $1",
            &[&task.0],
        )
        .expect("project")
        .get(0);
    (task, run, project_id)
}

fn command(
    handle: &Handle,
    task: TaskId,
    run: &ClaimedTaskRun,
    project_id: Uuid,
    key: &str,
    summary: &str,
    memory_hash: [u8; 32],
) -> HandoffCommand {
    HandoffCommand {
        task_id: task,
        project_id,
        task_run_id: run.task_run_id,
        fencing_token: run.fencing_token,
        idempotency_key: key.to_owned(),
        summary: summary.to_owned(),
        remaining_items: vec![json!({"item": "remain"})],
        original_receipts: vec![json!({"receipt": "r1"})],
        artifact_pointers: vec![json!({"artifact": "a1"})],
        facet: HandoffFacetPublish {
            list_merge_attempts: 3,
            workspace_id: WorkspaceId(handle.workspace_id),
            project_id,
            facet_kind: "GOAL".to_owned(),
            body: json!({"goal": "handoff"}),
            memories: vec![HandoffMemorySource {
                memory_id: handle.memory_id,
                content_sha256: memory_hash,
            }],
            evidence: Vec::<HandoffEvidenceSource>::new(),
            removals: Vec::new(),
        },
    }
}

fn handoff(
    handle: &Handle,
    scope: &AuthorizationScope,
    command: &HandoffCommand,
) -> Result<HandoffReceipt, ErrorCode> {
    handle
        .rt
        .block_on(coord_task_repo::handoff(&handle.gateway, scope, command))
}

fn count(handle: &mut Handle, sql: &str) -> i64 {
    let tenant = handle.tenant_id;
    handle
        .admin
        .query_one(sql, &[&tenant])
        .expect("count")
        .get(0)
}

fn facet_versions(handle: &mut Handle, project_id: Uuid) -> i64 {
    handle
        .admin
        .query_one(
            "SELECT count(*) FROM private.continuity_facet_versions WHERE project_id = $1",
            &[&project_id],
        )
        .expect("facet versions")
        .get(0)
}

#[test]
fn handoff_seals_publishes_and_yields_the_run() {
    run_db_fixture::<HandoffFixture, _>(
        "handoff_seals_publishes_and_yields_the_run",
        |mut handle| {
            let principal = Uuid::now_v7();
            let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
            let (task, run, project_id) = claimed(&mut handle, &scope);
            let cmd = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-green",
                "yield for successor",
                handle.memory_hash,
            );
            let receipt = handoff(&handle, &scope, &cmd).expect("handoff");
            assert_eq!(receipt.intent_sha256, cmd.intent_sha256().expect("intent"));
            assert_eq!(
                count(
                    &mut handle,
                    "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
                ),
                1
            );
            assert_eq!(facet_versions(&mut handle, project_id), 1);
            let row = handle
                .admin
                .query_one(
                    "SELECT r.finished_at IS NOT NULL AS finished, t.state, t.fencing_seq \
                 FROM coord.task_runs r JOIN coord.tasks t ON t.task_id = r.task_id \
                 WHERE r.task_run_id = $1",
                    &[&run.task_run_id.0],
                )
                .expect("run state");
            assert!(row.get::<_, bool>("finished"));
            let state: String = row.get("state");
            assert!(state == "CLAIMED" || state == "WORKING");
            assert_eq!(row.get::<_, i64>("fencing_seq"), run.fencing_token.0);

            let retry = handoff(&handle, &scope, &cmd).expect("same-intent retry");
            assert_eq!(retry, receipt);
            assert_eq!(
                count(
                    &mut handle,
                    "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
                ),
                1
            );
            assert_eq!(facet_versions(&mut handle, project_id), 1);

            let next = handle
                .rt
                .block_on(coord_repo::claim(&handle.gateway, &scope, task, TTL))
                .expect("successor claim");
            assert_eq!(next.fencing_token.0, run.fencing_token.0 + 1);
            assert_eq!(
                handle.rt.block_on(coord_repo::heartbeat(
                    &handle.gateway,
                    &scope,
                    run.task_run_id,
                    run.fencing_token,
                    TTL
                )),
                Err(ErrorCode::Conflict)
            );
            assert_eq!(
                handle.rt.block_on(coord_repo::complete(
                    &handle.gateway,
                    &scope,
                    run.task_run_id,
                    run.fencing_token,
                    "late complete"
                )),
                Err(ErrorCode::Conflict)
            );
            let mut stale = cmd.clone();
            stale.idempotency_key = "handoff-stale".to_owned();
            assert_eq!(handoff(&handle, &scope, &stale), Err(ErrorCode::Conflict));
        },
    );
}

#[test]
fn wrong_expired_finished_or_stale_fence_is_rejected() {
    run_db_fixture::<HandoffFixture, _>(
        "wrong_expired_finished_or_stale_fence_is_rejected",
        |mut handle| {
            let principal = Uuid::now_v7();
            let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
            let (task, run, project_id) = claimed(&mut handle, &scope);
            let mut stale = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-bad-fence",
                "stale",
                handle.memory_hash,
            );
            stale.fencing_token = FencingToken(run.fencing_token.0 + 9);
            assert_eq!(handoff(&handle, &scope, &stale), Err(ErrorCode::Conflict));

            handle
                .admin
                .execute(
                    "UPDATE coord.task_runs SET lease_expires_at = clock_timestamp() - interval '1 second' \
                     WHERE task_run_id = $1",
                    &[&run.task_run_id.0],
                )
                .expect("expire");
            let expired = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-expired",
                "expired",
                handle.memory_hash,
            );
            assert_eq!(handoff(&handle, &scope, &expired), Err(ErrorCode::Conflict));

            handle
                .admin
                .execute(
                    "UPDATE coord.task_runs SET finished_at = clock_timestamp(), \
                     lease_expires_at = clock_timestamp() + interval '5 minutes' \
                     WHERE task_run_id = $1",
                    &[&run.task_run_id.0],
                )
                .expect("finish");
            let finished = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-finished",
                "finished",
                handle.memory_hash,
            );
            assert_eq!(
                handoff(&handle, &scope, &finished),
                Err(ErrorCode::Conflict)
            );
            assert_eq!(
                count(
                    &mut handle,
                    "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
                ),
                0
            );

            let missing = HandoffCommand {
                task_run_id: TaskRunId(Uuid::now_v7()),
                ..command(
                    &handle,
                    task,
                    &run,
                    project_id,
                    "handoff-missing-run",
                    "missing",
                    handle.memory_hash,
                )
            };
            assert_eq!(handoff(&handle, &scope, &missing), Err(ErrorCode::NotFound));
        },
    );
}

#[test]
fn cross_tenant_or_unauthorized_task_is_rejected() {
    run_db_fixture::<HandoffFixture, _>(
        "cross_tenant_or_unauthorized_task_is_rejected",
        |mut handle| {
            let principal = Uuid::now_v7();
            let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
            let (task, run, project_id) = claimed(&mut handle, &scope);
            let cmd = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-authz",
                "authz",
                handle.memory_hash,
            );

            let other_tenant = insert_tenant(&mut handle.admin).expect("other tenant");
            handle.tenants.push(other_tenant);
            let other_workspace =
                insert_workspace(&mut handle.admin, other_tenant).expect("other ws");
            let other_scope = scope_in(other_tenant, other_workspace, Uuid::now_v7());
            assert_eq!(
                handoff(&handle, &other_scope, &cmd),
                Err(ErrorCode::NotFound)
            );

            let foreign_workspace = Uuid::now_v7();
            let narrowed = scope_in(handle.tenant_id, foreign_workspace, principal);
            assert_eq!(handoff(&handle, &narrowed, &cmd), Err(ErrorCode::NotFound));
            assert_eq!(
                count(
                    &mut handle,
                    "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
                ),
                0
            );
        },
    );
}

#[test]
fn different_intent_same_idempotency_key_conflicts() {
    run_db_fixture::<HandoffFixture, _>(
        "different_intent_same_idempotency_key_conflicts",
        |mut handle| {
            let principal = Uuid::now_v7();
            let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
            let (task, run, project_id) = claimed(&mut handle, &scope);
            let first = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-same-key",
                "first intent",
                handle.memory_hash,
            );
            handoff(&handle, &scope, &first).expect("first seal");
            let mut second = first.clone();
            second.summary = "other intent".to_owned();
            assert_eq!(handoff(&handle, &scope, &second), Err(ErrorCode::Conflict));
        },
    );
}

#[test]
fn facet_publish_failure_rolls_back_the_seal_and_the_run() {
    run_db_fixture::<HandoffFixture, _>(
        "facet_publish_failure_rolls_back_the_seal_and_the_run",
        |mut handle| {
            let principal = Uuid::now_v7();
            let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
            let (task, run, project_id) = claimed(&mut handle, &scope);
            let cmd = command(
                &handle,
                task,
                &run,
                project_id,
                "handoff-facet-fail",
                "facet fail",
                [0x11; 32],
            );
            assert!(handoff(&handle, &scope, &cmd).is_err());
            assert_eq!(
                count(
                    &mut handle,
                    "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
                ),
                0
            );
            assert_eq!(facet_versions(&mut handle, project_id), 0);
            let finished: bool = handle
                .admin
                .query_one(
                    "SELECT finished_at IS NOT NULL FROM coord.task_runs WHERE task_run_id = $1",
                    &[&run.task_run_id.0],
                )
                .expect("run")
                .get(0);
            assert!(!finished);
        },
    );
}

#[test]
fn concurrent_double_handoff_commits_once() {
    run_db_fixture::<HandoffFixture, _>("concurrent_double_handoff_commits_once", |mut handle| {
        let principal = Uuid::now_v7();
        let scope = scope_in(handle.tenant_id, handle.workspace_id, principal);
        let (task, run, project_id) = claimed(&mut handle, &scope);
        let cmd = command(
            &handle,
            task,
            &run,
            project_id,
            "handoff-race",
            "race",
            handle.memory_hash,
        );
        let (left, right) = handle.rt.block_on(async {
            tokio::join!(
                coord_task_repo::handoff(&handle.gateway, &scope, &cmd),
                coord_task_repo::handoff(&handle.gateway, &scope, &cmd)
            )
        });
        let successes = [left.is_ok(), right.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(
            successes, 2,
            "same-intent concurrent retries share one seal"
        );
        assert_eq!(left.expect("left"), right.expect("right"));
        assert_eq!(
            count(
                &mut handle,
                "SELECT count(*) FROM coord.handoffs WHERE tenant_id = $1",
            ),
            1
        );
        assert_eq!(facet_versions(&mut handle, project_id), 1);
    });
}
