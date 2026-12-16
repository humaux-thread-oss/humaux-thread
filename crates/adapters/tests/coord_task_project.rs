//! `adapters::tests::coord_task_project` — M18-3a gate G-M18-6, dynamic half (ADR-0102 D-A, D-C, D-D): the one door
//!   `coord_task_repo::set_task_project_in_txn` writes `coord.tasks.project_id` and, in the same transaction, closes the
//!   old Project CONTAINS Task revision and opens the new one at one DB-clock instant; no other caller can write a
//!   CONTAINS revision.
//! Depends-on: crates=[humaux-application, humaux-projection, humaux-adapters, humaux-domain, humaux-testkit, postgres, sqlx, tokio];
//!   services=[PostgreSQL(owner) r=[coord.task_customer_bindings, coord.tasks, coord.workspace_unfiled_projects, private.memory_projects,
//!   private.project_task_relations] w=[coord.task_customer_bindings, coord.tasks, private.continuity_projects, private.evidence_objects,
//!   private.evidence_task_runs, private.memory_evidence, private.memory_records, private.project_task_relations, private.subject_roles, private.subjects]
//!   x=[coord.change_task_customer_binding], PostgreSQL(role_gateway) x=[coord.revoke_moved_task_customer_binding],
//!   PostgreSQL(role_migration_owner)];
//!   env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::brief_read, adapters::continuity_repo, application::brief, projection::serving, adapters::attribution_repo, adapters::coord_repo, adapters::coord_task_repo,
//!   adapters::memory_repo, adapters::relation_repo, adapters::tests::support::operation_receipt_fixture,
//!   domain::continuity, domain::coordination, domain::error, domain::identity, domain::ids, domain::relation, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [every move runs the real door in its own role_gateway transaction (tenant and user GUCs installed the
//!   way the gateway installs them); the owner connection only seeds projects and Evidence, reads the mapping and
//!   removes the append-only relation rows a committed test leaves; a rolled-back owner transaction carries the A3
//!   ladder run so the Evidence, carrier and memory rows it needs never outlive it; every refusal case has a passing
//!   positive control in the same test]
//! Spec: Baseline §6.1.4; §30; §52; §79.2; §80.1; ADR-0078 D-C; ADR-0102 D-A; ADR-0102 D-C; ADR-0102 D-D
//!
//! Runs on the real `coord.tasks.project_id` and `private.project_task_relations` (migrations 0249, 0252, 0255, 0289).
//! "The mapping" below is the pair of facts ADR-0102 D-A keeps in step: a non-Unfiled task has exactly one open CONTAINS
//! revision (its relation's highest revision, valid upper-unbounded) whose `src_id` is its `project_id`, and an Unfiled
//! task has none (N09 R3: Unfiled attributes nothing).
//!
//! | test | gate | injected fault that turns it red |
//! |---|---|---|
//! | `g_m18_6_a_move_closes_the_old_edge_and_opens_the_new_one_at_one_instant` | G-M18-6 (a) | the door skips the open (r2) or the close |
//! | `g_m18_6_b_a3_reads_the_old_project_before_the_move_and_the_new_one_from_it` | G-M18-6 (b) | the door skips the close (r1) |
//! | `g_m18_6_c_moving_back_reopens_the_same_relation` | G-M18-6 (c) | the open always mints a new relation id |
//! | `g_m18_6_d_append_revision_refuses_contains` | G-M18-6 (d) | `append_revision` stops refusing CONTAINS (r3) |
//! | `g_m18_6_e_an_invisible_target_is_not_found_and_writes_nothing` | G-M18-6 (e) | the visibility check moves after a write |
//! | `g_m18_6_f_concurrent_moves_never_leave_two_open_edges` | G-M18-6 (f) | the task row is read without `FOR UPDATE` |
//! | `g_m18_6_g_a_backfilled_edge_that_ends_in_the_future_is_cut_at_the_move` | ADR-0102 D-D | the close only ends open segments |
//! | `g_m18_6_h_an_invisible_source_is_not_found_and_writes_nothing` | G-M18-6 (h) | the door checks only the target's visibility |
//!
//! Skip contract (`humaux_testkit`, §79.2): no DSN / unreachable / migrations not applied each print a visible SKIP and
//! return (a required-DB run turns a skip red).

use std::collections::BTreeSet;
use std::ops::Bound::{Included, Unbounded};
use std::time::Duration;

use humaux_adapters::attribution_repo::AttributionLadder;
use humaux_adapters::coord_repo::{self, ClaimedTaskRun};
use humaux_adapters::coord_task_repo::set_task_project_in_txn;
use humaux_adapters::memory_repo::MemoryAttribution;
use humaux_adapters::relation_repo::append_revision;
use humaux_domain::continuity::ProjectId;
use humaux_domain::coordination::TaskCustomerBindingMethod;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::{AuthorizationScope, BoundedSet, PrincipalId};
use humaux_domain::ids::{TaskId, WorkspaceId};
use humaux_domain::relation::{
    DecidedBy, RelationEdge, RelationId, RelationKind, Timestamp, Validity,
};
use humaux_testkit::run_db_fixture;
use sqlx::types::Uuid;
use sqlx::{Connection, PgConnection};

#[allow(dead_code)]
#[path = "support/operation_receipt_fixture.rs"]
mod operation_receipt_fixture;

use operation_receipt_fixture::{Fixture, Handle};

const TTL: Duration = Duration::from_secs(300);

/// 2026-01-01T00:00:00Z in µs: the window of the `append_revision` control case.
const T0: i64 = 1_767_225_600_000_000;

/// One CONTAINS revision as `(relation_id, revision, segments)`, a segment being `(start, end)` in µs with `None` for
/// an open end.
type Edge = (Uuid, i64, Vec<(i64, Option<i64>)>);

/// Every task of the tenant with its column, whether that project is an Unfiled one, how many CONTAINS edges are open
/// for it and how many of those name the column's project.
const MAPPING_SQL: &str = "\
WITH live AS ( \
  SELECT cur.dst_id AS task_id, cur.src_id \
    FROM (SELECT DISTINCT ON (r.relation_id) r.src_id, r.dst_id, r.relation_kind, r.valid \
            FROM private.project_task_relations r WHERE r.tenant_id = $1 \
           ORDER BY r.relation_id, r.revision DESC) cur \
   WHERE cur.relation_kind = 'CONTAINS' AND upper_inf(cur.valid)) \
SELECT t.task_id, t.project_id, \
       EXISTS (SELECT 1 FROM coord.workspace_unfiled_projects u \
                WHERE u.tenant_id = t.tenant_id AND u.project_id = t.project_id), \
       (SELECT count(*) FROM live o WHERE o.task_id = t.task_id), \
       (SELECT count(*) FROM live o WHERE o.task_id = t.task_id AND o.src_id = t.project_id) \
  FROM coord.tasks t WHERE t.tenant_id = $1";

/// The owner DSN the fixture ran against.
fn dsn() -> String {
    std::env::var("HUMAUX_TEST_PG_DSN").expect("the fixture ran, so the DSN is set")
}

/// An Evidence of the fixture tenant: the authorization Evidence every revision of the door cites (0253).
fn authorization_evidence(handle: &mut Handle) -> Uuid {
    handle
        .admin
        .query_one(
            "INSERT INTO private.evidence_objects (tenant_id, evidence_kind, payload_sha256, data_class, \
               origin_class, visibility_class, visibility_workspace_id, reasoning_domain_id) \
             VALUES ($1, 'EVENT', sha256('coord_task_project authorization'::bytea), 'INTERNAL', \
               'DirectUserInput', 'WORKSPACE_SHARED', $2, $3) RETURNING evidence_id",
            &[
                &handle.tenant_id,
                &handle.workspace_id,
                &handle.reasoning_domain_id,
            ],
        )
        .expect("owner seeds the authorization Evidence")
        .get(0)
}

/// An ACTIVE project of `workspace` (owner INSERT; the door only needs the row, not its facet slots).
fn project(handle: &mut Handle, workspace: Uuid) -> Uuid {
    handle
        .admin
        .query_one(
            "INSERT INTO private.continuity_projects (project_id, tenant_id, workspace_id, title) \
             VALUES (uuidv7(), $1, $2, 'coord_task_project') RETURNING project_id",
            &[&handle.tenant_id, &workspace],
        )
        .expect("owner seeds a project")
        .get(0)
}

/// Two projects of the fixture workspace and the authorization Evidence.
fn world(handle: &mut Handle) -> (Uuid, Uuid, Uuid) {
    let workspace = handle.workspace_id;
    let authz = authorization_evidence(handle);
    (
        project(handle, workspace),
        project(handle, workspace),
        authz,
    )
}

/// The Unfiled project of the fixture workspace, which the first `submit` registers.
fn unfiled(handle: &mut Handle) -> Uuid {
    handle
        .admin
        .query_one(
            "SELECT project_id FROM coord.workspace_unfiled_projects WHERE tenant_id = $1 AND workspace_id = $2",
            &[&handle.tenant_id, &handle.workspace_id],
        )
        .expect("the submit registered the workspace's Unfiled project")
        .get(0)
}

#[test]
fn adr0141_binding_method_matches_live_pg_enum() {
    run_db_fixture::<Fixture, _>(
        "adr0141_binding_method_matches_live_pg_enum",
        |mut handle| {
            let actual: Vec<String> = handle
                .admin
                .query(
                    "SELECT enumlabel::text FROM pg_catalog.pg_enum e
                 JOIN pg_catalog.pg_type t ON t.oid = e.enumtypid
                 JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                 WHERE n.nspname = 'coord' AND t.typname = 'task_customer_binding_method'
                 ORDER BY enumsortorder",
                    &[],
                )
                .expect("read the deployed binding enum")
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert_eq!(
                actual,
                TaskCustomerBindingMethod::ALL.map(|value| value.as_db_str().to_owned())
            );
        },
    );
}

#[test]
fn adr0141_project_move_revokes_current_binding() {
    run_db_fixture::<Fixture, _>(
        "adr0141_project_move_revokes_current_binding",
        |mut handle| {
            let workspace = handle.workspace_id;
            let new = project(&mut handle, workspace);
            let authz = authorization_evidence(&mut handle);
            let task = submit(&handle);
            let old = unfiled(&mut handle);
            let subject: Uuid = handle
                .admin
                .query_one(
                    "INSERT INTO private.subjects (tenant_id, kind, display_name)
             VALUES ($1, 'ORGANISATION', 'customer fixture') RETURNING subject_id",
                    &[&handle.tenant_id],
                )
                .expect("seed the fixture subject")
                .get(0);
            handle
                .admin
                .execute(
                    "UPDATE coord.tasks SET customer_binding_version = 1
                     WHERE tenant_id = $1 AND task_id = $2",
                    &[&handle.tenant_id, &task.0],
                )
                .expect("seed the fixture version");
            let seed = "INSERT INTO coord.task_customer_bindings
           (tenant_id, task_id, confirmed_project_id, customer_subject_id, identity_subject_ids,
            customer_role_subject_ids, authorization_evidence_id, confirmation_method, binding_version)
           VALUES ($1, $2, $3, $4::uuid, ARRAY[$4::uuid], ARRAY[$4::uuid], $5, 'OWNER_CONSOLE', 1)";
            let parameters: &[&(dyn postgres::types::ToSql + Sync)] =
                &[&handle.tenant_id, &task.0, &old, &subject, &authz];
            assert_eq!(
                handle
                    .admin
                    .execute(seed, parameters)
                    .expect("seed the fixture binding"),
                1
            );
            assert_eq!(
                handle
                    .admin
                    .execute(seed, parameters)
                    .expect_err("one current binding per task")
                    .code(),
                Some(&postgres::error::SqlState::UNIQUE_VIOLATION),
            );

            let count = |handle: &mut Handle| -> i64 {
                handle
                    .admin
                    .query_one(
                        "SELECT count(*) FROM coord.task_customer_bindings
                 WHERE tenant_id = $1 AND task_id = $2",
                        &[&handle.tenant_id, &task.0],
                    )
                    .expect("read the fixture binding")
                    .get(0)
            };
            assert_eq!(move_task(&handle, authz, task, old), Ok(()));
            assert_eq!(
                count(&mut handle),
                1,
                "same-project move preserves the binding"
            );
            handle.rt.block_on(async {
                // dep: PostgreSQL(owner) — test opens a direct fixture connection before assuming gateway role
                let mut conn = PgConnection::connect(&dsn())
                    .await
                    .expect("owner connection");
                let mut txn = gateway_txn(&mut conn, &handle).await;
                sqlx::query("SELECT coord.revoke_moved_task_customer_binding($1, $2)")
                    .bind(handle.tenant_id)
                    .bind(task.0)
                    .execute(&mut *txn)
                    .await
                    .expect("try the move-only revocation with an unchanged project");
                txn.commit().await.expect("commit");
            });
            assert_eq!(
                count(&mut handle),
                1,
                "move-only revocation preserves a current binding"
            );
            assert_eq!(move_task(&handle, authz, task, new), Ok(()));
            assert_eq!(column(&mut handle, task), new);
            let bindings_after_move = count(&mut handle);
            assert_eq!(move_task(&handle, authz, task, old), Ok(()));
            let bindings_after_return = count(&mut handle);
            purge_relations(&mut handle);
            assert_eq!(
                bindings_after_move, 0,
                "moving away must revoke the binding"
            );
            assert_eq!(
                bindings_after_return, 0,
                "moving back must not restore the binding"
            );
        },
    );
}

#[test]
fn adr0141_project_move_advances_versions_for_unbound_task() {
    run_db_fixture::<Fixture, _>(
        "adr0141_project_move_advances_versions_for_unbound_task",
        |mut handle| {
            let (next, _, authz) = world(&mut handle);
            let task = submit(&handle);
            let home = unfiled(&mut handle);
            let versions = |handle: &mut Handle| -> (i64, i64) {
                let row = handle
                    .admin
                    .query_one(
                        "SELECT task_project_version, customer_binding_version FROM coord.tasks
                 WHERE tenant_id = $1 AND task_id = $2",
                        &[&handle.tenant_id, &task.0],
                    )
                    .expect("read persisted task and binding versions");
                (row.get(0), row.get(1))
            };
            assert_eq!(versions(&mut handle), (0, 0));
            assert_eq!(move_task(&handle, authz, task, next), Ok(()));
            let outbound = versions(&mut handle);
            assert_eq!(move_task(&handle, authz, task, next), Ok(()));
            let unchanged = versions(&mut handle);
            assert_eq!(move_task(&handle, authz, task, home), Ok(()));
            let returned = versions(&mut handle);
            purge_relations(&mut handle);
            assert_eq!(outbound, (1, 1), "moving away advances both versions");
            assert_eq!(
                unchanged, outbound,
                "same-project move leaves versions unchanged"
            );
            assert_eq!(returned, (2, 2), "moving back must keep advancing versions");
        },
    );
}

/// A fresh task of the fixture principal; it is born in the workspace's Unfiled project.
fn submit(handle: &Handle) -> TaskId {
    handle
        .rt
        .block_on(coord_repo::submit(
            &handle.runtime,
            &handle.auth,
            "coord_task_project",
            "M18-3a gate",
        ))
        .expect("submit")
}

/// A claimed run of `task` by the fixture principal.
fn claim(handle: &Handle, task: TaskId) -> ClaimedTaskRun {
    handle
        .rt
        .block_on(coord_repo::claim(&handle.runtime, &handle.auth, task, TTL))
        .expect("claim")
}

/// `coord.tasks.project_id` of `task`, read as the owner.
fn column(handle: &mut Handle, task: TaskId) -> Uuid {
    handle
        .admin
        .query_one(
            "SELECT project_id FROM coord.tasks WHERE tenant_id = $1 AND task_id = $2",
            &[&handle.tenant_id, &task.0],
        )
        .expect("owner reads the task")
        .get(0)
}

/// Every revision of `project CONTAINS task`, oldest first.
fn edges(handle: &mut Handle, project: Uuid, task: TaskId) -> Vec<Edge> {
    handle
        .admin
        .query(
            "SELECT r.relation_id, r.revision, \
                    array(SELECT (extract(epoch FROM lower(x)) * 1000000)::bigint \
                            FROM unnest(r.valid) x ORDER BY lower(x)), \
                    array(SELECT (extract(epoch FROM upper(x)) * 1000000)::bigint \
                            FROM unnest(r.valid) x ORDER BY lower(x)) \
               FROM private.project_task_relations r \
              WHERE r.tenant_id = $1 AND r.src_id = $2 AND r.dst_id = $3 AND r.relation_kind = 'CONTAINS' \
              ORDER BY r.revision",
            &[&handle.tenant_id, &project, &task.0],
        )
        .expect("owner reads the CONTAINS revisions")
        .iter()
        .map(|row| {
            let starts: Vec<i64> = row.get(2);
            let ends: Vec<Option<i64>> = row.get(3);
            (row.get(0), row.get(1), starts.into_iter().zip(ends).collect())
        })
        .collect()
}

/// How many revisions of any relation name `task`, read as the owner.
fn relation_rows(handle: &mut Handle, task: TaskId) -> i64 {
    handle
        .admin
        .query_one(
            "SELECT count(*) FROM private.project_task_relations WHERE tenant_id = $1 AND dst_id = $2",
            &[&handle.tenant_id, &task.0],
        )
        .expect("owner counts the revisions")
        .get(0)
}

/// The tasks of the tenant that break the mapping (see the module doc); empty when it holds everywhere.
fn violations(handle: &mut Handle) -> Vec<String> {
    handle
        .admin
        .query(MAPPING_SQL, &[&handle.tenant_id])
        .expect("owner reads the mapping")
        .iter()
        .filter_map(|row| {
            let (task, project): (Uuid, Uuid) = (row.get(0), row.get(1));
            let (is_unfiled, open, matching): (bool, i64, i64) =
                (row.get(2), row.get(3), row.get(4));
            let holds = if is_unfiled {
                open == 0
            } else {
                open == 1 && matching == 1
            };
            (!holds).then(|| {
                format!(
                    "task {task} in {project}: unfiled={is_unfiled} open={open} matching={matching}"
                )
            })
        })
        .collect()
}

/// Removes the append-only relation rows a committed test leaves (replica mode lets the owner past their triggers);
/// the fixture's own teardown knows nothing about them.
fn purge_relations(handle: &mut Handle) {
    let tenant = handle.tenant_id;
    handle
        .admin
        .batch_execute(&format!(
            "SET session_replication_role = replica; \
             DELETE FROM private.project_task_relations WHERE tenant_id = '{tenant}'; \
             SET session_replication_role = DEFAULT;"
        ))
        .expect("owner purges the relation rows");
}

/// One owner connection switched to `role_gateway` with the request GUCs the gateway installs, in a new transaction.
async fn gateway_txn<'c>(
    conn: &'c mut PgConnection,
    handle: &Handle,
) -> sqlx::Transaction<'c, sqlx::Postgres> {
    // dep: PostgreSQL(any) — pool/txn query execution
    let mut txn = conn.begin().await.expect("begin");
    gateway_scope(&mut txn, handle).await;
    txn
}

async fn gateway_scope(txn: &mut sqlx::Transaction<'_, sqlx::Postgres>, handle: &Handle) {
    // dep: PostgreSQL(role_gateway) — test switches PG role to exercise RLS
    sqlx::query("SET LOCAL ROLE role_gateway")
        .execute(&mut **txn)
        .await
        .expect("gateway role");
    tenant_scope(txn, handle.tenant_id, handle.user_id).await;
}

async fn tenant_scope(txn: &mut sqlx::Transaction<'_, sqlx::Postgres>, tenant: Uuid, user: Uuid) {
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(tenant.to_string())
    .bind(user.to_string())
    .execute(&mut **txn)
    .await
    .expect("request GUCs");
}

/// `principal:<fixture user>`: an ACTIVE member of the fixture tenant (0253).
fn decider(handle: &Handle) -> DecidedBy {
    DecidedBy::Principal(PrincipalId(handle.user_id))
}

/// The door in its own `role_gateway` transaction. The transaction is committed whatever the door answered, so a
/// refusal that had written anything would show in the tables the caller reads next.
async fn move_in(
    handle: &Handle,
    authz: Uuid,
    task: TaskId,
    project: Uuid,
) -> Result<(), ErrorCode> {
    // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
    let mut conn = PgConnection::connect(&dsn())
        .await
        .expect("owner connection");
    let mut txn = gateway_txn(&mut conn, handle).await;
    let moved = set_task_project_in_txn(
        &mut txn,
        &handle.auth,
        task,
        ProjectId(project),
        &decider(handle),
        &[],
        authz,
    )
    .await;
    txn.commit().await.expect("commit");
    moved
}

/// [`move_in`] to completion.
fn move_task(handle: &Handle, authz: Uuid, task: TaskId, project: Uuid) -> Result<(), ErrorCode> {
    handle.rt.block_on(move_in(handle, authz, task, project))
}

/// The projects A3 attributes a memory to, when its attribution Evidence occurred at `occurred_at` (µs) on `run`: one
/// rolled-back owner transaction seeds that Evidence, its task-run carrier and a memory, runs the real
/// [`AttributionLadder`], and reads the `memory_projects` rows it wrote.
fn attribute(handle: &Handle, run: &ClaimedTaskRun, occurred_at: i64) -> Vec<Uuid> {
    handle.rt.block_on(async {
        // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
        let mut conn = PgConnection::connect(&dsn())
            .await
            .expect("owner connection");
        // dep: PostgreSQL(any) — pool/txn query execution
        let mut txn = conn.begin().await.expect("begin");
        sqlx::query("SELECT set_config('humaux.tenant_id', $1, true)")
            .bind(handle.tenant_id.to_string())
            .execute(&mut *txn)
            .await
            .expect("session tenant");
        let evidence: Uuid = sqlx::query_scalar(
            "INSERT INTO private.evidence_objects (tenant_id, evidence_kind, payload_sha256, data_class, \
               origin_class, visibility_class, visibility_workspace_id, reasoning_domain_id, occurred_at) \
             VALUES ($1, 'EVENT', sha256(convert_to($2, 'UTF8')), 'INTERNAL', 'DirectUserInput', \
               'WORKSPACE_SHARED', $3, $4, \
               to_timestamp($5::bigint / 1000000) + ($5::bigint % 1000000) * interval '1 microsecond') \
             RETURNING evidence_id",
        )
        .bind(handle.tenant_id)
        .bind(format!("coord_task_project {occurred_at}"))
        .bind(handle.workspace_id)
        .bind(handle.reasoning_domain_id)
        .bind(occurred_at)
        .fetch_one(&mut *txn)
        .await
        .expect("owner seeds the attribution Evidence");
        sqlx::query(
            "INSERT INTO private.evidence_task_runs (tenant_id, evidence_id, task_run_id, fencing_token) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(handle.tenant_id)
        .bind(evidence)
        .bind(run.task_run_id.0)
        .bind(run.fencing_token.0)
        .execute(&mut *txn)
        .await
        .expect("owner seeds the task-run carrier");
        let memory: Uuid = sqlx::query_scalar(
            "INSERT INTO private.memory_records (tenant_id, memory_type, content, visibility_class, \
               visibility_workspace_id, authority_class, confidence, status, asserted_at) \
             VALUES ($1, 'NOTE', jsonb_build_object('fixture', 'coord_task_project'), 'WORKSPACE_SHARED', $2, \
               'ProjectConstraint', 0.9, 'active', clock_timestamp()) RETURNING memory_id",
        )
        .bind(handle.tenant_id)
        .bind(handle.workspace_id)
        .fetch_one(&mut *txn)
        .await
        .expect("owner seeds the memory");
        sqlx::query(
            "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, grounding_mode) \
             VALUES ($1, $2, 'PRIMARY', 'SNAPSHOT')",
        )
        .bind(memory)
        .bind(evidence)
        .execute(&mut *txn)
        .await
        .expect("owner links the memory to its Evidence");
        AttributionLadder
            .link_memory_projects(&mut txn, handle.tenant_id, memory, evidence)
            .await
            .expect("the ladder runs");
        let projects: Vec<Uuid> = sqlx::query_scalar(
            "SELECT project_id FROM private.memory_projects WHERE tenant_id = $1 AND memory_id = $2 \
             ORDER BY project_id",
        )
        .bind(handle.tenant_id)
        .bind(memory)
        .fetch_all(&mut *txn)
        .await
        .expect("owner reads memory_projects");
        txn.rollback().await.expect("rollback");
        projects
    })
}

/// G-M18-6 (a): a move writes the column and, at one instant `t`, ends the old project's edge and opens the new one's;
/// the mapping holds after every step, and a move into Unfiled closes without opening.
#[test]
fn g_m18_6_a_move_closes_the_old_edge_and_opens_the_new_one_at_one_instant() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_a_move_closes_the_old_edge_and_opens_the_new_one_at_one_instant",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            let task = submit(&handle);
            let home = unfiled(&mut handle);
            assert_eq!(column(&mut handle, task), home, "a submit lands in Unfiled");
            assert!(
                edges(&mut handle, home, task).is_empty(),
                "Unfiled carries no CONTAINS"
            );

            assert_eq!(move_task(&handle, authz, task, p1), Ok(()), "Unfiled -> P1");
            assert_eq!(move_task(&handle, authz, task, p2), Ok(()), "P1 -> P2");
            let on_p1 = edges(&mut handle, p1, task);
            let on_p2 = edges(&mut handle, p2, task);
            let column_now = column(&mut handle, task);
            let broken = violations(&mut handle);
            assert_eq!(column_now, p2, "the column follows the move");
            assert_eq!(broken, Vec::<String>::new(), "the mapping holds");
            assert_eq!(
                on_p1.iter().map(|e| e.1).collect::<Vec<_>>(),
                [1, 2],
                "P1: opened, then closed"
            );
            let t0 = on_p1[0].2[0].0;
            let t1 = on_p2[0].2[0].0;
            assert!(t0 < t1, "the second move is later on the DB clock");
            assert_eq!(on_p1[0].2, [(t0, None)], "P1 revision 1 is open from t0");
            assert_eq!(
                on_p1[1].2,
                [(t0, Some(t1))],
                "P1's latest valid ends exactly where P2's begins"
            );
            assert_eq!(on_p1[0].0, on_p1[1].0, "one relation id for the edge");
            assert_eq!(
                on_p2.iter().map(|e| (e.1, e.2.clone())).collect::<Vec<_>>(),
                [(1, vec![(t1, None)])],
                "P2 is open from t1"
            );

            assert_eq!(
                move_task(&handle, authz, task, home),
                Ok(()),
                "P2 -> Unfiled"
            );
            let closed = edges(&mut handle, p2, task);
            let home_edges = edges(&mut handle, home, task);
            let column_home = column(&mut handle, task);
            let broken = violations(&mut handle);
            assert_eq!(column_home, home);
            assert!(home_edges.is_empty(), "Unfiled still carries none");
            assert_eq!(closed.len(), 2, "P2: opened, then closed");
            assert!(
                closed[1].2.iter().all(|(_, end)| end.is_some()),
                "P2 has no open segment left"
            );
            assert_eq!(broken, Vec::<String>::new(), "the mapping holds in Unfiled");
            purge_relations(&mut handle);
        },
    );
}

/// G-M18-6 (b): A3 through the real ladder reads the old project for an Evidence that occurred before the move and
/// the new one from the move on, with no gap or overlap at `t` itself.
#[test]
fn g_m18_6_b_a3_reads_the_old_project_before_the_move_and_the_new_one_from_it() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_b_a3_reads_the_old_project_before_the_move_and_the_new_one_from_it",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            let task = submit(&handle);
            let run = claim(&handle, task);
            assert_eq!(move_task(&handle, authz, task, p1), Ok(()), "Unfiled -> P1");
            assert_eq!(move_task(&handle, authz, task, p2), Ok(()), "P1 -> P2");
            let t = edges(&mut handle, p2, task)[0].2[0].0;
            let before = attribute(&handle, &run, t - 1);
            let at = attribute(&handle, &run, t);
            let after = attribute(&handle, &run, t + 1_000_000);
            purge_relations(&mut handle);
            assert_eq!(before, [p1], "occurred_at before t: P1 only");
            assert_eq!(at, [p2], "occurred_at at t: P2 only");
            assert_eq!(after, [p2], "occurred_at after t: P2 only");
        },
    );
}

/// G-M18-6 (c): moving back to a project reuses that project's relation (revision 3, two segments), so the unique
/// revision-1 index never fires.
#[test]
fn g_m18_6_c_moving_back_reopens_the_same_relation() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_c_moving_back_reopens_the_same_relation",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            let task = submit(&handle);
            for (step, target) in [("P1", p1), ("P2", p2), ("P1 again", p1)] {
                assert_eq!(move_task(&handle, authz, task, target), Ok(()), "-> {step}");
            }
            let on_p1 = edges(&mut handle, p1, task);
            let on_p2 = edges(&mut handle, p2, task);
            let broken = violations(&mut handle);
            let column_now = column(&mut handle, task);
            purge_relations(&mut handle);
            assert_eq!(column_now, p1);
            assert_eq!(broken, Vec::<String>::new(), "the mapping holds");
            assert_eq!(
                on_p1.iter().map(|e| e.1).collect::<Vec<_>>(),
                [1, 2, 3],
                "P1: opened, closed, reopened"
            );
            assert_eq!(
                on_p1.iter().map(|e| e.0).collect::<BTreeSet<_>>().len(),
                1,
                "one relation id for P1 CONTAINS the task"
            );
            let (t0, t1) = (on_p1[0].2[0].0, on_p2[0].2[0].0);
            let t2 = on_p2[1].2[0].1.expect("P2 was closed by the move back");
            assert_eq!(
                on_p1[2].2,
                [(t0, Some(t1)), (t2, None)],
                "revision 3 keeps the first stay and opens a second at the move back"
            );
        },
    );
}

/// ADR-0102 D-D: 0289 backfills the column from any CONTAINS whose valid contains `now()`, a finite future end included;
/// the first move away must cut that segment at `t` too, or A3 would read the old project next to the new one.
#[test]
fn g_m18_6_g_a_backfilled_edge_that_ends_in_the_future_is_cut_at_the_move() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_g_a_backfilled_edge_that_ends_in_the_future_is_cut_at_the_move",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            let task = submit(&handle);
            // The state the backfill leaves: the column names P1 and P1's edge is valid until next month.
            handle
                .admin
                .execute(
                    "INSERT INTO private.project_task_relations (tenant_id, relation_id, revision, src_id, dst_id, \
                       relation_kind, valid, decided_by, factual_evidence_ids, authorization_evidence_id) \
                     VALUES ($1, uuidv7(), 1, $2, $3, 'CONTAINS', \
                       tstzmultirange(tstzrange(now() - interval '1 hour', now() + interval '30 days', '[)')), \
                       'rule:fixture@1', '{}', $4)",
                    &[&handle.tenant_id, &p1, &task.0, &authz],
                )
                .expect("owner seeds the legacy edge");
            handle
                .admin
                .execute(
                    "UPDATE coord.tasks SET project_id = $2 WHERE tenant_id = $1 AND task_id = $3",
                    &[&handle.tenant_id, &p1, &task.0],
                )
                .expect("owner places the task in P1");
            assert_eq!(move_task(&handle, authz, task, p2), Ok(()), "P1 -> P2");
            let on_p1 = edges(&mut handle, p1, task);
            let on_p2 = edges(&mut handle, p2, task);
            purge_relations(&mut handle);
            let t = on_p2[0].2[0].0;
            assert_eq!(on_p1.iter().map(|e| e.1).collect::<Vec<_>>(), [1, 2]);
            assert_eq!(
                on_p1[1]
                    .2
                    .iter()
                    .map(|segment| segment.1)
                    .collect::<Vec<_>>(),
                [Some(t)],
                "the legacy segment now ends where P2's begins"
            );
        },
    );
}

/// ADR-0102 D-A/D-D: a future CONTAINS skipped by backfill must not join P2 after a successful move.
#[test]
fn g_m18_6_i_unfiled_move_supersedes_a_future_contains() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_i_unfiled_move_supersedes_a_future_contains",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            let task = submit(&handle);
            let run = claim(&handle, task);
            let home = unfiled(&mut handle);
            assert!(
                handle
                    .auth
                    .allowed_workspace_ids()
                    .contains(&WorkspaceId(handle.workspace_id))
            );

            let seed = handle
                .admin
                .query_one(
                    "INSERT INTO private.project_task_relations (tenant_id, relation_id, revision, src_id, dst_id, \
                       relation_kind, valid, decided_by, factual_evidence_ids, authorization_evidence_id) \
                     VALUES ($1, uuidv7(), 1, $2, $3, 'CONTAINS', \
                       tstzmultirange(tstzrange(now() + interval '30 days', NULL, '[)')), \
                       'rule:fixture@1', '{}', $4) \
                     RETURNING (extract(epoch FROM lower(valid)) * 1000000)::bigint, valid @> now()",
                    &[&handle.tenant_id, &p1, &task.0, &authz],
                )
                .expect("seed the future P1 edge left by 0289");
            let b: i64 = seed.get(0);
            let current: bool = seed.get(1);
            let initial = column(&mut handle, task);
            let rows = relation_rows(&mut handle, task);
            let legacy = attribute(&handle, &run, b);
            if initial != home || rows != 1 || current || legacy != [p1] {
                purge_relations(&mut handle);
                panic!(
                    "legacy control: column={initial}, Unfiled={home}, rows={rows}, current={current}, A3({b})={legacy:?}, expected only {p1}"
                );
            }
            if let Err(error) = move_task(&handle, authz, task, p2) {
                purge_relations(&mut handle);
                panic!("Unfiled -> P2 refused before post-move checks: {error:?}");
            }

            let placed = column(&mut handle, task);
            let on_p1 = edges(&mut handle, p1, task);
            let on_p2 = edges(&mut handle, p2, task);
            let broken = violations(&mut handle);
            let a3 = [b - 1, b, b + 1].map(|at| attribute(&handle, &run, at));
            eprintln!(
                "B={b} P1={p1} {on_p1:?} P2={p2} {on_p2:?} column={placed} violations={broken:?} A3(-1us,0,+1us)={a3:?}"
            );
            purge_relations(&mut handle);
            assert_eq!(placed, p2, "the column follows the move");
            assert!(
                on_p2
                    .last()
                    .and_then(|e| e.2.last())
                    .is_some_and(|&(t, end)| end.is_none() && b - t > 86_400_000_000),
                "P2 must open more than a day before B"
            );
            assert_eq!(
                a3,
                [vec![p2], vec![p2], vec![p2]],
                "only P2 across the legacy boundary"
            );
            assert_eq!(broken, Vec::<String>::new(), "the mapping holds");
        },
    );
}

/// G-M18-6 (d): `relation_repo::append_revision` refuses a CONTAINS edge before any SQL, so the door is the only way
/// in; the same call for `REFERENCES` is the positive control.
#[test]
fn g_m18_6_d_append_revision_refuses_contains() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_d_append_revision_refuses_contains",
        |mut handle| {
            let (p1, _, authz) = world(&mut handle);
            let task = submit(&handle);
            let contains = RelationEdge {
                src_id: p1,
                kind: RelationKind::Contains,
                dst_id: task.0,
            };
            let references = RelationEdge {
                kind: RelationKind::References,
                ..contains
            };
            let (refused_relation, control_relation) = (RelationId::new(), RelationId::new());
            let valid = Validity::new(&[(Included(Timestamp::Micros(T0)), Unbounded)])
                .expect("open window");
            let decided = decider(&handle);
            let (refused, rows_after_refusal, control) = handle.rt.block_on(async {
                // dep: PostgreSQL(owner) — test opens a direct PG connection for setup/verification
                let mut conn = PgConnection::connect(&dsn())
                    .await
                    .expect("owner connection");
                let mut txn = gateway_txn(&mut conn, &handle).await;
                let refused = append_revision(
                    &mut txn,
                    &contains,
                    refused_relation,
                    0,
                    &valid,
                    &decided,
                    None,
                    &[],
                    authz,
                )
                .await;
                let rows: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM private.project_task_relations WHERE relation_id = $1",
                )
                .bind(refused_relation.0)
                .fetch_one(&mut *txn)
                .await
                .expect("the refused relation's rows");
                let control = append_revision(
                    &mut txn,
                    &references,
                    control_relation,
                    0,
                    &valid,
                    &decided,
                    None,
                    &[],
                    authz,
                )
                .await;
                txn.rollback().await.expect("rollback");
                (refused, rows, control)
            });
            assert_eq!(refused, Err(ErrorCode::InvalidInput), "CONTAINS is refused");
            assert_eq!(rows_after_refusal, 0, "and writes no row");
            assert_eq!(control, Ok(1), "REFERENCES stays free");
        },
    );
}

/// G-M18-6 (e): a target the scope cannot see (unknown, archived, or outside the scope) and an absent task are
/// `NOT_FOUND`, and the committed transaction left the column and the relations untouched; a visible target moves.
#[test]
fn g_m18_6_e_an_invisible_target_is_not_found_and_writes_nothing() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_e_an_invisible_target_is_not_found_and_writes_nothing",
        |mut handle| {
            let (visible, archived, authz) = world(&mut handle);
            assert_eq!(
                handle
                    .admin
                    .execute(
                        "UPDATE private.continuity_projects SET lifecycle_state = 'ARCHIVED' \
                     WHERE tenant_id = $1 AND project_id = $2",
                        &[&handle.tenant_id, &archived],
                    )
                    .expect("owner archives the target (0136)"),
                1
            );
            let task = submit(&handle);
            let home = unfiled(&mut handle);
            let other_workspace = handle.seed_workspace();
            let elsewhere = project(&mut handle, other_workspace);
            for (label, target) in [
                ("unknown project", Uuid::now_v7()),
                ("archived project", archived),
                ("project of a workspace outside the scope", elsewhere),
            ] {
                assert_eq!(
                    move_task(&handle, authz, task, target),
                    Err(ErrorCode::NotFound),
                    "{label}"
                );
                assert_eq!(column(&mut handle, task), home, "{label}: column untouched");
                assert_eq!(
                    relation_rows(&mut handle, task),
                    0,
                    "{label}: no relation row"
                );
            }
            assert_eq!(
                move_task(&handle, authz, TaskId(Uuid::now_v7()), visible),
                Err(ErrorCode::NotFound),
                "absent task"
            );
            assert_eq!(move_task(&handle, authz, task, visible), Ok(()), "control");
            let column_now = column(&mut handle, task);
            purge_relations(&mut handle);
            assert_eq!(column_now, visible);
        },
    );
}

/// G-M18-6 (h), §6.1.4: closing a source's CONTAINS revision requires visibility of that endpoint too.
#[test]
fn g_m18_6_h_an_invisible_source_is_not_found_and_writes_nothing() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_h_an_invisible_source_is_not_found_and_writes_nothing",
        |mut handle| {
            let (source, _, authz) = world(&mut handle);
            let other_workspace = handle.seed_workspace();
            let target = project(&mut handle, other_workspace);
            let source_scope = handle.auth.clone();
            let target_scope = AuthorizationScope::new(
                source_scope.tenant_id(),
                source_scope.principal(),
                source_scope.user_id(),
                BoundedSet::new([WorkspaceId(other_workspace)]).expect("one workspace"),
            );
            let both_scope = AuthorizationScope::new(
                source_scope.tenant_id(),
                source_scope.principal(),
                source_scope.user_id(),
                BoundedSet::new([
                    WorkspaceId(handle.workspace_id),
                    WorkspaceId(other_workspace),
                ])
                .expect("two workspaces"),
            );
            for filed in [false, true] {
                handle.auth = source_scope.clone();
                let task = submit(&handle);
                if filed {
                    assert_eq!(move_task(&handle, authz, task, source), Ok(()));
                }
                let before = (column(&mut handle, task), relation_rows(&mut handle, task));
                assert_eq!(before.1, i64::from(filed));
                let source_edges = edges(&mut handle, before.0, task);
                handle.auth = target_scope.clone();
                assert_eq!(
                    move_task(&handle, authz, task, target),
                    Err(ErrorCode::NotFound),
                    "invisible source (filed={filed})"
                );
                assert_eq!(
                    (column(&mut handle, task), relation_rows(&mut handle, task)),
                    before
                );
                assert_eq!(edges(&mut handle, before.0, task), source_edges);
                handle.auth = both_scope.clone();
                assert_eq!(move_task(&handle, authz, task, target), Ok(()), "control");
                assert_eq!(column(&mut handle, task), target);
                assert_eq!(relation_rows(&mut handle, task), if filed { 3 } else { 1 });
                assert_eq!(violations(&mut handle), Vec::<String>::new());
            }
            handle.auth = source_scope;
            purge_relations(&mut handle);
        },
    );
}

/// G-M18-6 (j): a caller may commit a refusal, so even the visible source must be untouched.
#[test]
fn g_m18_6_j_an_invisible_future_source_prevents_a_partial_move() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_j_an_invisible_future_source_prevents_a_partial_move",
        |mut handle| {
            let (source, target, authz) = world(&mut handle);
            let task = submit(&handle);
            assert_eq!(move_task(&handle, authz, task, source), Ok(()));
            let other = handle.seed_workspace();
            let hidden = project(&mut handle, other);
            handle
                .admin
                .execute(
                    "INSERT INTO private.project_task_relations (tenant_id, relation_id, revision, src_id, dst_id, \
                       relation_kind, valid, decided_by, factual_evidence_ids, authorization_evidence_id) \
                     VALUES ($1, uuidv7(), 1, $2, $3, 'CONTAINS', \
                       tstzmultirange(tstzrange(now() + interval '30 days', NULL, '[)')), \
                       'rule:fixture@1', '{}', $4)",
                    &[&handle.tenant_id, &hidden, &task.0, &authz],
                )
                .expect("seed the future source outside the caller's workspace");

            let refused = move_task(&handle, authz, task, target);
            let after_refusal = (column(&mut handle, task), relation_rows(&mut handle, task));
            let scope = &handle.auth;
            handle.auth = AuthorizationScope::new(
                scope.tenant_id(),
                scope.principal(),
                scope.user_id(),
                BoundedSet::new([WorkspaceId(handle.workspace_id), WorkspaceId(other)])
                    .expect("two workspaces"),
            );
            let moved = move_task(&handle, authz, task, target);
            let placed = column(&mut handle, task);
            let future = edges(&mut handle, hidden, task);
            let broken = violations(&mut handle);
            purge_relations(&mut handle);

            assert_eq!(refused, Err(ErrorCode::NotFound));
            assert_eq!(after_refusal, (source, 2), "neither source was closed");
            assert_eq!(moved, Ok(()), "both sources visible");
            assert_eq!(placed, target);
            assert_eq!(future.len(), 2);
            assert!(future[1].2.is_empty(), "the future source was retracted");
            assert!(broken.is_empty(), "{broken:?}");
        },
    );
}

/// G-M18-6 (f): two moves of one task, racing for its row, take turns; whichever lands last, the task has exactly one
/// open edge and it is the column's project.
#[test]
fn g_m18_6_f_concurrent_moves_never_leave_two_open_edges() {
    run_db_fixture::<Fixture, _>(
        "g_m18_6_f_concurrent_moves_never_leave_two_open_edges",
        |mut handle| {
            let (p1, p2, authz) = world(&mut handle);
            for round in 0..8 {
                let task = submit(&handle);
                let (to_p1, to_p2) = handle.rt.block_on(async {
                    tokio::join!(
                        move_in(&handle, authz, task, p1),
                        move_in(&handle, authz, task, p2)
                    )
                });
                assert_eq!((to_p1, to_p2), (Ok(()), Ok(())), "round {round}");
            }
            let broken = violations(&mut handle);
            purge_relations(&mut handle);
            assert_eq!(broken, Vec::<String>::new(), "the mapping holds");
        },
    );
}

type PgTxn<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

#[derive(Clone, Copy)]
struct BindingIntent {
    tenant: Uuid,
    task: TaskId,
    project: Uuid,
    workspace: Uuid,
    task_version: i64,
    binding_version: i64,
    customer: Option<Uuid>,
    evidence: Uuid,
}

const CHANGE_BINDING: &str =
    "SELECT coord.change_task_customer_binding($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";

async fn binding_change(txn: &mut PgTxn<'_>, intent: BindingIntent) -> Result<i64, sqlx::Error> {
    let subjects: Vec<_> = intent.customer.into_iter().collect();
    binding_change_with_scope(txn, intent, &subjects, &subjects).await
}

async fn binding_change_with_scope(
    txn: &mut PgTxn<'_>,
    intent: BindingIntent,
    identities: &[Uuid],
    customer_roles: &[Uuid],
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(CHANGE_BINDING)
        .bind(intent.tenant)
        .bind(intent.task.0)
        .bind(intent.project)
        .bind([intent.workspace])
        .bind(intent.task_version)
        .bind(intent.binding_version)
        .bind(intent.customer)
        .bind(identities)
        .bind(customer_roles)
        .bind(intent.evidence)
        .fetch_one(&mut **txn)
        .await
}

async fn binding_owner_scope(txn: &mut PgTxn<'_>, handle: &Handle) {
    // dep: PostgreSQL(role_migration_owner) — exercise the storage function under FORCE RLS
    sqlx::query("SET LOCAL ROLE role_migration_owner")
        .execute(&mut **txn)
        .await
        .expect("migration owner role");
    tenant_scope(txn, handle.tenant_id, handle.user_id).await;
}

fn seed_customer(handle: &mut Handle) -> Uuid {
    handle
        .admin
        .query_one(
            "WITH subject AS (
           INSERT INTO private.subjects (tenant_id, kind, display_name)
           VALUES ($1, 'ORGANISATION', 'fixture customer') RETURNING subject_id
         ) INSERT INTO private.subject_roles (tenant_id, subject_id, role)
         SELECT $1, subject_id, 'CUSTOMER' FROM subject RETURNING subject_id",
            &[&handle.tenant_id],
        )
        .expect("register customer fixture")
        .get(0)
}

fn pg_code(error: &sqlx::Error) -> &str {
    match error {
        sqlx::Error::Database(error) => error
            .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .expect("PostgreSQL error")
            .code(),
        _ => panic!("expected a PostgreSQL verdict, got {error}"),
    }
}

async fn fixture_owner_conn() -> PgConnection {
    // dep: PostgreSQL(owner) — disposable database, test opens an isolated connection
    PgConnection::connect(&dsn())
        .await
        .expect("owner connection")
}

async fn fixture_txn(conn: &mut PgConnection) -> PgTxn<'_> {
    // dep: PostgreSQL(any) — begin an independent fixture transaction
    conn.begin().await.expect("begin fixture transaction")
}

fn change(handle: &Handle, intent: BindingIntent) -> Result<i64, sqlx::Error> {
    let subjects: Vec<_> = intent.customer.into_iter().collect();
    change_with_scope(handle, intent, &subjects, &subjects)
}

fn change_with_scope(
    handle: &Handle,
    intent: BindingIntent,
    identities: &[Uuid],
    customer_roles: &[Uuid],
) -> Result<i64, sqlx::Error> {
    handle.rt.block_on(async {
        let mut conn = fixture_owner_conn().await;
        let mut txn = fixture_txn(&mut conn).await;
        binding_owner_scope(&mut txn, handle).await;
        let result = binding_change_with_scope(&mut txn, intent, identities, customer_roles).await;
        txn.commit().await.expect("finish transaction");
        result
    })
}

fn seed_binding(handle: &mut Handle) -> BindingIntent {
    let task = submit(handle);
    let initial = BindingIntent {
        tenant: handle.tenant_id,
        task,
        project: unfiled(handle),
        workspace: handle.workspace_id,
        task_version: 0,
        binding_version: 0,
        customer: Some(seed_customer(handle)),
        evidence: authorization_evidence(handle),
    };
    assert_eq!(change(handle, initial).expect("initial bind"), 1);
    BindingIntent {
        binding_version: 1,
        ..initial
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BindingState {
    versions: (i64, i64),
    project: Uuid,
    binding: Option<String>,
    customer: Option<Uuid>,
    stored_binding_version: Option<i64>,
    authorization_evidence: i64,
    relations: i64,
}

fn binding_state(handle: &mut Handle, task: TaskId) -> BindingState {
    let row = handle
        .admin
        .query_one(
            "SELECT task.project_id, task.task_project_version, task.customer_binding_version,
                (SELECT to_jsonb(b)::text FROM coord.task_customer_bindings b
                  WHERE (b.tenant_id,b.task_id) = (task.tenant_id,task.task_id)),
                (SELECT customer_subject_id FROM coord.task_customer_bindings b
                  WHERE (b.tenant_id,b.task_id) = (task.tenant_id,task.task_id)),
                (SELECT binding_version FROM coord.task_customer_bindings b
                  WHERE (b.tenant_id,b.task_id) = (task.tenant_id,task.task_id)),
                (SELECT count(*) FROM private.evidence_objects WHERE tenant_id = $1)
         FROM coord.tasks task WHERE task.tenant_id = $1 AND task.task_id = $2",
            &[&handle.tenant_id, &task.0],
        )
        .expect("read committed binding state");
    BindingState {
        versions: (row.get(1), row.get(2)),
        project: row.get(0),
        binding: row.get(3),
        customer: row.get(4),
        stored_binding_version: row.get(5),
        authorization_evidence: row.get(6),
        relations: relation_rows(handle, task),
    }
}

fn assert_binding_refused(handle: &mut Handle, attempted: BindingIntent, code: &str) {
    let before = binding_state(handle, attempted.task);
    let result = change(handle, attempted);
    let after = binding_state(handle, attempted.task);
    assert_eq!(pg_code(&result.expect_err("reject binding intent")), code);
    assert_eq!(
        after, before,
        "rejection leaves no binding, version, evidence or relation write"
    );
}

#[test]
fn adr0141_owner_binding_gateway_execute_is_denied() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_gateway_execute_is_denied",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let result = handle.rt.block_on(async {
                let mut conn = fixture_owner_conn().await;
                let mut txn = gateway_txn(&mut conn, &handle).await;
                let result = binding_change(&mut txn, initial).await;
                txn.rollback().await.expect("rollback");
                result
            });
            let err = result.expect_err("gateway cannot invoke the owner-only function");
            assert_eq!(pg_code(&err), "42501");
            assert!(
                err.as_database_error()
                    .unwrap()
                    .message()
                    .starts_with("permission denied for function"),
                "permission must be denied at the function boundary: {err}"
            );
            let grants: Vec<String> = handle
                .admin
                .query(
                    "SELECT rolname::text FROM pg_roles
                     WHERE rolname LIKE 'role_%' AND NOT rolsuper
                       AND has_function_privilege(oid, 'coord.change_task_customer_binding(uuid,uuid,uuid,uuid[],bigint,bigint,uuid,uuid[],uuid[],uuid)', 'EXECUTE')
                     ORDER BY rolname",
                    &[],
                )
                .expect("inspect effective execute privileges")
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert_eq!(grants, ["role_migration_owner".to_owned()]);
        },
    );
}

#[test]
fn adr0141_owner_binding_rejects_foreign_tenant() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_foreign_tenant",
        |mut handle| {
            let intent = seed_binding(&mut handle);
            run_db_fixture::<Fixture, _>("adr0141_foreign_binding_tenant", |foreign| {
                let before = binding_state(&mut handle, intent.task);
                let result = handle.rt.block_on(async {
                    let mut conn = fixture_owner_conn().await;
                    let mut txn = fixture_txn(&mut conn).await;
                    tenant_scope(&mut txn, foreign.tenant_id, foreign.user_id).await;
                    let result = binding_change(&mut txn, intent).await;
                    txn.commit().await.expect("finish transaction");
                    result
                });
                let err = result.expect_err("scope cannot bind another tenant's task");
                assert_eq!(pg_code(&err), "42501");
                assert_eq!(
                    err.as_database_error().unwrap().message(),
                    "task binding outside transaction tenant"
                );
                assert_eq!(binding_state(&mut handle, intent.task), before);
            });
        },
    );
}

#[test]
fn adr0141_owner_binding_rejects_invisible_project() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_invisible_project",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let workspace = handle.seed_workspace();
            assert_binding_refused(
                &mut handle,
                BindingIntent {
                    workspace,
                    ..initial
                },
                "P0002",
            );
        },
    );
}

#[test]
fn adr0141_owner_binding_rejects_unregistered_subject() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_unregistered_subject",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            assert_binding_refused(
                &mut handle,
                BindingIntent {
                    customer: Some(Uuid::new_v4()),
                    ..initial
                },
                "22023",
            );
        },
    );
}

fn assert_binding_scope_refused(
    handle: &mut Handle,
    intent: BindingIntent,
    identities: &[Uuid],
    customer_roles: &[Uuid],
) {
    let before = binding_state(handle, intent.task);
    let result = change_with_scope(handle, intent, identities, customer_roles);
    let after = binding_state(handle, intent.task);
    assert_eq!(pg_code(&result.expect_err("reject binding scope")), "22023");
    assert_eq!(after, before, "rejection leaves binding state unchanged");
}

#[test]
fn adr0141_owner_binding_rejects_customer_role_from_another_root() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_customer_role_from_another_root",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let customer_root: Uuid = handle
                .admin
                .query_one(
                    "INSERT INTO private.subjects (tenant_id, kind, display_name)
                     VALUES ($1, 'ORGANISATION', 'fixture root') RETURNING subject_id",
                    &[&handle.tenant_id],
                )
                .expect("register root fixture")
                .get(0);
            let role_subject = initial.customer.unwrap();
            assert_binding_scope_refused(
                &mut handle,
                BindingIntent {
                    customer: Some(customer_root),
                    ..initial
                },
                &[customer_root, role_subject],
                &[role_subject],
            );
        },
    );
}

#[test]
fn adr0141_owner_binding_rejects_identity_from_another_root() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_identity_from_another_root",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let customer_root = initial.customer.unwrap();
            let unrelated = seed_customer(&mut handle);
            assert_binding_scope_refused(
                &mut handle,
                initial,
                &[customer_root, unrelated],
                &[customer_root],
            );
        },
    );
}

#[test]
fn adr0141_owner_binding_accepts_customer_role_on_same_root_alias() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_accepts_customer_role_on_same_root_alias",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let customer_root = initial.customer.unwrap();
            let middle = seed_customer(&mut handle);
            let alias = seed_customer(&mut handle);
            for (subject, parent) in [(middle, customer_root), (alias, middle)] {
                assert_eq!(
                    handle
                        .admin
                        .execute(
                            "UPDATE private.subjects SET merged_into = $3
                             WHERE tenant_id = $1 AND subject_id = $2",
                            &[&handle.tenant_id, &subject, &parent],
                        )
                        .expect("merge fixture identity"),
                    1
                );
            }
            let identities = [customer_root, middle, alias];
            let roles = [alias];
            assert_eq!(
                change_with_scope(&handle, initial, &identities, &roles)
                    .expect("accept same-root alias"),
                2
            );
            let stored = handle
                .admin
                .query_one(
                    "SELECT customer_subject_id, identity_subject_ids, customer_role_subject_ids,
                            binding_version FROM coord.task_customer_bindings
                     WHERE tenant_id = $1 AND task_id = $2",
                    &[&handle.tenant_id, &initial.task.0],
                )
                .expect("read confirmed scope");
            assert_eq!(stored.get::<_, Uuid>(0), customer_root);
            assert_eq!(stored.get::<_, Vec<Uuid>>(1), identities);
            assert_eq!(stored.get::<_, Vec<Uuid>>(2), roles);
            assert_eq!(stored.get::<_, i64>(3), 2);
        },
    );
}

#[test]
fn adr0141_owner_binding_rejects_stale_versions() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_rejects_stale_versions",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            assert_binding_refused(
                &mut handle,
                BindingIntent {
                    binding_version: 0,
                    ..initial
                },
                "40001",
            );
            assert_binding_refused(
                &mut handle,
                BindingIntent {
                    task_version: -1,
                    ..initial
                },
                "40001",
            );
        },
    );
}

#[test]
fn adr0141_owner_binding_midwrite_failure_rolls_back() {
    run_db_fixture::<Fixture, _>(
        "adr0141_owner_binding_midwrite_failure_rolls_back",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let customer = seed_customer(&mut handle);
            let before = binding_state(&mut handle, initial.task);
            let failure = handle.rt.block_on(async {
                let mut conn = fixture_owner_conn().await;
                let mut txn = fixture_txn(&mut conn).await;
                binding_owner_scope(&mut txn, &handle).await;
                let pending = BindingIntent {
                    customer: Some(customer),
                    ..initial
                };
                assert_eq!(
                    binding_change(&mut txn, pending)
                        .await
                        .expect("stage rebind"),
                    2
                );
                let missing_evidence = BindingIntent {
                    binding_version: 2,
                    evidence: Uuid::new_v4(),
                    ..pending
                };
                let result = binding_change(&mut txn, missing_evidence).await;
                txn.commit().await.expect("finish failed transaction");
                result
            });
            assert_eq!(
                binding_state(&mut handle, initial.task),
                before,
                "both changes roll back"
            );
            assert_eq!(
                pg_code(&failure.expect_err("missing evidence aborts the write")),
                "23503"
            );
        },
    );
}

#[test]
fn adr0141_move_revocation_failure_rolls_back() {
    run_db_fixture::<Fixture, _>(
        "adr0141_move_revocation_failure_rolls_back",
        |mut handle| {
            let initial = seed_binding(&mut handle);
            let next = project(&mut handle, initial.workspace);
            let before = binding_state(&mut handle, initial.task);
            let failure = handle.rt.block_on(async {
                let mut blocker = fixture_owner_conn().await;
                let mut locked = fixture_txn(&mut blocker).await;
                sqlx::query(
                    "SELECT binding_version FROM coord.task_customer_bindings
                     WHERE tenant_id = $1 AND task_id = $2 FOR UPDATE",
                )
                .bind(initial.tenant)
                .bind(initial.task.0)
                .fetch_one(&mut *locked)
                .await
                .expect("only the binding row is held");
                let mut conn = fixture_owner_conn().await;
                let mut txn = gateway_txn(&mut conn, &handle).await;
                sqlx::query("SET LOCAL lock_timeout = '1s'")
                    .execute(&mut *txn)
                    .await
                    .expect("bound the wait at revocation");
                let moved = set_task_project_in_txn(
                    &mut txn,
                    &handle.auth,
                    initial.task,
                    ProjectId(next),
                    &decider(&handle),
                    &[],
                    initial.evidence,
                )
                .await;
                txn.commit().await.expect("finish failed move transaction");
                locked.rollback().await.expect("release blocker");
                moved
            });
            let after = binding_state(&mut handle, initial.task);
            purge_relations(&mut handle);
            assert_eq!(
                after, before,
                "move failure preserves project, both versions, binding, evidence and relations"
            );
            assert_eq!(failure, Err(ErrorCode::DependencyUnavailable));
        },
    );
}

#[derive(Clone, Copy)]
enum BindingRace {
    Change(BindingIntent),
    Move { initial: BindingIntent, to: Uuid },
}

impl BindingRace {
    async fn scope(self, txn: &mut PgTxn<'_>, handle: &Handle) {
        match self {
            Self::Change(_) => binding_owner_scope(txn, handle).await,
            Self::Move { .. } => gateway_scope(txn, handle).await,
        }
    }

    async fn apply(self, txn: &mut PgTxn<'_>, handle: &Handle) -> Result<Option<i64>, String> {
        match self {
            Self::Change(intent) => binding_change(txn, intent)
                .await
                .map(Some)
                .map_err(|e| pg_code(&e).to_owned()),
            Self::Move { initial, to } => set_task_project_in_txn(
                txn,
                &handle.auth,
                initial.task,
                ProjectId(to),
                &decider(handle),
                &[],
                initial.evidence,
            )
            .await
            .map(|()| None)
            .map_err(|e| e.as_str().to_owned()),
        }
    }
}

fn binding_race(
    handle: &Handle,
    first: BindingRace,
    second: BindingRace,
) -> Result<Option<i64>, String> {
    handle.rt.block_on(async {
        let (mut a, mut b) = (fixture_owner_conn().await, fixture_owner_conn().await);
        let a_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut a)
            .await
            .expect("first pid");
        let b_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut b)
            .await
            .expect("second pid");
        let (mut a, mut b) = (fixture_txn(&mut a).await, fixture_txn(&mut b).await);
        first.scope(&mut a, handle).await;
        second.scope(&mut b, handle).await;
        first.apply(&mut a, handle).await.expect("first write");
        let (result, blocked) = tokio::join!(
            async {
                let result = second.apply(&mut b, handle).await;
                b.commit().await.expect("finish second transaction");
                result
            },
            async {
                let blocked = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        let waiting: bool =
                            sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                                .bind(a_pid)
                                .bind(b_pid)
                                .fetch_one(&mut *a)
                                .await
                                .expect("observe PostgreSQL lock wait");
                        if waiting {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .is_ok();
                a.commit().await.expect("commit first transaction");
                blocked
            }
        );
        assert!(
            blocked,
            "second transaction must wait for the first on PostgreSQL"
        );
        result
    })
}

#[test]
fn adr0141_rebind_and_move_serialize() {
    run_db_fixture::<Fixture, _>("adr0141_rebind_and_move_serialize", |mut handle| {
        let mut outcomes = Vec::new();
        for move_first in [true, false] {
            let initial = seed_binding(&mut handle);
            let rebind = BindingRace::Change(BindingIntent {
                customer: Some(seed_customer(&mut handle)),
                ..initial
            });
            let next = project(&mut handle, initial.workspace);
            let moved = BindingRace::Move { initial, to: next };
            let result = if move_first {
                binding_race(&handle, moved, rebind)
            } else {
                binding_race(&handle, rebind, moved)
            };
            let after = binding_state(&mut handle, initial.task);
            outcomes.push((move_first, next, result, after));
        }
        let broken = violations(&mut handle);
        purge_relations(&mut handle);
        for (move_first, next, result, after) in outcomes {
            assert_eq!(
                result,
                if move_first {
                    Err("40001".to_owned())
                } else {
                    Ok(None)
                }
            );
            assert_eq!(after.versions, (1, if move_first { 2 } else { 3 }));
            assert_eq!(
                (after.project, after.binding, after.relations),
                (next, None, 1)
            );
        }
        assert!(broken.is_empty(), "move mapping remains unique: {broken:?}");
    });
}

#[test]
fn adr0141_rebind_and_revoke_serialize() {
    run_db_fixture::<Fixture, _>("adr0141_rebind_and_revoke_serialize", |mut handle| {
        for revoke_first in [true, false] {
            let initial = seed_binding(&mut handle);
            let customer = seed_customer(&mut handle);
            let rebind = BindingRace::Change(BindingIntent {
                customer: Some(customer),
                ..initial
            });
            let revoke = BindingRace::Change(BindingIntent {
                customer: None,
                ..initial
            });
            let second = if revoke_first {
                binding_race(&handle, revoke, rebind)
            } else {
                binding_race(&handle, rebind, revoke)
            };
            let after = binding_state(&mut handle, initial.task);
            assert_eq!(
                second,
                Err("40001".to_owned()),
                "only the first confirmation commits"
            );
            assert_eq!(after.versions, (0, 2));
            assert_eq!(after.customer, (!revoke_first).then_some(customer));
            assert_eq!(after.stored_binding_version, (!revoke_first).then_some(2));
        }
    });
}

#[test]
fn g_m14_3_brief_resolves_visible_explicit_then_current_contains_then_user() {
    use humaux_adapters::{
        brief_read::PostgresBriefReader,
        continuity_repo::{RegisterContinuityProject, register_project},
    };
    use humaux_application::brief::{BriefReadPort, BriefRequest};
    use humaux_projection::serving::StreamFamily;
    use std::sync::Arc;
    run_db_fixture::<Fixture, _>("g_m14_3_brief_project_resolution", |mut handle| {
        let first = ProjectId::new();
        let second = ProjectId::new();
        let workspace = WorkspaceId(handle.workspace_id);
        for project in [first, second] {
            handle
                .rt
                .block_on(register_project(
                    &handle.runtime,
                    &handle.auth,
                    &RegisterContinuityProject {
                        workspace_id: workspace,
                        project_id: project,
                        title: "brief fixture",
                    },
                ))
                .unwrap();
        }
        let port = PostgresBriefReader(Arc::new(
            handle.rt.block_on(handle.fresh_runtime()).unwrap(),
        ));
        let family = StreamFamily::new(
            handle.auth.tenant_id(),
            "workspace",
            workspace.0,
            "knowledge",
            "brief",
        );
        let key = family.with_version("v1");
        let authz = authorization_evidence(&mut handle);
        let task = submit(&handle);
        let run = claim(&handle, task);
        let read = |explicit, fence| {
            handle
                .rt
                .block_on(port.read_snapshot(BriefRequest {
                    authorization: &handle.auth,
                    workspace,
                    project: explicit,
                    run: Some((run.task_run_id, fence)),
                    family: &family,
                    key: &key,
                }))
                .map(|snap| snap.project)
        };
        assert_eq!(read(None, run.fencing_token), Ok(None));
        move_task(&handle, authz, task, first.0).unwrap();
        assert_eq!(read(None, run.fencing_token), Ok(Some(first)));
        assert_eq!(read(Some(second), run.fencing_token), Ok(Some(second)));
        assert_eq!(
            read(Some(ProjectId::new()), run.fencing_token),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            read(
                None,
                humaux_domain::coordination::FencingToken(run.fencing_token.0 + 1)
            ),
            Ok(None)
        );
        move_task(&handle, authz, task, second.0).unwrap();
        assert_eq!(read(None, run.fencing_token), Ok(Some(second)));
        purge_relations(&mut handle);
    });
}
