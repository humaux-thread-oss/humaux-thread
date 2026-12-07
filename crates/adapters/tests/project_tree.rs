//! `adapters::tests::project_tree` — M18 project-move gates (G-M18-4, G-M18-5) and the 0281 channel-facet preservation proof, on the exact doors and the Rust adapter.
//! Depends-on: crates=[async-trait, humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-retrieval, humaux-testkit, postgres, serde_json, sqlx, tokio, toml, uuid]; services=[PostgreSQL(owner) r=[control.audit_events, coord.task_runs, ops.commit_seq_seq, private.evidence_objects, private.continuity_projects, private.memory_applicability, private.memory_records, private.project_facets] w=[control.api_keys, control.memberships, control.private_reasoning_domains, control.sessions, control.tenants, control.users, control.workspace_memberships, control.workspaces, coord.task_customer_bindings, coord.task_runs, coord.tasks, ops.outbox, private.continuity_facet_slots, private.continuity_projects, private.cross_business_pair_policy, private.evidence_edges, private.evidence_objects, private.evidence_subjects, private.memory_applicability, private.memory_evidence, private.memory_projects, private.memory_records, private.memory_subjects, private.project_facets, private.project_subject_relations, private.subject_roles, private.subjects, projection.private_memory_points, projection.stream_checkpoints, projection.stream_log], PostgreSQL(role_gateway) x=[private.explicit_experience_sources, private.project_ancestors, private.project_move, private.project_subtree, private.publish_continuity_facet, private.read_project_rollup, private.set_cross_business_pair_policy, private.set_project_channel]]; env=[HUMAUX_TEST_PG_DSN]; modules=[adapters::affect_repo, adapters::attribution_repo, adapters::coord_tree_repo, adapters::memory_repo, adapters::postgres, adapters::read_materialize, adapters::retrieve, adapters::tests::support::project_tree_fixture, adapters::tests::support::throwaway_db, adapters::tests::support::token_keys, application::recall_read, application::retrieve, domain::continuity, domain::error, domain::identity, domain::ids, domain::project_tree, humaux-testkit, projection::dense, projection::serving, retrieval::request]
//! Called-by: [cargo-test]
//! Invariants: [§80.1 exact counts/sets; lock witnesses fix concurrency ordering; missing inputs fail]
//! Spec: Baseline §30; §46.1; §78.2; §79.2; §80.1; ADR-0101

use postgres::error::SqlState;
use project_tree_fixture::{Fixture, connect, context, dsn, move_project};
use std::{
    collections::BTreeSet,
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[path = "support/project_tree_fixture.rs"]
mod project_tree_fixture;
#[path = "support/throwaway_db.rs"]
#[allow(dead_code)]
mod throwaway_db;
#[path = "support/token_keys.rs"]
mod token_keys;

#[test]
fn g_m18_5_depth_boundary() {
    let mut fx = Fixture::new(&dsn());
    let [a, b, c] = fx.projects;
    fx.client
        .execute(
            "UPDATE private.continuity_projects SET parent_id=$1 WHERE project_id=$2",
            &[&a, &b],
        )
        .unwrap();
    fx.gateway();
    assert_eq!(
        move_project(
            &mut fx.client,
            fx.tenant,
            fx.principal,
            fx.workspace,
            c,
            Some(b)
        )
        .unwrap(),
        2,
        "G-M18-5: exactly at configured depth commits"
    );
    fx.client.batch_execute("SAVEPOINT depth_refusal").unwrap();
    // ADR-0101 D-B: moving a height-three subtree under another root exceeds the same limit.
    fx.client.batch_execute("RESET ROLE").unwrap();
    let root = Uuid::now_v7();
    fx.client.execute("INSERT INTO private.continuity_projects(tenant_id,workspace_id,project_id,title) VALUES ($1,$2,$3,'extra')", &[&fx.tenant,&fx.workspace,&root]).unwrap();
    fx.gateway();
    let error = move_project(
        &mut fx.client,
        fx.tenant,
        fx.principal,
        fx.workspace,
        a,
        Some(root),
    )
    .expect_err("G-M18-5: over-depth move must be refused");
    assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION));
    assert_eq!(
        error.as_db_error().unwrap().message(),
        "project depth exceeds the configured limit"
    );
    fx.client
        .batch_execute("ROLLBACK TO depth_refusal; RESET ROLE")
        .unwrap();
    let rows = fx.client.query("SELECT project_id,parent_id,version FROM private.continuity_projects WHERE tenant_id=$1 ORDER BY project_id", &[&fx.tenant]).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows.into_iter()
            .map(|r| (
                r.get::<_, Uuid>(0),
                r.get::<_, Option<Uuid>>(1),
                r.get::<_, i64>(2)
            ))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([(a, None, 1), (b, Some(a), 1), (c, Some(b), 2)])
    );
}

fn wait_for_two_blocked(client: &mut postgres::Client, pids: &[i32]) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let count:i64=client.query_one("SELECT count(*) FROM pg_stat_activity WHERE pid=ANY($1) AND wait_event_type='Lock'", &[&pids]).unwrap().get(0);
        if count == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "G-M18-4: both runtime calls must reach a witnessed lock wait (got {count})"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn concurrent_move(
    dsn: &str,
    start: &Barrier,
    send: &std::sync::mpsc::Sender<i32>,
    ids: [Uuid; 5],
) -> Result<i64, (String, String)> {
    let [tenant, principal, workspace, project, parent] = ids;
    let mut client = connect(dsn);
    client
        .batch_execute("BEGIN; SET LOCAL statement_timeout='25s'")
        .unwrap();
    context(&mut client, tenant, principal);
    let pid: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    send.send(pid).unwrap();
    start.wait();
    let result = move_project(
        &mut client,
        tenant,
        principal,
        workspace,
        project,
        Some(parent),
    );
    if result.is_ok() {
        client.batch_execute("COMMIT").unwrap();
    }
    result.map_err(|error| {
        (
            error.code().unwrap().code().to_owned(),
            error.as_db_error().unwrap().message().to_owned(),
        )
    })
}

#[test]
fn g_m18_4_concurrent_cycle() {
    let db = throwaway_db::create("m18_cycle").expect("fail: isolated M18 database");
    let dsn = db.dsn();
    let mut fx = Fixture::new(&dsn);
    fx.client.batch_execute("COMMIT; BEGIN").unwrap();
    fx.client
        .query(
            "SELECT project_id FROM private.continuity_projects WHERE tenant_id=$1 FOR UPDATE",
            &[&fx.tenant],
        )
        .unwrap();
    let start = Arc::new(Barrier::new(3));
    let (send, receive) = std::sync::mpsc::channel();
    let [a, b, _] = fx.projects;
    let mut workers = Vec::new();
    for (project, parent) in [(a, b), (b, a)] {
        let (dsn, start, send) = (dsn.clone(), Arc::clone(&start), send.clone());
        let (tenant, principal, workspace) = (fx.tenant, fx.principal, fx.workspace);
        workers.push(thread::spawn(move || {
            concurrent_move(
                &dsn,
                &start,
                &send,
                [tenant, principal, workspace, project, parent],
            )
        }));
    }
    let pids = (0..2)
        .map(|_| receive.recv_timeout(Duration::from_secs(15)).unwrap())
        .collect::<Vec<_>>();
    start.wait();
    // §80.1: with the guard one waits there; without it both reach UPDATE using stale topology reads.
    wait_for_two_blocked(&mut connect(&dsn), &pids);
    fx.client.batch_execute("COMMIT").unwrap();
    let results = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    let parents = fx
        .client
        .query(
            "SELECT project_id,parent_id FROM private.continuity_projects WHERE tenant_id=$1",
            &[&fx.tenant],
        )
        .unwrap();
    let edges = parents
        .into_iter()
        .filter_map(|r| {
            r.get::<_, Option<Uuid>>(1)
                .map(|p| (r.get::<_, Uuid>(0), p))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        results.iter().filter(|r| matches!(r, Ok(2))).count(),
        1,
        "G-M18-4: exactly one concurrent move commits; results={results:?}, edges={edges:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .cloned()
            .collect::<Vec<_>>(),
        vec![(
            "23514".to_owned(),
            "project move would create a cycle".to_owned()
        )]
    );
    assert_eq!(edges.len(), 1, "G-M18-4: no two-edge cycle");
    assert!(edges == BTreeSet::from([(a, b)]) || edges == BTreeSet::from([(b, a)]));
    let events:i64=fx.client.query_one("SELECT count(*) FROM control.audit_events WHERE tenant_id=$1 AND action='PROJECT_MOVE'", &[&fx.tenant]).unwrap().get(0);
    assert_eq!(events, 1);
}

#[test]
fn guard_class_is_the_door_literal() {
    let sql = include_str!("../../../migrations/0281_project_tree.sql");
    let class = humaux_adapters::coord_tree_repo::TOPOLOGY_GUARD_CLASS;
    assert!(
        sql.contains(&format!("pg_advisory_xact_lock(hashtext('{class}')")),
        "ADR-0101 D-B: the door and task-graph edits share one lock class"
    );
}

#[test]
fn tree_closed_sets_match_both_checks() {
    use humaux_domain::project_tree::{ProjectFacetKind, ProjectKind};
    assert_eq!(ProjectKind::ALL.len(), 3);
    assert_eq!(ProjectFacetKind::ALL.len(), 2);
    let mut fx = Fixture::new(&dsn());
    for (name, expected) in [
        (
            "continuity_projects_kind_closed",
            ProjectKind::ALL
                .map(|v| v.as_db_str())
                .into_iter()
                .collect::<BTreeSet<_>>(),
        ),
        (
            "project_facets_kind_closed",
            ProjectFacetKind::ALL
                .map(|v| v.as_db_str())
                .into_iter()
                .collect::<BTreeSet<_>>(),
        ),
    ] {
        let rows = fx
            .client
            .query(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1",
                &[&name],
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        let definition: String = rows[0].get(0);
        let actual = definition
            .split('\'')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, v)| v)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected, "§78.2 exact closed set: {name}");
    }
}

#[test]
fn tree_adapter_reads_moves_and_cas() {
    use humaux_adapters::coord_tree_repo::{ancestors_in_txn, move_in_txn, subtree_in_txn};
    use humaux_domain::{
        continuity::ProjectId,
        error::ErrorCode,
        identity::{AuthorizationScope, BoundedSet, PrincipalId},
        ids::{TenantId, WorkspaceId},
    };
    use sqlx::Connection;
    let db = throwaway_db::create("m18_adapter").expect("fail: adapter database");
    let mut fx = Fixture::new(&db.dsn());
    fx.client.batch_execute("COMMIT").unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
    // dep: PostgreSQL(role_gateway) — the Rust adapter's transaction runs as the runtime role after the GUCs below.
    let mut connection = sqlx::PgConnection::connect(&db.dsn()).await.unwrap();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("SELECT set_config('humaux.tenant_id',$1,true),set_config('humaux.principal_id',$2,true),set_config('humaux.user_id','',true)").bind(fx.tenant.to_string()).bind(fx.principal.to_string()).execute(&mut *tx).await.unwrap();
    // dep: PostgreSQL(role_gateway) — drop the owner connection to the runtime role before any tree door.
    sqlx::query("SET LOCAL ROLE role_gateway")
        .execute(&mut *tx)
        .await
        .unwrap();
    let scope = AuthorizationScope::new(
        TenantId(fx.tenant),
        PrincipalId(fx.principal),
        None,
        BoundedSet::new([WorkspaceId(fx.workspace)]).unwrap(),
    );
    let [a, b, _] = fx.projects;
    assert_eq!(
        move_in_txn(&mut tx, &scope, ProjectId(b), Some(ProjectId(a)), 1).await,
        Ok(2)
    );
    let tree = subtree_in_txn(&mut tx, &scope, ProjectId(a)).await.unwrap();
    assert_eq!(tree.len(), 2);
    assert_eq!(
        tree.into_iter()
            .map(|p| (p.project_id.0, p.parent_id.map(|id| id.0), p.version))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([(a, None, 1), (b, Some(a), 2)])
    );
    let ancestors = ancestors_in_txn(&mut tx, &scope, ProjectId(b))
        .await
        .unwrap();
    assert_eq!(ancestors.len(), 2);
    assert_eq!(
        ancestors
            .into_iter()
            .map(|p| p.project_id.0)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([a, b])
    );
    assert_eq!(
        move_in_txn(&mut tx, &scope, ProjectId(b), None, 1).await,
        Err(ErrorCode::Conflict)
    );
    tx.rollback().await.unwrap();
    });
}

fn historical_postcheck() -> String {
    let manifest: toml::Value = toml::from_str(include_str!(
        "../../../migrations/0271_project_channels.manifest.toml"
    ))
    .unwrap();
    manifest["postcheck"].as_str().unwrap().to_owned()
}

#[test]
#[ignore = "lane(a:disposable) rebuilds 0271's post-state by dropping 0281's tree columns, then re-applies 0281 (DROP COLUMN takes ACCESS EXCLUSIVE)"]
fn channel_backfill_and_head_robust_manifest() {
    let mut fx = Fixture::new(&dsn());
    // §46.1: reconstruct 0271's relevant post-state in a rolled-back transaction, with exact historical SQL.
    fx.client.batch_execute("DROP FUNCTION private.project_ancestors(uuid,uuid,uuid[]); DROP FUNCTION private.project_subtree(uuid,uuid,uuid[]); DROP FUNCTION private.project_move(uuid,uuid,uuid,bigint,uuid[],uuid,uuid); DROP FUNCTION private.set_project_channel(uuid,uuid,uuid[],text); DROP FUNCTION private.read_project_rollup(uuid,uuid,text,uuid[]); DROP TABLE private.project_facets; ALTER TABLE private.continuity_projects DROP COLUMN parent_id, DROP COLUMN kind, DROP COLUMN version;").unwrap();
    fx.client
        .batch_execute(include_str!(
            "../../../migrations/0271_project_channels.sql"
        ))
        .unwrap();
    fx.gateway();
    let project = fx.projects[0];
    let before: bool = fx
        .client
        .query_one(
            "SELECT private.set_project_channel($1,$2,$3,'preserved_channel')",
            &[&fx.tenant, &project, &vec![fx.workspace]],
        )
        .unwrap()
        .get(0);
    assert!(before);
    fx.client.batch_execute("RESET ROLE").unwrap();
    let query = historical_postcheck();
    let before: bool = fx.client.query_one(&query, &[]).unwrap().get(0);
    assert!(
        before,
        "ADR-0082 D-D: all original assertions true at 0271 post-state"
    );
    fx.client
        .batch_execute(include_str!("../../../migrations/0281_project_tree.sql"))
        .unwrap();
    fx.client
        .query(&format!("EXPLAIN {query}"), &[])
        .expect("ADR-0082 D-D: historical check plans at head after DROP");
    let after: bool = fx.client.query_one(&query, &[]).unwrap().get(0);
    assert!(
        !after,
        "head no longer has the historical table; assertions are not weakened"
    );
    let manifest: toml::Value = toml::from_str(include_str!(
        "../../../migrations/0281_project_tree.manifest.toml"
    ))
    .unwrap();
    let post: bool = fx
        .client
        .query_one(manifest["postcheck"].as_str().unwrap(), &[])
        .unwrap()
        .get(0);
    assert!(post, "0281 post-state objects and privileges");
    let copied = fx
        .client
        .query(
            "SELECT project_id,kind,value FROM private.project_facets WHERE tenant_id=$1",
            &[&fx.tenant],
        )
        .unwrap();
    assert_eq!(copied.len(), 1);
    assert_eq!(
        (
            copied[0].get::<_, Uuid>(0),
            copied[0].get::<_, String>(1),
            copied[0].get::<_, String>(2)
        ),
        (
            project,
            "CHANNEL".to_owned(),
            "preserved_channel".to_owned()
        )
    );
    fx.gateway();
    let rollup: serde_json::Value = fx
        .client
        .query_one(
            "SELECT private.read_project_rollup($1,$2,'PROJECT',$3)",
            &[&fx.tenant, &project, &vec![fx.workspace]],
        )
        .unwrap()
        .get(0);
    assert_eq!(rollup["visible_count"], 1);
    assert_eq!(rollup["children"].as_array().unwrap().len(), 1);
    assert_eq!(rollup["children"][0]["project_id"], project.to_string());
    assert_eq!(rollup["children"][0]["channel_key"], "preserved_channel");
}

mod cross_business_reference {
    use humaux_adapters::affect_repo::RECALL_AFFECT_READER;
    use humaux_adapters::attribution_repo::{EXPERIENCE_SOURCE_READER, RECALL_PROJECT_READER};
    use humaux_adapters::memory_repo::CANONICAL_TEXT_READER;
    use humaux_adapters::postgres::RuntimeDbPool;
    use humaux_adapters::read_materialize::PostgresExperienceReader;
    use humaux_adapters::retrieve::RecallStoreFactory;
    use humaux_application::recall_read::{
        BoxFuture, CrossBusinessCandidates, CrossBusinessIndexRoute, CrossBusinessIndexSearch,
        CrossBusinessIndexedCandidates, CrossBusinessLookup, CrossBusinessReference,
        CrossBusinessReferenceReadPort, DenseLegFailure, PreparedCandidateQuery,
        PreparedDenseQuery, RecallAsyncSupport, RecallCandidate, RecallCandidateIndexPort,
        RecallCandidateSearchRequest, RecallDiagnostic, RecallHydrationReadPort, RecallIndexPermit,
        RecallPlacement, RecallPoint, RecallProjectContext, RecallQueryLogJob, RecallQueryLogPort,
        RerankAnswer, SparseLegFailure, VisibleIndexRead, lookup_indexed_cross_business_references,
    };
    use humaux_application::retrieve::prepare_request;
    use humaux_domain::{
        error::ErrorCode,
        identity::{AuthorizationScope, BoundedSet, PrincipalId},
        ids::{TenantId, UserId, WorkspaceId},
    };
    use humaux_projection::{dense::DenseQueryFilter, serving::StreamFamily};
    use humaux_retrieval::request::{RetrievalIntent, resolve_registered_retrieval_profile};
    use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
    use postgres::{Client, NoTls, error::SqlState};
    use sqlx::Connection;
    use std::{
        collections::{BTreeMap, BTreeSet, HashSet},
        sync::{Arc, Mutex},
        time::Duration,
    };
    use uuid::Uuid;

    use super::throwaway_db;

    struct Fixture;

    impl DbIntegrationFixture for Fixture {
        type Handle = throwaway_db::ThrowawayDb;

        fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
            throwaway_db::create("xbiz_reference")
        }
    }

    fn gateway_dsn(owner_dsn: &str) -> String {
        let separator = if owner_dsn.contains('?') { '&' } else { '?' };
        format!("{owner_dsn}{separator}options=-c%20role%3Drole_gateway")
    }

    struct Business {
        subject: Uuid,
        project: Uuid,
        task: Uuid,
    }

    fn business(
        db: &mut Client,
        tenant: Uuid,
        workspace: Uuid,
        evidence: Uuid,
        name: &str,
    ) -> Business {
        let [subject, project, task] = std::array::from_fn(|_| Uuid::now_v7());
        db.execute("INSERT INTO private.subjects (tenant_id,subject_id,kind,display_name) VALUES ($1,$2,'BUSINESS',$3)", &[&tenant, &subject, &name]).unwrap();
        db.execute("INSERT INTO private.continuity_projects (tenant_id,workspace_id,project_id,title) VALUES ($1,$2,$3,$4)", &[&tenant, &workspace, &project, &name]).unwrap();
        db.execute("INSERT INTO private.project_facets (tenant_id,project_id,kind,value) VALUES ($1,$2,'CHANNEL','dtc')", &[&tenant, &project]).unwrap();
        db.execute("INSERT INTO private.project_subject_relations
            (tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,factual_evidence_ids,authorization_evidence_id)
            VALUES ($1,uuidv7(),1,$2,$3,'SERVES','{[2020-01-01,)}','rule:fixture@1','{}',$4)",
            &[&tenant, &project, &subject, &evidence]).unwrap();
        db.execute(
            "INSERT INTO coord.tasks (tenant_id,task_id,title,project_id) VALUES ($1,$2,$3,$4)",
            &[&tenant, &task, &name, &project],
        )
        .unwrap();
        Business {
            subject,
            project,
            task,
        }
    }

    fn practice(
        db: &mut Client,
        tenant: Uuid,
        project: Uuid,
        evidence: Uuid,
        text: &str,
        approved: bool,
    ) -> Uuid {
        experience(db, tenant, project, evidence, text, "PROCEDURE", approved)
    }

    fn experience(
        db: &mut Client,
        tenant: Uuid,
        project: Uuid,
        evidence: Uuid,
        text: &str,
        memory_type: &str,
        approved: bool,
    ) -> Uuid {
        let id = Uuid::now_v7();
        let mut tx = db.transaction().unwrap();
        tx.execute("INSERT INTO private.memory_records
            (tenant_id,memory_id,memory_type,content,visibility_class,authority_class,confidence,status,asserted_at)
            VALUES ($1,$2,$4,jsonb_build_object('key_claim',$3::text),'TENANT_SHARED','PrivateKnowledge',0.9,'active',now())",
            &[&tenant, &id, &text, &memory_type]).unwrap();
        tx.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'PRIMARY','SNAPSHOT')", &[&id, &evidence]).unwrap();
        tx.execute(
            "INSERT INTO private.memory_projects
            (tenant_id,memory_id,project_id,relation,source_kind,rule_id_ver,decision_evidence_id)
            VALUES ($1,$2,$3,'ATTRIBUTED_TO','DECLARED','declared@1',$4)",
            &[&tenant, &id, &project, &evidence],
        )
        .unwrap();
        if approved {
            tx.execute("INSERT INTO private.memory_applicability
              (tenant_id,memory_id,scope,channel_key,qualifiers,status,assignment_method,decision_evidence_id)
              VALUES ($1,$2,'CHANNEL_GENERIC','dtc','{\"implementation_languages\":[],\"exclusions\":[]}',
                      'APPROVED','OWNER_CONSOLE',$3)", &[&tenant, &id, &evidence]).unwrap();
        }
        tx.commit().unwrap();
        id
    }

    #[test]
    fn adr_0096_explicit_experience_sql_qualification() {
        run_db_fixture::<Fixture, _>("adr_0096_explicit_experience_sql_qualification", |db| {
            // dep: PostgreSQL(owner) — synthetic provenance, task state, and committed tombstones.
            let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
            let w = World::seed(&mut owner);
            let lease = |owner: &mut Client, task| -> Uuid {
                owner.query_one(
                    "SELECT task_run_id FROM coord.task_runs WHERE tenant_id=$1 AND task_id=$2 AND finished_at IS NULL",
                    &[&w.tenant, &task],
                ).unwrap().get(0)
            };
            let forward_run = lease(&mut owner, w.b.task);
            let reverse_run = lease(&mut owner, w.a.task);
            let fixtures = seed_explicit_experience(&mut owner, &w);
            let separator = if db.dsn().contains('?') { '&' } else { '?' };
            let dsn = format!("{}{separator}options=-c%20role%3Drole_gateway", db.dsn());
            // dep: PostgreSQL(role_gateway) — F1 uses the same runtime principal as F2.
            let mut gateway = Client::connect(&dsn, NoTls).unwrap();
            gateway.query_one(
                "SELECT set_config('humaux.tenant_id',$1,false),set_config('humaux.user_id',$2,false)",
                &[&w.tenant.to_string(), &w.owner.to_string()],
            ).unwrap();
            let query = ExperienceQuery {
                world: &w,
                forward_run,
                reverse_run,
            };
            let customer = Uuid::now_v7();
            assert_explicit_scope(&mut gateway, &query, &fixtures, customer);
            assert_explicit_customer_and_erasure(
                &mut owner,
                &mut gateway,
                &query,
                &fixtures,
                customer,
            );
        });
    }

    struct ExperienceFixtures {
        parent: Uuid,
        lesson: Uuid,
        reference: Uuid,
        same_business: Uuid,
        current: Uuid,
        external_practice: Uuid,
        restricted: Uuid,
    }

    fn seed_explicit_experience(owner: &mut Client, w: &World) -> ExperienceFixtures {
        let [parent, child, same_business_project, other_workspace] =
            std::array::from_fn(|_| Uuid::now_v7());
        seed_explicit_backing(owner, w, parent, child);
        owner
            .execute(
                "INSERT INTO private.continuity_projects (tenant_id,workspace_id,project_id,title)
                 VALUES ($1,$2,$3,'same business source')",
                &[&w.tenant, &w.workspace, &same_business_project],
            )
            .unwrap();
        owner.execute(
                "INSERT INTO private.project_subject_relations
                    (tenant_id,relation_id,revision,src_id,dst_id,relation_kind,valid,decided_by,factual_evidence_ids,authorization_evidence_id)
                 VALUES ($1,uuidv7(),1,$2,$3,'SERVES','{[2020-01-01,)}','rule:fixture@1','{}',$4)",
                &[&w.tenant, &same_business_project, &w.b.subject, &w.evidence],
            ).unwrap();
        owner.execute(
                "UPDATE private.project_facets SET value='marketplace' WHERE tenant_id=$1 AND project_id=$2 AND kind='CHANNEL'",
                &[&w.tenant, &w.a.project],
            ).unwrap();
        let lesson = experience(
            owner,
            w.tenant,
            w.a.project,
            w.evidence,
            "unapproved lesson",
            "LESSON",
            false,
        );
        let reference = experience(
            owner,
            w.tenant,
            w.a.project,
            child,
            "unapproved technical reference",
            "REFERENCE",
            false,
        );
        let same_business = practice(
            owner,
            w.tenant,
            same_business_project,
            w.evidence,
            "unapproved same business",
            false,
        );
        let current = practice(
            owner,
            w.tenant,
            w.b.project,
            w.evidence,
            "current project",
            false,
        );
        owner.execute(
                "INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'another workspace')",
                &[&w.tenant, &other_workspace],
            ).unwrap();
        let external = business(owner, w.tenant, other_workspace, w.evidence, "external");
        let external_practice = practice(
            owner,
            w.tenant,
            external.project,
            w.evidence,
            "outside workspace",
            false,
        );
        let restricted = practice(
            owner,
            w.tenant,
            w.a.project,
            w.evidence,
            "restricted memory",
            false,
        );
        owner.execute(
                "UPDATE private.memory_records SET visibility_class='WORKSPACE_SHARED',visibility_workspace_id=$1 WHERE memory_id=$2",
                &[&other_workspace, &restricted],
            ).unwrap();
        ExperienceFixtures {
            parent,
            lesson,
            reference,
            same_business,
            current,
            external_practice,
            restricted,
        }
    }

    fn seed_explicit_backing(owner: &mut Client, w: &World, parent: Uuid, child: Uuid) {
        for evidence in [parent, child] {
            owner.execute(
                    "INSERT INTO private.evidence_objects
                        (tenant_id,evidence_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id)
                     SELECT tenant_id,$1,evidence_kind,sha256($1::uuid::text::bytea),data_class,
                            origin_class,visibility_class,reasoning_domain_id
                     FROM private.evidence_objects WHERE tenant_id=$2 AND evidence_id=$3",
                    &[&evidence, &w.tenant, &w.evidence],
                ).unwrap();
        }
        owner
            .execute(
                "INSERT INTO private.evidence_edges (child_evidence_id,parent_evidence_id,relation)
                 VALUES ($1,$2,'DERIVED_FROM')",
                &[&child, &parent],
            )
            .unwrap();
    }

    struct ExperienceQuery<'a> {
        world: &'a World,
        forward_run: Uuid,
        reverse_run: Uuid,
    }

    impl ExperienceQuery<'_> {
        fn read(
            &self,
            gateway: &mut Client,
            task: Uuid,
            run: Uuid,
            fence: i64,
            declared: &[Uuid],
            ids: &[Uuid],
        ) -> BTreeMap<Uuid, bool> {
            let w = self.world;
            gateway.query(
                    "SELECT memory_id,mask_source FROM private.explicit_experience_sources($1,$2,$3,$4,$5,$6,$7,$8)",
                    &[&w.tenant, &w.credential, &w.workspace, &task, &run, &fence, &declared, &ids],
                ).unwrap().into_iter().map(|row| (row.get::<_, Uuid>(0), row.get::<_, bool>(1))).collect::<BTreeMap<_, _>>()
        }
    }

    fn assert_explicit_scope(
        gateway: &mut Client,
        query: &ExperienceQuery<'_>,
        fixtures: &ExperienceFixtures,
        customer: Uuid,
    ) {
        let w = query.world;
        let ExperienceFixtures {
            lesson,
            reference,
            same_business,
            ..
        } = *fixtures;
        let forward_run = query.forward_run;
        let reverse_run = query.reverse_run;
        let ids = [
            w.decoy,
            lesson,
            reference,
            same_business,
            fixtures.current,
            w.unrelated,
            fixtures.external_practice,
            fixtures.restricted,
        ];
        let forward = |gateway: &mut Client, ids: &[Uuid]| {
            query.read(gateway, w.b.task, forward_run, 1, &[], ids)
        };
        let visible = forward(gateway, &ids);
        assert_eq!(
            visible.get(&w.decoy),
            Some(&false),
            "unapproved cross-business practice"
        );
        assert_eq!(
            visible.get(&lesson),
            Some(&false),
            "unapproved cross-business lesson"
        );
        assert_eq!(
            visible.get(&reference),
            Some(&false),
            "unapproved cross-business technical reference"
        );
        assert_eq!(
            visible.get(&same_business),
            Some(&false),
            "unapproved same-business source in another project"
        );
        assert!(
            !visible.contains_key(&fixtures.current),
            "current project is ineligible"
        );
        assert!(
            !visible.contains_key(&fixtures.external_practice),
            "source project lies outside the authorized workspace"
        );
        assert!(
            !visible.contains_key(&fixtures.restricted),
            "M08 retains memory visibility under the definer"
        );
        assert!(
            query
                .read(gateway, w.b.task, forward_run, 0_i64, &[], &ids)
                .is_empty(),
            "stale requested fence"
        );
        assert!(
            query
                .read(gateway, w.b.task, forward_run, 1_i64, &[customer], &ids)
                .is_empty(),
            "customer declaration requires a binding"
        );

        w.set_policy(gateway, w.session, &"a".repeat(64), true)
            .unwrap();
        assert_eq!(
            forward(gateway, &ids),
            BTreeMap::from([(same_business, false), (w.unrelated, false)]),
            "forward opt-out covers every type and leaves independent directions eligible"
        );
        assert_eq!(
            query.read(gateway, w.a.task, reverse_run, 1_i64, &[], &[w.b_practice]),
            BTreeMap::from([(w.b_practice, false)]),
            "reverse direction defaults to allow"
        );
        w.set_policy(gateway, w.session, &"a".repeat(64), false)
            .unwrap();
    }

    fn assert_explicit_customer_and_erasure(
        owner: &mut Client,
        gateway: &mut Client,
        query: &ExperienceQuery<'_>,
        fixtures: &ExperienceFixtures,
        customer: Uuid,
    ) {
        let w = query.world;
        let ExperienceFixtures {
            parent,
            lesson,
            reference,
            ..
        } = *fixtures;
        let forward_run = query.forward_run;
        let other_customer = Uuid::now_v7();
        for subject in [customer, other_customer] {
            owner.execute(
                    "INSERT INTO private.subjects (tenant_id,subject_id,kind,display_name) VALUES ($1,$2,'PERSON','synthetic')",
                    &[&w.tenant, &subject],
                ).unwrap();
            owner.execute(
                    "INSERT INTO private.subject_roles (tenant_id,subject_id,role) VALUES ($1,$2,'CUSTOMER')",
                    &[&w.tenant, &subject],
                ).unwrap();
        }
        owner.execute(
                "UPDATE coord.tasks SET customer_binding_version=1 WHERE tenant_id=$1 AND task_id=$2",
                &[&w.tenant, &w.b.task],
            ).unwrap();
        owner.execute(
                "INSERT INTO coord.task_customer_bindings
                    (tenant_id,task_id,confirmed_project_id,customer_subject_id,identity_subject_ids,customer_role_subject_ids,authorization_evidence_id,confirmation_method,binding_version)
                 VALUES ($1,$2,$3,$4::uuid,ARRAY[$4::uuid],ARRAY[$4::uuid],$5,'OWNER_CONSOLE',1)",
                &[&w.tenant, &w.b.task, &w.b.project, &customer, &w.evidence],
            ).unwrap();
        let tag = |owner: &mut Client, subject| {
            owner.execute(
                    "INSERT INTO private.evidence_subjects (tenant_id,evidence_id,subject_id,source_kind)
                     VALUES ($1,$2,$3,'DECLARED')",
                    &[&w.tenant, &parent, &subject],
                ).unwrap();
        };
        let lookup = |gateway: &mut Client| {
            query.read(
                gateway,
                w.b.task,
                forward_run,
                1_i64,
                &[customer],
                &[reference, lesson],
            )
        };
        tag(owner, other_customer);
        assert_eq!(
            lookup(gateway),
            BTreeMap::from([(lesson, false)]),
            "foreign customer on a backing ancestor"
        );
        tag(owner, customer);
        assert_eq!(
            lookup(gateway),
            BTreeMap::from([(lesson, false)]),
            "mixed customer closure"
        );
        owner.execute(
                "DELETE FROM private.evidence_subjects WHERE tenant_id=$1 AND evidence_id=$2 AND subject_id=$3",
                &[&w.tenant, &parent, &other_customer],
            ).unwrap();
        assert_eq!(
            lookup(gateway).get(&reference),
            Some(&true),
            "current customer-only source is eligible and masked"
        );

        tombstone_explicit_source(owner, w, parent);
        assert_eq!(
            lookup(gateway),
            BTreeMap::from([(lesson, false)]),
            "tombstoned ancestor cannot return through a live derived row"
        );
    }

    fn tombstone_explicit_source(owner: &mut Client, w: &World, parent: Uuid) {
        let mut tx = owner.transaction().unwrap();
        let commit_seq: i64 = tx
            .query_one("SELECT nextval('ops.commit_seq_seq')", &[])
            .unwrap()
            .get(0);
        tx.execute(
                "INSERT INTO projection.stream_log
                    (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq,state,settled_at)
                 VALUES ($1,'workspace',$2,'knowledge','ingest','v1',1,$3,'TOMBSTONED',now())",
                &[&w.tenant, &w.workspace, &commit_seq],
            ).unwrap();
        tx.execute(
            "INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id)
                 VALUES ($1,$2,1,'EVIDENCE_ACCEPTED',$3)",
            &[&w.tenant, &commit_seq, &parent],
        )
        .unwrap();
        tx.commit().unwrap();
    }

    const SET_POLICY: &str =
        "SELECT private.set_cross_business_pair_policy($1,$2,$3,$4,900,$5,$6,$7)";

    struct World {
        tenant: Uuid,
        workspace: Uuid,
        owner: Uuid,
        credential: Uuid,
        session: Uuid,
        evidence: Uuid,
        a: Business,
        b: Business,
        a_practice: Uuid,
        b_practice: Uuid,
        unrelated: Uuid,
        overlap: Uuid,
        decoy: Uuid,
    }

    impl World {
        fn seed(db: &mut Client) -> Self {
            let [
                tenant,
                workspace,
                owner,
                credential,
                session,
                domain,
                evidence,
            ] = std::array::from_fn(|_| Uuid::now_v7());
            db.execute(
                "INSERT INTO control.tenants (tenant_id,name,state) VALUES ($1,'xbiz','ACTIVE')",
                &[&tenant],
            )
            .unwrap();
            db.execute(
                "INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'xbiz')",
                &[&tenant, &workspace],
            )
            .unwrap();
            db.execute(
                "INSERT INTO control.users (user_id,state) VALUES ($1,'ACTIVE')",
                &[&owner],
            )
            .unwrap();
            db.execute("INSERT INTO control.memberships (tenant_id,user_id,state,role) VALUES ($1,$2,'ACTIVE','OWNER')", &[&tenant,&owner]).unwrap();
            db.execute("INSERT INTO control.workspace_memberships (tenant_id,workspace_id,user_id,role) VALUES ($1,$2,$3,'OWNER')", &[&tenant,&workspace,&owner]).unwrap();
            db.execute(
                "INSERT INTO control.sessions (session_id,user_id,session_epoch,expires_at,token_hash)
                VALUES ($1,$2,0,now()+interval '1 hour',sha256(decode(repeat('a',64),'hex')))",
                &[&session, &owner],
            )
            .unwrap();
            db.execute("INSERT INTO control.api_keys
                (api_key_id,tenant_id,prefix,key_hash,status,scopes,authorization_version,user_id,workspace_id,tenant_security_epoch,user_security_epoch)
                VALUES ($1,$2,'xbiz-test',sha256('credential'::bytea),'ACTIVE','{context:read}',1,$3,$4,0,0)",
                &[&credential,&tenant,&owner,&workspace]).unwrap();
            db.execute("INSERT INTO control.private_reasoning_domains (tenant_id,reasoning_domain_id,name) VALUES ($1,$2,'xbiz')", &[&tenant,&domain]).unwrap();
            db.execute("INSERT INTO private.evidence_objects
              (tenant_id,evidence_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id)
              VALUES ($1,$2,'EVENT',sha256('practice-proof'::bytea),'INTERNAL','DirectUserInput','TENANT_SHARED',$3)",
              &[&tenant,&evidence,&domain]).unwrap();
            let a = business(db, tenant, workspace, evidence, "Hearing aids");
            let b = business(db, tenant, workspace, evidence, "Fragrance");
            let c = business(db, tenant, workspace, evidence, "Stationery");
            let a_practice = practice(db, tenant, a.project, evidence, "verified practice A", true);
            let b_practice = practice(db, tenant, b.project, evidence, "verified practice B", true);
            let unrelated = practice(db, tenant, c.project, evidence, "verified practice C", true);
            let overlap = practice(
                db,
                tenant,
                a.project,
                evidence,
                "old lookup practice",
                false,
            );
            let decoy = practice(db, tenant, a.project, evidence, "unproved practice", false);
            let world = Self {
                tenant,
                workspace,
                owner,
                credential,
                session,
                evidence,
                a,
                b,
                a_practice,
                b_practice,
                unrelated,
                overlap,
                decoy,
            };
            world.open_lookup_lease(db, world.a.task, world.credential, 1, 3600);
            world.open_lookup_lease(db, world.b.task, world.credential, 1, 3600);
            world
        }

        fn authorization(&self) -> AuthorizationScope {
            AuthorizationScope::new(
                TenantId(self.tenant),
                PrincipalId(self.credential),
                Some(UserId(self.owner)),
                BoundedSet::new([WorkspaceId(self.workspace)]).unwrap(),
            )
        }

        fn open_lookup_lease(
            &self,
            db: &mut Client,
            task: Uuid,
            principal: Uuid,
            fence: i64,
            expires_in_seconds: i32,
        ) -> Uuid {
            let mut tx = db.transaction().unwrap();
            tx.execute(
                "UPDATE coord.tasks SET state='CLAIMED', fencing_seq=$3 WHERE tenant_id=$1 AND task_id=$2",
                &[&self.tenant, &task, &fence],
            )
            .unwrap();
            let run = tx.query_one(
                "INSERT INTO coord.task_runs (tenant_id, task_id, lease_owner, fencing_token, lease_expires_at)
                 VALUES ($1,$2,$3,$4,clock_timestamp() + $5::int * interval '1 second') RETURNING task_run_id",
                &[&self.tenant, &task, &principal, &fence, &expires_in_seconds],
            ).unwrap().get(0);
            tx.commit().unwrap();
            run
        }

        fn close_lookup_lease(&self, db: &mut Client) {
            db.execute(
                "UPDATE coord.task_runs SET finished_at=clock_timestamp()
                  WHERE tenant_id=$1 AND task_id=$2 AND finished_at IS NULL",
                &[&self.tenant, &self.b.task],
            )
            .unwrap();
        }

        fn set_policy(
            &self,
            db: &mut Client,
            proof: Uuid,
            key: &str,
            opt_out: bool,
        ) -> Result<u64, postgres::Error> {
            db.execute(
                SET_POLICY,
                &[
                    &self.tenant,
                    &self.owner,
                    &proof,
                    &key,
                    &self.a.subject,
                    &self.b.subject,
                    &opt_out,
                ],
            )
        }
    }

    #[test]
    fn adr_0096_cross_business_policy_and_final_snapshot() {
        run_db_fixture::<Fixture, _>("adr_0096_cross_business_policy_and_final_snapshot", |db| {
            // dep: PostgreSQL(owner) — seed and modify synthetic rows across committed snapshots.
            let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
            let w = World::seed(&mut owner);
            let dsn = gateway_dsn(&db.dsn());
            // dep: PostgreSQL(role_gateway) — the runtime role must prove an Owner session for the write.
            let mut gateway = Client::connect(&dsn, NoTls).unwrap();
            assert_eq!(
                w.set_policy(&mut gateway, w.credential, &"b".repeat(64), true)
                    .unwrap_err()
                    .code(),
                Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                "agent under Owner account cannot set policy"
            );

            let rt = tokio::runtime::Runtime::new().unwrap();
            // dep: PostgreSQL(role_gateway) — exercise the production runtime adapter under RLS.
            let pool = rt.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
            let auth = w.authorization();
            let forward = CrossBusinessLookup {
                authorization: &auth,
                workspace: WorkspaceId(w.workspace),
                task_id: w.b.task,
                declared_subjects: &[],
            };
            assert_startup_requires_matching_approval(&rt, &pool, &mut owner, &w, &forward);
            let fixtures = seed_explicit_experience(&mut owner, &w);
            owner.execute(
                "INSERT INTO private.continuity_facet_slots (tenant_id,workspace_id,project_id,facet_kind)
                 VALUES ($1,$2,$3,'CODE')",
                &[&w.tenant, &w.workspace, &w.a.project],
            ).unwrap();
            publish_technical_facet(&mut gateway, &w, fixtures.reference);
            let reader = PostgresExperienceReader::new(&pool, EXPERIENCE_SOURCE_READER);
            let candidates = assert_candidate_and_reference(&rt, &reader, &w, &forward, &fixtures);
            assert_direction_and_stale_snapshot(
                &rt,
                &reader,
                &w,
                &forward,
                &mut gateway,
                (&candidates, &fixtures),
            );
            w.set_policy(&mut gateway, w.session, &"a".repeat(64), false)
                .unwrap();
            tombstone_explicit_source(&mut owner, &w, fixtures.parent);
            let ranked = [fixtures.reference, fixtures.lesson];
            let result = rt
                .block_on(reader.read_ranked_references(&forward, &candidates, &ranked))
                .unwrap();
            assert_eq!(
                result.len(),
                1,
                "erasure of an ancestor after candidate snapshot removes the derived reference"
            );
            assert!(result[0].excerpt.ends_with("unapproved lesson"));
            assert_customer_boundaries(&rt, &reader, &mut owner, &w, &auth);
            assert_unverifiable_and_revoked(&rt, &reader, &w, &forward, &mut gateway, &mut owner);
        });
    }

    #[test]
    fn adr_0096_multiple_source_projects_hide_project_name() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_multiple_source_projects_hide_project_name",
            |db| {
                let dsn = gateway_dsn(&db.dsn());
                // dep: PostgreSQL(owner) — add synthetic attributions in the isolated database.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                let rt = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — production attribution read under RLS.
                let pool = rt.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let auth = w.authorization();
                let lookup = CrossBusinessLookup {
                    authorization: &auth,
                    workspace: WorkspaceId(w.workspace),
                    task_id: w.b.task,
                    declared_subjects: &[],
                };
                let reader = PostgresExperienceReader::new(&pool, EXPERIENCE_SOURCE_READER);
                let ids = [w.unrelated];
                let read = || {
                    let candidates = rt
                        .block_on(reader.qualify_before_ranking(&lookup, &ids))
                        .unwrap()
                        .unwrap();
                    rt.block_on(reader.read_ranked_references(&lookup, &candidates, &ids))
                        .unwrap()
                };
                let single_source = read();
                assert_eq!(single_source.len(), 1);
                assert_eq!(
                    single_source[0].source_project.as_deref(),
                    Some("Stationery")
                );
                owner.execute(
                    "INSERT INTO private.memory_projects
                     (tenant_id,memory_id,project_id,relation,source_kind,rule_id_ver,decision_evidence_id)
                     VALUES ($1,$2,$3,'ATTRIBUTED_TO','DECLARED','declared@1',$4)",
                    &[&w.tenant, &w.unrelated, &w.a.project, &w.evidence],
                ).unwrap();
                let multiple_sources = read();
                assert_eq!(multiple_sources.len(), 1, "both sources remain eligible");
                assert_eq!(
                    multiple_sources[0].source_project, None,
                    "multiple eligible source projects must not supply a project name"
                );
                assert!(multiple_sources[0].excerpt.ends_with("verified practice C"));
            },
        );
    }

    fn assert_customer_boundaries(
        rt: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        owner: &mut Client,
        w: &World,
        auth: &AuthorizationScope,
    ) {
        let row = owner.query_one(
            "SELECT decision_evidence_id FROM private.memory_applicability WHERE tenant_id=$1 AND memory_id=$2",
            &[&w.tenant, &w.a_practice],
        ).unwrap();
        let evidence: Uuid = row.get(0);
        let contaminated = practice(
            owner,
            w.tenant,
            w.a.project,
            evidence,
            "customer-bearing practice",
            true,
        );
        let [customer, task] = std::array::from_fn(|_| Uuid::now_v7());
        owner.execute("INSERT INTO private.subjects (tenant_id,subject_id,kind,display_name) VALUES ($1,$2,'PERSON','Synthetic customer')", &[&w.tenant, &customer]).unwrap();
        owner.execute("INSERT INTO private.subject_roles (tenant_id,subject_id,role) VALUES ($1,$2,'CUSTOMER')", &[&w.tenant, &customer]).unwrap();
        owner.execute("INSERT INTO private.memory_subjects (tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) VALUES ($1,$2,$3,'ABOUT','DECLARED',10000)", &[&w.tenant, &contaminated, &customer]).unwrap();
        owner.execute("INSERT INTO coord.tasks (tenant_id,task_id,title,project_id) VALUES ($1,$2,'new task',$3)", &[&w.tenant, &task, &w.b.project]).unwrap();
        w.open_lookup_lease(owner, task, w.credential, 1, 3600);
        let lookup = CrossBusinessLookup {
            authorization: auth,
            workspace: WorkspaceId(w.workspace),
            task_id: task,
            declared_subjects: &[],
        };
        let ids = [contaminated, w.a_practice];
        let candidates = rt
            .block_on(pool.qualify_before_ranking(&lookup, &ids))
            .unwrap()
            .unwrap();
        assert!(
            !candidates.eligible_ids.contains(&contaminated),
            "customer association in Memory closure excludes practice"
        );
        assert!(candidates.eligible_ids.contains(&w.a_practice));
        owner
            .execute(
                "UPDATE coord.tasks SET customer_binding_version=1 WHERE tenant_id=$1 AND task_id=$2",
                &[&w.tenant, &task],
            )
            .unwrap();
        owner.execute("INSERT INTO coord.task_customer_bindings
            (tenant_id,task_id,confirmed_project_id,customer_subject_id,identity_subject_ids,customer_role_subject_ids,authorization_evidence_id,confirmation_method,binding_version)
            VALUES ($1,$2,$3,$4::uuid,ARRAY[$4::uuid],ARRAY[$4::uuid],$5,'OWNER_CONSOLE',1)",
            &[&w.tenant,&task,&w.b.project,&customer,&evidence]).unwrap();
        assert!(
            rt.block_on(pool.read_ranked_references(&lookup, &candidates, &ids))
                .unwrap()
                .is_empty(),
            "binding changed before final snapshot"
        );
        let other = Uuid::now_v7();
        owner.execute("INSERT INTO private.subjects (tenant_id,subject_id,kind,display_name) VALUES ($1,$2,'PERSON','Foreign customer')", &[&w.tenant, &other]).unwrap();
        owner.execute("INSERT INTO private.subject_roles (tenant_id,subject_id,role) VALUES ($1,$2,'CUSTOMER')", &[&w.tenant, &other]).unwrap();
        let tag = |owner: &mut Client, memory, subject| {
            owner.execute("INSERT INTO private.memory_subjects (tenant_id,memory_id,subject_id,relation,source_kind,confidence_bp) VALUES ($1,$2,$3,'ABOUT','DECLARED',10000)", &[&w.tenant, &memory, &subject]).unwrap();
        };
        let ids = [w.overlap, w.decoy, contaminated];
        let stale = rt
            .block_on(pool.qualify_before_ranking(&lookup, &ids))
            .unwrap()
            .unwrap();
        assert_eq!(stale.eligible_ids, HashSet::from(ids));
        tag(owner, w.overlap, other);
        tag(owner, w.decoy, customer);
        tag(owner, w.decoy, other);
        let bound = rt
            .block_on(pool.qualify_before_ranking(&lookup, &ids))
            .unwrap()
            .unwrap();
        assert_eq!(
            bound.eligible_ids,
            HashSet::from([contaminated]),
            "foreign and mixed customers cannot rank"
        );
        let results = rt
            .block_on(pool.read_ranked_references(&lookup, &stale, &ids))
            .unwrap();
        assert_eq!(
            results.len(),
            1,
            "foreign and mixed customers cannot materialize"
        );
        assert_eq!(results[0].excerpt, "customer-bearing practice");
        assert_eq!(results[0].source_business, None);
        assert_eq!(results[0].source_project, None);
    }

    fn publish_technical_facet(gateway: &mut Client, w: &World, memory: Uuid) {
        let mut tx = gateway.transaction().unwrap();
        tx.query_one(
            "SELECT set_config('humaux.tenant_id',$1,true),set_config('humaux.workspace_id',$2,true),
                    set_config('humaux.principal_id',$3,true),set_config('humaux.user_id',$4,true)",
            &[&w.tenant.to_string(), &w.workspace.to_string(), &w.credential.to_string(), &w.owner.to_string()],
        ).unwrap();
        tx.query_one(
            "SELECT facet_version_id FROM private.publish_continuity_facet(
                 $1,$2,$3,$4,$5,'CODE',0,'CURRENT','{}',
                 ARRAY[$6::uuid], ARRAY[(SELECT sha256(convert_to(content::text,'UTF8'))
                                       FROM private.memory_records WHERE tenant_id=$1 AND memory_id=$6)],
                 ARRAY[]::uuid[], ARRAY[]::bytea[])",
            &[&w.tenant, &w.workspace, &w.a.project, &w.credential, &w.owner, &memory],
        ).unwrap();
        tx.commit().unwrap();
    }

    fn assert_candidate_and_reference(
        rt: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        w: &World,
        forward: &CrossBusinessLookup<'_>,
        fixtures: &ExperienceFixtures,
    ) -> CrossBusinessCandidates {
        let ids = [
            w.a_practice,
            w.overlap,
            fixtures.lesson,
            fixtures.reference,
            fixtures.same_business,
            fixtures.current,
        ];
        let candidates = rt
            .block_on(pool.qualify_before_ranking(forward, &ids))
            .unwrap()
            .unwrap();
        assert_eq!(
            candidates.eligible_ids,
            HashSet::from([
                w.a_practice,
                w.overlap,
                fixtures.lesson,
                fixtures.reference,
                fixtures.same_business
            ])
        );
        let allowed = rt
            .block_on(pool.read_ranked_references(forward, &candidates, &ids))
            .unwrap();
        let claims: Vec<_> = allowed
            .iter()
            .map(|row| row.excerpt.lines().last().unwrap())
            .collect();
        assert_eq!(
            claims,
            [
                "verified practice A",
                "old lookup practice",
                "unapproved lesson",
                "unapproved technical reference",
                "unapproved same business"
            ]
        );
        assert_eq!(
            allowed[1].excerpt,
            "来源上下文 · 渠道：marketplace\nold lookup practice"
        );
        assert_eq!(allowed[1].source_project.as_deref(), Some("Hearing aids"));
        assert_eq!(allowed[1].source_business.as_deref(), Some("Hearing aids"));
        assert_eq!(allowed[1].verification, "未核验");
        assert_eq!(
            allowed[3].excerpt,
            "来源上下文 · 渠道：marketplace · 领域：技术\nunapproved technical reference"
        );
        candidates
    }

    fn assert_direction_and_stale_snapshot(
        rt: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        w: &World,
        forward: &CrossBusinessLookup<'_>,
        gateway: &mut Client,
        (candidates, fixtures): (&CrossBusinessCandidates, &ExperienceFixtures),
    ) {
        let reverse = CrossBusinessLookup {
            task_id: w.a.task,
            ..*forward
        };
        let ids = [
            w.a_practice,
            w.overlap,
            fixtures.lesson,
            fixtures.reference,
            fixtures.same_business,
        ];
        w.set_policy(gateway, w.session, &"a".repeat(64), true)
            .unwrap();
        let fresh = rt
            .block_on(pool.read_ranked_references(forward, candidates, &ids))
            .unwrap();
        assert_eq!(
            fresh.len(),
            1,
            "final snapshot removes all four cross-business rows after opt-out"
        );
        assert_eq!(fresh[0].excerpt, "unapproved same business");
        let blocked = rt
            .block_on(pool.qualify_before_ranking(forward, &ids))
            .unwrap()
            .unwrap();
        assert_eq!(
            blocked.eligible_ids,
            HashSet::from([fixtures.same_business]),
            "opt-out excludes cross-business rows before either ranking leg"
        );
        let reversed = rt
            .block_on(pool.qualify_before_ranking(&reverse, &[w.b_practice]))
            .unwrap()
            .unwrap();
        let reversed = rt
            .block_on(pool.read_ranked_references(&reverse, &reversed, &[w.b_practice]))
            .unwrap();
        assert_eq!(
            reversed[0].source_business.as_deref(),
            Some("Fragrance"),
            "reverse pair keeps its default"
        );
        let unrelated = rt
            .block_on(pool.qualify_before_ranking(forward, &[w.unrelated]))
            .unwrap()
            .unwrap();
        assert!(
            unrelated.eligible_ids.contains(&w.unrelated),
            "unrelated pair keeps its default"
        );
    }

    fn assert_unverifiable_and_revoked(
        rt: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        w: &World,
        forward: &CrossBusinessLookup<'_>,
        gateway: &mut Client,
        owner: &mut Client,
    ) {
        let ids = [w.decoy, w.a_practice, w.overlap];
        w.set_policy(gateway, w.session, &"a".repeat(64), false)
            .unwrap();
        let open = rt
            .block_on(pool.qualify_before_ranking(forward, &ids))
            .unwrap()
            .unwrap();
        assert!(
            open.eligible_ids.contains(&w.a_practice),
            "verified allow restores eligibility"
        );
        owner.execute("UPDATE private.cross_business_pair_policy SET owner_session_id = $2 WHERE tenant_id = $1",
                &[&w.tenant, &Uuid::now_v7()]).unwrap();
        let unverifiable = rt
            .block_on(pool.qualify_before_ranking(forward, &ids))
            .unwrap()
            .unwrap();
        assert!(
            unverifiable.eligible_ids.is_empty(),
            "unverifiable allow cannot take the missing-pair default"
        );
        assert!(
            rt.block_on(pool.read_ranked_references(forward, &open, &ids))
                .unwrap()
                .is_empty(),
            "policy provenance lost before final snapshot is fail-closed"
        );

        w.set_policy(gateway, w.session, &"a".repeat(64), false)
            .unwrap();
        owner
            .execute(
                "UPDATE control.api_keys SET scopes='{remember:write}' WHERE api_key_id=$1",
                &[&w.credential],
            )
            .unwrap();
        assert!(
            rt.block_on(pool.read_ranked_references(forward, &open, &ids))
                .unwrap()
                .is_empty(),
            "fresh snapshot rechecks context:read on the live credential"
        );
        owner
            .execute(
                "UPDATE control.api_keys SET scopes='{context:read}' WHERE api_key_id=$1",
                &[&w.credential],
            )
            .unwrap();
        owner.execute("UPDATE control.workspace_memberships SET state='SUSPENDED' WHERE tenant_id=$1 AND user_id=$2",
                &[&w.tenant,&w.owner]).unwrap();
        assert!(
            rt.block_on(pool.read_ranked_references(forward, &open, &ids))
                .unwrap()
                .is_empty(),
            "fresh snapshot rechecks live workspace authorization"
        );
    }

    fn assert_startup_requires_matching_approval(
        rt: &tokio::runtime::Runtime,
        pool: &RuntimeDbPool,
        owner: &mut Client,
        w: &World,
        lookup: &CrossBusinessLookup<'_>,
    ) {
        let auth = lookup.authorization;
        let local = practice(
            owner,
            w.tenant,
            w.b.project,
            w.evidence,
            "local practice",
            false,
        );
        let wrong_channel = practice(
            owner,
            w.tenant,
            w.a.project,
            w.evidence,
            "other channel approval",
            true,
        );
        owner
            .execute(
                "UPDATE private.memory_applicability SET channel_key='marketplace' WHERE memory_id=$1",
                &[&wrong_channel],
            )
            .unwrap();
        let qualified = practice(
            owner,
            w.tenant,
            w.a.project,
            w.evidence,
            "qualified approval",
            true,
        );
        owner
            .execute(
                "UPDATE private.memory_applicability SET qualifiers=
                '{\"implementation_languages\":[\"rust\"],\"exclusions\":[]}' WHERE memory_id=$1",
                &[&qualified],
            )
            .unwrap();
        for id in [w.decoy, w.a_practice, local, wrong_channel, qualified] {
            register_point(owner, w, id, id);
        }
        let reader = PostgresExperienceReader::new(pool, EXPERIENCE_SOURCE_READER);
        let ranked = [w.decoy];
        let explicit = rt
            .block_on(reader.qualify_before_ranking(lookup, &ranked))
            .unwrap()
            .unwrap();
        let explicit = rt
            .block_on(reader.read_ranked_references(lookup, &explicit, &ranked))
            .unwrap();
        assert!(
            explicit
                .iter()
                .any(|hit| hit.excerpt.ends_with("unproved practice")),
            "explicit lookup admits the unapproved practice: {explicit:?}"
        );
        let automatic = startup_points(rt, pool, auth, w, w.b.task);
        assert!(
            !automatic.contains(&w.decoy),
            "R3 excludes that same unapproved practice"
        );
        assert!(
            automatic.contains(&local),
            "R3 admits same business and channel without approval"
        );
        assert!(
            automatic.contains(&w.a_practice),
            "R3 admits the cross-business practice approved for the target channel"
        );
        assert!(
            !automatic.contains(&wrong_channel),
            "R3 excludes approval for another channel"
        );
        assert!(
            !automatic.contains(&qualified),
            "R3 excludes approval with unevaluated qualifiers"
        );
        assert_eq!(automatic.len(), 2, "R3 returns each eligible point once");
    }

    #[test]
    fn adr_0096_startup_requires_the_exact_live_decision_evidence() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_startup_requires_the_exact_live_decision_evidence",
            |db| {
                let dsn = gateway_dsn(&db.dsn());
                // dep: PostgreSQL(owner) — seed and retire the isolated decision evidence.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                let proof = Uuid::now_v7();
                owner.execute(
                    "INSERT INTO private.evidence_objects
                        (tenant_id,evidence_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id)
                     SELECT tenant_id,$1,evidence_kind,sha256($1::uuid::text::bytea),data_class,
                            origin_class,visibility_class,reasoning_domain_id
                     FROM private.evidence_objects WHERE tenant_id=$2 AND evidence_id=$3",
                    &[&proof, &w.tenant, &w.evidence],
                ).unwrap();
                owner.execute(
                    "UPDATE private.memory_applicability SET decision_evidence_id=$1 WHERE memory_id=$2",
                    &[&proof, &w.a_practice],
                ).unwrap();
                register_point(&mut owner, &w, w.a_practice, w.a_practice);
                register_point(&mut owner, &w, w.unrelated, w.unrelated);
                let rt = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — production R3 qualification under RLS.
                let pool = rt.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let auth = w.authorization();
                let read = || startup_points(&rt, &pool, &auth, &w, w.b.task);
                let before = read();
                assert!(
                    before.contains(&w.a_practice),
                    "the exact decision evidence is live"
                );
                assert!(
                    before.contains(&w.unrelated),
                    "the separate approval is live"
                );
                tombstone_explicit_source(&mut owner, &w, proof);
                let automatic = read();
                assert!(
                    automatic.contains(&w.unrelated),
                    "a separately approved practice remains eligible: {automatic:?}"
                );
                assert!(
                    !automatic.contains(&w.a_practice),
                    "unrelated live evidence cannot satisfy the exact tombstoned decision binding for {}: {automatic:?}",
                    w.a_practice
                );
            },
        );
    }

    #[test]
    fn adr_0096_startup_channel_approval_uses_the_target_child_project() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_startup_channel_approval_uses_the_target_child_project",
            |db| {
                let dsn = gateway_dsn(&db.dsn());
                // dep: PostgreSQL(owner) — seed the isolated project tree and approvals.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                let first = business(&mut owner, w.tenant, w.workspace, w.evidence, "First child");
                let second = business(
                    &mut owner,
                    w.tenant,
                    w.workspace,
                    w.evidence,
                    "Second child",
                );
                let children = [first.project, second.project].to_vec();
                owner.execute(
                    "UPDATE private.continuity_projects SET parent_id=$1 WHERE project_id=ANY($2)",
                    &[&w.b.project, &children],
                ).unwrap();
                owner.execute(
                    "UPDATE private.project_facets SET value='marketplace' WHERE project_id=$1 AND kind='CHANNEL'",
                    &[&second.project],
                ).unwrap();
                register_point(&mut owner, &w, w.a_practice, w.a_practice);
                owner.batch_execute("BEGIN READ ONLY").unwrap();
                super::context(&mut owner, w.tenant, w.credential);
                for (project, channel) in [(first.project, "dtc"), (second.project, "marketplace")]
                {
                    // dep: PostgreSQL(role_gateway) — 0281 PROJECT rollup supplies the R3 channel.
                    let rollup: serde_json::Value = owner
                        .query_one(
                            "SELECT private.read_project_rollup($1,$2,'PROJECT',$3)",
                            &[&w.tenant, &project, &vec![w.workspace]],
                        )
                        .unwrap()
                        .get(0);
                    assert_eq!(rollup["visible_count"], 1, "{rollup}");
                    assert_eq!(rollup["children"].as_array().unwrap().len(), 1, "{rollup}");
                    assert_eq!(rollup["children"][0]["project_id"], project.to_string());
                    assert_eq!(rollup["children"][0]["channel_key"], channel);
                }
                owner.batch_execute("ROLLBACK").unwrap();
                let rt = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — production R3 qualification under RLS.
                let pool = rt.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let auth = w.authorization();
                let read = |task| startup_points(&rt, &pool, &auth, &w, task);
                assert!(
                    read(first.task).contains(&w.a_practice),
                    "approval matches the DTC child"
                );
                let marketplace = read(second.task);
                assert!(
                    !marketplace.contains(&w.a_practice),
                    "a DTC approval cannot use the sibling or parent's DTC channel: {marketplace:?}"
                );
                owner.execute(
                    "UPDATE private.memory_applicability SET channel_key='marketplace' WHERE memory_id=$1",
                    &[&w.a_practice],
                ).unwrap();
                assert!(
                    read(second.task).contains(&w.a_practice),
                    "approval matches the marketplace child"
                );
                assert!(
                    !read(first.task).contains(&w.a_practice),
                    "marketplace approval excludes the DTC child"
                );
            },
        );
    }

    fn startup_points(
        rt: &tokio::runtime::Runtime,
        pool: &RuntimeDbPool,
        auth: &AuthorizationScope,
        w: &World,
        task: Uuid,
    ) -> Vec<Uuid> {
        let hydration = (RecallStoreFactory::POSTGRES_QDRANT.hydration)(
            pool,
            RECALL_AFFECT_READER,
            CANONICAL_TEXT_READER,
            RECALL_PROJECT_READER,
        );
        let family = StreamFamily::new(
            TenantId(w.tenant),
            "workspace",
            w.workspace,
            "knowledge",
            "ingest",
        );
        let project = RecallProjectContext {
            project_id: None,
            task_id: Some(task),
        };
        let (target, _) = rt
            .block_on(hydration.startup_reference_target(auth, project, &[]))
            .unwrap()
            .unwrap();
        rt.block_on(hydration.startup_candidate_points(
            auth,
            &family,
            "v1",
            "embed-v1",
            target,
            &[],
        ))
        .unwrap()
    }

    fn register_point(owner: &mut Client, world: &World, point: Uuid, memory: Uuid) {
        owner.execute("INSERT INTO projection.private_memory_points
            (point_id,tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,embedding_version,memory_id,source_updated_at,body_sha256)
            SELECT $1,$2,'workspace',$3,'knowledge','ingest','v1','embed-v1',memory_id,
                   updated_at,sha256(convert_to(content::text,'UTF8'))
            FROM private.memory_records WHERE tenant_id=$2 AND memory_id=$4",
            &[&point,&world.tenant,&world.workspace,&memory]).unwrap();
    }

    struct RankedIndex {
        order: [Uuid; 3],
        published_policy: Option<(String, Uuid)>,
        advance_checkpoint: Option<(String, Uuid)>,
        dense_hits: Mutex<Vec<RecallPoint>>,
        sparse_hits: Mutex<Vec<RecallPoint>>,
    }

    #[derive(Clone)]
    struct IndexQuery {
        limit: u32,
        points: Option<Vec<Uuid>>,
    }

    impl RankedIndex {
        fn rank(&self, query: &IndexQuery) -> Vec<RecallCandidate> {
            self.order
                .iter()
                .copied()
                .filter(|id| {
                    query
                        .points
                        .as_ref()
                        .is_none_or(|points| points.contains(id))
                })
                .take(query.limit as usize)
                .map(|point| RecallCandidate {
                    point_id: RecallPoint::Uuid(point),
                    memory_id: None,
                    score: 1.0,
                })
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl RecallCandidateIndexPort for RankedIndex {
        fn build_candidate_query(
            &self,
            request: RecallCandidateSearchRequest<'_>,
        ) -> Result<PreparedCandidateQuery, ErrorCode> {
            Ok(PreparedCandidateQuery::new(IndexQuery {
                limit: request.limit,
                points: request.startup_point_ids.map(<[_]>::to_vec),
            }))
        }

        fn build_dense_query(
            &self,
            query: &PreparedCandidateQuery,
            _: Vec<f32>,
        ) -> Result<PreparedDenseQuery, ErrorCode> {
            Ok(PreparedDenseQuery::new(
                query.downcast_ref::<IndexQuery>().unwrap().clone(),
            ))
        }

        fn authorize_index_access(&self) -> Result<RecallIndexPermit, ErrorCode> {
            Ok(RecallIndexPermit::new(()))
        }

        async fn search_dense(
            &self,
            _: &RecallIndexPermit,
            query: &PreparedDenseQuery,
            _: bool,
        ) -> Result<Vec<RecallCandidate>, DenseLegFailure> {
            let ranked = self.rank(query.downcast_ref().unwrap());
            *self.dense_hits.lock().unwrap() = ranked.iter().map(|hit| hit.point_id).collect();
            Ok(ranked)
        }

        async fn search_sparse(
            &self,
            _: &RecallIndexPermit,
            query: &PreparedCandidateQuery,
            _: &str,
            _: &DenseQueryFilter,
        ) -> Result<Vec<RecallCandidate>, &'static str> {
            let ranked = self.rank(query.downcast_ref().unwrap());
            *self.sparse_hits.lock().unwrap() = ranked.iter().map(|hit| hit.point_id).collect();
            if let Some((dsn, session)) = &self.published_policy {
                // dep: PostgreSQL(owner) — commit opt-out between candidate and final snapshots.
                let mut db = sqlx::PgConnection::connect(dsn).await.unwrap();
                let change = sqlx::query(
                    "UPDATE private.cross_business_pair_policy SET opted_out = true WHERE owner_session_id = $1",
                )
                .bind(session)
                .execute(&mut db)
                .await
                .unwrap();
                assert_eq!(change.rows_affected(), 1, "one pair policy was changed");
            }
            if let Some((dsn, tenant)) = &self.advance_checkpoint {
                // dep: PostgreSQL(owner) — publish the checkpoint after both candidate legs.
                let mut db = sqlx::PgConnection::connect(dsn).await.unwrap();
                let changed = sqlx::query(
                    "UPDATE projection.stream_checkpoints SET projection_highwater=1
                       WHERE tenant_id=$1 AND serving",
                )
                .bind(tenant)
                .execute(&mut db)
                .await
                .unwrap();
                assert_eq!(changed.rows_affected(), 1);
            }
            Ok(ranked)
        }

        async fn visible_index_count(
            &self,
            _: &RecallIndexPermit,
            _: &RecallPlacement,
            _: VisibleIndexRead<'_>,
        ) -> Option<u64> {
            unreachable!()
        }

        async fn startup_visible_count(
            &self,
            _: &RecallIndexPermit,
            _: &PreparedCandidateQuery,
            _: &[Uuid],
        ) -> Option<u64> {
            unreachable!()
        }
    }

    struct IndexedLookupAsync;

    #[async_trait::async_trait]
    impl RecallAsyncSupport for IndexedLookupAsync {
        async fn run_candidate_legs(
            &self,
            dense: BoxFuture<'_, Result<Vec<RecallCandidate>, DenseLegFailure>>,
            sparse: Option<(
                Duration,
                BoxFuture<'_, Result<Vec<RecallCandidate>, &'static str>>,
            )>,
        ) -> (
            Result<Vec<RecallCandidate>, DenseLegFailure>,
            Option<(Result<Vec<RecallCandidate>, SparseLegFailure>, Duration)>,
        ) {
            let (budget, sparse) = sparse.unwrap();
            let dense = dense.await;
            let sparse = sparse.await.map_err(SparseLegFailure::Class);
            (dense, Some((sparse, budget)))
        }

        async fn timeout_rerank(
            &self,
            _: Duration,
            _: BoxFuture<'_, RerankAnswer>,
        ) -> Option<RerankAnswer> {
            unreachable!()
        }

        fn spawn_query_log(&self, _: Uuid, _: Arc<dyn RecallQueryLogPort>, _: RecallQueryLogJob) {
            unreachable!()
        }

        fn record_diagnostic(&self, _: RecallDiagnostic<'_>) {
            unreachable!()
        }
    }

    fn search_indexed(
        runtime: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        world: &World,
        lookup: &CrossBusinessLookup<'_>,
        index: &RankedIndex,
        consistency_token: Option<&str>,
    ) -> Result<Vec<CrossBusinessReference>, ErrorCode> {
        let profile = resolve_registered_retrieval_profile(&BTreeMap::new()).unwrap();
        let intent = RetrievalIntent::new(
            "practice".to_owned(),
            Vec::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
        .unwrap();
        let request = prepare_request(intent, &profile).unwrap();
        let family = StreamFamily::new(
            TenantId(world.tenant),
            "workspace",
            world.workspace,
            "knowledge",
            "ingest",
        );
        runtime.block_on(lookup_indexed_cross_business_references(
            pool,
            index,
            &IndexedLookupAsync,
            lookup,
            CrossBusinessIndexSearch {
                route: CrossBusinessIndexRoute {
                    family: &family,
                    projection_version: Some("v1"),
                    embedding_version: "embed-v1",
                    consistency_token,
                },
                placement: &RecallPlacement::new(()),
                profile: &profile,
                candidate_depth: 1,
                query: request.trusted_query().unwrap(),
                embedding: vec![1.0],
                tombstoned_seqs: Vec::new(),
                text_processing_allowed: true,
            },
        ))
    }

    fn issue_lookup_token(owner: &mut Client, world: &World) -> String {
        use humaux_adapters::retrieve::{TokenClaims, issue_consistency_token};

        super::token_keys::install();
        let evidence = Uuid::now_v7();
        let mut tx = owner.transaction().unwrap();
        tx.execute(
            "INSERT INTO private.evidence_objects
               (tenant_id,evidence_id,evidence_kind,payload_sha256,data_class,origin_class,visibility_class,reasoning_domain_id)
             SELECT tenant_id,$1,evidence_kind,sha256('strict lookup'::bytea),data_class,
                    origin_class,visibility_class,reasoning_domain_id
               FROM private.evidence_objects WHERE tenant_id=$2 AND evidence_id=$3",
            &[&evidence, &world.tenant, &world.evidence],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode)
             VALUES ($1,$2,'SUPPORTING','SNAPSHOT')",
            &[&world.a_practice, &evidence],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO projection.stream_checkpoints
               (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,serving)
             VALUES ($1,'workspace',$2,'knowledge','ingest','v1',true)",
            &[&world.tenant, &world.workspace],
        )
        .unwrap();
        let commit_seq: i64 = tx
            .query_one("SELECT nextval('ops.commit_seq_seq')", &[])
            .unwrap()
            .get(0);
        tx.execute(
            "INSERT INTO projection.stream_log
               (tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,stream_seq,commit_seq,state)
             VALUES ($1,'workspace',$2,'knowledge','ingest','v1',1,$3,'ISSUED')",
            &[&world.tenant, &world.workspace, &commit_seq],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO ops.outbox (tenant_id,commit_seq,stream_seq,event_type,evidence_id)
             VALUES ($1,$2,1,'EVIDENCE_ACCEPTED',$3)",
            &[&world.tenant, &commit_seq, &evidence],
        )
        .unwrap();
        tx.commit().unwrap();
        let issued_at = sqlx::types::time::OffsetDateTime::now_utc();
        issue_consistency_token(&TokenClaims {
            tenant_id: world.tenant,
            workspace_id: Some(world.workspace),
            scope_kind: "workspace".to_owned(),
            scope_id: world.workspace,
            domain: "knowledge".to_owned(),
            projection_kind: "ingest".to_owned(),
            projection_version: "v1".to_owned(),
            commit_seq,
            stream_seq: 1,
            issued_at,
            expires_at: issued_at + Duration::from_secs(300),
        })
        .unwrap()
    }

    #[test]
    fn adr_0096_indexed_lookup_requires_unchanged_live_task_lease() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_indexed_lookup_requires_unchanged_live_task_lease",
            |db| {
                // dep: PostgreSQL(owner) — change synthetic leases between committed read snapshots.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                register_point(&mut owner, &w, w.a_practice, w.a_practice);
                let separator = if db.dsn().contains('?') { '&' } else { '?' };
                let dsn = format!("{}{separator}options=-c%20role%3Drole_gateway", db.dsn());
                let runtime = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — exercise the production lookup adapter under RLS.
                let pool = runtime.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let pool = PostgresExperienceReader::new(&pool, EXPERIENCE_SOURCE_READER);
                let auth = AuthorizationScope::new(
                    TenantId(w.tenant),
                    PrincipalId(w.credential),
                    Some(UserId(w.owner)),
                    BoundedSet::new([WorkspaceId(w.workspace)]).unwrap(),
                );
                let lookup = CrossBusinessLookup {
                    authorization: &auth,
                    workspace: WorkspaceId(w.workspace),
                    task_id: w.b.task,
                    declared_subjects: &[],
                };
                let family = StreamFamily::new(
                    TenantId(w.tenant),
                    "workspace",
                    w.workspace,
                    "knowledge",
                    "ingest",
                );
                let route = CrossBusinessIndexRoute {
                    family: &family,
                    projection_version: Some("v1"),
                    embedding_version: "embed-v1",
                    consistency_token: None,
                };
                let qualify = || runtime.block_on(pool.qualify_indexed_references(&lookup, &route));
                let read = |batch| {
                    runtime.block_on(pool.read_ranked_indexed_references(
                        &lookup,
                        &route,
                        batch,
                        &[w.a_practice],
                    ))
                };
                let first = qualify().unwrap().unwrap();
                assert!(
                    read(&first).unwrap()[0]
                        .excerpt
                        .ends_with("\nverified practice A")
                );

                owner
                    .execute(
                        "UPDATE coord.tasks SET fencing_seq=2 WHERE task_id=$1",
                        &[&w.b.task],
                    )
                    .unwrap();
                assert_eq!(
                    qualify().err(),
                    Some(ErrorCode::Forbidden),
                    "run fence is stale against the task"
                );
                owner.execute("UPDATE coord.task_runs SET fencing_token=2 WHERE task_id=$1 AND finished_at IS NULL", &[&w.b.task]).unwrap();
                assert_eq!(
                    read(&first).unwrap_err(),
                    ErrorCode::Forbidden,
                    "the same run with a new fence cannot finish an old lookup"
                );
                let second = qualify().unwrap().unwrap();

                w.close_lookup_lease(&mut owner);
                assert_eq!(
                    read(&second).unwrap_err(),
                    ErrorCode::Forbidden,
                    "a closed lease cannot complete hydration"
                );

                assert_disallowed_candidate_leases(&mut owner, &w, qualify);
                w.open_lookup_lease(&mut owner, w.b.task, w.credential, 5, 3600);
                assert_eq!(
                    read(&second).unwrap_err(),
                    ErrorCode::Forbidden,
                    "a replacement lease cannot complete the old batch"
                );
                let replacement = qualify().unwrap().unwrap();
                assert_eq!(
                    read(&replacement).unwrap()[0].excerpt,
                    "来源上下文 · 渠道：dtc\nverified practice A"
                );
            },
        );
    }

    fn assert_disallowed_candidate_leases(
        owner: &mut Client,
        w: &World,
        qualify: impl Fn() -> Result<Option<CrossBusinessIndexedCandidates>, ErrorCode>,
    ) {
        assert_eq!(qualify().err(), Some(ErrorCode::Forbidden), "no open lease");
        w.open_lookup_lease(owner, w.b.task, Uuid::now_v7(), 3, 3600);
        assert_eq!(
            qualify().err(),
            Some(ErrorCode::Forbidden),
            "lease belongs to another principal"
        );
        w.close_lookup_lease(owner);
        w.open_lookup_lease(owner, w.b.task, w.credential, 4, -1);
        assert_eq!(
            qualify().err(),
            Some(ErrorCode::Forbidden),
            "caller owns an expired lease"
        );
        w.close_lookup_lease(owner);
    }

    #[test]
    fn adr_0096_strict_lookup_checks_ticket_and_rejects_unranked_eligible_write() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_strict_lookup_checks_ticket_and_rejects_unranked_eligible_write",
            |db| {
                // dep: PostgreSQL(owner) — seed token ticket independently of the reader's role.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                let token = issue_lookup_token(&mut owner, &w);
                let separator = if db.dsn().contains('?') { '&' } else { '?' };
                let dsn = format!("{}{separator}options=-c%20role%3Drole_gateway", db.dsn());
                let runtime = tokio::runtime::Runtime::new().unwrap();
                // dep: PostgreSQL(role_gateway) — lookup and overlay under the gateway's RLS.
                let pool = runtime.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let pool = PostgresExperienceReader::new(&pool, EXPERIENCE_SOURCE_READER);
                let auth = AuthorizationScope::new(
                    TenantId(w.tenant),
                    PrincipalId(w.credential),
                    Some(UserId(w.owner)),
                    BoundedSet::new([WorkspaceId(w.workspace)]).unwrap(),
                );
                let lookup = CrossBusinessLookup {
                    authorization: &auth,
                    workspace: WorkspaceId(w.workspace),
                    task_id: w.b.task,
                    declared_subjects: &[],
                };
                let mut index = RankedIndex {
                    order: [w.a_practice, w.decoy, w.unrelated],
                    published_policy: None,
                    advance_checkpoint: None,
                    dense_hits: Mutex::new(Vec::new()),
                    sparse_hits: Mutex::new(Vec::new()),
                };
                assert_eq!(
                    search_indexed(&runtime, &pool, &w, &lookup, &index, Some("invalid"))
                        .unwrap_err(),
                    ErrorCode::InvalidInput,
                    "empty index cannot bypass token validation"
                );
                assert_eq!(
                    search_indexed(&runtime, &pool, &w, &lookup, &index, Some(&token)).unwrap_err(),
                    ErrorCode::ProjectionLag,
                    "an eligible write in the authenticated overlay is absent from the candidate batch"
                );
                assert_unserved_strict_lookup(&runtime, &pool, &lookup, &token);
                register_point(&mut owner, &w, w.unrelated, w.unrelated);
                index.advance_checkpoint = Some((db.dsn(), w.tenant));
                assert_eq!(
                    search_indexed(&runtime, &pool, &w, &lookup, &index, Some(&token)).unwrap_err(),
                    ErrorCode::ProjectionLag,
                    "the later checkpoint cannot certify a batch that missed the eligible write"
                );
                assert_eq!(
                    *index.sparse_hits.lock().unwrap(),
                    [RecallPoint::Uuid(w.unrelated)],
                    "the old batch contains only the other eligible practice"
                );
                register_point(&mut owner, &w, w.a_practice, w.a_practice);
                index.advance_checkpoint = None;
                let results =
                    search_indexed(&runtime, &pool, &w, &lookup, &index, Some(&token)).unwrap();
                assert!(results[0].excerpt.ends_with("\nverified practice A"));

                owner
                    .execute(
                        "UPDATE projection.stream_checkpoints SET projection_highwater=0 WHERE tenant_id=$1",
                        &[&w.tenant],
                    )
                    .unwrap();
                owner
                    .execute(
                        "DELETE FROM ops.outbox WHERE tenant_id=$1 AND stream_seq=1",
                        &[&w.tenant],
                    )
                    .unwrap();
                assert_eq!(
                    search_indexed(&runtime, &pool, &w, &lookup, &index, Some(&token)).unwrap_err(),
                    ErrorCode::ProjectionLag,
                    "a matching ranked result cannot replace the exact token interval proof"
                );
            },
        );
    }

    fn assert_unserved_strict_lookup(
        runtime: &tokio::runtime::Runtime,
        pool: &PostgresExperienceReader<'_>,
        lookup: &CrossBusinessLookup<'_>,
        token: &str,
    ) {
        let family = StreamFamily::new(
            lookup.authorization.tenant_id(),
            "workspace",
            lookup.workspace.0,
            "knowledge",
            "ingest",
        );
        let unserved = CrossBusinessIndexRoute {
            family: &family,
            projection_version: None,
            embedding_version: "embed-v1",
            consistency_token: Some(token),
        };
        let unserved_batch = runtime
            .block_on(pool.qualify_indexed_references(lookup, &unserved))
            .unwrap()
            .unwrap();
        assert_eq!(
            runtime
                .block_on(pool.read_ranked_indexed_references(
                    lookup,
                    &unserved,
                    &unserved_batch,
                    &[]
                ))
                .unwrap_err(),
            ErrorCode::ProjectionLag,
            "a missing serving version cannot hide an unranked eligible write"
        );
    }

    #[test]
    fn adr_0096_indexed_lookup_filters_before_top_k_and_rereads_opt_out() {
        run_db_fixture::<Fixture, _>(
            "adr_0096_indexed_lookup_filters_before_top_k_and_rereads_opt_out",
            |db| {
                // dep: PostgreSQL(owner) — independent committed candidate and policy fixtures.
                let mut owner = Client::connect(&db.dsn(), NoTls).unwrap();
                let w = World::seed(&mut owner);
                let [decoy, allowed, other] = std::array::from_fn(|_| Uuid::now_v7());
                let fixtures = seed_explicit_experience(&mut owner, &w);
                register_point(&mut owner, &w, decoy, fixtures.current);
                register_point(&mut owner, &w, allowed, w.a_practice);
                register_point(&mut owner, &w, other, w.unrelated);
                let separator = if db.dsn().contains('?') { '&' } else { '?' };
                let dsn = format!("{}{separator}options=-c%20role%3Drole_gateway", db.dsn());
                // dep: PostgreSQL(role_gateway) — the same pool used by the production reader.
                let runtime = tokio::runtime::Runtime::new().unwrap();
                let pool = runtime.block_on(RuntimeDbPool::connect(&dsn)).unwrap();
                let pool = PostgresExperienceReader::new(&pool, EXPERIENCE_SOURCE_READER);
                let auth = AuthorizationScope::new(
                    TenantId(w.tenant),
                    PrincipalId(w.credential),
                    Some(UserId(w.owner)),
                    BoundedSet::new([WorkspaceId(w.workspace)]).unwrap(),
                );
                let lookup = CrossBusinessLookup {
                    authorization: &auth,
                    workspace: WorkspaceId(w.workspace),
                    task_id: w.b.task,
                    declared_subjects: &[],
                };
                let mut index = RankedIndex {
                    order: [decoy, allowed, other],
                    published_policy: None,
                    advance_checkpoint: None,
                    dense_hits: Mutex::new(Vec::new()),
                    sparse_hits: Mutex::new(Vec::new()),
                };
                let result = search_indexed(&runtime, &pool, &w, &lookup, &index, None).unwrap();
                assert_eq!(
                    *index.dense_hits.lock().unwrap(),
                    [RecallPoint::Uuid(allowed)],
                    "dense Top-1 ranks only eligible UUIDs"
                );
                assert_eq!(
                    *index.sparse_hits.lock().unwrap(),
                    [RecallPoint::Uuid(allowed)],
                    "sparse Top-1 ranks only eligible UUIDs"
                );
                assert_eq!(result.len(), 1, "eligible point survives both Top-1 legs");
                assert_eq!(
                    result[0].excerpt,
                    "来源上下文 · 渠道：marketplace\nverified practice A"
                );
                assert_eq!(result[0].source_business.as_deref(), Some("Hearing aids"));
                assert_eq!(result[0].verification, "未核验");

                let missing = CrossBusinessLookup {
                    task_id: Uuid::now_v7(),
                    ..lookup
                };
                assert_eq!(
                    search_indexed(&runtime, &pool, &w, &missing, &index, None).unwrap_err(),
                    ErrorCode::Forbidden,
                    "unknown task cannot look like an authorized empty result"
                );
                // dep: PostgreSQL(role_gateway) — install the verified policy before ranking.
                let mut gateway = Client::connect(&dsn, NoTls).unwrap();
                w.set_policy(&mut gateway, w.session, &"a".repeat(64), false)
                    .unwrap();
                index.published_policy = Some((db.dsn(), w.session));
                let revoked = search_indexed(&runtime, &pool, &w, &lookup, &index, None).unwrap();
                assert!(
                    revoked.is_empty(),
                    "committed opt-out before final read removes the selected row"
                );

                index.published_policy = None;
                let after_opt_out =
                    search_indexed(&runtime, &pool, &w, &lookup, &index, None).unwrap();
                assert!(after_opt_out[0].excerpt.ends_with("\nverified practice C"));
            },
        );
    }
}
