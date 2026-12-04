//! `adapters::tests::cross_business_reference` — ADR-0096 candidate and serving snapshots on isolated PostgreSQL.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-testkit, postgres, tokio, uuid]; services=[PostgreSQL(owner) r=[private.memory_applicability, private.memory_records] w=[control.api_keys, control.memberships, control.private_reasoning_domains, control.sessions, control.tenants, control.users, control.workspace_memberships, control.workspaces, coord.task_customer_bindings, coord.tasks, private.continuity_projects, private.cross_business_pair_policy, private.evidence_objects, private.memory_applicability, private.memory_evidence, private.memory_projects, private.memory_subjects, private.project_facets, private.project_subject_relations, private.subject_roles, private.subjects, projection.private_memory_points], PostgreSQL(role_gateway) x=[private.set_cross_business_pair_policy]]; env=[]; modules=[adapters::affect_repo, adapters::attribution_repo, adapters::memory_repo, adapters::postgres, adapters::retrieve, adapters::tests::support::throwaway_db, application::recall_read, domain::identity, domain::ids, humaux-testkit, projection::serving]
//! Called-by: [cargo-test]
//! Invariants: [the policy commit precedes the final snapshot; each schema lives in a disposable database]
//! Spec: ADR-0096; ADR-0141

use humaux_adapters::affect_repo::RECALL_AFFECT_READER;
use humaux_adapters::attribution_repo::RECALL_PROJECT_READER;
use humaux_adapters::memory_repo::CANONICAL_TEXT_READER;
use humaux_adapters::postgres::RuntimeDbPool;
use humaux_adapters::retrieve::RecallStoreFactory;
use humaux_application::recall_read::{
    CrossBusinessCandidates, CrossBusinessLookup, CrossBusinessReferenceReadPort,
    RecallHydrationReadPort, RecallProjectContext,
};
use humaux_domain::{
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{TenantId, UserId, WorkspaceId},
};
use humaux_projection::serving::StreamFamily;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use postgres::{Client, NoTls, error::SqlState};
use uuid::Uuid;

#[path = "support/throwaway_db.rs"]
mod throwaway_db;

struct Fixture;

impl DbIntegrationFixture for Fixture {
    type Handle = throwaway_db::ThrowawayDb;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        throwaway_db::create("xbiz_reference")
    }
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
    let id = Uuid::now_v7();
    db.execute("INSERT INTO private.memory_records
        (tenant_id,memory_id,memory_type,content,visibility_class,authority_class,confidence,status,asserted_at)
        VALUES ($1,$2,'PROCEDURE',jsonb_build_object('key_claim',$3::text),'TENANT_SHARED','PrivateKnowledge',0.9,'active',now())",
        &[&tenant, &id, &text]).unwrap();
    db.execute("INSERT INTO private.memory_evidence (memory_id,evidence_id,role,grounding_mode) VALUES ($1,$2,'PRIMARY','SNAPSHOT')", &[&id, &evidence]).unwrap();
    db.execute(
        "INSERT INTO private.memory_projects
        (tenant_id,memory_id,project_id,relation,source_kind,rule_id_ver,decision_evidence_id)
        VALUES ($1,$2,$3,'ATTRIBUTED_TO','DECLARED','declared@1',$4)",
        &[&tenant, &id, &project, &evidence],
    )
    .unwrap();
    if approved {
        db.execute("INSERT INTO private.memory_applicability
          (tenant_id,memory_id,scope,channel_key,qualifiers,status,assignment_method,decision_evidence_id)
          VALUES ($1,$2,'CHANNEL_GENERIC','dtc','{\"implementation_languages\":[],\"exclusions\":[]}',
                  'APPROVED','OWNER_CONSOLE',$3)", &[&tenant, &id, &evidence]).unwrap();
    }
    id
}

const SET_POLICY: &str = "SELECT private.set_cross_business_pair_policy($1,$2,$3,$4,900,$5,$6,$7)";

struct World {
    tenant: Uuid,
    workspace: Uuid,
    owner: Uuid,
    credential: Uuid,
    session: Uuid,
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
        Self {
            tenant,
            workspace,
            owner,
            credential,
            session,
            a,
            b,
            a_practice,
            b_practice,
            unrelated,
            overlap,
            decoy,
        }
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
        let separator = if db.dsn().contains('?') { '&' } else { '?' };
        let dsn = format!("{}{separator}options=-c%20role%3Drole_gateway", db.dsn());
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
        let auth = AuthorizationScope::new(
            TenantId(w.tenant),
            PrincipalId(w.credential),
            Some(UserId(w.owner)),
            BoundedSet::new([WorkspaceId(w.workspace)]).unwrap(),
        );
        let forward = CrossBusinessLookup {
            authorization: &auth,
            workspace: WorkspaceId(w.workspace),
            task_id: w.b.task,
            declared_subjects: &[],
        };
        let candidates = assert_candidate_and_reference(&rt, &pool, &w, &forward);
        assert_startup_excludes_cross_business(&rt, &pool, &mut owner, &w, &auth);
        assert_customer_boundaries(&rt, &pool, &mut owner, &w, &auth);
        assert_direction_and_stale_snapshot(&rt, &pool, &w, &forward, &mut gateway, &candidates);
        assert_unverifiable_and_revoked(&rt, &pool, &w, &forward, &mut gateway, &mut owner);
    });
}

fn assert_customer_boundaries(
    rt: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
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
    let lookup = CrossBusinessLookup {
        authorization: auth,
        workspace: WorkspaceId(w.workspace),
        task_id: task,
        declared_subjects: &[],
    };
    let ids = [contaminated, w.a_practice];
    let candidates = rt
        .block_on(pool.qualify_before_ranking(&lookup, &ids, &[]))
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
        VALUES ($1,$2,$3,$4,ARRAY[$4],ARRAY[$4],$5,'OWNER_CONSOLE',1)",
        &[&w.tenant,&task,&w.b.project,&customer,&evidence]).unwrap();
    assert!(
        rt.block_on(pool.read_ranked_references(&lookup, &candidates, &ids, &[]))
            .unwrap()
            .is_empty(),
        "binding changed before final snapshot"
    );
    let bound = rt
        .block_on(pool.qualify_before_ranking(&lookup, &ids, &[]))
        .unwrap()
        .unwrap();
    assert!(
        bound.eligible_ids.is_empty(),
        "bound unrelated tree cannot expose the verified source-business name"
    );
}

fn assert_candidate_and_reference(
    rt: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    w: &World,
    forward: &CrossBusinessLookup<'_>,
) -> CrossBusinessCandidates {
    let legacy = [w.overlap];
    let ids = [w.decoy, w.a_practice, w.overlap];
    let candidates = rt
        .block_on(pool.qualify_before_ranking(forward, &ids, &legacy))
        .unwrap()
        .unwrap();
    assert!(
        !candidates.eligible_ids.contains(&w.decoy),
        "PG gate precedes both ranking caps"
    );
    let capped: Vec<_> = ids
        .into_iter()
        .filter(|id| candidates.eligible_ids.contains(id))
        .take(1)
        .collect();
    assert_eq!(
        capped,
        [w.a_practice],
        "higher-ranked unproved decoy cannot consume cap"
    );
    let allowed = rt
        .block_on(pool.read_ranked_references(
            forward,
            &candidates,
            &[w.a_practice, w.overlap],
            &legacy,
        ))
        .unwrap();
    assert_eq!(
        allowed.len(),
        2,
        "same-channel practice and the existing-contract overlap are both readable"
    );
    assert_eq!(allowed[0].excerpt, "verified practice A");
    assert_eq!(allowed[0].source_business, "Hearing aids");
    assert_eq!(allowed[0].verification, "未核验");
    assert_eq!(allowed[1].excerpt, "old lookup practice");

    candidates
}

fn assert_direction_and_stale_snapshot(
    rt: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    w: &World,
    forward: &CrossBusinessLookup<'_>,
    gateway: &mut Client,
    candidates: &CrossBusinessCandidates,
) {
    let reverse = CrossBusinessLookup {
        task_id: w.a.task,
        ..*forward
    };
    let legacy = [w.overlap];
    let ids = [w.decoy, w.a_practice, w.overlap];
    w.set_policy(gateway, w.session, &"a".repeat(64), true)
        .unwrap();
    let final_row3 = rt
        .block_on(pool.read_ranked_references(forward, candidates, &[w.a_practice], &legacy))
        .unwrap();
    assert!(
        final_row3.is_empty(),
        "final snapshot rejects previously eligible row after committed opt-out"
    );
    let final_legacy = rt
        .block_on(pool.read_ranked_references(forward, candidates, &legacy, &legacy))
        .unwrap();
    assert!(
        final_legacy.is_empty(),
        "final snapshot rejects the earlier-contract overlap"
    );
    let blocked = rt
        .block_on(pool.qualify_before_ranking(forward, &ids, &legacy))
        .unwrap()
        .unwrap();
    assert!(
        !blocked.eligible_ids.contains(&w.overlap),
        "earlier-contract overlap is filtered before either ranking cap"
    );
    assert!(
        blocked.eligible_ids.is_empty(),
        "forward opt-out filters both lanes"
    );
    let reversed = rt
        .block_on(pool.qualify_before_ranking(&reverse, &[w.b_practice], &[]))
        .unwrap()
        .unwrap();
    let reversed = rt
        .block_on(pool.read_ranked_references(&reverse, &reversed, &[w.b_practice], &[]))
        .unwrap();
    assert_eq!(
        reversed[0].source_business, "Fragrance",
        "reverse pair keeps its default"
    );
    let unrelated = rt
        .block_on(pool.qualify_before_ranking(forward, &[w.unrelated], &[]))
        .unwrap()
        .unwrap();
    assert!(
        unrelated.eligible_ids.contains(&w.unrelated),
        "unrelated pair keeps its default"
    );
}

fn assert_unverifiable_and_revoked(
    rt: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    w: &World,
    forward: &CrossBusinessLookup<'_>,
    gateway: &mut Client,
    owner: &mut Client,
) {
    let legacy = [w.overlap];
    let ids = [w.decoy, w.a_practice, w.overlap];
    w.set_policy(gateway, w.session, &"a".repeat(64), false)
        .unwrap();
    let open = rt
        .block_on(pool.qualify_before_ranking(forward, &ids, &legacy))
        .unwrap()
        .unwrap();
    assert!(
        open.eligible_ids.contains(&w.a_practice),
        "verified allow restores eligibility"
    );
    owner.execute("UPDATE private.cross_business_pair_policy SET owner_session_id = $2 WHERE tenant_id = $1",
            &[&w.tenant, &Uuid::now_v7()]).unwrap();
    let unverifiable = rt
        .block_on(pool.qualify_before_ranking(forward, &ids, &legacy))
        .unwrap()
        .unwrap();
    assert!(
        unverifiable.eligible_ids.is_empty(),
        "unverifiable allow cannot take the missing-pair default"
    );
    assert!(
        rt.block_on(pool.read_ranked_references(forward, &open, &ids, &legacy))
            .unwrap()
            .is_empty(),
        "policy provenance lost before final snapshot is fail-closed"
    );

    w.set_policy(gateway, w.session, &"a".repeat(64), false)
        .unwrap();
    owner.execute("UPDATE control.workspace_memberships SET state='SUSPENDED' WHERE tenant_id=$1 AND user_id=$2",
            &[&w.tenant,&w.owner]).unwrap();
    assert!(
        rt.block_on(pool.read_ranked_references(forward, &open, &ids, &legacy))
            .unwrap()
            .is_empty(),
        "fresh snapshot rechecks live workspace authorization"
    );
}

fn assert_startup_excludes_cross_business(
    rt: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    owner: &mut Client,
    w: &World,
    auth: &AuthorizationScope,
) {
    let project = RecallProjectContext {
        project_id: None,
        task_id: Some(w.b.task),
    };
    for id in [w.a_practice, w.b_practice] {
        owner.execute("INSERT INTO projection.private_memory_points
            (point_id,tenant_id,scope_kind,scope_id,domain,projection_kind,projection_version,embedding_version,memory_id,source_updated_at,body_sha256)
            SELECT $1,$2,'workspace',$3,'knowledge','ingest','v1','embed-v1',memory_id,
                   updated_at,sha256(convert_to(content::text,'UTF8'))
            FROM private.memory_records WHERE tenant_id=$2 AND memory_id=$1",
            &[&id,&w.tenant,&w.workspace]).unwrap();
    }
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
    let (target, _) = rt
        .block_on(hydration.startup_reference_target(auth, project, &[]))
        .unwrap()
        .unwrap();
    let automatic = rt
        .block_on(hydration.startup_candidate_points(auth, &family, "v1", "embed-v1", target, &[]))
        .unwrap();
    assert_eq!(
        automatic,
        [w.b_practice],
        "automatic candidate gate keeps same business and excludes cross-business even before opt-out"
    );
}
