//! `adapters::tests::artifact_intake` — Forced privacy for classified upload media.
//! Depends-on: crates=[humaux-adapters, humaux-domain, humaux-testkit, postgres, tokio, uuid];
//!   services=[PostgreSQL(owner) r=[private.upload_sessions] w=[control.api_keys, control.memberships,
//!   control.tenants, control.users, control.workspace_memberships, control.workspaces],
//!   PostgreSQL(role_gateway)];
//!   env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::postgres, adapters::tests::support::throwaway_db, domain::error, domain::identity, domain::ids, domain::source, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [gateway session access and privacy are checked using rolled-back data]
//! Spec: G-M17-7; ADR-0115 D-A

use humaux_testkit::{ExternalDep, skip_or_fail};
use postgres::{Client, NoTls};

#[test]
fn g_m17_7_workspace_shared_screenshot_is_rejected() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "g_m17_7_workspace_shared_screenshot_is_rejected",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — fixture setup and assertions on a disposable database.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("artifact_intake.sql"))
        .unwrap_or_else(|error| panic!("{error:?}"));
    transaction.rollback().unwrap();
}

#[path = "support/throwaway_db.rs"]
mod throwaway_db;

#[test]
fn document_repo_creates_and_classifies_scoped_quarantine() {
    use humaux_adapters::postgres::RuntimeDbPool;
    use humaux_domain::{
        error::ErrorCode,
        identity::{AuthorizationScope, BoundedSet, PrincipalId, VisibilityClass},
        ids::{TenantId, UserId, WorkspaceId},
        source::UploadMediaKind,
    };
    use uuid::Uuid;

    let Ok(dsn) = std::env::var("HUMAUX_GATEWAY_PG_DSN") else {
        skip_or_fail(
            "document_repo_creates_and_classifies_scoped_quarantine",
            "gateway DB DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    let db = throwaway_db::create("m17_repo").unwrap_or_else(|error| panic!("{error:?}"));
    // dep: PostgreSQL(owner) — fixture setup and assertions on a disposable database.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let [tenant, user, workspace, principal] = std::array::from_fn(|_| Uuid::new_v4());
    // dep: PostgreSQL(owner) — seed an active user PAT and its actual workspace.
    let mut transaction = client.transaction().unwrap();
    for (sql, bindings) in [
        ("INSERT INTO control.tenants (tenant_id, name, state) VALUES ($1,'fixture','ACTIVE')", &[&tenant][..]),
        ("INSERT INTO control.users (user_id, state) VALUES ($1,'ACTIVE')", &[&user]),
        ("INSERT INTO control.memberships (tenant_id,user_id,role,state) VALUES ($1,$2,'OWNER','ACTIVE')", &[&tenant,&user]),
        ("INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'fixture')", &[&tenant,&workspace]),
        ("INSERT INTO control.workspace_memberships (tenant_id,workspace_id,user_id,role) VALUES ($1,$2,$3,'OWNER')", &[&tenant,&workspace,&user]),
        ("INSERT INTO control.api_keys (api_key_id,tenant_id,prefix,key_hash,status,authorization_version,user_id,workspace_id,tenant_security_epoch,user_security_epoch)
          VALUES ($1,$2,md5($1::uuid::text),sha256('fixture'::bytea),'ACTIVE',1,$3,$4,0,0)", &[&principal,&tenant,&user,&workspace]),
    ] {
        let bindings = bindings.iter().map(|value| *value as &(dyn postgres::types::ToSql + Sync)).collect::<Vec<_>>();
        transaction.execute(sql, &bindings).unwrap();
    }
    transaction.commit().unwrap();

    let scope = AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(principal),
        Some(UserId(user)),
        BoundedSet::new([WorkspaceId(workspace)]).unwrap(),
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let session = runtime.block_on(async {
        // dep: PostgreSQL(role_gateway) — exercise the production adapter with a synthetic credential.
        let gateway = RuntimeDbPool::connect(&throwaway_db::with_db(&dsn, &db.name))
            .await
            .unwrap();
        let session = gateway
            .create_document_upload_session(&scope, VisibilityClass::WorkspaceShared, true)
            .await
            .unwrap();
        assert_eq!(
            gateway
                .classify_document_upload(&scope, session, UploadMediaKind::Image)
                .await,
            Err(ErrorCode::InvalidInput)
        );
        gateway
            .classify_document_upload(&scope, session, UploadMediaKind::Pdf)
            .await
            .unwrap();
        session
    });
    // dep: PostgreSQL(owner) — read back the stored deadline and quarantine state.
    let row = client.query_one(
        "SELECT state = 'PENDING' AND media_kind = 'PDF' AND deadline_at = received_at + interval '72 hours'
           FROM private.upload_sessions WHERE session_id = $1", &[&session],
    ).unwrap();
    assert!(row.get::<_, bool>(0));
}
