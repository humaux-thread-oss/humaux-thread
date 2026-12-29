//! `adapters::tests::artifact_intake` — Document intake privacy, deadline, probe and upgrade contracts.
//! Depends-on: crates=[hex, humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, sha2, tokio, uuid];
//!   services=[PostgreSQL(owner) r=[control.reasoning_capability_probes, ops.jobs, private.document_nodes, private.evidence_objects, private.upload_sessions]
//!   w=[control.api_keys, control.memberships,
//!   control.tenants, control.users, control.workspace_memberships, control.workspaces, private.upload_sessions],
//!   PostgreSQL(role_gateway)];
//!   env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::document_repo, adapters::postgres, adapters::tests::support::throwaway_db, application::document_upload, domain::error, domain::identity, domain::ids, domain::lifecycle_types, domain::source, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [session contracts use disposable PostgreSQL fixtures and rolled-back rows]
//! Spec: C-6, G-M17-7; ADR-0115, ADR-0116; M17-4b, M17-6, #312

use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

use humaux_adapters::{document_upload_port, postgres::RuntimeDbPool};
use humaux_application::document_upload::{CHUNK_BYTES, CreateDocumentUpload, DocumentUploadMedia};
use humaux_domain::{
    ReasoningProbeLevel, ReasoningProbeModality, ReasoningProbeResult, UploadSessionMediaKind,
    UploadSessionState, UploadSessionVisibilityClass,
    error::ErrorCode,
    identity::{AuthorizationScope, BoundedSet, PrincipalId},
    ids::{TenantId, UserId, WorkspaceId},
};
use humaux_testkit::{ExternalDep, skip_or_fail};
use postgres::{Client, NoTls};
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn deployed_closed_set(client: &mut Client, table: &str, column: &str, expected: &[&str]) {
    let defs: Vec<String> = client
        .query(
            "SELECT pg_get_constraintdef(c.oid)
             FROM pg_constraint c
             JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
             WHERE c.conrelid = $1::text::regclass AND c.contype = 'c' AND a.attname = $2",
            &[&table, &column],
        )
        .unwrap_or_else(|error| panic!("CHECK {table}.{column}: {error}"))
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    let expected: BTreeSet<_> = expected.iter().copied().collect();
    let matched = defs.iter().any(|def| {
        let literals: BTreeSet<_> = def.split('\'').skip(1).step_by(2).collect();
        literals == expected
    });
    assert!(
        matched,
        "{table}.{column} deployed CHECK literals must equal {expected:?}; saw {defs:?}"
    );
}

#[test]
fn upload_sessions_closed_sets_match_pg_catalog() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "upload_sessions_closed_sets_match_pg_catalog",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — read the deployed upload_sessions CHECK catalog.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    deployed_closed_set(
        &mut client,
        "private.upload_sessions",
        "state",
        &UploadSessionState::ALL.map(UploadSessionState::as_str),
    );
    deployed_closed_set(
        &mut client,
        "private.upload_sessions",
        "media_kind",
        &UploadSessionMediaKind::ALL.map(UploadSessionMediaKind::as_str),
    );
    deployed_closed_set(
        &mut client,
        "private.upload_sessions",
        "visibility_class",
        &UploadSessionVisibilityClass::ALL.map(UploadSessionVisibilityClass::as_str),
    );
}

#[test]
fn reasoning_capability_probe_closed_sets_match_pg_catalog() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "reasoning_capability_probe_closed_sets_match_pg_catalog",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — read the deployed reasoning_capability_probes CHECK catalog.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    deployed_closed_set(
        &mut client,
        "control.reasoning_capability_probes",
        "modality",
        &ReasoningProbeModality::ALL.map(ReasoningProbeModality::as_str),
    );
    deployed_closed_set(
        &mut client,
        "control.reasoning_capability_probes",
        "level",
        &ReasoningProbeLevel::ALL.map(ReasoningProbeLevel::as_str),
    );
    deployed_closed_set(
        &mut client,
        "control.reasoning_capability_probes",
        "result",
        &ReasoningProbeResult::ALL.map(ReasoningProbeResult::as_str),
    );
}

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
    use humaux_domain::{error::ErrorCode, identity::VisibilityClass, source::UploadMediaKind};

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
    let scope = seed_document_scope(&mut client);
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

fn seed_document_scope(client: &mut Client) -> AuthorizationScope {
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

    AuthorizationScope::new(
        TenantId(tenant),
        PrincipalId(principal),
        Some(UserId(user)),
        BoundedSet::new([WorkspaceId(workspace)]).unwrap(),
    )
}

struct UploadVolume(PathBuf);

impl UploadVolume {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("humaux-port-upload-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).expect("isolated upload volume");
        Self(path)
    }
}

impl Drop for UploadVolume {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).expect("remove disposable upload volume");
    }
}

#[test]
fn document_upload_port_resumes_and_commits_the_actual_bytes() {
    let Ok(dsn) = std::env::var("HUMAUX_GATEWAY_PG_DSN") else {
        skip_or_fail(
            "document_upload_port_resumes_and_commits_the_actual_bytes",
            "gateway DB DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    let db = throwaway_db::create("m17_upload_port").expect("disposable database");
    // dep: PostgreSQL(owner) — isolate the document and read the written receipt.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let scope = seed_document_scope(&mut client);
    let other_tenant = seed_document_scope(&mut client);
    let volume = UploadVolume::new();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut data = vec![b'a'; CHUNK_BYTES - 1];
    data.extend_from_slice("📎".as_bytes());
    let hash: [u8; 32] = Sha256::digest(&data).into();

    let receipt = runtime.block_on(async {
        // dep: PostgreSQL(role_gateway) — use exactly the production port with a synthetic user.
        let pool = Arc::new(
            RuntimeDbPool::connect(&throwaway_db::with_db(&dsn, &db.name))
                .await
                .unwrap(),
        );
        let upload = document_upload_port(Arc::clone(&pool), volume.0.clone()).unwrap();
        let request = CreateDocumentUpload {
            size_bytes: data.len(),
            media: DocumentUploadMedia::Text,
            workspace_shared: false,
            review_window: true,
        };
        let opened = upload.create(&scope, request).await.unwrap();
        let pending = upload
            .read_session(&scope, opened.session_id)
            .await
            .unwrap();
        assert_eq!(pending.state, "PENDING", "new upload session state");
        assert_eq!(pending.deadline_at, opened.deadline_at);
        assert_eq!(
            upload
                .read_session(&other_tenant, opened.session_id)
                .await
                .err(),
            Some(ErrorCode::NotFound),
        );
        assert_eq!(
            upload.commit(&scope, opened.session_id, hash).await.err(),
            Some(ErrorCode::Conflict),
        );
        upload
            .put_chunk(&scope, opened.session_id, 1, &data[CHUNK_BYTES..])
            .await
            .unwrap();
        upload
            .put_chunk(&scope, opened.session_id, 1, &data[CHUNK_BYTES..])
            .await
            .unwrap();
        assert_eq!(
            upload.put_chunk(&scope, opened.session_id, 1, b"bad").await,
            Err(ErrorCode::Conflict),
        );

        drop(upload);
        let upload = document_upload_port(pool, volume.0.clone()).unwrap();
        upload
            .put_chunk(&scope, opened.session_id, 0, &data[..CHUNK_BYTES])
            .await
            .unwrap();
        let receipt = upload
            .commit(&scope, opened.session_id, hash)
            .await
            .unwrap();
        assert_eq!(receipt.session_id, opened.session_id);
        assert_eq!(receipt.deadline_at, opened.deadline_at);
        let accepted = upload
            .read_session(&scope, receipt.session_id)
            .await
            .unwrap();
        assert_eq!(accepted.state, "ACCEPTED", "committed upload session state");
        assert_eq!(accepted.deadline_at, pending.deadline_at);
        let replay = upload
            .commit(&scope, receipt.session_id, [0; 32])
            .await
            .unwrap();
        assert_eq!(replay.deadline_at, receipt.deadline_at);
        assert_eq!(
            upload
                .put_chunk(&scope, receipt.session_id, 0, &data[..CHUNK_BYTES])
                .await,
            Err(ErrorCode::Conflict),
        );
        assert_bad_upload_stays_rejected(upload.as_ref(), &scope)
            .await
            .map(|rejected| (receipt, rejected))
            .unwrap()
    });
    assert_upload_rows(&mut client, &scope, receipt.0.session_id, receipt.1, &hash);
}

#[test]
fn private_png_sessions_preserve_admission_state_and_deadline() {
    let Ok(dsn) = std::env::var("HUMAUX_GATEWAY_PG_DSN") else {
        skip_or_fail(
            "private_png_sessions_preserve_admission_state_and_deadline",
            "gateway DB DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    let db = throwaway_db::create("m17_png").expect("disposable database");
    // dep: PostgreSQL(owner) — inspect quarantine independently of the gateway role.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let scope = seed_document_scope(&mut client);
    let volume = UploadVolume::new();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    // dep: PostgreSQL(role_gateway) — reopen the same volume through the production port.
    let pool = Arc::new(
        runtime
            .block_on(RuntimeDbPool::connect(&throwaway_db::with_db(
                &dsn, &db.name,
            )))
            .unwrap(),
    );
    let tiny_png = hex::decode("89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c020000000b4944415478da6364f80f00010501012718e3660000000049454e44ae426082").unwrap();
    let mut oversize = tiny_png.clone();
    oversize[16..20].copy_from_slice(&50_000_u32.to_be_bytes());
    oversize[20..24].copy_from_slice(&50_000_u32.to_be_bytes());
    for (bytes, expected) in [(tiny_png, "ACCEPTED"), (oversize, "REJECTED")] {
        let upload = document_upload_port(Arc::clone(&pool), volume.0.clone()).unwrap();
        let opened = runtime
            .block_on(upload.create(
                &scope,
                CreateDocumentUpload {
                    size_bytes: bytes.len(),
                    media: DocumentUploadMedia::Png,
                    workspace_shared: false,
                    review_window: false,
                },
            ))
            .unwrap();
        let id = opened.session_id;
        runtime
            .block_on(upload.put_chunk(&scope, id, 0, &bytes))
            .unwrap();
        drop(upload);
        let upload = document_upload_port(Arc::clone(&pool), volume.0.clone()).unwrap();
        let pending = runtime.block_on(upload.read_session(&scope, id)).unwrap();
        assert_eq!(pending.state, "PENDING");
        assert_eq!(pending.deadline_at, opened.deadline_at);
        assert_png_quarantine(&mut client, &scope, id, "PENDING", None);

        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let result = runtime.block_on(upload.commit(&scope, id, hash));
        let digest = if expected == "ACCEPTED" {
            let receipt = result.unwrap();
            assert_eq!(receipt.session_id, id);
            assert_eq!(receipt.deadline_at, opened.deadline_at);
            Some(hash.to_vec())
        } else {
            assert_eq!(result.err(), Some(ErrorCode::InvalidInput));
            None
        };
        let status = runtime.block_on(upload.read_session(&scope, id)).unwrap();
        assert_eq!(status.state, expected, "private PNG upload session state");
        assert_eq!(status.deadline_at, opened.deadline_at);
        assert_png_quarantine(&mut client, &scope, id, expected, digest);
    }
}

fn assert_png_quarantine(
    client: &mut Client,
    scope: &AuthorizationScope,
    id: Uuid,
    state: &str,
    digest: Option<Vec<u8>>,
) {
    // dep: PostgreSQL(owner) — admission alone must not create downstream records.
    let row = client.query_one(
        "SELECT state, content_sha256, visibility_class, deadline_at = received_at + interval '24 hours',
             NOT EXISTS (SELECT 1 FROM ops.jobs WHERE tenant_id=$1),
             NOT EXISTS (SELECT 1 FROM private.evidence_objects WHERE tenant_id=$1),
             NOT EXISTS (SELECT 1 FROM private.document_nodes WHERE tenant_id=$1),
             media_kind
         FROM private.upload_sessions WHERE tenant_id=$1 AND owner_user_id=$2 AND session_id=$3",
        &[&scope.tenant_id().0, &scope.user_id().unwrap().0, &id],
    ).unwrap();
    assert_eq!(row.get::<_, String>(0), state);
    assert_eq!(row.get::<_, Option<Vec<u8>>>(1), digest);
    assert_eq!(row.get::<_, String>(2), "USER_PRIVATE");
    for column in 3..=6 {
        assert!(row.get::<_, bool>(column), "{state} column {column}");
    }
    if state == "ACCEPTED" {
        assert_eq!(row.get::<_, String>(7), "IMAGE");
    }
}

fn seed_two_workspace_user(
    client: &mut Client,
    tenant: TenantId,
    selected: WorkspaceId,
) -> (AuthorizationScope, WorkspaceId) {
    let [user, principal, other] = std::array::from_fn(|_| Uuid::new_v4());
    let mut transaction = client.transaction().unwrap();
    for (sql, bindings) in [
        ("INSERT INTO control.users (user_id,state) VALUES ($1,'ACTIVE')", &[&user][..]),
        ("INSERT INTO control.memberships (tenant_id,user_id,role,state) VALUES ($1,$2,'MEMBER','ACTIVE')", &[&tenant.0,&user]),
        ("INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'other')", &[&tenant.0,&other]),
        ("INSERT INTO control.workspace_memberships (tenant_id,workspace_id,user_id,role)
          VALUES ($1,$2,$3,'MEMBER'),($1,$4,$3,'MEMBER')", &[&tenant.0,&selected.0,&user,&other]),
        ("INSERT INTO control.api_keys (api_key_id,tenant_id,prefix,key_hash,status,authorization_version,user_id,tenant_security_epoch,user_security_epoch)
          VALUES ($1,$2,md5($1::uuid::text),sha256('scope'::bytea),'ACTIVE',1,$3,0,0)", &[&principal,&tenant.0,&user]),
    ] {
        let bindings = bindings.iter().map(|value| *value as &(dyn postgres::types::ToSql + Sync)).collect::<Vec<_>>();
        transaction.execute(sql, &bindings).unwrap();
    }
    transaction.commit().unwrap();
    let scope = AuthorizationScope::new(
        tenant,
        PrincipalId(principal),
        Some(UserId(user)),
        BoundedSet::new([WorkspaceId(other), selected]).unwrap(),
    );
    (scope, WorkspaceId(other))
}

#[test]
fn shared_text_sessions_preserve_scope_and_retained_deadline() {
    let Ok(dsn) = std::env::var("HUMAUX_GATEWAY_PG_DSN") else {
        skip_or_fail(
            "shared_text_sessions_preserve_scope_and_retained_deadline",
            "gateway DB DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    let db = throwaway_db::create("m17_scope").expect("disposable database");
    // dep: PostgreSQL(owner) — seed a second user with an unbound PAT and two active memberships.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let peer = seed_document_scope(&mut client);
    let tenant = peer.tenant_id();
    let selected = *peer.allowed_workspace_ids().iter().next().unwrap();
    let (scope, other) = seed_two_workspace_user(&mut client, tenant, selected);
    let user = scope.user_id().unwrap().0;
    let owner = scope.narrow(selected).unwrap();
    let elsewhere = scope.narrow(other).unwrap();
    let no_user = AuthorizationScope::new(
        tenant,
        scope.principal(),
        None,
        BoundedSet::new([selected]).unwrap(),
    );

    // dep: PostgreSQL(owner) — retain a PENDING row beyond its original 24-hour window.
    let retained = client
        .query_one(
            "INSERT INTO private.upload_sessions
             (tenant_id,owner_user_id,received_at,deadline_at,nonce,visibility_class)
             VALUES ($1,$2,'2000-01-01 00:00:00+00','2000-01-02 00:00:00+00',uuidv7(),'USER_PRIVATE')
             RETURNING session_id, extract(epoch FROM deadline_at)::bigint, xmin::text",
            &[&tenant.0, &user],
        )
        .unwrap();
    let id: Uuid = retained.get(0);
    let volume = UploadVolume::new();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        // dep: PostgreSQL(role_gateway) — exercise the real upload port for each authorized scope.
        let pool = RuntimeDbPool::connect(&throwaway_db::with_db(&dsn, &db.name))
            .await
            .unwrap();
        let upload = document_upload_port(Arc::new(pool), volume.0.clone()).unwrap();
        let data = b"shared text";
        let request = || CreateDocumentUpload {
            size_bytes: data.len(),
            media: DocumentUploadMedia::Text,
            workspace_shared: true,
            review_window: false,
        };
        let opened = upload.create(&owner, request()).await.unwrap();
        let session = opened.session_id;
        upload.put_chunk(&owner, session, 0, data).await.unwrap();
        let pending = upload.read_session(&owner, session).await.unwrap();
        assert_eq!(pending.state, "PENDING", "uncommitted shared text session");
        assert_eq!(pending.deadline_at, opened.deadline_at);
        upload
            .commit(&owner, session, Sha256::digest(data).into())
            .await
            .unwrap();
        let status = upload.read_session(&owner, session).await.unwrap();
        assert_eq!(status.state, "ACCEPTED", "shared text upload session state");
        assert_eq!(status.deadline_at, opened.deadline_at);
        for reader in [&elsewhere, &peer] {
            let own = upload.create(reader, request()).await.unwrap();
            let pending = upload.read_session(reader, own.session_id).await.unwrap();
            assert_eq!(pending.state, "PENDING");
            assert_eq!(pending.deadline_at, own.deadline_at);
            assert_eq!(
                upload.read_session(reader, session).await.err(),
                Some(ErrorCode::NotFound)
            );
        }
        for reader in [&scope, &no_user] {
            assert_eq!(
                upload.read_session(reader, session).await.err(),
                Some(ErrorCode::Forbidden)
            );
        }
        for _ in 0..2 {
            let status = upload.read_session(&owner, id).await.unwrap();
            assert_eq!(status.state, "PENDING");
            assert_eq!(
                status.deadline_at.unix_timestamp_nanos(),
                i128::from(retained.get::<_, i64>(1)) * 1_000_000_000
            );
        }
    });
    // dep: PostgreSQL(owner) — even an update that preserved the values would change xmin.
    let row = client
        .query_one(
            "SELECT state, deadline_at = '2000-01-02 00:00:00+00', xmin::text
             FROM private.upload_sessions WHERE tenant_id=$1 AND session_id=$2",
            &[&tenant.0, &id],
        )
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "PENDING");
    assert!(row.get::<_, bool>(1));
    assert_eq!(row.get::<_, String>(2), retained.get::<_, String>(2));
}

async fn assert_bad_upload_stays_rejected(
    upload: &dyn humaux_application::document_upload::DocumentUploadPort,
    scope: &AuthorizationScope,
) -> Result<Uuid, ErrorCode> {
    let data = b"synthetic digest mismatch";
    let opened = upload
        .create(
            scope,
            CreateDocumentUpload {
                size_bytes: data.len(),
                media: DocumentUploadMedia::Text,
                workspace_shared: false,
                review_window: false,
            },
        )
        .await?;
    upload.put_chunk(scope, opened.session_id, 0, data).await?;
    assert_eq!(
        upload.commit(scope, opened.session_id, [0; 32]).await.err(),
        Some(ErrorCode::InvalidInput),
    );
    let rejected = upload.read_session(scope, opened.session_id).await?;
    assert_eq!(rejected.state, "REJECTED");
    assert_eq!(rejected.deadline_at, opened.deadline_at);
    assert_eq!(
        upload.put_chunk(scope, opened.session_id, 0, data).await,
        Err(ErrorCode::NotFound),
    );
    Ok(opened.session_id)
}

fn assert_upload_rows(
    client: &mut Client,
    scope: &AuthorizationScope,
    accepted: Uuid,
    rejected: Uuid,
    expected: &[u8; 32],
) {
    // dep: PostgreSQL(owner) — read quarantine state and digest from the actual SQL rows.
    let tenant = scope.tenant_id().0;
    let row = client.query_one(
        "SELECT state, media_kind, content_sha256, deadline_at = received_at + interval '72 hours'
         FROM private.upload_sessions WHERE tenant_id=$1 AND session_id=$2",
        &[&tenant,&accepted],
    ).unwrap();
    assert_eq!(row.get::<_, String>(0), "ACCEPTED");
    assert_eq!(row.get::<_, String>(1), "TEXT");
    assert_eq!(row.get::<_, Vec<u8>>(2), expected.as_slice());
    assert!(row.get::<_, bool>(3));
    let row = client
        .query_one(
            "SELECT state, content_sha256 IS NULL, deadline_at = received_at + interval '24 hours'
         FROM private.upload_sessions WHERE tenant_id=$1 AND session_id=$2",
            &[&tenant, &rejected],
        )
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "REJECTED");
    assert!(row.get::<_, bool>(1));
    assert!(row.get::<_, bool>(2));
}

#[test]
fn c6_document_session_deadline_cannot_move() {
    if std::env::var_os("HUMAUX_TEST_PG_DSN").is_none() {
        skip_or_fail(
            "c6_document_session_deadline_cannot_move",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    }
    let db = throwaway_db::create("m17_intake")
        .unwrap_or_else(|error| panic!("new database fixture: {error:?}"));
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("upload_deadline.sql"))
        .unwrap_or_else(|error| panic!("{error:?}"));
    transaction.rollback().unwrap();
}

#[test]
fn document_intake_probe_and_poison_contracts() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "document_intake_probe_and_poison_contracts",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    let mut transaction = client.transaction().unwrap();
    transaction
        .batch_execute(include_str!("document_intake_probe_poison.sql"))
        .unwrap_or_else(|error| panic!("{error:?}"));
    transaction.rollback().unwrap();
}

#[test]
fn document_intake_upgrade_preserves_legacy_parts_and_defaults_to_no_raw_consent() {
    if std::env::var_os("HUMAUX_TEST_PG_DSN").is_none() {
        skip_or_fail(
            "document_intake_upgrade_preserves_legacy_parts_and_defaults_to_no_raw_consent",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    }
    let db = throwaway_db::create_before("m17_upgrade", Some("0349_document_intake"))
        .unwrap_or_else(|error| panic!("upgrade fixture: {error:?}"));
    // dep: PostgreSQL(owner) — run the migration or fixture assertions on the isolated test database.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    for sql in [
        include_str!("document_intake_upgrade_before.sql"),
        include_str!("../../../migrations/0349_document_intake.sql"),
        include_str!("document_intake_upgrade_after.sql"),
    ] {
        client
            .batch_execute(sql)
            .unwrap_or_else(|error| panic!("{error:?}"));
    }
}
