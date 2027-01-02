//! `adapters::tests::artifact_intake` — Document intake privacy, deadline, probe, upgrade and authorized search contracts.
//! Depends-on: crates=[hex, humaux-adapters, humaux-application, humaux-domain, humaux-testkit, postgres, sha2, tokio, uuid];
//!   services=[PostgreSQL(owner) r=[control.reasoning_capability_probes, ops.jobs, private.document_nodes, private.evidence_objects, private.upload_sessions]
//!   w=[control.api_keys, control.memberships, control.private_reasoning_domains,
//!   control.tenants, control.users, control.workspace_memberships, control.workspaces, private.artifacts,
//!   private.document_extractions, private.document_nodes, private.document_receipts, private.document_versions,
//!   private.evidence_objects, private.observations, private.processing_runs, private.subjects, private.upload_sessions],
//!   PostgreSQL(role_gateway)];
//!   env=[HUMAUX_GATEWAY_PG_DSN, HUMAUX_TEST_PG_DSN];
//!   modules=[adapters::document_repo, adapters::postgres, adapters::tests::support::throwaway_db, application::document_read, application::document_upload, domain::error, domain::identity, domain::ids, domain::lifecycle_types, domain::source, humaux-testkit]
//! Called-by: [cargo-test]
//! Invariants: [session contracts use disposable PostgreSQL fixtures; search returns only authorized published hits]
//! Spec: C-6, G-M17-7; ADR-0115, ADR-0116, ADR-0120; M17-4b, M17-6, M17-SEARCH-1, #312

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use humaux_adapters::{document_upload_port, postgres::RuntimeDbPool};
use humaux_application::{
    document_read::{DocumentSearchHit, DocumentSearchPort, admit_document_search},
    document_upload::{CHUNK_BYTES, CreateDocumentUpload, DocumentUploadMedia},
};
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
fn upload_session_conditional_checks_match_pg_catalog() {
    let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
        skip_or_fail(
            "upload_session_conditional_checks_match_pg_catalog",
            "PG DSN",
            ExternalDep::Postgres,
        );
        return;
    };
    // dep: PostgreSQL(owner) — compare deployed conditional CHECKs with their parent closed sets.
    let mut client = Client::connect(&dsn, NoTls).unwrap();
    let definitions: BTreeMap<String, (String, bool)> = client
        .query(
            "SELECT conname, pg_get_constraintdef(oid), convalidated FROM pg_constraint
             WHERE conrelid='private.upload_sessions'::regclass AND contype='c'
               AND conname = ANY($1)",
            &[&vec![
                "upload_session_classified",
                "upload_session_hash_nonce",
                "upload_session_image_private",
                "upload_session_workspace_shape",
            ]],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), (row.get(1), row.get(2))))
        .collect();
    let labels = |states: &[UploadSessionState]| {
        states
            .iter()
            .map(|state| format!("'{}'::text", state.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let unclassified = labels(&[
        UploadSessionState::Pending,
        UploadSessionState::Rejected,
        UploadSessionState::Expired,
    ]);
    let nonce_absent = labels(&[
        UploadSessionState::Published,
        UploadSessionState::PartialAccepted,
        UploadSessionState::Rejected,
        UploadSessionState::Expired,
    ]);
    let expected = BTreeMap::from([
        (
            "upload_session_classified".to_owned(),
            (
                format!(
                    "CHECK (((media_kind IS NOT NULL) OR (state = ANY (ARRAY[{unclassified}]))))"
                ),
                true,
            ),
        ),
        (
            "upload_session_hash_nonce".to_owned(),
            (
                format!(
                    "CHECK (((nonce IS NOT NULL) OR ((content_sha256 IS NULL) AND (state = ANY (ARRAY[{nonce_absent}])))))"
                ),
                true,
            ),
        ),
        (
            "upload_session_image_private".to_owned(),
            (
                format!(
                    "CHECK (((media_kind <> '{}'::text) OR (visibility_class = '{}'::text)))",
                    UploadSessionMediaKind::Image.as_str(),
                    UploadSessionVisibilityClass::UserPrivate.as_str(),
                ),
                true,
            ),
        ),
        (
            "upload_session_workspace_shape".to_owned(),
            (
                format!(
                    "CHECK (((visibility_class = '{}'::text) = (visibility_workspace_id IS NOT NULL)))",
                    UploadSessionVisibilityClass::WorkspaceShared.as_str(),
                ),
                true,
            ),
        ),
    ]);
    assert_eq!(definitions, expected);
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

struct SearchActor {
    tenant: Uuid,
    user: Uuid,
    workspace: Uuid,
    domain: Uuid,
    scope: AuthorizationScope,
}

struct SearchSeeded {
    artifact: Uuid,
    document: Uuid,
    version: Uuid,
    extraction: Uuid,
}

fn skip_search_without_db(test: &str) -> Option<()> {
    if std::env::var("HUMAUX_TEST_PG_DSN").is_err() {
        skip_or_fail(test, "PG DSN", ExternalDep::Postgres);
        return None;
    }
    Some(())
}

fn seed_search_actor(client: &mut Client, label: &str) -> SearchActor {
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    let principal = Uuid::new_v4();
    // dep: PostgreSQL(owner) — seed one tenant, member and workspace for the search fixture.
    let mut transaction = client.transaction().unwrap();
    transaction
        .execute(
            "INSERT INTO control.tenants (tenant_id, name, state) VALUES ($1,$2,'ACTIVE')",
            &[&tenant, &label],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO control.users (user_id, state) VALUES ($1,'ACTIVE')",
            &[&user],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO control.memberships (tenant_id,user_id,role,state) VALUES ($1,$2,'OWNER','ACTIVE')",
            &[&tenant, &user],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'fixture')",
            &[&tenant, &workspace],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO control.workspace_memberships (tenant_id,workspace_id,user_id,role) VALUES ($1,$2,$3,'OWNER')",
            &[&tenant, &workspace, &user],
        )
        .unwrap();
    let domain: Uuid = transaction
        .query_one(
            "INSERT INTO control.private_reasoning_domains (tenant_id, name) VALUES ($1,'fixture') RETURNING reasoning_domain_id",
            &[&tenant],
        )
        .unwrap()
        .get(0);
    transaction.commit().unwrap();
    SearchActor {
        tenant,
        user,
        workspace,
        domain,
        scope: AuthorizationScope::new(
            TenantId(tenant),
            PrincipalId(principal),
            Some(UserId(user)),
            BoundedSet::new([WorkspaceId(workspace)]).unwrap(),
        ),
    }
}

fn seed_search_document(
    client: &mut Client,
    actor: &SearchActor,
    title: &str,
    body: &str,
    visibility: &str,
    published: bool,
) -> SearchSeeded {
    let document = Uuid::new_v4();
    let hash = Sha256::digest(body.as_bytes()).to_vec();
    // dep: PostgreSQL(owner) — insert one receipt, version and extraction for search.
    let mut transaction = client.transaction().unwrap();
    transaction
        .execute(
            "INSERT INTO private.subjects (tenant_id, subject_id, kind, display_name)
             VALUES ($1,$2,'DOCUMENT','DOCUMENT')",
            &[&actor.tenant, &document],
        )
        .unwrap();
    let (user, workspace) = match visibility {
        "USER_PRIVATE" => (Some(actor.user), None),
        "WORKSPACE_SHARED" => (None, Some(actor.workspace)),
        "TENANT_SHARED" => (None, None),
        other => panic!("unknown visibility {other}"),
    };
    let artifact: Uuid = transaction
        .query_one(
            "INSERT INTO private.evidence_objects
                (tenant_id, evidence_kind, payload_sha256, data_class, origin_class,
                 visibility_class, visibility_user_id, visibility_workspace_id, reasoning_domain_id)
             VALUES ($1,'ARTIFACT',$2,'PRIVATE','UploadedArtifact',$3,$4,$5,$6)
             RETURNING evidence_id",
            &[
                &actor.tenant,
                &hash,
                &visibility,
                &user,
                &workspace,
                &actor.domain,
            ],
        )
        .unwrap()
        .get(0);
    transaction
        .execute(
            "INSERT INTO private.artifacts (artifact_id, artifact_kind) VALUES ($1,'TEXT')",
            &[&artifact],
        )
        .unwrap();
    let version: Uuid = transaction
        .query_one(
            "INSERT INTO private.document_versions (tenant_id, document_id, receipt_evidence_id, title)
             VALUES ($1,$2,$3,$4) RETURNING version_id",
            &[&actor.tenant, &document, &artifact, &title],
        )
        .unwrap()
        .get(0);
    transaction
        .execute(
            "INSERT INTO private.document_receipts
                (tenant_id, evidence_id, ingest_channel, received_payload_kind,
                 original_bytes_verified, coverage, attribution_mode)
             VALUES ($1,$2,'UPLOAD_API','ORIGINAL_BYTES',true,'FULL','WHOLE')",
            &[&actor.tenant, &artifact],
        )
        .unwrap();
    let extraction: Uuid = transaction
        .query_one(
            "WITH run AS (
               INSERT INTO private.processing_runs
                 (tenant_id, evidence_id, processor_kind, processor_version, model_provider, model_id,
                  model_revision, prompt_version, prompt_hash, parser_version, evidence_payload_sha256,
                  source_hash, context_snapshot_seq)
               VALUES ($1,$2,'parse','1','synthetic','fixture','1','1','fixture','1',ARRAY[$3::bytea],sha256($3),0)
               RETURNING processing_run_id
             ), observation AS (
               INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
               SELECT $1,$2,processing_run_id,'parse','fixture','{}' FROM run
               RETURNING observation_id
             )
             INSERT INTO private.document_extractions
               (tenant_id, receipt_evidence_id, observation_id, processor, processor_version, config_sha256, published)
             SELECT $1,$2,observation_id,'parse','1',sha256(''::bytea),$4 FROM observation
             RETURNING extraction_id",
            &[&actor.tenant, &artifact, &hash, &published],
        )
        .unwrap()
        .get(0);
    transaction
        .execute(
            "INSERT INTO private.document_nodes
                (tenant_id, extraction_id, ordinal, body, derivation, start_cp, end_cp)
             VALUES ($1,$2,0,$3,'LOCAL_TEXT',0,char_length($3))",
            &[&actor.tenant, &extraction, &body],
        )
        .unwrap();
    transaction.commit().unwrap();
    SearchSeeded {
        artifact,
        document,
        version,
        extraction,
    }
}

fn seed_unpublished_overlay(
    client: &mut Client,
    actor: &SearchActor,
    published: &SearchSeeded,
    body: &str,
) {
    let hash = Sha256::digest(body.as_bytes()).to_vec();
    // dep: PostgreSQL(owner) — attach an unpublished extraction whose text must stay hidden.
    let mut transaction = client.transaction().unwrap();
    let extraction: Uuid = transaction
        .query_one(
            "WITH run AS (
               INSERT INTO private.processing_runs
                 (tenant_id, evidence_id, processor_kind, processor_version, model_provider, model_id,
                  model_revision, prompt_version, prompt_hash, parser_version, evidence_payload_sha256,
                  source_hash, context_snapshot_seq)
               VALUES ($1,$2,'parse','2','synthetic','fixture','1','1','fixture','1',ARRAY[$3::bytea],sha256($3),0)
               RETURNING processing_run_id
             ), observation AS (
               INSERT INTO private.observations (tenant_id,evidence_id,processing_run_id,processor,model,content)
               SELECT $1,$2,processing_run_id,'parse','fixture','{}' FROM run
               RETURNING observation_id
             )
             INSERT INTO private.document_extractions
               (tenant_id, receipt_evidence_id, observation_id, processor, processor_version, config_sha256, published)
             SELECT $1,$2,observation_id,'parse','2',sha256(''::bytea),false FROM observation
             RETURNING extraction_id",
            &[&actor.tenant, &published.artifact, &hash],
        )
        .unwrap()
        .get(0);
    transaction
        .execute(
            "INSERT INTO private.document_nodes
                (tenant_id, extraction_id, ordinal, body, derivation, start_cp, end_cp)
             VALUES ($1,$2,0,$3,'LOCAL_TEXT',0,char_length($3))",
            &[&actor.tenant, &extraction, &body],
        )
        .unwrap();
    transaction.commit().unwrap();
}

fn seed_search_quarantine(client: &mut Client, actor: &SearchActor) -> Uuid {
    // dep: PostgreSQL(owner) — a PENDING upload session is not a published document.
    client
        .query_one(
            "INSERT INTO private.upload_sessions
                (tenant_id, owner_user_id, received_at, deadline_at, review_window, nonce,
                 visibility_class, visibility_workspace_id)
             VALUES ($1,$2,statement_timestamp(), statement_timestamp() + interval '24 hours',
                     false, gen_random_uuid(), 'USER_PRIVATE', NULL)
             RETURNING session_id",
            &[&actor.tenant, &actor.user],
        )
        .unwrap()
        .get(0)
}

fn search_gateway_pool(
    runtime: &tokio::runtime::Runtime,
    db: &throwaway_db::ThrowawayDb,
) -> RuntimeDbPool {
    let owner = db.dsn();
    let gateway =
        humaux_testkit::role_login_dsn(&owner, "role_gateway", |name| std::env::var(name).ok())
            .unwrap_or_else(|missing| panic!("missing object: {missing}"));
    // dep: PostgreSQL(role_gateway) — connect the production search adapter as role_gateway.
    runtime.block_on(RuntimeDbPool::connect(&gateway)).unwrap()
}

fn search_documents(
    runtime: &tokio::runtime::Runtime,
    pool: &RuntimeDbPool,
    scope: &AuthorizationScope,
    query: &str,
    limit: u32,
) -> Result<Vec<DocumentSearchHit>, ErrorCode> {
    runtime.block_on(pool.search_documents(scope, query, limit))
}

fn seed_hidden_neighbors(
    client: &mut Client,
    actor: &SearchActor,
    visible: &SearchSeeded,
) -> (SearchSeeded, SearchActor, Uuid) {
    seed_unpublished_overlay(client, actor, visible, "shared-token unpublished-only");
    let unpublished = seed_search_document(
        client,
        actor,
        "draft",
        "shared-token unpublished-receipt",
        "WORKSPACE_SHARED",
        false,
    );
    let other_tenant = seed_search_actor(client, "search-other-tenant");
    seed_search_document(
        client,
        &other_tenant,
        "foreign tenant",
        "shared-token other-tenant",
        "TENANT_SHARED",
        true,
    );
    let other_user = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO control.users (user_id, state) VALUES ($1,'ACTIVE')",
            &[&other_user],
        )
        .unwrap();
    client
        .execute(
            "INSERT INTO control.memberships (tenant_id,user_id,role,state) VALUES ($1,$2,'MEMBER','ACTIVE')",
            &[&actor.tenant, &other_user],
        )
        .unwrap();
    seed_search_document(
        client,
        &SearchActor {
            tenant: actor.tenant,
            user: other_user,
            workspace: actor.workspace,
            domain: actor.domain,
            scope: actor.scope.clone(),
        },
        "someone else private",
        "shared-token other-user",
        "USER_PRIVATE",
        true,
    );
    let other_workspace = Uuid::new_v4();
    client
        .execute(
            "INSERT INTO control.workspaces (tenant_id,workspace_id,name) VALUES ($1,$2,'other')",
            &[&actor.tenant, &other_workspace],
        )
        .unwrap();
    seed_search_document(
        client,
        &SearchActor {
            tenant: actor.tenant,
            user: actor.user,
            workspace: other_workspace,
            domain: actor.domain,
            scope: actor.scope.clone(),
        },
        "other workspace",
        "shared-token other-workspace",
        "WORKSPACE_SHARED",
        true,
    );
    (
        unpublished,
        other_tenant,
        seed_search_quarantine(client, actor),
    )
}

#[test]
fn authorized_published_hits_are_bounded_and_stable() {
    if skip_search_without_db("authorized_published_hits_are_bounded_and_stable").is_none() {
        return;
    }
    let db = throwaway_db::create("m17_search_hits").expect("disposable database");
    // dep: PostgreSQL(owner) — seed published documents for the authorized caller.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let actor = seed_search_actor(&mut client, "search-a");
    let first = seed_search_document(
        &mut client,
        &actor,
        "alpha title",
        "body without the token",
        "WORKSPACE_SHARED",
        true,
    );
    let second = seed_search_document(
        &mut client,
        &actor,
        "other title",
        "contains alpha in the body",
        "WORKSPACE_SHARED",
        true,
    );
    let third = seed_search_document(
        &mut client,
        &actor,
        "third title",
        "also alpha later",
        "TENANT_SHARED",
        true,
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pool = search_gateway_pool(&runtime, &db);
    let page = search_documents(&runtime, &pool, &actor.scope, "alpha", 2).unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].artifact_id, first.artifact);
    assert_eq!(page[0].document_id, first.document);
    assert_eq!(page[0].version_id, first.version);
    assert_eq!(page[0].extraction_id, first.extraction);
    let again = search_documents(&runtime, &pool, &actor.scope, "alpha", 2).unwrap();
    assert_eq!(page, again);
    let all = search_documents(&runtime, &pool, &actor.scope, "alpha", 100).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].artifact_id, first.artifact);
    let rest: Vec<_> = all[1..].iter().map(|hit| hit.artifact_id).collect();
    assert!(rest.contains(&second.artifact) && rest.contains(&third.artifact));
    assert_eq!(
        admit_document_search("alpha", Some(101)),
        Err(ErrorCode::InvalidInput)
    );
    drop(pool);
}

#[test]
fn foreign_unpublished_and_quarantine_rows_stay_hidden() {
    if skip_search_without_db("foreign_unpublished_and_quarantine_rows_stay_hidden").is_none() {
        return;
    }
    let db = throwaway_db::create("m17_search_hide").expect("disposable database");
    // dep: PostgreSQL(owner) — seed foreign, unpublished and quarantined rows beside one visible hit.
    let mut client = Client::connect(&db.dsn(), NoTls).unwrap();
    let actor = seed_search_actor(&mut client, "search-owner");
    let visible = seed_search_document(
        &mut client,
        &actor,
        "visible",
        "shared-token published",
        "WORKSPACE_SHARED",
        true,
    );
    let (unpublished, other_tenant, session) = seed_hidden_neighbors(&mut client, &actor, &visible);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pool = search_gateway_pool(&runtime, &db);
    let hits = search_documents(&runtime, &pool, &actor.scope, "shared-token", 100).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].artifact_id, visible.artifact);
    assert_ne!(hits[0].artifact_id, unpublished.artifact);
    assert_ne!(hits[0].artifact_id, session);
    assert!(
        search_documents(&runtime, &pool, &actor.scope, "unpublished-only", 10)
            .unwrap()
            .is_empty()
    );
    assert!(
        search_documents(&runtime, &pool, &actor.scope, "unpublished-receipt", 10)
            .unwrap()
            .is_empty()
    );
    let empty = AuthorizationScope::new(
        actor.scope.tenant_id(),
        actor.scope.principal(),
        actor.scope.user_id(),
        BoundedSet::new([]).unwrap(),
    );
    assert_eq!(
        search_documents(&runtime, &pool, &empty, "shared-token", 10),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        search_documents(&runtime, &pool, &actor.scope, "", 10),
        Err(ErrorCode::InvalidInput)
    );
    assert_eq!(
        search_documents(&runtime, &pool, &other_tenant.scope, "shared-token", 10)
            .unwrap()
            .len(),
        1
    );
    drop(pool);
}
