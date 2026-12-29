//! `adapters::document_repo` — Stores upload quarantine sessions and reads canonical document text.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, serde, serde_json, sha2, sqlx, time]; services=[PostgreSQL(role_gateway) r=[private.document_extractions,
//!   private.document_nodes, private.document_versions, private.evidence_objects, private.upload_sessions]
//!   w=[private.upload_sessions] x=[private.visibility_allowed]]; env=[];
//!   modules=[adapters::confirm_token_repo, adapters::object_store, adapters::object_store::fs, adapters::postgres, application::document_read, application::document_upload, domain::error, domain::evidence, domain::identity, domain::source]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [receipt identity selects a fixed version, and only text that matches the persisted digest leaves the reader]
//! Spec: Baseline §8.3.1; ADR-0115

use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use humaux_application::{
    document_read::{
        DocumentSearchHit, DocumentSearchPort, DocumentVersionReadPort, DocumentVersionText,
        admit_document_search, admit_document_search_scope,
    },
    document_upload::{
        CHUNK_BYTES, CreateDocumentUpload, DocumentUploadMedia, DocumentUploadPort,
        DocumentUploadReceipt, DocumentUploadSessionStatus, MAX_UPLOAD_BYTES,
    },
};
use humaux_domain::{
    error::ErrorCode,
    evidence::payload_sha256,
    identity::{AuthorizationScope, VisibilityClass},
    source::UploadMediaKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::{
    confirm_token_repo::{set_authorization_local, set_write_authorization_local},
    object_store::{ObjectKey, ObjectPrefix, ObjectStore, fs::FsObjectStore, temp_prefix},
    postgres::RuntimeDbPool,
};

#[async_trait]
impl DocumentVersionReadPort for RuntimeDbPool {
    async fn read_document_version(
        &self,
        scope: &AuthorizationScope,
        receipt_id: Uuid,
        byte_budget: i64,
    ) -> Result<DocumentVersionText, ErrorCode> {
        // dep: PostgreSQL(role_gateway) — binds the caller's current scope before reading canonical blocks.
        let mut transaction = self
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        set_authorization_local(&mut transaction, scope).await?;
        let workspaces: Vec<_> = scope
            .allowed_workspace_ids()
            .iter()
            .map(|id| id.0)
            .collect();
        let (document_id, version_id, extraction_id, stored_hash, text) =
            sqlx::query_as::<_, (Uuid, Uuid, Uuid, Vec<u8>, Option<String>)>(
                r#"SELECT version.document_id, version.version_id, extraction.extraction_id,
                          evidence.payload_sha256, canonical.body
                   FROM private.document_versions AS version
                   JOIN private.evidence_objects AS evidence
                     ON (evidence.tenant_id, evidence.evidence_id) = (version.tenant_id, version.receipt_evidence_id)
                   JOIN private.document_extractions AS extraction
                     ON (extraction.tenant_id, extraction.receipt_evidence_id) = (version.tenant_id, version.receipt_evidence_id)
                    AND extraction.published
                   JOIN LATERAL (
                     SELECT sum(octet_length(node.body)) AS bytes
                     FROM private.document_nodes AS node
                     WHERE (node.tenant_id, node.extraction_id) = (extraction.tenant_id, extraction.extraction_id)
                   ) AS size ON size.bytes IS NOT NULL
                   LEFT JOIN LATERAL (
                     SELECT string_agg(node.body, '' ORDER BY node.ordinal) AS body
                     FROM private.document_nodes AS node
                     WHERE size.bytes <= $4
                       AND (node.tenant_id, node.extraction_id) = (extraction.tenant_id, extraction.extraction_id)
                   ) AS canonical ON true
                   WHERE version.tenant_id = $1 AND version.receipt_evidence_id = $2
                     AND (evidence.visibility_workspace_id IS NULL OR evidence.visibility_workspace_id = ANY($3))"#,
            )
            .bind(scope.tenant_id().0)
            .bind(receipt_id)
            .bind(&workspaces)
            .bind(byte_budget)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?
            .ok_or(ErrorCode::NotFound)?;
        let text = text.ok_or(ErrorCode::CannotEstablishCompleteness)?;
        let payload_sha256 = payload_sha256(text.as_bytes());
        if payload_sha256.as_bytes().as_slice() != stored_hash {
            return Err(ErrorCode::CannotEstablishCompleteness);
        }
        transaction
            .commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(DocumentVersionText {
            document_id,
            version_id,
            extraction_id,
            payload_sha256,
            text,
        })
    }
}

fn literal_like_pattern(literal: &str) -> String {
    let escaped = literal
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    format!("%{escaped}%")
}

#[async_trait]
impl DocumentSearchPort for RuntimeDbPool {
    async fn search_documents(
        &self,
        scope: &AuthorizationScope,
        query: &str,
        limit: u32,
    ) -> Result<Vec<DocumentSearchHit>, ErrorCode> {
        let (query, limit) = admit_document_search(query, Some(limit))?;
        admit_document_search_scope(scope)?;
        let workspaces: Vec<_> = scope
            .allowed_workspace_ids()
            .iter()
            .map(|id| id.0)
            .collect();
        let pattern = literal_like_pattern(&query);
        // dep: PostgreSQL(role_gateway) — binds the caller's current scope before searching published versions.
        let mut transaction = self
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        set_authorization_local(&mut transaction, scope).await?;
        let rows = sqlx::query_as::<_, (Uuid, Uuid, Uuid, Uuid, String)>(
            r#"SELECT version.receipt_evidence_id, version.document_id, version.version_id,
                      extraction.extraction_id, version.title
               FROM private.document_versions AS version
               JOIN private.evidence_objects AS evidence
                 ON (evidence.tenant_id, evidence.evidence_id)
                  = (version.tenant_id, version.receipt_evidence_id)
               JOIN private.document_extractions AS extraction
                 ON (extraction.tenant_id, extraction.receipt_evidence_id)
                  = (version.tenant_id, version.receipt_evidence_id)
                AND extraction.published
               WHERE version.tenant_id = $1
                 AND evidence.payload_sha256 IS NOT NULL
                 AND private.visibility_allowed(
                       version.visibility_class,
                       true,
                       version.visibility_user_id IS NOT DISTINCT FROM $2,
                       version.visibility_workspace_id = ANY($3))
                 AND (
                   version.title ILIKE $4 ESCAPE '!'
                   OR EXISTS (
                     SELECT 1 FROM private.document_nodes AS node
                     WHERE (node.tenant_id, node.extraction_id)
                         = (extraction.tenant_id, extraction.extraction_id)
                       AND node.body ILIKE $4 ESCAPE '!'
                   )
                 )
               ORDER BY
                 CASE WHEN version.title ILIKE $4 ESCAPE '!' THEN 0 ELSE 1 END,
                 evidence.created_at DESC,
                 version.document_id,
                 version.version_id
               LIMIT $5"#,
        )
        .bind(scope.tenant_id().0)
        .bind(scope.user_id().map(|id| id.0))
        .bind(&workspaces)
        .bind(&pattern)
        .bind(i64::from(limit))
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        transaction
            .commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(artifact_id, document_id, version_id, extraction_id, title)| DocumentSearchHit {
                    artifact_id,
                    document_id,
                    version_id,
                    extraction_id,
                    title,
                },
            )
            .collect())
    }
}

struct DocumentUploadSession {
    id: Uuid,
    deadline_at: OffsetDateTime,
    visibility: VisibilityClass,
    accepted: bool,
}

enum DocumentUploadChange<T> {
    Keep(T),
    Accept(T, UploadMediaKind, [u8; 32]),
    Reject(ErrorCode),
}

impl RuntimeDbPool {
    /// Persists the start of quarantine and its fixed deadline for the authenticated user.
    pub async fn create_document_upload_session(
        &self,
        scope: &AuthorizationScope,
        visibility: VisibilityClass,
        review_window: bool,
    ) -> Result<Uuid, ErrorCode> {
        self.open_document_upload(scope, visibility, review_window)
            .await
            .map(|session| session.id)
    }

    async fn open_document_upload(
        &self,
        scope: &AuthorizationScope,
        visibility: VisibilityClass,
        review_window: bool,
    ) -> Result<DocumentUploadSession, ErrorCode> {
        let user = scope.user_id().ok_or(ErrorCode::Forbidden)?;
        // dep: PostgreSQL(role_gateway) — one transaction pins authorization and session storage.
        let mut transaction = self.pool().begin().await.map_err(intake_error)?;
        let workspace = set_write_authorization_local(&mut transaction, scope).await?;
        let (class, destination) = match visibility {
            VisibilityClass::UserPrivate => ("USER_PRIVATE", None),
            VisibilityClass::WorkspaceShared => ("WORKSPACE_SHARED", Some(workspace.0)),
            VisibilityClass::TenantShared => ("TENANT_SHARED", None),
        };
        // dep: PostgreSQL(role_gateway) — creates the persistent quarantine root before bytes arrive.
        let (session_id, deadline_at) = sqlx::query_as::<_, (Uuid, OffsetDateTime)>(
            "INSERT INTO private.upload_sessions
                (tenant_id, owner_user_id, received_at, deadline_at, review_window, nonce,
                 visibility_class, visibility_workspace_id)
             VALUES ($1, $2, statement_timestamp(),
                 statement_timestamp() + CASE WHEN $3 THEN interval '72 hours' ELSE interval '24 hours' END,
                 $3, gen_random_uuid(), $4, $5)
             RETURNING session_id, deadline_at",
        )
        .bind(scope.tenant_id().0)
        .bind(user.0)
        .bind(review_window)
        .bind(class)
        .bind(destination)
        .fetch_one(&mut *transaction)
        .await
        .map_err(intake_error)?;
        transaction.commit().await.map_err(intake_error)?;
        Ok(DocumentUploadSession {
            id: session_id,
            deadline_at,
            visibility,
            accepted: false,
        })
    }

    async fn write_document_upload_chunk(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        write: impl FnOnce() -> Result<(), ErrorCode>,
    ) -> Result<(), ErrorCode> {
        self.amend_document_upload(scope, session_id, |session| {
            if session.accepted {
                return Err(ErrorCode::Conflict);
            }
            write().map(DocumentUploadChange::Keep)
        })
        .await
    }

    async fn complete_document_upload(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        verify: impl FnOnce() -> Result<(UploadMediaKind, [u8; 32]), ErrorCode>,
    ) -> Result<DocumentUploadSession, ErrorCode> {
        self.amend_document_upload(scope, session_id, |session| {
            if session.accepted {
                return Ok(DocumentUploadChange::Keep(session));
            }
            match verify().and_then(|(kind, hash)| {
                kind.check_visibility(session.visibility)?;
                Ok((kind, hash))
            }) {
                Ok((kind, hash)) => Ok(DocumentUploadChange::Accept(session, kind, hash)),
                Err(ErrorCode::InvalidInput) => {
                    Ok(DocumentUploadChange::Reject(ErrorCode::InvalidInput))
                }
                Err(error) => Err(error),
            }
        })
        .await
    }

    async fn amend_document_upload<T>(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        apply: impl FnOnce(DocumentUploadSession) -> Result<DocumentUploadChange<T>, ErrorCode>,
    ) -> Result<T, ErrorCode> {
        let user = scope.user_id().ok_or(ErrorCode::Forbidden)?;
        // dep: PostgreSQL(role_gateway) — one live owner row serializes the byte write with commit.
        let mut transaction = self.pool().begin().await.map_err(intake_error)?;
        let workspace = set_write_authorization_local(&mut transaction, scope).await?;
        let tenant = scope.tenant_id().0;
        let (deadline_at, class, state, hash) =
            sqlx::query_as::<_, (OffsetDateTime, String, String, bool)>(
                "SELECT deadline_at, visibility_class, state, content_sha256 IS NOT NULL
                 FROM private.upload_sessions
                 WHERE tenant_id=$1 AND session_id=$2 AND owner_user_id=$3
                   AND state IN ('PENDING','ACCEPTED') AND deadline_at > clock_timestamp()
                   AND (visibility_workspace_id IS NULL OR visibility_workspace_id=$4)
                 FOR UPDATE",
            )
            .bind(tenant)
            .bind(session_id)
            .bind(user.0)
            .bind(workspace.0)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(intake_error)?
            .ok_or(ErrorCode::NotFound)?;
        let visibility = upload_visibility(&class)?;
        let accepted = match (state.as_str(), hash) {
            ("PENDING", false) => false,
            ("ACCEPTED", true) => true,
            _ => return Err(ErrorCode::CannotEstablishCompleteness),
        };
        let change = apply(DocumentUploadSession {
            id: session_id,
            deadline_at,
            visibility,
            accepted,
        })?;
        let result = match change {
            DocumentUploadChange::Keep(value) => {
                let live: bool = sqlx::query_scalar("SELECT $1 > clock_timestamp()")
                    .bind(deadline_at)
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(intake_error)?;
                if !live {
                    return Err(ErrorCode::NotFound);
                }
                Ok(value)
            }
            change => {
                let (state, media, hash, result) = match change {
                    DocumentUploadChange::Accept(value, kind, hash) => (
                        "ACCEPTED",
                        Some(kind.as_str()),
                        Some(hash.to_vec()),
                        Ok(value),
                    ),
                    DocumentUploadChange::Reject(error) => ("REJECTED", None, None, Err(error)),
                    DocumentUploadChange::Keep(_) => unreachable!(),
                };
                let updated = sqlx::query(
                    "UPDATE private.upload_sessions
                     SET state=$3, media_kind=COALESCE($4, media_kind), content_sha256=$5
                     WHERE tenant_id=$1 AND session_id=$2 AND state='PENDING'
                       AND deadline_at > clock_timestamp()",
                )
                .bind(tenant)
                .bind(session_id)
                .bind(state)
                .bind(media)
                .bind(hash)
                .execute(&mut *transaction)
                .await
                .map_err(intake_error)?;
                if updated.rows_affected() != 1 {
                    return Err(ErrorCode::NotFound);
                }
                result
            }
        };
        transaction.commit().await.map_err(intake_error)?;
        result
    }

    /// Records media classified by the server while the session stays in quarantine.
    /// The upload route owns hash verification and the transition out of quarantine.
    pub async fn classify_document_upload(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        kind: UploadMediaKind,
    ) -> Result<(), ErrorCode> {
        let user = scope.user_id().ok_or(ErrorCode::Forbidden)?;
        // dep: PostgreSQL(role_gateway) — one transaction pins authorization and session storage.
        let mut transaction = self.pool().begin().await.map_err(intake_error)?;
        let workspace = set_write_authorization_local(&mut transaction, scope).await?;
        // dep: PostgreSQL(role_gateway) — lock the owner's live quarantine row during classification.
        let class = sqlx::query_scalar::<_, String>(
            "SELECT visibility_class FROM private.upload_sessions
             WHERE tenant_id = $1 AND session_id = $2 AND owner_user_id = $3
               AND state = 'PENDING' AND deadline_at > statement_timestamp()
               AND (visibility_workspace_id IS NULL OR visibility_workspace_id = $4)
             FOR UPDATE",
        )
        .bind(scope.tenant_id().0)
        .bind(session_id)
        .bind(user.0)
        .bind(workspace.0)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(intake_error)?
        .ok_or(ErrorCode::NotFound)?;
        kind.check_visibility(upload_visibility(&class)?)?;
        // dep: PostgreSQL(role_gateway) — immutable once known, including on resumed uploads.
        let updated = sqlx::query(
            "UPDATE private.upload_sessions SET media_kind = $3
             WHERE tenant_id = $1 AND session_id = $2 AND deadline_at > statement_timestamp()",
        )
        .bind(scope.tenant_id().0)
        .bind(session_id)
        .bind(kind.as_str())
        .execute(&mut *transaction)
        .await
        .map_err(intake_error)?;
        if updated.rows_affected() != 1 {
            return Err(ErrorCode::NotFound);
        }
        transaction.commit().await.map_err(intake_error)
    }
}

fn upload_visibility(class: &str) -> Result<VisibilityClass, ErrorCode> {
    match class {
        "USER_PRIVATE" => Ok(VisibilityClass::UserPrivate),
        "WORKSPACE_SHARED" => Ok(VisibilityClass::WorkspaceShared),
        "TENANT_SHARED" => Ok(VisibilityClass::TenantShared),
        _ => Err(ErrorCode::CannotEstablishCompleteness),
    }
}

fn intake_error(error: sqlx::Error) -> ErrorCode {
    match error
        .as_database_error()
        .and_then(|err| err.code())
        .as_deref()
    {
        Some("23514") => ErrorCode::InvalidInput,
        Some("42501") => ErrorCode::Forbidden,
        _ => ErrorCode::DependencyUnavailable,
    }
}

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const MAX_IMAGE_PIXELS: u64 = 40_000_000;

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Media {
    Text,
    Markdown,
    Png,
}

#[derive(Deserialize, Serialize)]
struct Declaration {
    size_bytes: usize,
    media: Media,
}

impl Declaration {
    fn chunk_len(&self, index: usize) -> Result<usize, ErrorCode> {
        let start = index
            .checked_mul(CHUNK_BYTES)
            .ok_or(ErrorCode::InvalidInput)?;
        if self.size_bytes > MAX_UPLOAD_BYTES || start >= self.size_bytes {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(CHUNK_BYTES.min(self.size_bytes - start))
    }
}

pub fn document_upload_port(
    pool: Arc<RuntimeDbPool>,
    path: PathBuf,
) -> std::io::Result<Arc<dyn DocumentUploadPort>> {
    Ok(Arc::new(PostgresDocumentUpload {
        pool,
        store: FsObjectStore::new(path)?,
    }))
}

pub type DocumentUploadPortFactory =
    fn(Arc<RuntimeDbPool>, PathBuf) -> std::io::Result<Arc<dyn DocumentUploadPort>>;

pub const DOCUMENT_UPLOAD_PORT_FACTORY: DocumentUploadPortFactory = document_upload_port;

struct PostgresDocumentUpload {
    pool: Arc<RuntimeDbPool>,
    store: FsObjectStore,
}

#[async_trait]
impl DocumentUploadPort for PostgresDocumentUpload {
    async fn create(
        &self,
        scope: &AuthorizationScope,
        request: CreateDocumentUpload,
    ) -> Result<DocumentUploadReceipt, ErrorCode> {
        let media = match request.media {
            DocumentUploadMedia::Text => Media::Text,
            DocumentUploadMedia::Markdown => Media::Markdown,
            DocumentUploadMedia::Png => Media::Png,
        };
        let declaration = Declaration {
            size_bytes: request.size_bytes,
            media,
        };
        declaration.chunk_len(0)?;
        let visibility = if request.workspace_shared {
            VisibilityClass::WorkspaceShared
        } else {
            VisibilityClass::UserPrivate
        };
        let session = self
            .pool
            .open_document_upload(scope, visibility, request.review_window)
            .await?;
        let prefix = temp_prefix(scope.tenant_id().0, session.id);
        let bytes = serde_json::to_vec(&declaration).map_err(|_| ErrorCode::Internal)?;
        self.store
            .put(&object(&prefix, "declaration")?, &bytes)
            .map_err(storage_error)?;
        Ok(DocumentUploadReceipt {
            session_id: session.id,
            deadline_at: session.deadline_at,
        })
    }

    async fn read_session(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
    ) -> Result<DocumentUploadSessionStatus, ErrorCode> {
        let user = scope.user_id().ok_or(ErrorCode::Forbidden)?;
        // dep: PostgreSQL(role_gateway) — rechecks the upload scope in the metadata read transaction.
        let mut transaction = self.pool.pool().begin().await.map_err(intake_error)?;
        let workspace = set_write_authorization_local(&mut transaction, scope).await?;
        // dep: PostgreSQL(role_gateway) — reads metadata from the owner's scoped quarantine row.
        let (state, deadline_at) = sqlx::query_as::<_, (String, OffsetDateTime)>(
            "SELECT state, deadline_at FROM private.upload_sessions
             WHERE tenant_id=$1 AND session_id=$2 AND owner_user_id=$3
               AND (visibility_workspace_id IS NULL OR visibility_workspace_id=$4)",
        )
        .bind(scope.tenant_id().0)
        .bind(session_id)
        .bind(user.0)
        .bind(workspace.0)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(intake_error)?
        .ok_or(ErrorCode::NotFound)?;
        transaction.commit().await.map_err(intake_error)?;
        Ok(DocumentUploadSessionStatus { state, deadline_at })
    }

    async fn put_chunk(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        index: usize,
        bytes: &[u8],
    ) -> Result<(), ErrorCode> {
        let prefix = temp_prefix(scope.tenant_id().0, session_id);
        self.pool
            .write_document_upload_chunk(scope, session_id, || {
                let length = self.declaration(&prefix)?.chunk_len(index)?;
                if bytes.len() != length {
                    return Err(ErrorCode::InvalidInput);
                }
                let key = object(&prefix, &format!("chunks/{index}"))?;
                match self.store.get(&key).map_err(storage_error)? {
                    Some(existing) if existing.as_slice() != bytes => Err(ErrorCode::Conflict),
                    Some(_) => Ok(()),
                    None => self.store.put(&key, bytes).map_err(storage_error),
                }
            })
            .await
    }

    async fn commit(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        expected_sha256: [u8; 32],
    ) -> Result<DocumentUploadReceipt, ErrorCode> {
        let prefix = temp_prefix(scope.tenant_id().0, session_id);
        let session = self
            .pool
            .complete_document_upload(scope, session_id, || {
                let (kind, actual) = self.inspect(&prefix)?;
                if actual != expected_sha256 {
                    return Err(ErrorCode::InvalidInput);
                }
                Ok((kind, actual))
            })
            .await?;
        Ok(DocumentUploadReceipt {
            session_id: session.id,
            deadline_at: session.deadline_at,
        })
    }
}

impl PostgresDocumentUpload {
    fn declaration(&self, prefix: &ObjectPrefix) -> Result<Declaration, ErrorCode> {
        let key = object(prefix, "declaration")?;
        let bytes = self
            .store
            .get(&key)
            .map_err(storage_error)?
            .ok_or(ErrorCode::NotFound)?;
        serde_json::from_slice(&bytes).map_err(|_| ErrorCode::CannotEstablishCompleteness)
    }

    fn inspect(&self, prefix: &ObjectPrefix) -> Result<(UploadMediaKind, [u8; 32]), ErrorCode> {
        let declaration = self.declaration(prefix)?;
        declaration.chunk_len(0)?;
        let chunk_count = declaration.size_bytes.div_ceil(CHUNK_BYTES);
        let mut hash = Sha256::new();
        let mut tail = Vec::new();
        let mut png = PngChunks::new();
        let mut invalid_media = false;
        for index in 0..chunk_count {
            let key = object(prefix, &format!("chunks/{index}"))?;
            let bytes = self
                .store
                .get(&key)
                .map_err(storage_error)?
                .ok_or(ErrorCode::Conflict)?;
            if bytes.len() != declaration.chunk_len(index)? {
                return Err(ErrorCode::CannotEstablishCompleteness);
            }
            hash.update(&bytes);
            let png_start = if index == 0 { 33 } else { 0 };
            if index == 0 {
                invalid_media = embedded_pdf(&bytes)
                    || match declaration.media {
                        Media::Png => !valid_png_header(&bytes),
                        Media::Text | Media::Markdown => bytes.starts_with(PNG_SIGNATURE),
                    };
            }
            match declaration.media {
                Media::Png => {
                    if !invalid_media {
                        invalid_media = !png.observe(&bytes[png_start..]);
                    }
                }
                Media::Text | Media::Markdown => {
                    invalid_media |= bytes
                        .iter()
                        .any(|byte| matches!(byte, 0..=8 | 11..=12 | 14..=31 | 127));
                    tail.extend_from_slice(&bytes);
                    match std::str::from_utf8(&tail) {
                        Ok(_) => tail.clear(),
                        Err(error) if error.error_len().is_none() && index + 1 < chunk_count => {
                            tail.drain(..error.valid_up_to());
                        }
                        Err(_) => {
                            invalid_media = true;
                            tail.clear();
                        }
                    }
                }
            }
        }
        if invalid_media || matches!(declaration.media, Media::Png) && !png.finished() {
            return Err(ErrorCode::InvalidInput);
        }
        let kind = match declaration.media {
            Media::Text => UploadMediaKind::Text,
            Media::Markdown => UploadMediaKind::Markdown,
            Media::Png => UploadMediaKind::Image,
        };
        Ok((kind, hash.finalize().into()))
    }
}

struct PngChunks {
    header: [u8; 8],
    header_len: usize,
    remaining: usize,
    image_data_seen: bool,
    end_seen: bool,
}

impl PngChunks {
    fn new() -> Self {
        Self {
            header: [0; 8],
            header_len: 0,
            remaining: 0,
            image_data_seen: false,
            end_seen: false,
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.remaining != 0 {
                let consumed = bytes.len().min(self.remaining);
                self.remaining -= consumed;
                bytes = &bytes[consumed..];
                continue;
            }
            if self.end_seen {
                return false;
            }
            let consumed = bytes.len().min(self.header.len() - self.header_len);
            self.header[self.header_len..self.header_len + consumed]
                .copy_from_slice(&bytes[..consumed]);
            self.header_len += consumed;
            bytes = &bytes[consumed..];
            if self.header_len < self.header.len() {
                continue;
            }
            let [a, b, c, d, e, f, g, h] = self.header;
            let length = u32::from_be_bytes([a, b, c, d]) as usize;
            if length > MAX_UPLOAD_BYTES {
                return false;
            }
            match &[e, f, g, h] {
                b"IHDR" | b"acTL" | b"fcTL" | b"fdAT" => return false,
                b"IDAT" => self.image_data_seen |= length != 0,
                b"IEND" if length == 0 && self.image_data_seen => self.end_seen = true,
                b"IEND" => return false,
                _ => (),
            }
            self.remaining = length + 4; // The PNG frame includes CRC bytes.
            self.header_len = 0;
        }
        true
    }

    fn finished(&self) -> bool {
        self.end_seen && self.remaining == 0
    }
}

fn embedded_pdf(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(1024)]
        .windows(5)
        .any(|window| window == b"%PDF-")
}

fn valid_png_header(bytes: &[u8]) -> bool {
    if bytes.len() < 33 || !bytes.starts_with(PNG_SIGNATURE) || &bytes[8..16] != b"\0\0\0\rIHDR" {
        return false;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().expect("validated PNG header size"));
    let height = u32::from_be_bytes(bytes[20..24].try_into().expect("validated PNG header size"));
    width > 0 && height > 0 && u64::from(width) * u64::from(height) <= MAX_IMAGE_PIXELS
}

fn object(prefix: &ObjectPrefix, suffix: &str) -> Result<ObjectKey, ErrorCode> {
    ObjectKey::parse(&format!("{}{suffix}", prefix.as_str())).map_err(|_| ErrorCode::Internal)
}

fn storage_error(_: std::io::Error) -> ErrorCode {
    ErrorCode::DependencyUnavailable
}
