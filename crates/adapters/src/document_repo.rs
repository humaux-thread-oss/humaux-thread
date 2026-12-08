//! `adapters::document_repo` — Stores upload quarantine sessions and reads canonical document text.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx]; services=[PostgreSQL(role_gateway) r=[private.document_extractions,
//!   private.document_nodes, private.document_versions, private.evidence_objects, private.upload_sessions]
//!   w=[private.upload_sessions]]; env=[];
//!   modules=[adapters::confirm_token_repo, adapters::postgres, application::document_read, domain::error, domain::evidence, domain::identity, domain::source]
//! Called-by: []
//! Invariants: [receipt identity selects a fixed version, and only text that matches the persisted digest leaves the reader]
//! Spec: Baseline §8.3.1; ADR-0115

use async_trait::async_trait;
use humaux_application::document_read::{DocumentVersionReadPort, DocumentVersionText};
use humaux_domain::{
    error::ErrorCode,
    evidence::payload_sha256,
    identity::{AuthorizationScope, VisibilityClass},
    source::UploadMediaKind,
};
use sqlx::types::Uuid;

use crate::{
    confirm_token_repo::{set_authorization_local, set_write_authorization_local},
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

impl RuntimeDbPool {
    /// Persists the start of quarantine and its fixed deadline for the authenticated user.
    pub async fn create_document_upload_session(
        &self,
        scope: &AuthorizationScope,
        visibility: VisibilityClass,
        review_window: bool,
    ) -> Result<Uuid, ErrorCode> {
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
        let session_id = sqlx::query_scalar(
            "INSERT INTO private.upload_sessions
                (tenant_id, owner_user_id, received_at, deadline_at, review_window, nonce,
                 visibility_class, visibility_workspace_id)
             VALUES ($1, $2, statement_timestamp(),
                 statement_timestamp() + CASE WHEN $3 THEN interval '72 hours' ELSE interval '24 hours' END,
                 $3, gen_random_uuid(), $4, $5)
             RETURNING session_id",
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
        Ok(session_id)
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
        let visibility = match class.as_str() {
            "USER_PRIVATE" => VisibilityClass::UserPrivate,
            "WORKSPACE_SHARED" => VisibilityClass::WorkspaceShared,
            "TENANT_SHARED" => VisibilityClass::TenantShared,
            _ => return Err(ErrorCode::CannotEstablishCompleteness),
        };
        kind.check_visibility(visibility)?;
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
