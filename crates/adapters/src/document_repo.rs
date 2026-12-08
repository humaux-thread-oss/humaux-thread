//! `adapters::document_repo` — Reads canonical text for one authorized document receipt.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, sqlx]; services=[PostgreSQL(role_gateway) r=[private.document_extractions,
//!   private.document_nodes, private.document_versions, private.evidence_objects]]; env=[];
//!   modules=[adapters::confirm_token_repo, adapters::postgres, application::document_read, domain::error, domain::evidence, domain::identity]
//! Called-by: []
//! Invariants: [receipt identity selects a fixed version, and only text that matches the persisted digest leaves the reader]
//! Spec: Baseline §8.3.1; ADR-0115

use async_trait::async_trait;
use humaux_application::document_read::{DocumentVersionReadPort, DocumentVersionText};
use humaux_domain::{error::ErrorCode, evidence::payload_sha256, identity::AuthorizationScope};
use sqlx::types::Uuid;

use crate::{confirm_token_repo::set_authorization_local, postgres::RuntimeDbPool};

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
