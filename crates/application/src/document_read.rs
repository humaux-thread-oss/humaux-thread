//! `application::document_read` — Declares the authorized fixed-version read port for canonical document text.
//! Depends-on: crates=[async-trait, humaux-domain, uuid]; services=[]; env=[];
//!   modules=[domain::error, domain::evidence, domain::identity]
//! Called-by: [adapters::document_repo, gateway::bootstrap, gateway::mcp_application]
//! Invariants: [the caller supplies admitted authorization and a fixed receipt ID]
//! Spec: Baseline §8.3.1; ADR-0115; ADR-0139

use async_trait::async_trait;
use humaux_domain::{
    error::ErrorCode, evidence::EvidencePayloadSha256, identity::AuthorizationScope,
};
use uuid::Uuid;

pub struct DocumentVersionText {
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub extraction_id: Uuid,
    pub payload_sha256: EvidencePayloadSha256,
    pub text: String,
}

#[async_trait]
pub trait DocumentVersionReadPort: Send + Sync {
    async fn read_document_version(
        &self,
        scope: &AuthorizationScope,
        receipt_id: Uuid,
        byte_budget: i64,
    ) -> Result<DocumentVersionText, ErrorCode>;
}
