//! `application::document_upload` — The admitted document upload port.
//! Depends-on: crates=[async-trait, humaux-domain, time, uuid]; services=[]; env=[]; modules=[domain::error, domain::identity]
//! Called-by: [adapters::document_repo, gateway::artifact, gateway::bootstrap, gateway::mcp_application, tests]
//! Invariants: [the supplied scope identifies the caller; committing a complete upload checks the server's digest]
//! Spec: ADR-0115 D-A/D-E/D-F; Baseline §28; §29

use async_trait::async_trait;
use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};
use time::OffsetDateTime;
use uuid::Uuid;

pub const CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_UPLOAD_BYTES: usize = 100 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum DocumentUploadMedia {
    Text,
    Markdown,
    Png,
}

pub struct CreateDocumentUpload {
    pub size_bytes: usize,
    pub media: DocumentUploadMedia,
    pub workspace_shared: bool,
    pub review_window: bool,
}

pub struct DocumentUploadReceipt {
    pub session_id: Uuid,
    pub deadline_at: OffsetDateTime,
}

pub struct DocumentUploadSessionStatus {
    pub state: String,
    pub deadline_at: OffsetDateTime,
}

#[async_trait]
pub trait DocumentUploadPort: Send + Sync {
    async fn create(
        &self,
        scope: &AuthorizationScope,
        request: CreateDocumentUpload,
    ) -> Result<DocumentUploadReceipt, ErrorCode>;

    /// Reads the owner's persisted quarantine session state and fixed deadline.
    async fn read_session(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
    ) -> Result<DocumentUploadSessionStatus, ErrorCode>;

    async fn put_chunk(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        index: usize,
        bytes: &[u8],
    ) -> Result<(), ErrorCode>;

    async fn commit(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        expected_sha256: [u8; 32],
    ) -> Result<DocumentUploadReceipt, ErrorCode>;
}
