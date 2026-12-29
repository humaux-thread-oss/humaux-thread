//! `application::document_read` — Declares the authorized fixed-version read port for canonical document text.
//! Depends-on: crates=[async-trait, humaux-domain, uuid]; services=[]; env=[];
//!   modules=[domain::error, domain::evidence, domain::identity]
//! Called-by: [adapters::document_repo, gateway::artifact, gateway::bootstrap, tests]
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

/// Schema bounds for `artifact.search` (`contracts/mcp/artifact.schema.json`).
pub const MAX_DOCUMENT_SEARCH_QUERY_CHARS: usize = 4096;
pub const MAX_DOCUMENT_SEARCH_LIMIT: u32 = 100;
pub const DEFAULT_DOCUMENT_SEARCH_LIMIT: u32 = 20;

/// One authorized published hit. Metadata only: no original bytes and no unpublished text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSearchHit {
    pub artifact_id: Uuid,
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub extraction_id: Uuid,
    pub title: String,
}

/// Admit a search query and bound. Empty or overlong queries and limits outside `1..=100`
/// are `InvalidInput` before any store read.
pub fn admit_document_search(query: &str, limit: Option<u32>) -> Result<(String, u32), ErrorCode> {
    let query = query.trim();
    if query.is_empty() || query.chars().count() > MAX_DOCUMENT_SEARCH_QUERY_CHARS {
        return Err(ErrorCode::InvalidInput);
    }
    let limit = limit.unwrap_or(DEFAULT_DOCUMENT_SEARCH_LIMIT);
    if !(1..=MAX_DOCUMENT_SEARCH_LIMIT).contains(&limit) {
        return Err(ErrorCode::InvalidInput);
    }
    Ok((query.to_owned(), limit))
}

/// An empty workspace grant cannot search: reject before any store read.
pub fn admit_document_search_scope(scope: &AuthorizationScope) -> Result<(), ErrorCode> {
    if scope.allowed_workspace_ids().is_empty() {
        return Err(ErrorCode::Forbidden);
    }
    Ok(())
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

#[async_trait]
pub trait DocumentSearchPort: Send + Sync {
    async fn search_documents(
        &self,
        scope: &AuthorizationScope,
        query: &str,
        limit: u32,
    ) -> Result<Vec<DocumentSearchHit>, ErrorCode>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admit_rejects_empty_query_and_out_of_range_limit() {
        assert_eq!(
            admit_document_search("", None),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            admit_document_search("   ", Some(10)),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            admit_document_search("alpha", Some(0)),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            admit_document_search("alpha", Some(101)),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            admit_document_search(&"q".repeat(MAX_DOCUMENT_SEARCH_QUERY_CHARS + 1), Some(1)),
            Err(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn admit_accepts_bounded_query_and_default_limit() {
        assert_eq!(
            admit_document_search("  alpha  ", None).unwrap(),
            ("alpha".to_owned(), DEFAULT_DOCUMENT_SEARCH_LIMIT)
        );
        assert_eq!(
            admit_document_search("alpha", Some(1)).unwrap(),
            ("alpha".to_owned(), 1)
        );
        assert_eq!(
            admit_document_search("alpha", Some(100)).unwrap(),
            ("alpha".to_owned(), 100)
        );
    }
}
