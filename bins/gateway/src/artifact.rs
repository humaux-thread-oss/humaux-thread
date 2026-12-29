//! `gateway::artifact` — Converts admitted MCP/HTTP requests into document upload commands.
//! Depends-on: crates=[async-trait, axum, hex, humaux-application, humaux-domain, humaux-protocol, serde, serde_json, time, tokio, uuid]; services=[]; env=[]; modules=[application::document_read, application::document_upload, domain::error, domain::identity, domain::ids, gateway::guard, protocol::error_map, protocol::mcp]
//! Called-by: [gateway::mcp_application]
//! Invariants: [transfer routes forward the authenticated scope and never expose an original digest]
//! Spec: ADR-0115 D-A/D-D/D-E/D-F; Baseline §28; §29

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{post, put},
};
use humaux_application::{
    document_read::{
        DocumentSearchHit, DocumentSearchPort, admit_document_search, admit_document_search_scope,
    },
    document_upload::{
        CHUNK_BYTES, CreateDocumentUpload, DocumentUploadMedia, DocumentUploadPort,
        DocumentUploadReceipt,
    },
};
use humaux_domain::{error::ErrorCode, identity::AuthorizationScope, ids::WorkspaceId};
use humaux_protocol::{error_map, mcp::McpHttpContext};
use serde::Deserialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::guard::GatewayGuard;

/// Admit `artifact.search` arguments, narrow an optional workspace, and read published hits.
/// MCP dispatch stays unwired until the contract card; this helper is the admission door.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn search(
    port: &dyn DocumentSearchPort,
    scope: &AuthorizationScope,
    value: &Value,
) -> Result<Value, ErrorCode> {
    let query = value["query"].as_str().ok_or(ErrorCode::InvalidInput)?;
    let limit = match value.get("limit") {
        None | Some(Value::Null) => None,
        Some(limit) => Some(
            limit
                .as_u64()
                .and_then(|limit| u32::try_from(limit).ok())
                .ok_or(ErrorCode::InvalidInput)?,
        ),
    };
    let (query, limit) = admit_document_search(query, limit)?;
    admit_document_search_scope(scope)?;
    let narrowed = match value.get("workspace_id") {
        None | Some(Value::Null) => scope.clone(),
        Some(workspace) => {
            let workspace = workspace
                .as_str()
                .ok_or(ErrorCode::InvalidInput)
                .and_then(WorkspaceId::parse)?;
            scope.narrow(workspace)?
        }
    };
    admit_document_search_scope(&narrowed)?;
    let hits = port.search_documents(&narrowed, &query, limit).await?;
    Ok(json!({
        "hits": hits.iter().map(hit_json).collect::<Vec<_>>(),
    }))
}

#[cfg_attr(not(test), allow(dead_code))]
fn hit_json(hit: &DocumentSearchHit) -> Value {
    json!({
        "artifact_id": hit.artifact_id,
        "document_id": hit.document_id,
        "version_id": hit.version_id,
        "extraction_id": hit.extraction_id,
        "title": hit.title,
    })
}

pub(crate) async fn create(
    upload: &dyn DocumentUploadPort,
    scope: &AuthorizationScope,
    workspace: WorkspaceId,
    value: &Value,
) -> Result<Value, ErrorCode> {
    let media = match value["content_type"].as_str() {
        Some("text/plain") => DocumentUploadMedia::Text,
        Some("text/markdown") => DocumentUploadMedia::Markdown,
        Some("image/png") => DocumentUploadMedia::Png,
        _ => return Err(ErrorCode::InvalidInput),
    };
    let size_bytes = value["size_bytes"]
        .as_u64()
        .and_then(|size| usize::try_from(size).ok())
        .ok_or(ErrorCode::InvalidInput)?;
    let workspace_shared = match value["visibility_class"].as_str() {
        None | Some("USER_PRIVATE") => false,
        Some("WORKSPACE_SHARED") => true,
        _ => return Err(ErrorCode::InvalidInput),
    };
    let request = CreateDocumentUpload {
        size_bytes,
        media,
        workspace_shared,
        review_window: value["review_window"].as_bool().unwrap_or(false),
    };
    let receipt = upload.create(scope, request).await?;
    let mut reply = receipt_json(&receipt, "PENDING")?;
    reply["chunk_size_bytes"] = json!(CHUNK_BYTES);
    reply["upload_path"] = json!(format!(
        "/artifacts/uploads/{}/{}/",
        workspace.0, receipt.session_id
    ));
    Ok(reply)
}

fn receipt_json(receipt: &DocumentUploadReceipt, state: &'static str) -> Result<Value, ErrorCode> {
    Ok(json!({
        "session_id": receipt.session_id,
        "state": state,
        "deadline_at": receipt.deadline_at.format(&Rfc3339).map_err(|_| ErrorCode::Internal)?,
    }))
}

#[derive(Clone)]
struct Transfer {
    upload: Arc<dyn DocumentUploadPort>,
    guard: Arc<GatewayGuard>,
}

pub(crate) fn transfer_router(
    upload: Arc<dyn DocumentUploadPort>,
    guard: Arc<GatewayGuard>,
) -> Router {
    Router::new()
        .route(
            "/artifacts/uploads/{workspace}/{session}/chunks/{index}",
            put(put_chunk),
        )
        .route(
            "/artifacts/uploads/{workspace}/{session}/commit",
            post(commit),
        )
        .with_state(Transfer { upload, guard })
}

async fn put_chunk(
    State(state): State<Transfer>,
    Path((workspace, session, index)): Path<(Uuid, Uuid, usize)>,
    Extension(context): Extension<McpHttpContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        != Some("application/octet-stream")
    {
        return refusal(ErrorCode::InvalidInput);
    }
    match state
        .guard
        .run_artifact_transfer(&context, WorkspaceId(workspace), |scope| async move {
            state.upload.put_chunk(&scope, session, index, &bytes).await
        })
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refusal(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    sha256: String,
}

async fn commit(
    State(state): State<Transfer>,
    Path((workspace, session)): Path<(Uuid, Uuid)>,
    Extension(context): Extension<McpHttpContext>,
    Json(input): Json<Commit>,
) -> Response {
    let mut sha256 = [0; 32];
    if hex::decode_to_slice(&input.sha256, &mut sha256).is_err() {
        return refusal(ErrorCode::InvalidInput);
    }
    match state
        .guard
        .run_artifact_transfer(&context, WorkspaceId(workspace), |scope| async move {
            state.upload.commit(&scope, session, sha256).await
        })
        .await
    {
        Ok(receipt) => match receipt_json(&receipt, "ACCEPTED") {
            Ok(reply) => Json(reply).into_response(),
            Err(error) => refusal(error),
        },
        Err(error) => refusal(error),
    }
}

fn refusal(error: ErrorCode) -> Response {
    let status = StatusCode::from_u16(error_map::lookup(error).http_status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({"code": error.as_str()}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, UserId};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSearch {
        reads: AtomicUsize,
    }

    #[async_trait]
    impl DocumentSearchPort for CountingSearch {
        async fn search_documents(
            &self,
            _scope: &AuthorizationScope,
            _query: &str,
            _limit: u32,
        ) -> Result<Vec<DocumentSearchHit>, ErrorCode> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    fn scope(workspaces: &[WorkspaceId]) -> AuthorizationScope {
        AuthorizationScope::new(
            TenantId(Uuid::from_u128(1)),
            PrincipalId(Uuid::from_u128(2)),
            Some(UserId(Uuid::from_u128(3))),
            BoundedSet::new(workspaces.iter().copied()).unwrap(),
        )
    }

    #[tokio::test]
    async fn search_rejects_empty_query_and_over_limit_before_read() {
        let port = CountingSearch {
            reads: AtomicUsize::new(0),
        };
        let workspace = WorkspaceId(Uuid::from_u128(4));
        let auth = scope(&[workspace]);
        assert_eq!(
            search(&port, &auth, &json!({"query": ""})).await,
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            search(&port, &auth, &json!({"query": "alpha", "limit": 101})).await,
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(port.reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn search_rejects_out_of_scope_workspace_before_read() {
        let port = CountingSearch {
            reads: AtomicUsize::new(0),
        };
        let allowed = WorkspaceId(Uuid::from_u128(4));
        let foreign = WorkspaceId(Uuid::from_u128(5));
        let auth = scope(&[allowed]);
        assert_eq!(
            search(
                &port,
                &auth,
                &json!({"query": "alpha", "workspace_id": foreign.0.to_string()}),
            )
            .await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(port.reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn search_rejects_empty_workspace_grant_before_read() {
        let port = CountingSearch {
            reads: AtomicUsize::new(0),
        };
        let auth = scope(&[]);
        assert_eq!(
            search(&port, &auth, &json!({"query": "alpha"})).await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(port.reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn search_reads_once_for_an_admitted_query() {
        let port = CountingSearch {
            reads: AtomicUsize::new(0),
        };
        let workspace = WorkspaceId(Uuid::from_u128(4));
        let auth = scope(&[workspace]);
        let reply = search(
            &port,
            &auth,
            &json!({"query": "alpha", "workspace_id": workspace.0.to_string(), "limit": 1}),
        )
        .await
        .unwrap();
        assert_eq!(reply, json!({"hits": []}));
        assert_eq!(port.reads.load(Ordering::SeqCst), 1);
    }
}
