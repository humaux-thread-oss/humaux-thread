//! `gateway::artifact` — Converts admitted MCP/HTTP requests into document upload commands.
//! Depends-on: crates=[axum, hex, humaux-application, humaux-domain, humaux-protocol, serde, serde_json, time, uuid]; services=[]; env=[]; modules=[application::document_upload, domain::error, domain::identity, domain::ids, gateway::guard, protocol::error_map, protocol::mcp]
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
use humaux_application::document_upload::{
    CHUNK_BYTES, CreateDocumentUpload, DocumentUploadMedia, DocumentUploadPort,
    DocumentUploadReceipt,
};
use humaux_domain::{error::ErrorCode, identity::AuthorizationScope, ids::WorkspaceId};
use humaux_protocol::{error_map, mcp::McpHttpContext};
use serde::Deserialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::guard::GatewayGuard;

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
