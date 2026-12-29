//! `gateway::artifact` — Converts admitted MCP/HTTP requests into document upload commands.
//! Depends-on: crates=[async-trait, axum, hex, humaux-application, humaux-domain, humaux-protocol, serde, serde_json, time, tokio, uuid]; services=[]; env=[]; modules=[application::document_read, application::document_upload, domain::error, domain::identity, domain::ids, gateway::guard, protocol::error_map, protocol::mcp]
//! Called-by: [gateway::mcp_application]
//! Invariants: [transfer routes forward the authenticated scope and never expose an original digest; artifact.status narrows to one workspace before any session lookup and returns only state plus deadline_at]
//! Spec: ADR-0115 D-A/D-D/D-E/D-F; ADR-0143; Baseline §28; §29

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
        DocumentUploadReceipt, DocumentUploadSessionStatus,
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
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "wired by M17-SEARCH-2 MCP artifact.search card")
)]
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

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "wired by M17-SEARCH-2 MCP artifact.search card")
)]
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

/// ADR-0143: after membership and credential binding, `artifact.status` needs one workspace.
/// A missing user, an empty set, several remaining workspaces with no choice, or a choice
/// outside the allowed set is `Forbidden` here — before any session row is read.
/// v2 keeps `artifact.status` declared-only, so this helper is the launch-prep gate until
/// the new catalog is wired.
#[allow(dead_code)] // ADR-0143: v2 artifact.status stays unwired; launch catalog uses this next
pub(crate) fn narrow_status_scope(
    scope: &AuthorizationScope,
    requested_workspace: Option<WorkspaceId>,
) -> Result<AuthorizationScope, ErrorCode> {
    if scope.user_id().is_none() {
        return Err(ErrorCode::Forbidden);
    }
    let narrowed = match requested_workspace {
        Some(workspace) => scope.narrow(workspace)?,
        None => scope.clone(),
    };
    match narrowed.allowed_workspace_ids().len() {
        1 => Ok(narrowed),
        _ => Err(ErrorCode::Forbidden),
    }
}

/// Reads one upload session by the receipt `session_id`. The lookup runs only after
/// [`narrow_status_scope`] has produced a singleton user scope.
#[allow(dead_code)] // ADR-0143: v2 artifact.status stays unwired; launch catalog uses this next
pub(crate) async fn status_session(
    upload: &dyn DocumentUploadPort,
    scope: &AuthorizationScope,
    session_id: Uuid,
    requested_workspace: Option<WorkspaceId>,
) -> Result<DocumentUploadSessionStatus, ErrorCode> {
    let narrowed = narrow_status_scope(scope, requested_workspace)?;
    upload.read_session(&narrowed, session_id).await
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
    use humaux_application::document_upload::{CreateDocumentUpload, DocumentUploadReceipt};
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, UserId};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::OffsetDateTime;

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

    struct CountingUpload {
        reads: AtomicUsize,
        state: &'static str,
        deadline_at: OffsetDateTime,
    }

    impl CountingUpload {
        fn new() -> Self {
            Self {
                reads: AtomicUsize::new(0),
                state: "PENDING",
                deadline_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl DocumentUploadPort for CountingUpload {
        async fn create(
            &self,
            _scope: &AuthorizationScope,
            _request: CreateDocumentUpload,
        ) -> Result<DocumentUploadReceipt, ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn read_session(
            &self,
            scope: &AuthorizationScope,
            _session_id: Uuid,
        ) -> Result<DocumentUploadSessionStatus, ErrorCode> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            assert_eq!(scope.allowed_workspace_ids().len(), 1);
            assert!(scope.user_id().is_some());
            Ok(DocumentUploadSessionStatus {
                state: self.state.to_owned(),
                deadline_at: self.deadline_at,
            })
        }

        async fn put_chunk(
            &self,
            _scope: &AuthorizationScope,
            _session_id: Uuid,
            _index: usize,
            _bytes: &[u8],
        ) -> Result<(), ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn commit(
            &self,
            _scope: &AuthorizationScope,
            _session_id: Uuid,
            _expected_sha256: [u8; 32],
        ) -> Result<DocumentUploadReceipt, ErrorCode> {
            Err(ErrorCode::Internal)
        }
    }

    fn scope(user: Option<UserId>, workspaces: &[WorkspaceId]) -> AuthorizationScope {
        AuthorizationScope::new(
            TenantId::new(),
            PrincipalId::new(),
            user,
            BoundedSet::new(workspaces.iter().copied()).unwrap(),
        )
    }

    #[tokio::test]
    async fn search_rejects_empty_query_and_over_limit_before_read() {
        let port = CountingSearch {
            reads: AtomicUsize::new(0),
        };
        let workspace = WorkspaceId(Uuid::from_u128(4));
        let auth = scope(Some(UserId::new()), &[workspace]);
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
        let auth = scope(Some(UserId::new()), &[allowed]);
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
        let auth = scope(Some(UserId::new()), &[]);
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
        let auth = scope(Some(UserId::new()), &[workspace]);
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

    #[tokio::test]
    async fn single_workspace_omitted_id_reads_session_once() {
        let upload = CountingUpload::new();
        let workspace = WorkspaceId::new();
        let session_id = Uuid::now_v7();
        let status = status_session(
            &upload,
            &scope(Some(UserId::new()), &[workspace]),
            session_id,
            None,
        )
        .await
        .unwrap();
        assert_eq!(upload.reads(), 1);
        assert_eq!(status.state, "PENDING");
        assert_eq!(status.deadline_at, upload.deadline_at);
    }

    #[tokio::test]
    async fn multiple_workspaces_omitted_id_refuses_without_lookup() {
        let upload = CountingUpload::new();
        let result = status_session(
            &upload,
            &scope(
                Some(UserId::new()),
                &[WorkspaceId::new(), WorkspaceId::new()],
            ),
            Uuid::now_v7(),
            None,
        )
        .await;
        assert!(matches!(result, Err(ErrorCode::Forbidden)));
        assert_eq!(upload.reads(), 0);
    }

    #[tokio::test]
    async fn multiple_workspaces_explicit_allowed_choice_reads_session_once() {
        let upload = CountingUpload::new();
        let chosen = WorkspaceId::new();
        let status = status_session(
            &upload,
            &scope(Some(UserId::new()), &[chosen, WorkspaceId::new()]),
            Uuid::now_v7(),
            Some(chosen),
        )
        .await
        .unwrap();
        assert_eq!(upload.reads(), 1);
        assert_eq!(status.state, "PENDING");
        assert_eq!(status.deadline_at, upload.deadline_at);
    }

    #[tokio::test]
    async fn workspace_outside_allowed_set_refuses_without_lookup() {
        let upload = CountingUpload::new();
        let result = status_session(
            &upload,
            &scope(
                Some(UserId::new()),
                &[WorkspaceId::new(), WorkspaceId::new()],
            ),
            Uuid::now_v7(),
            Some(WorkspaceId::new()),
        )
        .await;
        assert!(matches!(result, Err(ErrorCode::Forbidden)));
        assert_eq!(upload.reads(), 0);
    }

    #[tokio::test]
    async fn empty_workspace_set_refuses_without_lookup() {
        let upload = CountingUpload::new();
        let result = status_session(
            &upload,
            &scope(Some(UserId::new()), &[]),
            Uuid::now_v7(),
            None,
        )
        .await;
        assert!(matches!(result, Err(ErrorCode::Forbidden)));
        assert_eq!(upload.reads(), 0);
    }

    #[tokio::test]
    async fn missing_user_refuses_without_lookup() {
        let upload = CountingUpload::new();
        let result = status_session(
            &upload,
            &scope(None, &[WorkspaceId::new()]),
            Uuid::now_v7(),
            None,
        )
        .await;
        assert!(matches!(result, Err(ErrorCode::Forbidden)));
        assert_eq!(upload.reads(), 0);
    }

    #[test]
    fn v2_artifact_status_schema_and_dispatch_stay_unwired() {
        let v2: Value =
            serde_json::from_str(include_str!("../../../contracts/mcp/artifact.schema.json"))
                .unwrap();
        let status = &v2["oneOf"][1];
        assert_eq!(status["required"], json!(["action", "artifact_id"]));
        assert!(status["properties"].get("artifact_id").is_some());
        assert!(status["properties"].get("session_id").is_none());

        let launch: Value = serde_json::from_str(include_str!(
            "../../../contracts/mcp/launch-candidate/artifact-status.schema.json"
        ))
        .unwrap();
        assert_eq!(launch["required"], json!(["action", "session_id"]));

        assert!(!crate::mcp_application::SUPPORTED_OPERATION_KEYS.contains(&"artifact.status"));
        let dispatch = include_str!("mcp_application.rs");
        assert!(!dispatch.contains("\"artifact.status\" =>"));
    }
}
