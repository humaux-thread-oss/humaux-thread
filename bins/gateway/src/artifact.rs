//! `gateway::artifact` — Authenticated document intake over temporary, numbered objects.
//! Depends-on: crates=[axum, hex, humaux-adapters, humaux-domain, humaux-protocol, serde, serde_json, sha2, time, tokio, uuid]; services=[]; env=[]; modules=[adapters::object_store, adapters::object_store::fs, adapters::postgres, domain::error, domain::identity, domain::ids, domain::source, gateway::guard, protocol::error_map, protocol::mcp]
//! Called-by: [gateway::bootstrap, gateway::mcp_application, tests]
//! Invariants: [chunks and declarations use the server-owned temp prefix; only matching complete bytes leave quarantine]
//! Spec: ADR-0115 D-A/D-D/D-E/D-F; Baseline §28; §29

use std::{path::PathBuf, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{post, put},
};
use humaux_adapters::{
    object_store::{ObjectKey, ObjectPrefix, ObjectStore, fs::FsObjectStore, temp_prefix},
    postgres::RuntimeDbPool,
};
use humaux_domain::{
    error::ErrorCode,
    identity::{AuthorizationScope, VisibilityClass},
    ids::WorkspaceId,
    source::UploadMediaKind,
};
use humaux_protocol::{error_map, mcp::McpHttpContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::guard::GatewayGuard;

pub(crate) const CHUNK_BYTES: usize = 64 * 1024;
const MAX_UPLOAD_BYTES: usize = 100 * 1024 * 1024;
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
    fn parse(value: &Value) -> Result<Self, ErrorCode> {
        let media = match value["content_type"].as_str() {
            Some("text/plain") => Media::Text,
            Some("text/markdown") => Media::Markdown,
            Some("image/png") => Media::Png,
            _ => return Err(ErrorCode::InvalidInput),
        };
        let size_bytes = value["size_bytes"]
            .as_u64()
            .and_then(|size| usize::try_from(size).ok())
            .ok_or(ErrorCode::InvalidInput)?;
        let declaration = Self { size_bytes, media };
        declaration.chunk_len(0)?;
        Ok(declaration)
    }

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

pub(crate) struct DocumentUpload {
    pool: Arc<RuntimeDbPool>,
    store: FsObjectStore,
}

impl DocumentUpload {
    pub(crate) fn new(pool: Arc<RuntimeDbPool>, path: PathBuf) -> std::io::Result<Self> {
        Ok(Self {
            pool,
            store: FsObjectStore::new(path)?,
        })
    }

    pub(crate) async fn create(
        &self,
        scope: &AuthorizationScope,
        workspace: WorkspaceId,
        value: &Value,
    ) -> Result<Value, ErrorCode> {
        let declaration = Declaration::parse(value)?;
        let visibility = match value["visibility_class"].as_str() {
            None | Some("USER_PRIVATE") => VisibilityClass::UserPrivate,
            Some("WORKSPACE_SHARED") => VisibilityClass::WorkspaceShared,
            _ => return Err(ErrorCode::InvalidInput),
        };
        let review = value["review_window"].as_bool().unwrap_or(false);
        let session = self
            .pool
            .open_document_upload(scope, visibility, review, |session| {
                let prefix = temp_prefix(scope.tenant_id().0, session);
                let bytes = serde_json::to_vec(&declaration).map_err(|_| ErrorCode::Internal)?;
                tokio::task::block_in_place(|| {
                    self.store
                        .put(&object(&prefix, "declaration")?, &bytes)
                        .map_err(storage_error)
                })
            })
            .await?;
        Ok(json!({
            "session_id": session.id,
            "deadline_at": session.deadline_at.format(&Rfc3339).map_err(|_| ErrorCode::Internal)?,
            "state": "PENDING",
            "chunk_size_bytes": CHUNK_BYTES,
            "upload_path": format!("/artifacts/uploads/{}/{}/", workspace.0, session.id),
        }))
    }

    fn declaration(&self, prefix: &ObjectPrefix) -> Result<Declaration, ErrorCode> {
        let key = object(prefix, "declaration")?;
        let bytes = self
            .store
            .get(&key)
            .map_err(storage_error)?
            .ok_or(ErrorCode::NotFound)?;
        serde_json::from_slice(&bytes).map_err(|_| ErrorCode::CannotEstablishCompleteness)
    }

    async fn put_chunk(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        index: usize,
        bytes: Bytes,
    ) -> Result<(), ErrorCode> {
        let prefix = temp_prefix(scope.tenant_id().0, session_id);
        self.pool
            .write_document_upload_chunk(scope, session_id, || {
                tokio::task::block_in_place(|| {
                    let length = self.declaration(&prefix)?.chunk_len(index)?;
                    if bytes.len() != length {
                        return Err(ErrorCode::InvalidInput);
                    }
                    let key = object(&prefix, &format!("chunks/{index}"))?;
                    match self.store.get(&key).map_err(storage_error)? {
                        Some(existing) if existing.as_slice() != bytes.as_ref() => {
                            Err(ErrorCode::Conflict)
                        }
                        Some(_) => Ok(()),
                        None => {
                            self.store.put(&key, &bytes).map_err(storage_error)?;
                            Ok(())
                        }
                    }
                })
            })
            .await
    }

    async fn commit(
        &self,
        scope: &AuthorizationScope,
        session_id: Uuid,
        expected: [u8; 32],
    ) -> Result<Value, ErrorCode> {
        let prefix = temp_prefix(scope.tenant_id().0, session_id);
        let session = self
            .pool
            .complete_document_upload(scope, session_id, || {
                let (kind, actual) = tokio::task::block_in_place(|| self.inspect(&prefix))?;
                if actual != expected {
                    return Err(ErrorCode::InvalidInput);
                }
                Ok((kind, actual))
            })
            .await?;
        Ok(json!({
            "session_id": session.id,
            "state": "ACCEPTED",
            "deadline_at": session.deadline_at.format(&Rfc3339).map_err(|_| ErrorCode::Internal)?,
        }))
    }

    fn inspect(&self, prefix: &ObjectPrefix) -> Result<(UploadMediaKind, [u8; 32]), ErrorCode> {
        let declaration = self.declaration(prefix)?;
        declaration.chunk_len(0)?;
        let chunk_count = declaration.size_bytes.div_ceil(CHUNK_BYTES);
        let mut hash = Sha256::new();
        let mut tail = Vec::new();
        let mut png = PngChunks::default();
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
                        let start = if index == 0 { 33 } else { 0 };
                        invalid_media = !png.observe(&bytes[start..]);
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

#[derive(Default)]
struct PngChunks {
    header: [u8; 8],
    header_len: usize,
    remaining: usize,
    image_data_seen: bool,
    end_seen: bool,
}

impl PngChunks {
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

#[derive(Clone)]
struct Transfer {
    upload: Arc<DocumentUpload>,
    guard: Arc<GatewayGuard>,
}

pub(crate) fn transfer_router(upload: Arc<DocumentUpload>, guard: Arc<GatewayGuard>) -> Router {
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
            state.upload.put_chunk(&scope, session, index, bytes).await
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
        Ok(reply) => Json(reply).into_response(),
        Err(error) => refusal(error),
    }
}

fn refusal(error: ErrorCode) -> Response {
    let status = StatusCode::from_u16(error_map::lookup(error).http_status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({"code": error.as_str()}))).into_response()
}
