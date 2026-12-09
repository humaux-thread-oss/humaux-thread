//! `adapters::object_store` — C-M17-2: the `ObjectStore` port, its typed keys and prefixes, and the session temp-prefix
//!   constructor.
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::document_repo, adapters::object_store::fs, tests]
//! Invariants: [a key is `/`-separated segments of 1-128 chars from [A-Za-z0-9._-], each starting alphanumeric, at most
//!   1024 bytes in all, so `.`, `..`, dot-files, empty segments, backslash and NUL cannot be built; a prefix is the same
//!   grammar plus a mandatory trailing `/` and matches whole segments only; `temp_prefix` is the one constructor of
//!   `tmp/<tenant>/<session>/`; a malformed key or prefix is an InvalidInput io error before any store is touched]
//! Spec: Baseline §29; §78.2; ADR-0115

use std::io;

use uuid::Uuid;

pub mod fs;

// The S3 key limit keeps accepted keys portable across adapters (ADR-0115 D12).
const MAX_KEY_BYTES: usize = 1024;
const MAX_SEGMENT_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectKey(String);

impl ObjectKey {
    pub fn parse(raw: &str) -> io::Result<Self> {
        if is_path(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(malformed("object key"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPrefix(String);

impl ObjectPrefix {
    pub fn parse(raw: &str) -> io::Result<Self> {
        match raw.strip_suffix('/') {
            Some(body) if is_path(body) => Ok(Self(raw.to_owned())),
            _ => Err(malformed("object prefix")),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectMeta {
    pub len: u64,
}

/// Groups an upload's original and derived objects under one purgeable prefix (ADR-0115 D-A).
pub fn temp_prefix(tenant_id: Uuid, session_id: Uuid) -> ObjectPrefix {
    ObjectPrefix(format!(
        "tmp/{}/{}/",
        tenant_id.hyphenated(),
        session_id.hyphenated()
    ))
}

/// Object storage contract covered by `object_store_contract.rs` (G-M17-8).
pub trait ObjectStore {
    type Error: std::error::Error;

    /// Readers see complete objects during replacement (ADR-0115 D12, [`fs::FsObjectStore`]).
    fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<(), Self::Error>;

    /// A missing key returns `Ok(None)` (`case_missing`).
    fn get(&self, key: &ObjectKey) -> Result<Option<Vec<u8>>, Self::Error>;

    /// A missing key returns `Ok(None)` (`case_missing`).
    fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, Self::Error>;

    /// A missing key is a successful delete (`case_delete_idempotent`).
    fn delete(&self, key: &ObjectKey) -> Result<(), Self::Error>;

    /// Includes nested keys and returns zero for a missing prefix (`case_delete_prefix_at_depth`).
    fn delete_prefix(&self, prefix: &ObjectPrefix) -> Result<u64, Self::Error>;

    /// Includes nested keys in byte order (`case_list_prefix_sorted_at_depth`).
    fn list_prefix(&self, prefix: &ObjectPrefix) -> Result<Vec<ObjectKey>, Self::Error>;
}

fn is_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() <= MAX_SEGMENT_BYTES
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_path(text: &str) -> bool {
    text.len() <= MAX_KEY_BYTES && text.split('/').all(is_segment)
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "malformed {what}: segments are 1-128 chars of [A-Za-z0-9._-] starting alphanumeric, joined by '/', at most 1024 bytes (a prefix also ends in '/')"
        ),
    )
}
