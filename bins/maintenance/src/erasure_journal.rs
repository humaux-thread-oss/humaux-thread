//! `maintenance::erasure_journal` — durable journal producer for ADR-0092 D-F.
//! Depends-on: crates=[humaux-application, libc, serde, serde_json, tokio, uuid]; services=[fs(erasure journal)]; env=[]; modules=[application::forget]
//! Called-by: [maintenance::serve]
//! Invariants: [receipt after fsync; existing private journal only; lock held from parse through receipt]
//! Spec: ADR-0092 D-F; ADR-0121 D-E

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use humaux_application::forget::{DeletionScopeKind, ErasureJournalStore, ErasureRecord};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalLine {
    request_id: Uuid,
    scope_kind: String,
    target_sha256: Vec<String>,
    confirmed_at: i64,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or conflicting erasure journal",
    )
}

impl TryFrom<JournalLine> for ErasureRecord {
    type Error = io::Error;

    fn try_from(line: JournalLine) -> io::Result<Self> {
        let result = Self {
            request_id: line.request_id,
            scope: DeletionScopeKind::from_db_str(&line.scope_kind).ok_or_else(invalid)?,
            target_sha256: line.target_sha256,
            confirmed_at_micros: line.confirmed_at,
        };
        if result.valid() {
            Ok(result)
        } else {
            Err(invalid())
        }
    }
}

fn read_journal(file: &File) -> io::Result<Vec<ErasureRecord>> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(records);
        }
        if line.pop() != Some(b'\n') {
            return Err(invalid());
        }
        let record = ErasureRecord::try_from(
            serde_json::from_slice::<JournalLine>(&line).map_err(|_| invalid())?,
        )?;
        if !seen.insert(record.request_id) {
            return Err(invalid());
        }
        records.push(record);
    }
}

struct LockedJournal {
    _lock: File,
    file: File,
    records: Vec<ErasureRecord>,
}

fn open_journal(path: &Path) -> io::Result<LockedJournal> {
    // dep: fs(erasure journal) — require the existing, singly-linked private journal before any receipt.
    let directory = path.parent().ok_or_else(invalid)?;
    let metadata = directory.symlink_metadata()?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join("journal.lock"))?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    lock.try_lock().map_err(io::Error::other)?;
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let records = read_journal(&file)?;
    Ok(LockedJournal {
        _lock: lock,
        file,
        records,
    })
}

fn append(journal: &mut LockedJournal, batch: &[ErasureRecord]) -> io::Result<()> {
    let mut seen: BTreeMap<_, _> = journal
        .records
        .iter()
        .map(|record| (record.request_id, record))
        .collect();
    let mut append = Vec::new();
    for record in batch {
        if !record.valid() {
            return Err(invalid());
        }
        match seen.insert(record.request_id, record) {
            Some(previous) if previous != record => return Err(invalid()),
            Some(_) => {}
            None => {
                serde_json::to_writer(
                    &mut append,
                    &JournalLine {
                        request_id: record.request_id,
                        scope_kind: record.scope.as_db_str().to_owned(),
                        target_sha256: record.target_sha256.clone(),
                        confirmed_at: record.confirmed_at_micros,
                    },
                )?;
                append.push(b'\n');
            }
        }
    }
    journal.file.write_all(&append)?;
    journal.file.sync_all()
}

pub(crate) async fn drain_tenant(
    store: &impl ErasureJournalStore,
    path: PathBuf,
    tenant: Uuid,
    limit: i32,
) -> io::Result<usize> {
    let pending = store
        .pending_erasure_records(tenant, limit)
        .await
        .map_err(io::Error::other)?;
    if pending.is_empty() {
        return Ok(0);
    }
    let mut journal = tokio::task::spawn_blocking(move || open_journal(&path))
        .await
        .map_err(io::Error::other)??;
    if !store
        .erasure_receipts_covered(&journal.records)
        .await
        .map_err(io::Error::other)?
    {
        return Err(invalid());
    }
    let (_journal, pending) = tokio::task::spawn_blocking(move || {
        append(&mut journal, &pending)?;
        Ok::<_, io::Error>((journal, pending))
    })
    .await
    .map_err(io::Error::other)??;
    for record in &pending {
        store
            .record_durable_erasure(tenant, record)
            .await
            .map_err(io::Error::other)?;
    }
    Ok(pending.len())
}
