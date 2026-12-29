//! `maintenance::export::recovery` — admit independent recovery evidence on the disposable DR-01b scratch path.
//! Depends-on: crates=[postgres, serde_json, uuid]; services=[fs(recovery registry), PostgreSQL(owner) r=[control.erasure_journal_v2, control.erasure_ledger, ops.backup_receipts, ops.backup_sets]]; env=[]; modules=[maintenance::export, maintenance::export::retirement, maintenance::main]
//! Called-by: [maintenance::export]
//! Invariants: [the inventory and fenced journal are signed by independently pinned issuers]
//! Spec: ADR-0121 D-E.1 G1, G3

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use postgres::Transaction;
use serde_json::{Value, json};
use uuid::Uuid;

use super::retirement::{signer_pin, verified_document};
use super::{JournalHead, existing_private_dir, fail, selected_generation, sha256};
use crate::{Args, Result};

pub(super) struct Recovery {
    pub(super) checkpoint: Value,
    pub(super) ledger: Value,
    pub(super) records: Value,
    inventory: Value,
    inventory_digest: String,
    registry: std::path::PathBuf,
    signer: std::path::PathBuf,
    _fence: File,
}

impl Recovery {
    pub(super) fn read(
        args: &Args,
        root: &Path,
        head: &JournalHead,
        confirmations: &[Uuid],
    ) -> Result<Self> {
        let registry = existing_private_dir(Path::new(&args.required("--recovery-registry")?))?;
        let backup = signer_pin(args, "--inventory-signer", root, &registry)?;
        let m19 = signer_pin(args, "--cutover-signer", root, &registry)?;
        let epoch: u64 = args.parsed("--recovery-epoch")?;
        let deployment: Uuid = args.parsed("--recovery-deployment")?;
        if sha256(&backup)? == sha256(&m19)? {
            return Err(fail("inventory and cutover require separate issuers"));
        }
        // dep: fs(recovery registry) — ADR-0121 D-E.1 pins the evidence epoch outside the export.
        let fence = File::open(&registry).map_err(|_| fail("cannot fence recovery registry"))?;
        fence
            .try_lock_shared()
            .map_err(|_| fail("recovery registry epoch is changing"))?;
        if std::fs::read_to_string(registry.join("epoch"))
            .ok()
            .as_deref()
            != Some(&format!("{epoch}\n"))
        {
            return Err(fail("stale recovery registry epoch"));
        }
        let registry = existing_private_dir(&registry.join(epoch.to_string()))?;
        let inventory_path = registry.join("inventory.cms");
        let inventory = verified_document(
            &inventory_path,
            &backup,
            "independent generation inventory missing",
            "generation inventory signature refused",
        )?;
        let inventory_digest = sha256(&inventory_path)?;
        let cutover_path = registry.join("cutover.cms");
        let cutover = verified_document(
            &cutover_path,
            &m19,
            "independent cutover confirmation inventory missing",
            "cutover signature refused",
        )?;
        if inventory["format"] != "humaux-recovery-inventory/1"
            || cutover
                != json!({
                    "format": "humaux-erasure-cutover/1",
                    "deployment": inventory["deployment"],
                    "epoch": inventory["epoch"],
                    "head": head,
                    "confirmations": confirmations,
                })
            || deployment.is_nil()
            || inventory["deployment"] != json!(deployment)
            || epoch == 0
            || inventory["epoch"] != epoch
            || inventory["cutover_sha256"] != sha256(&cutover_path)?
        {
            return Err(fail(
                "signed cutover head, inventory epoch or confirmations differ",
            ));
        }
        let (checkpoint, records, ledger) =
            read_archive(&registry, &backup, &m19, head, &inventory)?;
        Ok(Self {
            checkpoint,
            ledger,
            records,
            inventory,
            inventory_digest,
            registry,
            signer: m19,
            _fence: fence,
        })
    }

    pub(super) fn reconstruct(&self, online: Value) -> Result<Value> {
        let mut complete = self.records.as_array().unwrap().clone();
        for row in online
            .as_array()
            .ok_or_else(|| fail("invalid retained journal suffix"))?
        {
            let ordinal = row["record_no"]
                .as_u64()
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| fail("invalid retained journal ordinal"))?;
            match complete.get(ordinal) {
                Some(archived) if archived == row => (),
                None if complete.len() == ordinal => complete.push(row.clone()),
                _ => {
                    return Err(fail(
                        "retained journal differs from the independent archive",
                    ));
                }
            }
        }
        Ok(Value::Array(complete))
    }

    pub(super) fn admit_candidate(
        &self,
        generation: Uuid,
        digest: &str,
        backup: &JournalHead,
    ) -> Result<()> {
        let artifacts = self.artifacts()?;
        let expected = artifacts
            .get(&generation)
            .ok_or_else(|| fail("candidate is absent from the fenced inventory"))?;
        if expected["digest"] != digest
            || expected["backup"] != json!(backup)
            || expected["disposition"] != "supported"
        {
            return Err(fail(
                "candidate identity, digest or backup prefix differs from the fenced inventory",
            ));
        }
        Ok(())
    }

    pub(super) fn prove_all(
        &self,
        root: &Path,
        witness_root: &Path,
        current: Uuid,
        source: &mut Transaction<'_>,
    ) -> Result<()> {
        if witness_root.starts_with(root) || root.starts_with(witness_root) {
            return Err(fail(
                "recovery source inventory must be independent of the export",
            ));
        }
        if self.inventory["active"] != json!(current) {
            return Err(fail(
                "active VERIFIED candidate changed at the recovery fence",
            ));
        }
        let mut observed = BTreeMap::new();
        let mut cursors = BTreeMap::new();
        for (name, path) in [
            ("exports", root.to_path_buf()),
            ("retained", witness_root.join("retained")),
            ("pgbackrest", witness_root.join("pgbackrest")),
            ("wal", witness_root.join("wal")),
        ] {
            let cursor = std::fs::read_to_string(witness_root.join("cursors").join(name))
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .ok_or_else(|| fail(format!("recovery source {name} cursor unavailable")))?;
            cursors.insert(name, cursor);
            let entries = std::fs::read_dir(&path)
                .map_err(|_| fail(format!("recovery source {name} unavailable")))?;
            let mut artifacts = BTreeMap::new();
            for entry in entries {
                let path = entry
                    .map_err(|_| fail(format!("cannot enumerate recovery source {name}")))?
                    .path();
                if name == "pgbackrest" || name == "wal" {
                    return Err(fail("WAL and physical generation coverage unproved"));
                }
                if let Some(id) = path
                    .file_name()
                    .and_then(|file| selected_generation(Path::new(file)))
                {
                    existing_private_dir(&path)?;
                    artifacts.insert(id, sha256(&path.join("manifest.json"))?);
                } else if name != "exports"
                    || path.file_name().and_then(|name| name.to_str()) != Some("current")
                {
                    return Err(fail("recoverable copy has no recognized identity"));
                }
            }
            observed.insert(name, artifacts);
        }
        if self.inventory["sources"] != json!(observed)
            || self.inventory["source_cursors"] != json!(cursors)
        {
            return Err(fail("recovery source cursor or artifact inventory differs"));
        }
        if !observed["retained"].is_empty() {
            return Err(fail(
                "outside recoverable copy lacks a verified replay path",
            ));
        }
        let artifacts = self.artifacts()?;
        for (id, digest) in observed.values().flatten() {
            if !artifacts.get(id).is_some_and(|artifact| {
                artifact["digest"] == *digest && artifact["disposition"] == "supported"
            }) {
                return Err(fail("recoverable generation lacks a supported disposition"));
            }
        }
        if artifacts
            .keys()
            .any(|id| observed.values().all(|source| !source.contains_key(id)))
        {
            return Err(fail("registered recovery artifact is missing"));
        }
        reconcile_backup_inventory(source)
    }

    pub(super) fn other_artifacts(&self, active: Uuid) -> Result<Vec<Uuid>> {
        Ok(self
            .artifacts()?
            .into_keys()
            .filter(|id| *id != active)
            .collect())
    }

    pub(super) fn inventory_digest(&self) -> &str {
        &self.inventory_digest
    }

    pub(super) fn completion_witness(
        &self,
        request: Uuid,
        manifest: &str,
        kind: &str,
    ) -> Result<Option<String>> {
        let path = self.registry.join(format!("{request}-{kind}.cms"));
        if !path
            .try_exists()
            .map_err(|_| fail("completion evidence store unavailable"))?
        {
            return Ok(None);
        }
        let proof = verified_document(
            &path,
            &self.signer,
            "completion witness missing",
            "completion witness signature refused",
        )?;
        if proof
            != json!({
                "format": "humaux-erasure-completion-witness/1",
                "kind": kind,
                "request": request,
                "manifest_sha256": manifest,
                "inventory_digest": self.inventory_digest,
            })
        {
            return Err(fail(format!(
                "completion {kind} witness differs from the fenced request"
            )));
        }
        sha256(&path).map(Some)
    }

    fn artifacts(&self) -> Result<BTreeMap<Uuid, &Value>> {
        let mut artifacts = BTreeMap::new();
        for artifact in self.inventory["artifacts"]
            .as_array()
            .ok_or_else(|| fail("generation inventory has no artifacts"))?
        {
            let id = serde_json::from_value(artifact["id"].clone())
                .map_err(|_| fail("invalid inventory artifact identity"))?;
            if artifacts.insert(id, artifact).is_some() {
                return Err(fail("generation inventory has conflicting dispositions"));
            }
        }
        Ok(artifacts)
    }

    pub(super) fn prove_snapshot_ledger(&self, db: &mut Transaction<'_>) -> Result<()> {
        if self.ledger.is_null() {
            return Ok(());
        }
        let archived = &self.ledger;
        let row = db
            .query_one(
                "SELECT NOT EXISTS (
                SELECT FROM control.erasure_ledger l
                JOIN jsonb_populate_recordset(NULL::control.erasure_journal_v2, $2) r ON r.request_id = l.request_id
                WHERE NOT EXISTS (
                    SELECT FROM jsonb_populate_recordset(NULL::control.erasure_ledger, $1) a
                     WHERE a = l
                )
            )",
                &[archived, &self.records],
            )
            .map_err(|_| fail("cannot compare snapshot ledger to independent replay proof"))?;
        if !row.get::<_, bool>(0) {
            return Err(fail("snapshot ledger replay proof missing or differs"));
        }
        Ok(())
    }
}

fn reconcile_backup_inventory(source: &mut Transaction<'_>) -> Result<()> {
    source
        .batch_execute("LOCK TABLE ops.backup_sets, ops.backup_receipts IN SHARE MODE NOWAIT")
        .map_err(|_| fail("cannot fence physical backup registrations"))?;
    let knowledge = source
        .query_one(
            "SELECT EXISTS (
                SELECT FROM ops.backup_sets s
                WHERE s.is_knowledge
                  AND NOT EXISTS (
                    SELECT FROM ops.backup_receipts r
                    WHERE r.backup_label = s.backup_label
                      AND r.outcome = 'VERIFIED'
                      AND r.backup_type = 'knowledge'
                      AND r.verified_is_knowledge IS TRUE
                      AND r.manifest_sha256 = s.manifest_sha256
                      AND r.verified_manifest_sha256 = s.manifest_sha256
                  )
             )",
            &[],
        )
        .map_err(|_| fail("cannot reconcile the knowledge backup inventory"))?;
    if knowledge.get::<_, bool>(0) {
        return Err(fail(
            "knowledge backup generation or manifest coverage unproved",
        ));
    }
    let physical = source.query_one(
        "SELECT current_setting('archive_mode') <> 'off' OR EXISTS (SELECT FROM ops.backup_sets WHERE NOT is_knowledge)",
        &[],
    ).map_err(|_| fail("cannot reconcile the physical backup inventory"))?;
    if physical.get::<_, bool>(0) {
        return Err(fail("WAL and physical generation coverage unproved"));
    }
    Ok(())
}

fn read_archive(
    registry: &Path,
    backup: &Path,
    m19: &Path,
    head: &JournalHead,
    inventory: &Value,
) -> Result<(Value, Value, Value)> {
    if inventory.get("archive_digest").is_some_and(Value::is_null) {
        return Ok((Value::Null, json!([]), Value::Null));
    }
    let checkpoint = verified_document(
        &registry.join("checkpoint.cms"),
        backup,
        "independent archive checkpoint missing",
        "archive checkpoint signature refused",
    )?;
    if checkpoint["format"] != "humaux-erasure-archive/1"
        || checkpoint["deployment"] != inventory["deployment"]
        || checkpoint["epoch"] != inventory["epoch"]
        || checkpoint["generation"] != json!(head.0)
        || checkpoint["digest"] != inventory["archive_digest"]
        || checkpoint["cutover_sha256"] != inventory["cutover_sha256"]
    {
        return Err(fail("archive checkpoint differs from the fenced inventory"));
    }
    let archive = registry.join("archive.cms");
    let segment = verified_document(
        &archive,
        m19,
        "independent archive segment missing",
        "archive segment signature refused",
    )?;
    if checkpoint["digest"] != sha256(&archive)? {
        return Err(fail("archive segment digest differs from the checkpoint"));
    }
    let records = segment["records"].clone();
    let ledger = segment["ledger"].clone();
    if segment["format"] != "humaux-erasure-segment/1"
        || segment["deployment"] != inventory["deployment"]
        || segment["generation"] != json!(head.0)
        || !records.as_array().is_some_and(|rows| {
            u64::try_from(rows.len()).ok() == checkpoint["through"].as_u64()
                && rows
                    .last()
                    .is_some_and(|row| row["record_sha256"] == checkpoint["head"])
        })
        || !ledger.is_array()
    {
        return Err(fail(
            "archive interval, ledger replay proof or next-link anchor missing",
        ));
    }
    Ok((checkpoint, records, ledger))
}
