//! `maintenance::export::retirement` — scratch authority and sealed G2 retirement evidence.
//! Depends-on: crates=[libc, postgres, serde_json]; services=[fs(retirement registry), PostgreSQL(owner) r=[control.audit_events, control.deletion_requests, control.deletion_targets, control.erasure_retirement_proofs, control.operation_receipts, control.recovered_usage_keys, control.usage_reservations, ops.outbox, ops.usage_journal] x=[control.stage_scratch_retirements], PostgreSQL(role_migration_owner), subprocess(openssl)]; env=[]; modules=[maintenance::export, maintenance::main]
//! Called-by: [maintenance::export, maintenance::export::recovery]
//! Invariants: [scratch credentials and independently pinned signer; the ack binds the complete fenced set]
//! Spec: ADR-0121 D-E.1 G2

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use postgres::Transaction;
use serde_json::{Value, json};

use super::{JournalHead, checked, existing_private_dir, fail, tool};
use crate::{Args, Result};

pub(super) fn capture(source: &mut Transaction<'_>, cutover: &JournalHead) -> Result<Value> {
    source
        .batch_execute(
            "SET LOCAL TIME ZONE 'UTC';
         SET LOCAL bytea_output = 'hex';
         LOCK TABLE control.operation_receipts, control.usage_reservations,
                    control.erasure_retirement_proofs, control.recovered_usage_keys, ops.usage_journal IN SHARE MODE NOWAIT",
        )
        .map_err(|_| fail("cannot fence committed retirements"))?;
    let row = source.query_one(
        "SELECT COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(to_jsonb(p)) ORDER BY p.ordinal)
                          FROM control.erasure_retirement_proofs p), '[]'::jsonb),
                COALESCE((SELECT max(p.ordinal) FROM control.erasure_retirement_proofs p), 0),
                EXISTS (
                    SELECT FROM control.operation_receipts r
                     WHERE (r.fingerprint_retired_by IS NOT NULL OR EXISTS (
                         SELECT FROM ops.outbox o
                         JOIN control.deletion_targets t ON (t.tenant_id,t.kind,t.id) =
                             (o.tenant_id,'EVIDENCE',o.evidence_id)
                         JOIN control.deletion_requests d
                           ON (d.tenant_id,d.deletion_request_id) = (t.tenant_id,t.request_id)
                         WHERE (o.tenant_id,o.commit_seq,o.event_type) = (r.tenant_id,r.commit_seq,'EVIDENCE_ACCEPTED')
                           AND d.scope_kind='EVIDENCE_CLOSURE' AND d.logical_deleted_at IS NOT NULL
                     )) AND NOT EXISTS (
                         SELECT FROM control.erasure_retirement_proofs p
                         WHERE (p.reservation_id,p.journal_event_id,p.tenant_id,p.retirement_event) IS NOT DISTINCT FROM
                               (r.reservation_id,r.journal_event_id,r.tenant_id,r.fingerprint_retired_by)
                     )
                ) OR EXISTS (
                    SELECT FROM control.usage_reservations u
                     WHERE u.fingerprint_retired_by IS NOT NULL AND NOT EXISTS (
                         SELECT FROM control.erasure_retirement_proofs p
                         WHERE (p.reservation_id,p.tenant_id,p.retirement_event) =
                               (u.reservation_id,u.tenant_id,u.fingerprint_retired_by)
                     )
                ) OR EXISTS (
                    SELECT FROM control.audit_events a
                     WHERE a.action='REQUEST_FINGERPRINT_RETIRED' AND a.result='OK'
                       AND NOT EXISTS (
                           SELECT FROM control.erasure_retirement_proofs p
                           WHERE (p.tenant_id,p.retirement_event,p.deletion_request::text) =
                                 (a.tenant_id,a.audit_event_id,a.request_id)
                       )
                ) OR EXISTS (
                    SELECT FROM control.erasure_retirement_proofs p
                     WHERE p.reservation_id IS NOT NULL AND NOT EXISTS (
                         SELECT FROM control.operation_receipts r
                         JOIN control.usage_reservations u USING (reservation_id)
                         WHERE (r.tenant_id,r.principal_id,r.scope_kind,r.scope_id,r.operation,
                                r.idempotency_key,r.request_id,r.fingerprint_retired_by) =
                               (p.tenant_id,p.principal_id,p.scope_kind,p.scope_id,p.operation,
                                p.idempotency_key,p.request_id,p.retirement_event)
                           AND (u.tenant_id,u.principal_id,u.operation,u.request_id,u.fingerprint_retired_by,
                                u.entitlement_key,u.window_start,u.units,u.finished_at) =
                               (p.tenant_id,p.principal_id,p.operation,p.request_id,p.retirement_event,
                                p.entitlement_key,p.window_start,p.units,p.finished_at)
                           AND r.status='COMMITTED' AND r.request_fingerprint IS NULL
                           AND u.status='CONSUMED' AND u.request_fingerprint IS NULL
                     )
                ) OR EXISTS (
                    SELECT FROM control.erasure_retirement_proofs p
                    WHERE p.journal_event_id IS NOT NULL AND (NOT EXISTS (
                        SELECT FROM control.operation_receipts r
                        JOIN control.recovered_usage_keys k ON (k.tenant_id,k.request_id)=(r.tenant_id,r.request_id)
                        WHERE (r.tenant_id,r.principal_id,r.scope_kind,r.scope_id,r.operation,r.idempotency_key,
                               r.request_id,r.journal_event_id,r.fingerprint_retired_by,r.journal_window_start,
                               r.journal_occurred_at) =
                              (p.tenant_id,p.principal_id,p.scope_kind,p.scope_id,p.operation,p.idempotency_key,
                               p.request_id,p.journal_event_id,p.retirement_event,p.window_start,p.finished_at)
                          AND (k.principal_id,k.scope_kind,k.scope_id,k.operation,k.journal_event_id,k.retirement_event) =
                              (p.principal_id,p.scope_kind,p.scope_id,p.operation,p.journal_event_id,p.retirement_event)
                          AND r.status='COMMITTED' AND r.request_fingerprint IS NULL
                    ) OR EXISTS (
                        SELECT FROM ops.usage_journal j WHERE (j.tenant_id,j.operation_id)=(p.tenant_id,p.request_id)
                          AND (j.event_id,j.occurred_at,j.window_start,j.principal_id,j.operation,
                               j.request_fingerprint,j.fingerprint_retired_by) IS DISTINCT FROM
                              (p.journal_event_id,p.finished_at,p.window_start,p.principal_id,p.operation,
                               NULL::text,p.retirement_event)
                    ) OR EXISTS (
                        SELECT FROM control.usage_reservations u
                          WHERE (u.tenant_id,u.request_id)=(p.tenant_id,p.request_id)
                    ))
                )", &[],
    ).map_err(|_| fail("cannot read fenced retirement inventory"))?;
    if row.get::<_, bool>(2) {
        return Err(fail("committed retirement proof or settlement is missing"));
    }
    Ok(json!({
        "format": "humaux-erasure-retirement-ack/1",
        "cutover": cutover,
        "retirement_upto": row.get::<_, i64>(1),
        "proofs": row.get::<_, Value>(0),
    }))
}

pub(super) fn admit(args: &Args, output_root: &Path, expected: &Value) -> Result<Value> {
    let registry = existing_private_dir(Path::new(&args.required("--retirement-registry")?))?;
    let signer = signer_pin(args, "--retirement-signer", output_root, &registry)?;
    let filename = format!(
        "{}-{}-{}.cms",
        expected["cutover"][0].as_str().unwrap_or_default(),
        expected["cutover"][1],
        expected["retirement_upto"]
    );
    let signed = verified_document(
        &registry.join(filename),
        &signer,
        "fenced retirement acknowledgment missing",
        "retirement evidence signature refused",
    )?;
    if &signed != expected {
        return Err(fail(
            "signed retirement acknowledgment differs from the fenced cutover",
        ));
    }
    Ok(signed["proofs"].clone())
}

pub(super) fn verified_document(
    path: &Path,
    signer: &Path,
    unavailable: &str,
    invalid_signature: &str,
) -> Result<Value> {
    // dep: fs(retirement registry) — ADR-0121 D-E.1 keeps sealed evidence outside the export.
    let sealed = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| fail(unavailable))?;
    let meta = sealed
        .metadata()
        .map_err(|_| fail("cannot inspect retirement acknowledgment"))?;
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err(fail("invalid retirement acknowledgment file"));
    }
    // dep: subprocess(openssl) — CMS verifies against the explicit signer pin, ignoring embedded certificates.
    let verified = checked(
        tool("/usr/bin/openssl")
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-nointern",
                "-noverify",
                "-certfile",
            ])
            .arg(signer)
            .stdin(Stdio::from(sealed)),
        invalid_signature,
    )?;
    serde_json::from_slice(&verified.stdout).map_err(|_| fail("invalid signed recovery evidence"))
}

pub(super) fn signer_pin(
    args: &Args,
    flag: &str,
    output_root: &Path,
    registry: &Path,
) -> Result<PathBuf> {
    let signer = independent_file(&args.required(flag)?, output_root)?;
    if registry.starts_with(output_root) || signer.starts_with(registry) {
        return Err(fail(
            "recovery registry and signer must be independently pinned",
        ));
    }
    Ok(signer)
}

fn independent_file(path: &str, output_root: &Path) -> Result<PathBuf> {
    let path = Path::new(path);
    let canonical =
        fs::canonicalize(path).map_err(|_| fail("retirement signer pin unavailable"))?;
    if canonical != path
        || canonical.starts_with(output_root)
        || !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o022 == 0)
    {
        return Err(fail("retirement signer pin must be outside the export"));
    }
    Ok(canonical)
}

pub(super) fn stage(txn: &mut Transaction<'_>, proofs: &Value, records: &Value) -> Result<()> {
    // dep: PostgreSQL(role_migration_owner) — the exact-pair transition uses the existing owner guard.
    txn.batch_execute("SET LOCAL ROLE role_migration_owner")
        .map_err(|_| fail("cannot assume scratch retirement owner"))?;
    txn.query_one(
        "SELECT control.stage_scratch_retirements($1, $2)",
        &[proofs, records],
    )
    .map_err(|error| {
        let reason = match error.as_db_error().map(postgres::error::DbError::message) {
            Some("ERASURE_RETIREMENT_JOURNAL_UNPROVED") => "journal proof",
            Some("ERASURE_RETIREMENT_TARGET_UNPROVED") => "target proof",
            Some("ERASURE_RETIREMENT_PROOF_UNPROVED") => "retirement proof",
            Some("ERASURE_RETIREMENT_SETTLEMENT_UNPROVED") => "settlement proof",
            Some("ERASURE_RETIREMENT_PAIR_UNPROVED") => "pair proof",
            Some("ERASURE_RETIREMENT_OCCUPANCY_CONFLICT") => "occupancy proof",
            _ => "transaction refused",
        };
        fail(format!("scratch retirement evidence refused ({reason})"))
    })?;
    txn.batch_execute("RESET ROLE")
        .map_err(|_| fail("cannot leave scratch retirement owner"))
}
