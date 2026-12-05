//! `maintenance::dr_serve` — schedule the DR-01 scratch publication doors.
//! Depends-on: crates=[humaux-telemetry, serde, serde_json, tokio, uuid]; services=[HTTP(loopback)]; env=[];
//!   modules=[maintenance::deploy_check, maintenance::export, maintenance::main, maintenance::resident, telemetry::metrics]
//! Called-by: [maintenance::main]
//! Invariants: [one scheduler per export root; a pending candidate survives restart; only DR-01 installs VERIFIED]
//! Spec: ADR-0121 D-J

use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use humaux_maintenance::deploy_check;
use humaux_telemetry::metrics::Routes;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Args, Failure, Output, Result, export, resident};

const DAY: u64 = 86_400;
const EXPORT_AT: u64 = 30 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket: String,
    database: String,
    output_root: PathBuf,
    export_authority: String,
    publish_authority: String,
    approvals: PathBuf,
    recovery_registry: String,
    recovery_deployment: Uuid,
    inventory_signer: String,
    cutover_signer: String,
    retirement: Option<RetirementAuthority>,
    compose_json: PathBuf,
    running_evidence: PathBuf,
    project: String,
    release: String,
    metrics_addr: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementAuthority {
    registry: String,
    signer: String,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    slot: u64,
    generation: Uuid,
    manifest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    manifest_sha256: String,
    recovery_epoch: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    pending: Option<Pending>,
    verified_slot: Option<u64>,
    last_verified: u64,
    export_failed: bool,
    drift_slot: Option<u64>,
    drift_outcome: Option<String>,
}

fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    Ok(serde_json::from_reader(File::open(path)?)?)
}

fn state(dir: &Path) -> io::Result<State> {
    match read_json(&dir.join("state.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State {
            pending: None,
            verified_slot: None,
            last_verified: 0,
            export_failed: false,
            drift_slot: None,
            drift_outcome: None,
        }),
        other => other,
    }
}

fn save(dir: &Path, state: &State) -> io::Result<()> {
    let temporary = dir.join(".state.json");
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    serde_json::to_writer(&mut file, state)?;
    file.flush()?;
    file.sync_all()?;
    fs::rename(temporary, dir.join("state.json"))?;
    File::open(dir)?.sync_all()
}

fn receipt(stage: &str, code: u8, now: u64, detail: Value) {
    eprintln!(
        "{}",
        json!({"stage":stage,"exit":code,"unix_seconds":now,"detail":detail})
    );
}

fn now(clock: Option<&Path>) -> io::Result<u64> {
    if let Some(path) = clock {
        return read_json(path);
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

fn args(words: &[&str]) -> Args {
    Args(words.iter().map(|word| (*word).to_owned()).collect())
}

fn capture(cfg: &Config, slot: u64) -> Result<Pending> {
    let result = export::run(&args(&[
        "backup",
        "export",
        "--socket",
        &cfg.socket,
        "--database",
        &cfg.database,
        "--output-root",
        &cfg.output_root.to_string_lossy(),
        "--restricted-authority",
        &cfg.export_authority,
        "--scratch-publication",
    ]))?;
    let pending = || {
        let path = Path::new(result.receipt["candidate"].as_str()?);
        let name = path.file_name()?.to_str()?;
        if path.parent()? != cfg.output_root {
            return None;
        }
        Some(Pending {
            slot,
            generation: name.strip_suffix("-candidate")?.parse().ok()?,
            manifest_sha256: result.receipt["manifest_sha256"].as_str()?.to_owned(),
        })
    };
    pending()
        .filter(|_| result.receipt["outcome"] == "RESTRICTED_SEALED")
        .ok_or_else(|| Failure::Infra("unexpected DR-01 capture receipt".into()))
}

fn publish(cfg: &Config, pending: &Pending, approval: &Approval) -> Result<Output> {
    let mut publish = args(&[
        "backup",
        "publish",
        "--output-root",
        &cfg.output_root.to_string_lossy(),
        "--candidate",
        &cfg.output_root
            .join(format!("{}-candidate", pending.generation))
            .to_string_lossy(),
        "--manifest-pin",
        &approval.manifest_sha256,
        "--restricted-authority",
        &cfg.publish_authority,
        "--identity-source-socket",
        &cfg.socket,
        "--identity-source-database",
        &cfg.database,
        "--recovery-registry",
        &cfg.recovery_registry,
        "--recovery-deployment",
        &cfg.recovery_deployment.to_string(),
        "--recovery-epoch",
        &approval.recovery_epoch.to_string(),
        "--inventory-signer",
        &cfg.inventory_signer,
        "--cutover-signer",
        &cfg.cutover_signer,
    ]);
    if let Some(authority) = &cfg.retirement {
        publish.0.extend([
            "--retirement-registry".to_owned(),
            authority.registry.clone(),
            "--retirement-signer".to_owned(),
            authority.signer.clone(),
        ]);
    }
    export::publish(&publish, false)
}

fn export_due(
    cfg: &Config,
    dir: &Path,
    data: &mut State,
    slot: Option<u64>,
    at: u64,
) -> io::Result<()> {
    if data.pending.is_none() {
        let Some(slot) = slot.filter(|&slot| data.verified_slot.is_none_or(|done| slot > done))
        else {
            return Ok(());
        };
        match capture(cfg, slot) {
            Ok(pending) => {
                data.pending = Some(pending);
                save(dir, data)?;
                receipt("export", 0, at, json!(data.pending));
            }
            Err(error) => return record_failure(dir, data, "export", at, error),
        }
    }
    let pending = data.pending.as_ref().expect("capture or resume");
    let approval: Approval = match read_json::<Approval>(
        &cfg.approvals.join(format!("{}.json", pending.generation)),
    ) {
        Ok(approval) if approval.manifest_sha256 == pending.manifest_sha256 => approval,
        _ => {
            receipt(
                "publish",
                3,
                at,
                json!({"outcome":"HOLD","reason":"independent_approval_missing_or_mismatched","generation":pending.generation}),
            );
            return Ok(());
        }
    };
    let result = match publish(cfg, pending, &approval) {
        Ok(result) => result,
        Err(error) => return record_failure(dir, data, "publish", at, error),
    };
    let verified = !result.refused && result.receipt["outcome"] == "SCRATCH_PUBLISHED";
    data.export_failed = !verified;
    if verified {
        let marker = cfg
            .output_root
            .join(format!("{}-candidate", pending.generation))
            .join("VERIFIED");
        data.last_verified = fs::metadata(marker)?
            .modified()?
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        data.verified_slot = Some(pending.slot);
        data.pending = None;
    }
    save(dir, data)?;
    receipt("publish", if verified { 0 } else { 3 }, at, result.receipt);
    Ok(())
}

fn record_failure(
    dir: &Path,
    data: &mut State,
    stage: &str,
    at: u64,
    error: Failure,
) -> io::Result<()> {
    data.export_failed = true;
    save(dir, data)?;
    let (code, reason) = match error {
        Failure::Usage(reason) => (2, reason),
        Failure::Infra(reason) => (1, reason),
        Failure::Provisioning(_) => (1, "unexpected provisioning error".to_owned()),
    };
    receipt(stage, code, at, json!({"outcome":"FAILED","reason":reason}));
    Ok(())
}

fn tick(cfg: &Config, dir: &Path, at: u64) -> io::Result<()> {
    let lock = File::open(dir)?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            receipt("schedule", 3, at, json!({"outcome":"BUSY"}));
            return Ok(());
        }
        Err(TryLockError::Error(error)) => return Err(error),
    }
    match fs::remove_file(dir.join(".state.json")) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut data = state(dir)?;
    let today = at / DAY;
    let slot = if at % DAY >= EXPORT_AT {
        Some(today)
    } else if data.drift_slot.is_some() {
        today.checked_sub(1)
    } else {
        None
    };
    if let Some(slot) = slot.filter(|&slot| data.drift_slot.is_none_or(|done| slot > done)) {
        let (code, detail) = deploy_check::running_evidence(
            &cfg.compose_json,
            &cfg.running_evidence,
            &cfg.project,
            &cfg.release,
            at,
        );
        data.drift_slot = Some(slot);
        data.drift_outcome = detail["outcome"].as_str().map(str::to_owned);
        save(dir, &data)?;
        receipt("deploy-check --running", code, at, detail);
    }
    export_due(cfg, dir, &mut data, slot, at)
}

fn schedule_dir(cfg: &Config) -> io::Result<PathBuf> {
    if !cfg.database.starts_with("humaux_thread_ci_")
        || !cfg.project.starts_with("humaux-dr02-")
        || fs::canonicalize(&cfg.output_root)? != cfg.output_root
        || fs::metadata(&cfg.output_root)?.permissions().mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected isolated project, database and canonical private export root",
        ));
    }
    let dir = cfg.output_root.join(".dr-serve");
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => File::open(&cfg.output_root)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DR schedule directory",
        ));
    }
    Ok(dir)
}

fn metrics(dir: &Path) -> std::result::Result<String, String> {
    let data = state(dir).map_err(|e| format!("DR schedule state: {e}"))?;
    let mut body = format!(
        "# TYPE knowledge_export_last_verified_timestamp_seconds gauge\nknowledge_export_last_verified_timestamp_seconds {}\n\
         # TYPE knowledge_export_failed gauge\nknowledge_export_failed {}\n",
        data.last_verified,
        u8::from(data.export_failed),
    );
    if let Some(outcome @ ("PASS" | "DRIFT")) = data.drift_outcome.as_deref() {
        body.push_str(if outcome == "PASS" {
            "# TYPE dr_running_drift gauge\ndr_running_drift 0\n"
        } else {
            "# TYPE dr_running_drift gauge\ndr_running_drift 1\n"
        });
    }
    Ok(body)
}

pub(crate) async fn serve(args: &Args) -> Result<Output> {
    resident::refuse_owner_credentials()?;
    let mut latch = resident::Latch::install()?;
    let path = args.required("--config")?;
    let cfg: Arc<Config> = Arc::new(
        read_json(Path::new(&path)).map_err(|e| Failure::Usage(format!("DR config: {e}")))?,
    );
    let dir = schedule_dir(&cfg).map_err(|e| Failure::Usage(format!("DR schedule: {e}")))?;
    let clock = args.get("--scratch-clock").map(PathBuf::from);
    let _listener = cfg
        .metrics_addr
        .map(|addr| {
            let metrics_dir = dir.clone();
            let status_dir = dir.clone();
            let started = SystemTime::now();
            // dep: HTTP(loopback) — expose the isolated DR-02 metrics and status.
            resident::listen(
                "dr serve metrics_addr",
                addr,
                Routes {
                    metrics: Box::new(move || metrics(&metrics_dir)),
                    status: Box::new(move || {
                        let mut status = resident::status_document("dr-serve", started);
                        let data =
                            state(&status_dir).map_err(|e| format!("DR schedule state: {e}"))?;
                        status.insert("dr".to_owned(), json!(data));
                        Ok(json!(status).to_string())
                    }),
                },
            )
        })
        .transpose()?;
    let mut ticker = tokio::time::interval(match clock {
        Some(_) => Duration::from_millis(100),
        None => Duration::from_secs(30),
    });
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_at = None;
    loop {
        tokio::select! {
            biased;
            () = latch.wait() => break,
            _ = ticker.tick() => {}
        }
        let cfg = Arc::clone(&cfg);
        let (dir, clock) = (dir.clone(), clock.clone());
        last_at = tokio::task::spawn_blocking(move || {
            let at = now(clock.as_deref())?;
            tick(&cfg, &dir, at)?;
            if clock.is_some() && last_at != Some(at) {
                receipt("tick", 0, at, json!({"outcome":"EVALUATED"}));
            }
            Ok::<_, io::Error>(Some(at))
        })
        .await
        .map_err(|_| Failure::Infra("DR schedule worker failed".into()))?
        .map_err(|e| Failure::Infra(format!("DR schedule: {e}")))?;
    }
    Ok(Output::ok(json!({"outcome":"STOPPED"})))
}
