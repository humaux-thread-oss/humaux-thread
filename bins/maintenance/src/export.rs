//! `maintenance::export` — one-shot knowledge export rehearsal (DR-01a).
//! Depends-on: crates=[humaux-testkit, postgres, serde_json, toml, uuid]; services=[PostgreSQL(owner) r=[ops.schema_migrations, control.partition_registry, staging.contribution_candidates, control.deletion_requests, control.erasure_journal_v2, control.erasure_journal_v2_head, private.memory_records, private.memory_evidence] x=[control.partition_create_month, control.scratch_apply_identity, control.scratch_identity_checkpoint, control.scratch_identity_cutover, control.stage_scratch_erasure_checkpoint], PostgreSQL(role_migration_owner) x=[control.complete_scratch_erasure, control.prune_scratch_erasure_journal, control.scratch_erasure_copy_clear],
//!   PostgreSQL(role_maintenance) x=[control.replay_erasure_journal], subprocess(pg_dump), subprocess(pg_restore), subprocess(pg_ctl), subprocess(initdb), subprocess(humaux-maintenance), subprocess(sha256sum), subprocess(df)];
//!   env=[HUMAUX_TEST_PG_DSN, LC_ALL, PATH, PGCONNECT_TIMEOUT, PGDATABASE, PGHOST, PGPORT, PGUSER, TZ]; modules=[maintenance::export::recovery, maintenance::export::restricted, maintenance::export::retirement, maintenance::main]
//! Called-by: [maintenance::dr_serve, maintenance::export::recovery, maintenance::export::restricted, maintenance::export::retirement, maintenance::main]
//! Invariants: [source is explicitly synthetic and socket-only; scratch schema is rebuilt from the embedded migrations; publication follows fenced replay]
//! Spec: ADR-0121 D-D, D-E, D-F, D-I
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output as ChildOutput};
use std::time::Duration;

use postgres::{Client, Config, GenericClient, IsolationLevel, NoTls, Transaction};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Args, Failure, Output, Result};

mod recovery;
mod restricted;
mod retirement;

const CATALOG: &str = include_str!("../../../docs/architecture/backup_catalog.toml");
const DATABASE_MARKER: &str = "humaux-dr-01a-synthetic";
const EXCLUDED_DAILY_PARTITION: &str = "USAGE_JOURNAL";
const PG_VERSION: i32 = 190000;
const MIB: i64 = 1024 * 1024;

fn fail(message: impl Into<String>) -> Failure {
    Failure::Infra(message.into())
}

fn checked(command: &mut Command, stage: &str) -> Result<ChildOutput> {
    let output = command
        .output()
        .map_err(|_| fail(format!("{stage}: cannot execute")))?;
    if !output.status.success() {
        return Err(fail(format!("{stage}: exit {}", output.status)));
    }
    Ok(output)
}

fn tool(name: &str) -> Command {
    // dep: subprocess(df) — preflight the candidate and scratch storage.
    // dep: subprocess(sha256sum) — hash sealed candidate files.
    // dep: subprocess(initdb) — initialize a private scratch instance.
    // dep: subprocess(pg_ctl) — own the scratch postmaster lifetime.
    // dep: subprocess(humaux-maintenance) — apply the embedded migrations on scratch.
    // dep: subprocess(pg_restore) — check the TOC and restore into scratch.
    // dep: subprocess(pg_dump) — export fixture rows and the scratch schema.
    let mut cmd = Command::new(name);
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    cmd
}

fn pg_tool(name: &str, socket: &Path, database: &str) -> Command {
    let mut cmd = tool(name);
    cmd.env("PGHOST", socket)
        .env("PGDATABASE", database)
        .env("PGUSER", "postgres")
        .env("PGPORT", "5432")
        .env("PGCONNECT_TIMEOUT", "5");
    cmd
}

fn connect(socket: &Path, database: &str) -> Result<Client> {
    Config::new()
        .host_path(socket)
        .user("postgres")
        .dbname(database)
        .connect_timeout(Duration::from_secs(5))
        .connect(NoTls)
        .map_err(|_| fail("cannot connect to the isolated PostgreSQL socket"))
}

fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| fail("cannot create private directory"))
}

fn existing_private_dir(path: &Path) -> Result<PathBuf> {
    let path = path.canonicalize().map_err(|_| fail("directory missing"))?;
    let meta = fs::metadata(&path).map_err(|_| fail("cannot read directory metadata"))?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(fail("expected a private directory (0700)"));
    }
    Ok(path)
}

fn synthetic_source(socket: &Path, database: &str) -> Result<Client> {
    if !database
        .strip_prefix("humaux_thread_ci_")
        .is_some_and(identifier)
        || !fs::symlink_metadata(socket.join(".s.PGSQL.5432"))
            .is_ok_and(|meta| meta.file_type().is_socket())
    {
        return Err(fail(
            "isolated source socket and disposable database required",
        ));
    }
    let mut client = connect(socket, database)?;
    let row = client.query_one(
        "SELECT current_database(), current_setting('listen_addresses'),          current_setting('server_version_num')::int, r.rolsuper,          shobj_description(d.oid, 'pg_database')          FROM pg_database d CROSS JOIN pg_roles r          WHERE d.datname=current_database() AND r.rolname=current_user", &[],
    ).map_err(|_| fail("cannot inspect source identity"))?;
    if row.get::<_, String>(0) != database
        || !row.get::<_, String>(1).is_empty()
        || row.get::<_, i32>(2) != PG_VERSION
        || !row.get::<_, bool>(3)
        || row.get::<_, Option<String>>(4).as_deref() != Some(DATABASE_MARKER)
    {
        return Err(fail(
            "source must be explicitly marked synthetic, socket-only PG19.0 and connected as superuser",
        ));
    }
    Ok(client)
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn qualified(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(schema, table)| identifier(schema) && identifier(table))
}

fn catalog() -> Result<BTreeMap<String, Vec<String>>> {
    const CREDENTIAL_TABLES: &[&str] = &[
        "api_keys",
        "credential_pepper_state",
        "email_challenges",
        "email_change_requests",
        "oauth_authorization_codes",
        "oauth_client_registrations",
        "oauth_grants",
        "oauth_refresh_tokens",
        "password_credentials",
        "password_reset_challenges",
        "recovery_codes",
        "sessions",
        "team_invitations",
    ];
    let rows: toml::Table =
        toml::from_str(CATALOG).map_err(|_| fail("invalid embedded backup catalog"))?;
    if CREDENTIAL_TABLES.iter().any(|table| {
        rows.get(&format!("control.{table}"))
            .and_then(|entry| entry.get("class"))
            .and_then(toml::Value::as_str)
            != Some("EXCLUDED")
    }) {
        return Err(fail(
            "ordinary catalog admits a restricted or excluded credential relation",
        ));
    }
    let mut knowledge = BTreeMap::new();
    for (name, row) in rows {
        if !qualified(&name) {
            return Err(fail("invalid backup catalog table name"));
        }
        match row.get("class").and_then(toml::Value::as_str) {
            Some("EXCLUDED") => {}
            Some("KNOWLEDGE") => {
                let mut columns = Vec::new();
                if let Some(value) = row.get("set_null") {
                    for col in value
                        .as_array()
                        .ok_or_else(|| fail("invalid set_null list"))?
                    {
                        let col = col
                            .as_str()
                            .filter(|col| identifier(col))
                            .ok_or_else(|| fail("invalid set_null column"))?;
                        columns.push(col.to_owned());
                    }
                }
                knowledge.insert(name, columns);
            }
            _ => return Err(fail("unknown backup catalog classification")),
        }
    }
    Ok(knowledge)
}

fn counts(
    db: &mut impl GenericClient,
    tables: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, i64>> {
    tables
        .keys()
        .map(|name| {
            db.query_one(&format!("SELECT count(*) FROM {name}"), &[])
                .map(|row| (name.clone(), row.get(0)))
                .map_err(|_| fail(format!("cannot count {name}")))
        })
        .collect()
}

fn sha256(path: &Path) -> Result<String> {
    let file = fs::File::open(path).map_err(|_| fail("cannot open export file"))?;
    let output = checked(tool("sha256sum").stdin(file), "sha256sum")?;
    let digest = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| fail("invalid SHA-256 output"))?;
    Ok(digest.to_owned())
}

fn admit_disk(source: &mut impl GenericClient, root: &Path) -> Result<()> {
    let bytes: i64 = source
        .query_one("SELECT pg_database_size(current_database())", &[])
        .map_err(|_| fail("cannot estimate fixture disk usage"))?
        .get(0);
    if !(1..=128 * MIB).contains(&bytes) {
        return Err(fail("DR-01a supports synthetic fixtures up to 128 MiB"));
    }
    // This floor applies even when candidate and scratch share one filesystem.
    let required = 3 * bytes + 256 * MIB;
    for path in [root, Path::new("/tmp")] {
        let output = checked(
            tool("df").args(["-Pk", "--"]).arg(path),
            "fixture disk headroom",
        )?;
        let available_kib: i64 = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(|s| s.lines().nth(1))
            .and_then(|line| line.split_whitespace().nth(3))
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| fail("cannot read fixture disk headroom"))?;
        if available_kib < required / 1024 {
            return Err(fail(
                "insufficient disk headroom for dump and scratch PostgreSQL",
            ));
        }
    }
    Ok(())
}

fn inventory(dump: &Path) -> Result<BTreeMap<String, (u64, String)>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dump).map_err(|_| fail("cannot enumerate dump"))? {
        let entry = entry.map_err(|_| fail("cannot read dump entry"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| fail("non-UTF8 dump filename"))?;
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|_| fail("cannot inspect dump entry"))?;
        if !meta.is_file()
            || !(name == "toc.dat"
                || name
                    .strip_suffix(".dat.zst")
                    .or_else(|| name.strip_suffix(".dat"))
                    .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())))
        {
            return Err(fail("unexpected dump file"));
        }
        files.insert(name, (meta.len(), sha256(&entry.path())?));
    }
    if !files.contains_key("toc.dat") {
        return Err(fail("dump has no toc.dat"));
    }
    Ok(files)
}

#[derive(Default)]
struct TocScope {
    tables: BTreeSet<String>,
    owned_sequences: BTreeSet<String>,
}

fn toc_scope(
    db: &mut impl GenericClient,
    tables: &BTreeMap<String, Vec<String>>,
) -> Result<TocScope> {
    let mut scope = TocScope::default();
    for name in tables.keys() {
        let rows = db
            .query(
                "WITH RECURSIVE tree(oid) AS (
                 SELECT $1::text::regclass::oid
                 UNION SELECT i.inhrelid FROM pg_inherits i JOIN tree ON i.inhparent=tree.oid
             ),
             relations(oid, is_sequence) AS (
                 SELECT c.oid, false FROM tree JOIN pg_class c USING (oid) WHERE c.relkind='r'
                 UNION
                 SELECT seq.oid, true FROM tree
                   JOIN pg_depend dep ON dep.refobjid=tree.oid
                   JOIN pg_class seq ON seq.oid=dep.objid AND seq.relkind='S'
                 WHERE dep.classid='pg_class'::regclass AND dep.refclassid='pg_class'::regclass
                   AND dep.refobjsubid>0 AND dep.deptype IN ('a','i')
             )
             SELECT n.nspname || '.' || c.relname, is_sequence
             FROM relations JOIN pg_class c USING (oid)
             JOIN pg_namespace n ON n.oid=c.relnamespace",
                &[name],
            )
            .map_err(|_| fail(format!("cannot inspect data relations of {name}")))?;
        for row in rows {
            let relation = row.get::<_, String>(0);
            if row.get::<_, bool>(1) {
                scope.owned_sequences.insert(relation);
            } else {
                scope.tables.insert(relation);
            }
        }
    }
    Ok(scope)
}

fn check_toc(dump: &Path, expected: &TocScope) -> Result<()> {
    let output = checked(
        tool("pg_restore").arg("--list").arg(dump),
        "pg_restore --list",
    )?;
    let toc = std::str::from_utf8(&output.stdout).map_err(|_| fail("invalid dump TOC"))?;
    let mut tables = BTreeSet::new();
    let mut sequences = BTreeSet::new();
    for line in toc
        .lines()
        .filter(|line| !line.starts_with(';') && !line.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            [_, _, _, "TABLE", "DATA", schema, table, _] => {
                if !tables.insert(format!("{schema}.{table}")) {
                    return Err(fail("duplicate data relation in dump TOC"));
                }
            }
            [_, _, _, "SEQUENCE", "SET", schema, sequence, _] => {
                let name = format!("{schema}.{sequence}");
                if !expected.owned_sequences.contains(&name) || !sequences.insert(name) {
                    return Err(fail("dump TOC includes an unexpected sequence"));
                }
            }
            _ => return Err(fail("dump TOC includes an unsupported entry")),
        }
    }
    if tables != expected.tables {
        return Err(fail("dump TOC differs from catalog data relations"));
    }
    Ok(())
}

fn catalog_digest(root: &Path) -> Result<String> {
    let path = root.join("catalog.toml");
    fs::write(&path, CATALOG).map_err(|_| fail("cannot write effective backup catalog"))?;
    sha256(&path)
}

struct Directory(PathBuf);

struct Candidate {
    path: PathBuf,
    keep: bool,
}

impl Drop for Candidate {
    fn drop(&mut self) {
        if !self.keep && fs::remove_dir_all(&self.path).is_err() {
            eprintln!("DR-01a failed candidate cleanup failed");
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        if !self.0.join("data/postmaster.pid").exists() && fs::remove_dir_all(&self.0).is_err() {
            eprintln!("DR-01a temporary directory cleanup failed");
        }
    }
}

fn hold(reason: impl Into<String>) -> Output {
    Output {
        refused: true,
        ..Output::ok(json!({"outcome":"HOLD","reason":reason.into()}))
    }
}

fn selected_generation(path: &Path) -> Option<Uuid> {
    let name = path.to_str()?.strip_suffix("-candidate")?;
    let id = name.parse::<Uuid>().ok()?;
    (!id.is_nil() && id.to_string() == name).then_some(id)
}

fn current(root: &Path) -> Result<Option<Uuid>> {
    match fs::read_link(root.join("current")) {
        Ok(target) => selected_generation(&target)
            .map(Some)
            .ok_or_else(|| fail("invalid scratch current pointer")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(fail("invalid scratch current pointer")),
    }
}

pub(crate) fn publish(args: &Args, restore: bool) -> Result<Output> {
    let result = publish_checked(args, restore);
    match result {
        Err(Failure::Infra(reason) | Failure::Usage(reason)) => Ok(hold(reason)),
        other => other,
    }
}

fn publish_checked(args: &Args, restore: bool) -> Result<Output> {
    if !restore && args.0.len() == 2 {
        return Ok(hold(
            "B7/M19-9: independent manifest pin and source cutover proof required",
        ));
    }
    let root = existing_private_dir(Path::new(&args.required("--output-root")?))?;
    let lock = File::open(&root).map_err(|_| fail("cannot open scratch export root"))?;
    lock.try_lock()
        .map_err(|_| fail("scratch publication is busy"))?;
    let path = PathBuf::from(args.required(if restore { "--from" } else { "--candidate" })?);
    let generation = path
        .file_name()
        .and_then(|name| selected_generation(Path::new(name)))
        .filter(|_| path.parent() == Some(root.as_path()))
        .ok_or_else(|| fail("expected a generation directly inside the scratch export root"))?;
    let active = current(&root)?;
    if restore && active != Some(generation) {
        return Err(fail("scratch restore requires the current generation"));
    }
    if existing_private_dir(&path)? != path {
        return Err(fail("invalid scratch candidate path"));
    }
    let marker = path.join("VERIFIED");
    let pin = if restore || active == Some(generation) {
        fs::read_to_string(&marker).map_err(|_| fail("current generation lacks a VERIFIED pin"))?
    } else {
        args.required("--manifest-pin")?
    };
    if sha256(&path.join("manifest.json"))? != pin {
        return Err(fail("independent manifest pin differs"));
    }
    let mut source =
        open_identity_source(args)?.ok_or_else(|| fail("missing fenced cutover source"))?;
    let mut fence = source
        .transaction()
        .map_err(|_| fail("cannot fence erasure confirmations"))?;
    let replay = Replay::capture(&mut fence, args, &root)?;
    replay.recovery.admit_candidate(
        generation,
        &pin,
        &publication_backup(&path, &load_manifest(&path)?)?,
    )?;
    let manifest = check_restricted(args, &path, Some(&mut fence), Some(&replay))?;
    if sha256(&path.join("manifest.json"))? != pin {
        return Err(fail(
            "independently pinned manifest changed during scratch replay",
        ));
    }
    if args.0.iter().any(|word| word == "--prune-replay") || replay.completion.is_some() {
        if !restore || replay.recovery.checkpoint.is_null() {
            return Err(fail(
                "completion and pruning require a VERIFIED current candidate and an authenticated archive",
            ));
        }
        return finish_recovery(args, &root, generation, &replay, fence);
    }
    if !restore && active != Some(generation) {
        let predecessor: Option<Uuid> =
            serde_json::from_value(manifest["scratch_predecessor"].clone())
                .map_err(|_| fail("invalid scratch publication predecessor"))?;
        if predecessor != active {
            return Err(fail("scratch publication predecessor changed"));
        }
        mark_verified(&path, &marker, &pin)?;
        let next = root.join(format!(".current-{generation}"));
        if !fs::read_link(&next)
            .is_ok_and(|target| Some(target.as_path()) == path.file_name().map(Path::new))
        {
            symlink(path.file_name().unwrap(), &next)
                .map_err(|_| fail("cannot stage scratch current pointer"))?;
        }
        fs::rename(&next, root.join("current"))
            .map_err(|_| fail("cannot switch scratch current pointer"))?;
    }
    lock.sync_all()
        .map_err(|_| fail("cannot sync scratch current pointer"))?;
    Ok(Output::ok(json!({
        "outcome":if restore {"SCRATCH_RESTORED"} else {"SCRATCH_PUBLISHED"},
        "generation":generation, "erasure_replay":"ERASURE_REPLAY_VERIFIED"
    })))
}

fn finish_recovery(
    args: &Args,
    root: &Path,
    generation: Uuid,
    replay: &Replay,
    mut fence: Transaction<'_>,
) -> Result<Output> {
    let recovery = &replay.recovery;
    let sources = existing_private_dir(Path::new(&args.required("--recovery-source-root")?))?;
    let source_lock = File::open(&sources).map_err(|_| fail("cannot fence recovery sources"))?;
    source_lock
        .try_lock_shared()
        .map_err(|_| fail("recovery source registration is changing"))?;
    recovery.prove_all(root, &sources, generation, &mut fence)?;
    for older in recovery.other_artifacts(generation)? {
        let candidate = root.join(format!("{older}-candidate"));
        let candidate_args = replay_artifact_args(args, older)?;
        let candidate_manifest = load_manifest(&candidate)?;
        let digest = sha256(&candidate.join("manifest.json"))?;
        recovery.admit_candidate(
            older,
            &digest,
            &publication_backup(&candidate, &candidate_manifest)?,
        )?;
        check_restricted(&candidate_args, &candidate, Some(&mut fence), Some(replay))?;
        if sha256(&candidate.join("manifest.json"))? != digest {
            return Err(fail(
                "supported recovery artifact changed during scratch replay",
            ));
        }
    }
    recovery.prove_all(root, &sources, generation, &mut fence)?;
    let result = if let Some(request) = replay.completion {
        replay.complete(&mut fence, request)?
    } else {
        json!({"outcome":"SCRATCH_PRUNED","removed":replay.prune(&mut fence)?})
    };
    fence
        .commit()
        .map_err(|_| fail("cannot commit scratch recovery action"))?;
    Ok(Output::ok(result))
}

fn replay_artifact_args(args: &Args, generation: Uuid) -> Result<Args> {
    let mut artifact_args = args.0.clone();
    let flag = artifact_args
        .iter()
        .position(|arg| arg == "--restricted-authority")
        .ok_or_else(|| fail("restricted restore authority missing"))?;
    let grants = args.required("--recovery-authorities")?;
    artifact_args[flag + 1] = Path::new(&grants)
        .join(generation.to_string())
        .to_str()
        .ok_or_else(|| fail("invalid supported generation authority path"))?
        .to_owned();
    Ok(Args(artifact_args))
}

fn load_manifest(path: &Path) -> Result<Value> {
    serde_json::from_slice(
        &fs::read(path.join("manifest.json"))
            .map_err(|_| fail("cannot read candidate manifest"))?,
    )
    .map_err(|_| fail("invalid candidate manifest"))
}

fn sync_path(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| fail("cannot sync scratch export"))
}

fn mark_verified(path: &Path, marker: &Path, pin: &str) -> Result<()> {
    for name in inventory(&path.join("dump"))?.keys() {
        sync_path(&path.join("dump").join(name))?;
    }
    for name in [
        "manifest.json",
        "catalog.toml",
        "restricted/credentials.enc",
        "dump",
        "restricted",
    ] {
        sync_path(&path.join(name))?;
    }
    let temporary = path.join(format!(".verified-{}", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| fail("cannot stage scratch VERIFIED pin"))?;
    file.write_all(pin.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| fail("cannot sync scratch VERIFIED pin"))?;
    fs::rename(&temporary, marker).map_err(|_| fail("cannot install scratch VERIFIED pin"))?;
    sync_path(path)
}

pub(crate) fn run(args: &Args) -> Result<Output> {
    let socket = existing_private_dir(Path::new(&args.required("--socket")?))?;
    let root = existing_private_dir(Path::new(&args.required("--output-root")?))?;
    let database = args.required("--database")?;
    let mut source = synthetic_source(&socket, &database)?;
    let tables = catalog()?;
    admit_disk(&mut source, &root)?;
    let authority = args
        .0
        .iter()
        .any(|arg| arg == "--restricted-authority")
        .then(|| {
            restricted::ExportAuthority::acquire(&args.required("--restricted-authority")?, &root)
        })
        .transpose()?;
    let publication = args.0.iter().any(|arg| arg == "--scratch-publication");
    if publication && authority.is_none() {
        return Err(fail("scratch publication requires restricted authority"));
    }
    let _publication_lock = if publication {
        let lock = File::open(&root).map_err(|_| fail("cannot open scratch export root"))?;
        lock.try_lock()
            .map_err(|_| fail("scratch publication is busy"))?;
        Some(lock)
    } else {
        None
    };
    let predecessor = publication.then(|| current(&root)).transpose()?;
    export_snapshot(
        &socket,
        &root,
        &database,
        &mut source,
        &tables,
        authority,
        predecessor,
    )
}

fn export_snapshot(
    socket: &Path,
    root: &Path,
    database: &str,
    source: &mut Client,
    tables: &BTreeMap<String, Vec<String>>,
    authority: Option<restricted::ExportAuthority>,
    predecessor: Option<Option<Uuid>>,
) -> Result<Output> {
    let generation = Uuid::new_v4();
    let candidate = root.join(format!("{generation}-candidate"));
    private_dir(&candidate)?;
    let cleanup = Candidate {
        path: candidate.clone(),
        keep: false,
    };
    let dump = candidate.join("dump");

    // dep: PostgreSQL(owner) — hold counts and dump under the same exported snapshot.
    let mut txn = source
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(authority.is_none())
        .start()
        .map_err(|_| fail("cannot start snapshot transaction"))?;
    let identity_checkpoint = authority
        .as_ref()
        .map(|authority| {
            authority.lock_epoch(&mut txn)?;
            capture_identity_checkpoint(&mut txn)
        })
        .transpose()?;
    let erasure_checkpoint = predecessor
        .map(|prior| journal_head(&mut txn).map(|head| (prior, head)))
        .transpose()?;
    let snapshot: String = txn
        .query_one("SELECT pg_export_snapshot()", &[])
        .map_err(|_| fail("cannot export snapshot"))?
        .get(0);
    let versions = migrations(&mut txn)?;
    let expected = counts(&mut txn, tables)?;
    let toc = toc_scope(&mut txn, tables)?;
    txn.batch_execute("SET LOCAL timezone = 'UTC'")
        .map_err(|_| fail("cannot set the partition inventory timezone"))?;
    let months = partition_months(&mut txn)?;
    let projection = authority
        .as_ref()
        .map(|authority| authority.capture(&mut txn))
        .transpose()?;
    dump_snapshot(socket, database, &dump, &snapshot, tables)?;
    let files = inventory(&dump)?;
    check_toc(&dump, &toc)?;
    if inventory(&dump)? != files {
        return Err(fail("export digest or size differs"));
    }
    let mut manifest = json!({
        "format": if authority.is_some() {"humaux-knowledge-candidate/2"} else {"humaux-knowledge-candidate/1"},
        "publication": "HOLD",
        "pg_version": PG_VERSION,
        "schema_version": versions.last().map(|(version, _)| version),
        "catalog_sha256": catalog_digest(&candidate)?,
        "tables": expected,
        "partition_months": months,
        "files": manifest_files(&files),
    });
    if let Some((authority, projection)) = authority.zip(projection) {
        manifest["migrations"] = json!(versions);
        manifest["identity_checkpoint"] = json!(identity_checkpoint);
        if let Some((predecessor, checkpoint)) = erasure_checkpoint {
            manifest["erasure_checkpoint"] = json!(checkpoint);
            manifest["scratch_predecessor"] = json!(predecessor);
            manifest["scratch_export_root"] = json!(root);
        }
        let descriptor = authority.seal(projection, generation, &manifest, &candidate)?;
        manifest["restricted"] = json!(descriptor);
        txn.commit()
            .map_err(|_| fail("cannot close snapshot transaction"))?;
        return finish_candidate(cleanup, &manifest, "RESTRICTED_SEALED");
    }
    txn.commit()
        .map_err(|_| fail("cannot close snapshot transaction"))?;
    scratch_check(
        &dump,
        &versions,
        &months,
        tables,
        &expected,
        None,
        (None, None),
    )?;
    if inventory(&dump)? != files {
        return Err(fail("export changed during the scratch check"));
    }
    finish_candidate(cleanup, &manifest, "SCRATCH_CHECKED")
}

fn dump_snapshot(
    socket: &Path,
    database: &str,
    dump: &Path,
    snapshot: &str,
    tables: &BTreeMap<String, Vec<String>>,
) -> Result<()> {
    let mut pg_dump = pg_tool("pg_dump", socket, database);
    pg_dump
        .args([
            "--format=directory",
            "--compress=zstd:3",
            "--data-only",
            "--no-large-objects",
            "--strict-names",
            "--no-password",
        ])
        .arg(format!("--snapshot={snapshot}"))
        .arg("--file")
        .arg(dump);
    for name in tables.keys() {
        pg_dump.arg(format!("--table-and-children={name}"));
    }
    checked(&mut pg_dump, "pg_dump").map(|_| ())
}

fn capture_identity_checkpoint(txn: &mut Transaction<'_>) -> Result<(Uuid, i64)> {
    let checkpoint = txn
        .query_one(
            "SELECT generation, record_no FROM control.scratch_identity_checkpoint()",
            &[],
        )
        .map_err(|_| fail("cannot capture the source identity journal checkpoint"))?;
    Ok((checkpoint.get(0), checkpoint.get(1)))
}

fn manifest_files(files: &BTreeMap<String, (u64, String)>) -> Vec<Value> {
    files.iter().map(|(path, (bytes, sha256))|
        json!({"path":format!("dump/{path}"),"bytes":bytes,"sha256":sha256})).collect()
}

fn finish_candidate(mut cleanup: Candidate, manifest: &Value, outcome: &str) -> Result<Output> {
    let candidate = &cleanup.path;
    let path = candidate.join("manifest.json");
    fs::write(&path, manifest.to_string()).map_err(|_| fail("cannot write candidate manifest"))?;
    let manifest_sha256 = sha256(&path)?;
    cleanup.keep = true;
    Ok(Output::ok(json!({"outcome":outcome,"publication":"HOLD",
        "candidate":candidate,"manifest_sha256":manifest_sha256})))
}

pub(crate) fn verify_restricted(args: &Args) -> Result<Output> {
    let path = PathBuf::from(args.required("--candidate")?);
    let mut source = open_identity_source(args)?;
    let mut fence = source
        .as_mut()
        .map(Client::transaction)
        .transpose()
        .map_err(|_| fail("cannot fence the source identity journal"))?;
    let manifest = check_restricted(args, &path, fence.as_mut(), None)?;
    Ok(Output::ok(json!({
        "outcome":"RESTRICTED_SCRATCH_CHECKED", "publication":"HOLD",
        "identity_cutover":manifest["identity_cutover"]
    })))
}

type JournalHead = (Uuid, i64, Vec<u8>);

fn journal_head(db: &mut impl GenericClient) -> Result<JournalHead> {
    let row = db.query_one(
        "SELECT generation, record_no, record_sha256 FROM control.erasure_journal_v2_head WHERE singleton",
        &[],
    ).map_err(|_| fail("missing authoritative erasure journal checkpoint"))?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

struct Replay {
    cutover: JournalHead,
    confirmations: Vec<Uuid>,
    records: Value,
    retirements: Option<Value>,
    recovery: recovery::Recovery,
    completion: Option<Uuid>,
}

fn confirmation_fence(source: &mut Transaction<'_>) -> Result<()> {
    source.batch_execute(
        "LOCK TABLE control.deletion_requests, control.erasure_journal_v2_head IN SHARE MODE NOWAIT"
    ).map_err(|_| fail("cannot fence erasure confirmations"))
}

pub(crate) fn retirement_cutover(args: &Args) -> Result<Output> {
    let mut source =
        open_identity_source(args)?.ok_or_else(|| fail("missing fenced cutover source"))?;
    let mut fence = source
        .transaction()
        .map_err(|_| fail("cannot fence retirement cutover"))?;
    confirmation_fence(&mut fence)?;
    let head = journal_head(&mut fence)?;
    Ok(Output::ok(retirement::capture(&mut fence, &head)?))
}

impl Replay {
    fn capture(source: &mut Transaction<'_>, args: &Args, root: &Path) -> Result<Self> {
        confirmation_fence(source)?;
        let cutover = journal_head(source)?;
        let inventory = source.query_one(
            "SELECT COALESCE(array_agg(deletion_request_id ORDER BY deletion_request_id), ARRAY[]::uuid[]),
                    COALESCE(bool_or(scope_kind = 'EVIDENCE_CLOSURE'), false)
             FROM control.deletion_requests WHERE logical_deleted_at IS NOT NULL",
            &[],
        ).map_err(|_| fail("missing authoritative confirmation inventory"))?;
        let retirements = if inventory.get::<_, bool>(1)
            || args.get("--retirement-registry").is_some()
            || args.get("--retirement-signer").is_some()
        {
            let expected = retirement::capture(source, &cutover)?;
            Some(retirement::admit(args, root, &expected)?)
        } else {
            None
        };
        let online = source
            .query_one(
                "SELECT COALESCE(jsonb_agg(to_jsonb(j) ORDER BY record_no), '[]'::jsonb)
             FROM control.erasure_journal_v2 j",
                &[],
            )
            .map_err(|_| fail("missing authoritative erasure journal records"))?
            .get(0);
        let confirmations = inventory.get::<_, Vec<Uuid>>(0);
        let recovery = recovery::Recovery::read(args, root, &cutover, &confirmations)?;
        let records = recovery.reconstruct(online)?;
        let completion = args
            .get("--complete-erasure")
            .map(|request| Uuid::parse_str(&request))
            .transpose()
            .map_err(|_| fail("invalid completion request identity"))?;
        Ok(Self {
            cutover,
            confirmations,
            records,
            retirements,
            recovery,
            completion,
        })
    }

    fn apply(&self, db: &mut Client, backup: &JournalHead) -> Result<()> {
        let mut txn = db
            .transaction()
            .map_err(|_| fail("cannot start scratch erasure replay"))?;
        if let Some(request) = self.completion {
            let targets = self
                .records
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["request_id"] == json!(request))
                .map(|row| &row["typed_targets"])
                .ok_or_else(|| fail("DURABLE_JOURNAL: request is absent from the fenced chain"))?;
            // dep: PostgreSQL(role_migration_owner) — inspect the protected snapshot before replay.
            txn.batch_execute("SET LOCAL ROLE role_migration_owner")
                .map_err(|_| fail("cannot assume scratch census owner"))?;
            let row = txn
                .query_one(
                    "SELECT control.scratch_erasure_copy_clear($1,$2)",
                    &[&request, targets],
                )
                .map_err(|_| fail("EFFECTIVE_COPY_CLEARANCE: scratch census unavailable"))?;
            if !row.get::<_, bool>(0) {
                return Err(fail(
                    "EFFECTIVE_COPY_CLEARANCE: a supported snapshot contains authorized payload",
                ));
            }
            txn.batch_execute("RESET ROLE")
                .map_err(|_| fail("cannot leave scratch census role"))?;
        }
        txn.query_one(
            "SELECT control.stage_scratch_erasure_checkpoint($1, $2, $3, $4, $5, $6, $7)",
            &[
                &backup.0,
                &backup.1,
                &backup.2,
                &self.cutover.0,
                &self.cutover.1,
                &self.cutover.2,
                &self.confirmations,
            ],
        )
        .map_err(|_| fail("cannot stage independent scratch erasure checkpoints"))?;
        if let Some(proofs) = &self.retirements {
            retirement::stage(&mut txn, proofs, &self.records)?;
        }
        // dep: PostgreSQL(role_maintenance) — ADR-0121 D-E replays with the production door's role.
        txn.batch_execute("SET LOCAL ROLE role_maintenance")
            .map_err(|_| fail("cannot assume scratch maintenance role"))?;
        let row = txn
            .query_one(
                "SELECT control.replay_erasure_journal($1)",
                &[&self.records],
            )
            .map_err(|error| match error.as_db_error().map(|e| e.message()) {
                Some("ERASURE_REPLAY_JOURNAL_UNPROVED") => {
                    fail("journal chain or confirmation inventory is unproved")
                }
                Some("ERASURE_REPLAY_SNAPSHOT_UNPROVED") => {
                    fail("snapshot erasure confirmations or ledger are unproved")
                }
                Some("ERASURE_REPLAY_TARGET_UNPROVED") => {
                    fail("erasure replay target binding is unproved")
                }
                Some("ERASURE_REPLAY_CENSUS_UNPROVED") => fail("erasure replay census is unproved"),
                _ => fail("scratch erasure replay refused"),
            })?;
        if row.get::<_, String>(0) != "ERASURE_REPLAY_VERIFIED" {
            return Err(fail("missing successful erasure replay proof"));
        }
        txn.batch_execute("RESET ROLE")
            .map_err(|_| fail("cannot leave scratch replay role"))?;
        self.recovery.prove_snapshot_ledger(&mut txn)?;
        txn.commit()
            .map_err(|_| fail("cannot commit scratch erasure replay"))
    }

    fn prune(&self, txn: &mut Transaction<'_>) -> Result<i64> {
        let recovery = &self.recovery;
        let through = recovery.checkpoint["through"]
            .as_i64()
            .ok_or_else(|| fail("invalid pruning ordinal"))?;
        let head = recovery.checkpoint["head"]
            .as_str()
            .ok_or_else(|| fail("invalid checkpoint digest"))?;
        // dep: PostgreSQL(role_migration_owner) — the 0339 cleanup door requires the scratch owner.
        txn.batch_execute("SET LOCAL ROLE role_migration_owner")
            .map_err(|_| fail("cannot assume scratch pruning owner"))?;
        txn.query_one(
            "SELECT control.prune_scratch_erasure_journal($1,$2,$3,$4,$5::text::bytea,$6)",
            &[
                &self.records,
                &self.confirmations,
                &self.cutover.0,
                &through,
                &head,
                &recovery.ledger,
            ],
        )
        .map(|row| row.get(0))
        .map_err(|error| {
            fail(format!(
                "scratch pruning refused: {}",
                error
                    .as_db_error()
                    .map_or("transaction failed", postgres::error::DbError::message)
            ))
        })
    }

    fn complete(&self, txn: &mut Transaction<'_>, request: Uuid) -> Result<Value> {
        let recovery = &self.recovery;
        let row = txn
            .query_opt(
                "SELECT tenant_id::text, encode(manifest_hash,'hex'),
                        scope_kind = 'EVIDENCE_CLOSURE' AND confirm_token_id IS NOT NULL
                        AND logical_deleted_at IS NOT NULL AND completed_at IS NULL
                 FROM control.deletion_requests WHERE deletion_request_id=$1",
                &[&request],
            )
            .map_err(|_| fail("cannot inspect frozen completion request"))?
            .ok_or_else(|| fail("completion request is absent"))?;
        let tenant: String = row.get(0);
        let manifest = row
            .get::<_, Option<String>>(1)
            .ok_or_else(|| fail("COMMITTED_CONFIRMATION: frozen manifest absent"))?;
        let pending_closure: bool = row.get(2);
        let restore = recovery.inventory_digest();
        let clearance = recovery.completion_witness(request, &manifest, "copy-clearance")?;
        let drain = recovery.completion_witness(request, &manifest, "work-drain")?;
        // dep: PostgreSQL(role_migration_owner) — the 0339 receipt commits as the scratch owner.
        txn.batch_execute("SET LOCAL ROLE role_migration_owner")
            .map_err(|_| fail("cannot assume scratch completion owner"))?;
        txn.query_one(
            "SELECT set_config('humaux.tenant_id',$1,true),
                    CASE WHEN $2 THEN set_config('humaux.evidence_purge_request',$3::uuid::text,true) END",
            &[&tenant, &pending_closure, &request],
        )
        .map_err(|_| fail("cannot select completion tenant"))?;
        txn.query_one(
            "SELECT control.complete_scratch_erasure($1,$2,$3,
                decode($4,'hex'),decode($5,'hex'),decode($6,'hex'))",
            &[
                &request,
                &self.records,
                &self.confirmations,
                &restore,
                &clearance,
                &drain,
            ],
        )
        .map(|row| row.get(0))
        .map_err(|error| {
            fail(format!(
                "scratch completion refused: {}",
                error
                    .as_db_error()
                    .map_or("transaction failed", postgres::error::DbError::message)
            ))
        })
    }
}

fn check_restricted(
    args: &Args,
    path: &Path,
    fence: Option<&mut Transaction<'_>>,
    replay: Option<&Replay>,
) -> Result<Value> {
    let candidate = existing_private_dir(path)?;
    if path != candidate {
        return Err(fail("expected an absolute candidate path without symlinks"));
    }
    let generation = candidate
        .file_name()
        .and_then(|name| selected_generation(Path::new(name)))
        .ok_or_else(|| fail("invalid selected candidate generation"))?;
    let mut manifest: Value = serde_json::from_slice(
        &fs::read(candidate.join("manifest.json"))
            .map_err(|_| fail("cannot read candidate manifest"))?,
    )
    .map_err(|_| fail("invalid candidate manifest"))?;
    if replay.is_none() && manifest.get("erasure_checkpoint").is_some() {
        return Err(fail(
            "scratch publication candidates require pinned publication or current-only restore",
        ));
    }
    let descriptor = manifest
        .as_object_mut()
        .and_then(|m| m.remove("restricted"))
        .ok_or_else(|| fail("missing restricted envelope descriptor"))?;
    let descriptor = serde_json::from_value(descriptor)
        .map_err(|_| fail("invalid restricted envelope descriptor"))?;
    if manifest["format"] != "humaux-knowledge-candidate/2"
        || manifest["pg_version"] != PG_VERSION
        || manifest["publication"] != "HOLD"
    {
        return Err(fail("unsupported restricted candidate format"));
    }
    let admission = restricted::open(
        &args.required("--restricted-authority")?,
        &candidate,
        generation,
        &manifest,
        descriptor,
    )?;
    let catalog_path = candidate.join("catalog.toml");
    if fs::read(&catalog_path).ok().as_deref() != Some(CATALOG.as_bytes())
        || manifest["catalog_sha256"] != sha256(&catalog_path)?
    {
        return Err(fail("candidate catalog differs from the release"));
    }
    let tables = catalog()?;
    let versions = serde_json::from_value::<Vec<(String, String)>>(manifest["migrations"].clone())
        .map_err(|_| fail("invalid candidate migrations"))?;
    let months =
        serde_json::from_value::<Vec<(String, String)>>(manifest["partition_months"].clone())
            .map_err(|_| fail("invalid candidate partitions"))?;
    let expected = serde_json::from_value(manifest["tables"].clone())
        .map_err(|_| fail("invalid candidate counts"))?;
    let dump = candidate.join("dump");
    let files = inventory(&dump)?;
    if manifest["files"] != json!(manifest_files(&files)) {
        return Err(fail("ordinary dump differs from authenticated manifest"));
    }
    let replay = replay
        .map(|proof| publication_backup(&candidate, &manifest).map(|backup| (proof, backup)))
        .transpose()?;
    let identity = fence
        .map(|fence| identity_delta(fence, &manifest))
        .transpose()?;
    scratch_check(
        &dump,
        &versions,
        &months,
        &tables,
        &expected,
        Some(admission),
        (identity.as_ref(), replay.as_ref()),
    )?;
    if inventory(&dump)? != files {
        return Err(fail("ordinary dump changed during the scratch check"));
    }
    manifest["identity_cutover"] = json!(if identity.is_some() {
        "SCRATCH_RECONCILED"
    } else {
        "HOLD"
    });
    Ok(manifest)
}

fn publication_backup(candidate: &Path, manifest: &Value) -> Result<JournalHead> {
    if manifest["scratch_export_root"] != json!(candidate.parent()) {
        return Err(fail(
            "candidate is outside its authenticated scratch export root",
        ));
    }
    if manifest.get("scratch_predecessor").is_none() {
        return Err(fail("missing scratch publication predecessor proof"));
    }
    serde_json::from_value(manifest["erasure_checkpoint"].clone())
        .map_err(|_| fail("missing authenticated backup erasure checkpoint"))
}

fn identity_delta(fence: &mut Transaction<'_>, manifest: &Value) -> Result<Value> {
    let (generation, revision): (Uuid, i64) =
        serde_json::from_value(manifest["identity_checkpoint"].clone())
            .map_err(|_| fail("missing authenticated identity checkpoint"))?;
    fence
        .query_one(
            "SELECT control.scratch_identity_cutover($1, $2)",
            &[&generation, &revision],
        )
        .map(|row| row.get(0))
        .map_err(|_| fail("cannot prove fenced identity journal coverage"))
}

fn open_identity_source(args: &Args) -> Result<Option<Client>> {
    if !args
        .0
        .iter()
        .any(|arg| arg == "--identity-source-socket" || arg == "--identity-source-database")
    {
        return Ok(None);
    }
    let socket = existing_private_dir(Path::new(&args.required("--identity-source-socket")?))?;
    synthetic_source(&socket, &args.required("--identity-source-database")?).map(Some)
}

fn migrations(db: &mut impl GenericClient) -> Result<Vec<(String, String)>> {
    db.query(
        "SELECT migration_id, checksum FROM ops.schema_migrations ORDER BY migration_id",
        &[],
    )
    .map(|rows| rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    .map_err(|_| fail("cannot read schema migration identity"))
}

fn partition_months(db: &mut impl GenericClient) -> Result<Vec<(String, String)>> {
    db.query(
        "SELECT table_key, lower_bound::text FROM control.partition_registry
          WHERE state='ATTACHED' AND lower_bound IS NOT NULL AND table_key <> $1
          ORDER BY table_key, lower_bound",
        &[&EXCLUDED_DAILY_PARTITION],
    )
    .map(|rows| rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    .map_err(|_| fail("cannot read partition months"))
}

fn scratch_check(
    dump: &Path,
    versions: &[(String, String)],
    months: &[(String, String)],
    tables: &BTreeMap<String, Vec<String>>,
    expected: &BTreeMap<String, i64>,
    credential: Option<restricted::Admission>,
    cutover: (Option<&Value>, Option<&(&Replay, JournalHead)>),
) -> Result<()> {
    let path = Path::new("/tmp").join(format!("hxdr-{}", Uuid::new_v4()));
    private_dir(&path)?;
    let root = Directory(path);
    let data = root.0.join("data");
    checked(
        tool("initdb").arg("-D").arg(&data).args([
            "--username=postgres",
            "--auth=trust",
            "--locale-provider=libc",
            "--lc-collate=en_US.utf8",
            "--lc-ctype=en_US.utf8",
        ]),
        "scratch initdb",
    )?;
    let scratch = Scratch { root, data };
    checked(
        tool("pg_ctl")
            .arg("-D")
            .arg(&scratch.data)
            .arg("-l")
            .arg(scratch.root.0.join("postgres.log"))
            .arg("-o")
            .arg(format!(
                "-h '' -k {} -c timezone=UTC",
                scratch.root.0.display()
            ))
            .args(["-w", "-t", "25", "start"]),
        "scratch pg_ctl start",
    )?;
    let socket = &scratch.root.0;
    let mut db = prepare_scratch_schema(socket, versions, months)?;
    if credential.is_some() {
        check_toc(dump, &toc_scope(&mut db, tables)?)?;
        db.batch_execute(
            "COMMENT ON DATABASE humaux_thread_ci_candidate IS 'humaux-dr-01b-scratch'",
        )
        .map_err(|_| fail("cannot attest disposable credential scratch"))?;
    }
    checked(
        pg_tool("pg_restore", socket, "humaux_thread_ci_candidate")
            .args([
                "--dbname=humaux_thread_ci_candidate",
                "--no-password",
                "--data-only",
                "--disable-triggers",
                "--exit-on-error",
                "--single-transaction",
            ])
            .arg(dump),
        "scratch pg_restore",
    )?;
    apply_set_null(&mut db, tables)?;
    audit_foreign_keys(&mut db, tables)?;
    if &counts(&mut db, tables)? != expected {
        return Err(fail("scratch counts differ from exported snapshot"));
    }
    // The data-only restore disables the deferred §8.6 insert trigger.
    let missing_provenance: bool = db
        .query_one(
            "SELECT EXISTS (
                SELECT 1 FROM private.memory_records m
                WHERE NOT EXISTS (
                    SELECT 1 FROM private.memory_evidence e WHERE e.memory_id = m.memory_id
                )
            )",
            &[],
        )
        .map_err(|_| fail("cannot audit scratch memory provenance"))?
        .get(0);
    if missing_provenance {
        return Err(fail(
            "scratch memory provenance violation: no private.memory_evidence link",
        ));
    }
    if let Some(credential) = credential {
        credential.import(&mut db)?;
    }
    if let Some(identity) = cutover.0 {
        let mut txn = db
            .transaction()
            .map_err(|_| fail("cannot start scratch identity reconciliation"))?;
        txn.batch_execute(
            "SET LOCAL log_min_messages TO panic;
             SET LOCAL log_min_error_statement TO panic;
             SET LOCAL log_statement TO none",
        )
        .map_err(|_| fail("cannot protect scratch identity diagnostics"))?;
        txn.query_one("SELECT control.scratch_apply_identity($1)", &[identity])
            .map_err(|_| fail("scratch identity reconciliation refused"))?;
        txn.commit()
            .map_err(|_| fail("cannot commit scratch identity reconciliation"))?;
    }
    if let Some((replay, backup)) = cutover.1 {
        replay.apply(&mut db, backup)?;
    }
    Ok(())
}

fn apply_set_null(db: &mut Client, tables: &BTreeMap<String, Vec<String>>) -> Result<()> {
    for (table, columns) in tables {
        if columns.is_empty() {
            continue;
        }
        let assignments = columns
            .iter()
            .map(|col| format!("{col}=NULL"))
            .collect::<Vec<_>>()
            .join(", ");
        let populated = columns
            .iter()
            .map(|col| format!("{col} IS NOT NULL"))
            .collect::<Vec<_>>()
            .join(" OR ");
        db.batch_execute(&format!(
            "UPDATE {table} SET {assignments} WHERE {populated}"
        ))
        .map_err(|_| fail(format!("scratch set_null failed for {table}")))?;
    }
    Ok(())
}

fn prepare_scratch_schema(
    socket: &Path,
    versions: &[(String, String)],
    months: &[(String, String)],
) -> Result<Client> {
    let mut db = connect(socket, "postgres")?;
    if db
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .map_err(|_| fail("cannot check scratch version"))?
        .get::<_, i32>(0)
        != PG_VERSION
    {
        return Err(fail("scratch differs from source PostgreSQL version"));
    }
    let binary =
        std::env::current_exe().map_err(|_| fail("cannot resolve maintenance executable"))?;
    let mut migrate = pg_tool(
        binary
            .to_str()
            .ok_or_else(|| fail("invalid maintenance path"))?,
        socket,
        "postgres",
    );
    migrate
        .args(["migrate", "--dev-placeholder-roles", "--dsn"])
        .arg(format!(
            "host={} user=postgres dbname=postgres",
            socket.display()
        ));
    checked(&mut migrate, "scratch migrate")?;
    if migrations(&mut db)? != versions {
        return Err(fail("scratch migration checksums differ from source"));
    }
    for (key, month) in months {
        if key == EXCLUDED_DAILY_PARTITION {
            return Err(fail(
                "excluded usage journal cannot appear in the source partition months",
            ));
        }
        db.query_one(
            "SELECT control.partition_create_month($1, $2::text::timestamptz)",
            &[key, month],
        )
        .map_err(|_| fail("cannot reproduce source partition month"))?;
    }
    let schema = socket.join("schema.dump");
    checked(
        pg_tool("pg_dump", socket, "postgres")
            .args([
                "--schema-only",
                "--format=custom",
                "--no-password",
                "--file",
            ])
            .arg(&schema),
        "dump migrated scratch schema",
    )?;
    // The seeded migration database is the schema authority.
    db.batch_execute("CREATE DATABASE humaux_thread_ci_candidate")
        .map_err(|_| fail("cannot create empty scratch destination"))?;
    let db = connect(socket, "humaux_thread_ci_candidate")?;
    checked(
        pg_tool("pg_restore", socket, "humaux_thread_ci_candidate")
            .args([
                "--dbname=humaux_thread_ci_candidate",
                "--schema-only",
                "--no-password",
                "--exit-on-error",
                "--single-transaction",
            ])
            .arg(&schema),
        "restore migrated scratch schema",
    )?;
    Ok(db)
}

struct Scratch {
    root: Directory,
    data: PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.data.join("postmaster.pid").exists()
            && checked(
                tool("pg_ctl").arg("-D").arg(&self.data).args([
                    "-w",
                    "-t",
                    "25",
                    "-m",
                    "immediate",
                    "stop",
                ]),
                "scratch pg_ctl stop",
            )
            .is_err()
        {
            eprintln!("DR-01a scratch postmaster did not stop cleanly");
        }
    }
}

fn audit_foreign_keys(db: &mut Client, tables: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let names: Vec<_> = tables.keys().cloned().collect();
    let constraints = db.query(
        "SELECT c.conname::text, format('%I.%I', sn.nspname, s.relname), format('%I.%I', pn.nspname, p.relname),          string_agg(format('src.%I = dst.%I', sa.attname, pa.attname), ' AND '),          string_agg(format('src.%I IS NOT NULL', sa.attname),            CASE WHEN c.confmatchtype='f' THEN ' OR ' ELSE ' AND ' END)          FROM pg_constraint c JOIN pg_class s ON s.oid=c.conrelid JOIN pg_namespace sn ON sn.oid=s.relnamespace          JOIN pg_class p ON p.oid=c.confrelid JOIN pg_namespace pn ON pn.oid=p.relnamespace          CROSS JOIN LATERAL unnest(c.conkey,c.confkey) AS keys(src,dst)          JOIN pg_attribute sa ON sa.attrelid=s.oid AND sa.attnum=keys.src          JOIN pg_attribute pa ON pa.attrelid=p.oid AND pa.attnum=keys.dst          WHERE c.contype='f' AND (sn.nspname || '.' || s.relname)=ANY($1)          GROUP BY c.oid, c.conname, c.confmatchtype, sn.nspname, s.relname, pn.nspname, p.relname", &[&names],
    ).map_err(|_| fail("cannot inspect scratch foreign keys"))?;
    for row in constraints {
        let name: String = row.get(0);
        let src: String = row.get(1);
        let dst: String = row.get(2);
        let join: String = row.get(3);
        let populated: String = row.get(4);
        let sql = format!(
            "SELECT EXISTS (SELECT 1 FROM {src} src WHERE ({populated})                            AND NOT EXISTS (SELECT 1 FROM {dst} dst WHERE {join}))"
        );
        if db
            .query_one(&sql, &[])
            .map_err(|_| fail(format!("cannot audit scratch FK {name}")))?
            .get(0)
        {
            return Err(fail(format!("scratch orphan violates {name}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::apply_set_null;
    use std::collections::BTreeMap;

    use humaux_testkit::{ExternalDep, disposable::require_disposable, skip_or_fail};
    use postgres::{Client, NoTls};

    #[test]
    fn set_null_clears_the_real_candidate_tuple_in_one_update() {
        let Ok(dsn) = std::env::var("HUMAUX_TEST_PG_DSN") else {
            skip_or_fail(
                "set_null_clears_the_real_candidate_tuple_in_one_update",
                "HUMAUX_TEST_PG_DSN",
                ExternalDep::Postgres,
            );
            return;
        };
        // dep: PostgreSQL(owner) — read the production CHECK from the disposable PG schema.
        let mut db = Client::connect(&dsn, NoTls).expect("connect to disposable PG");
        require_disposable(&mut db).expect("disposable PG guard");
        let constraint: String = db
            .query_one(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conname='contribution_candidates_reasoning_binding_pair'
               AND conrelid='staging.contribution_candidates'::regclass",
                &[],
            )
            .expect("migrated candidate CHECK")
            .get(0);
        db.batch_execute(&format!(
            "CREATE TEMP TABLE r42_candidate (
                binding_id uuid, binding_version bigint, model_call_id uuid, {constraint}
             );
             INSERT INTO r42_candidate VALUES (uuidv7(), 1, uuidv7());"
        ))
        .expect("fixture admits the all-present tuple");
        let tables = BTreeMap::from([(
            "r42_candidate".to_owned(),
            ["binding_id", "binding_version", "model_call_id"]
                .map(str::to_owned)
                .to_vec(),
        )]);
        apply_set_null(&mut db, &tables).unwrap_or_else(|_| {
            panic!("R42 original candidate CHECK refused a partially cleared tuple")
        });
        let cleared: bool = db.query_one(
            "SELECT binding_id IS NULL AND binding_version IS NULL AND model_call_id IS NULL FROM r42_candidate", &[],
        ).expect("read candidate tuple").get(0);
        assert!(cleared, "all three route fields must be cleared");
    }
}
