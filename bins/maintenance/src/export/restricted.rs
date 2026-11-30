//! `maintenance::export::restricted` — synthetic credential envelope and scratch admission.
//! Depends-on: crates=[libc, postgres, serde, serde_json, uuid]; services=[fs(restricted envelope), PostgreSQL(owner) r=[control.api_keys, control.credential_pepper_state] w=[control.api_keys, control.credential_pepper_state], subprocess(restricted key provider), subprocess(sha256sum)]; env=[]; modules=[maintenance::export]
//! Called-by: [maintenance::export]
//! Invariants: [only ciphertext is persisted; the independent DR grant and target rotation evidence precede scratch import]
//! Spec: ADR-0121 D-I

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use postgres::{Client, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::{Result, fail, private_dir, sha256, tool};

const FORMAT: &str = "humaux-restricted-credentials/1";
const LIMIT: u64 = 256 * 1024 * 1024;
const PEPPER_LOCK: &str = "LOCK TABLE control.credential_pepper_state IN SHARE ROW EXCLUSIVE MODE";

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    deployment: Uuid,
    epoch: i64,
    pepper_version: Uuid,
    previous_pepper: bool,
    rotating: bool,
}

impl Binding {
    fn check(&self, deployment: Uuid, epoch: i64, version: Uuid) -> Result<()> {
        if self.deployment != deployment
            || deployment.is_nil()
            || self.epoch != epoch
            || epoch < 0
            || self.pepper_version != version
            || version.is_nil()
            || self.previous_pepper
            || self.rotating
        {
            return Err(fail(
                "credential deployment binding mismatch or rotation active",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Context {
    format: String,
    source: Uuid,
    generation: Uuid,
    ordinary_sha256: String,
    key_version: Uuid,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pepper {
    id: bool,
    epoch: i64,
    rehash_open: bool,
}

fn nullable<'de, D, T>(de: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(de)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Key {
    api_key_id: Uuid,
    tenant_id: Uuid,
    prefix: String,
    #[serde(deserialize_with = "nullable")]
    authorization_version: Option<i16>,
    #[serde(deserialize_with = "nullable")]
    user_id: Option<Uuid>,
    #[serde(deserialize_with = "nullable")]
    workspace_id: Option<Uuid>,
    #[serde(deserialize_with = "nullable")]
    tenant_security_epoch: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    user_security_epoch: Option<i64>,
    scopes: Vec<String>,
    allowed_cidrs: Vec<String>,
    status: String,
    #[serde(deserialize_with = "nullable")]
    expires_at: Option<String>,
    #[serde(deserialize_with = "nullable")]
    revoked_at: Option<String>,
    created_at: String,
    updated_at: String,
    key_hash: String,
    pepper_epoch: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    context: Context,
    pepper_version: Uuid,
    credential_pepper_state: Pepper,
    api_keys: Vec<Key>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Descriptor {
    format: String,
    bytes: u64,
    sha256: String,
    tables: ProjectionCounts,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProjectionCounts {
    #[serde(rename = "control.api_keys")]
    api_keys: usize,
    #[serde(rename = "control.credential_pepper_state")]
    pepper: usize,
}

fn private_file(path: &Path) -> Result<File> {
    // dep: fs(restricted envelope) — fence, trust evidence and ciphertext are private inputs.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| fail("cannot securely open restricted input"))?;
    let meta = file
        .metadata()
        .map_err(|_| fail("cannot inspect restricted input"))?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 {
        return Err(fail(
            "restricted input must be a private regular file (0600)",
        ));
    }
    Ok(file)
}

fn private_bytes(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    private_file(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("cannot read restricted input"))?;
    if bytes.len() as u64 > max {
        return Err(fail("restricted input exceeds the rehearsal limit"));
    }
    Ok(bytes)
}

fn private_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&private_bytes(path, 4096)?)
        .map_err(|_| fail("invalid independent credential authority record"))
}

fn authority(path: &str, backup: &Path) -> Result<PathBuf> {
    let path = Path::new(path);
    let canonical = path
        .canonicalize()
        .map_err(|_| fail("credential authority unavailable"))?;
    if canonical != path
        || canonical.starts_with(backup)
        || !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.mode() & 0o777 == 0o700)
    {
        return Err(fail(
            "credential authority must be private and outside the backup",
        ));
    }
    Ok(canonical)
}

fn pipe(command: &mut Command, bytes: Vec<u8>, stage: &'static str) -> Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| fail(stage))?;
    let mut input = child.stdin.take().ok_or_else(|| fail(stage))?;
    let writer = std::thread::spawn(move || input.write_all(&bytes));
    let output = child.wait_with_output();
    writer
        .join()
        .map_err(|_| fail(stage))?
        .map_err(|_| fail(stage))?;
    let output = output.map_err(|_| fail(stage))?;
    if !output.status.success() || output.stdout.is_empty() || output.stdout.len() as u64 > LIMIT {
        return Err(fail(stage));
    }
    Ok(output.stdout)
}

fn ordinary_digest(manifest: &Value) -> Result<String> {
    // dep: subprocess(sha256sum) — hash the ordinary manifest without its restricted descriptor.
    let result = pipe(
        &mut tool("sha256sum"),
        manifest.to_string().into_bytes(),
        "cannot hash ordinary manifest",
    )?;
    let hash = result
        .get(..64)
        .and_then(|hash| std::str::from_utf8(hash).ok())
        .ok_or_else(|| fail("cannot hash ordinary manifest"))?;
    Ok(hash.to_owned())
}

fn key_service(dir: &Path, operation: &str, context: &Context, input: Vec<u8>) -> Result<Vec<u8>> {
    // dep: subprocess(restricted key provider) — custody and authorization live outside the backup.
    let executable = dir.join(operation);
    let mut command = Command::new(executable);
    command.env_clear().args([
        context.key_version.to_string(),
        context.generation.to_string(),
        context.ordinary_sha256.clone(),
        context.source.to_string(),
        context.format.clone(),
    ]);
    let output = pipe(&mut command, input, "restricted key provider refused")?;
    let split = output
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| fail("missing restricted key provider version"))?;
    let (reported, body) = (&output[..split], &output[split + 1..]);
    if reported != context.key_version.to_string().as_bytes() || body.is_empty() {
        return Err(fail("restricted key provider version mismatch"));
    }
    Ok(body.to_vec())
}

pub(super) struct ExportAuthority {
    dir: PathBuf,
    _fence: File,
    binding: Binding,
    key_version: Uuid,
}

impl ExportAuthority {
    pub(super) fn acquire(path: &str, backup: &Path) -> Result<Self> {
        let dir = authority(path, backup)?;
        let fence = private_file(&dir.join("rotation.lock"))?;
        fence
            .try_lock_shared()
            .map_err(|_| fail("source rotation fence unavailable"))?;
        let binding = private_json(&dir.join("binding.json"))?;
        let key_version = private_json(&dir.join("seal-version.json"))?;
        if Uuid::is_nil(&key_version) {
            return Err(fail("missing export key version"));
        }
        Ok(Self {
            dir,
            _fence: fence,
            binding,
            key_version,
        })
    }

    pub(super) fn capture(&self, txn: &mut Transaction<'_>) -> Result<(Pepper, Vec<Key>)> {
        // dep: PostgreSQL(owner) — retain the deployment fence and a PG lock until sealing.
        let row = txn
            .query_one(
                "SELECT id, epoch::bigint, rehash_open FROM control.credential_pepper_state",
                &[],
            )
            .map_err(|_| fail("source pepper singleton missing or ambiguous"))?;
        let pepper = Pepper {
            id: row.get(0),
            epoch: row.get(1),
            rehash_open: row.get(2),
        };
        if !pepper.id || pepper.rehash_open {
            return Err(fail("source pepper window is open or invalid"));
        }
        self.binding.check(
            self.binding.deployment,
            pepper.epoch,
            self.binding.pepper_version,
        )?;
        let expected: i64 = txn
            .query_one("SELECT count(*) FROM control.api_keys", &[])
            .map_err(|_| fail("cannot count restricted API-key rows"))?
            .get(0);
        let mut keys = Vec::new();
        for row in txn.query(
            "SELECT jsonb_build_object(
               'api_key_id', api_key_id, 'tenant_id', tenant_id, 'prefix', prefix,
               'authorization_version', authorization_version, 'user_id', user_id, 'workspace_id', workspace_id,
               'tenant_security_epoch', tenant_security_epoch, 'user_security_epoch', user_security_epoch,
               'scopes', scopes, 'allowed_cidrs', allowed_cidrs, 'status', status, 'expires_at', expires_at,
               'revoked_at', revoked_at, 'created_at', created_at, 'updated_at', updated_at,
               'key_hash', encode(key_hash, 'hex'), 'pepper_epoch', pepper_epoch)
             FROM control.api_keys ORDER BY api_key_id", &[]
        ).map_err(|_| fail("cannot capture restricted API-key projection"))? {
            keys.push(serde_json::from_value(row.get(0)).map_err(|_| fail("invalid source credential projection"))?);
        }
        if keys.len() as i64 != expected {
            return Err(fail("restricted snapshot API-key count differs"));
        }
        Ok((pepper, keys))
    }

    pub(super) fn lock_epoch(&self, txn: &mut Transaction<'_>) -> Result<()> {
        txn.batch_execute("LOCK TABLE control.credential_pepper_state IN SHARE MODE NOWAIT")
            .map_err(|_| fail("source SQL rotation fence unavailable"))
    }

    pub(super) fn seal(
        &self,
        captured: (Pepper, Vec<Key>),
        generation: Uuid,
        manifest: &Value,
        candidate: &Path,
    ) -> Result<Descriptor> {
        let (credential_pepper_state, api_keys) = captured;
        let projection = Projection {
            context: Context {
                format: FORMAT.into(),
                source: self.binding.deployment,
                generation,
                ordinary_sha256: ordinary_digest(manifest)?,
                key_version: self.key_version,
            },
            pepper_version: self.binding.pepper_version,
            credential_pepper_state,
            api_keys,
        };
        let tables = projection.counts();
        projection.check_fields()?;
        let plaintext = serde_json::to_vec(&projection)
            .map_err(|_| fail("cannot encode credential projection"))?;
        let ciphertext = key_service(&self.dir, "seal", &projection.context, plaintext)?;
        if private_json::<Binding>(&self.dir.join("binding.json"))? != self.binding {
            return Err(fail("source rotation binding changed during capture"));
        }
        let restricted = candidate.join("restricted");
        private_dir(&restricted)?;
        let file = restricted.join("credentials.enc");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&file)
            .and_then(|mut file| {
                file.write_all(&ciphertext)?;
                file.sync_all()
            })
            .map_err(|_| fail("cannot write restricted ciphertext"))?;
        Ok(Descriptor {
            format: FORMAT.into(),
            bytes: ciphertext.len() as u64,
            sha256: sha256(&file)?,
            tables,
        })
    }
}

impl Projection {
    fn counts(&self) -> ProjectionCounts {
        ProjectionCounts {
            api_keys: self.api_keys.len(),
            pepper: 1,
        }
    }

    fn check_fields(&self) -> Result<()> {
        let pepper = &self.credential_pepper_state;
        if !pepper.id
            || pepper.rehash_open
            || pepper.epoch < 0
            || self.api_keys.iter().any(|key| {
                !(0..=pepper.epoch).contains(&key.pepper_epoch)
                    || key.key_hash.len() != 64
                    || !key
                        .key_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(fail(
                "restricted projection contains invalid pepper metadata or verifier",
            ));
        }
        Ok(())
    }
}

pub(super) struct Admission {
    projection: Projection,
    target: Binding,
    authority: PathBuf,
    _fence: File,
}

pub(super) fn open(
    path: &str,
    candidate: &Path,
    generation: Uuid,
    manifest: &Value,
    descriptor: Descriptor,
) -> Result<Admission> {
    let authority = authority(
        path,
        candidate
            .parent()
            .ok_or_else(|| fail("invalid candidate path"))?,
    )?;
    let grant: Context = private_json(&authority.join("grant.json"))?;
    if grant.generation != generation
        || grant.format != FORMAT
        || grant.source.is_nil()
        || grant.key_version.is_nil()
        || grant.ordinary_sha256 != ordinary_digest(manifest)?
    {
        return Err(fail(
            "independent restricted key grant does not match the selected candidate",
        ));
    }
    let dir = candidate.join("restricted");
    if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && m.mode() & 0o777 == 0o700) {
        return Err(fail(
            "restricted directory must be private and must not be a symlink",
        ));
    }
    let file = dir.join("credentials.enc");
    let ciphertext = private_bytes(&file, LIMIT)?;
    // dep: subprocess(sha256sum) — check the bytes from the private file descriptor before decrypting.
    let actual_hash = pipe(
        &mut tool("sha256sum"),
        ciphertext.clone(),
        "cannot hash restricted ciphertext",
    )?;
    if descriptor.format != FORMAT
        || ciphertext.len() as u64 != descriptor.bytes
        || actual_hash.get(..64) != Some(descriptor.sha256.as_bytes())
    {
        return Err(fail("restricted envelope descriptor differs"));
    }
    let plaintext = key_service(&authority, "open", &grant, ciphertext)?;
    let projection: Projection = serde_json::from_slice(&plaintext)
        .map_err(|_| fail("invalid restricted projection field or type"))?;
    if projection.context != grant || projection.counts() != descriptor.tables {
        return Err(fail("restricted context or table counts differ"));
    }
    projection.check_fields()?;
    let fence = private_file(&authority.join("rotation.lock"))?;
    fence
        .try_lock_shared()
        .map_err(|_| fail("target rotation fence unavailable"))?;
    let target: Binding = private_json(&authority.join("binding.json"))?;
    target.check(
        grant.source,
        projection.credential_pepper_state.epoch,
        projection.pepper_version,
    )?;
    Ok(Admission {
        projection,
        target,
        authority,
        _fence: fence,
    })
}

impl Admission {
    pub(super) fn import(self, db: &mut Client) -> Result<()> {
        // dep: PostgreSQL(owner) — validate the live scratch window before admitting any verifier.
        let mut txn = db
            .transaction()
            .map_err(|_| fail("cannot start restricted import"))?;
        txn.batch_execute(PEPPER_LOCK)
            .map_err(|_| fail("cannot lock target pepper state"))?;
        let windows = txn
            .query(
                "SELECT rehash_open FROM control.credential_pepper_state WHERE id",
                &[],
            )
            .map_err(|_| fail("cannot check target DB window"))?;
        if windows.iter().any(|row| row.get::<_, bool>(0)) {
            return Err(fail("target DB pepper window is open"));
        }
        if private_json::<Binding>(&self.authority.join("binding.json"))? != self.target {
            return Err(fail(
                "target rotation binding changed during scratch restore",
            ));
        }
        let epoch = self.target.epoch;
        txn.execute(
            "INSERT INTO control.credential_pepper_state (id, epoch, rehash_open)
             VALUES (true, $1::bigint, false) ON CONFLICT (id) DO UPDATE SET epoch = EXCLUDED.epoch",
            &[&epoch],
        )
        .map_err(|_| fail("cannot initialize target pepper epoch"))?;
        let keys = serde_json::to_value(&self.projection.api_keys)
            .map_err(|_| fail("cannot encode validated credential fields"))?;
        let inserted = txn.execute(
            "INSERT INTO control.api_keys (api_key_id, tenant_id, prefix, authorization_version, user_id,
              workspace_id, tenant_security_epoch, user_security_epoch, scopes, allowed_cidrs, status,
              expires_at, revoked_at, created_at, updated_at, key_hash, pepper_epoch)
             SELECT api_key_id, tenant_id, prefix, authorization_version, user_id, workspace_id,
              tenant_security_epoch, user_security_epoch, scopes, allowed_cidrs, status, expires_at,
              revoked_at, created_at, updated_at, decode(key_hash, 'hex'), pepper_epoch
             FROM jsonb_to_recordset($1::jsonb) AS x(api_key_id uuid, tenant_id uuid, prefix text,
              authorization_version smallint, user_id uuid, workspace_id uuid, tenant_security_epoch bigint,
              user_security_epoch bigint, scopes text[], allowed_cidrs cidr[], status text,
              expires_at timestamptz, revoked_at timestamptz, created_at timestamptz,
              updated_at timestamptz, key_hash text, pepper_epoch bigint)", &[&keys]
        ).map_err(|_| fail("restricted rows violate pinned schema or binding constraints"))?;
        if inserted != self.projection.api_keys.len() as u64 {
            return Err(fail("restricted import row counts differ"));
        }
        txn.commit()
            .map_err(|_| fail("cannot commit scratch credential import"))
    }
}
