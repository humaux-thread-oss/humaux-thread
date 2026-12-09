//! `worker::tests::scan` — Document scanner gates through the packaged worker entry point.
//! Depends-on: crates=[ciborium, libc, serde]; services=[subprocess(sudo)]; env=[CARGO_BIN_EXE_humaux-worker, HUMAUX_REQUIRE_DOCKER, HUMAUX_TEST_GITLEAKS_BIN]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [disposable non-production cgroup; synthetic inputs]
//! Spec: ADR-0118 A-2/A-9/A-10

#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{Seek, SeekFrom, Write},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const WORKER: &str = env!("CARGO_BIN_EXE_humaux-worker");
const SCANNER_PATH: &str = "/usr/local/bin/gitleaks";

const OBSERVE_SCANNER: &str = r#"cg=/sys/fs/cgroup$(/usr/bin/sed -n 's/^0:://p' /proc/self/cgroup)
               exec 3<&0
               "$1" parse-sandbox "$2" --cgroup "$cg" --session-dir "$3" --wall-ms 8000 <&3 &
               worker=$!
               exec 3<&-
               i=0
               while test "$i" -lt 400 && kill -0 "$worker" 2>/dev/null; do
                   for pid in $(cat "/proc/$worker/task/$worker/children" 2>/dev/null); do
                       if test "$(readlink "/proc/$pid/exe" 2>/dev/null)" = /usr/local/bin/gitleaks; then
                           member=$(sed -n 's/^0:://p' "/proc/$pid/cgroup" 2>/dev/null) || continue
                           bytes=$(awk '/^Max address space/ { print $4 ":" $5 }' "/proc/$pid/limits" 2>/dev/null) || continue
                           printf 'OBSERVED_GITLEAKS pid=%s memory=%s swap=%s va=%s\n' "$pid" "$(cat "$cg/memory.max")" "$(cat "$cg/memory.swap.max")" "$bytes" >&2
                           test "/sys/fs/cgroup$member" = "$cg"
                           wait "$worker"
                           exit
                       fi
                   done
                   i=$((i + 1))
                   sleep 0.005
               done
               wait "$worker"
               exit 70"#;
const RUN_SCANNER: &str = r#"cg=/sys/fs/cgroup$(/usr/bin/sed -n 's/^0:://p' /proc/self/cgroup)
               exec "$1" parse-sandbox "$2" --cgroup "$cg" --session-dir "$3" --wall-ms 8000"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new(case: &str, impostor: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("humaux-scan-{case}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir);
        let original = std::env::var("HUMAUX_TEST_GITLEAKS_BIN").unwrap();
        let copy = fixture.0.join("copy");
        fs::copy(original, &copy).unwrap();
        if impostor {
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&copy)
                .unwrap();
            file.seek(SeekFrom::End(-1)).unwrap();
            let mut byte = [0];
            std::io::Read::read_exact(&mut file, &mut byte).unwrap();
            file.seek(SeekFrom::End(-1)).unwrap();
            file.write_all(&[byte[0] ^ 1]).unwrap();
        }
        // dep: subprocess(sudo) — give the disposable package fixture the image's owner and mode.
        assert!(
            Command::new("sudo")
                .args(["-n", "install", "-o", "root", "-m", "0555"])
                .arg(copy)
                .arg(fixture.0.join("gitleaks"))
                .status()
                .unwrap()
                .success()
        );
        fixture
    }

    fn call(&self, mode: &str, text: &str) -> Output {
        let mut body = Vec::new();
        ciborium::into_writer(text, &mut body).unwrap();
        let uid = unsafe { libc::getuid() };
        let service = if mode == "--probe-secret-scan" {
            OBSERVE_SCANNER
        } else {
            RUN_SCANNER
        };
        // dep: subprocess(sudo) — run the real worker in a disposable private unit.
        let mut child = Command::new("sudo")
            .args([
                "-n",
                "systemd-run",
                "--wait",
                "--pipe",
                "--collect",
                "--quiet",
                "--expand-environment=no",
            ])
            .arg(format!("--uid={uid}"))
            .arg("--property=TemporaryFileSystem=/usr/local/bin")
            .arg(format!(
                "--property=BindReadOnlyPaths={}:{}",
                self.0.join("gitleaks").display(),
                SCANNER_PATH
            ))
            .args([
                "--property=MemoryMax=512M",
                "--property=MemorySwapMax=0",
                "--property=OOMPolicy=kill",
                "--property=LimitAS=6144M",
                "--property=LimitNOFILE=32",
                "--property=LimitCORE=0",
                "--property=TasksMax=32",
                "--property=NoNewPrivileges=yes",
                "--property=ProtectSystem=strict",
                "--property=PrivateNetwork=yes",
                "--property=RuntimeMaxSec=12s",
                "/bin/sh",
                "-ec",
                service,
                "m17-scan",
                WORKER,
                mode,
            ])
            .arg(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let result = stdin
            .write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
            .and_then(|()| stdin.write_all(&body));
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        drop(stdin);
        child.wait_with_output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove disposable scanner fixture");
    }
}

#[derive(Deserialize)]
struct Reply {
    scan_state: String,
    text: Option<String>,
    counts: BTreeMap<String, u32>,
}

fn reply(output: Output) -> Reply {
    assert!(
        output.status.success(),
        "worker status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let (length, body) = output.stdout.split_at(4);
    assert_eq!(
        u32::from_be_bytes(length.try_into().unwrap()) as usize,
        body.len()
    );
    ciborium::from_reader(body).unwrap()
}

fn required_arm64() -> bool {
    std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() == Ok("1")
}

fn synthetic_token() -> String {
    ["gh", "p_", "RkqFzVpLwNyHtBvDgXsWuCePjMoTnAiSyEkl"].concat()
}

#[test]
fn a2_document_scan_rejects_swapped_elf() {
    if !required_arm64() {
        return;
    }
    let fixture = Fixture::new("a2", true);
    for mode in ["--probe-secret-scan", "secret-scan"] {
        let output = fixture.call(mode, "synthetic scan");
        assert_eq!(output.status.code(), Some(75), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .any(|line| line == "WAITING")
        );
    }
}

#[test]
fn a9_document_scan_checks_one_unit_before_blocking() {
    if !required_arm64() {
        return;
    }
    let fixture = Fixture::new("a9", false);
    let readiness = fixture.call("--probe-secret-scan", "");
    assert!(readiness.status.success(), "{readiness:?}");
    let receipt = std::str::from_utf8(&readiness.stdout).unwrap();
    let (pid, limits) = receipt
        .strip_prefix("READY pid=")
        .unwrap()
        .split_once(' ')
        .unwrap();
    assert!(pid.parse::<u32>().unwrap() > 0);
    assert_eq!(
        limits,
        "memory_max=536870912 memory_swap_max=0 address_space=6442450944\n"
    );
    let observation =
        format!("OBSERVED_GITLEAKS pid={pid} memory=536870912 swap=0 va=6442450944:6442450944");
    assert!(
        String::from_utf8_lossy(&readiness.stderr)
            .lines()
            .any(|line| line == observation),
        "{readiness:?}"
    );
    println!("worker scan startup {receipt}{observation}");
    let token = synthetic_token();
    let (first, second) = token.split_at(20);
    for part in [first, second] {
        let result = reply(fixture.call("secret-scan", part));
        assert_eq!(result.scan_state, "clean");
        assert_eq!(result.text.as_deref(), Some(part));
    }
    let result = reply(fixture.call(
        "secret-scan",
        &format!("ordinary note\n🧪 Received {first}{second} today\n"),
    ));
    assert_eq!(result.scan_state, "redacted");
    assert_eq!(
        result.text.as_deref(),
        Some("ordinary note\n🧪 Received [REDACTED:github-pat] today\n")
    );
    assert_eq!(result.counts, BTreeMap::from([("github-pat".into(), 1)]));
}

#[test]
fn a10_document_scan_ignores_user_controls() {
    if !required_arm64() {
        return;
    }
    let fixture = Fixture::new("a10", false);
    fs::write(fixture.0.join(".gitleaksignore"), ":github-pat:1\n").unwrap();
    fs::write(
        fixture.0.join(".gitleaks.toml"),
        "from the document, invalid TOML",
    )
    .unwrap();
    let token = synthetic_token();
    let result = reply(fixture.call("secret-scan", &format!("{token} # gitleaks:allow\n")));
    assert_eq!(result.scan_state, "redacted");
    assert_eq!(
        result.text.as_deref(),
        Some("[REDACTED:github-pat] # gitleaks:allow\n")
    );
}

#[test]
fn a10_document_scan_reports_skip_and_oversize_as_unknown() {
    if !required_arm64() {
        return;
    }
    let fixture = Fixture::new("a10-skipped", false);
    let token = synthetic_token();
    for skipped in [
        format!("%PDF-1.7\n{token}"),
        format!("{}{token}", "x".repeat(65_536)),
    ] {
        let result = reply(fixture.call("secret-scan", &skipped));
        assert_eq!(result.scan_state, "unknown");
        assert!(result.text.is_none() && result.counts.is_empty());
    }
}

#[test]
fn document_scan_returns_sanitized_model_output() {
    if !required_arm64() {
        return;
    }
    let fixture = Fixture::new("output", false);
    let token = synthetic_token();
    let result = reply(fixture.call("secret-scan", &format!("The model echoed {token}.")));
    assert_eq!(result.scan_state, "redacted");
    assert_eq!(
        result.text.as_deref(),
        Some("The model echoed [REDACTED:github-pat].")
    );
    assert_eq!(result.counts, BTreeMap::from([("github-pat".into(), 1)]));
}
