//! `worker::tests::sandbox` — A-7/A-8 controls through the real worker subcommand.
//! Depends-on: crates=[libc]; services=[subprocess(docker), subprocess(humaux-worker), subprocess(sha256sum)]; env=[CARGO_BIN_EXE_humaux-worker, CARGO_MANIFEST_DIR, HUMAUX_REQUIRE_DOCKER, SANDBOX_SYNTHETIC]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [all frames and environment values are synthetic]
//! Spec: Baseline §4.3; ADR-0119 A-7/A-8

use std::io::Write;
use std::process::{Command, Output, Stdio};

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_locked_arm64_scanner_va_measurement() {
    let scanner = std::env::var("HUMAUX_TEST_GITLEAKS_BIN").unwrap();
    let sha = std::env::var("HUMAUX_TEST_GITLEAKS_SHA256").unwrap();
    let lock = include_str!("../../../release.lock");
    assert_eq!(lock.lines().nth(1).unwrap(), format!("{sha}  gitleaks"));
    let uid = unsafe { libc::getuid() };
    let mut positive = false;
    for mib in [4096, 5120, 6144, 8192] {
        let unit = format!("humaux-m17-va-{}-{mib}", std::process::id());
        let mut child = Command::new("sudo")
            .args([
                "-n", "systemd-run", "--wait", "--pipe", "--collect",
                "--property=MemoryMax=512M", "--property=MemorySwapMax=0",
                "--property=OOMPolicy=kill", "--property=LimitCORE=0",
                "--property=LimitCPU=8", "--property=LimitFSIZE=64M",
                "--property=LimitNOFILE=32", "--property=TasksMax=32",
                "--property=NoNewPrivileges=yes", "--property=PrivateNetwork=yes",
                "--property=RestrictAddressFamilies=AF_UNIX", "--property=ProtectSystem=strict",
                "--property=RuntimeMaxSec=12s",
            ])
            .arg(format!("--unit={unit}"))
            .arg(format!("--uid={uid}"))
            .arg(format!("--property=LimitAS={mib}M"))
            .args([
                "/usr/bin/env", "-i", "/usr/bin/python3", "-c",
                r####"import os, pathlib, resource, subprocess, sys, threading, time
scanner = sys.argv[1]
root = pathlib.Path("/sys/fs/cgroup")
cg = pathlib.Path(str(root) + pathlib.Path("/proc/self/cgroup").read_text().strip().removeprefix("0::"))
ancestor = cg.parent
limits = []
while ancestor != root:
    limits.append((ancestor.name, (ancestor/"memory.max").read_text().strip(), (ancestor/"memory.swap.max").read_text().strip()))
    ancestor = ancestor.parent
print("ancestor_limits=" + repr(limits), flush=True)
assert (cg/"memory.max").read_text().strip() == "536870912"
assert (cg/"memory.swap.max").read_text().strip() == "0"
assert (cg/"memory.oom.group").read_text().strip() == "1"
start = (cg/"memory.events").read_text()
clean = b"M17 harmless synthetic line for bounded scanner testing.\n" * 12000
hit = clean + b"\nsynthetic " + b"gh" + b"p_" + b"RkqFzVpLwNyHtBvDgXsWuCePjMoTnAiSyEkl\n"
for name, payload, expected in [("clean",clean,0),("hit",hit,23)]:
    def before_exec():
        limits = [resource.getrlimit(key) for key in (resource.RLIMIT_AS,resource.RLIMIT_CPU,resource.RLIMIT_FSIZE,resource.RLIMIT_NOFILE,resource.RLIMIT_CORE)]
        assert (str(root) + pathlib.Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")) == str(cg)
        marker = f"bound pid={os.getpid()} limits={limits}\n".encode()
        os.write(1,marker)
    proc = subprocess.Popen([scanner,"stdin","--no-banner","--redact","--ignore-gitleaks-allow","--exit-code=23"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={},cwd="/",preexec_fn=before_exec)
    result = []
    thread = threading.Thread(target=lambda: result.append(proc.communicate(payload)))
    thread.start()
    peak = 0
    while thread.is_alive():
        try:
            data = pathlib.Path(f"/proc/{proc.pid}/status").read_text()
            match = next((line for line in data.splitlines() if line.startswith("VmPeak:")),None)
            if match:
                peak = max(peak,int(match.split()[1]))
        except (FileNotFoundError,ProcessLookupError):
            pass
        time.sleep(0.001)
    thread.join()
    out,err=result[0]
    marker = next(line for line in out.splitlines() if line.startswith(b"bound pid=" + str(proc.pid).encode() + b" "))
    print(marker.decode(), flush=True)
    print(f"{name}: actual={proc.returncode} expected={expected} observed_vmpeak_kib={peak} group_peak_bytes={(cg/'memory.peak').read_text().strip()} group_swap_bytes={(cg/'memory.swap.current').read_text().strip()}",flush=True)
    if proc.returncode != expected:
        fail = next((line for line in err.decode(errors="replace").splitlines() if "reserve" in line), "unexpected exit")
        print("scan_error="+fail,flush=True)
        sys.exit(2)
end=(cg/"memory.events").read_text()
assert dict(line.split() for line in start.splitlines())["oom_kill"] == dict(line.split() for line in end.splitlines())["oom_kill"]
"####,
                &scanner,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"m17 synthetic clean text\n")
            .unwrap();
        let observed = child.wait_with_output().unwrap();
        let out = String::from_utf8_lossy(&observed.stdout);
        let err = String::from_utf8_lossy(&observed.stderr);
        println!(
            "scanner_sha={sha} va_mib={mib} exit={}; {} {}",
            observed.status,
            out.trim(),
            err.lines()
                .find(|line| line.contains("fatal error"))
                .unwrap_or("")
        );
        assert!(out.contains("bound pid="), "{err}");
        if observed.status.success() {
            positive = true;
            break;
        }
        assert!(out.contains("failed to reserve"), "{out} {err}");
    }
    assert!(
        positive,
        "locked scanner never completed within measured VA range"
    );
}

fn worker(mode: &str) -> Command {
    // dep: subprocess(humaux-worker) — run the exact test binary entry point.
    let mut command = Command::new(env!("CARGO_BIN_EXE_humaux-worker"));
    command.args(["parse-sandbox", mode]);
    command
}

fn parse(mut command: Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sent = child.stdin.take().unwrap().write_all(input);
    if let Err(err) = sent {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn assert_waiting(output: Output) {
    assert_eq!(output.status.code(), Some(75));
    assert_eq!(output.stderr, b"WAITING\n");
    assert!(output.stdout.is_empty());
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_document_worker_packs_and_checks_the_locked_binary() {
    use std::fs;
    use std::path::{Path, PathBuf};

    if std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() != Ok("1") {
        return;
    }
    struct BuildContext(PathBuf);
    impl Drop for BuildContext {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove disposable image context");
        }
    }
    let dir = std::env::temp_dir().join(format!("humaux-document-worker-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let context = BuildContext(dir);
    let dir = &context.0;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lock = fs::read(root.join("release.lock")).unwrap();
    let dockerfile = root.join("deploy/images/humaux/Dockerfile");
    let worker_binary = Path::new(env!("CARGO_BIN_EXE_humaux-worker"));
    fs::create_dir(dir.join("bin")).unwrap();
    fs::copy(worker_binary, dir.join("bin/humaux-worker")).unwrap();
    let build = |output: &str| {
        // dep: subprocess(docker) — build the real stage, exporting files without starting a container.
        Command::new("docker")
            .args([
                "buildx",
                "build",
                "--progress=plain",
                "--platform=linux/arm64",
                "--target=document-worker",
                "--file",
            ])
            .arg(&dockerfile)
            .arg("--output")
            .arg(format!("type=local,dest={}", dir.join(output).display()))
            .arg(dir)
            .output()
            .unwrap()
    };

    let mut wrong_binary = lock.clone();
    let binary_digest = lock.iter().position(|&byte| byte == b'\n').unwrap() + 1;
    wrong_binary[binary_digest] = if lock[binary_digest] == b'0' {
        b'1'
    } else {
        b'0'
    };
    fs::write(dir.join("release.lock"), wrong_binary).unwrap();
    let rejected = build("rejected");
    let log = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        !rejected.status.success() && log.contains("gitleaks: FAILED"),
        "{log}"
    );
    assert!(!dir.join("rejected/usr/local/bin/gitleaks").exists());

    fs::write(dir.join("release.lock"), &lock).unwrap();
    let packed = build("packed");
    assert!(
        packed.status.success(),
        "{}",
        String::from_utf8_lossy(&packed.stderr)
    );
    assert_eq!(
        fs::read(dir.join("packed/usr/share/humaux/release.lock")).unwrap(),
        lock
    );
    // dep: subprocess(sha256sum) — verify the scanner bytes exported from the final image.
    let hashed = Command::new("sha256sum")
        .arg(dir.join("packed/usr/local/bin/gitleaks"))
        .output()
        .unwrap();
    assert!(hashed.status.success());
    assert_eq!(
        &hashed.stdout[..64],
        &lock[binary_digest..binary_digest + 64]
    );
    assert!(
        fs::read(dir.join("packed/usr/local/bin/humaux-worker")).unwrap()
            == fs::read(worker_binary).unwrap()
    );
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
#[test]
fn unsupported_platform_disables_probe_and_processing() {
    assert_waiting(worker("--probe").output().unwrap());
    assert_waiting(parse(worker("probe"), b"\0\0\0\x02\x41a"));
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod linux {
    use super::*;
    use std::os::unix::process::CommandExt;

    const FRAME: &[u8] = b"\0\0\0\x05\x44test";

    #[test]
    fn a7_seccomp_denies_inet_and_inet6_with_framed_roundtrip() {
        let ready = worker("--probe").output().unwrap();
        assert!(ready.status.success(), "{ready:?}");
        assert_eq!(ready.stdout, b"READY\n");

        let mut command = worker("probe");
        command.env("SANDBOX_SYNTHETIC", "test-only");
        command.arg("--session-dir").arg(std::env::temp_dir());
        let output = parse(command, FRAME);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, FRAME);
        assert!(output.stderr.is_empty());
    }

    #[test]
    fn a8_failed_landlock_disables_startup_and_framed_input() {
        for version_only in [true, false] {
            assert_waiting(without_landlock("--probe", version_only).output().unwrap());
            assert_waiting(parse(without_landlock("probe", version_only), FRAME));
        }
    }

    #[test]
    fn oversized_truncated_and_trailing_frames_are_poison() {
        for input in [
            b"\x04\0\0\x01".as_slice(),
            &FRAME[..FRAME.len() - 1],
            &[FRAME, &[0]].concat(),
        ] {
            let output = parse(worker("probe"), input);
            assert_eq!(output.status.code(), Some(65));
            assert_eq!(output.stderr, b"POISON\n");
            assert!(output.stdout.is_empty());
        }
        let mut capped = worker("probe");
        capped.args(["--frame-bytes", "4"]);
        assert_eq!(parse(capped, FRAME).status.code(), Some(65));
    }

    fn without_landlock(mode: &str, version_only: bool) -> Command {
        let mut command = worker(mode);
        // Inherit a filter that only simulates an unavailable Landlock syscall through exec.
        unsafe {
            command.pre_exec(move || {
                let load = |k| libc::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k,
                };
                let eq = |k, jf| libc::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf,
                    k,
                };
                let ret = |k| libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k,
                };
                let mut filters = [
                    load(0),
                    eq(libc::SYS_landlock_create_ruleset as _, 3),
                    load(32), // seccomp_data.args[2], the Landlock flags argument.
                    if version_only { eq(1, 1) } else { eq(0, 0) },
                    ret(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
                    ret(libc::SECCOMP_RET_ALLOW),
                ];
                let policy = libc::sock_fprog {
                    len: filters.len() as _,
                    filter: filters.as_mut_ptr(),
                };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &policy) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }
}
