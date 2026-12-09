//! `worker::tests::sandbox` — A-7/A-8 controls through the real worker subcommand.
//! Depends-on: crates=[libc]; services=[subprocess(humaux-worker)]; env=[CARGO_BIN_EXE_humaux-worker, SANDBOX_SYNTHETIC]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [all frames and environment values are synthetic]
//! Spec: Baseline §4.3; ADR-0119 A-7/A-8

use std::io::Write;
use std::process::{Command, Output, Stdio};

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

#[cfg(target_os = "linux")]
#[test]
fn m17_16_pinned_gitleaks_starts_under_current_sandbox_address_limit() {
    use std::os::unix::process::CommandExt;

    let path = std::env::var_os("HUMAUX_TEST_GITLEAKS_BIN").unwrap();
    let sha = std::env::var("HUMAUX_TEST_GITLEAKS_SHA256").unwrap();
    let control = Command::new(&path).arg("version").env_clear().output().unwrap();
    assert!(control.status.success(), "pinned scanner control failed");
    assert_eq!(control.stdout, b"8.30.1\n");
    let mut command = Command::new(path);
    command.arg("version").env_clear();
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 512 * 1024 * 1024,
                rlim_max: 512 * 1024 * 1024,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let capped = command.output().unwrap();
    assert!(
        capped.status.success(),
        "scanner_sha={sha}, control=0, address_limit=536870912, capped={}, startup={}",
        capped.status,
        String::from_utf8_lossy(&capped.stderr).lines().next().unwrap_or("")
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
