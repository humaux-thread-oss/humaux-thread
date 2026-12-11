//! `worker::tests::sandbox` — A-7/A-8 controls through the real worker subcommand.
//! Depends-on: crates=[ciborium, libc, png]; services=[subprocess(docker), subprocess(humaux-worker), subprocess(sha256sum), subprocess(sudo)]; env=[CARGO_BIN_EXE_humaux-worker, CARGO_MANIFEST_DIR, HUMAUX_REQUIRE_DOCKER, HUMAUX_TEST_GITLEAKS_BIN, HUMAUX_TEST_GITLEAKS_SHA256, SANDBOX_SYNTHETIC]; modules=[]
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

#[test]
fn m17_scanner_budget_without_membership_is_waiting() {
    let mode = "--probe-scanner-budget";
    assert_waiting(worker(mode).output().unwrap());
    assert_waiting(worker(mode).args(["--cgroup", "/"]).output().unwrap());
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn disposable_worker_group(
    unit: &str,
    memory: &str,
    swap: &str,
    address: &str,
    delegated: bool,
) -> Command {
    let uid = unsafe { libc::getuid() };
    // dep: subprocess(sudo) — native CI creates a disposable, resource-bounded systemd service.
    let mut command = Command::new("sudo");
    command
        .args([
            "-n",
            "systemd-run",
            "--wait",
            "--pipe",
            "--collect",
            "--expand-environment=no",
        ])
        .arg(format!("--unit=humaux-m17-{unit}-{}", std::process::id()))
        .arg(format!("--uid={uid}"))
        .arg(format!("--property=MemoryMax={memory}"))
        .arg(format!("--property=MemorySwapMax={swap}"))
        .arg(format!("--property=LimitAS={address}"));
    if delegated {
        command.args([
            "--property=Delegate=memory",
            "--property=DelegateSubgroup=member",
        ]);
    }
    command.args([
        "--property=OOMPolicy=kill",
        "--property=LimitCORE=0",
        "--property=LimitCPU=8",
        "--property=LimitFSIZE=64M",
        "--property=LimitNOFILE=32",
        "--property=TasksMax=32",
        "--property=NoNewPrivileges=yes",
        "--property=PrivateNetwork=yes",
        "--property=RestrictAddressFamilies=AF_UNIX",
        "--property=ProtectSystem=strict",
        "--property=RuntimeMaxSec=12s",
        "/usr/bin/env",
        "-i",
        "/bin/sh",
        "-ec",
    ]);
    command
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn tiny_png(animated: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 2, 1);
    encoder.set_color(png::ColorType::Grayscale);
    if animated {
        encoder.set_animated(2, 0).unwrap();
    }
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[10, 20]).unwrap();
    if animated {
        writer.write_image_data(&[30, 40]).unwrap();
    }
    writer.finish().unwrap();
    bytes
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn process_png(case: &str, bytes: Vec<u8>) -> Output {
    let mut body = Vec::new();
    ciborium::into_writer(&ciborium::value::Value::Bytes(bytes), &mut body).unwrap();
    let mut input = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    input.extend_from_slice(&body);
    let mut command = disposable_worker_group(case, "512M", "0", "512M", false);
    command.args([
        r#"exec "$1" parse-sandbox image-png --wall-ms 2000 --cpu-seconds 2 --frame-bytes 65536"#,
        "m17-image-fixture",
        env!("CARGO_BIN_EXE_humaux-worker"),
    ]);
    parse(command, &input)
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_image_decodes_a_single_png_in_the_native_sandbox() {
    if std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() != Ok("1") {
        return;
    }
    let output = process_png("image-decode", tiny_png(false));
    assert!(output.status.success(), "{output:?}");
    let [width, height]: [u32; 2] = ciborium::from_reader(&output.stdout[4..]).unwrap();
    assert_eq!(
        &output.stdout[..4],
        &u32::try_from(output.stdout.len() - 4)
            .unwrap()
            .to_be_bytes()
    );
    assert_eq!([width, height], [2, 1]);
    println!("M17 local PNG decoded width={width} height={height}");
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_a5_tiny_decode() {
    use sha2::{Digest, Sha256};

    assert_eq!(std::env::var("HUMAUX_REQUIRE_DOCKER").unwrap(), "1");
    let dir = std::path::PathBuf::from(std::env::var_os("RUNNER_TEMP").unwrap()).join("a5-tiny");
    for (name, width, size) in [("one.png", 1, 68), ("two.png", 2, 1024)] {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(bytes.len(), size);
        let digest = Sha256::digest(&bytes);
        let sha = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut decoder = png::Decoder::new(std::io::Cursor::new(&bytes));
        let info = decoder.read_header_info().unwrap();
        assert_eq!([info.width, info.height], [width, 1]);
        let pixels = u64::from(info.width) * u64::from(info.height);
        println!("A5 input {name} bytes={size} sha256={sha} pixels={pixels} test_limit=1");
        let decoded = if pixels > 1 && false {
            None
        } else {
            println!("A5 enter process_png {name}");
            let output = process_png("a5-tiny", bytes);
            assert!(output.status.success(), "{output:?}");
            let [w, h]: [u32; 2] = ciborium::from_reader(&output.stdout[4..]).unwrap();
            assert_eq!(
                &output.stdout[..4],
                &u32::try_from(output.stdout.len() - 4)
                    .unwrap()
                    .to_be_bytes()
            );
            assert_eq!([w, h], [width, 1]);
            println!("A5 decoded {name} width={w} height={h}");
            Some([w, h])
        };
        println!("A5 outcome {name} decoded={decoded:?}");
        assert_eq!(
            decoded.is_some(),
            name == "one.png",
            "{name} scaled test cap"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_image_refuses_animated_png_and_incomplete_pixels() {
    if std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() != Ok("1") {
        return;
    }
    for (case, png) in [
        ("image-animation", tiny_png(true)),
        ("image-incomplete", tiny_png(false)[..41].to_vec()),
    ] {
        let result = process_png(case, png);
        assert_eq!(result.status.code(), Some(65), "{case}: {result:?}");
        assert!(result.stdout.is_empty(), "{case}: {result:?}");
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_native_locked_scanner_budget_controls() {
    if std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() != Ok("1") {
        return;
    }
    let scanner = std::env::var("HUMAUX_TEST_GITLEAKS_BIN").unwrap();
    let digest = std::env::var("HUMAUX_TEST_GITLEAKS_SHA256").unwrap();
    let lock = include_str!("../../../release.lock");
    assert_eq!(lock.lines().nth(1).unwrap(), format!("{digest}  gitleaks"));
    let worker = env!("CARGO_BIN_EXE_humaux-worker");
    let fake = ["gh", "p_", "RkqFzVpLwNyHtBvDgXsWuCePjMoTnAiSyEkl"].concat();
    for (case, input, exit) in [
        ("clean", b"synthetic budget smoke\n".as_slice(), 0),
        ("hit", fake.as_bytes(), 23),
    ] {
        let mut command = disposable_worker_group(case, "512M", "0", "6144M", false);
        command.args([
            r#"
                cg=/sys/fs/cgroup$(/usr/bin/sed -n 's/^0:://p' /proc/self/cgroup)
                budget=$("$1" parse-sandbox --probe-scanner-budget --cgroup "$cg")
                test "$budget" = "SCANNER_BUDGET_READY memory_max=536870912 memory_swap_max=0 address_space=6442450944"
                test "$(ulimit -S -v)" = 6291456
                test "$(ulimit -H -v)" = 6291456
                printf 'scanner PID %s on %s admitted with %s\n' "$$" "$(/usr/bin/uname -r)" "$budget"
                exec "$2" stdin --no-banner --ignore-gitleaks-allow --redact --exit-code=23
            "#,
            "m17-native", worker, &scanner,
        ]);
        let output = parse(command, input);
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        let receipt = String::from_utf8_lossy(&output.stdout);
        let admission = receipt
            .lines()
            .find(|line| line.starts_with("scanner PID "))
            .unwrap();
        let pid: u32 = admission
            .split_whitespace()
            .nth(2)
            .unwrap()
            .parse()
            .unwrap();
        assert!(pid > 0, "{admission}");
        println!("m17 {case} {admission} exit={exit}");
    }
    let probe = r#"
        cg=/sys/fs/cgroup$(/usr/bin/sed -n 's/^0:://p' /proc/self/cgroup)
        exec "$1" parse-sandbox --probe-scanner-budget --cgroup "$cg"
    "#;
    for (case, swap, address) in [("swap", "1M", "6144M"), ("inherited-as", "0", "512M")] {
        let output = disposable_worker_group(case, "512M", swap, address, false)
            .args([probe, "m17-native", worker])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(75), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .any(|line| line == "WAITING")
        );
    }

    let output = disposable_worker_group("oom", "48M", "0", "6144M", false)
        .arg("exec /usr/bin/awk 'BEGIN { for (i=0; i<3000000; i++) a[i]=i; exit 41 }'")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("oom-kill"),
        "{output:?}"
    );
    println!("m17 48 MiB disposable group reported oom-kill");
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn m17_native_scanner_budget_inherits_a_tighter_parent() {
    if std::env::var("HUMAUX_REQUIRE_DOCKER").as_deref() != Ok("1") {
        return;
    }
    let output = disposable_worker_group("ancestor", "256M", "0", "6144M", true)
        .args([
            r#"
                member=/sys/fs/cgroup$(/usr/bin/sed -n 's/^0:://p' /proc/self/cgroup)
                envelope=$(/usr/bin/dirname "$member")
                test "$(/usr/bin/basename "$member")" = member
                test ! -e "$member/memory.max"
                test ! -e "$member/memory.swap.max"
                test "$(/usr/bin/cat "$envelope/memory.max")" = 268435456
                test "$(/usr/bin/cat "$envelope/memory.swap.max")" = 0
                if /usr/bin/grep -qw memory "$envelope/cgroup.subtree_control"; then exit 1; fi
                printf 'member=%s inherits parent memory.max=268435456 memory.swap.max=0\n' "$member" >&2
                exec "$1" parse-sandbox --probe-scanner-budget --cgroup "$envelope"
            "#,
            "m17-native",
            env!("CARGO_BIN_EXE_humaux-worker"),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"SCANNER_BUDGET_READY memory_max=268435456 memory_swap_max=0 address_space=6442450944\n"
    );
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
