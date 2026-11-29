//! `xtask::tests::version` — binary version reporting and contract gate exit status.
//! Depends-on: crates=[humaux-telemetry]; services=[subprocess(git), subprocess(xtask)];
//!   env=[CARGO_BIN_EXE_xtask, CARGO_MANIFEST_DIR, CARGO_PKG_VERSION, GITHUB_ACTIONS, GITHUB_EVENT_NAME,
//!   GITHUB_EVENT_PATH, HUMAUX_BUILD_GIT_SHA, HUMAUX_BUILD_TIME, PATH]; modules=[humaux-telemetry]
//! Called-by: [cargo-test]
//! Invariants: [the binary runs with a cleared environment and closed stdin and exits on its own]
//! Spec: ADR-0066 D-D; ADR-0066 D-R; ADR-0066 D-S; Baseline §33.1; §80.3

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// With the sha this cargo invocation burned in (the binary read the same `option_env!`): the shared version line
/// whose first token is `xtask` (build.sh's `loadgen:xtask`), exit 0; without one: exit 2 naming the missing
/// object — never the usage text. Fault (review P1, 2026-10-08): no `--version` arm ⇒ usage, exit 2 ⇒ red.
#[test]
fn version_flag_prints_the_xtask_line() {
    // dep: subprocess(xtask) — the binary under test
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .expect("run xtask --version");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(!stderr.contains("usage:"), "{stderr}");
    match humaux_telemetry::version_line(
        "xtask",
        env!("CARGO_PKG_VERSION"),
        option_env!("HUMAUX_BUILD_GIT_SHA"),
        option_env!("HUMAUX_BUILD_TIME"),
    ) {
        Ok(line) => assert_eq!(
            (out.status.code(), stdout.trim_end()),
            (Some(0), line.as_str())
        ),
        Err(reason) => {
            assert_eq!(out.status.code(), Some(2), "{stdout}{stderr}");
            assert!(stderr.contains(&reason), "{stderr}");
        }
    }
    assert!(
        include_str!("../../deploy/release/build.sh").contains("loadgen:xtask"),
        "the manifest's loadgen binary is this binary's name"
    );
}

struct ContractFixture(PathBuf);

const WORKFLOW: &str = ".github/workflows/ci.yml";
const CONTRACTS: &str = "contracts/mcp";

impl Drop for ContractFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepare_contract_fixture(path: &OsStr) -> ContractFixture {
    let root = std::env::temp_dir().join(format!("xtask-r55-cli-{}", std::process::id()));
    fs::create_dir(&root).expect("create isolated contract fixture");
    let fixture = ContractFixture(root);
    let root = &fixture.0;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for file in [
        WORKFLOW,
        "docs/architecture/Baseline_2.9.md",
        "config/features.toml",
    ] {
        let target = root.join(file);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(source.join(file), target).unwrap();
    }
    fs::create_dir_all(root.join(CONTRACTS)).unwrap();
    for entry in fs::read_dir(source.join(CONTRACTS)).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), root.join(CONTRACTS).join(entry.file_name())).unwrap();
        }
    }

    let git = |args: &[&str]| {
        // dep: subprocess(git) — establish an event base and a distinct fixture HEAD
        let output = Command::new("git")
            .current_dir(root)
            .env_clear()
            .env("PATH", path)
            .args([
                "-c",
                "user.name=R55 fixture",
                "-c",
                "user.email=r55-fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=.fixture-hooks-disabled",
            ])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run fixture git");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    git(&["init", "-q", "--object-format=sha1"]);
    git(&[
        "add",
        "--",
        WORKFLOW,
        "docs/architecture/Baseline_2.9.md",
        CONTRACTS,
    ]);
    git(&["commit", "-qm", "Fixture base"]);
    let base = git(&["rev-parse", "HEAD"]);
    let base = base.trim();
    git(&["add", "--", "config/features.toml"]);
    git(&["commit", "-qm", "Fixture feature registry"]);
    let event = root.join("event.json");
    fs::write(
        &event,
        format!(r#"{{"pull_request":{{"base":{{"sha":"{base}"}}}}}}"#),
    )
    .unwrap();
    fixture
}

#[test]
fn contract_gate_exit_codes_reach_the_process() {
    let path = std::env::var_os("PATH").expect("Git must be available to the fixture");
    let fixture = prepare_contract_fixture(&path);
    let root = &fixture.0;
    let event = root.join("event.json");
    let xtask = |subcommand: &str| {
        // dep: subprocess(xtask) — validate the executable's exit status
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg(subcommand)
            .current_dir(root)
            .env_clear()
            .env("PATH", &path)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_EVENT_NAME", "pull_request")
            .env("GITHUB_EVENT_PATH", &event)
            .stdin(Stdio::null())
            .output()
            .expect("run xtask contract fixture")
    };

    let impact_ok = xtask("contract-impact");
    let lock_ok = xtask("mcp-contract-lock");
    let workflow_path = root.join(WORKFLOW);
    let workflow = fs::read_to_string(&workflow_path).unwrap();
    let step = "        run: cargo xtask config-check\n";
    assert_eq!(workflow.matches(step).count(), 1);
    fs::write(
        workflow_path,
        workflow.replacen(step, "        run: echo fixture\n", 1),
    )
    .unwrap();
    let impact_rejected = xtask("contract-impact");
    let schema_path = root.join(CONTRACTS).join("remember.schema.json");
    let mut schema = fs::read(&schema_path).unwrap();
    schema.push(b' ');
    fs::write(schema_path, schema).unwrap();
    let lock_rejected = xtask("mcp-contract-lock");
    let cases = [
        (
            "contract-impact compliant",
            impact_ok,
            0,
            "FEATURE_REGISTRY/G80-41: pass",
        ),
        (
            "contract-impact rejected",
            impact_rejected,
            1,
            "FEATURE_REGISTRY/G80-41: fail",
        ),
        (
            "mcp-contract-lock compliant",
            lock_ok,
            0,
            "mcp-contract-lock: pass",
        ),
        (
            "mcp-contract-lock rejected",
            lock_rejected,
            1,
            "remember.schema.json SHA-256 mismatch",
        ),
    ];
    let failures: Vec<_> = cases
        .into_iter()
        .filter_map(|(label, output, code, marker)| {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            println!("{label}: exit={:?}\n{stdout}{stderr}", output.status.code());
            (output.status.code() != Some(code)
                || !(stdout.contains(marker) || stderr.contains(marker)))
            .then_some(label)
        })
        .collect();
    assert!(
        failures.is_empty(),
        "unexpected process outcomes: {failures:?}"
    );
}
