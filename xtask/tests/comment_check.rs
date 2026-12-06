//! `xtask::tests::comment_check` — exercises the PR comment checker with disposable Git commits.
//! Depends-on: crates=[]; services=[subprocess(git), subprocess(xtask)]; env=[CARGO_BIN_EXE_xtask]; modules=[]
//! Called-by: [cargo-test]
//! Invariants: [each violation is injected and withdrawn in a disposable repository; the real checker must report both transitions]
//! Spec: Baseline §80.1

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const FILE: &str = "src/example.rs";
const GOOD: &str = r###"//! `example` — Fixture.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [tests]
//! Invariants: [fixed input]
//! Spec: none
//! Box: example
//!   continuation
//!
//! Context for the fixture.
#[allow(dead_code)] // the fixture is read through Git objects
fn run() {
    // dep: fs(input) — fixture marker
    let input = r##"
    // ponytail: this is literal content
    /* raw content */
    "##;
    /* This prose restates the code.
       /* Nested explanation. */
    */
    // Preserve input for tests::audit.
    let _ = input;
}
"###;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("xtask-comment-check-{}", std::process::id()));
        fs::create_dir(&root).expect("create isolated fixture directory");
        let fixture = Self(root);
        fixture.git(&["init", "-q"]);
        fixture.git(&["config", "user.email", "fixture@example.invalid"]);
        fixture.git(&["config", "user.name", "Comment check fixture"]);
        fixture.git(&["config", "core.autocrlf", "false"]);
        fixture.git(&["config", "commit.gpgsign", "false"]);
        fs::create_dir(fixture.0.join("src")).unwrap();
        fs::write(fixture.0.join("B01.files"), format!("{FILE}\n")).unwrap();
        fixture
    }

    fn git(&self, args: &[&str]) -> String {
        // dep: subprocess(git) — create or read throwaway fixture commits
        let output = Command::new("git")
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("git fixture command");
        assert!(output.status.success(), "{args:?}: {:?}", output);
        String::from_utf8(output.stdout).unwrap()
    }

    fn commit(&self, source: &str) -> String {
        fs::write(self.0.join(FILE), source).unwrap();
        self.git(&["add", "src", "B01.files"]);
        self.git(&["commit", "-qm", "fixture", "--allow-empty"]);
        self.git(&["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn check(&self, base: &str, head: &str, cmt: bool) -> (Output, String) {
        // dep: subprocess(xtask) — use the same command and Git inputs as the PR report
        let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
        command
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .args(["comment-check", base, head]);
        if cmt {
            command.args(["--cmt-files", "B01.files"]);
        }
        let output = command.output().expect("run comment-check");
        let stdout = String::from_utf8(output.stdout.clone()).unwrap();
        (output, stdout)
    }

    fn expect(&self, case: &str, base: &str, head: &str, cmt: bool, code: i32, expected: &str) {
        let (output, stdout) = self.check(base, head, cmt);
        println!("{case}: exit={:?}\n{stdout}", output.status.code());
        assert_eq!(output.status.code(), Some(code), "{case}: {output:?}");
        assert!(
            stdout.contains(expected),
            "{case}: missing {expected:?} in {stdout}"
        );
    }
}

fn fault_cases(clean: &str) -> [(&'static str, String, bool, &'static str); 7] {
    [
        (
            "ordinary ponytail",
            clean.replace("    let _", "    // ponytail: temporary\n    let _"),
            false,
            "new process marker \"ponytail:\"",
        ),
        (
            "raw string",
            clean.replace("this is literal content", "new literal content"),
            true,
            "Rust tokens changed",
        ),
        (
            "machine annotation",
            clean.replace("    // dep: fs(input) — fixture marker\n", ""),
            true,
            "protected // dep: comment changed",
        ),
        (
            "legacy Box",
            clean.replace("//!   continuation\n", ""),
            true,
            "protected Box comment changed",
        ),
        (
            "machine field",
            clean.replace("//! Called-by: [tests]\n", ""),
            true,
            "protected Called-by comment changed",
        ),
        (
            "lint rationale deleted",
            clean.replace(" // the fixture is read through Git objects", ""),
            true,
            "rationale removed from allow(dead_code)",
        ),
        (
            "new unreasoned suppression",
            clean.replace("fn run()", "#[expect(unused)]\nfn run()"),
            false,
            "expect(unused) has no reason",
        ),
    ]
}

#[test]
fn comment_check_reports_injected_faults_and_recovered_fixtures() {
    let fixture = Fixture::new();
    let base = fixture.commit(GOOD);
    let clean = GOOD
        .replace(
            "    /* This prose restates the code.\n       /* Nested explanation. */\n    */\n",
            "",
        )
        .replace("//! Context for the fixture.", "//! Fixture context.");
    let normal = fixture.commit(&clean);
    fixture.expect(
        "comment-only control",
        &base,
        &normal,
        true,
        0,
        "deleted=4 added=1",
    );
    fixture.expect(
        "retained Why",
        &base,
        &normal,
        true,
        0,
        "retained Why candidate",
    );
    fixture.expect(
        "unrelated PR",
        &base,
        &base,
        false,
        0,
        "not_applicable: comment-check",
    );

    for (case, source, cmt, diagnosis) in fault_cases(&clean) {
        let fault = fixture.commit(&source);
        println!(
            "{case} injection patch:\n{}",
            fixture.git(&["diff", "--binary", &normal, &fault])
        );
        fixture.expect(case, &base, &fault, cmt, 1, diagnosis);
        let restored = fixture.commit(&clean);
        fixture.expect(
            &format!("{case} withdrawn"),
            &base,
            &restored,
            cmt,
            0,
            "pass: comment-check",
        );
    }

    fs::write(fixture.0.join("src/extra.rs"), "// extra\n").unwrap();
    let outside = fixture.commit(&clean);
    println!(
        "extra path injection patch:\n{}",
        fixture.git(&["diff", "--binary", &normal, &outside])
    );
    fixture.expect(
        "extra path",
        &base,
        &outside,
        true,
        1,
        "outside the CMT allowlist",
    );
    fs::remove_file(fixture.0.join("src/extra.rs")).unwrap();
    let restored = fixture.commit(&clean);
    fixture.expect(
        "extra path withdrawn",
        &base,
        &restored,
        true,
        0,
        "pass: comment-check",
    );
}
