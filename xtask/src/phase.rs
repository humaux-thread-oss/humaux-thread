//! `xtask::phase` — single source of truth for the repo's current delivery Phase (PHASE file).
//! Depends-on: crates=[]; services=[]; env=[CARGO_MANIFEST_DIR]; modules=[]
//! Called-by: [xtask::benchset_declaration, xtask::dod_check, xtask::known_red, xtask::main]
//! Invariants: [PHASE file is the only input; no subcommand may default an unset --phase to 0]
//! Spec: Baseline §1.14; §69
//!
//! G80-16 and G80-33 read the checked-in `PHASE` (§69) so CI cannot exempt later phases by omitting `--phase`.

use std::fs;
use std::path::Path;

pub const PHASE_FILE: &str = "PHASE";

/// An explicit malformed `--phase` exits with usage status 2 so the §69 gates cannot evaluate the wrong phase.
#[must_use]
pub fn current_phase(args: &[String]) -> u32 {
    match parse_phase_override(args) {
        Ok(Some(n)) => n,
        Ok(None) => read_phase_file(&locate_phase_file()),
        Err(bad) => {
            eprintln!("usage: --phase <N> (N: unsigned integer), got `{bad}`");
            std::process::exit(2);
        }
    }
}

fn parse_phase_override(args: &[String]) -> Result<Option<u32>, String> {
    let mut found = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let raw = if a == "--phase" {
            it.next().map_or("", String::as_str)
        } else if let Some(v) = a.strip_prefix("--phase=") {
            v
        } else {
            continue;
        };
        found = Some(raw.parse().map_err(|_| raw.to_string())?);
    }
    Ok(found)
}

/// Fall back to `CARGO_MANIFEST_DIR/..` because `cargo test -p xtask` runs from `xtask/` (see `tests::no_args_reads_the_repo_phase_file_not_zero`).
fn locate_phase_file() -> std::path::PathBuf {
    let cwd = std::path::PathBuf::from(PHASE_FILE);
    if cwd.exists() {
        return cwd;
    }
    let from_manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(PHASE_FILE);
    if from_manifest.exists() {
        from_manifest
    } else {
        cwd
    }
}

/// A missing or invalid `PHASE` panics so an invalid checkout cannot silently select a phase (§69).
#[must_use]
pub fn read_phase_file(path: &Path) -> u32 {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "missing object: {} —— 当前相位的唯一真源（随仓库提交，缺失 = 树坏了）: {e}",
            path.display()
        )
    });
    raw.trim().parse().unwrap_or_else(|_| {
        panic!(
            "{} 内容不是整数（实得 {:?}）——单行相位号，别放别的",
            path.display(),
            raw.trim()
        )
    })
}

const NEXT_PHASE_MARKERS: [(u32, &str, &str); 3] = [
    (8, "crates/application/src/continuity.rs", "占位模块"),
    // Use the Contribution marker for the start of Phase 9 delivery (§12) and the §69 verifiers for acceptance.
    (9, "crates/application/src/contribute.rs", "占位模块"),
    // Phase 10 requires separate enablement (§12.2), so removing the worker's disabled marker must make a stale `PHASE` fail.
    (
        10,
        "bins/public-worker/src/main.rs",
        "Phase10 resident evolution is not enabled",
    ),
];

pub fn run(_args: &[String]) -> i32 {
    let phase = read_phase_file(Path::new(PHASE_FILE));
    let mut failed = false;

    for (marker_phase, file, placeholder_needle) in NEXT_PHASE_MARKERS {
        if marker_phase <= phase {
            continue; // 已经承认的相位，不再看它的 marker。
        }
        match fs::read_to_string(file) {
            Err(_) => {
                println!(
                    "phase-check: not_applicable — phase {marker_phase} 的 marker 缺失 \
                     (missing object: {file})"
                );
            }
            Ok(src) if src.contains(placeholder_needle) => {
                println!(
                    "phase-check: pass — PHASE={phase}，phase {marker_phase} 的交付物仍是占位"
                );
            }
            Ok(_) => {
                eprintln!(
                    "phase-check: fail — {file} 已不再是占位（phase {marker_phase} 的交付已经\
                     开始），但 PHASE 仍是 {phase}。把 PHASE 提到 {marker_phase} 并在 \
                     NEXT_PHASE_MARKERS 里登记 phase {} 的 marker。",
                    marker_phase + 1
                );
                failed = true;
            }
        }
    }

    i32::from(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_file(content: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "phase-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn cli_override_wins_over_the_file() {
        assert_eq!(current_phase(&["--phase".into(), "3".into()]), 3);
        assert_eq!(current_phase(&["--phase=12".into()]), 12);
    }

    #[test]
    fn a_bad_phase_value_is_an_error_not_ignored() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_phase_override(&args(&["--phase", "3"])), Ok(Some(3)));
        assert_eq!(parse_phase_override(&args(&["--phase=12"])), Ok(Some(12)));
        assert_eq!(parse_phase_override(&args(&["--other"])), Ok(None));
        assert_eq!(
            parse_phase_override(&args(&["--phase", "--release"])),
            Err("--release".to_string())
        );
        assert_eq!(parse_phase_override(&args(&["--phase=x"])), Err("x".into()));
        assert_eq!(
            parse_phase_override(&args(&["--phase"])),
            Err(String::new())
        );
        assert_eq!(
            parse_phase_override(&args(&["--phase", "-1"])),
            Err("-1".into())
        );
    }

    #[test]
    fn no_args_reads_the_repo_phase_file_not_zero() {
        let n = current_phase(&[]);
        assert!(
            n >= 8,
            "PHASE 真源读出 {n}，低于已交付的相位 8——相位只进不退"
        );
    }

    #[test]
    #[should_panic(expected = "不是整数")]
    fn a_garbage_phase_file_panics_instead_of_defaulting() {
        let p = tmp_file("seven\n");
        let _ = read_phase_file(&p);
    }

    #[test]
    #[should_panic(expected = "missing object")]
    fn a_missing_phase_file_panics_naming_the_object() {
        let _ = read_phase_file(Path::new("/nonexistent/PHASE"));
    }
}
