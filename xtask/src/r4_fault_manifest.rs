//! `xtask::r4_fault_manifest` — parses and validates contracts/r4_fault_manifest.toml.
//! Depends-on: crates=[ring, serde_json, toml]; services=[subprocess(cargo), subprocess(git)]; env=[CARGO_MANIFEST_DIR, HUMAUX_TEST_DISPOSABLE_CLUSTER]; modules=[]
//! Called-by: [xtask::known_red, xtask::main]
//! Invariants: [every fault_case entry must carry all ROOT_KEYS; a missing key names the file and the key]
//! Spec: Baseline §11.2.5.1; ADR-0008
//!
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

const MANIFEST_PATH: &str = "contracts/r4_fault_manifest.toml";
const ROOT_KEYS: &[&str] = &[
    "canon_ref",
    "fault_case",
    "gate",
    "phase",
    "provider_mode",
    "schema_version",
];
const CASE_KEYS: &[&str] = &[
    "case_id",
    "dispatch_expectation",
    "durable_observation",
    "fault_injection",
    "gate_id",
    "probe_axes",
    "requires_fresh_connection",
    "runner_case_id",
    "sql_case_id",
    "variant",
];
const PROBE_AXES: &[&str] = &["candidate", "disclosure", "execution", "job", "ledger"];
const EVIDENCE_MARKER: &str = "R4_FAULT_EVIDENCE ";

pub fn run(args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: cargo xtask r4-fault-manifest");
        return 2;
    }

    let path = workspace_root().join(MANIFEST_PATH);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) => {
            eprintln!("G-R4-FAULT-MANIFEST FAIL: {}: {error}", path.display());
            return 1;
        }
    };

    match validate(&raw) {
        Ok(()) => {
            println!("G-R4-FAULT-MANIFEST PASS: keyed contract and evidence mappings are exact");
            0
        }
        Err(errors) => {
            for error in errors {
                eprintln!("G-R4-FAULT-MANIFEST FAIL: {error}");
            }
            1
        }
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must be a workspace member")
        .to_path_buf()
}

#[allow(clippy::too_many_lines)] // One pass keeps every closed manifest mapping in one diagnostic context.
fn validate(raw: &str) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let compact = raw
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if compact.contains("phase10") {
        errors.push("Phase10 is outside the R4 manifest boundary".to_owned());
    }
    if compact.contains("liveprovider") {
        errors.push("live-provider evidence is outside the R4 manifest boundary".to_owned());
    }

    let value = match toml::from_str::<toml::Value>(raw) {
        Ok(value) => value,
        Err(error) => return Err(vec![format!("invalid TOML: {error}")]),
    };
    let Some(root) = value.as_table() else {
        return Err(vec!["manifest root must be a TOML table".to_owned()]);
    };

    validate_keys("manifest", root, ROOT_KEYS, &mut errors);
    validate_integer(root, "schema_version", 1, &mut errors);
    validate_integer(root, "phase", 9, &mut errors);
    validate_string(root, "gate", "G-R4-FAULT-MANIFEST", &mut errors);
    validate_string(root, "provider_mode", "recording", &mut errors);
    validate_string(
        root,
        "canon_ref",
        "docs/architecture/Baseline_2.9.md §11.2.5.1",
        &mut errors,
    );

    let expected_pairs = expected_pairs();
    let mut actual_pairs = BTreeSet::new();
    let mut case_ids = BTreeSet::new();
    let mut sql_case_ids = BTreeSet::new();
    let cases = match root.get("fault_case").and_then(toml::Value::as_array) {
        Some(cases) => cases,
        None => {
            errors.push("fault_case must be an array of tables".to_owned());
            return Err(errors);
        }
    };

    for (index, value) in cases.iter().enumerate() {
        let label = format!("fault_case[{index}]");
        let Some(case) = value.as_table() else {
            errors.push(format!("{label} must be a table"));
            continue;
        };
        validate_keys(&label, case, CASE_KEYS, &mut errors);

        let Some(gate_id) = required_string(case, "gate_id", &label, &mut errors) else {
            continue;
        };
        let Some(variant) = required_string(case, "variant", &label, &mut errors) else {
            continue;
        };
        let pair = (gate_id.to_owned(), variant.to_owned());
        if !actual_pairs.insert(pair.clone()) {
            errors.push(format!("duplicate acceptance key ({gate_id}, {variant})"));
        }

        let expected_case_id = case_id(gate_id, variant);
        validate_string(case, "case_id", &expected_case_id, &mut errors);
        if let Some(actual_case_id) = case.get("case_id").and_then(toml::Value::as_str)
            && !case_ids.insert(actual_case_id.to_owned())
        {
            errors.push(format!("duplicate case_id {actual_case_id}"));
        }

        let expected_sql_case_id = if pair == ("R4-FG-05".to_owned(), "BASE".to_owned()) {
            "NONE".to_owned()
        } else {
            format!("sql_{expected_case_id}")
        };
        validate_string(case, "sql_case_id", &expected_sql_case_id, &mut errors);
        if let Some(actual_sql_case_id) = case.get("sql_case_id").and_then(toml::Value::as_str)
            && actual_sql_case_id != "NONE"
            && !sql_case_ids.insert(actual_sql_case_id.to_owned())
        {
            errors.push(format!("duplicate sql_case_id {actual_sql_case_id}"));
        }

        let runner_case_id = expected_runner_case_id(gate_id, variant);
        validate_string(case, "runner_case_id", runner_case_id, &mut errors);
        validate_string(
            case,
            "dispatch_expectation",
            expected_dispatch(runner_case_id),
            &mut errors,
        );
        validate_probe_axes(case, &label, &mut errors);
        validate_bool(case, "requires_fresh_connection", true, &mut errors);
        validate_nonempty(case, "fault_injection", &label, &mut errors);
        validate_nonempty(case, "durable_observation", &label, &mut errors);
    }

    for missing in expected_pairs.difference(&actual_pairs) {
        errors.push(format!(
            "missing acceptance key ({}, {})",
            missing.0, missing.1
        ));
    }
    for extra in actual_pairs.difference(&expected_pairs) {
        errors.push(format!("extra acceptance key ({}, {})", extra.0, extra.1));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn expected_pairs() -> BTreeSet<(String, String)> {
    let mut pairs = (1..=17)
        .map(|number| (format!("R4-FG-{number:02}"), "BASE".to_owned()))
        .collect::<BTreeSet<_>>();
    for variant in [
        "B_GATE_FAIL",
        "SCAN_REJECT",
        "PROVIDER_DEFINITE_FAILURE",
        "TIMEOUT",
    ] {
        pairs.insert(("R4-FG-18".to_owned(), variant.to_owned()));
    }
    pairs
}

fn case_id(gate_id: &str, variant: &str) -> String {
    let gate = gate_id
        .strip_prefix("R4-FG-")
        .unwrap_or(gate_id)
        .to_ascii_lowercase();
    format!("r4_fg_{gate}_{}", variant.to_ascii_lowercase())
}

fn expected_runner_case_id(gate_id: &str, variant: &str) -> &'static str {
    match (gate_id, variant) {
        ("R4-FG-04", "BASE") => "runner_a_reserve_crash_zero_dispatch",
        ("R4-FG-05", "BASE") => "runner_a_response_before_commit_zero_redispatch",
        ("R4-FG-08", "BASE") | ("R4-FG-18", "TIMEOUT") => {
            "runner_b_reserve_timeout_zero_redispatch"
        }
        ("R4-FG-09", "BASE") => "runner_b_scanner_unknown_zero_redispatch",
        ("R4-FG-15", "BASE") => "runner_reserved_successor_zero_redispatch",
        ("R4-FG-13" | "R4-FG-17", "BASE")
        | ("R4-FG-18", "B_GATE_FAIL" | "SCAN_REJECT" | "PROVIDER_DEFINITE_FAILURE") => {
            "runner_live_late_and_outcomes"
        }
        _ => "NONE",
    }
}

fn expected_dispatch(runner_case_id: &str) -> &'static str {
    match runner_case_id {
        "NONE" => "NOT_APPLICABLE",
        "runner_a_reserve_crash_zero_dispatch" => "ZERO_AFTER_RESERVE",
        "runner_reserved_successor_zero_redispatch" => "ZERO_ON_RESERVED_SUCCESSOR",
        _ => "ONE_INITIAL_ZERO_REDISPATCH",
    }
}

fn validate_keys(label: &str, table: &toml::Table, expected: &[&str], errors: &mut Vec<String>) {
    let actual = table.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    for missing in expected.difference(&actual) {
        errors.push(format!("{label} missing field {missing}"));
    }
    for extra in actual.difference(&expected) {
        errors.push(format!("{label} has unknown field {extra}"));
    }
}

fn required_string<'a>(
    table: &'a toml::Table,
    key: &str,
    label: &str,
    errors: &mut Vec<String>,
) -> Option<&'a str> {
    match table.get(key).and_then(toml::Value::as_str) {
        Some(value) => Some(value),
        None => {
            errors.push(format!("{label}.{key} must be a string"));
            None
        }
    }
}

fn validate_string(table: &toml::Table, key: &str, expected: &str, errors: &mut Vec<String>) {
    match table.get(key).and_then(toml::Value::as_str) {
        Some(actual) if actual == expected => {}
        Some(actual) => errors.push(format!(
            "{key} mapping mismatch: expected {expected}, found {actual}"
        )),
        None => errors.push(format!("{key} must be the string {expected}")),
    }
}

fn validate_integer(table: &toml::Table, key: &str, expected: i64, errors: &mut Vec<String>) {
    match table.get(key).and_then(toml::Value::as_integer) {
        Some(actual) if actual == expected => {}
        Some(actual) => errors.push(format!("{key} must be {expected}, found {actual}")),
        None => errors.push(format!("{key} must be the integer {expected}")),
    }
}

fn validate_bool(table: &toml::Table, key: &str, expected: bool, errors: &mut Vec<String>) {
    match table.get(key).and_then(toml::Value::as_bool) {
        Some(actual) if actual == expected => {}
        Some(actual) => errors.push(format!("{key} must be {expected}, found {actual}")),
        None => errors.push(format!("{key} must be a boolean")),
    }
}

fn validate_nonempty(table: &toml::Table, key: &str, label: &str, errors: &mut Vec<String>) {
    match table.get(key).and_then(toml::Value::as_str) {
        Some(value) if !value.trim().is_empty() => {}
        _ => errors.push(format!("{label}.{key} must be a non-empty string")),
    }
}

fn validate_probe_axes(table: &toml::Table, label: &str, errors: &mut Vec<String>) {
    let Some(values) = table.get("probe_axes").and_then(toml::Value::as_array) else {
        errors.push(format!("{label}.probe_axes must be an array"));
        return;
    };
    let axes = values
        .iter()
        .filter_map(toml::Value::as_str)
        .collect::<BTreeSet<_>>();
    let expected = PROBE_AXES.iter().copied().collect::<BTreeSet<_>>();
    if values.len() != axes.len() || axes != expected {
        errors.push(format!(
            "{label}.probe_axes must be the exact execution/job/ledger/disclosure/candidate set"
        ));
    }
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn checkout_sha() -> Result<String, String> {
    // dep: subprocess(git) — §11.2.5.1 evidence must bind to the observer checkout.
    let output = Command::new("git")
        .current_dir(workspace_root())
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map_err(|error| format!("read checkout SHA: {error}"))?;
    if !output.status.success() {
        return Err(format!("git rev-parse HEAD: {}", output.status));
    }
    let sha = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
    Ok(sha.trim().to_owned())
}

pub fn check_capture(path: &Path, trusted_sha256: &str) -> Result<(), String> {
    let manifest = fs::read_to_string(workspace_root().join(MANIFEST_PATH))
        .map_err(|error| format!("{MANIFEST_PATH}: {error}"))?;
    let capture =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    verify_capture(&manifest, &checkout_sha()?, &capture, trusted_sha256)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Source {
    Sql,
    Runner,
}

fn manifest_cases(manifest: &str) -> Result<Vec<toml::Value>, String> {
    validate(manifest).map_err(|errors| errors.join("; "))?;
    let raw: toml::Value = toml::from_str(manifest).map_err(|error| error.to_string())?;
    Ok(raw["fault_case"]
        .as_array()
        .expect("validated cases")
        .clone())
}

fn verify_capture(
    manifest: &str,
    head: &str,
    capture: &str,
    trusted_sha256: &str,
) -> Result<(), String> {
    if sha256(capture.as_bytes()) != trusted_sha256 {
        return Err("R4 capture digest does not match the trusted artifact".into());
    }
    let start = format!("ref={head} cargo test ");
    let end = format!("TARGETED RESULT exit=0 ref={head}");
    if !capture
        .lines()
        .next()
        .is_some_and(|line| line.starts_with(&start))
        || capture.lines().last() != Some(end.as_str())
    {
        return Err(format!(
            "R4 capture has no successful targeted run for checkout {head}"
        ));
    }
    verify_records(manifest, head, capture)
}

fn verify_records(manifest: &str, head: &str, capture: &str) -> Result<(), String> {
    let cases = manifest_cases(manifest)?;
    let mut expected = BTreeMap::new();
    for case in &cases {
        let get = |name: &str| case[name].as_str().expect("validated case field");
        let pair = (get("gate_id"), get("variant"));
        for (source, field) in [
            (Source::Sql, "sql_case_id"),
            (Source::Runner, "runner_case_id"),
        ] {
            let case_id = get(field);
            if case_id != "NONE" {
                expected.insert(
                    (pair.0.to_owned(), pair.1.to_owned(), source),
                    (case_id, get("dispatch_expectation")),
                );
            }
        }
    }

    let manifest_sha256 = sha256(manifest.as_bytes());
    for (_, raw) in capture
        .lines()
        .filter_map(|line| line.split_once(EVIDENCE_MARKER))
    {
        let record: Value = serde_json::from_str(raw)
            .map_err(|error| format!("malformed R4 evidence record: {error}"))?;
        let gate = record["gate_id"]
            .as_str()
            .ok_or("R4 record has no gate_id")?;
        let variant = record["variant"]
            .as_str()
            .ok_or("R4 record has no variant")?;
        let (source, id) = match (record.get("sql_case_id"), record.get("case_id")) {
            (Some(id), None) => (Source::Sql, id),
            (None, Some(id)) => (Source::Runner, id),
            _ => return Err(format!("{gate}/{variant}: ambiguous R4 evidence source")),
        };
        let label = format!("{source:?} {gate}/{variant}");
        let (case_id, dispatch) = expected
            .remove(&(gate.to_owned(), variant.to_owned(), source))
            .ok_or_else(|| format!("{label}: unexpected or duplicate R4 case"))?;
        verify_record(
            &record,
            id,
            case_id,
            dispatch,
            (gate, variant, source),
            head,
            &manifest_sha256,
        )?;
    }
    if !expected.is_empty() {
        let missing = expected
            .keys()
            .map(|(gate, variant, side)| format!("{side:?} {gate}/{variant}"))
            .collect::<Vec<_>>();
        return Err(format!("missing R4 evidence: {}", missing.join(", ")));
    }
    Ok(())
}

fn verify_record(
    record: &Value,
    id: &Value,
    case_id: &str,
    dispatch: &str,
    (gate, variant, source): (&str, &str, Source),
    head: &str,
    manifest_sha256: &str,
) -> Result<(), String> {
    let label = format!("{source:?} {gate}/{variant}");
    if record["checkout_sha"] != head {
        return Err(format!("{label}: checkout SHA mismatch, expected {head}"));
    }
    if id != case_id
        || record["durable_observation_connection"] != "reconnected"
        || record["phase10"] != false
    {
        return Err(format!(
            "{label}: R4 case identity or observation boundary mismatch"
        ));
    }
    let observation = expected_observation(gate, variant, source)
        .ok_or_else(|| format!("{label}: no durable observation rule"))?;
    let observed = &record["observation"];
    if observed.is_null()
        || (observed["execution_state"] == "READY_A"
            && observed["job_status"] == "PENDING"
            && observation["job_status"] != "PENDING")
    {
        return Err(format!(
            "{label}: missing durable fault outcome (enqueue-only evidence)"
        ));
    }
    if observed != &observation {
        return Err(format!(
            "{label}: observation mismatch; expected {observation}, read {observed}"
        ));
    }
    verify_source(record, observed, source, dispatch, manifest_sha256, &label)
}

fn verify_source(
    record: &Value,
    observed: &Value,
    source: Source,
    dispatch: &str,
    manifest_sha256: &str,
    label: &str,
) -> Result<(), String> {
    match source {
        Source::Sql => {
            if record["provider"] != "not_applicable"
                || record["probe_axes"]
                    != json!(["execution", "job", "ledger", "disclosure", "candidate"])
            {
                return Err(format!(
                    "{label}: SQL probe axes or provider boundary mismatch"
                ));
            }
        }
        Source::Runner => {
            if record["provider"] != "recording"
                || record["manifest_sha256"] != manifest_sha256
                || record["external_provider_calls"] != 0
            {
                return Err(format!(
                    "{label}: runner manifest or recording-provider boundary mismatch"
                ));
            }
            let initial = match dispatch {
                "ZERO_AFTER_RESERVE" | "ZERO_ON_RESERVED_SUCCESSOR" => 0,
                "ONE_INITIAL_ZERO_REDISPATCH" => {
                    u64::from(!observed["coverage_ledger_status"].is_null())
                        + u64::from(!observed["assessment_ledger_status"].is_null())
                }
                _ => return Err(format!("{label}: unsupported runner dispatch expectation")),
            };
            if record["dispatch_before"] != 0
                || record["dispatch_after_first"] != initial
                || record["dispatch_after_successor"] != initial
                || record["dispatch_successor_delta"] != 0
            {
                return Err(format!(
                    "{label}: dispatch mismatch; expected {initial} initial and zero redispatch, read {record}"
                ));
            }
        }
    }
    Ok(())
}

fn expected_observation(gate: &str, variant: &str, source: Source) -> Option<Value> {
    use Source::{Runner, Sql};
    const RECONCILE: Option<&str> = Some("RECONCILIATION_REQUIRED");
    const NO_CALL: (Option<&str>, Option<&str>) = (None, None);
    const RESERVED: (Option<&str>, Option<&str>) = (Some("RESERVED"), None);
    const SUCCESS: (Option<&str>, Option<&str>) = (Some("SUCCEEDED"), Some("SUCCESS"));
    const FAILURE: (Option<&str>, Option<&str>) = (Some("FAILED"), Some("FAILED"));

    let (execution, job, error, coverage, assessment, candidate) = match (gate, variant, source) {
        ("R4-FG-01" | "R4-FG-02", "BASE", Sql) => ("READY_A", "PENDING", None, NO_CALL, NO_CALL, 0),
        ("R4-FG-03", "BASE", Sql) => ("READY_A", "PROCESSING", None, NO_CALL, NO_CALL, 0),
        ("R4-FG-04" | "R4-FG-06" | "R4-FG-14", "BASE", Sql) => {
            ("A_RESERVED", "PROCESSING", None, RESERVED, NO_CALL, 0)
        }
        ("R4-FG-04" | "R4-FG-05" | "R4-FG-15", "BASE", Runner) => {
            ("A_RESERVED", "FAILED", RECONCILE, RESERVED, NO_CALL, 0)
        }
        ("R4-FG-07" | "R4-FG-13", "BASE", _) => {
            ("READY_B", "PROCESSING", None, SUCCESS, NO_CALL, 0)
        }
        ("R4-FG-08" | "R4-FG-09" | "R4-FG-10", "BASE", Sql) => {
            ("B_RESERVED", "PROCESSING", None, SUCCESS, RESERVED, 0)
        }
        ("R4-FG-08" | "R4-FG-09", "BASE", Runner)
        | ("R4-FG-15", "BASE", Sql)
        | ("R4-FG-18", "TIMEOUT", _) => ("B_RESERVED", "FAILED", RECONCILE, SUCCESS, RESERVED, 0),
        ("R4-FG-11" | "R4-FG-12" | "R4-FG-16", "BASE", Sql) => {
            ("READY_CANDIDATE", "PROCESSING", None, SUCCESS, SUCCESS, 0)
        }
        ("R4-FG-17", "BASE", _) => ("DONE", "DONE", None, SUCCESS, SUCCESS, 1),
        ("R4-FG-18", "B_GATE_FAIL", _) => ("NOT_CONTRIBUTABLE", "DONE", None, SUCCESS, SUCCESS, 0),
        ("R4-FG-18", "SCAN_REJECT", _) => ("REJECTED_SAFETY", "DONE", None, SUCCESS, SUCCESS, 0),
        ("R4-FG-18", "PROVIDER_DEFINITE_FAILURE", Sql) => (
            "FAILED_TERMINAL",
            "FAILED",
            Some("PROVIDER_DEFINITE"),
            SUCCESS,
            FAILURE,
            0,
        ),
        ("R4-FG-18", "PROVIDER_DEFINITE_FAILURE", Runner) => (
            "FAILED_TERMINAL",
            "FAILED",
            Some("PROVIDER_PERMANENT"),
            FAILURE,
            NO_CALL,
            0,
        ),
        _ => return None,
    };
    Some(json!({
        "execution_state": execution,
        "job_status": job,
        "last_error_class": error,
        "coverage_ledger_status": coverage.0,
        "coverage_disclosure_outcome": coverage.1,
        "assessment_ledger_status": assessment.0,
        "assessment_disclosure_outcome": assessment.1,
        "candidate_count": candidate,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = include_str!("../../contracts/r4_fault_manifest.toml");

    fn case_block(raw: &str, case_id: &str) -> String {
        raw.split("[[fault_case]]")
            .skip(1)
            .find(|block| block.contains(&format!("case_id = \"{case_id}\"")))
            .map(|block| format!("[[fault_case]]{block}"))
            .expect("case fixture")
    }

    fn without_case(raw: &str, case_id: &str) -> String {
        raw.replacen(&case_block(raw, case_id), "", 1)
    }

    #[test]
    fn canonical_manifest_passes() {
        assert_eq!(validate(VALID), Ok(()));
    }

    #[test]
    fn contract_mutations_fail_closed() {
        let mutations = [
            ("missing", without_case(VALID, "r4_fg_05_base")),
            (
                "duplicate",
                format!("{VALID}\n{}", case_block(VALID, "r4_fg_01_base")),
            ),
            (
                "extra",
                VALID.replacen("gate_id = \"R4-FG-01\"", "gate_id = \"R4-FG-19\"", 1),
            ),
            (
                "wrong variant",
                VALID.replacen("variant = \"BASE\"", "variant = \"WRONG\"", 1),
            ),
            (
                "unknown SQL mapping",
                VALID.replacen(
                    "sql_case_id = \"sql_r4_fg_01_base\"",
                    "sql_case_id = \"sql_unknown\"",
                    1,
                ),
            ),
            (
                "unknown runner mapping",
                VALID.replacen(
                    "runner_case_id = \"runner_a_reserve_crash_zero_dispatch\"",
                    "runner_case_id = \"runner_unknown\"",
                    1,
                ),
            ),
            (
                "wrong probe axes",
                VALID.replacen(
                    "probe_axes = [\"execution\", \"job\", \"ledger\", \"disclosure\", \"candidate\"]",
                    "probe_axes = [\"execution\", \"job\"]",
                    1,
                ),
            ),
            ("Phase10", VALID.replacen("phase = 9", "phase = 10", 1)),
            (
                "live provider",
                VALID.replacen(
                    "provider_mode = \"recording\"",
                    "provider_mode = \"live_provider\"",
                    1,
                ),
            ),
            (
                "numeric tally",
                VALID.replacen("phase = 9", "phase = 9\nexpected_case_count = 21", 1),
            ),
        ];

        for (label, mutation) in mutations {
            assert!(validate(&mutation).is_err(), "mutation accepted: {label}");
        }
    }

    fn control_capture() -> String {
        const HEAD: &str = "a5ee2952ce5995858e709823a9813d4bf14e79e24";
        let mut capture = format!("ref={HEAD} cargo test fixture\n");
        for case in manifest_cases(VALID).expect("canonical R4 manifest") {
            let gate = case["gate_id"].as_str().expect("gate");
            let variant = case["variant"].as_str().expect("variant");
            for (source, mapping) in [
                (Source::Sql, "sql_case_id"),
                (Source::Runner, "runner_case_id"),
            ] {
                let id = case[mapping].as_str().expect("case id");
                if id == "NONE" {
                    continue;
                }
                let observation =
                    expected_observation(gate, variant, source).expect("acceptance rule");
                let mut record = json!({
                    "gate_id": gate,
                    "variant": variant,
                    "checkout_sha": HEAD,
                    "durable_observation_connection": "reconnected",
                    "phase10": false,
                    "observation": observation,
                });
                match source {
                    Source::Sql => {
                        record["sql_case_id"] = id.into();
                        record["provider"] = "not_applicable".into();
                        record["probe_axes"] =
                            json!(["execution", "job", "ledger", "disclosure", "candidate"]);
                    }
                    Source::Runner => {
                        let calls = match gate {
                            "R4-FG-04" | "R4-FG-15" => 0,
                            "R4-FG-05" | "R4-FG-13" => 1,
                            "R4-FG-18" if variant == "PROVIDER_DEFINITE_FAILURE" => 1,
                            _ => 2,
                        };
                        record["case_id"] = id.into();
                        record["manifest_sha256"] = sha256(VALID.as_bytes()).into();
                        record["provider"] = "recording".into();
                        record["external_provider_calls"] = 0.into();
                        record["dispatch_before"] = 0.into();
                        record["dispatch_after_first"] = calls.into();
                        record["dispatch_after_successor"] = calls.into();
                        record["dispatch_successor_delta"] = 0.into();
                    }
                }
                capture.push_str(&format!("{EVIDENCE_MARKER}{record}\n"));
            }
        }
        capture.push_str(&format!("TARGETED RESULT exit=0 ref={HEAD}\n"));
        capture
    }

    fn replace_receipt(capture: &str, change: impl FnOnce(&mut Value)) -> (String, String) {
        let line = capture
            .lines()
            .find(|line| {
                line.contains(EVIDENCE_MARKER)
                    && line.contains("\"runner_b_reserve_timeout_zero_redispatch\"")
                    && line.contains("\"TIMEOUT\"")
            })
            .expect("runner timeout receipt");
        let (_, raw) = line.split_once(EVIDENCE_MARKER).expect("evidence marker");
        let mut record: Value = serde_json::from_str(raw).expect("receipt JSON");
        change(&mut record);
        (
            capture.replacen(raw, &record.to_string(), 1),
            format!("{raw}\n"),
        )
    }

    fn capture_controls(capture: &str, head: &str) {
        let good_pin = sha256(capture.as_bytes());
        let (wrong_sha, original) =
            replace_receipt(capture, |row| row["checkout_sha"] = "0".repeat(40).into());
        let missing = capture.replacen(&format!("{EVIDENCE_MARKER}{original}"), "", 1);
        let (enqueue_only, _) = replace_receipt(capture, |row| {
            row["observation"] =
                expected_observation("R4-FG-01", "BASE", Source::Sql).expect("enqueue");
        });
        let (wrong_readout, _) = replace_receipt(capture, |row| {
            row["observation"]["assessment_ledger_status"] = "SUCCEEDED".into();
        });
        let (redispatch, _) = replace_receipt(capture, |row| {
            row["dispatch_after_successor"] = 3.into();
            row["dispatch_successor_delta"] = 1.into();
        });
        let (forged, _) = replace_receipt(capture, |row| {
            row["ledger_witness"] = "forged receipt metadata".into();
        });

        for (name, input, pin, diagnostic) in [
            (
                "missing",
                &missing,
                sha256(missing.as_bytes()),
                "missing R4 evidence: Runner R4-FG-18/TIMEOUT",
            ),
            (
                "forged",
                &forged,
                good_pin.clone(),
                "R4 capture digest does not match the trusted artifact",
            ),
            (
                "wrong_sha",
                &wrong_sha,
                sha256(wrong_sha.as_bytes()),
                "Runner R4-FG-18/TIMEOUT: checkout SHA mismatch",
            ),
            (
                "enqueue_only",
                &enqueue_only,
                sha256(enqueue_only.as_bytes()),
                "Runner R4-FG-18/TIMEOUT: missing durable fault outcome",
            ),
            (
                "wrong_readout",
                &wrong_readout,
                sha256(wrong_readout.as_bytes()),
                "Runner R4-FG-18/TIMEOUT: observation mismatch",
            ),
            (
                "redispatch",
                &redispatch,
                sha256(redispatch.as_bytes()),
                "Runner R4-FG-18/TIMEOUT: dispatch mismatch",
            ),
        ] {
            let error = verify_capture(VALID, head, input, &pin).expect_err(name);
            assert!(error.starts_with(diagnostic), "{name}: {error}");
            println!("R4 CONTROL {name} RED: {error}");
            assert_eq!(
                verify_capture(VALID, head, capture, &good_pin),
                Ok(()),
                "{name}"
            );
            println!("R4 CONTROL {name} RESTORED GREEN");
        }
    }

    #[test]
    fn offline_receipt_controls() {
        let capture = control_capture();
        let (head, _) = capture[4..].split_once(' ').expect("checkout binding");
        capture_controls(&capture, head);
    }

    #[test]
    #[ignore = "targeted CI provisions an isolated migrated PostgreSQL cluster"]
    fn targeted_sql_and_runner_receipt_closure() {
        assert_eq!(
            std::env::var("HUMAUX_TEST_DISPOSABLE_CLUSTER").as_deref(),
            Ok("1"),
            "R4 evidence capture requires a disposable PG cluster"
        );
        let head = checkout_sha().expect("current checkout SHA");
        let mut capture =
            format!("ref={head} cargo test targeted_sql_and_runner_receipt_closure\n");
        for (package, binary, test) in [
            (
                "humaux-adapters",
                "contribution_execution_0131",
                "r4_sql_authority_exact_late_and_atomic_candidate",
            ),
            (
                "humaux-adapters",
                "contribution_execution_0131",
                "r4_fg_18_business_outcome_variants_and_abort_invariants",
            ),
            (
                "humaux-private-worker",
                "contribution_execution_runner",
                "runner_closes_dispatch_replay_scan_terminal_and_late_completion_paths",
            ),
        ] {
            // dep: subprocess(cargo) — run the existing §11.2.5.1 fixtures on the targeted runner.
            let result = Command::new("cargo")
                .current_dir(workspace_root())
                .args([
                    "test",
                    "--locked",
                    "-p",
                    package,
                    "--test",
                    binary,
                    test,
                    "--",
                    "--ignored",
                    "--exact",
                    "--nocapture",
                ])
                .output()
                .expect("run existing fixture");
            let stdout = String::from_utf8(result.stdout).expect("fixture output encoding");
            print!("{stdout}");
            assert!(
                result.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "{test}: {}\n{}",
                result.status,
                String::from_utf8_lossy(&result.stderr),
            );
            capture.push_str(&stdout);
        }
        capture.push_str(&format!("TARGETED RESULT exit=0 ref={head}\n"));
        assert_eq!(
            verify_capture(VALID, &head, &capture, &sha256(capture.as_bytes())),
            Ok(()),
            "unmodified R4 observations must agree with the consumer"
        );
        capture_controls(&capture, &head);
    }
}
