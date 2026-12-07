"""Report targeted and archived evidence against the current PR revisions."""

import argparse
import ast
from collections import Counter
from functools import cache
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import BadZipFile, ZipFile


OID = r"[0-9a-f]{40}"
PANIC = re.compile(r"thread '([^']+)'(?: \(\d+\))? panicked at ([^\r\n]+):$")
TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\S+Z ")
FENCE = re.compile(r"^\x60{3}mutation-receipts[ \t]*\r?\n(.*?)^\x60{3}[ \t]*\r?$", re.M | re.S)
AUDIT = re.compile(FENCE.pattern.replace("mutation-receipts", "receipt-audit"), FENCE.flags)
IDENTIFIER = r"[A-Za-z0-9_.-]{1,80}"
ARCHIVE_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
DIRECTION = "cargo xtask architecture-check --direction-inventory"
DIRECTION_TEST = "cargo test --locked -p xtask architecture_check::tests::direction_"
EVIDENCE_ROOT = ".orchestrator/cards/M01-5-REPAIR/evidence"
MAX_FILE = 32 * 1024 * 1024
REGISTRY = "docs/architecture/Baseline_2.9.md"
GATE_ID = r"G80-\d+[a-z]?"


class EvidenceError(ValueError):
    pass


class EvidenceUnavailable(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def command(*args):
    result = subprocess.run(args, capture_output=True, timeout=45, check=False)
    require(result.returncode == 0, f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout


@cache
def mutation(clean, mutant):
    if subprocess.run(("git", "cat-file", "-e", f"{mutant}^{{commit}}"),
                      capture_output=True, timeout=10, check=False).returncode:
        command("git", "fetch", "--no-tags", "--no-write-fetch-head", "origin", mutant)
    parent = command("git", "rev-list", "--parents", "-n", "1", mutant).decode().split()
    require(parent == [mutant, clean], f"mutation commit {mutant} is not a direct child of {clean}")
    tree = command("git", "rev-parse", f"{mutant}^{{tree}}").decode().strip()
    return tree, git_patch(clean, mutant)


def git_patch(base, head, *paths):
    patch = command("git", "-c", "core.quotePath=true", "diff", "--binary", "--full-index",
                    "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
                    "--diff-algorithm=myers", "--no-indent-heuristic",
                    "--src-prefix=a/", "--dst-prefix=b/", base, head, "--", *paths)
    require(patch, "patch is empty: save the actual git diff")
    return patch


def api(endpoint):
    repo = os.getenv("GITHUB_REPOSITORY", "{owner}/{repo}")
    try:
        return command("gh", "api", f"repos/{repo}/actions/{endpoint}")
    except (EvidenceError, OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceUnavailable(f"cannot read Actions {endpoint}: {error}") from error


def receipt_log(run_id, attempt, job_id, prefer_artifact=False):
    if not prefer_artifact and not os.getenv("GITHUB_ACTIONS"):
        return api(f"jobs/{job_id}/logs")
    artifacts = json.loads(api(f"runs/{run_id}/artifacts"))["artifacts"]
    matches = [item for item in artifacts
               if item["name"] == f"targeted-cargo-receipt-{attempt}" and not item["expired"]]
    if len(matches) != 1:
        raise EvidenceUnavailable(f"run {run_id} attempt {attempt} needs one targeted cargo receipt artifact")
    artifact, = matches
    try:
        with ZipFile(BytesIO(api(f"artifacts/{artifact['id']}/zip"))) as archive:
            return archive.read("targeted-receipt.log")
    except (BadZipFile, KeyError) as error:
        raise EvidenceUnavailable(f"artifact {artifact['id']} lacks a readable targeted-receipt.log") from error


def positive(value, field):
    require(type(value) is int and value > 0, f"supply a positive {field}")
    return value


@cache
def action_run(run_id):
    return json.loads(api(f"runs/{positive(run_id, 'Actions run ID')}"))


@cache
def run_jobs(run_id, attempt):
    return json.loads(api(f"runs/{run_id}/attempts/{attempt}/jobs?per_page=100"))["jobs"]


def successful_job(run_id, run, name, *steps):
    matches = [job for job in run_jobs(run_id, run["run_attempt"]) if job["name"] == name]
    require(len(matches) == 1 and matches[0]["conclusion"] == "success" and
            set(steps) <= {step["name"] for step in matches[0]["steps"]
                           if step["conclusion"] == "success"},
            f"run {run_id} needs successful {name} in its current attempt")
    return matches[0]


@cache
def targeted_log(run_id, conclusion, prefer_artifact=False):
    run = action_run(run_id)
    require(run["path"] == ".github/workflows/targeted.yml" and run["event"] == "workflow_dispatch",
            f"run {run_id} must come from a targeted.yml dispatch")
    require((run["status"], run["conclusion"]) == ("completed", conclusion),
            f"run {run_id} must finish with {conclusion}")
    jobs = run_jobs(run_id, run["run_attempt"])
    matches = [job for job in jobs if job["name"] == "targeted cargo test"]
    require(len(matches) == 1, f"run {run_id} needs one targeted cargo test job")
    job, = matches
    require(job["conclusion"] == conclusion and any(
        step["name"] == "cargo test <cargo_args>" and step["conclusion"] == conclusion
        for step in job["steps"]
    ), f"run {run_id} did not reach the cargo test {conclusion}")
    # targeted.yml can dispatch on main while inputs.ref selects another commit.
    # The checked-out ref in the job log is the one that actually ran.
    data = receipt_log(run_id, run["run_attempt"], job["id"], prefer_artifact)
    return [TIMESTAMP.sub("", line) for line in data.decode("utf-8", errors="replace").splitlines()]


def test_output(lines, commit, entry, exit_code):
    entries = [(i, line) for i, line in enumerate(lines) if re.match(rf"ref={OID} cargo test ", line)]
    results = [(i, line) for i, line in enumerate(lines) if line.startswith("TARGETED RESULT exit=")]
    require(len(entries) == len(results) == 1, "missing or ambiguous targeted test envelope")
    (start, command_line), = entries
    (end, result_line), = results
    require(start < end and command_line == f"ref={commit} {entry}",
            f"test entry or checkout differs from {entry} at {commit}")
    require(result_line == f"TARGETED RESULT exit={exit_code} ref={commit}",
            f"expected test exit {exit_code} at {commit}")
    return lines[start + 1:end]


def check(receipt, head, archived=None):
    require(receipt.get("clean_head") == head,
            f"clean_head differs from PR head {head}: recapture patch, mutant tree, first red and restored green")
    mutant = receipt["mutant_head"]
    require(re.fullmatch(OID, mutant), "reissue mutation commit SHA")
    tree, patch = mutation(head, mutant)
    require(receipt["patch_sha256"] == sha256(patch).hexdigest(), "recapture patch SHA-256")
    require(receipt["mutant_tree"] == tree, "recapture mutated tree")

    entry = receipt["test_entry"]
    expected = receipt["first_red"]
    test = expected["test"]
    location = expected["location"]
    message = expected["message"]
    require(re.fullmatch(r"cargo test [A-Za-z0-9_:./= -]+", entry),
            "reissue targeted cargo test entry")
    flags = entry.partition(" -- ")[2].split()
    require("--nocapture" in flags and "--test-threads=1" in flags,
            "recapture both runs with --nocapture --test-threads=1")
    require(re.fullmatch(r"[A-Za-z0-9_:]+", test) and
            re.fullmatch(r"[A-Za-z0-9_./-]+\.rs:[1-9]\d*:[1-9]\d*", location) and
            isinstance(message, str) and 1 <= len(message) <= 300 and message.isprintable(),
            "name the intended first-red test, Rust assertion file:line:column and first diagnostic line")
    for key in ("red_run_id", "restored_green_run_id"):
        positive(receipt[key], f"{key} from targeted.yml")
    if archived:
        require(archived(receipt["patch"]) == patch, "archive the actual mutation patch bytes")

    red = receipt["red_run_id"]
    try:
        raw = targeted_log(red, "failure", bool(archived))
        lines = test_output(raw, mutant, entry, 101)
        first = next(((i, match.groups()) for i, line in enumerate(lines)
                      if (match := PANIC.fullmatch(line))), None)
        require(first is not None and first[1] == (test, location),
                f"expected first panic {test} at {location}; observed {first and first[1]!r}")
        require(lines[first[0] + 1:first[0] + 2] == [message],
                f"first panic at {location} emitted a different diagnostic")
        if archived:
            detail = [line for line in lines[first[0] + 2:first[0] + 5]
                      if line.lstrip().startswith(("left:", "right:"))]
            require(expected.get("detail", []) == detail,
                    "copy the first assertion's left/right diagnostic from the targeted log")
            require(archived(receipt["red_log"]).decode().splitlines() == raw,
                    "archive the original first-red targeted log for this scenario")
    except EvidenceUnavailable:
        raise
    except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"recheck first red run {red}: {error}") from error

    green = receipt["restored_green_run_id"]
    try:
        raw = targeted_log(green, "success", bool(archived))
        lines = test_output(raw, head, entry, 0)
        require(f"test {test} ... ok" in lines, f"{test} must pass after restoration")
        if archived:
            require(archived(receipt["green_log"]).decode().splitlines() == raw,
                    "archive the restored-green targeted log for this scenario")
    except EvidenceUnavailable:
        raise
    except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"recheck restored green run {green}: {error}") from error


def current_run(run_id, head, workflow):
    run = action_run(run_id)
    require(run["head_sha"] == head and run["path"] == f".github/workflows/{workflow}.yml"
            and run["event"] == "pull_request" and run["status"] == "completed",
            f"run {run_id} must be completed {workflow}.yml for current PR head {head}")
    return run


def artifact_zip(artifact_id, run_id, head, started):
    artifact_id = positive(artifact_id, "Actions artifact ID")
    meta = json.loads(api(f"artifacts/{artifact_id}"))
    parent = meta["workflow_run"]
    require(parent["id"] == run_id and parent["head_sha"] == head and not meta["expired"]
            and meta["created_at"] >= started and 0 < meta["size_in_bytes"] <= 128 * 1024 * 1024,
            f"artifact {artifact_id} must be readable from run {run_id}'s current attempt at {head}")
    return meta["name"], ZipFile(BytesIO(api(f"artifacts/{artifact_id}/zip")))


def member(archive, name):
    files = [file for file in archive.infolist() if file.filename == name]
    require(len(files) == 1 and files[0].file_size <= MAX_FILE,
            f"archive needs one readable {name} (at most 32 MiB)")
    return archive.read(files[0])


def archive_reader(bundle, head, evidence_root):
    card = bundle["card"]
    require(re.fullmatch(ARCHIVE_NAME, card), "supply the evidence card directory name")
    archive = bundle.get("archive")
    if archive is None:
        require(evidence_root is not None, f"attach the archive or verify --evidence-root {EVIDENCE_ROOT}")
        root = (evidence_root / card).resolve()
        require(root.parent == evidence_root.resolve() and root.is_dir(),
                f"restore evidence directory {EVIDENCE_ROOT}/{card}")

        def read(name):
            file = root / name
            require(file.is_file() and not file.is_symlink() and file.stat().st_size <= MAX_FILE,
                    f"restore archived {EVIDENCE_ROOT}/{card}/{name}")
            return file.read_bytes()
    elif set(archive) == {"files"}:
        def read(name):
            require(name in archive["files"], f"attach archived {name} from {EVIDENCE_ROOT}/{card}")
            return archive["files"][name].encode()
    else:
        run_id = archive["run_id"]
        workflow = archive["workflow"]
        require(workflow in ("pr-card", "ci"), "use a PR card or CI artifact from current head")
        run = current_run(run_id, head, workflow)
        meta = json.loads(api(f"runs/{run_id}/attempts/{run['run_attempt']}"))
        _, data = artifact_zip(archive["artifact_id"], run_id, head, meta["run_started_at"])

        def read(name):
            return member(data, f"{card}/{name}")

    def verified(ref):
        name = ref["file"]
        require(re.fullmatch(ARCHIVE_NAME, name), "use a named file under the card evidence directory")
        data = read(name)
        require(data and sha256(data).hexdigest() == ref["sha256"],
                f"recapture SHA-256 for archived {name}")
        return data

    return verified


def envelope(data, revision, entry, exit_code, scenario):
    start = ["ref", revision, scenario, *entry]
    end = ["exit", exit_code, revision, scenario]
    lines = data.decode().splitlines()
    require(len(lines) > 2 and json.loads(lines[0]) == start and json.loads(lines[-1]) == end,
            f"recapture {scenario} with {entry!r}, exit {exit_code}, at {revision}")
    require(not any(line.startswith(('["ref"', '["exit"')) for line in lines[1:-1]),
            f"{scenario} needs one isolated command and exit per log")
    return lines[1:-1]


def python_path(path):
    return isinstance(path, str) and re.fullmatch(
        r"(?:\.github/scripts|xtask/tests)(?:/[A-Za-z0-9_-]+)*/[A-Za-z0-9_-]+\.py", path
    )


def decision_body(path, revision, function):
    source = command("git", "show", f"{revision}:{path}")
    module = ast.parse(source)
    scope = module
    for part in function.split("."):
        matches = [node for node in scope.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))
                   and node.name == part]
        require(len(matches) == 1, f"select a real decision function in {path}: {function}")
        scope, = matches
    require(isinstance(scope, ast.FunctionDef), f"select a decision function in {path}")
    body = ast.Module(body=scope.body, type_ignores=[])
    scope.body = []
    return ast.dump(module), body


def forced_constants(body):
    constants = Counter()
    for node in ast.walk(body):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant):
            constants["return", node in body.body, ast.dump(node.value)] += 1
        elif isinstance(node, (ast.If, ast.IfExp, ast.While)) and isinstance(node.test, ast.Constant):
            constants["guard", ast.dump(node.test)] += 1
        elif isinstance(node, ast.BoolOp):
            for value in node.values:
                if isinstance(value, ast.Constant):
                    constants[type(node.op).__name__, ast.dump(value)] += 1
    return constants


def local_mutation(receipt, head, archived):
    name, path, mutant = (receipt[key] for key in ("name", "source", "mutant_head"))
    require(re.fullmatch(IDENTIFIER, name) and re.fullmatch(OID, mutant),
            "name the isolated Python scenario and its mutant commit")
    require(receipt["clean_head"] == head, f"clean_head differs from PR head {head}")
    require(python_path(path) and not Path(path).name.startswith("test_"),
            "mutate the approved repository Python checker, keeping its tests unchanged")
    _, patch = mutation(head, mutant)
    require(archived(receipt["patch"]) == patch, "archive the actual mutation patch bytes")
    require(command("git", "diff", "--name-only", "-z", "--no-renames", head, mutant)
            == path.encode() + b"\0", "change only the Python checker in this isolated mutation")
    function = receipt["function"]
    clean_module, clean_body = decision_body(path, head, function)
    mutant_module, mutant_body = decision_body(path, mutant, function)
    require(clean_module == mutant_module and ast.dump(clean_body) != ast.dump(mutant_body),
            f"mutate the decision in {path}:{function} itself")
    require(not (forced_constants(mutant_body) - forced_constants(clean_body)),
            f"fixed result in {path}:{function}; mutate the real predicate")

    entry = receipt["entry"]
    require(isinstance(entry, list) and len(entry) == 5 and entry[:3] == ["python3", "-I", "-B"]
            and python_path(entry[3]) and Path(entry[3]).name.startswith("test_")
            and re.fullmatch(r"[A-Za-z_]\w*\.test_\w+", entry[4]),
            "run one named test using python3 -I -B <approved test file> <Case.test_name>")
    expected = receipt["first_red"]
    test = entry[4]
    method = test.split(".")[-1]
    label = f"{method} (__main__.{test})"
    red_bytes = archived(receipt["red_log"])
    green_bytes = archived(receipt["green_log"])
    red = envelope(red_bytes, mutant, entry, 1, name)
    green = envelope(green_bytes, head, entry, 0, name)
    first = next((i for i, line in enumerate(red) if line.startswith(("FAIL: ", "ERROR: "))), -1)
    require(first >= 0 and red[first] == f"FAIL: {label}",
            f"{name}: recapture the first failure of {test}")
    location = re.compile(rf'^  File "(?:[^"]*/)?{re.escape(entry[3])}", line '
                          rf'{positive(expected["line"], "first-red assertion line")}, in {method}$')
    assertion = next((line for line in red[first + 1:] if line.startswith("AssertionError")), "")
    require(any(location.fullmatch(line) for line in red[first + 1:]) and
            assertion == f"AssertionError: {expected['message']}",
            f"{name}: recapture the intended assertion site and first diagnostic for {test}")
    require(red[-1] == "FAILED (failures=1)" and green[-1] == "OK" and f"{label} ... ok" in green
            and all(any(re.fullmatch(r"Ran 1 test in [\d.]+s", line) for line in output)
                    for output in (red, green)),
            f"{name}: rerun exactly {test} red and restored green")
    return test, tuple(sha256("\n".join(lines).encode()).hexdigest() for lines in (red, green))


def direction_inventory(ref, revision, archived, phase):
    lines = envelope(archived(ref), revision, DIRECTION.split(), 0, f"direction-{phase}")
    groups = {key: [] for key in ("candidate", "call", "unresolved", "module-only", "direction-coverage")}
    for line in lines:
        kind, *fields = line.split("\t")
        if kind in groups:
            groups[kind].append(fields)
    summary = groups["direction-coverage"]
    require(len(summary) == 1 and lines[-1].startswith("direction-coverage\t")
            and len(summary[0]) == 10, f"reissue the complete {phase} {DIRECTION} output")
    for kind, width in (("candidate", 9), ("call", 7), ("unresolved", 5), ("module-only", 5)):
        require(all(len(row) == width and row[1].isdigit() for row in groups[kind]),
                f"reissue the {phase} {kind} rows from {DIRECTION}")
    candidates = Counter(tuple(row) for row in groups["candidate"])
    require([sum(row[1] != "0" for row in groups["candidate"]), len(groups["unresolved"]),
             len(groups["module-only"]), len(groups["call"])] == list(map(int, summary[0][-4:])),
            f"{phase} inventory counts differ from direction-coverage; archive the complete output")
    return candidates, {tuple(row) for row in groups["call"]}, [
        row[:4] for kind in ("unresolved", "module-only") for row in groups[kind]]


def direction_keys(section, base, head, archived):
    before, _, _ = direction_inventory(section["before"], base, archived, "base")
    after, calls, unknown = direction_inventory(section["after"], head, archived, "head")
    stable = lambda row: row[:1] + row[2:]
    new = Counter(stable(row) for row in after.elements()) - Counter(stable(row) for row in before.elements())
    temporary = Counter()
    for item in section["temporary"]:
        require(re.fullmatch(IDENTIFIER, item["close_card"]), "name the card closing the temporary candidate")
        temporary[tuple(item["key"])] += positive(item["count"], "temporary count")
    require(temporary == new, "reconcile every new candidate and its closing card with head inventory")
    seen = set()
    count = 0
    for item in section["keys"]:
        key = tuple(item["key"])
        require(len(key) == 8 and key not in seen, "supply each target direction key once")
        seen.add(key)
        observed = sorted(int(row[1]) for row in before.elements() if stable(row) == key)
        require(observed and observed == item["before_lines"],
                f"base positions for {key!r} differ; copy every line from the pinned inventory")
        require(not any(stable(row) == key for row in after),
                f"target {key!r} still has a candidate at head")
        for destination in item["after_calls"]:
            call = tuple(destination)
            require(len(call) == 6 and (*call, "direct") in calls
                    and list(call[:4]) not in unknown
                    and not any(row[:4] == call[:4] for row in after),
                    f"{call!r} is not a legal resolved direct call in head inventory")
        count += len(observed)
    require(seen, "list the card's target direction keys")
    return count


def h2_compare(section, base, head, run_id, run):
    job = successful_job(run_id, run, "ADR-0139 H2 compiler shadow",
                         "Run H2 fixture controls, unit census and syn comparison",
                         "Compare H2 with the pinned main artifact")
    name, archive = artifact_zip(section["artifact_id"], run_id, head, job["started_at"])
    with archive:
        require(name == f"direction-shadow-{head}", "use the exact-head direction-shadow artifact")
        pin = json.loads(member(archive, "main-artifact.json"))
        actual = pin.get("actual_sha", pin.get("head"))
        require(pin.get("pinned_sha", actual) == base and isinstance(actual, str) and re.fullmatch(OID, actual),
                "reissue H2 compare for the current PR base and head")
        if actual != base:
            ancestors = command("git", "rev-list", "--first-parent", "--max-count=31", base).decode().splitlines()
            require(actual in ancestors and pin["skipped_commits"] == ancestors.index(actual),
                    "reissue H2 with the pinned base or an admitted first-parent fallback")
        for phase in ("cold", "warm"):
            delta = json.loads(member(archive, f"{phase}-main-delta.json"))
            require((delta["base"], delta["head"]) == (actual, head),
                    f"reissue {phase} H2 compare for the pinned base and current head")
            require(positive(delta["aligned_positions"], "H2 aligned position count") and all(
                type(delta[key]) is int and delta[key] == 0 for key in
                ("added_cross_file_allow", "deny_added", "deny_removed", "changed_verdict_positions",
                 "unexpected_positions_in_unchanged_files")),
                f"resolve {phase} H2 comparison residuals in native CI")


def audit(bundle, head, base, pr, evidence_root):
    require(set(bundle) <= {"version", "head", "base", "pr", "card", "ci_run", "archive", "h2",
                            "direction", "generated", "local_mutations", "targeted_mutations", "worker_done"},
            "unknown receipt-audit field; use the review template")
    require(bundle["head"] == head and bundle["pr"] == positive(pr, "current PR number"),
            f"reissue receipt-audit for PR #{pr} at {head}")
    require(isinstance(base, str) and re.fullmatch(OID, base) and bundle["base"] == base,
            "reissue receipt-audit for the current PR base SHA")
    run_id = bundle["ci_run"]
    run = current_run(run_id, head, "ci")
    require(not run["pull_requests"] or any(item["number"] == pr for item in run["pull_requests"]),
            f"use the natural CI run for PR #{pr}")
    require(run["conclusion"] == "success", f"wait for natural CI run {run_id} to pass")
    successful_job(run_id, run, "fmt + check + clippy + test + gates")
    if "h2" in bundle:
        h2_compare(bundle["h2"], base, head, run_id, run)

    local = bundle.get("local_mutations", [])
    targeted = bundle.get("targeted_mutations", [])
    generated = bundle.get("generated", [])
    require(all(isinstance(items, list) for items in (local, targeted, generated))
            and len(local) + len(targeted) <= 8, "supply at most eight archived mutation scenarios")
    needs_archive = local or targeted or generated or "direction" in bundle
    archived = archive_reader(bundle, head, evidence_root) if needs_archive else None
    cases = [item["name"] for item in local + targeted]
    require(len(cases) == len(set(cases)) and all(re.fullmatch(IDENTIFIER, name) for name in cases),
            "name each archived mutation scenario once")
    tests, raw_outputs = set(), set()
    for item in local:
        test, digests = local_mutation(item, head, archived)
        require(test not in tests and raw_outputs.isdisjoint(digests),
                f"{item['name']}: issue separate named Python runs and raw logs for each scenario")
        tests.add(test)
        raw_outputs.update(digests)
    for item in targeted:
        check(item, head, archived)
        identity = (item["red_run_id"], item["first_red"]["test"])
        require(identity not in tests, f"{item['name']}: use a distinct first-red targeted scenario")
        tests.add(identity)
    behavior = set(cases)
    count = 0
    if "direction" in bundle:
        direction = bundle["direction"]
        count = direction_keys(direction, base, head, archived)
        targets = direction["tests"]
        require(isinstance(targets, list) and targets and len(set(targets)) == len(targets),
                "list the named direction_ tests from the targeted selector")
        run_id = positive(direction["test_run"], "direction test run ID")
        logs = targeted_log(run_id, "success")
        entries = [line for line in logs if line.startswith(f"ref={head} {DIRECTION_TEST}")]
        require(len(entries) == 1 and entries[0][len(f"ref={head} {DIRECTION_TEST}"):] in
                ("", " -- --nocapture --test-threads=1"),
                f"capture {DIRECTION_TEST} at {head} in targeted.yml")
        output = test_output(logs, head, entries[0].split(" ", 1)[1], 0)
        for name in targets:
            require(re.fullmatch(r"architecture_check::tests::direction_\w+", name)
                    and f"test {name} ... ok" in output, f"targeted run {run_id} did not pass {name}")
        behavior.add("direction")
    if generated:
        require(len({item["path"] for item in generated}) == len(generated), "list each generated path once")
        merge_base = command("git", "merge-base", base, head).decode().strip()
        for item in generated:
            path = item["path"]
            require(re.fullmatch(r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+", path)
                    and not {".", ".."}.intersection(path.split("/")) and item["source"].strip(),
                    "name the generated or metadata path and its semantic source")
            require(archived(item["patch"]) == git_patch(merge_base, head, path),
                    f"attach the actual PR diff hunk for {path} at {head}")
    worker = bundle["worker_done"].splitlines()
    require(len(worker) == 5 and worker[:3] == [f"PR #{pr}", f"Head: {head}", f"Keys: {count} -> 0"],
            "reissue worker_done within five lines with PR, current head and verified before/after counts")
    require(worker[3].startswith("Behavior: ") and sorted(worker[3][10:].split(", ")) == sorted(behavior)
            and behavior and worker[4].startswith("Decision: ") and worker[4][10:].strip(),
            "reissue worker_done with the verified behavior names and a decision (or none)")
    return local + targeted


REPORT_ERRORS = (ValueError, KeyError, TypeError, AttributeError, IndexError, SyntaxError,
                 OSError, BadZipFile, subprocess.TimeoutExpired)


def registered_gates(revision):
    spec = command("git", "show", f"{revision}:{REGISTRY}").decode()
    section = re.search(r"^## 80\.1 [^\n]*\n(.*?)(?=^#{1,2} |\Z)", spec, re.M | re.S)
    require(section, "restore §80.1 in Baseline_2.9.md; use `cargo xtask gate-registry`")
    table = re.search(r"^\| 闸 \|[^\n]*\n\|[-| :]+\n((?:\|[^\n]*\n?)+)", section[1], re.M)
    require(table, "restore the §80.1 registry table; use `cargo xtask gate-registry`")
    ids = re.findall(rf"^\|\s*({GATE_ID})(?=\s|\|)", table[1], re.M)
    require(ids and len(ids) == len(set(ids)), "restore unique §80.1 gate IDs; use `cargo xtask gate-registry`")
    return set(ids)


def gate_admission(base, head, verified):
    require(isinstance(base, str) and re.fullmatch(OID, base), "supply the authoritative PR base SHA")
    merge_base = command("git", "merge-base", base, head).decode().strip()
    new_gates = registered_gates(head) - registered_gates(merge_base)
    if not new_gates:
        return ["not_applicable: new gate admission — no added §80.1 registry ID"]

    return [
        (f"pass: new gate admission {gate} — verified first red and restored green at {head}"
         if gate in verified else
         f"fail: new gate admission {gate} — supply a verified same-head red/green pair named {gate} "
         f"via mutation-receipts or receipt-audit; the first red diagnostic must name {gate}")
        for gate in sorted(new_gates)
    ]


def gate_evidence(receipt):
    name = receipt["name"]
    diagnostic = receipt["first_red"]["message"]
    return (re.fullmatch(GATE_ID, name) and isinstance(diagnostic, str)
            and re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", diagnostic))


def report(body, head, base=None, pr=None, evidence_root=None, check_gate_admission=False):
    require(re.fullmatch(OID, head), "expected the current PR head SHA")
    messages = []
    verified = set()
    blocks = FENCE.findall(body)
    if blocks or "```mutation-receipts" in body:
        require(len(blocks) == 1, "supply one complete mutation-receipts block")
        receipts = json.loads(blocks[0])
        require(isinstance(receipts, list) and 1 <= len(receipts) <= 8, "supply 1–8 mutation receipts")
        for index, receipt in enumerate(receipts, 1):
            name = receipt.get("name") if isinstance(receipt, dict) else None
            if not isinstance(name, str) or not re.fullmatch(IDENTIFIER, name):
                messages.append(f"fail: receipt {index} — supply a valid name")
                continue
            try:
                check(receipt, head)
            except REPORT_ERRORS as error:
                messages.append(f"fail: {name} — {str(error)!r}")
            else:
                if gate_evidence(receipt):
                    verified.add(name)
                messages.append(f"pass: {name} — first red {receipt['red_run_id']}, "
                                f"restored green {receipt['restored_green_run_id']}")
    sections = AUDIT.findall(body)
    if sections or "```receipt-audit" in body:
        try:
            require(len(sections) == 1, "supply one complete receipt-audit block")
            bundle = json.loads(sections[0])
            require(bundle["version"] == 1, "use receipt-audit version 1")
            audited = audit(bundle, head, base, pr, evidence_root)
        except REPORT_ERRORS as error:
            messages.append(f"fail: receipt-audit — {str(error)!r}")
        else:
            verified.update(item["name"] for item in audited if gate_evidence(item))
            messages.append(f"pass: receipt-audit — archive, verified behavior and natural CI run {bundle['ci_run']}")
    if check_gate_admission:
        try:
            messages.extend(gate_admission(base, head, verified))
        except REPORT_ERRORS as error:
            messages.append(f"fail: new gate admission — {str(error)!r}")
    return messages or ["not_applicable: no mutation-receipts or receipt-audit block"], any(
        line.startswith("fail:") for line in messages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("head", help="authoritative PR head SHA")
    parser.add_argument("--base", help="authoritative PR base SHA")
    parser.add_argument("--pr", type=int, help="authoritative PR number")
    parser.add_argument("--evidence-root", type=Path, help=f"local {EVIDENCE_ROOT} directory")
    parser.add_argument("--json-report", type=Path)
    parser.add_argument("--gate-admission", action="store_true", help="check added §80.1 registry IDs")
    parser.add_argument("--strict", action="store_true", help="exit 1 on rejected evidence")
    args = parser.parse_args()
    try:
        lines, rejected = report(sys.stdin.read(), args.head, args.base, args.pr,
                                 args.evidence_root, args.gate_admission)
    except REPORT_ERRORS as error:
        lines, rejected = [f"fail: mutation-receipts — {str(error)!r}"], True
    status = "fail" if rejected else lines[0].split(":", 1)[0]
    if args.json_report:
        args.json_report.write_text(json.dumps({
            "pr": args.pr, "base": args.base, "head": args.head, "status": status, "results": lines,
        }, indent=2) + "\n", encoding="utf-8")
    heading = f"Mutation receipts (report-only) at {args.head}"
    print(heading, *lines, sep="\n")
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            print(heading, "", *("    " + line for line in lines), sep="\n", file=stream)
    return int(args.strict and rejected)


if __name__ == "__main__":
    sys.exit(main())
