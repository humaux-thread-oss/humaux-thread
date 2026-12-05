"""Report whether targeted.yml mutation evidence applies to the current PR."""

import argparse
from functools import cache
from hashlib import sha256
from io import BytesIO
import json
import os
import re
import subprocess
import sys
from zipfile import BadZipFile, ZipFile


OID = r"[0-9a-f]{40}"
PANIC = re.compile(r"thread '([^']+)'(?: \(\d+\))? panicked at ([^\r\n]+):$")
TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\S+Z ")
FENCE = re.compile(r"^\x60{3}mutation-receipts[ \t]*\r?\n(.*?)^\x60{3}[ \t]*\r?$", re.M | re.S)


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
    patch = command("git", "-c", "core.quotePath=true", "diff", "--binary", "--full-index",
                    "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
                    "--diff-algorithm=myers", "--no-indent-heuristic",
                    "--src-prefix=a/", "--dst-prefix=b/", clean, mutant, "--")
    require(patch, "mutation patch is empty")
    return tree, patch


def api(endpoint):
    repo = os.getenv("GITHUB_REPOSITORY", "{owner}/{repo}")
    try:
        return command("gh", "api", f"repos/{repo}/actions/{endpoint}")
    except (EvidenceError, OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceUnavailable(f"cannot read Actions {endpoint}: {error}") from error


def receipt_log(run_id, attempt, job_id):
    if not os.getenv("GITHUB_ACTIONS"):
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


@cache
def targeted_log(run_id, conclusion):
    run = json.loads(api(f"runs/{run_id}"))
    require(run["path"] == ".github/workflows/targeted.yml" and run["event"] == "workflow_dispatch",
            f"run {run_id} must come from a targeted.yml dispatch")
    require((run["status"], run["conclusion"]) == ("completed", conclusion),
            f"run {run_id} must finish with {conclusion}")
    jobs = json.loads(api(f"runs/{run_id}/attempts/{run['run_attempt']}/jobs"))["jobs"]
    matches = [job for job in jobs if job["name"] == "targeted cargo test"]
    require(len(matches) == 1, f"run {run_id} needs one targeted cargo test job")
    job, = matches
    require(job["conclusion"] == conclusion and any(
        step["name"] == "cargo test <cargo_args>" and step["conclusion"] == conclusion
        for step in job["steps"]
    ), f"run {run_id} did not reach the cargo test {conclusion}")
    # targeted.yml can dispatch on main while inputs.ref selects another commit.
    # The checked-out ref in the job log is the one that actually ran.
    return [TIMESTAMP.sub("", line) for line in receipt_log(run_id, run["run_attempt"], job["id"]).decode(
        "utf-8", errors="replace"
    ).splitlines()]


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


def check(receipt, head):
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
        require(type(receipt[key]) is int and receipt[key] > 0, f"reissue {key} from targeted.yml")

    red = receipt["red_run_id"]
    try:
        lines = test_output(targeted_log(red, "failure"), mutant, entry, 101)
        first = next(((i, match.groups()) for i, line in enumerate(lines)
                      if (match := PANIC.fullmatch(line))), None)
        require(first is not None and first[1] == (test, location),
                f"expected first panic {test} at {location}; observed {first and first[1]!r}")
        require(lines[first[0] + 1:first[0] + 2] == [message],
                f"first panic at {location} emitted a different diagnostic")
    except EvidenceUnavailable:
        raise
    except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"recheck first red run {red}: {error}") from error

    green = receipt["restored_green_run_id"]
    try:
        lines = test_output(targeted_log(green, "success"), head, entry, 0)
        require(f"test {test} ... ok" in lines, f"{test} must pass after restoration")
    except EvidenceUnavailable:
        raise
    except (ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(f"recheck restored green run {green}: {error}") from error


def report(body, head):
    require(re.fullmatch(OID, head), "expected the current PR head SHA")
    blocks = FENCE.findall(body)
    if not blocks and "```mutation-receipts" not in body:
        return ["NOT_APPLICABLE — no mutation-receipts block"], False
    require(len(blocks) == 1, "supply one complete mutation-receipts block")
    receipts = json.loads(blocks[0])
    require(isinstance(receipts, list) and 1 <= len(receipts) <= 8, "supply 1–8 mutation receipts")
    messages = []
    for index, receipt in enumerate(receipts, 1):
        name = receipt.get("name") if isinstance(receipt, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name):
            messages.append(f"REJECT receipt {index} — supply a valid name")
            continue
        try:
            check(receipt, head)
        except EvidenceUnavailable as error:
            messages.append(f"UNVERIFIED {name} — {str(error)!r}")
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as error:
            messages.append(f"REJECT {name} — {str(error)!r}")
        else:
            messages.append(f"PASS {name} — first red {receipt['red_run_id']}, "
                            f"restored green {receipt['restored_green_run_id']}")
    return messages, any(not line.startswith("PASS") for line in messages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("head", help="authoritative PR head SHA")
    parser.add_argument("--strict", action="store_true", help="exit 1 on rejected evidence")
    args = parser.parse_args()
    try:
        lines, rejected = report(sys.stdin.read(), args.head)
    except (ValueError, TypeError) as error:
        lines, rejected = [f"REJECT mutation-receipts — {str(error)!r}"], True
    heading = f"Mutation receipts (report-only) at {args.head}"
    print(heading, *lines, sep="\n")
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            print(heading, "", *("    " + line for line in lines), sep="\n", file=stream)
    return int(args.strict and rejected)


if __name__ == "__main__":
    sys.exit(main())
