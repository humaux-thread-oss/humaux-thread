import json
import os
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

MAX_ANCESTORS = 30
PR_PREFLIGHT = 412
PR_MAIN_SHA = "90c17936e30f05e8b771155fff7ed5d1e5c7829d"
H2_JOB = "ADR-0139 H2 compiler shadow"
PRODUCE_STEP = "Run H2 fixture controls, unit census and syn comparison"
COMPARE_STEP = "Compare H2 with the pinned main artifact"
BOOTSTRAP_STEP = "Verify exact-main H2 bootstrap authorization"


def api_rows(endpoint, key, *fields):
    args = [arg for field in fields for arg in ("-f", field)]
    pages = json.loads(subprocess.check_output([
        "gh", "api", "--method", "GET", "--paginate", "--slurp", endpoint, *args,
    ]))
    return (row for page in pages for row in page[key])


def successful_job(job, bootstrap=False):
    required = {PRODUCE_STEP, COMPARE_STEP}
    if bootstrap:
        required.add(BOOTSTRAP_STEP)
    return (job["name"] == H2_JOB and job["status"] == "completed"
            and job["conclusion"] == "success" and required <= {
                step["name"] for step in job["steps"] if step["conclusion"] == "success"
            })


def resolve(repo, pinned, bootstrap=False):
    if not bootstrap:
        runs = api_rows(f"{repo}/workflows/ci.yml/runs", "workflow_runs",
                        "branch=main", "event=workflow_dispatch", f"head_sha={pinned}")
        for run in runs:
            if run.get("head_sha") != pinned or run.get("head_branch") != "main" or run.get("event") != "workflow_dispatch":
                continue
            run_id = run["id"]
            if not any(successful_job(job, bootstrap=True) for job in api_rows(f"{repo}/runs/{run_id}/jobs", "jobs")):
                continue
            for artifact in api_rows(f"{repo}/runs/{run_id}/artifacts", "artifacts"):
                if artifact["name"] == f"direction-shadow-{pinned}" and artifact["expired"] is False:
                    return {
                        "head": pinned, "pinned_sha": pinned, "actual_sha": pinned,
                        "skipped_commits": 0, "run": run_id, "artifact": artifact["id"],
                        "source": "exact-main-bootstrap",
                    }
    limit = 60 if bootstrap else MAX_ANCESTORS
    revisions = subprocess.check_output([
        "git", "rev-list", "--first-parent", f"--max-count={limit + 1}", pinned,
    ], text=True).splitlines()
    if bootstrap:
        revisions = revisions[1:]
    for skipped, sha in enumerate(revisions, start=1 if bootstrap else 0):
        runs = api_rows(f"{repo}/workflows/ci.yml/runs", "workflow_runs",
                        "branch=main", "event=push", f"head_sha={sha}")
        for run in runs:
            if run.get("head_sha") != sha or run.get("head_branch") != "main" or run.get("event") != "push":
                continue
            run_id = run["id"]
            if not any(successful_job(job) for job in api_rows(f"{repo}/runs/{run_id}/jobs", "jobs")):
                continue
            for artifact in api_rows(f"{repo}/runs/{run_id}/artifacts", "artifacts"):
                if artifact["name"] == f"direction-shadow-{sha}" and artifact["expired"] is False:
                    return {
                        "head": sha, "pinned_sha": pinned, "actual_sha": sha,
                        "skipped_commits": skipped, "run": run_id, "artifact": artifact["id"],
                    }
    return None


def main(repo, pinned, evidence, archive, bootstrap=False):
    print(f"H2 pinned main SHA {pinned}", flush=True)
    baseline = resolve(repo, pinned, bootstrap=bootstrap)
    if baseline is None:
        print(f"::error::No successful native H2 artifact for main revision {pinned} "
              f"or its first {60 if bootstrap else MAX_ANCESTORS} first-parent ancestors", flush=True)
        return 1
    with archive.open("wb") as output:
        subprocess.run(["gh", "api", f"{repo}/artifacts/{baseline['artifact']}/zip"],
                       stdout=output, check=True)
    (evidence / "main-artifact.json").write_text(json.dumps(baseline) + "\n")
    print(f"H2 actual main SHA {baseline['actual_sha']}, CI run {baseline['run']}, "
          f"artifact {baseline['artifact']}")
    print(f"H2 skipped main commits {baseline['skipped_commits']}", flush=True)
    return 0


def preflight_authorized(base, event, repository, checkout, main_tip):
    pr = event.get("pull_request", {})
    return (base == PR_MAIN_SHA and event.get("number") == PR_PREFLIGHT
            and event.get("repository", {}).get("full_name") == repository
            and pr.get("base", {}).get("ref") == "main"
            and pr.get("base", {}).get("sha") == base
            and pr.get("base", {}).get("repo", {}).get("full_name") == repository
            and pr.get("head", {}).get("repo", {}).get("full_name") == repository
            and pr.get("head", {}).get("sha") == checkout and checkout != base
            and main_tip == base)


def authorize_preflight(base):
    assert os.environ["GITHUB_EVENT_NAME"] == "pull_request", "H2 preflight requires PR event"
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    main_tip = subprocess.check_output(["git", "ls-remote", "origin", "refs/heads/main"], text=True).split()[0]
    assert preflight_authorized(base, event, os.environ["GITHUB_REPOSITORY"], checkout, main_tip), (
        "H2 preflight requires PR #412 at the exact unchanged main SHA with its own checked-out head"
    )
    return checkout


def seal_preflight(base, head, main_evidence, candidate_evidence, archive):
    assert authorize_preflight(base) == head, "H2 preflight checkout changed"
    pin = json.loads((main_evidence / "pin.json").read_text())
    source = json.loads((main_evidence / "main-artifact.json").read_text())
    comparison = json.loads((main_evidence / "upload-u3-compare.json").read_text())
    assert pin["head"] == base and source["pinned_sha"] == base, "H2 main producer revision mismatch"
    assert source["actual_sha"] != base and source.get("source") is None and all(
        isinstance(source.get(field), int) for field in ("run", "artifact")
    ), "H2 anchor must be a successful main-push artifact"
    assert (comparison["mode"], comparison["result"], comparison["head"], comparison["pinned"],
            comparison["base"]) == ("bootstrap", "preserved", base, base, source["actual_sha"]), (
        "H2 exact main bootstrap comparison did not pass"
    )
    for phase in ("cold", "warm"):
        assert json.loads((main_evidence / f"{phase}-main-delta.json").read_text())[
            "registration_audit"]["status"] == "pass", "H2 main registration audit missing"
    with ZipFile(archive, "w", ZIP_DEFLATED) as zipped:
        for path in sorted(main_evidence.iterdir()):
            assert path.is_file(), "H2 preflight expected only sealed evidence files"
            zipped.write(path, path.name)
    receipt = {"source": "same-job-pr-preflight", "head": base, "actual_sha": base,
               "pinned_sha": base, "candidate_sha": head, "run": os.environ["GITHUB_RUN_ID"],
               "anchor": source, "archive_sha256": sha256(archive.read_bytes()).hexdigest()}
    (candidate_evidence / "main-artifact.json").write_text(json.dumps(receipt) + "\n")
    print(f"H2 PR preflight: native main {base}, candidate {head}, anchor {source['actual_sha']}", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "authorize-preflight":
        assert len(sys.argv) == 3 and re.fullmatch(r"[0-9a-f]{40}", sys.argv[2])
        authorize_preflight(sys.argv[2])
        sys.exit(0)
    if sys.argv[1] == "seal-preflight":
        assert len(sys.argv) == 7
        seal_preflight(sys.argv[2], sys.argv[3], *(Path(arg) for arg in sys.argv[4:]))
        sys.exit(0)
    pinned, evidence, archive, *flags = sys.argv[1:]
    assert flags in ([], ["--bootstrap"]), "H2 unknown baseline resolution mode"
    sys.exit(main(f"repos/{os.environ['GITHUB_REPOSITORY']}/actions", pinned,
                  Path(evidence), Path(archive), bootstrap=bool(flags)))
