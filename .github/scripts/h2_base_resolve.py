import json
import os
import subprocess
import sys
from pathlib import Path

MAX_ANCESTORS = 30
H2_JOB = "ADR-0139 H2 compiler shadow"
PRODUCE_STEP = "Run H2 fixture controls, unit census and syn comparison"
COMPARE_STEP = "Compare H2 with the pinned main artifact"


def api_rows(endpoint, key, *fields):
    args = [arg for field in fields for arg in ("-f", field)]
    pages = json.loads(subprocess.check_output([
        "gh", "api", "--method", "GET", "--paginate", "--slurp", endpoint, *args,
    ]))
    return (row for page in pages for row in page[key])


def successful_job(job):
    return job["name"] == H2_JOB and job["status"] == "completed" and {
        PRODUCE_STEP, COMPARE_STEP,
    } <= {step["name"] for step in job["steps"] if step["conclusion"] == "success"}


def resolve(repo, pinned):
    revisions = subprocess.check_output([
        "git", "rev-list", "--first-parent", f"--max-count={MAX_ANCESTORS + 1}", pinned,
    ], text=True).splitlines()
    for skipped, sha in enumerate(revisions):
        runs = api_rows(f"{repo}/workflows/ci.yml/runs", "workflow_runs",
                        "branch=main", "event=push", f"head_sha={sha}")
        for run in runs:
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


def main(repo, pinned, evidence, archive):
    print(f"H2 pinned main SHA {pinned}", flush=True)
    baseline = resolve(repo, pinned)
    if baseline is None:
        print(f"::error::No successful native H2 artifact for main revision {pinned} "
              f"or its first {MAX_ANCESTORS} first-parent ancestors", flush=True)
        return 1
    with archive.open("wb") as output:
        subprocess.run(["gh", "api", f"{repo}/artifacts/{baseline['artifact']}/zip"],
                       stdout=output, check=True)
    (evidence / "main-artifact.json").write_text(json.dumps(baseline) + "\n")
    print(f"H2 actual main SHA {baseline['actual_sha']}, CI run {baseline['run']}, "
          f"artifact {baseline['artifact']}")
    print(f"H2 skipped main commits {baseline['skipped_commits']}", flush=True)
    return 0


if __name__ == "__main__":
    pinned, evidence, archive = sys.argv[1:]
    sys.exit(main(f"repos/{os.environ['GITHUB_REPOSITORY']}/actions", pinned,
                  Path(evidence), Path(archive)))
