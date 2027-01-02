import contextlib
import io
import sys
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from unittest.mock import patch

import h2_base_resolve as h2


class BaseResolutionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = Path(directory.name)

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", directory.name, *args], input="", text=True
            ).strip()

        git("init", "--quiet", "--object-format=sha1")
        tree = git("mktree")

        def commit(message, *parents):
            args = [arg for parent in parents for arg in ("-p", parent)]
            return git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                       "commit-tree", tree, "-m", message, *args)

        chain = [commit("root")]
        for number in range(1, 61):
            chain.append(commit(str(number), chain[-1]))
        cls.side = commit("side branch", chain[-2])
        cls.chain = [commit("pinned merge", chain[-1], cls.side), *reversed(chain)]

    def setUp(self):
        self.repo = "repos/example/repo/actions"
        self.runs = {}
        self.dispatch = {}
        self.jobs = {}
        self.artifacts = {}
        self.checked_shas = []
        output = tempfile.TemporaryDirectory(dir=self.directory)
        self.addCleanup(output.cleanup)
        self.output = Path(output.name)
        api = patch.object(h2, "api_rows", side_effect=self.api_rows)
        self.addCleanup(api.stop)
        api.start()

    def api_rows(self, endpoint, key, *fields):
        if key == "workflow_runs":
            self.assertEqual(endpoint, f"{self.repo}/workflows/ci.yml/runs")
            self.assertEqual(fields[0], "branch=main")
            sha = fields[2].removeprefix("head_sha=")
            if fields[1] == "event=workflow_dispatch":
                self.assertEqual(sha, self.chain[0])
                return self.dispatch.get(sha, [])
            self.assertEqual(fields[1], "event=push")
            self.checked_shas.append(sha)
            return self.runs.get(sha, [])
        return {
            "jobs": self.jobs,
            "artifacts": self.artifacts,
        }[key][endpoint]

    def add_run(self, sha, run, comparison="success", expired=False, bootstrap=False,
                marker="success", branch="main"):
        row = {"id": run, "head_sha": sha, "head_branch": branch,
               "event": "workflow_dispatch" if bootstrap else "push"}
        (self.dispatch if bootstrap else self.runs).setdefault(sha, []).append(row)
        steps = [{
            "name": "Run H2 fixture controls, unit census and syn comparison",
            "conclusion": "success",
        }]
        if comparison is not None:
            steps.append({
                "name": "Compare H2 with the pinned main artifact",
                "conclusion": comparison,
            })
        if bootstrap:
            steps.append({"name": h2.BOOTSTRAP_STEP, "conclusion": marker})
        self.jobs[f"{self.repo}/runs/{run}/jobs"] = [{
            "name": "ADR-0139 H2 compiler shadow",
            "status": "completed",
            "conclusion": "success" if comparison == "success" and marker == "success" else "failure",
            "steps": steps,
        }]
        self.artifacts[f"{self.repo}/runs/{run}/artifacts"] = [{
            "name": f"direction-shadow-{sha}", "expired": expired, "id": run + 100,
        }]

    def resolve(self, bootstrap=False):
        with contextlib.chdir(self.directory):
            return h2.resolve(self.repo, self.chain[0], bootstrap=bootstrap)

    def test_dispatch_requires_successful_exact_main_bootstrap_and_unexpired_artifact(self):
        sha = self.chain[0]
        self.add_run(sha, 1, bootstrap=True, comparison="failure")
        self.add_run(sha, 2, bootstrap=True, expired=True)
        self.add_run(sha, 3, bootstrap=True, marker="failure")
        self.add_run(sha, 4, bootstrap=True, branch="side")
        self.add_run(sha, 5, bootstrap=True)
        self.dispatch[sha][-1]["head_sha"] = self.chain[1]
        self.add_run(sha, 7, bootstrap=True)
        self.dispatch[sha][-1]["event"] = "push"
        self.add_run(sha, 8, bootstrap=True)
        self.add_run(self.chain[1], 6)
        self.assertEqual(self.resolve()["actual_sha"], sha)
        self.assertEqual(self.resolve()["source"], "exact-main-bootstrap")
        self.assertEqual(self.checked_shas, [])

    def test_pr_run_cannot_qualify_as_main_push_artifact(self):
        self.add_run(self.chain[0], 1)
        self.runs[self.chain[0]][0]["event"] = "pull_request"
        self.assertIsNone(self.resolve())
        self.assertEqual(self.checked_shas, self.chain[:31])

    def test_bootstrap_source_must_be_older_qualified_first_parent_artifact(self):
        self.add_run(self.chain[0], 1)
        self.add_run(self.side, 2)
        self.add_run(self.chain[44], 3)
        self.assertEqual(self.resolve(bootstrap=True)["skipped_commits"], 44)
        self.assertEqual(self.resolve(bootstrap=True)["actual_sha"], self.chain[44])
        self.assertNotIn(self.chain[0], self.checked_shas)

    def test_bootstrap_rejects_missing_or_expired_anchor_beyond_sixty(self):
        self.add_run(self.chain[60], 1, comparison="failure")
        self.assertIsNone(self.resolve(bootstrap=True))
        self.add_run(self.chain[60], 2, expired=True)
        self.assertIsNone(self.resolve(bootstrap=True))
        self.assertEqual(self.checked_shas[-60:], self.chain[1:61])

    def test_pr_preflight_rejects_other_pr_main_fork_and_stale_head(self):
        base, head, repo = h2.PR_MAIN_SHA, self.chain[0], "humaux-thread-oss/humaux-thread"
        event = {"number": 412, "repository": {"full_name": repo}, "pull_request": {
            "base": {"ref": "main", "sha": base, "repo": {"full_name": repo}},
            "head": {"sha": head, "repo": {"full_name": repo}},
        }}
        self.assertTrue(h2.preflight_authorized(base, event, repo, head, base))
        for wrong_base, wrong_event, checkout, tip in (
            (self.chain[1], event, head, base),
            (base, {**event, "number": 411}, head, base),
            (base, {**event, "pull_request": {**event["pull_request"], "head": {
                "sha": head, "repo": {"full_name": "outside/fork"}}}}, head, base),
            (base, event, self.chain[1], base),
            (base, event, head, self.chain[1]),
        ):
            self.assertFalse(h2.preflight_authorized(wrong_base, wrong_event, repo, checkout, tip))

    def test_local_main_seal_requires_proved_bootstrap_and_exact_archive(self):
        base, head = h2.PR_MAIN_SHA, self.chain[0]
        main = self.output / "main"
        main.mkdir()
        candidate = self.output / "candidate"
        candidate.mkdir()
        archive = self.output / "main.zip"
        anchor = {"pinned_sha": base, "actual_sha": self.chain[44], "run": 44, "artifact": 144}
        (main / "pin.json").write_text(json.dumps({"head": base}))
        (main / "main-artifact.json").write_text(json.dumps(anchor))
        proof = {"mode": "bootstrap", "result": "preserved", "head": base,
                 "pinned": base, "base": anchor["actual_sha"]}
        (main / "upload-u3-compare.json").write_text(json.dumps(proof))
        for phase in ("cold", "warm"):
            (main / f"{phase}-main-delta.json").write_text(json.dumps({
                "registration_audit": {"status": "pass"}}))
        with patch.object(h2, "authorize_preflight", return_value=head), patch.dict(
                "os.environ", {"GITHUB_RUN_ID": "123", "GITHUB_EVENT_NAME": "pull_request"}):
            failed = {**proof, "result": "fail"}
            (main / "upload-u3-compare.json").write_text(json.dumps(failed))
            with self.assertRaisesRegex(AssertionError, "bootstrap comparison did not pass"):
                h2.seal_preflight(base, head, main, candidate, archive)
            self.assertFalse(archive.exists())
            (main / "upload-u3-compare.json").write_text(json.dumps(proof))
            h2.seal_preflight(base, head, main, candidate, archive)
            receipt = json.loads((candidate / "main-artifact.json").read_text())
            self.assertEqual(receipt["source"], "same-job-pr-preflight")
            self.assertNotIn("artifact", receipt)
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "xtask/tests/gate_h2"))
            try:
                import compare
                with ZipFile(archive) as zipped:
                    compare.verify_local_preflight(receipt, zipped, archive, base, head)
                    with self.assertRaisesRegex(AssertionError, "revision or run mismatch"):
                        compare.verify_local_preflight({**receipt, "candidate_sha": self.chain[1]},
                                                       zipped, archive, base, head)
                    with self.assertRaisesRegex(AssertionError, "archive changed"):
                        compare.verify_local_preflight({**receipt, "archive_sha256": "0" * 64},
                                                       zipped, archive, base, head)
            finally:
                sys.path.pop(0)

    def test_missing_pinned_sha_falls_back_along_first_parent_and_records_evidence(self):
        self.add_run(self.side, 1)
        self.add_run(self.chain[2], 2)
        archive = self.output / "base.zip"
        log = io.StringIO()
        original_run = subprocess.run

        def run(args, **kwargs):
            if args[0] == "gh":
                self.assertEqual(args, ["gh", "api", f"{self.repo}/artifacts/102/zip"])
                kwargs["stdout"].write(b"fixture archive")
                return
            return original_run(args, **kwargs)

        with contextlib.chdir(self.directory), contextlib.redirect_stdout(log):
            with patch.object(h2.subprocess, "run", side_effect=run):
                status = h2.main(self.repo, self.chain[0], self.output, archive)

        self.assertEqual(status, 0, log.getvalue())
        self.assertEqual(self.checked_shas, self.chain[:3])
        self.assertEqual(archive.read_bytes(), b"fixture archive")
        self.assertEqual(json.loads((self.output / "main-artifact.json").read_text()), {
            "head": self.chain[2], "pinned_sha": self.chain[0], "actual_sha": self.chain[2],
            "skipped_commits": 2, "run": 2, "artifact": 102,
        })
        self.assertIn(f"H2 pinned main SHA {self.chain[0]}\n", log.getvalue())
        self.assertIn(f"H2 actual main SHA {self.chain[2]}, CI run 2, artifact 102", log.getvalue())
        self.assertIn("H2 skipped main commits 2", log.getvalue())
        print(log.getvalue(), end="")

    def test_rejects_failed_or_missing_compare_and_expired_artifact(self):
        self.add_run(self.chain[0], 1, comparison="failure")
        self.add_run(self.chain[1], 2, comparison=None)
        self.add_run(self.chain[2], 3, expired=True)
        self.add_run(self.chain[3], 4)

        self.assertEqual(self.resolve()["actual_sha"], self.chain[3])
        self.assertEqual(self.checked_shas, self.chain[:4])

    def test_available_pinned_artifact_needs_no_fallback(self):
        self.add_run(self.chain[0], 1)
        self.add_run(self.chain[1], 2)

        self.assertEqual(self.resolve()["skipped_commits"], 0)
        self.assertEqual(self.checked_shas, self.chain[:1])

    def test_thirtieth_first_parent_is_included(self):
        self.add_run(self.chain[30], 1)
        self.assertEqual(self.resolve()["skipped_commits"], 30)

    def test_fails_closed_after_thirty_ancestors_even_if_next_is_eligible(self):
        self.add_run(self.chain[31], 1)
        log = io.StringIO()
        archive = self.output / "base.zip"

        with contextlib.chdir(self.directory), contextlib.redirect_stdout(log):
            self.assertEqual(h2.main(self.repo, self.chain[0], self.output, archive), 1)

        self.assertEqual(self.checked_shas, self.chain[:31])
        self.assertIn("::error::No successful native H2 artifact", log.getvalue())
        self.assertIn("30 first-parent ancestors", log.getvalue())
        self.assertFalse(archive.exists())
        self.assertFalse((self.output / "main-artifact.json").exists())


if __name__ == "__main__":
    unittest.main()
