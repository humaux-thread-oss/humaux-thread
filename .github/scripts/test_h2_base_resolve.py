import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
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
        for number in range(1, 62):
            chain.append(commit(str(number), chain[-1]))
        cls.side = commit("side branch", chain[-2])
        cls.chain = [commit("pinned merge", chain[-1], cls.side), *reversed(chain)]

    def setUp(self):
        self.repo = "repos/example/repo/actions"
        self.runs = {}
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
            self.assertEqual(fields[:2], ("branch=main", "event=push"))
            sha = fields[2].removeprefix("head_sha=")
            self.checked_shas.append(sha)
            return self.runs.get(sha, [])
        return {
            "jobs": self.jobs,
            "artifacts": self.artifacts,
        }[key][endpoint]

    def add_run(self, sha, run, comparison="success", expired=False, producer="success"):
        self.runs.setdefault(sha, []).append({"id": run})
        steps = [{
            "name": "Run H2 fixture controls, unit census and syn comparison",
            "conclusion": producer,
        }]
        if comparison is not None:
            steps.append({
                "name": "Compare H2 with the pinned main artifact",
                "conclusion": comparison,
            })
        self.jobs[f"{self.repo}/runs/{run}/jobs"] = [{
            "name": "ADR-0139 H2 compiler shadow",
            "status": "completed",
            "conclusion": "failure" if comparison == "failure" or producer == "failure" else "success",
            "steps": steps,
        }]
        self.artifacts[f"{self.repo}/runs/{run}/artifacts"] = [{
            "name": f"direction-shadow-{sha}", "expired": expired, "id": run + 100,
        }]

    def resolve(self):
        with contextlib.chdir(self.directory):
            return h2.resolve(self.repo, self.chain[0])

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
        self.add_run(self.chain[2], 3, producer="failure")
        self.add_run(self.chain[3], 4, expired=True)
        self.add_run(self.chain[4], 5)

        self.assertEqual(self.resolve()["actual_sha"], self.chain[4])
        self.assertEqual(self.checked_shas, self.chain[:5])

    def test_missing_artifact_fails_closed_even_after_comparison(self):
        self.add_run(self.chain[0], 1)
        self.artifacts[f"{self.repo}/runs/1/artifacts"] = []
        self.add_run(self.chain[1], 2, comparison="failure")

        self.assertIsNone(self.resolve())
        self.assertEqual(self.checked_shas, self.chain[:61])

    def test_qualified_anchor_beyond_old_limit_is_included(self):
        self.add_run(self.chain[44], 1)
        self.assertEqual(self.resolve()["skipped_commits"], 44)
        self.assertEqual(self.checked_shas, self.chain[:45])

    def test_available_pinned_artifact_needs_no_fallback(self):
        self.add_run(self.chain[0], 1)
        self.add_run(self.chain[1], 2)

        self.assertEqual(self.resolve()["skipped_commits"], 0)
        self.assertEqual(self.checked_shas, self.chain[:1])

    def test_sixtieth_first_parent_is_included(self):
        self.add_run(self.chain[60], 1)
        self.assertEqual(self.resolve()["skipped_commits"], 60)

    def test_fails_closed_after_sixty_ancestors_even_if_next_is_eligible(self):
        self.add_run(self.chain[61], 1)
        log = io.StringIO()
        archive = self.output / "base.zip"

        with contextlib.chdir(self.directory), contextlib.redirect_stdout(log):
            self.assertEqual(h2.main(self.repo, self.chain[0], self.output, archive), 1)

        self.assertEqual(self.checked_shas, self.chain[:61])
        self.assertIn("::error::No successful native H2 artifact", log.getvalue())
        self.assertIn("60 first-parent ancestors", log.getvalue())
        self.assertFalse(archive.exists())
        self.assertFalse((self.output / "main-artifact.json").exists())


if __name__ == "__main__":
    unittest.main()
