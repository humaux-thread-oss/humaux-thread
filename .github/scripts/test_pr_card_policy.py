import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


POLICY = Path(__file__).with_name("pr_card_policy.py").resolve()
M01_TITLE = "M01-5-DIRECTION-REPAIR-CONFIRM-MINT: Narrow the port (ADR-0139)"
COMMIT_SUBJECT = "ci: check card syntax (§80.1 / TEXT-AUDIT P2-PR)"
CMT_TITLE = "no-card: docs(src): trim comments in gateway and adapters batch B01"
GENERIC = "M24-REVIEW-BINDING: verify the head"


class CardPolicyTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(TemporaryDirectory()))
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("Out-of-scope baseline subject")

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c",
                                        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                        *args], cwd=self.repo, text=True).strip()

    def commit(self, subject):
        self.git("commit", "--allow-empty", "-qm", subject)
        return self.git("rev-parse", "HEAD")

    def report(self, head=None, title=GENERIC, branch="worker/topic", body="Docs exception"):
        result = subprocess.run([sys.executable, "-I", "-B", str(POLICY)], cwd=self.repo,
                                env={**os.environ, "PR_BASE": self.base, "PR_HEAD": head or self.base,
                                     "PR_TITLE": title, "PR_BRANCH": branch, "PR_BODY": body},
                                capture_output=True, text=True, check=True)
        return result.stdout.splitlines()

    def test_m01_title_adr_removed_and_restored(self):
        head = self.commit(COMMIT_SUBJECT)
        bad = self.report(head, M01_TITLE.removesuffix(" (ADR-0139)"))
        self.assertTrue(bad[0].startswith("fail: m01-5-title"), bad)
        self.assertIn("(ADR-0139)", bad[0])
        self.assertEqual(bad[1], "pass: commit-subject (1 non-merge commits checked)")
        good = self.report(head, M01_TITLE)
        self.assertEqual(good[0], "pass: m01-5-title")
        self.assertTrue(self.report(head, GENERIC, "user/m01-5-r-confirm-mint")[0]
                        .startswith("fail: m01-5-title"))
        print(f"RED {bad[0]}\nGREEN {good[0]}")

    def test_commit_reference_removed_and_restored(self):
        bad_head = self.commit(COMMIT_SUBJECT.partition(" (§")[0])
        bad = self.report(bad_head, M01_TITLE)
        self.assertEqual(bad[0], "pass: m01-5-title")
        self.assertTrue(bad[1].startswith(f"fail: commit-subject {bad_head}"), bad)
        self.assertIn("<area>: <what> (§ref / T-card)", bad[1])
        self.git("commit", "--amend", "--allow-empty", "-qm", COMMIT_SUBJECT)
        good = self.report(self.git("rev-parse", "HEAD"), M01_TITLE)
        self.assertEqual(good[1], "pass: commit-subject (1 non-merge commits checked)")
        print(f"RED {bad[1]}\nGREEN {good[1]}")

    def test_cmt_compatible_and_generic_title_unaffected(self):
        head = self.commit("docs(src): trim comment batch (CMT B01)")
        self.assertEqual(self.report(head, CMT_TITLE, "user/cmt-b01"),
                         ["pass: cmt-title", "pass: commit-subject (1 non-merge commits checked)"])
        for bad_title, body in ((CMT_TITLE.removeprefix("no-card: "), "Docs exception"),
                                (CMT_TITLE.replace("B01", "B1"), "Docs exception"),
                                (CMT_TITLE.replace("B01", "B02"), "Docs exception"),
                                (GENERIC, "Docs exception"), (CMT_TITLE, " ")):
            with self.subTest(title=bad_title, body=body):
                self.assertTrue(self.report(head, bad_title, "user/cmt-b01", body)[0]
                                .startswith("fail: cmt-title"))
        for title in (GENERIC, "no-card: ci: TEXT-AUDIT P2-PR"):
            self.assertEqual(self.report(head, title)[0],
                             "not_applicable: specialized-pr-title (generic PR execution card applies)")

    def test_merge_parents_and_pr_commit_range(self):
        self.git("switch", "-qc", "topic")
        self.commit("ci: use a section reference (§80.1)")
        self.git("switch", "-q", "main")
        self.base = self.commit("A base-only subject without a reference")
        self.git("switch", "-q", "topic")
        self.git("merge", "--no-ff", "-qm", "Unexpected merge subject", "main")
        merge_head = self.git("rev-parse", "HEAD")
        self.assertEqual(self.report(merge_head)[1], "pass: commit-subject (1 non-merge commits checked)")

        first = self.commit("Merge pull request #42")
        second = self.commit("Squash PR #43")
        self.assertCountEqual([line.split()[2] for line in self.report(second)[1:]], [second, first])

    def test_missing_history_and_empty_range(self):
        self.assertEqual(self.report()[1], "not_applicable: commit-subject (no non-merge commits in the PR)")
        self.assertIn("PR history unavailable", self.report("1" * 40)[1])


if __name__ == "__main__":
    unittest.main()
