from contextlib import chdir
from hashlib import sha256
from io import BytesIO
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from mutation_receipts import EvidenceUnavailable, command, receipt_log, report


class ReceiptControls(unittest.TestCase):
    def test_red_green(self):
        with TemporaryDirectory() as tmp, chdir(tmp):
            command("git", "init", "-q")
            command("git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                    "commit", "--allow-empty", "-qm", "previous")
            previous = command("git", "rev-parse", "HEAD").decode().strip()
            command("git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                    "commit", "--allow-empty", "-qm", "current")
            head = command("git", "rev-parse", "HEAD").decode().strip()
            with open("fixture.rs", "w", encoding="utf-8") as out:
                out.write("assert_eq!(left, wrong);\n")
            command("git", "add", "fixture.rs")
            command("git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
                    "commit", "-qm", "injected fault")
            mutant = command("git", "rev-parse", "HEAD").decode().strip()
            tree = command("git", "rev-parse", "HEAD^{tree}").decode().strip()
            diff = command("git", "diff", "--binary", "--full-index", head, mutant)
            entry = "cargo test -p fixture check_contract -- --nocapture --test-threads=1"
            first = "thread 'check_contract' (12) panicked at fixture.rs:1:1:"
            earlier = "thread 'check_contract' (12) panicked at fixture.rs:9:1:"
            red = [f"ref={mutant} {entry}", first, "assertion `left == right` failed",
                   "test check_contract ... FAILED", f"TARGETED RESULT exit=101 ref={mutant}"]
            green = [f"ref={head} {entry}", "test check_contract ... ok",
                     f"TARGETED RESULT exit=0 ref={head}"]
            receipt = {
                "name": "contract", "clean_head": head, "mutant_head": mutant,
                "mutant_tree": tree, "patch_sha256": sha256(diff).hexdigest(),
                "test_entry": entry,
                "first_red": {"test": "check_contract", "location": "fixture.rs:1:1",
                              "message": "assertion `left == right` failed"},
                "red_run_id": 1, "restored_green_run_id": 2,
            }

            def verify(item):
                return report("```mutation-receipts\n" + json.dumps([item]) + "\n```", head)

            for case, changes, red_log, green_log, diagnostic in (
                ("previous head", {"clean_head": previous}, red, green, "clean_head differs"),
                ("wrong patch", {"patch_sha256": "0" * 64}, red, green, "patch SHA-256"),
                ("wrong tree", {"mutant_tree": "0" * 40}, red, green, "mutated tree"),
                ("earlier assertion", {}, [red[0], earlier, *red[1:]], green, "fixture.rs:9:1"),
                ("old recovery", {}, red, [line.replace(head, previous) for line in green],
                 "recheck restored green run 2"),
            ):
                with self.subTest(case=case):
                    with patch("mutation_receipts.targeted_log", side_effect=[red_log, green_log]) as logs:
                        messages, rejected = verify({**receipt, **changes})
                        self.assertTrue(rejected, messages)
                        self.assertIn(diagnostic, messages[0])
                        if changes:
                            logs.assert_not_called()
                        print(f"RED {case}: {messages[0]}")
                    with patch("mutation_receipts.targeted_log", side_effect=[red, green]):
                        messages, rejected = verify(receipt)
                        self.assertFalse(rejected, messages)
                        self.assertTrue(messages[0].startswith("PASS contract"))
                        print(f"GREEN {case}: {messages[0]}")

    def test_opt_in(self):
        lines, rejected = report("Ordinary PR", "a" * 40)
        self.assertFalse(rejected)
        self.assertIn("NOT_APPLICABLE", lines[0])

    def test_current_attempt_artifact(self):
        stream = BytesIO()
        with ZipFile(stream, "w") as artifact:
            artifact.writestr("targeted-receipt.log", "raw output\n")
        listing = {"artifacts": [
            {"id": 12, "name": "targeted-cargo-receipt-1", "expired": False},
            {"id": 13, "name": "targeted-cargo-receipt-2", "expired": False},
        ]}
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}):
            with patch("mutation_receipts.api",
                       side_effect=[json.dumps(listing).encode(), stream.getvalue()]) as api:
                self.assertEqual(receipt_log(4, 2, 99), b"raw output\n")
                api.assert_called_with("artifacts/13/zip")
            with patch("mutation_receipts.api", return_value=json.dumps(listing).encode()):
                with self.assertRaisesRegex(EvidenceUnavailable, "attempt 3"):
                    receipt_log(4, 3, 99)


if __name__ == "__main__":
    unittest.main()
