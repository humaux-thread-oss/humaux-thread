from contextlib import chdir
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_receipts import (DIRECTION, DIRECTION_TEST, REGISTRY, EvidenceUnavailable, action_run, command,
                               git_patch, main, receipt_log, report, run_jobs)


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
                        self.assertTrue(messages[0].startswith("pass: contract"))
                        print(f"GREEN {case}: {messages[0]}")

    def test_opt_in(self):
        lines, rejected = report("Ordinary PR", "a" * 40)
        self.assertFalse(rejected)
        self.assertIn("not_applicable", lines[0])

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

    def test_new_gate_requires_verified_first_red(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(directory))
        command("git", "init", "-q")
        command("git", "config", "user.name", "Test")
        command("git", "config", "user.email", "test@example.com")

        def commit(message):
            command("git", "add", ".")
            command("git", "commit", "-qm", message)
            return command("git", "rev-parse", "HEAD").decode().strip()

        registry = Path(REGISTRY)
        registry.parent.mkdir(parents=True)
        original = ("## 80.1 架构闸登记表\n\n| 闸 | 触发 | 判据出处 | 注错出处 |\n"
                    "|---|---|---|---|\n| G80-23 `gate-anchor-check` | PR | §80.1.2 | 同左 |\n")
        registry.write_text(original + "\n### 80.1.1 Notes\n| G80-98 | example |\n")
        checker = Path("fixture.rs")
        checker.write_text("fn check(value: u32) -> bool { value >= 2 }\n")
        base = commit("base")
        registry.write_text(original + "| G80-99 `fixture` | PR | §80.1.2 | 同左 |\n")
        head = commit("register fixture gate")
        checker.write_text("fn check(value: u32) -> bool { value > 2 }\n")
        mutant = commit("inject boundary fault")
        entry = "cargo test -p fixture check_contract -- --nocapture --test-threads=1"
        diagnostic = "G80-99 must accept the boundary"
        red = [f"ref={mutant} {entry}", "thread 'check_contract' (12) panicked at fixture.rs:1:1:",
               diagnostic, f"TARGETED RESULT exit=101 ref={mutant}"]
        green = [f"ref={head} {entry}", "test check_contract ... ok", f"TARGETED RESULT exit=0 ref={head}"]
        receipt = {
            "name": "G80-99", "clean_head": head, "mutant_head": mutant,
            "mutant_tree": command("git", "rev-parse", "HEAD^{tree}").decode().strip(),
            "patch_sha256": sha256(git_patch(head, mutant)).hexdigest(), "test_entry": entry,
            "first_red": {"test": "check_contract", "location": "fixture.rs:1:1", "message": diagnostic},
            "red_run_id": 1, "restored_green_run_id": 2,
        }

        def verify(item, outputs):
            with patch("mutation_receipts.targeted_log", side_effect=outputs):
                body = "```mutation-receipts\n" + json.dumps([item]) + "\n```"
                return report(body, head, base, check_gate_admission=True)

        missing_red = {key: value for key, value in receipt.items() if key != "red_run_id"}
        messages, rejected = verify(missing_red, [])
        self.assertTrue(rejected, messages)
        self.assertTrue(messages[-1].startswith("fail: new gate admission G80-99"), messages)
        print("INJECTED RED", messages[-1], flush=True)

        unbound = {**receipt, "first_red": {**receipt["first_red"], "message": "G80-999 failed"}}
        messages, rejected = verify(unbound, [[*red[:2], "G80-999 failed", red[-1]], green])
        self.assertTrue(rejected, messages)
        self.assertTrue(messages[0].startswith("pass: G80-99"), messages)
        self.assertTrue(messages[-1].startswith("fail: new gate admission G80-99"), messages)

        messages, rejected = verify(receipt, [red, green])
        self.assertFalse(rejected, messages)
        self.assertTrue(messages[-1].startswith("pass: new gate admission G80-99"), messages)
        print("RESTORED GREEN", messages[-1], flush=True)
        lines, rejected = report("", head, head, check_gate_admission=True)
        self.assertEqual(lines, ["not_applicable: new gate admission — no added §80.1 registry ID"])
        self.assertFalse(rejected)


def wrapped(stdout, revision, scenario, entry, code):
    return "\n".join([json.dumps(["ref", revision, scenario, *entry]), stdout.rstrip("\n"),
                      json.dumps(["exit", code, revision, scenario]), ""])


def seal(name, data):
    return {"file": name, "sha256": sha256(data.encode()).hexdigest()}


class ArchiveControls(unittest.TestCase):
    SOURCE = ".github/scripts/decision.py"
    TEST = ".github/scripts/test_decision.py"
    CLEAN = "def decide(value):\n    return value >= 2\n"
    MUTANT = "def decide(value):\n    return value > 2\n"
    ENTRY = ["python3", "-I", "-B", TEST, "DecisionCase.test_boundary"]
    CHECK = """import importlib.util
import unittest
spec = importlib.util.spec_from_file_location("decision", ".github/scripts/decision.py")
decision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(decision)

class DecisionCase(unittest.TestCase):
    def test_previous(self):
        self.assertEqual(decision.decide(2), True)

    def test_boundary(self):
        self.assertEqual(decision.decide(2), True)

if __name__ == "__main__":
    unittest.main(verbosity=2)
"""

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(directory))
        self.root = Path(directory)
        command("git", "init", "-q")
        command("git", "config", "user.name", "Test")
        command("git", "config", "user.email", "test@example.com")
        Path(self.SOURCE).parent.mkdir(parents=True)
        Path(self.TEST).write_text(self.CHECK)
        self.base = self.commit(self.CLEAN, "previous clean head")
        Path("docs").mkdir()
        Path("docs/generated.txt").write_text("generated\n")
        self.head = self.commit(self.CLEAN, "current head")
        self.mutant = self.commit(self.MUTANT, "mutated comparison")
        red = self.run_named(self.ENTRY, 1)
        self.previous_log = self.run_named(self.ENTRY[:-1] + ["DecisionCase.test_previous"], 1)
        command("git", "checkout", "-q", self.base)
        self.old_green = self.run_named(self.ENTRY, 0)
        command("git", "checkout", "-q", self.head)
        green = self.run_named(self.ENTRY, 0)
        self.files = {}
        self.item = {
            "name": "boundary", "source": self.SOURCE, "function": "decide", "entry": self.ENTRY,
            "clean_head": self.head, "mutant_head": self.mutant,
            "patch": self.save("boundary.patch", git_patch(self.head, self.mutant).decode()),
            "red_log": self.save("red.log", wrapped(red, self.mutant, "boundary", self.ENTRY, 1)),
            "green_log": self.save("green.log", wrapped(green, self.head, "boundary", self.ENTRY, 0)),
            "first_red": {"line": 12, "message": "False != True"},
        }
        self.bundle = {
            "version": 1, "head": self.head, "base": self.base, "pr": 17, "card": "BOUNDARY",
            "ci_run": 23, "archive": {"files": self.files}, "local_mutations": [self.item],
            "worker_done": f"PR #17\nHead: {self.head}\nKeys: 0 -> 0\nBehavior: boundary\nDecision: none",
        }
        self.actions = {
            "runs/23": {"head_sha": self.head, "path": ".github/workflows/ci.yml", "event": "pull_request",
                        "status": "completed", "conclusion": "success", "run_attempt": 2, "pull_requests": []},
            "runs/23/attempts/2/jobs?per_page=100": {"jobs": [
                {"name": "fmt + check + clippy + test + gates", "conclusion": "success", "steps": []},
            ]},
        }
        self.enterContext(patch("mutation_receipts.api", side_effect=self.read_api))
        self.addCleanup(action_run.cache_clear)
        self.addCleanup(run_jobs.cache_clear)

    def read_api(self, endpoint):
        data = self.actions[endpoint]
        return data if isinstance(data, bytes) else json.dumps(data).encode()

    def commit(self, contents, message):
        Path(self.SOURCE).write_text(contents)
        command("git", "add", ".")
        command("git", "commit", "-qm", message)
        return command("git", "rev-parse", "HEAD").decode().strip()

    def run_named(self, entry, exit_code):
        result = subprocess.run(entry, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        self.assertEqual(result.returncode, exit_code, result.stdout)
        return result.stdout

    def save(self, name, data):
        self.files[name] = data
        return seal(name, data)

    def replay(self, evidence_root=None):
        body = "```receipt-audit\n" + json.dumps(self.bundle) + "\n```"
        return report(body, self.head, self.base, 17, evidence_root)

    def expect(self, fault=None, evidence_root=None):
        lines, failed = self.replay(evidence_root)
        if fault:
            self.assertTrue(failed, lines)
            self.assertIn(fault, lines[0])
            print("INJECTED RED", lines[0], flush=True)
        else:
            self.assertFalse(failed, lines)
            self.assertTrue(lines[0].startswith("pass: receipt-audit"), lines)
            print("RESTORED GREEN", lines[0], flush=True)

    def test_previous_head_green(self):
        with patch.dict(self.item, {"green_log": self.save(
                "old-green.log", wrapped(self.old_green, self.base, "boundary", self.ENTRY, 0))}):
            self.expect(f"exit 0, at {self.head}")
        self.expect()

    def test_wrong_first_assertion(self):
        with patch.dict(self.item["first_red"], {"line": 9}):
            self.expect("intended assertion site")
        self.expect()

    def test_missing_patch(self):
        with patch.dict(self.files):
            del self.files["boundary.patch"]
            self.expect("attach archived boundary.patch")
        self.expect()

    def test_wrong_summary_digest(self):
        with patch.dict(self.item["red_log"], {"sha256": "0" * 64}):
            self.expect("recapture SHA-256 for archived red.log")
        self.expect()

    def test_reused_scenario_log(self):
        with patch.dict(self.item, {"red_log": self.save(
                "previous-red.log", wrapped(self.previous_log, self.mutant, "boundary", self.ENTRY, 1))}):
            self.expect("first failure of DecisionCase.test_boundary")
        self.expect()

    def test_fixed_constant(self):
        mutant = self.commit("def decide(value):\n    return False\n", "inject a fixed decision")
        red = self.run_named(self.ENTRY, 1)
        with patch.dict(self.item, {"mutant_head": mutant,
                                    "patch": self.save("constant.patch", git_patch(self.head, mutant).decode()),
                                    "red_log": self.save("constant.log", wrapped(red, mutant, "boundary", self.ENTRY, 1))}):
            self.expect("fixed result in .github/scripts/decision.py:decide")
        self.expect()

    def test_local_directory_and_report_only(self):
        root = self.root / "evidence"
        (root / "BOUNDARY").mkdir(parents=True)
        for name, data in self.files.items():
            (root / "BOUNDARY" / name).write_text(data)
        del self.bundle["archive"]
        self.expect(evidence_root=root)
        (root / "BOUNDARY" / "boundary.patch").unlink()
        self.expect("restore archived", evidence_root=root)
        body = "```receipt-audit\n" + json.dumps(self.bundle) + "\n```"
        args = ["mutation_receipts.py", self.head, "--base", self.base, "--pr", "17",
                "--evidence-root", str(root), "--json-report", "result.json"]
        with patch("sys.argv", args), patch("sys.stdin", StringIO(body)):
            self.assertEqual(main(), 0)
        self.assertEqual(json.loads(Path("result.json").read_text())["status"], "fail")

    def test_exact_head_artifact_and_h2(self):
        run_id = 23
        h2_job = {"name": "ADR-0139 H2 compiler shadow", "conclusion": "success",
                  "started_at": "2026-12-06T01:00:00Z", "steps": [
            {"name": name, "conclusion": "success"} for name in
            ("Run H2 fixture controls, unit census and syn comparison", "Compare H2 with the pinned main artifact")
        ]}
        self.actions["runs/23/attempts/2/jobs?per_page=100"]["jobs"].append(h2_job)
        self.bundle["h2"] = {"artifact_id": 42}
        meta = {"name": f"direction-shadow-{self.head}", "expired": False, "size_in_bytes": 500,
                "created_at": "2026-12-06T02:00:00Z", "workflow_run": {"head_sha": self.head, "id": run_id}}
        self.actions["artifacts/42"] = meta
        stream = BytesIO()
        with ZipFile(stream, "w") as archive:
            archive.writestr("main-artifact.json", json.dumps({"pinned_sha": self.base, "actual_sha": self.base}))
            for phase in ("cold", "warm"):
                archive.writestr(f"{phase}-main-delta.json", json.dumps({
                    "base": self.base, "head": self.head, "aligned_positions": 1, "added_cross_file_allow": 0,
                    "deny_added": 0, "deny_removed": 0, "changed_verdict_positions": 0,
                    "unexpected_positions_in_unchanged_files": 0,
                }))
        self.actions["artifacts/42/zip"] = stream.getvalue()
        with patch.dict(meta["workflow_run"], {"head_sha": self.base}):
            self.expect("current attempt")
        with patch.dict(meta, {"created_at": "2026-12-06T00:00:00Z"}):
            self.expect("current attempt")
        self.expect()

    def test_direction_positions_and_named_run(self):
        key = ["x.rs", "item", "bin", "inbound", "repo.rs", "outbound", "layer", "repo::put"]
        native = lambda line: "\t".join(["candidate", key[0], str(line), *key[1:]])
        before = "\n".join([native(2), native(4), "direction-coverage\tbin\t0\t0\t0\t0\t0\t2\t0\t0\t0"])
        after = "call\tx.rs\t2\titem\tbin\tport::put\tport.rs\tdirect\ndirection-coverage\tbin\t0\t0\t0\t0\t0\t0\t0\t0\t1"
        named = "architecture_check::tests::direction_case"
        section = self.bundle["direction"] = {
            "before": self.save("base.log", wrapped(before, self.base, "direction-base", DIRECTION.split(), 0)),
            "after": self.save("head.log", wrapped(after, self.head, "direction-head", DIRECTION.split(), 0)),
            "temporary": [], "test_run": 30, "tests": [named],
            "keys": [{"key": key, "before_lines": [2, 4],
                      "after_calls": [["x.rs", "2", "item", "bin", "port::put", "port.rs"]]}],
        }
        self.bundle["worker_done"] = self.bundle["worker_done"].replace("0 -> 0", "2 -> 0").replace(
            "Behavior: boundary", "Behavior: boundary, direction")
        logs = [f"ref={self.head} {DIRECTION_TEST}", f"test {named} ... ok",
                f"TARGETED RESULT exit=0 ref={self.head}"]
        with patch("mutation_receipts.targeted_log", return_value=logs):
            with patch.dict(section["keys"][0], {"before_lines": [2, 3]}):
                self.expect("base positions")
            wrong = [["x.rs", "2", "item", "bin", "port::different", "port.rs"]]
            with patch.dict(section["keys"][0], {"after_calls": wrong}):
                self.expect("not a legal resolved direct call")
            self.expect()
        with patch("mutation_receipts.targeted_log", return_value=[logs[0], logs[-1]]):
            self.expect(f"did not pass {named}")

    def test_generated_patch_and_worker_fields(self):
        generated = {"path": "docs/generated.txt", "source": "cargo xtask generator"}
        self.bundle["generated"] = [generated]
        generated["patch"] = self.item["patch"]
        self.expect("attach the actual PR diff hunk")
        bad_worker = self.bundle["worker_done"] + "\nextra line"
        with patch.dict(self.bundle, {"worker_done": bad_worker, "generated": []}):
            self.expect("within five lines")
        generated["patch"] = self.save("generated.patch", git_patch(
            self.base, self.head, generated["path"]).decode())
        self.expect()

    def test_archived_targeted_first_red(self):
        entry = "cargo test -p fixture contract -- --nocapture --test-threads=1"
        red = [f"ref={self.mutant} {entry}", "thread 'contract' panicked at fixture.rs:3:1:",
               "assertion `left == right` failed", "  left: 2", " right: 3",
               "test contract ... FAILED", f"TARGETED RESULT exit=101 ref={self.mutant}"]
        green = [f"ref={self.head} {entry}", "test contract ... ok",
                 f"TARGETED RESULT exit=0 ref={self.head}"]
        item = {
            "name": "rust", "clean_head": self.head, "mutant_head": self.mutant,
            "mutant_tree": command("git", "rev-parse", f"{self.mutant}^{{tree}}").decode().strip(),
            "patch_sha256": self.item["patch"]["sha256"], "patch": self.item["patch"],
            "test_entry": entry, "red_run_id": 24, "restored_green_run_id": 25,
            "red_log": self.save("targeted-red.log", "\n".join(red) + "\n"),
            "green_log": self.save("targeted-green.log", "\n".join(green) + "\n"),
            "first_red": {"test": "contract", "location": "fixture.rs:3:1",
                          "message": red[2], "detail": red[3:5]},
        }
        self.bundle["targeted_mutations"] = [item]
        self.bundle["worker_done"] = self.bundle["worker_done"].replace("Behavior: boundary", "Behavior: boundary, rust")
        with patch("mutation_receipts.targeted_log", side_effect=[red, red, green]):
            with patch.dict(item["first_red"], {"detail": ["  left: 3", " right: 3"]}):
                self.expect("copy the first assertion's left/right diagnostic")
            self.expect()


if __name__ == "__main__":
    unittest.main()
