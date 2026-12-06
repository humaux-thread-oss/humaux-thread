from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("pr_write_set.py").resolve()
RUST = "crates/demo/src/lib.rs"
SHADOW = "xtask/tests/gate_h2/shadow.py"
OTHER = "unapproved/lib.rs"
GENERATED = "docs/architecture/dependency_map.md"
CATALOG = "docs/architecture/backup_catalog.toml"
MIGRATION = "migrations/0001_example.sql"
COUNT = "bins/gateway/tests/continuity_get.rs"
CARD = "## 写集\n- `crates/demo/src/approved.rs`\n"
HEADER = '//! `demo::lib` — Demo.\n//! Depends-on: crates=[]; services=[]; env=[]; modules=[]\n//! Called-by: [{}]\n'
VERDICT = 'return "DENY" if source == "inbound" and target == "outbound" else "ALLOW"'


class WriteSetTest(unittest.TestCase):
    def setUp(self):
        repo = tempfile.TemporaryDirectory()
        self.addCleanup(repo.cleanup)
        self.root = Path(repo.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        for path in (RUST, OTHER):
            self.write(path, HEADER.format("a") + "pub fn run() {}\n")
        self.write(SHADOW, self.shadow(10, "a"))
        self.write(GENERATED, "# Generated\nold\n")
        self.write(CATALOG, '["control.old"]\nclass = "EXCLUDED"\n')
        self.write(COUNT, '    assert!(dispatch.contains("SUPPORTED_OPERATION_KEYS: [&str; 29]"));\n')
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def write(self, path, contents):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(contents)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "--allow-empty", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def shadow(self, rows, digit):
        return f'BASELINE = {{\n    "rows": {rows},\n    "before": "{digit * 64}",\n    "after": "{digit * 64}",\n    "registrations": [],\n}}\n'

    def report(self, *, with_h2=True, evidence=None, card=CARD, workflow=False, head=None):
        head = head or self.commit()
        evidence = evidence or {}
        if with_h2:
            receipt = dict(base=self.base, head=head, added_cross_file_allow=0, deny_added=0,
                           deny_removed=0, changed_verdict_positions=0)
            evidence.setdefault("h2", {"cold": receipt, "warm": receipt})
        body = self.root / ".git/body.md"
        body.write_text(card + "\n## Evidence\n\n```write-set-evidence\n" + json.dumps(evidence) + "\n```\n")
        event = self.root / ".git/event.json"
        event.write_text(json.dumps({"pull_request": {"body": body.read_text() if workflow else "Other PR"}}))
        command = ["python3", "-I", str(SCRIPT), self.base, head]
        if not workflow:
            command.extend(("--card", str(body)))
        output = subprocess.check_output(
            command, cwd=self.root, text=True, env={**os.environ, "GITHUB_EVENT_PATH": str(event)},
        )
        return json.loads(output)

    def test_header_only(self):
        self.write(RUST, HEADER.format("a, b") + "pub fn run() {}\n")
        result = self.report()
        self.assertTrue(result["outside_write_set"])
        self.assertTrue(result["all_outside_exempt"])
        self.assertEqual(result["files"][0]["hunks"][0]["category"], "header-metadata")

    def test_workflow_event_body(self):
        self.write(RUST, HEADER.format("a, b") + "pub fn run() {}\n")
        self.assertTrue(self.report(workflow=True)["all_outside_exempt"])

    def test_header_and_logic(self):
        self.write(RUST, HEADER.format("a, b") + "pub fn run() -> u8 { 1 }\n")
        result = self.report()
        self.assertFalse(result["all_outside_exempt"])
        self.assertEqual(result["review"][0]["path"], RUST)
        self.assertIn("substantive", result["review"][0]["reason"])

    def test_h2_missing_receipt(self):
        self.write(SHADOW, self.shadow(11, "b"))
        result = self.report(with_h2=False)
        self.assertFalse(result["all_outside_exempt"])
        self.assertEqual(result["files"][0]["hunks"][0]["category"], "h2-values")
        self.assertIn("H2", result["review"][0]["reason"])

    def test_h2_comparison_attached(self):
        self.write(SHADOW, self.shadow(11, "b"))
        self.assertTrue(self.report()["all_outside_exempt"])

    def test_stale_h2_comparison(self):
        self.write(SHADOW, self.shadow(11, "b"))
        result = self.report(evidence={"h2": {"cold": {"head": self.base}, "warm": {"head": self.base}}})
        self.assertIn("stale", result["review"][0]["reason"])

    def current_shadow(self, *sites, verdict=VERDICT):
        rows = "".join(f"        {json.dumps(site)},\n" for site in sites)
        return f'BASELINE = {{\n    "registrations": [\n{rows}    ],\n}}\n\ndef verdict(source, target):\n    {verdict}\n'

    def registration_edit(self, *, replace=False, verdict=VERDICT, receipt=True):
        original = ["bins/demo/src/main.rs", "demo::main", "demo/bin []", "body.s0.c0.n1", "call"]
        added = [*original[:3], "body.s1.c0.n1", "call"]
        self.write(SHADOW, self.current_shadow(original))
        self.base = self.commit()
        sites = [added] if replace else [original, added]
        self.write(SHADOW, self.current_shadow(*sites, verdict=verdict))
        head = self.commit()
        audit = {"status": "pass", "added": [added], "removed": []}
        digest = sha256(f"{verdict}\n".encode()).hexdigest()
        phase = dict(base=self.base, head=head, added_cross_file_allow=0, deny_added=0,
                     deny_removed=0, changed_verdict_positions=0, unexpected_positions_in_unchanged_files=0,
                     aligned_positions=2, after=digest, registration_audit=audit,
                     migrations=[{"target_kind": "exact-registration", "new": {"site": added}}])
        evidence = {"h2": {"cold": phase, "warm": phase}} if receipt else None
        return self.report(with_h2=False, evidence=evidence, head=head)

    def test_h2_exact_registration_addition(self):
        result = self.registration_edit()
        self.assertEqual(result["h2_registration_audit"]["status"], "pass")
        self.assertTrue(result["all_outside_exempt"])

    def test_h2_same_count_registration_replacement(self):
        result = self.registration_edit(replace=True)
        self.assertEqual(result["h2_registration_audit"]["status"], "fail")
        self.assertIn("pinned main registration", result["h2_registration_audit"]["reason"])
        self.assertFalse(result["all_outside_exempt"])

    def test_h2_observer_verdict_with_refreshed_receipt(self):
        result = self.registration_edit(verdict=VERDICT.replace('source == "inbound"', 'source != "inbound"'))
        self.assertEqual(result["h2_registration_audit"]["status"], "fail")
        self.assertIn("outside the registration literal", result["h2_registration_audit"]["reason"])
        self.assertFalse(result["all_outside_exempt"])

    def test_h2_registration_without_native_migration_receipt(self):
        result = self.registration_edit(receipt=False)
        self.assertEqual(result["h2_registration_audit"]["status"], "fail")
        self.assertIn("H2 cold/warm", result["h2_registration_audit"]["reason"])

    def test_header_in_unapproved_directory(self):
        self.write(OTHER, HEADER.format("a, b") + "pub fn run() {}\n")
        result = self.report()
        self.assertFalse(result["all_outside_exempt"])
        self.assertEqual(result["review"][0]["path"], OTHER)
        self.assertIn("substantive", result["review"][0]["reason"])

    def test_unrecognized_card_is_unknown(self):
        self.write(RUST, HEADER.format("a, b") + "pub fn run() {}\n")
        result = self.report(card="Write set: free-form prose")
        self.assertIsNone(result["outside_write_set"])
        self.assertIsNone(result["all_outside_exempt"])

    def test_generated_requires_matching_patch(self):
        self.write(GENERATED, "# Generated\nnew\n")
        first = self.report()
        self.assertEqual(first["files"][0]["hunks"][0]["category"], "generated")
        self.assertIn("SHA-256", first["review"][0]["reason"])
        result = self.report(evidence={"generated_patch_sha256": first["generated_patch_sha256"]})
        self.assertTrue(result["all_outside_exempt"])

    def test_registration_matches_allowlisted_new_table(self):
        self.write(MIGRATION, "CREATE TABLE control.example (id bigint);\n")
        self.write(CATALOG, self.root.joinpath(CATALOG).read_text() +
                   '\n["control.example"]\nclass = "EXCLUDED"\n')
        card = CARD + f"- `{MIGRATION}`\n"
        result = self.report(card=card, evidence={"registrations": {
            CATALOG: {"table": "control.example", "reason": "Register the new table as excluded."},
        }})
        self.assertEqual(result["files"][0]["hunks"][0]["category"], "registration-row")
        self.assertTrue(result["all_outside_exempt"])

    def test_one_line_count_increment(self):
        self.write(COUNT, self.root.joinpath(COUNT).read_text().replace("29", "30"))
        result = self.report(evidence={"counts": {
            COUNT: {"line": 1, "reason": "The new operation adds one supported key."},
        }})
        self.assertEqual(result["files"][0]["hunks"][0]["category"], "count-row")
        self.assertTrue(result["all_outside_exempt"])


if __name__ == "__main__":
    unittest.main()
