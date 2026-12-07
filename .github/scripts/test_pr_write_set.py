from hashlib import sha256
from difflib import unified_diff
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
OPERATIONS = "bins/gateway/src/mcp_application.rs"
MODULES = "docs/architecture/modules.toml"
RLS = "bins/maintenance/src/rls_check.rs"
CARD = "## 写集\n- `crates/demo/src/approved.rs`\n"
HEADER = '//! `demo::lib` — Demo.\n//! Depends-on: crates=[]; services=[]; env=[]; modules=[]\n//! Called-by: [{}]\n'
VERDICT = 'return "DENY" if source == "inbound" and target == "outbound" else "ALLOW"'


class WriteSetTest(unittest.TestCase):
    def setUp(self):
        repo = tempfile.TemporaryDirectory(dir=os.environ.get("WRITE_SET_FIXTURE_DIR"))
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
        self.write(OPERATIONS, self.operations(29))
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

    def operations(self, count):
        keys = "\n".join(f'    "fixture.{chr(97 + index // 26)}{chr(97 + index % 26)}",' for index in range(count))
        return f"pub const SUPPORTED_OPERATION_KEYS: [&str; {count}] = [\n{keys}\n];\n"

    def report(self, *, with_h2=True, evidence=None, card=CARD, workflow=False, head=None, approval=None,
               title="", pr_base=None):
        head = head or self.commit()
        pr_base = pr_base or self.base
        evidence = evidence or {}
        if with_h2:
            receipt = dict(base=self.base, head=head, added_cross_file_allow=0, deny_added=0,
                           deny_removed=0, changed_verdict_positions=0)
            evidence.setdefault("h2", {"cold": receipt, "warm": receipt})
        body = self.root / ".git/body.md"
        body.write_text(card + "\n## Evidence\n\n```write-set-evidence\n" + json.dumps(evidence) + "\n```\n")
        event = self.root / ".git/event.json"
        event.write_text(json.dumps({"pull_request": {"title": title, "body": body.read_text() if workflow else "Other PR"}}))
        command = ["python3", "-I", str(SCRIPT), pr_base, head]
        if "h2" in evidence:
            native = self.root / ".git/native"
            native.mkdir(exist_ok=True)
            for phase, receipt in evidence["h2"].items():
                (native / f"{phase}-main-delta.json").write_text(json.dumps(receipt))
            command.extend(("--native-dir", str(native)))
        authority = self.root / ".git/authority.json"
        if approval:
            authority.write_text(json.dumps(approval))
            command.extend(("--authority", str(authority)))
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
        self.assertEqual(result["status"], "not_applicable")
        self.assertIn("HOLD", result["violations"][0])

    def test_generated_requires_matching_patch(self):
        self.write(GENERATED, "# Generated\nnew\n")
        first = self.report()
        self.assertEqual(first["files"][0]["hunks"][0]["category"], "generated")
        self.assertIn("SHA-256", first["review"][0]["reason"])
        generated = {"generated_patch_sha256": first["generated_patch_sha256"]}
        head = self.git("rev-parse", "HEAD")
        self.assertEqual(self.report(evidence=generated, head=head)["status"], "fail")
        result = self.report(evidence=generated, head=head, card=CARD + self.policy(), approval={
            "id": "M01-TEST", "base": self.base, "head": head, "approval": "native fixture receipt", **generated,
        })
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
        self.write(OPERATIONS, self.operations(30))
        result = self.report(card=CARD + f"- `{OPERATIONS}`\n", evidence={"counts": {
            COUNT: {"line": 1, "reason": "The new operation adds one supported key."},
        }})
        count_file = next(item for item in result["files"] if item["path"] == COUNT)
        self.assertEqual(count_file["hunks"][0]["category"], "count-row")
        self.assertTrue(result["all_outside_exempt"])

    def test_exact_card_faults_and_recovery(self):
        allowed = "crates/demo/src/approved.rs"
        self.write(allowed, "pub fn approved() {}\n")
        self.write(RUST, HEADER.format("a, b") + "pub fn run() {}\n")
        clean = self.commit()
        for fault in ("unlisted", "eleventh", "header", "registration", "count", "missing-h2-sha"):
            if os.environ.get("WRITE_SET_FAULT") not in (None, fault):
                continue
            with self.subTest(fault=fault):
                self.git("reset", "--hard", clean)
                card, evidence = CARD, {}
                if fault == "unlisted":
                    self.write(OTHER, "pub fn unlisted() {}\n")
                elif fault == "eleventh":
                    for index in range(10):
                        path = f"docs/approved{index}.md"
                        card += f"- `{path}`\n"
                        self.write(path, "allowed by path, still counts\n")
                elif fault == "header":
                    self.write(RUST, HEADER.format("a, b") + "pub fn run() -> u8 { 1 }\n")
                elif fault == "registration":
                    self.write(MIGRATION, "CREATE TABLE control.example (id bigint);\n")
                    self.write(CATALOG, '["control.old"]\nclass = "FULL"\n\n'
                               '["control.example"]\nclass = "EXCLUDED"\n')
                    card += f"- `{MIGRATION}`\n"
                    evidence["registrations"] = {CATALOG: {"table": "control.example", "reason": "new table"}}
                elif fault == "count":
                    self.write(COUNT, self.root.joinpath(COUNT).read_text().replace("29", "30"))
                    evidence["counts"] = {COUNT: {"line": 1, "reason": "claimed operation"}}
                valid_head = self.commit()
                receipt = dict(base=self.base, head=valid_head, added_cross_file_allow=0, deny_added=0,
                               deny_removed=0, changed_verdict_positions=0)
                if fault == "missing-h2-sha":
                    del receipt["head"]
                evidence["h2"] = {"cold": receipt, "warm": receipt}
                if directory := os.environ.get("WRITE_SET_EVIDENCE_DIR"):
                    output = Path(directory) / f"{fault}.patch"
                    if fault == "missing-h2-sha":
                        before = json.dumps({**receipt, "head": valid_head}, indent=2).splitlines(keepends=True)
                        after = json.dumps(receipt, indent=2).splitlines(keepends=True)
                        output.write_text("".join(unified_diff(before, after, "h2-cleared.json", "h2-missing-head.json")))
                    else:
                        output.write_text(self.git("diff", "--binary", clean, valid_head) + "\n")
                result = self.report(card=card, evidence=evidence, head=valid_head)
                print(f"{fault}: {result['status']} {result['violations']}", flush=True)
                self.assertEqual(result["status"], "fail")
                reason = {"unlisted": "substantive", "eleventh": "exceeds 10", "header": "substantive",
                          "registration": "substantive", "count": "canonical operation/tool set",
                          "missing-h2-sha": "H2 cold/warm"}[fault]
                self.assertIn(reason, "\n".join(result["violations"]))
                self.git("reset", "--hard", clean)
                restored = self.report(head=clean)
                print(f"{fault} withdrawn: {restored['status']}", flush=True)
                self.assertEqual(restored["status"], "pass")

    def policy(self, groups=None):
        return "\n## Card policy\n\n```write-set-policy\n" + json.dumps({
            "id": "M01-TEST", "groups": groups or {},
        }) + "\n```\n"

    def test_group_ceiling_and_exact_approved_wiring(self):
        paths = [f"bins/demo/src/wiring{i}.rs" for i in range(3)]
        for path in paths:
            self.write(path, "pub fn wire() {}\n")
        head = self.commit()
        card = CARD + "".join(f"- `{path}`\n" for path in paths[:2])
        groups = dict.fromkeys(paths[:2], "entry")
        evidence = {"approved_paths": {paths[2]: {"reason": "wire the approved factory"}}}
        patch = subprocess.check_output(["git", "-c", "core.abbrev=7", "diff", "--binary", "--no-renames",
                                         "--diff-algorithm=myers", "--no-indent-heuristic", "-U0", self.base,
                                         head, "--", paths[2]], cwd=self.root)
        approval = {"id": "M01-TEST", "base": self.base, "head": head, "approval": "fixture coordinator",
                    "paths": {paths[2]: {"kind": "entry", "group": "entry", "patch_sha256": sha256(patch).hexdigest()}}}
        result = self.report(card=card + self.policy(groups), head=head, evidence=evidence, approval=approval)
        self.assertIn("entry: 3", result["violations"][0])
        groups[paths[1]] = "outbound"
        result = self.report(card=card + self.policy(groups), head=head, evidence=evidence, approval=approval)
        self.assertEqual(result["status"], "pass")
        approval["head"] = self.base
        result = self.report(card=card + self.policy(groups), head=head, evidence=evidence, approval=approval)
        self.assertEqual(result["status"], "fail")

    def test_owner_acl_and_environment_registration(self):
        owner_file = "crates/demo/tests/support/env.rs"
        owner_source = '[[shared_file]]\npath = "crates/demo/tests/support/neighbor.rs"\ncontexts = ["demo"]\n'
        self.write(MODULES, owner_source)
        self.write(RLS, "const MATRIX: &[Cell] = &[\n];\n")
        env = "deploy/env/values/demo.env"
        self.write(env, "HUMAUX_DEMO_OLD=\n")
        self.base = self.commit()
        self.write(owner_file, 'pub const KEY: &str = "HUMAUX_DEMO_NEW";\n')
        self.write(MODULES, owner_source + f'\n[[shared_file]]\npath = "{owner_file}"\ncontexts = ["demo"]\n')
        self.write(env, "HUMAUX_DEMO_OLD=\nHUMAUX_DEMO_NEW=\n")
        self.write(MIGRATION, "CREATE TABLE control.example (id bigint);\nGRANT SELECT ON control.example TO role_demo;\n")
        cell = '    cell!("control.example", "role_demo", ["SELECT"]),\n'
        self.write(RLS, f"const MATRIX: &[Cell] = &[\n{cell}];\n")
        card = CARD + f"- `{owner_file}`\n- `{MIGRATION}`\n"
        evidence = {"registrations": {MODULES: {"reason": "add fixture owner"},
                                     RLS: {"table": "control.example", "reason": "match fixture ACL"}},
                    "env": {env: {"key": "HUMAUX_DEMO_NEW", "source": owner_file, "reason": "optional key"}}}
        result = self.report(card=card, evidence=evidence)
        self.assertEqual(result["status"], "pass", result["violations"])
        self.assertEqual(set(result["charged_files"]), {owner_file, MIGRATION})
        self.write(RLS, f"const MATRIX: &[Cell] = &[\n{cell.replace('SELECT', 'INSERT')}];\n")
        result = self.report(card=card, evidence=evidence)
        self.assertEqual(result["status"], "fail")
        self.assertIn("exact ACL", "\n".join(result["violations"]))

    def test_cmt_exact_allowlist_and_skips(self):
        self.write(RUST, HEADER.format("a") + "// new prose\npub fn run() {}\n")
        card = f"```cmt-files\n{RUST}\n{OTHER}\n```\n" + CARD
        title = "no-card: docs(src): trim comments in demo batch B01"
        result = self.report(card=card, workflow=True, title=title)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["allowed_unchanged"], [OTHER])
        self.write("extra.rs", "// unlisted\n")
        self.assertEqual(self.report(card=card, workflow=True, title=title)["status"], "fail")

    def test_cargo_metadata_preserves_dependency(self):
        path = "crates/demo/Cargo.toml"
        old = '[dependencies]\n# why: schema; used-by: [demo::one]\nserde = "1"\n'
        self.write(path, old)
        self.base = self.commit()
        new = old.replace("[demo::one]", "[demo::one, demo::two]")
        self.write(path, new)
        self.assertEqual(self.report()["status"], "pass")
        self.write(path, new.replace('serde = "1"', 'serde = "2"'))
        self.assertEqual(self.report()["status"], "fail")

    def test_main_merge_retains_scope(self):
        approved = "crates/demo/src/approved.rs"
        self.git("checkout", "-qb", "main-fixture")
        self.write("docs/main.md", "new on main\n")
        main = self.commit()
        self.git("checkout", "-qb", "feature-fixture", self.base)
        self.write(approved, "pub fn approved() {}\n")
        self.commit()
        self.git("merge", "--no-commit", "--no-ff", main)
        allowed = self.commit()
        self.assertEqual(self.report(head=allowed, pr_base=main)["status"], "pass")
        self.git("reset", "--hard", f"{allowed}^1")
        self.git("merge", "--no-commit", "--no-ff", main)
        self.write("docs/extra.md", "new only while merging\n")
        result = self.report(card=CARD + "- `docs/extra.md`\n", head=self.commit(), pr_base=main)
        self.assertEqual(result["status"], "fail")
        self.assertIn("changed the net path set", "\n".join(result["violations"]))


if __name__ == "__main__":
    unittest.main()
