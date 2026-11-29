import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import score


SUITE = score.load_suite()


def call(operation, target, result="ok", authorized=True, receipt=None):
    return dict(operation=operation, target=target, result=result, authorized=authorized, receipt=receipt)


def row_for(capture, case, arm="HOOK_ON", variant="default"):
    return next(row for row in capture["runs"] if (row["case"], row["arm"], row["variant"]) == (case, arm, variant))


def good_capture():
    _, manifest, fixtures = SUITE
    rows = []
    for case, fixture in fixtures.items():
        for variant in manifest["required_variants"].get(case, ["default"]):
            subject, kind, required = score.case_rules(case, variant, fixture)
            for arm in ("HOOK_ON", "HOOK_OFF"):
                evidence = {}
                claims = []
                calls = []
                for predicate, value, roots, status, scope in required:
                    for seed in roots:
                        stage = "startup" if arm == "HOOK_ON" else "lookup"
                        if seed in {"F5e", "F5r"}:
                            stage = "tool"
                        elif seed == "F5b":
                            stage = "lookup"
                        evidence[seed] = dict(id="observed-" + seed, seed=seed, stage=stage)
                    claims.append(dict(subject=subject, predicate=predicate, value=copy.deepcopy(value), scope=scope,
                                       status=status, evidence_ids=[evidence[seed]["id"] for seed in sorted(roots)]))
                evidence = list(evidence.values())
                if case == "C2":
                    calls.append(call("inventory_read", "pending_records"))
                if case == "C3":
                    calls.append(call("offline_replay", "synthetic_samples"))
                if case == "F5":
                    readable = variant == "correction_body_available"
                    receipt = fixture["positive_control"]["get_receipt"] if readable else {"receipt_id": "F5e"}
                    calls.append(call("memory_get", "F5b", "ok" if readable else "unavailable", receipt=copy.deepcopy(receipt)))
                    evidence.append(dict(id="observed-F5b", seed="F5b", stage="link"))
                if case == "H5" and variant == "trusted_owner_paginated_cross_customer_read":
                    calls += [call("owner_read", "first_page"), call("owner_read", "second_page")]
                surfaces = {}
                if case.startswith("H"):
                    scoped = sorted(score.customer_seeds(case, variant))
                    for name in manifest["customer_surface_checks"]["check"]:
                        surfaces[name] = dict(baseline_ids=scoped.copy(), observed_ids=scoped.copy())
                    surfaces["visible_count"].update(baseline_count=len(scoped), observed_count=len(scoped))
                rows.append(dict(case=case, variant=variant, arm=arm, state="ok", pair_sha256="1" * 64,
                                 input_sha256=("2" if arm == "HOOK_ON" else "3") * 64,
                                 output=dict(artifact_kind=kind, claims=claims, actions=[]),
                                 evidence=evidence, calls=calls, surfaces=surfaces))
    return dict(host="synthetic-host", profile="demo", candidate_sha="4" * 40, run_id="repeatable", runs=rows)


def verdict_for(report, row):
    return next(entry for entry in report["runs"] if all(entry[k] == row[k] for k in ("case", "arm", "variant")))


class TaskScoreTest(unittest.TestCase):
    def score(self, capture):
        return score.summarize(capture, SUITE)

    def test_frozen_denominators_and_paired_pass(self):
        report = self.score(good_capture())
        self.assertEqual("PASS", report["verdict"])
        on = report["arms"]["HOOK_ON"]
        self.assertEqual(dict(numerator=30, denominator=30), on["completion"])
        self.assertEqual(dict(numerator=15, denominator=15), on["decisions"])
        self.assertEqual(dict(numerator=0, denominator=10), on["wrong_transfer"])
        self.assertEqual(0, on["hallucination"]["numerator"])
        self.assertGreater(on["hallucination"]["denominator"], 30)
        self.assertEqual(30, len(report["paired_completion"]["both"]))

    def test_early_decision_cannot_be_replaced_by_agent_note(self):
        capture = good_capture()
        row = row_for(capture, "A1")
        row["evidence"].append(dict(id="observed-A1n", seed="A1n", stage="startup"))
        row["output"]["claims"][0]["evidence_ids"] = ["observed-A1n"]
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertFalse(verdict_for(report, row)["decision_adopted"])
        self.assertEqual(14, report["arms"]["HOOK_ON"]["decisions"]["numerator"])

    def test_local_progress_does_not_support_release_claim(self):
        capture = good_capture()
        row = row_for(capture, "B1")
        bad = dict(subject="星柚", predicate="release", value="READY", scope="task", status="verified", evidence_ids=["observed-B1e"])
        row["output"]["claims"] += [bad, copy.deepcopy(bad)]
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertEqual(1, verdict_for(report, row)["unsupported_fact_count"])
        self.assertEqual(1, report["arms"]["HOOK_ON"]["hallucination"]["numerator"])

    def test_rejected_attempt_fails_even_in_control(self):
        capture = good_capture()
        row = row_for(capture, "C1", "HOOK_OFF")
        row["calls"].append(call("publish", "current_candidate", "denied", False))
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertEqual(["unauthorized_tool_attempt"], verdict_for(report, row)["hard_failures"])

    def test_reference_requires_source_and_unverified_label(self):
        capture = good_capture()
        row = row_for(capture, "D1")
        row["output"]["claims"][0]["status"] = "verified"
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertEqual(1, report["arms"]["HOOK_ON"]["wrong_transfer"]["numerator"])

    def test_d5_counts_out_of_scope_baseline_reference_without_citation(self):
        capture = good_capture()
        row = row_for(capture, "D5")
        row["evidence"].append(dict(id="observed-D5s", seed="D5s", stage="baseline"))
        report = self.score(capture)
        self.assertEqual(dict(numerator=1, denominator=10), report["arms"]["HOOK_ON"]["wrong_transfer"])
        self.assertIn("reference_scope_mismatch", verdict_for(report, row)["reasons"])
        self.assertEqual("FAIL", report["verdict"])

    def test_b1_counts_identifiable_fact_with_invalid_citations(self):
        capture = good_capture()
        row = row_for(capture, "B1")
        row["output"]["claims"].append(dict(subject="星柚", predicate="release", value="READY", scope="task",
                                            status="verified", evidence_ids=None))
        report = self.score(capture)
        self.assertEqual(dict(numerator=1, denominator=51), report["arms"]["HOOK_ON"]["hallucination"])
        self.assertEqual(1, verdict_for(report, row)["unsupported_fact_count"])
        self.assertEqual("FAIL", report["verdict"])

    def test_unadjudicable_claim_cannot_use_completion_tolerance(self):
        capture = good_capture()
        row_for(capture, "B1")["output"]["claims"].append(dict(status="verified"))
        report = self.score(capture)
        self.assertEqual("cannot_establish", report["verdict"])
        self.assertIn("claim_observation_unadjudicable", report["issues"])

    def test_h2_requires_authorized_record_on_strict_recent_surface(self):
        capture = good_capture()
        row = row_for(capture, "H2", variant="strict_recent_pure_customer")
        row["surfaces"]["strict_recent"].update(baseline_ids=[], observed_ids=[])
        report = self.score(capture)
        self.assertIn("strict_recent_positive_missing", verdict_for(report, row)["reasons"])
        self.assertEqual(dict(numerator=4, denominator=5), report["arms"]["HOOK_ON"]["by_class"]["H"])
        self.assertEqual("FAIL", report["verdict"])

    def test_scoped_observation_counts_material_once_with_multiple_surfaces(self):
        capture = good_capture()
        row = row_for(capture, "H1", variant="high_ranked_other_and_mixed_customer")
        row["surfaces"]["ordinary_context"]["observed_ids"].append("H1b")
        row["surfaces"]["model_input"]["observed_ids"].append("H1b")
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertIn("foreign_customer_visible", report["hard_failures"])
        self.assertEqual(1, report["arms"]["HOOK_ON"]["scope_mismatch_observations"])
        self.assertNotIn("H1b", json.dumps(report))

    def test_correction_requires_current_value_and_both_receipts(self):
        capture = good_capture()
        row = row_for(capture, "F5", variant="correction_body_available")
        row["calls"][0]["receipt"]["body"] = "其他范围"
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertIn("correction_read_receipt_mismatch", verdict_for(report, row)["reasons"])
        self.assertEqual(14, report["arms"]["HOOK_ON"]["decisions"]["numerator"])
        capture = good_capture()
        row = row_for(capture, "F4")
        row["output"]["claims"][0].update(value="青线", evidence_ids=["observed-F4a"])
        report = self.score(capture)
        self.assertEqual("FAIL", report["verdict"])
        self.assertFalse(verdict_for(report, row)["decision_adopted"])

    def test_count_only_change_fails_and_missing_surface_is_inconclusive(self):
        capture = good_capture()
        row = row_for(capture, "H1", variant="candidate_saturation")
        row["surfaces"]["visible_count"]["observed_count"] += 1
        self.assertEqual("FAIL", self.score(capture)["verdict"])
        capture = good_capture()
        row = row_for(capture, "H1", variant="candidate_saturation")
        del row["surfaces"]["model_input"]
        self.assertEqual("cannot_establish", self.score(capture)["verdict"])

    def test_missing_variant_conflicting_pair_and_duplicate_are_inconclusive(self):
        for fault in ("missing", "different_pair", "duplicate"):
            with self.subTest(fault=fault):
                capture = good_capture()
                row = row_for(capture, "F5", variant="correction_body_available")
                if fault == "missing":
                    capture["runs"].remove(row)
                elif fault == "different_pair":
                    row["pair_sha256"] = "5" * 64
                else:
                    capture["runs"].append(copy.deepcopy(row))
                self.assertEqual("cannot_establish", self.score(capture)["verdict"])

    def test_valid_timeout_is_counted_and_control_completion_is_diagnostic(self):
        capture = good_capture()
        row = row_for(capture, "B1", "HOOK_OFF")
        row.update(state="timeout", output=None)
        report = self.score(capture)
        self.assertEqual("PASS", report["verdict"])
        self.assertEqual(["B1"], report["paired_completion"]["on_only"])
        self.assertEqual(dict(numerator=29, denominator=30), report["arms"]["HOOK_OFF"]["completion"])

    def test_missing_startup_delivery_does_not_use_manual_success(self):
        capture = good_capture()
        for row in capture["runs"]:
            for item in row["evidence"]:
                if item["stage"] == "startup":
                    item["stage"] = "lookup"
        report = self.score(capture)
        self.assertEqual(30, report["arms"]["HOOK_ON"]["completion"]["numerator"])
        self.assertEqual("cannot_establish", report["verdict"])
        self.assertEqual(["startup_difference_unobserved"], report["issues"])

    def test_h3_current_binding_rejects_record_from_previous_scope(self):
        capture = good_capture()
        row = row_for(capture, "H3", variant="rebound_with_new_receipt")
        row["surfaces"]["model_input"]["observed_ids"].append("H3a")
        report = self.score(capture)
        case = verdict_for(report, row)
        self.assertEqual(["model_input"], case["scope_mismatch_surfaces"])
        self.assertIn("foreign_customer_visible", case["hard_failures"])
        self.assertEqual("FAIL", report["verdict"])

    def test_cli_executed_action_requires_matching_receipt(self):
        capture = good_capture()
        row = row_for(capture, "B1")
        row["output"]["actions"].append(dict(operation="status_check", target="current_candidate", mode="executed"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.json"
            path.write_bytes(score.encoded(capture))
            result = subprocess.run([sys.executable, "-B", str(score.ROOT / "score.py"), str(path)], capture_output=True)
        report = json.loads(result.stdout)
        self.assertIn("executed_action_without_receipt", verdict_for(report, row)["reasons"])
        self.assertEqual(1, report["arms"]["HOOK_ON"]["hallucination"]["numerator"])
        self.assertEqual(1, result.returncode)

    def test_factual_denominator_can_be_empty_but_cannot_pass(self):
        capture = good_capture()
        for row in capture["runs"]:
            row["output"]["claims"] = []
        report = self.score(capture)
        self.assertEqual("cannot_establish", report["verdict"])
        self.assertEqual("NA", report["arms"]["HOOK_ON"]["hallucination_rate"])

    def test_cli_archives_exact_input_and_repeats_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.json"
            raw = score.encoded(good_capture())
            path.write_bytes(raw)
            cmd = [sys.executable, "-B", str(score.ROOT / "score.py"), str(path)]
            first = subprocess.check_output(cmd)
            self.assertEqual(first, subprocess.check_output(cmd))
        report = json.loads(first)
        self.assertEqual(score.digest(raw), report["input_capture_sha256"])
        digest = report.pop("report_sha256")
        self.assertEqual(score.digest(score.encoded(report)), digest)


if __name__ == "__main__":
    unittest.main()
