import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import shadow


class ShadowTest(unittest.TestCase):
    def setUp(self):
        self.corpus, self.tasks = shadow.load()

    def test_frozen_replay(self):
        report = shadow.evaluate(self.corpus, self.tasks)
        shadow.verify(report, exact_f=True)
        cases = report["cases"]
        self.assertEqual(len(cases["F"]), 18)
        self.assertEqual(report["summary"]["F"]["expected_items"], 21)
        self.assertEqual([hit["id"] for hit in cases["baseline"]["T18"]["hits"] if hit["id"] == "M10"], ["M10"])
        hit = next(hit for hit in cases["F"]["T02"]["hits"] if hit["id"] == "M02")
        self.assertEqual(hit["source"], {"project": "P04", "membership_revision": 2, "serves_revision": 1})
        self.assertEqual(hit["reason"]["conditions"], {
            "draft": True, "channel": "阿里巴巴国际", "market": "global", "policy": "v3",
        })
        self.assertEqual(hit["reason"]["independent_evidence"], ["E02"])
        for task in self.tasks:
            key = task["id"]
            self.assertEqual(cases["H"][key]["hits"], cases["F"][key]["hits"] if task["explicit"] else [])

    def test_matched_preflight_controls(self):
        controls = shadow.comparisons(self.corpus, self.tasks)["paired"]
        same = controls["same_business_same_channel"]["cases"]
        cross = controls["cross_business_same_channel"]["cases"]
        for arm in shadow.ARMS:
            expected = ["M16", "M17"] if arm == "baseline" else ["M16"]
            self.assertEqual([hit["id"] for hit in same[arm]["T19"]["hits"]], expected)
            self.assertEqual([hit["id"] for hit in cross[arm]["T20"]["hits"]],
                             [] if arm == "baseline" else ["M16"])
        self.assertEqual(same["baseline"]["T19"]["false"], {"M17": "相似措辞但不同动作"})

    def test_source_and_classification_are_separate_controls(self):
        report = shadow.evaluate(self.corpus, self.tasks)
        controls = shadow.comparisons(self.corpus, self.tasks)
        metrics = ("useful_tasks", "false_tasks", "misses", "customer_violations")
        self.assertEqual(
            [tuple(report["summary"][arm][name] for name in metrics) for arm in shadow.ARMS],
            [(1, 11, 20, 0), (14, 0, 0, 0), (9, 0, 7, 0)],
        )
        moved = controls["m01_source_only"]
        self.assertEqual(moved["baseline"]["matched_positive_tasks"], ["T08", "T13", "T15", "T16", "T18"])
        self.assertEqual(moved["F"]["summary"]["useful_tasks"], 14)
        classified = controls["fact_kinds_corrected"]["cases"]["baseline"]
        self.assertIn("M05", report["cases"]["baseline"]["T01"]["false"])
        self.assertTrue(all(not ({"M04", "M05", "M06", "M07"} & row["false"].keys())
                            for row in classified.values()))

    def test_external_frozen_fixture_reports_misses_and_uses_its_own_oracle(self):
        task = self.tasks[1] | {"id": "HOLD01", "query": "没有任何相关词"}
        corpus = self.corpus | {"memories": {
            key: memory for key, memory in self.corpus["memories"].items()
            if key not in shadow.CUSTOMER_ORACLE
        }}
        with TemporaryDirectory() as location:
            directory = Path(location)
            for filename, payload in (
                ("corpus.json", corpus), ("tasks.json", [task]), ("customer-oracle.json", {}),
            ):
                (directory / filename).write_text(json.dumps(payload), encoding="utf-8")
            report = json.loads(subprocess.check_output([
                sys.executable, "-IB", str(shadow.HERE / "shadow.py"), "--dataset-dir", location,
            ]))
        self.assertEqual(report["cases"]["F"]["HOLD01"]["missed"], task["expected"])
        self.assertEqual(set(report["sha256"]), {"corpus.json", "tasks.json", "customer-oracle.json", "shadow.py"})

    def test_frozen_gate_rejects_missing_condition_or_lifecycle_check(self):
        for memory_id, key, field, task_id in (
            ("M02", "requires", "policy", "T07"), ("M09", None, "expires_on", "T07"),
        ):
            with self.subTest(memory_id=memory_id):
                mutated = copy.deepcopy(self.corpus)
                record = mutated["memories"][memory_id]
                del (record[key] if key else record)[field]
                report = shadow.evaluate(mutated, self.tasks)
                self.assertIn(memory_id, report["cases"]["F"][task_id]["false"])
                with self.assertRaisesRegex(ValueError, "F: frozen expectations mismatch"):
                    shadow.verify(report, exact_f=True)

    def test_frozen_gate_rejects_resurrected_relation(self):
        self.corpus["projects"]["P10"]["serves"].pop()
        report = shadow.evaluate(self.corpus, self.tasks)
        self.assertIn("M12", report["cases"]["F"]["T16"]["false"])
        with self.assertRaisesRegex(ValueError, "F: frozen expectations mismatch"):
            shadow.verify(report, exact_f=True)

    def test_frozen_gate_rejects_skipped_customer_ancestry(self):
        original = shadow.provenance

        def ignore_derived_ancestors(corpus, memory_id):
            return (set(), True, ["E08"]) if memory_id == "M08" else original(corpus, memory_id)

        with patch.object(shadow, "provenance", ignore_derived_ancestors):
            report = shadow.evaluate(self.corpus, self.tasks)
        self.assertIn("M08", report["cases"]["F"]["T14"]["violations"])
        with self.assertRaisesRegex(ValueError, "customer isolation violation"):
            shadow.verify(report, exact_f=True)

    def test_frozen_gate_rejects_top_k_before_qualification(self):
        original = shadow.rank

        def unfiltered_top_k(corpus, query, candidates):
            top = original(corpus, query, corpus["memories"])[:shadow.MAX_ITEMS]
            return [item for item in top if item in candidates]

        with patch.object(shadow, "rank", unfiltered_top_k):
            report = shadow.evaluate(self.corpus, self.tasks)
        self.assertTrue(report["cases"]["F"]["T16"]["missed"])
        with self.assertRaisesRegex(ValueError, "F: frozen expectations mismatch"):
            shadow.verify(report, exact_f=True)


class TextStateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frozen = (shadow.HERE / "r06_text.json").read_bytes()

    def setUp(self):
        self.dataset = json.loads(self.frozen)
        self.states = shadow.replay_text(self.dataset)

    def test_r06_frozen_input(self):
        self.assertEqual(hashlib.sha256(self.frozen).hexdigest(),
                         "c04e558efbedd0b20378b1b90dd1180d9dcd751aa99a664a8a771fd76e90a1a0")

    def test_r06_live_before_window(self):
        self.assertEqual(self.states["live"], {"target": "ACTIVE", "neighbor": "ACTIVE"})

    def test_r06_wrong_scope(self):
        self.assertEqual(self.states["wrong_scope"], {"target": "UNKNOWN", "neighbor": "ACTIVE"})

    def test_r06_erased(self):
        self.assertEqual(self.states["erased"], {"target": "UNKNOWN", "neighbor": "ACTIVE"})

    def test_r06_missing(self):
        self.assertEqual(self.states["missing"], {"target": "UNKNOWN", "neighbor": "ACTIVE"})

    def test_r06_wrong_revision(self):
        self.dataset["observations"]["recent"]["text"] += " altered"
        self.assertEqual(shadow.replay_text(self.dataset)["live"], {"target": "UNKNOWN", "neighbor": "ACTIVE"})

    def test_r06_at_window(self):
        self.assertEqual(self.states["at_window"], {"target": "STALLED", "neighbor": "ACTIVE"})

    def test_r06_past_window(self):
        self.assertEqual(self.states["past_window"], {"target": "STALLED", "neighbor": "ACTIVE"})

    def test_r06_out_of_order(self):
        expected = {"target": "ACTIVE", "neighbor": "ACTIVE"}
        self.assertEqual(self.states["out_of_order"], expected)
        self.assertEqual(self.states["in_order"], expected)

    def test_r06_report_only_emits_requested_states(self):
        report = json.loads(subprocess.check_output([sys.executable, "-IB", str(shadow.HERE / "shadow.py")]))
        self.assertEqual(report["r06_text"], self.states)
        self.assertEqual(set(report["r06_text"]), {
            "live", "wrong_scope", "erased", "missing", "at_window", "past_window", "out_of_order", "in_order",
        })
        for record in report["r06_text"].values():
            self.assertEqual(set(record), {"target", "neighbor"})
            self.assertLessEqual(set(record.values()), {"UNKNOWN", "ACTIVE", "STALLED"})


if __name__ == "__main__":
    unittest.main()
