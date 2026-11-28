import copy
import unittest
from unittest.mock import patch

import shadow


class ShadowTest(unittest.TestCase):
    def setUp(self):
        self.corpus, self.tasks = shadow.load()

    def test_frozen_replay(self):
        report = shadow.evaluate(self.corpus, self.tasks)
        shadow.verify(report)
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
                    shadow.verify(report)

    def test_frozen_gate_rejects_resurrected_relation(self):
        self.corpus["projects"]["P10"]["serves"].pop()
        report = shadow.evaluate(self.corpus, self.tasks)
        self.assertIn("M12", report["cases"]["F"]["T16"]["false"])
        with self.assertRaisesRegex(ValueError, "F: frozen expectations mismatch"):
            shadow.verify(report)

    def test_frozen_gate_rejects_skipped_customer_ancestry(self):
        original = shadow.provenance

        def ignore_derived_ancestors(corpus, memory_id):
            return (set(), True, ["E08"]) if memory_id == "M08" else original(corpus, memory_id)

        with patch.object(shadow, "provenance", ignore_derived_ancestors):
            report = shadow.evaluate(self.corpus, self.tasks)
        self.assertIn("M08", report["cases"]["F"]["T14"]["violations"])
        with self.assertRaisesRegex(ValueError, "customer isolation violation"):
            shadow.verify(report)

    def test_frozen_gate_rejects_top_k_before_qualification(self):
        original = shadow.rank

        def unfiltered_top_k(corpus, query, candidates):
            top = original(corpus, query, corpus["memories"])[:shadow.MAX_ITEMS]
            return [item for item in top if item in candidates]

        with patch.object(shadow, "rank", unfiltered_top_k):
            report = shadow.evaluate(self.corpus, self.tasks)
        self.assertTrue(report["cases"]["F"]["T16"]["missed"])
        with self.assertRaisesRegex(ValueError, "F: frozen expectations mismatch"):
            shadow.verify(report)


if __name__ == "__main__":
    unittest.main()
