from io import StringIO
import json
import unittest

import semantic


def distill(ident, content, kind="Fact", status="PARSED"):
    return {
        "phase": "distill", "case_id": ident, "attempted": True, "status": status,
        "output": {"memories": [{"content": content, "memory_type": kind}]},
    }


class SemanticTest(unittest.TestCase):
    synonyms = json.loads(semantic.SYNONYMS.read_bytes())

    def test_frozen_alias_matches_and_wrong_type_stays_visible(self):
        gold = {
            "V2-29": ("store", [{"claim": "未签名包装不得入库", "memory_type": "Decision"}]),
        }
        result = semantic.score(
            [distill("V2-29", "Unsigned packs cannot enter storage")], gold, {}, self.synonyms,
        )
        self.assertEqual(result["matched"], 1, "frozen synonym failed to match")
        self.assertEqual(result["atomic_f1"], 1.0)
        self.assertEqual((result["retype"], result["retype_comparable"]), (1, 1))

        wrong = semantic.score(
            [distill("V2-29", "Unsigned packs can enter storage")], gold, {}, self.synonyms,
        )
        self.assertEqual(wrong["matched"], 0)

    def test_nfkc_numeric_units_and_independent_clauses(self):
        gold = {"fixture": ("store", [
            {"claim": "Rotor limit is 5.5 kPa", "memory_type": "Fact"},
            {"claim": "Valve closed", "memory_type": "Fact"},
        ])}
        kept = semantic.score(
            [distill("fixture", "Ｒｏｔｏｒ limit is ５５００ Pa；Valve closed")], gold, {}, {},
        )
        self.assertEqual((kept["matched"], kept["prediction_clauses"]), (2, 2))
        self.assertNotEqual(semantic.normalize("1 MPa", {}), semantic.normalize("1 mPa", {}))
        for altered in (
            "Rotor limit is 5501 Pa; Valve closed",
            "Rotor limit is 5500 Pa?; Valve closed",
            "Rotor limit is 5500 Pa; unless Valve closed",
        ):
            with self.subTest(altered=altered):
                self.assertLess(semantic.score([distill("fixture", altered)], gold, {}, {})["matched"], 2)

    def test_squared_units_preserve_the_conversion_factor(self):
        gold = {"fixture": ("store", [
            {"claim": "Pressure variance is 1 kPa^2", "memory_type": "Fact"},
        ])}
        wrong = semantic.score(
            [distill("fixture", "Pressure variance is 1000 Pa^2")], gold, {}, {},
        )
        self.assertEqual(wrong["matched"], 0)
        right = semantic.score(
            [distill("fixture", "Pressure variance is 1000000 Pa²")], gold, {}, {},
        )
        self.assertEqual(right["matched"], 1)
        for left, right in (
            ("1 MPa²", "1 mPa²"),
            ("1 kPa", "1000 Pa²"),
            ("1 kPa/m²", "1000 Pa/m²"),
            ("1 kPa^2 / m²", "1000 Pa^2 / m²"),
        ):
            with self.subTest(left=left, right=right):
                self.assertNotEqual(semantic.normalize(left, {}), semantic.normalize(right, {}))

    def test_duplicates_and_parse_failures_keep_denominator(self):
        gold = {
            "first": ("store", [{"claim": "Valve closed", "memory_type": "Fact"}]),
            "second": ("store", [{"claim": "Pressure stable", "memory_type": "State"}]),
        }
        result = semantic.score([
            distill("first", "Valve closed; Valve closed"),
            distill("second", "", status="INVALID"),
        ], gold, {}, {})
        self.assertEqual((result["gold_atoms"], result["prediction_clauses"], result["matched"]), (2, 2, 1))
        self.assertEqual(result["atomic_f1"], 0.5)

    def test_rollup_link_binding_is_separate_from_support(self):
        row = {
            "phase": "consolidate", "case_id": "rollup", "attempted": True, "status": "PARSED",
            "output": {"content": "Rotor limit is 5500 Pa", "sources": [2]},
        }
        gold = {"rollup": ["Rotor limit is 5.5 kPa", "Valve closed"]}
        wrong = semantic.score([row], {}, gold, {})
        self.assertEqual((wrong["rollup_bound_refs"], wrong["rollup_supported_clauses"]), (1, 0))
        row["output"]["sources"] = [1]
        right = semantic.score([row], {}, gold, {})
        self.assertEqual((right["rollup_bound_refs"], right["rollup_supported_clauses"]), (1, 1))

    def test_aggregate_boundary_refuses_slot_text(self):
        valid = semantic.score([], {}, {}, {})
        for injected in (dict(valid, slots="synthetic slot text"), dict(valid, output="synthetic proposal")):
            with self.subTest(fields=set(injected)):
                out = StringIO()
                with self.assertRaisesRegex(ValueError, "^NON_AGGREGATE_OUTPUT$"):
                    semantic.emit_aggregate(injected, out)
                self.assertEqual(out.getvalue(), "")
        out = StringIO()
        semantic.emit_aggregate(valid, out)
        self.assertEqual(json.loads(out.getvalue()), valid)


if __name__ == "__main__":
    unittest.main()
