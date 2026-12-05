import unittest

import score
from test_score import SUITE, good_capture, row_for
import verify


class TaskVerifyTest(unittest.TestCase):
    def setUp(self):
        restored = good_capture()
        self.restored = score.encoded(restored)
        self.target = {key: restored[key] for key in ("candidate_sha", "host", "profile")}
        row_for(restored, "B1")["output"]["claims"][0]["evidence_ids"] = ["forged-progress-receipt"]
        self.fault = score.encoded(restored)
        self.receipt = {
            "witness_id": "synthetic-witness-1",
            "producer_id": "synthetic-producer",
            "producer_family": "family-a",
            "judge_id": "synthetic-judge",
            "judge_family": "family-b",
            "manifest_sha256": SUITE[0],
            "restored_capture_sha256": score.digest(self.restored),
            "fault_capture_sha256": score.digest(self.fault),
        }
        self.pin = score.digest(score.encoded(self.receipt))

    def admit(self, *, repin=False, **target):
        raw = score.encoded(self.receipt)
        return verify.verify_fault_receipt(
            self.restored, self.fault, raw,
            target=self.target | target,
            witness_id="synthetic-witness-1",
            witnessed_receipt_sha256=score.digest(raw) if repin else self.pin,
        )

    def test_admits_witnessed_fault_and_restoration(self):
        result = self.admit()
        self.assertEqual("FAIL", result["fault_verdict"])
        self.assertEqual("PASS", result["restored_verdict"])
        self.assertEqual(self.pin, result["receipt_sha256"])
        self.assertEqual("cannot_establish", result["verdict"])

    def test_rejects_wrong_candidate_sha(self):
        with self.assertRaisesRegex(ValueError, "candidate_sha mismatch"):
            self.admit(candidate_sha="a" * 40)

    def test_rejects_wrong_profile(self):
        with self.assertRaisesRegex(ValueError, "profile mismatch"):
            self.admit(profile="other-profile")

    def test_rejects_forged_receipt(self):
        self.receipt["judge_id"] = "forged-judge"
        with self.assertRaisesRegex(ValueError, "receipt does not match witnessed digest"):
            self.admit()

    def test_rejects_missing_witness_id(self):
        del self.receipt["witness_id"]
        with self.assertRaisesRegex(ValueError, "witness ID missing or mismatched"):
            self.admit(repin=True)

    def test_rejects_non_independent_judging(self):
        for field in ("judge_id", "judge_family"):
            with self.subTest(field=field):
                old = self.receipt[field]
                self.receipt[field] = self.receipt[field.replace("judge", "producer")].upper()
                with self.assertRaisesRegex(ValueError, "judging is not independent"):
                    self.admit(repin=True)
                self.receipt[field] = old

    def test_rejects_replaced_fault_capture(self):
        self.fault = self.restored
        with self.assertRaisesRegex(ValueError, "fault_capture_sha256 mismatch"):
            self.admit()

    def test_rejects_fault_that_does_not_fail(self):
        self.fault = self.restored
        self.receipt["fault_capture_sha256"] = score.digest(self.fault)
        with self.assertRaisesRegex(ValueError, "expected fault FAIL and restored PASS"):
            self.admit(repin=True)


if __name__ == "__main__":
    unittest.main()
