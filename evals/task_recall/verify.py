"""Verify witnessed fault and restoration captures against the frozen task scorer."""

import json

import score


def verify_fault_receipt(restored_raw, fault_raw, receipt_raw, *,
                         target, witness_id, witnessed_receipt_sha256):
    """Verify a synthetic control using target and witness pins from the caller's trusted evidence store."""
    receipt_sha = score.digest(receipt_raw)
    if receipt_sha != witnessed_receipt_sha256:
        raise ValueError("receipt does not match witnessed digest")

    receipt = json.loads(receipt_raw)
    if (not isinstance(receipt, dict)
            or not isinstance(witness_id, str) or not score.LABEL.fullmatch(witness_id)
            or receipt.get("witness_id") != witness_id):
        raise ValueError("witness ID missing or mismatched")

    identities = {"producer_id", "producer_family", "judge_id", "judge_family"}
    digests = {
        "restored_capture_sha256": score.digest(restored_raw),
        "fault_capture_sha256": score.digest(fault_raw),
    }
    if not score.shape(receipt, identities | digests.keys() | {"witness_id", "manifest_sha256"}):
        raise ValueError("invalid fault receipt envelope")
    if any(not isinstance(receipt[key], str) or not score.LABEL.fullmatch(receipt[key]) for key in identities):
        raise ValueError("invalid producer or judge identity")
    if (receipt["judge_id"].casefold() == receipt["producer_id"].casefold()
            or receipt["judge_family"].casefold() == receipt["producer_family"].casefold()):
        raise ValueError("judging is not independent")

    suite = score.load_suite()
    digests["manifest_sha256"] = suite[0]
    for key, expected in digests.items():
        if receipt[key] != expected:
            raise ValueError(f"{key} mismatch")

    restored, fault = (score.summarize(json.loads(raw), suite) for raw in (restored_raw, fault_raw))
    for key in ("candidate_sha", "host", "profile"):
        if any(report["capture"][key] != target.get(key) for report in (restored, fault)):
            raise ValueError(f"{key} mismatch")
    if (fault["verdict"], restored["verdict"]) != ("FAIL", "PASS"):
        raise ValueError("expected fault FAIL and restored PASS")

    return {
        "scope": "synthetic_fault_receipt",
        "verdict": "cannot_establish",
        "receipt_sha256": receipt_sha,
        "fault_verdict": fault["verdict"],
        "restored_verdict": restored["verdict"],
    }
