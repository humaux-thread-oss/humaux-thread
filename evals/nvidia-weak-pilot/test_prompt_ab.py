from collections import Counter
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

import pilot
from test_pilot import Reply


class PromptABTest(unittest.TestCase):
    data = pilot.PROMPT_AB_MANIFEST.read_bytes()
    manifest = json.loads(data)

    def contract(self, operation, _phase, case, _content=None):
        if operation == "request":
            self.assertNotIn("prompt_arm", case)
            self.assertNotIn("gold", case)
            return {
                "messages": [
                    {"role": "system", "content": "start " + self.manifest["abstain_rule"] + " end"},
                    {"role": "user", "content": case["text"]},
                ],
                "tools": [{"type": "function", "function": {"name": "emit_distillation"}}],
                "max_tokens": 100,
            }
        return {"status": "PARSED", "types": []}

    def run_offline(self, *, mode="strong_super", sha=pilot.PROMPT_AB_SHA256, data=None,
                    reply=None, contract=None):
        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ):
            http = connection.return_value
            http.getresponse.return_value = reply or Reply()
            report = pilot.run(
                mode, sha, self.data if data is None else data,
                lambda request, slot: pilot.send("offline-fixture", request, Counter(), slot),
                contract or self.contract,
            )
        return [json.loads(call.args[2]) for call in http.request.call_args_list], report

    def test_unlisted_prompt_ab_sha_stops_before_transport(self):
        data = self.data + b"\n"
        request, report = self.run_offline(sha=sha256(data).hexdigest(), data=data)
        self.assertEqual(len(request), 0, "unlisted prompt A/B SHA sent HTTP")
        self.assertEqual(report["status"], "UNAPPROVED_SHA256")

    def test_changed_bytes_and_weak_lane_are_rejected(self):
        for kwargs, expected in (({"data": self.data + b" "}, "MANIFEST_MISMATCH"),
                                 ({"mode": pilot.MODE}, "UNKNOWN_MODE")):
            with self.subTest(expected=expected):
                request, report = self.run_offline(**kwargs)
                self.assertEqual(request, [])
                self.assertEqual(report["status"], expected)

    def test_prompt_ab_slot_25_is_blocked_before_transport(self):
        plan = pilot.load_plan("strong_super", pilot.PROMPT_AB_SHA256, self.data)
        with patch.object(pilot, "load_plan", return_value=plan + [plan[-1]]):
            request, report = self.run_offline()
        self.assertEqual(len(request), 24, "slot 25 crossed the prompt A/B transport boundary")
        self.assertEqual(report["status"], "BUDGET")

    def test_prompt_ab_pairs_change_only_the_frozen_treatment(self):
        requests, report = self.run_offline()
        self.assertEqual((len(requests), report["status"]), (24, "FINISHED"))
        slots = pilot.scoring_slots(report)
        old = self.manifest["baseline_rule"]
        new = self.manifest["abstain_rule"]
        example = self.manifest["boundary_example"]
        for i in range(0, 24, 2):
            pair = slots[i:i + 2]
            ids = [slot["case_id"] for slot in pair]
            ident, _, _ = ids[0].rpartition("-")
            self.assertEqual(ids, [f"{ident}-{arm}" for arm in ("AB" if i % 4 == 0 else "BA")])
            arms = {slot["case_id"][-1]: req for slot, req in zip(pair, requests[i:i + 2], strict=True)}
            a, b = (arms[arm]["messages"][0]["content"] for arm in "AB")
            self.assertEqual(a, f"start {old} end")
            expected_b = f"start {new} end" if ident.startswith("D3-") else a + "\n\n" + example
            self.assertEqual(b, expected_b)
            self.assertEqual(
                arms["B"], {**arms["A"], "messages": [
                    {**arms["A"]["messages"][0], "content": b}, *arms["A"]["messages"][1:],
                ]},
            )
            self.assertIs(arms["B"]["stream"], False)

    def test_old_rule_is_rejected_and_first_429_stops_new_plan(self):
        def old_contract(operation, phase, case):
            request = self.contract(operation, phase, case)
            request["messages"][0]["content"] = self.manifest["baseline_rule"]
            return request

        requests, report = self.run_offline(contract=old_contract)
        self.assertEqual(requests, [])
        self.assertEqual(report["status"], "PROMPT_RULE_MISMATCH")
        requests, report = self.run_offline(reply=Reply(429))
        self.assertEqual((len(requests), report["status"]), (1, "RATE_LIMIT"))
        self.assertEqual([row["status"] for row in pilot.scoring_slots(report)], ["RATE_LIMIT"] + ["NOT_RUN"] * 23)
