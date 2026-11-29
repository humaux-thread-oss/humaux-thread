from collections import Counter
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

import pilot
from test_pilot import Reply


def retention_reply(content):
    return Reply(payload={"choices": [{
        "finish_reason": "tool_calls",
        "message": {"tool_calls": [{
            "type": "function",
            "function": {"name": "judge_retention", "arguments": content},
        }]},
    }]})


class TwoStageTest(unittest.TestCase):
    data = pilot.TWOSTAGE_MANIFEST.read_bytes()
    manifest = json.loads(data)
    source = json.loads(pilot.PROMPT_AB_MANIFEST.read_bytes())

    def contract(self, operation, phase, case, _content=None):
        self.assertEqual(phase, "distill")
        self.assertFalse({"gold", "prompt_arm", "screen_prompt", "needs_screen"} & case.keys())
        if operation == "request":
            return {
                "messages": [
                    {"role": "system", "content": self.source["abstain_rule"]},
                    {"role": "user", "content": case["text"]},
                ],
                "tools": [{"type": "function", "function": {"name": "emit_distillation"}}],
                "max_tokens": 1024,
            }
        return {"status": "PARSED", "types": []}

    def run_offline(self, *, mode="strong_super", sha=pilot.TWOSTAGE_SHA256,
                    data=None, screens=()):
        supplied = iter(screens)
        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ):
            http = connection.return_value

            def respond():
                body = json.loads(http.request.call_args.args[2])
                if body["tools"][0]["function"]["name"] == "judge_retention":
                    return next(supplied, retention_reply('{"decision":"YES"}'))
                return Reply()

            http.getresponse.side_effect = respond
            report = pilot.run(
                mode, sha, self.data if data is None else data,
                lambda request, slot: pilot.send("offline-fixture", request, Counter(), slot),
                self.contract,
            )
        return [json.loads(call.args[2]) for call in http.request.call_args_list], report

    def test_unlisted_twostage_sha_never_sends(self):
        data = self.data + b"\n"
        wires, report = self.run_offline(sha=sha256(data).hexdigest(), data=data)
        self.assertEqual(len(wires), 0, "unlisted twostage SHA sent HTTP")
        self.assertEqual(report["status"], "UNAPPROVED_SHA256")

    def test_twostage_rejects_weak_lane_and_changed_bytes(self):
        for kwargs, reason in (({"mode": pilot.MODE}, "UNKNOWN_MODE"),
                               ({"data": self.data + b" "}, "MANIFEST_MISMATCH")):
            with self.subTest(reason=reason):
                wires, report = self.run_offline(**kwargs)
                self.assertEqual(wires, [])
                self.assertEqual(report["status"], reason)

    def test_twostage_call_22_is_blocked(self):
        plan = pilot.load_plan("strong_super", pilot.TWOSTAGE_SHA256, self.data)
        with patch.object(pilot, "load_plan", return_value=plan + [plan[0]]):
            wires, report = self.run_offline()
        self.assertEqual(len(wires), 21, "twostage call 22 crossed the transport boundary")
        self.assertEqual(report["status"], "BUDGET")

    def test_no_and_insufficient_skip_only_the_gated_extraction(self):
        dispositions = ("NO", "YES", "INSUFFICIENT", "YES", "NO", "YES", "YES")
        replies = [retention_reply(json.dumps({"decision": decision})) for decision in dispositions]
        wires, report = self.run_offline(screens=replies)
        self.assertEqual((len(wires), report["status"]), (18, "FINISHED"))
        slots = pilot.scoring_slots(report)
        observed = {slot["case_id"]: slot for slot in slots if slot["phase"] == "screen"}
        self.assertEqual([slot["output"]["decision"] for slot in observed.values()], list(dispositions))
        extractions = {slot["case_id"]: slot for slot in slots if slot["phase"] == "distill"}
        by_id = {slot["case_id"]: wire for slot, wire in zip(
            (slot for slot in slots if slot["attempted"]), wires, strict=True,
        ) if slot["phase"] == "distill"}
        for ident, screen in observed.items():
            if screen["output"]["decision"] == "YES":
                self.assertEqual(by_id[ident], by_id[ident[:-1] + "A"])
            else:
                self.assertEqual(extractions[ident]["status"], "NOT_RUN")
                self.assertFalse(extractions[ident]["attempted"])
        wire = next(wire for wire in wires if wire["tools"][0]["function"]["name"] == "judge_retention")
        self.assertEqual(wire["messages"][0]["content"], self.manifest["screen_prompt"])
        self.assertEqual(wire["tools"][0]["function"]["parameters"]["properties"]["decision"]["enum"],
                         ["YES", "NO", "INSUFFICIENT"])
        self.assertEqual(wire["max_tokens"], 128)

        skipped = extractions["D3-01N-B"]
        skipped.update(attempted=True, status="PARSED", output={"memories": []},
                       http_status=200, provider_ms=1, elapsed_ms=1)
        report["attempted"] += 1
        with self.assertRaisesRegex(ValueError, "without an affirmative decision"):
            pilot.scoring_slots(report)

    def test_invalid_gate_is_a_failure_and_never_opens_extraction(self):
        malformed = (
            '{"decision":"MAYBE"}', '{"decision":"YES","extra":true}',
            '{"decision":"NO","decision":"YES"}', '[["decision","YES"]]',
        )
        for value in malformed:
            with self.subTest(value=value):
                self.assertIsNone(pilot.screen_decision(value))
        wires, report = self.run_offline(screens=[retention_reply(malformed[2])])
        self.assertEqual(len(wires), 20)
        slots = pilot.scoring_slots(report)
        self.assertEqual((slots[1]["status"], slots[2]["status"]), ("INVALID", "NOT_RUN"))

    def test_rate_and_quota_stop_at_the_first_gate(self):
        for reply, expected in ((Reply(429), "RATE_LIMIT"), (Reply(402), "PAYMENT_REQUIRED")):
            with self.subTest(expected=expected):
                wires, report = self.run_offline(screens=[reply])
                self.assertEqual((len(wires), report["status"]), (2, expected))
                slots = pilot.scoring_slots(report)
                self.assertEqual([slot["status"] for slot in slots], ["PARSED", expected] + ["NOT_RUN"] * 19)
