from collections import Counter
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import pilot


class Reply:
    def __init__(self, status=200, *, headers=None, payload=None):
        self.status = status
        self.headers = headers or {}
        self.payload = payload if payload is not None else {
            "choices": [{"finish_reason": "stop", "message": {"content": '{"memories":[]}'}}],
        }

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None

    def getheader(self, name, default):
        return self.headers.get(name, default)

    def read(self, limit):
        return json.dumps(self.payload).encode()[:limit]


def fake_contract(operation, _phase, _case, _content=None):
    if operation == "request":
        return {"messages": []}
    return {"status": "PARSED", "types": [], "all_sources": True}


class PilotGateTest(unittest.TestCase):
    data = pilot.MANIFEST.read_bytes()

    def run_offline(self, *, mode=pilot.MODE, sha=pilot.MANIFEST_SHA256, data=None,
                    reply=None, contract=fake_contract):
        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ):
            http = connection.return_value
            if isinstance(reply, Exception):
                http.getresponse.side_effect = reply
            else:
                http.getresponse.return_value = reply or Reply()
            report = pilot.run(
                mode, sha, self.data if data is None else data,
                lambda request: pilot.send("offline-fixture", request, Counter()), contract,
            )
        return http.request.call_count, report

    def test_unknown_mode_never_sends(self):
        sent, report = self.run_offline(mode="other")
        self.assertEqual(sent, 0, "unknown enum sent HTTP")
        self.assertEqual(report["status"], "UNKNOWN_MODE")

    def test_unlisted_sha_never_sends(self):
        changed = self.data + b" "
        sent, report = self.run_offline(sha=sha256(changed).hexdigest(), data=changed)
        self.assertEqual(sent, 0, "unlisted SHA256 sent HTTP")
        self.assertEqual(report["status"], "UNAPPROVED_SHA256")

    def test_changed_manifest_never_sends(self):
        sent, report = self.run_offline(data=self.data + b" ")
        self.assertEqual(sent, 0, "modified manifest sent HTTP")
        self.assertEqual(report["status"], "MANIFEST_MISMATCH")

    def test_429_blocks_the_next_request(self):
        sent, report = self.run_offline(reply=Reply(429))
        self.assertEqual(sent, 1, "HTTP request sent after 429")
        self.assertEqual(report["status"], "RATE_LIMIT")

    def test_auth_charge_and_redirect_stop_the_run(self):
        for reply, status in [
            (Reply(401), "AUTH"), (Reply(403), "AUTH"), (Reply(402), "PAYMENT_REQUIRED"),
            (Reply(302), "HTTP_ERROR"),
            (Reply(headers={"x-payment-required": "true"}), "PAYMENT_REQUIRED"),
            (Reply(payload={"base_resp": {"status_code": 402}}), "PAYMENT_REQUIRED"),
            (Reply(payload={"error": {"code": "insufficient_credits"}}), "PAYMENT_REQUIRED"),
            (Reply(payload={"choices": [{"finish_reason": "payment_required"}]}), "PAYMENT_REQUIRED"),
        ]:
            with self.subTest(status=reply.status, expected=status):
                sent, report = self.run_offline(reply=reply)
                self.assertEqual(sent, 1)
                self.assertEqual(report["status"], status)

    def test_http_request_body_is_explicitly_non_streaming(self):
        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ):
            http = connection.return_value
            http.getresponse.return_value = Reply()
            pilot.send("offline-fixture", fake_contract("request", None, None), Counter())
            wire = json.loads(http.request.call_args.args[2])
        self.assertIs(wire.get("stream"), False, "outbound request must contain stream=false")

    def test_5xx_and_timeout_stop_without_retry(self):
        for reply, expected in [(Reply(503), "HTTP_ERROR"), (TimeoutError(), "TIMEOUT")]:
            with self.subTest(expected=expected):
                sent, report = self.run_offline(reply=reply)
                self.assertEqual(sent, 1, f"HTTP request sent after {expected}")
                self.assertEqual(report["status"], expected)

    def test_public_log_allowlist_and_encrypted_report(self):
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl, "OpenSSL is required for the artifact gate")
        synthetic = {
            "status": "RATE_LIMIT", "attempted": 2,
            "counts": {"repeat_same_output": 1, "hard_primary_present": 1},
        }
        stdout = StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json.enc"
            env = {
                "PILOT_MODE": pilot.MODE, "PILOT_DEV_SHA256": pilot.MANIFEST_SHA256,
                "NVIDIA_API_KEY": "offline-fixture",
                pilot.ENCRYPTION_ENV: "offline-encryption-fixture",
                "PILOT_REPORT_PATH": str(path), "PILOT_CONTRACT_BIN": "unused-contract",
            }
            with patch.dict(os.environ, env), patch("sys.argv", ["pilot.py"]), patch.object(
                pilot, "run", return_value=synthetic,
            ), redirect_stdout(stdout):
                self.assertEqual(pilot.main(), 1)

            line, = stdout.getvalue().splitlines()
            log = json.loads(line.removeprefix("PILOT_RESULT "))
            self.assertEqual(set(log), {
                "slots", "attempted", "http_status_classes", "stop_reason",
                "manifest_sha256", "ciphertext_sha256",
            }, "public log contains fields outside the allowlist")
            self.assertEqual(log["stop_reason"], "RATE_LIMIT")
            self.assertEqual(log["attempted"], 2)
            sealed = path.read_bytes()
            self.assertTrue(sealed.startswith(b"Salted__"))
            self.assertEqual(log["ciphertext_sha256"], sha256(sealed).hexdigest())
            self.assertEqual(list(Path(directory).iterdir()), [path])
            decrypted = subprocess.run(
                [openssl, *pilot.ENCRYPTION_ARGS, "-d"],
                input=sealed, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                env={pilot.ENCRYPTION_ENV: env[pilot.ENCRYPTION_ENV]},
            )
            self.assertEqual(json.loads(decrypted.stdout), synthetic)

    def test_slot_41_is_blocked_before_transport(self):
        plan = pilot.load_plan(pilot.MODE, pilot.MANIFEST_SHA256, self.data)
        with patch.object(pilot, "load_plan", return_value=plan + [plan[-1]]):
            sent, report = self.run_offline()
        self.assertEqual(sent, 40, "slot 41 crossed the transport boundary")
        self.assertEqual(report["status"], "BUDGET")

    def test_complete_plan_uses_one_budget(self):
        sent, report = self.run_offline()
        self.assertEqual(sent, 40)
        self.assertEqual(report["status"], "FINISHED")
        self.assertEqual(
            [report["counts"][f"{phase}_attempted"] for phase in ("distill", "repeat", "consolidate")],
            [24, 12, 4],
        )
        self.assertEqual(report["counts"]["repeat_same_output"], 12)

    def test_tool_reply_requires_the_expected_single_function(self):
        tool = {"type": "function", "function": {"name": "emit_distillation", "arguments": "{}"}}

        def reply(calls):
            return Reply(payload={
                "choices": [{"finish_reason": "tool_calls", "message": {"tool_calls": calls}}],
            })

        self.assertEqual(pilot.response_content(reply([tool]), "emit_distillation"), "{}")
        self.assertIsNone(pilot.response_content(reply([tool]), "other"))
        self.assertIsNone(pilot.response_content(reply([tool, tool]), "emit_distillation"))

    @unittest.skipUnless(os.environ.get("PILOT_CONTRACT_BIN"), "set PILOT_CONTRACT_BIN for Rust bridge")
    def test_frozen_manifest_with_real_contracts(self):
        def contract(operation, phase, case, content=None):
            return pilot.call_contract(os.environ["PILOT_CONTRACT_BIN"], operation, phase, case, content)

        def transport(request):
            self.assertEqual(request["model"], pilot.MODEL)
            user = json.loads(request["messages"][1]["content"])
            if "tools" in request:
                self.assertEqual(request["tools"][0]["function"]["name"], "emit_distillation")
                self.assertEqual(set(user["evidence"]), {"index", "origin_class", "max_class", "occurred_at", "payload"})
                return '{"memories":[]}'
            self.assertEqual([row["index"] for row in user["inputs"]], [1, 2])
            return '{"content":"synthetic fixture","class":"PrivateKnowledge","sources":[1,2]}'

        report = pilot.run(pilot.MODE, pilot.MANIFEST_SHA256, self.data, transport, contract)
        self.assertEqual(report["status"], "FINISHED")
        self.assertEqual(report["counts"]["distill_parsed"], 24)
        self.assertEqual(report["counts"]["repeat_same_types"], 12)
        self.assertEqual(report["counts"]["consolidate_all_sources"], 4)
        case = {"inputs": ["one", "two"]}
        self.assertEqual(contract("score", "consolidate", case,
                         '{"content":"fixture","class":"ProjectDecision","sources":[1]}')["status"], "AUTHORITY")
        self.assertEqual(contract("score", "consolidate", case,
                         '{"content":"fixture","class":"PrivateKnowledge","sources":[3]}')["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()
