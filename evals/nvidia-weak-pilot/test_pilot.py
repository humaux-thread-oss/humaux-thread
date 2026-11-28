from collections import Counter
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from itertools import count
import json
import os
from pathlib import Path
import re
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


def score_synthetic_fixture(report):
    manifest = json.loads(pilot.MANIFEST.read_bytes())
    rollup = manifest["consolidate"][0]
    gold = {
        ("distill", "V2-01"): "left atom", ("distill", "V2-02"): "right atom",
        ("consolidate", rollup["id"]): rollup["inputs"][0],
    }
    rows = [
        row for row in pilot.scoring_slots(report)
        if row["status"] == "PARSED" and (row["phase"], row["case_id"]) in gold
    ]
    candidates = [
        ((row["phase"], row["case_id"]), content)
        for row in rows
        for content in (
            [row["output"]["content"]] if row["phase"] == "consolidate"
            else [memory["content"] for memory in row["output"]["memories"]]
        )
    ]
    atomic_matches = sum((Counter(gold.items()) & Counter(candidates)).values())
    attributed = sum(row["output"]["sources"] == [1] for row in rows if row["phase"] == "consolidate")
    return (
        2 * atomic_matches / (len(gold) + len(candidates)),
        attributed,
        sum(row["usage"]["completion_tokens"] for row in rows),
        [row["provider_ms"] for row in rows],
    )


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
                lambda request, slot: pilot.send("offline-fixture", request, Counter(), slot), contract,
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

    def test_strong_enum_pins_wire_model_and_stops_on_429(self):
        def contract(operation, phase, case):
            return {**fake_contract(operation, phase, case), "model": pilot.MODEL}

        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ):
            http = connection.return_value
            http.getresponse.return_value = Reply(429)
            report = pilot.run(
                "strong_super", pilot.MANIFEST_SHA256, self.data,
                lambda request, slot: pilot.send("offline-fixture", request, Counter(), slot),
                contract,
            )
        self.assertEqual((report["status"], report["attempted"]), ("RATE_LIMIT", 1))
        http.request.assert_called_once()
        wire = json.loads(http.request.call_args.args[2])
        self.assertEqual(wire["model"], "nvidia/nemotron-3.5-super-vl-120b-a12b")
        self.assertEqual(report["model"], wire["model"])
        self.assertIs(wire["stream"], False)
        slots = pilot.scoring_slots(report)
        self.assertEqual(len(slots), 40)
        self.assertTrue(all(not slot["attempted"] and slot["status"] == "NOT_RUN" for slot in slots[1:]))
        with self.assertRaisesRegex(ValueError, "unapproved model"):
            pilot.scoring_slots({**report, "model": "unlisted"})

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
            request = {**fake_contract("request", None, None), "model": pilot.MODEL}
            pilot.send("offline-fixture", request, Counter(), {})
            wire = json.loads(http.request.call_args.args[2])
        self.assertIs(wire.get("stream"), False, "outbound request must contain stream=false")

    def test_5xx_and_timeout_stop_without_retry(self):
        for reply, expected in [(Reply(503), "HTTP_ERROR"), (TimeoutError(), "TIMEOUT")]:
            with self.subTest(expected=expected):
                sent, report = self.run_offline(reply=reply)
                self.assertEqual(sent, 1, f"HTTP request sent after {expected}")
                self.assertEqual(report["status"], expected)
                first = pilot.scoring_slots(report)[0]
                self.assertEqual(first["usage"], {})
                self.assertIsNone(first["output"])
                self.assertEqual(first["http_status"], 503 if isinstance(reply, Reply) else None)
                self.assertGreaterEqual(first["elapsed_ms"], first["provider_ms"])

    def invoke_report_command(self, path, report=None):
        env = {
            "PILOT_MODE": pilot.MODE, "PILOT_DEV_SHA256": pilot.MANIFEST_SHA256,
            "NVIDIA_API_KEY": "offline-fixture",
            "PILOT_REPORT_PATH": str(path), "PILOT_CONTRACT_BIN": "unused-contract",
        }
        stdout = StringIO()
        if report is None:
            report = {"status": "FINISHED", "attempted": 1, "counts": {"hard_primary_present": 1}}
        with patch.dict(os.environ, env), patch("sys.argv", ["pilot.py"]), patch.object(
            pilot, "run", return_value=report,
        ) as model_loop, redirect_stdout(stdout):
            exit_code = pilot.main()
        line, = stdout.getvalue().splitlines()
        return exit_code, json.loads(line.removeprefix("PILOT_RESULT ")), model_loop.call_count

    def test_report_certificate_hash_is_pinned_before_model_loop(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "modified.pem"
            cert.write_bytes(pilot.REPORT_CERT.read_bytes() + b"\n")
            output = Path(directory) / "report.json.cms"
            with patch.object(pilot, "REPORT_CERT", cert):
                exit_code, log, started = self.invoke_report_command(output)
            self.assertEqual(started, 0, "unapproved certificate reached the model loop")
            self.assertEqual((exit_code, log["stop_reason"]), (1, "REPORT_CERT_MISMATCH"))
            self.assertFalse(output.exists())

    def test_missing_report_certificate_stops_before_model_loop(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            with patch.object(pilot, "REPORT_CERT", folder / "missing.pem"):
                exit_code, log, started = self.invoke_report_command(folder / "report.json.cms")
            self.assertEqual(started, 0, "missing certificate reached the model loop")
            self.assertEqual((exit_code, log["stop_reason"]), (1, "REPORT_CERT_UNAVAILABLE"))
            self.assertEqual(list(folder.iterdir()), [])

    def test_failed_encryption_preflight_stops_before_model_loop(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            pilot.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "openssl"),
        ):
            folder = Path(directory)
            exit_code, log, started = self.invoke_report_command(folder / "report.json.cms")
            self.assertEqual(started, 0, "broken encryptor reached the model loop")
            self.assertEqual((exit_code, log["stop_reason"]), (1, "ENCRYPTION_FAILED"))
            self.assertEqual(list(folder.iterdir()), [])

    def test_failed_report_encryption_never_writes_plaintext(self):
        results = [
            subprocess.CompletedProcess("openssl", 0, stdout=b"\x30"),
            subprocess.CalledProcessError(1, "openssl"),
        ]
        with tempfile.TemporaryDirectory() as directory, patch.object(
            pilot.subprocess, "run", side_effect=results,
        ):
            folder = Path(directory)
            exit_code, log, started = self.invoke_report_command(folder / "report.json.cms")
            self.assertEqual(list(folder.iterdir()), [], "encryption failure wrote a report file")
            self.assertEqual((exit_code, log["stop_reason"], started), (1, "ENCRYPTION_FAILED", 1))
            self.assertNotIn("ciphertext_sha256", log)
            self.assertNotIn("counts", log)

    def test_workflow_only_injects_nvidia_secret(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/nvidia-weak-pilot.yml").read_text()
        self.assertNotIn("EVAL_PACK_KEY", workflow, "workflow references the sealed-corpus key")
        references = re.findall(r"\$\{\{\s*secrets\b[^}]*\}\}", workflow)
        self.assertEqual(references, ["${{ secrets.NVIDIA_API }}"])

    def synthetic_report(self):
        bridge = os.environ.get("PILOT_CONTRACT_BIN")
        if not bridge:
            self.skipTest("set PILOT_CONTRACT_BIN for Rust bridge")

        def reply(proposal, tokens):
            return Reply(payload={
                "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(proposal)}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": tokens, "total_tokens": 3 + tokens},
            })

        def distill(content, tokens):
            return reply({"memories": [{
                "content": content, "memory_type": "Fact",
                "class": "PrivateKnowledge", "confidence": 0.8,
            }]}, tokens)

        rollup = json.loads(self.data)["consolidate"][0]
        wrong_source = reply({
            "content": rollup["inputs"][0], "class": "PrivateKnowledge", "sources": [2],
        }, 3)
        with patch.object(pilot, "HTTPSConnection") as connection, patch.object(
            pilot.ssl, "create_default_context",
        ), patch.object(pilot, "perf_counter_ns", side_effect=count(0, 1_000_000)):
            connection.return_value.getresponse.side_effect = [
                distill("left atom", 2), distill("right atom", 4),
                *[Reply() for _ in range(34)], wrong_source, Reply(429),
            ]
            return pilot.run(
                pilot.MODE, pilot.MANIFEST_SHA256, self.data,
                lambda request, slot: pilot.send("offline-fixture", request, Counter(), slot),
                lambda *args: pilot.call_contract(bridge, *args),
            )

    def test_public_log_allowlist_and_encrypted_report(self):
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl, "OpenSSL is required for the artifact gate")
        synthetic = self.synthetic_report()
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            key = folder / "fixture-key.pem"
            cert = folder / "fixture-cert.pem"
            path = folder / "report.json.cms"
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
                 "-subj", "/CN=offline pilot fixture", "-keyout", key, "-out", cert],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={},
            )
            with patch.multiple(pilot, REPORT_CERT=cert, REPORT_CERT_SHA256=sha256(cert.read_bytes()).hexdigest()):
                exit_code, log, started = self.invoke_report_command(path, synthetic)

            self.assertEqual(set(log), {
                "slots", "attempted", "http_status_classes", "stop_reason", "report_cert_sha256",
                "manifest_sha256", "ciphertext_sha256",
            }, "public log contains fields outside the allowlist")
            self.assertEqual((exit_code, log["stop_reason"], started), (1, "RATE_LIMIT", 1))
            self.assertEqual(log["attempted"], 38)
            sealed = path.read_bytes()
            self.assertEqual(log["ciphertext_sha256"], sha256(sealed).hexdigest())
            self.assertEqual(set(folder.iterdir()), {key, cert, path})
            decrypted = subprocess.run(
                [openssl, "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", cert, "-inkey", key],
                input=sealed, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, env={},
            )
            result = json.loads(decrypted.stdout)
            self.assertEqual(score_synthetic_fixture(result), (1.0, 0, 9, [1.0, 1.0, 1.0]))
            self.assertEqual(result, synthetic, "CMS did not round-trip the report")
            rows = result["slots"]
            self.assertEqual([row["status"] for row in rows[36:]], ["PARSED", "RATE_LIMIT", "NOT_RUN", "NOT_RUN"])
            self.assertEqual([row["http_status"] for row in rows[36:]], [200, 429, None, None])
            self.assertEqual([row["elapsed_ms"] for row in rows[36:]], [3.0, 3.0, None, None])
            self.assertEqual(rows[2]["usage"], {})
            self.assertEqual(rows[37]["usage"], {})
            self.assertIsNone(rows[37]["output"])
            self.assertEqual(len(rows), 40)
            for key in ("output", "case_id", "usage", "provider_ms", "elapsed_ms"):
                with self.subTest(missing=key):
                    corrupted = json.loads(decrypted.stdout)
                    del corrupted["slots"][0][key]
                    with self.assertRaisesRegex(ValueError, "^NOT_SCORABLE:"):
                        score_synthetic_fixture(corrupted)
            swapped = json.loads(decrypted.stdout)
            swapped["slots"][0]["case_id"] = swapped["slots"][1]["case_id"]
            with self.assertRaisesRegex(ValueError, "^NOT_SCORABLE:"):
                score_synthetic_fixture(swapped)
            with self.assertRaisesRegex(ValueError, "^NOT_SCORABLE:"):
                score_synthetic_fixture({"status": "RATE_LIMIT", "attempted": 3, "counts": {}})

    def test_attribution_change_does_not_change_atomic_f1(self):
        report = self.synthetic_report()
        changed = json.loads(json.dumps(report))
        rollup = json.loads(self.data)["consolidate"][0]
        slot = changed["slots"][36]
        self.assertEqual((slot["phase"], slot["case_id"], slot["status"]),
                         ("consolidate", rollup["id"], "PARSED"))
        self.assertEqual(slot["output"]["sources"], [2])
        slot["output"]["sources"] = [1]
        corrected = pilot.call_contract(
            os.environ["PILOT_CONTRACT_BIN"], "score", "consolidate", rollup, json.dumps(slot["output"]),
        )
        self.assertEqual(corrected["status"], "PARSED")
        before, after = score_synthetic_fixture(report), score_synthetic_fixture(changed)
        self.assertEqual(before[0], after[0], "changing only attribution changed atomic F1")
        self.assertEqual((before[:2], after[:2]), ((1.0, 0), (1.0, 1)))

    def test_scoring_rejects_contradictory_slots(self):
        _, valid = self.run_offline()
        self.assertEqual(pilot.scoring_slots(valid)[0]["usage"], {})
        for change in ({"status": "NOT_RUN"}, {"status": "AUTHORITY", "output": None}):
            with self.subTest(change=change):
                report = json.loads(json.dumps(valid))
                report["slots"][0].update(change)
                with self.assertRaisesRegex(ValueError, "^NOT_SCORABLE:"):
                    pilot.scoring_slots(report)
        _, blocked = self.run_offline(contract=lambda operation, *args: (
            fake_contract(operation, *args) if operation == "request" else {"status": "AUTHORITY"}
        ))
        authority = pilot.scoring_slots(blocked)[0]
        self.assertEqual((authority["status"], authority["output"]), ("AUTHORITY", {"memories": []}))
        self.assertEqual(blocked["attempted"], 1)

    def test_committed_report_certificate_can_seal(self):
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        certificate = pilot.load_report_certificate()
        self.assertTrue(pilot.seal_report(openssl, certificate, b"{}").startswith(b"\x30"))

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

        self.assertEqual(pilot.response_content(reply([tool]), "emit_distillation", {}), "{}")
        self.assertIsNone(pilot.response_content(reply([tool]), "other", {}))
        self.assertIsNone(pilot.response_content(reply([tool, tool]), "emit_distillation", {}))

    @unittest.skipUnless(os.environ.get("PILOT_CONTRACT_BIN"), "set PILOT_CONTRACT_BIN for Rust bridge")
    def test_frozen_manifest_with_real_contracts(self):
        def contract(operation, phase, case, content=None):
            return pilot.call_contract(os.environ["PILOT_CONTRACT_BIN"], operation, phase, case, content)

        def transport(request, _slot):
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
        records = pilot.scoring_slots(report)
        self.assertEqual(records[37]["output"]["sources"], [1, 2])
        self.assertEqual((records[36]["phase"], records[36]["case_id"]), ("consolidate", "C-01"))
        case = {"inputs": ["one", "two"]}
        self.assertEqual(contract("score", "consolidate", case,
                         '{"content":"fixture","class":"ProjectDecision","sources":[1]}')["status"], "AUTHORITY")
        self.assertEqual(contract("score", "consolidate", case,
                         '{"content":"fixture","class":"PrivateKnowledge","sources":[3]}')["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()
