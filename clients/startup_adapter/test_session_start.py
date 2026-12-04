from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from uuid import uuid4

from package import Refused, activate, digest, encode, hook_frames, publish_test
from session_start import launch_environment, session_start, write_receipt
from test_adapter import BASE, CONTRACT, item, read_input


class StartupHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        action = message["operation"]
        self.server.calls.append((self.path, self.headers.get("Authorization"), message))
        if action == self.server.blocked:
            self.send_error(401)
            return
        body = encode(self.server.responses[action])
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HookTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        cls.crypto = Path(os.environ["HUMAUX_STARTUP_CRYPTO"])
        public, [artifact] = publish_test("hook-test", [1], CONTRACT, cls.crypto)
        cls.trust_key = cls.root / "trust.pub"
        cls.trust_key.write_bytes(public)
        cls.profile = cls.root / "profile.json"
        activate(cls.profile, "install", artifact=artifact, trust_key=public,
                 expected_contract=CONTRACT, crypto_tool=cls.crypto)
        cls.base = cls.root / "base"
        cls.base.write_bytes(BASE)

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.server = HTTPServer(("127.0.0.1", 0), StartupHandler)
        self.addCleanup(self.server.server_close)
        self.worker = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.worker.start()
        self.addCleanup(self.worker.join)
        self.addCleanup(self.server.shutdown)
        self.server.calls = []
        self.server.blocked = None
        session_id, task_id = uuid4(), str(uuid4())
        reference, receipt = read_input([item("nonce-b8d31")])
        self.server.responses = {
            "begin": {
                "task_id": task_id, "sequence": 37, "supplemental_tokens": 300,
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat(),
            },
            "read": {
                "reference_json": reference.decode(), "reference_clipped": False,
                "read_slot_sha256": digest(b"slot"),
                "receipt": {**receipt, "sequence": 37, "context_generation": 0,
                            "request_id": str(uuid4()), "session_sha256": digest(session_id.bytes)},
            },
            "retire": {"retired": True},
        }
        self.plan = {
            "host": "H-02", "host_build": "fixture host", "task_id": task_id,
            "endpoint": f"http://127.0.0.1:{self.server.server_port}/startup/v1/legacy",
            "claim": {"workspace_id": str(uuid4()), "session_id": str(session_id),
                      "task_run_id": str(uuid4()), "fencing_token": 1},
            "base_path": str(self.base), "base_status": "established", "base_sha256": digest(BASE),
            "supplemental_tokens": 300, "query": "synthetic", "cwd": str(self.root),
            "crypto_tool": str(self.crypto), "trust_key": str(self.trust_key),
            "profile": str(self.profile), "contract_sha256": CONTRACT,
            "receipt_path": str(Path(work.name) / "hooks.jsonl"),
        }
        self.event = {"hook_event_name": "SessionStart", "session_id": str(uuid4()),
                      "source": "startup", "cwd": str(self.root)}

    def test_startup_http_and_registration_binding(self):
        for host in ("H-01", "H-02", "H-03"):
            with self.subTest(host=host):
                self.server.calls.clear()
                plan = {**self.plan, "host": host}
                wire, receipt = session_start(self.event, plan, "dummy-key")
                context = json.loads(wire)["hookSpecificOutput"]["additionalContext"]
                self.assertIn("nonce-b8d31", context)
                self.assertEqual(receipt["hook_output_sha256"], digest(wire))
                self.assertEqual(receipt["sequence"], 37)
                self.assertEqual(receipt["base_sha256"], digest(BASE))
                self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                                 ["begin", "read"])
                if host == "H-03":
                    self.assertEqual(receipt["additional_context_sha256"], digest(context.encode()))
                    escaped = context.replace("<", "&lt;").replace(">", "&gt;")
                    self.assertEqual(receipt["model_template_sha256"], digest(
                        f"<hook_context>{escaped}</hook_context>".encode(),
                    ))
                end = {**self.event, "hook_event_name": "SessionEnd"}
                wire, retired = session_start(end, plan, "dummy-key")
                self.assertEqual((wire, retired["status"]), (None, "retired"))
                self.assertEqual(retired["hook_event_name"], "SessionEnd")
                self.assertEqual(retired["host_session_sha256"], receipt["host_session_sha256"])
                for path, auth, _ in self.server.calls:
                    self.assertEqual((path, auth), ("/startup/v1/legacy", "Bearer dummy-key"))
                calls = [arguments for _, _, arguments in self.server.calls]
                self.assertEqual([call["operation"] for call in calls], ["begin", "read", "retire"])
                self.assertEqual(calls[1]["registration"], self.server.responses["begin"])
                self.assertEqual(calls[2]["registration"], calls[1]["registration"])
                self.assertEqual(calls[0]["claim"], self.plan["claim"])

    def test_antigravity_receipt_matches_native_context(self):
        plan = {**self.plan, "host": "H-04"}
        event = {"hookEventName": "SessionStart", "conversationId": str(uuid4()), "cwd": str(self.root)}
        wire, receipt = session_start(event, plan, "dummy-key")
        context = json.loads(wire)["injectSteps"][0]["userMessage"]
        self.assertIn("nonce-b8d31", context)
        self.assertEqual(receipt["additional_context_sha256"], digest(context.encode()))
        self.assertEqual(receipt["sequence"], 37)
        self.assertEqual([message["operation"] for _, _, message in self.server.calls], ["begin", "read"])
        wire, resumed = session_start(event, plan, "dummy-key")
        self.assertEqual((wire, resumed["status"]), (None, "event_omitted"))
        self.assertEqual([message["operation"] for _, _, message in self.server.calls], ["begin", "read"])

    def test_codebuddy_missing_cwd_uses_registered_environment(self):
        del self.event["cwd"]
        plan = {**self.plan, "host": "H-11"}
        with patch.dict(os.environ, {"CODEBUDDY_PROJECT_DIR": str(self.root)}):
            wire, _ = session_start(self.event, plan, "dummy-key")
        self.assertIn("nonce-b8d31", json.loads(wire)["hookSpecificOutput"]["additionalContext"])
        self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                         ["begin", "read"])

    def test_missing_cwd_without_registered_source_refuses_before_http(self):
        del self.event["cwd"]
        with patch.dict(os.environ, {"CODEBUDDY_PROJECT_DIR": str(self.root)}):
            with self.assertRaisesRegex(Refused, "invalid startup directory"):
                session_start(self.event, self.plan, "dummy-key")
        self.assertEqual(self.server.calls, [])

    def test_codebuddy_relative_or_empty_fallback_refuses_before_http(self):
        del self.event["cwd"]
        self.server.blocked = "begin"
        for cwd in (".", ""):
            with self.subTest(cwd=cwd):
                plan = {**self.plan, "host": "H-11", "cwd": os.getcwd()}
                with patch.dict(os.environ, {"CODEBUDDY_PROJECT_DIR": cwd}):
                    with self.assertRaisesRegex(Refused, "invalid startup directory"):
                        session_start(self.event, plan, "dummy-key")
                self.assertEqual(self.server.calls, [])

    def test_codebuddy_cwd_must_match_plan_even_with_registered_environment(self):
        plan = {**self.plan, "host": "H-11"}
        self.server.blocked = "begin"
        different_cwd = str(self.root / "different-project")
        self.event["cwd"] = different_cwd
        with patch.dict(os.environ, {"CODEBUDDY_PROJECT_DIR": str(self.root)}):
            with self.assertRaisesRegex(Refused, "unexpected startup directory"):
                session_start(self.event, plan, "dummy-key")
        del self.event["cwd"]
        with patch.dict(os.environ, {"CODEBUDDY_PROJECT_DIR": different_cwd}):
            with self.assertRaisesRegex(Refused, "unexpected startup directory"):
                session_start(self.event, plan, "dummy-key")
        self.assertEqual(self.server.calls, [])

    def test_resume_compaction_and_clear_have_no_transport(self):
        for source in ("resume", "compact", "clear"):
            with self.subTest(source=source):
                wire, receipt = session_start({**self.event, "source": source}, self.plan, None)
                self.assertEqual((wire, receipt["status"]), (None, "event_omitted"))
        self.assertEqual(self.server.calls, [])

    def test_base_hash_mismatch_refuses_registration(self):
        wire, receipt = session_start(
            self.event, {**self.plan, "base_sha256": digest(b"stale base")}, "dummy-key",
        )
        self.assertEqual((wire, receipt["status"]), (None, "base_unestablished"))
        self.assertEqual(self.server.calls, [])

    def test_read_revocation_refuses_emission(self):
        self.server.blocked = "read"
        wire, receipt = session_start(self.event, self.plan, "dummy-key")
        self.assertEqual((wire, receipt["status"], receipt["http_status"]), (None, "http_refused", 401))
        self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                         ["begin", "read"])
        self.assertNotIn("nonce-b8d31", json.dumps(receipt))

    def run_opencode(self, session_id="ses_fixture", *, resume=False, cleanup=False):
        plan_path = Path(self.plan["receipt_path"]).with_suffix(".plan")
        plan_path.write_bytes(encode({**self.plan, "host": "H-08", "host_build": "2.4.4"}))
        plan_path.chmod(0o600)
        fixture = Path(__file__).with_name("opencode_fixture.mjs")
        result = subprocess.run(
            ["node", str(fixture), session_id, str(int(resume)), str(int(cleanup))],
            cwd=self.root, check=True, capture_output=True, timeout=30,
            env={**os.environ, "HUMAUX_OPENCODE_STARTUP_PLAN": str(plan_path),
                 "HUMAUX_STARTUP_OAUTH_BEARER": "dummy-key"},
        )
        receipts = Path(self.plan["receipt_path"])
        rows = [json.loads(line) for line in receipts.read_text().splitlines()] if receipts.exists() else []
        return json.loads(result.stdout), rows

    def test_opencode_outputs_exact_system_frame_and_retires(self):
        frames, rows = self.run_opencode(cleanup=True)
        self.assertEqual([frame["type"] for frame in frames], ["text"])
        self.assertEqual(digest(frames[0]["text"].encode()), rows[0]["additional_context_sha256"])
        self.assertEqual((rows[0]["mode"], rows[0]["status"]), ("extension", "included"))
        self.assertIn("nonce-b8d31", frames[0]["text"])
        self.assertEqual((rows[-1]["status"], rows[-1]["host_session_sha256"]),
                         ("retired", rows[0]["host_session_sha256"]))
        self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                         ["begin", "read", "retire"])

    def test_opencode_resume_does_not_inject_again(self):
        self.run_opencode(cleanup=True)
        self.server.calls.clear()
        frames, rows = self.run_opencode()
        self.assertEqual(frames, [])
        self.assertEqual(rows[-1]["status"], "event_omitted")
        self.assertEqual(self.server.calls, [])

    def test_opencode_existing_transcript_with_fresh_plan_is_omitted(self):
        frames, rows = self.run_opencode(resume=True)
        self.assertEqual(frames, [])
        self.assertEqual(rows[-1]["status"], "event_omitted")
        self.assertEqual(self.server.calls, [])

    def test_opencode_revocation_does_not_inject(self):
        self.server.blocked = "read"
        frames, rows = self.run_opencode()
        self.assertEqual(frames, [])
        self.assertEqual((rows[-1]["status"], rows[-1]["http_status"]), ("http_refused", 401))
        self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                         ["begin", "read"])

    def test_session_end_ignores_unrelated_and_already_retired_sessions(self):
        session_start(self.event, self.plan, "dummy-key")
        end = {**self.event, "hook_event_name": "SessionEnd"}
        other = {**end, "session_id": str(uuid4())}
        self.assertEqual(session_start(other, self.plan, "dummy-key")[1]["status"], "no_registration")
        self.assertEqual(session_start(end, self.plan, "dummy-key")[1]["status"], "retired")
        self.assertEqual(session_start(end, self.plan, "dummy-key")[1]["status"], "no_registration")
        self.assertEqual([message["operation"] for _, _, message in self.server.calls],
                         ["begin", "read", "retire"])

    def test_mismatched_read_receipt_refuses_publication(self):
        self.server.responses["read"]["receipt"]["sequence"] = 38
        with self.assertRaisesRegex(Refused, "read receipt differs"):
            session_start(self.event, self.plan, "dummy-key")
        self.assertEqual(len(self.server.calls), 2)

    def test_launcher_and_hook_register_both_hosts(self):
        for host, env_name, origin_name, path in (
            ("H-03", "GEMINI_CLI_CUSTOM_HEADERS", "GOOGLE_GEMINI_BASE_URL", ""),
            ("H-11", "CODEBUDDY_CUSTOM_HEADERS", "CODEBUDDY_BASE_URL", "/v1"),
        ):
            with self.subTest(host=host):
                receipt_path = self.plan["receipt_path"] + host
                plan = {**self.plan, "host": host, "receipt_path": receipt_path}
                inherited = {origin_name: f"http://127.0.0.1:8123{path}", env_name: "X-Humaux-Launch: user supplied"}
                env = launch_environment(plan, inherited)
                token = env[env_name].split(": ", 1)[1]
                self.assertRegex(token, r"^[0-9a-f]{32}$")
                issued_file = Path(receipt_path + ".launch")
                issued = json.loads(issued_file.read_bytes())
                with patch.dict(os.environ, inherited, clear=True):
                    with self.assertRaisesRegex(Refused, "launcher header"):
                        session_start(self.event, plan, "dummy-key")
                with patch.dict(os.environ, env, clear=True):
                    wire, receipt = session_start(self.event, plan, "dummy-key")
                    write_receipt(receipt_path, receipt)
                registered = Path(receipt_path + ".binding")
                hook = json.loads(registered.read_bytes())
                self.assertEqual(hook, json.loads(Path(receipt_path).read_bytes()))
                self.assertEqual(hook["bind_header_sha256"], issued["bind_header_sha256"])
                self.assertEqual(hook["bind_header_sha256"], digest(token.encode()))
                self.assertEqual(hook["host_session_sha256"], digest(self.event["session_id"].encode()))
                self.assertEqual((hook["sequence"], hook["context_generation"]), (37, 0))
                self.assertNotIn(token, registered.read_text() + issued_file.read_text())
                context = json.loads(wire)["hookSpecificOutput"]["additionalContext"]
                if host == "H-03":
                    escaped = context.replace("<", "&lt;").replace(">", "&gt;")
                    frame = f"<hook_context>{escaped}</hook_context>"
                else:
                    frame = f'<system-reminder data-role="hook">{context.strip()}</system-reminder>'
                self.assertEqual(hook["bind_frame_sha256"], digest(frame.encode()))


class GatewayAndProviderLaunch(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.plan = {"host": "H-04", "host_build": "1.5.24", "endpoint": "unused",
                     "claim": {"session_id": str(uuid4())}, "receipt_path": str(self.root / "hooks.jsonl")}

    def assert_hook_binding(self, event, env, token, prefix, suffix):
        text = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        wire, _ = hook_frames(self.plan["host"], text)
        with patch.dict(os.environ, env, clear=True), patch("session_start.start", return_value=(wire, {})) as start:
            _, receipt = session_start(event, self.plan, None)
        self.assertTrue(start.call_args.kwargs["header_bound"])
        self.assertEqual(receipt["bind_header_sha256"], digest(token.encode()))
        self.assertEqual(receipt["bind_frame_sha256"], digest((prefix + text + suffix).encode()))

    def test_antigravity_gateway_launcher_replaces_user_header(self):
        event = {"hookEventName": "SessionStart", "conversationId": str(uuid4())}
        inherited = {"AGY_LLM_GATEWAY_URL": "https://127.0.0.1:8123",
                     "AGY_LLM_GATEWAY_HEADERS": "X-Host-H04-Probe: " + "a" * 32}
        with self.assertRaisesRegex(Refused, "isolated loopback"):
            launch_environment(self.plan, {**inherited, "AGY_LLM_GATEWAY_URL": "https://example.invalid:8123"})
        env = launch_environment(self.plan, inherited)
        self.assertNotEqual(env["AGY_LLM_GATEWAY_HEADERS"], inherited["AGY_LLM_GATEWAY_HEADERS"])
        token = env["AGY_LLM_GATEWAY_HEADERS"].removeprefix("X-Host-H04-Probe: ")
        self.assertRegex(token, r"^[0-9a-f]{32}$")
        with patch.dict(os.environ, inherited, clear=True), self.assertRaisesRegex(Refused, "differs from launcher"):
            session_start(event, self.plan, None)
        self.assert_hook_binding(event, env, token, "<USER_REQUEST>\n", "\n</USER_REQUEST>")

    def test_zcode_launcher_replaces_user_header_in_private_provider_copy(self):
        self.plan.update(host="H-10", host_build="ZCode CLI 0.18.0")
        event = {"hook_event_name": "SessionStart", "session_id": str(uuid4()), "source": "startup"}
        source = self.root / "provider.json"
        source.touch(mode=0o600)
        api = {"type": "openai-chat-completions", "baseUrl": "http://127.0.0.1:8123/v1",
               "headers": {"x-humaux-h10-candidate": "a" * 32, "X-Fixture": "preserved"}}
        provider = {"config": {"defaultModelSelection": {"providerId": "fixture"},
                               "providerConfigRules": {"providerRules": [
                                   {"providerId": "fixture", "config": {"api": api}},
                               ]}}}
        env_name = "ZCODE_PERSONAL_PROVIDER_CONFIG_FILE"
        inherited = {env_name: str(source)}
        source.write_bytes(encode(provider))
        env = launch_environment(self.plan, inherited)
        launched = Path(env[env_name])
        self.assertNotEqual(launched, source)
        self.assertEqual(source.read_bytes(), encode(provider))
        self.assertEqual(launched.stat().st_mode & 0o777, 0o600)
        headers = json.loads(launched.read_bytes())["config"]["providerConfigRules"]["providerRules"][0]["config"]["api"]["headers"]
        token = headers["X-Humaux-H10-Candidate"]
        self.assertRegex(token, r"^[0-9a-f]{32}$")
        self.assertEqual(headers, {"X-Humaux-H10-Candidate": token, "X-Fixture": "preserved"})
        with patch.dict(os.environ, inherited, clear=True), self.assertRaisesRegex(Refused, "missing launcher provider"):
            session_start(event, self.plan, None)
        self.assert_hook_binding(event, env, token,
                                 "<system-reminder>\nSessionStart hook additional context: \n#1\n",
                                 "\n</system-reminder>")

    @unittest.skipIf(sys.version_info < (3, 11), "Kimi binding uses the standard TOML parser")
    def test_kimi_launcher_replaces_user_header_in_private_config(self):
        import tomllib

        self.plan.update(host="H-12", host_build="2.9.0")
        event = {"hook_event_name": "SessionStart", "session_id": str(uuid4()), "source": "startup"}
        source = self.root / "config.toml"
        source.touch(mode=0o600)
        config = ('[providers.fixture]\ntype="openai"\nbase_url="http://127.0.0.1:8123/v1"\n'
                  'custom_headers = { "X-Humaux-H12-Launch" = "user-value", "X-Fixture" = "preserved" }\n'
                  '[models.fixture]\nprovider="fixture"\n')
        source.write_text(config.replace("127.0.0.1", "example.invalid"))
        inherited = {"KIMI_CODE_HOME": str(self.root)}
        with self.assertRaisesRegex(Refused, "isolated loopback"):
            launch_environment(self.plan, inherited)
        source.write_text(config)
        with patch("session_start.tomllib", None), self.assertRaisesRegex(Refused, "Python 3.11"):
            launch_environment(self.plan, inherited)
        env = launch_environment(self.plan, inherited)
        launched = Path(env["KIMI_CODE_HOME"]) / "config.toml"
        self.assertEqual(source.read_text(), config)
        self.assertEqual(launched.stat().st_mode & 0o777, 0o600)
        self.assertEqual(launched.parent.stat().st_mode & 0o777, 0o700)
        headers = tomllib.loads(launched.read_text())["providers"]["fixture"]["custom_headers"]
        token = headers["X-Humaux-H12-Launch"]
        self.assertRegex(token, r"^[0-9a-f]{32}$")
        self.assertEqual(headers, {"X-Humaux-H12-Launch": token, "X-Fixture": "preserved"})
        with patch.dict(os.environ, inherited, clear=True), self.assertRaisesRegex(Refused, "missing launcher provider"):
            session_start(event, self.plan, None)
        self.assert_hook_binding(event, env, token, '<hook_result hook_event="SessionStart">\n', "\n</hook_result>")

    def test_opencode_launcher_replaces_user_header_in_private_config(self):
        self.plan.update(host="H-08", host_build="2.4.4")
        event = {"hook_event_name": "SessionStart", "session_id": str(uuid4()), "source": "startup"}
        source = self.root / "opencode.json"
        source.touch(mode=0o600)
        provider = {"package": "@opencode/ai/providers/openai-compatible",
                    "settings": {"baseURL": "http://127.0.0.1:8123/v1"},
                    "headers": {"x-humaux-h08-launch": "user-value", "X-Fixture": "preserved"}}
        config = {"model": "local/fixture", "small_model": "local/fixture", "providers": {"local": provider}}
        source.write_bytes(encode(config))
        inherited = {"OPENCODE_CONFIG": str(source), "OPENCODE_CONFIG_PROJECT_DISABLE": "0"}
        env = launch_environment(self.plan, inherited)
        self.assertEqual(env.get("OPENCODE_CONFIG_PROJECT_DISABLE"), "1")
        launched = Path(env["OPENCODE_CONFIG"])
        self.assertEqual(source.read_bytes(), encode(config))
        self.assertEqual(launched.stat().st_mode & 0o777, 0o600)
        headers = json.loads(launched.read_bytes())["providers"]["local"]["headers"]
        token = headers["X-Humaux-H08-Launch"]
        self.assertRegex(token, r"^[0-9a-f]{32}$")
        self.assertEqual(headers, {"X-Humaux-H08-Launch": token, "X-Fixture": "preserved"})
        with patch.dict(os.environ, inherited, clear=True), self.assertRaisesRegex(Refused, "missing launcher provider"):
            session_start(event, self.plan, None)
        self.assert_hook_binding(event, env, token, "", "")


class GeminiHookFrames(unittest.TestCase):
    def test_gemini_native_hook_output(self):
        context = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        wire, model = hook_frames("H-03", context)
        self.assertEqual(json.loads(wire), {"hookSpecificOutput": {
            "hookEventName": "SessionStart", "additionalContext": context,
        }})
        self.assertEqual(model, b"<hook_context>\n&lt;humaux-reference-data&gt;\n{}\n"
                                b"&lt;/humaux-reference-data&gt;\n</hook_context>")

    def test_antigravity_native_hook_output(self):
        context = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        wire, model = hook_frames("H-04", context)
        self.assertEqual(json.loads(wire), {"injectSteps": [{"userMessage": context}]})
        self.assertTrue(model.startswith(f"<USER_REQUEST>\n{context}\n</USER_REQUEST>".encode()))

    def test_antigravity_resume_and_pre_invocation_do_not_read(self):
        with tempfile.TemporaryDirectory() as root:
            conversation = str(uuid4())
            plan = {"host": "H-04", "host_build": "1.5.24", "endpoint": "unused",
                    "claim": {"session_id": str(uuid4())},
                    "receipt_path": str(Path(root) / "hooks.jsonl")}
            event = {"hookEventName": "SessionStart", "conversationId": conversation}
            with patch("session_start.start", return_value=(None, {"status": "no_hits"})) as start:
                _, receipt = session_start(event, plan, None)
                self.assertEqual(receipt["host_session_sha256"], digest(conversation.encode()))
                self.assertEqual(receipt["source"], "startup")
                Path(plan["receipt_path"] + ".registration-" + digest(conversation.encode())).touch()
                wire, resumed = session_start(event, plan, None)
                self.assertEqual((wire, resumed["status"]), (None, "event_omitted"))
                with self.assertRaisesRegex(Refused, "unsupported session event"):
                    session_start({**event, "hookEventName": "PreInvocation"}, plan, None)
                start.assert_called_once()


class ChatHookFrames(unittest.TestCase):
    def assert_native_hook(self, host):
        context = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        wire, model = hook_frames(host, context)
        self.assertEqual(json.loads(wire), {"hookSpecificOutput": {
            "hookEventName": "SessionStart", "additionalContext": context,
        }})
        self.assertEqual(json.loads(model), {
            "role": "developer", "content": [{"type": "text", "text": context}],
        })

    def test_qwen_native_hook_output(self):
        self.assert_native_hook("H-14")

    def test_codebuddy_native_hook_output(self):
        self.assert_native_hook("H-11")

    def test_kimi_native_hook_output(self):
        self.assert_native_hook("H-12")

    def test_zcode_native_hook_output(self):
        context = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        wire, model = hook_frames("H-10", context)
        self.assertEqual(json.loads(wire), {"hookSpecificOutput": {
            "hookEventName": "SessionStart", "additionalContext": context,
        }})
        self.assertEqual(model.decode(), "<system-reminder>\nSessionStart hook additional context: "
                                         f"\n#1\n{context}\n</system-reminder>")

    def test_grok_explicit_mode_refuses_native_hook_output(self):
        with self.assertRaisesRegex(Refused, "unsupported startup host"):
            hook_frames("H-07", "synthetic context")
        with self.assertRaisesRegex(Refused, "unsupported session event"):
            session_start({"hook_event_name": "SessionStart"}, {"host": "H-07"}, None)
