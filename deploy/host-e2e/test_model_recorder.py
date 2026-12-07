from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from lookup_witness import codex_result
from model_recorder import CHAT, HOSTS, MESSAGES, RESPONSES, Recorder, read_scenario, startup_delivery, startup_frames


SCENARIO = Path(__file__).with_name("model-scenario.json")
CODEX_REQUEST = Path(__file__).with_name("codex-0.169.0-responses.json")
RESULT = "synthetic context result"
GEMINI_PATH = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"


class LookupWitnessTests(unittest.TestCase):
    def test_codex_result_preserves_tool_text_across_observed_wrappers(self):
        body = '{"items":[{"verification":"未核验"}]}'
        for heading in ("", "Output:\n"):
            with self.subTest(heading=heading):
                self.assertEqual(codex_result(f"Wall time: 0.0885 seconds\n{heading}{body}"), body)
        with self.assertRaisesRegex(ValueError, "Unrecognized Codex tool result wrapper"):
            codex_result(f"Wall time: 0.0885 seconds\n{body}\nextra")


def post(server, path, request, headers=None):
    raw = request if isinstance(request, bytes) else (json.dumps(request, indent=2) + "\n").encode()
    client = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        client.request("POST", path, raw, {
            "Content-Type": "application/json", "aUtHoRiZaTiOn": "Bearer fixture",
            "X-Api-Key": "fixture", "X-Goog-Api-Key": "fixture", "Cookie": "fixture",
            "X-fixture": "preserved", **(headers or {}),
        })
        reply = client.getresponse()
        status, media, data = reply.status, reply.getheader("Content-Type"), reply.read()
        return raw, status, media, data
    finally:
        client.close()


def first_request(path, stream, name, marker):
    schema = {"type": "object", "properties": {"action": {"type": "string"}}}
    fn = {"name": name, "description": "Read synthetic context", "parameters": schema}
    user = {"role": "user", "content": "Use the fixture context tool."}
    common = {"model": "host-recorder", "stream": stream}
    if path == MESSAGES:
        return {**common, "system": [{"type": "text", "text": marker}], "max_tokens": 64,
                "messages": [user], "tools": [{"name": name, "input_schema": schema}]}
    if path == RESPONSES:
        return {**common, "instructions": marker, "input": [user],
                "tools": [{"type": "function", **fn}]}
    return {**common, "messages": [{"role": "system", "content": marker}, user],
            "tools": [{"type": "function", "function": fn}]}


def response_output(path, stream, data):
    if not stream:
        body = json.loads(data)
        if path == MESSAGES:
            block = body["content"][0]
            expected = "tool_use" if block["type"] == "tool_use" else "end_turn"
            assert body["stop_reason"] == expected, (body["stop_reason"], expected)
            return block
        if path == RESPONSES:
            return body["output"][0]
        choice = body["choices"][0]
        message = choice["message"]
        expected = "tool_calls" if message.get("tool_calls") else "stop"
        assert choice["finish_reason"] == expected, (choice["finish_reason"], expected)
        return message
    lines = [line[6:] for line in data.decode().splitlines() if line.startswith("data: ")]
    frames = [json.loads(line) for line in lines if line != "[DONE]"]
    if path == MESSAGES:
        assert frames[0]["type"] == "message_start" and frames[-1]["type"] == "message_stop"
        block = frames[1]["content_block"]
        delta = frames[2]["delta"]
        reason = frames[-2]["delta"]["stop_reason"]
        expected = "tool_use" if block["type"] == "tool_use" else "end_turn"
        assert reason == expected, (reason, expected)
        if block["type"] == "tool_use":
            return {**block, "input": json.loads(delta["partial_json"])}
        return {**block, "text": delta["text"]}
    if path == RESPONSES:
        assert frames[0]["type"] == "response.created" and frames[-1]["type"] == "response.completed"
        item = next(frame["item"] for frame in frames if frame["type"] == "response.output_item.done")
        assert item == frames[-1]["response"]["output"][0]
        if item["type"] == "function_call":
            assert item["arguments"] == "".join(
                frame["delta"] for frame in frames if frame["type"] == "response.function_call_arguments.delta"
            )
        return item
    assert lines[-1] == "[DONE]"
    delta = frames[1]["choices"][0]["delta"]
    reason = frames[-2]["choices"][0]["finish_reason"]
    expected = "tool_calls" if delta.get("tool_calls") else "stop"
    assert reason == expected, (reason, expected)
    if "tool_calls" in delta:
        del delta["tool_calls"][0]["index"]
    return {"role": "assistant", "content": None, **delta}


def follow_up(path, request, output):
    if path == MESSAGES and output["type"] == "tool_use":
        return {**request, "messages": [*request["messages"],
                {"role": "assistant", "content": [output]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": output["id"],
                                               "content": RESULT}]}]}
    if path == RESPONSES and output["type"] == "function_call":
        result = [{"type": "input_text", "text": RESULT}] if "namespace" in output else RESULT
        return {**request, "input": [*request["input"], output,
                {"type": "function_call_output", "call_id": output["call_id"], "output": result}]}
    if path == CHAT and output.get("tool_calls"):
        return {**request, "messages": [*request["messages"], output,
                {"role": "tool", "tool_call_id": output["tool_calls"][0]["id"], "content": RESULT}]}
    return None


class RecorderTest(unittest.TestCase):
    def exchange(self, path, stream, scenario, *, codex_namespace=False):
        marker = f"additionalContext:{uuid4().hex}"
        if codex_namespace:
            request = json.loads(CODEX_REQUEST.read_text())
            request["stream"] = stream
            request["input"].insert(0, {"type": "message", "role": "developer",
                                        "content": [{"type": "input_text", "text": marker}]})
        else:
            request = first_request(path, stream, "mcp__humaux__context", marker)
        with TemporaryDirectory() as root:
            evidence = Path(root) / "evidence"
            with Recorder(0, evidence, scenario) as server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    if path == MESSAGES:
                        _, status, _, _ = post(server, path + "/count_tokens?beta=true", request)
                        self.assertEqual(status, 200)
                    raw, status, media, data = post(server, path, request)
                    self.assertEqual(status, 200, data)
                    self.assertEqual(media, "text/event-stream" if stream else "application/json")
                    output = response_output(path, stream, data)
                    next_request = follow_up(path, request, output)
                    if next_request is not None:
                        second_raw, status, media, data = post(server, path, next_request)
                        self.assertEqual(status, 200, data)
                        self.assertEqual(media, "text/event-stream" if stream else "application/json")
                        final = response_output(path, stream, data)
                        self.assertFalse(follow_up(path, next_request, final), "Tool repeated in final reply")
                        self.assertIn(scenario["text"], json.dumps(final))
                finally:
                    server.shutdown()
                    thread.join()
            records = [(p, json.loads(p.read_text())) for p in sorted(evidence.glob("*.json"))]
            turns = [(p, meta) for p, meta in records if meta["turn"] is not None]
            self.assertEqual(len(records), len(turns) + (path == MESSAGES))
            self.assertEqual(turns[0][1]["turn"], 1)
            first_path, first = turns[0]
            recorded = first_path.with_suffix(".body").read_bytes()
            self.assertEqual(recorded, raw)
            parsed = json.loads(recorded)
            model_input = {MESSAGES: lambda: parsed["system"][0]["text"],
                           RESPONSES: lambda: (parsed["input"][0]["content"][0]["text"] if codex_namespace
                                               else parsed["instructions"]),
                           CHAT: lambda: parsed["messages"][0]["content"]}[path]()
            self.assertEqual(model_input, marker)
            self.assertEqual(first["body_sha256"], hashlib.sha256(raw).hexdigest())
            headers = {name.lower(): value for name, value in first["headers"]}
            self.assertEqual(headers["x-fixture"], "preserved")
            self.assertTrue({"authorization", "x-api-key", "cookie"}.isdisjoint(headers))

            self.assertEqual(len(turns), 2, "missing second model request with tool result")
            second_path, second = turns[1]
            self.assertEqual(second["turn"], 2)
            recorded = second_path.with_suffix(".body").read_bytes()
            self.assertEqual(recorded, second_raw)
            second_request = json.loads(recorded)
            if path == MESSAGES:
                returned = second_request["messages"][-1]["content"][0]
                self.assertEqual(returned["tool_use_id"], output["id"])
                self.assertEqual(returned["content"], RESULT)
            elif path == RESPONSES:
                returned = second_request["input"][-1]
                self.assertEqual(returned["call_id"], output["call_id"])
                expected = [{"type": "input_text", "text": RESULT}] if codex_namespace else RESULT
                self.assertEqual(returned["output"], expected)
            else:
                returned = second_request["messages"][-1]
                self.assertEqual(returned["tool_call_id"], output["tool_calls"][0]["id"])
                self.assertEqual(returned["content"], RESULT)
            if codex_namespace:
                self.assertEqual(output["namespace"], "mcp__humaux")
                self.assertEqual(output["name"], "context")
                self.assertEqual(json.loads(output["arguments"]), scenario["tool"]["arguments"])
            else:
                self.assertIn(scenario["tool"]["name"], json.dumps(output))
                self.assertIn("assemble", json.dumps(output))

    def test_protocols(self):
        for path in (MESSAGES, RESPONSES, CHAT):
            for stream in (False, True):
                with self.subTest(path=path, stream=stream):
                    self.exchange(path, stream, read_scenario(SCENARIO))

    def test_codex_0169_namespace_tool(self):
        for stream in (False, True):
            with self.subTest(stream=stream):
                self.exchange(RESPONSES, stream, read_scenario(SCENARIO), codex_namespace=True)

    def test_startup_delivery_uses_first_effective_input(self):
        frame = '\n<humaux-reference-data>\n{"items":[{"content":"synthetic-e3"}]}\n</humaux-reference-data>\n'
        item = {"type": "message", "role": "developer",
                "content": [{"type": "input_text", "text": frame}]}
        session = "0194f207-f27e-7170-8b42-777000000001"
        session_hash = hashlib.sha256(session.encode()).hexdigest()
        clean = {
            "host": "H-02", "host_session_sha256": session_hash, "source": "startup",
            "launch_sha256": hashlib.sha256(b"launch").hexdigest(),
            "status": "included", "hook_finished_unix_ns": 1, "sequence": 37,
            "additional_context_sha256": hashlib.sha256(frame.encode()).hexdigest(),
        }
        resume = {
            "host": "H-02", "host_session_sha256": session_hash, "source": "resume",
            "launch_sha256": clean["launch_sha256"],
            "status": "event_omitted", "hook_finished_unix_ns": 2,
        }
        revoked = {**resume, "source": "startup", "status": "http_refused", "http_status": 401}
        retired = {"hook_event_name": "SessionEnd", "status": "retired", "hook_finished_unix_ns": 3}
        cases = [
            ("clean", [clean], [item], session, "observed"),
            ("wrong role", [clean], [{**item, "role": "user"}], session, "mismatch"),
            ("wrong session", [clean], [item], "other-session", "unknown_hook"),
            ("missing session", [clean], [item], None, "unknown_hook"),
            ("no history", [resume], [], session, "unknown_hook"),
            ("foreign history", [{**clean, "host_session_sha256": "other"}, resume], [], session, "unknown_hook"),
            ("unobserved history", [clean, resume], [], session, "unknown_hook"),
            ("missing sequence", [{**clean, "sequence": None}], [item], session, "unknown_hook"),
            ("ambiguous sequence", [clean, {**clean, "sequence": 38}], [item], session, "unknown_hook"),
            ("resume", [clean, retired, resume], [item], session, "resume_no_reinjection"),
            ("duplicate frame", [clean, resume], [item, item], session, "unexpected_frame"),
            ("revoked", [revoked], [], session, "withheld"),
        ]
        for label, hooks, input_items, request_session, expected in cases:
            with self.subTest(case=label), TemporaryDirectory() as root:
                receipts = Path(root) / "hooks.jsonl"
                request = {"model": "host-recorder", "input": input_items, "metadata": {"hook_ack": frame}}
                if request_session is not None:
                    request["prompt_cache_key"] = request_session
                if label in ("resume", "duplicate frame"):
                    receipts.write_text(json.dumps(clean) + "\n")
                    delivery = startup_delivery(receipts, {**request, "input": [item]}, 1)
                    self.assertEqual(delivery["status"], "observed")
                receipts.write_text("".join(json.dumps(event) + "\n" for event in hooks))
                evidence = Path(root) / "requests"
                with Recorder(0, evidence, {"text": "done"}, receipts) as server:
                    thread = Thread(target=server.serve_forever)
                    thread.start()
                    try:
                        raw, status, _, _ = post(server, RESPONSES, request)
                        self.assertEqual(status, 200)
                        _, status, _, _ = post(server, RESPONSES, {**request, "input": [item]})
                        self.assertEqual(status, 200)
                    finally:
                        server.shutdown()
                        thread.join()
                first = json.loads((evidence / "0001.json").read_text())
                self.assertEqual(first["request_id"], "0001")
                self.assertEqual(first["startup_delivery"]["status"], expected)
                self.assertEqual(first["body_sha256"], hashlib.sha256(raw).hexdigest())
                second = json.loads((evidence / "0002.json").read_text())
                self.assertNotIn("startup_delivery", second)
                if label == "clean":
                    self.assertEqual(first["startup_delivery"]["sequence"], 37)
                    self.assertEqual(startup_delivery(receipts, request, 5)["status"], "reused_hook")
                    self.assertEqual(startup_delivery(receipts, request, 5, protocol=CHAT)["status"],
                                     "unknown_hook")

    def test_messages_registered_witness_does_not_bind_without_session(self):
        frame = '\n<humaux-reference-data>\n{"items":[]}\n</humaux-reference-data>\n'
        sha = hashlib.sha256(frame.encode()).hexdigest()
        request = {"messages": [], "system": [{"type": "text",
                   "text": f"<system-reminder>\n{frame}\n</system-reminder>"}],
                   "prompt_cache_key": "synthetic-session"}
        self.assertEqual(list(startup_frames(request, HOSTS["H-01"]["witness"])), [
            {"message": 0, "part": 0, "role": "system", "sha256": sha},
        ])
        with TemporaryDirectory() as root:
            receipts = Path(root) / "hooks.jsonl"
            receipts.write_text(json.dumps({
                "host": "H-01", "source": "startup", "status": "included", "sequence": 37,
                "host_session_sha256": hashlib.sha256(b"synthetic-session").hexdigest(),
                "hook_finished_unix_ns": 1, "additional_context_sha256": sha,
            }) + "\n")
            self.assertEqual(startup_delivery(receipts, request, 5, protocol=MESSAGES),
                             {"status": "unknown_hook"})

    def test_omitting_tool_call_fails_second_turn_evidence(self):
        scenario = read_scenario(SCENARIO)
        del scenario["tool"]
        for path in (MESSAGES, RESPONSES, CHAT):
            with self.subTest(path=path):
                with self.assertRaisesRegex(AssertionError, "missing second model request with tool result"):
                    self.exchange(path, True, scenario)


class GeminiRecorderTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.evidence = Path(work.name) / "model"
        self.receipts = Path(work.name) / "hooks.jsonl"
        self.scenario = read_scenario(SCENARIO)
        self.server = Recorder(0, self.evidence, self.scenario, self.receipts)
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.tool = self.scenario["tool"]
        self.request = {
            "contents": [{"role": "user", "parts": [{"text": "synthetic prompt"}]}],
            "tools": [{"functionDeclarations": [{"name": self.tool["name"]}]}],
        }

    def first_call(self):
        _, status, media, data = post(self.server, GEMINI_PATH, self.request)
        self.assertEqual(status, 200, data)
        self.assertEqual(media, "text/event-stream")
        (event,) = data.decode().removesuffix("\n\n").split("\n\n")
        self.assertTrue(event.startswith("data: "))
        (candidate,) = json.loads(event[6:])["candidates"]
        self.assertEqual(candidate["content"]["role"], "model")
        self.assertEqual(candidate["finishReason"], "STOP")
        return candidate["content"]["parts"][0]["functionCall"]

    def follow_up(self, call, **changes):
        result = {"name": call["name"], "id": call["id"], "response": {"result": RESULT}}
        return {**self.request, "contents": [
            *self.request["contents"],
            {"role": "model", "parts": [{"functionCall": call}]},
            {"role": "user", "parts": [{"functionResponse": {**result, **changes}}]},
        ]}

    def test_gemini_sse_tool(self):
        call = self.first_call()
        self.assertEqual(call["name"], self.tool["name"])
        self.assertEqual(call["args"], self.tool["arguments"])

    def test_gemini_only_observed_sse_route(self):
        route = GEMINI_PATH.split(":")[0]
        for suffix in (":generateContent", ":countTokens", ":streamGenerateContent",
                       ":streamGenerateContent?alt=sse&alt=json"):
            with self.subTest(suffix=suffix):
                _, status, _, _ = post(self.server, route + suffix, self.request)
                self.assertEqual(status, 404)

    def test_gemini_missing_catalog_tool(self):
        request = {**self.request, "tools": [
            {"name": self.tool["name"], "functionDeclarations": [{"name": "different_tool"}]},
        ]}
        _, status, _, _ = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 422)
        self.assertTrue((self.evidence / "0001.body").is_file())

    def test_gemini_function_response(self):
        call = self.first_call()
        raw, status, media, data = post(self.server, GEMINI_PATH, self.follow_up(call))
        self.assertEqual(status, 200, data)
        self.assertEqual(media, "text/event-stream")
        final = json.loads(data.decode().strip()[6:])["candidates"][0]["content"]["parts"]
        self.assertEqual(final, [{"text": self.scenario["text"]}])
        self.assertEqual((self.evidence / "0002.body").read_bytes(), raw)
        self.assertEqual(json.loads(raw)["contents"][-1]["parts"][0]["functionResponse"]["response"],
                         {"result": RESULT})

    def test_gemini_rejects_missing_function_response(self):
        self.first_call()
        _, status, _, _ = post(self.server, GEMINI_PATH, self.request)
        self.assertEqual(status, 422)

    def test_gemini_rejects_wrong_function_response_name(self):
        call = self.first_call()
        _, status, _, _ = post(self.server, GEMINI_PATH, self.follow_up(call, name="wrong_tool"))
        self.assertEqual(status, 422)

    def test_gemini_rejects_wrong_function_response_id(self):
        call = self.first_call()
        _, status, _, _ = post(self.server, GEMINI_PATH, self.follow_up(call, id="wrong-id"))
        self.assertEqual(status, 422)

    def test_gemini_rejects_nonobject_function_response(self):
        call = self.first_call()
        _, status, _, _ = post(self.server, GEMINI_PATH, self.follow_up(call, response=RESULT))
        self.assertEqual(status, 422)

    def test_gemini_rejects_duplicate_function_response(self):
        request = self.follow_up(self.first_call())
        parts = request["contents"][-1]["parts"]
        parts.append(parts[0])
        _, status, _, _ = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 422)

    def test_gemini_rejects_function_response_in_model_role(self):
        request = self.follow_up(self.first_call())
        request["contents"][-1]["role"] = "model"
        _, status, _, _ = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 422)

    def test_gemini_h04_accepts_function_response_in_model_role(self):
        self.scenario["host"] = "H-04"
        request = self.follow_up(self.first_call())
        request["contents"][-1]["role"] = "model"
        _, status, _, data = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 200, data)

    def test_gemini_h03_rejects_function_response_in_model_role(self):
        self.scenario["host"] = "H-03"
        request = self.follow_up(self.first_call())
        request["contents"][-1]["role"] = "model"
        _, status, _, _ = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 422)

    def test_gemini_rejects_function_response_in_earlier_content(self):
        request = self.follow_up(self.first_call())
        request["contents"].append(self.request["contents"][0])
        _, status, _, _ = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 422)

    def startup_request(self, *, session="synthetic-session", sequence=37, duplicate=False):
        frame = '\n<humaux-reference-data>\n{"items":[]}\n</humaux-reference-data>\n'
        model_text = '<hook_context>\n&lt;humaux-reference-data&gt;\n{"items":[]}\n&lt;/humaux-reference-data&gt;\n</hook_context>'
        sha = hashlib.sha256(model_text.encode()).hexdigest()
        self.receipts.write_text(json.dumps({
            "host": "H-03", "source": "startup", "status": "included", "sequence": 37,
            "host_session_sha256": hashlib.sha256(b"synthetic-session").hexdigest(),
            "hook_finished_unix_ns": 1, "additional_context_sha256": hashlib.sha256(frame.encode()).hexdigest(),
            "model_template_sha256": sha,
        }) + "\n")
        context = {"text": model_text}
        request = {**self.request, "prompt_cache_key": session, "sequence": sequence,
                   "contents": [{"role": "user", "parts": [
                       {"text": f"<hook_context>{frame}</hook_context>"},
                       {"text": model_text + "\n\nsynthetic prompt"},
                   ]}]}
        if duplicate:
            request["systemInstruction"] = {"parts": [{"text": "system"}, context]}
        return request, sha

    def test_gemini_startup_locations_and_redaction(self):
        request, sha = self.startup_request(duplicate=True)
        request["contents"].insert(0, {"role": "model", "parts": [{"text": "prior"}]})
        raw, status, _, data = post(self.server, GEMINI_PATH + "&key=synthetic-secret", request)
        self.assertEqual(status, 200, data)
        archive = json.loads((self.evidence / "0001.json").read_text())
        self.assertEqual(archive["target"], GEMINI_PATH)
        self.assertNotIn("x-goog-api-key", {key.lower() for key, _ in archive["headers"]})
        self.assertEqual(archive["body_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(archive["startup_delivery"]["frames"], [
            {"field": "systemInstruction", "part": 1, "role": "system", "sha256": sha},
            {"field": "contents", "message": 1, "part": 1, "role": "user", "sha256": sha},
        ])

    def assert_unbound(self, request, expected_reason):
        _, status, _, data = post(self.server, GEMINI_PATH, request)
        self.assertEqual(status, 200, data)
        delivery = json.loads((self.evidence / "0001.json").read_text())["startup_delivery"]
        self.assertEqual(delivery["status"], "unknown_hook")
        self.assertEqual(delivery["reason"], expected_reason)
        self.assertNotIn("sequence", delivery)
        self.assertFalse(list(self.receipts.parent.glob("*.observed")))

    def test_gemini_startup_matching_synthetic_fields_remain_unknown(self):
        request, _ = self.startup_request()
        self.assert_unbound(request, "unbound_session_sequence")

    def test_gemini_startup_wrong_session(self):
        request, _ = self.startup_request(session="other-session")
        self.assert_unbound(request, "unbound_session_sequence")

    def test_gemini_startup_wrong_sequence(self):
        request, _ = self.startup_request(sequence=38)
        self.assert_unbound(request, "unbound_session_sequence")

    def test_gemini_startup_duplicate_frame(self):
        request, _ = self.startup_request(duplicate=True)
        self.assert_unbound(request, "duplicate_frame")


class ChatStartupRecorderTest(unittest.TestCase):
    def record_first(self, host, *, session="synthetic-session", sequence=37, duplicate=False):
        frame = '\n<humaux-reference-data>\n{"items":[]}\n</humaux-reference-data>\n'
        sha = hashlib.sha256(frame.encode()).hexdigest()
        messages = [{"role": "system", "content": frame}, {"role": "user", "content": "synthetic prompt"}]
        if duplicate:
            messages.append({"role": "user", "content": [
                {"type": "text", "text": "fixture prefix"}, {"type": "text", "text": frame},
            ]})
        request = {"model": "host-recorder", "messages": messages,
                   "prompt_cache_key": session, "sequence": sequence}
        with TemporaryDirectory() as root:
            evidence = Path(root) / "model"
            receipts = Path(root) / "hooks.jsonl"
            receipts.write_text(json.dumps({
                "host": host, "hook_event_name": "SessionStart", "source": "startup", "status": "included",
                "sequence": 37, "host_session_sha256": hashlib.sha256(b"synthetic-session").hexdigest(),
                "hook_finished_unix_ns": 1, "additional_context_sha256": sha,
            }) + "\n")
            with Recorder(0, evidence, {"text": "synthetic reply"}, receipts) as server:
                thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    raw, status, _, data = post(server, CHAT, request)
                    self.assertEqual(status, 200, data)
                finally:
                    server.shutdown()
                    thread.join()
            archive = json.loads((evidence / "0001.json").read_text())
            self.assertEqual((archive["target"], archive["turn"]), ("/v1/chat/completions", 1))
            self.assertEqual(archive["body_sha256"], hashlib.sha256(raw).hexdigest())
            delivery = archive["startup_delivery"]
            self.assertNotIn("sequence", delivery)
            self.assertFalse(list(receipts.parent.glob("*.observed")))
        return delivery, sha

    def assert_first_witness(self, host):
        delivery, sha = self.record_first(host)
        self.assertEqual(delivery.get("frames"), [
            {"message": 0, "part": 0, "role": "system", "sha256": sha},
        ])
        self.assertEqual((delivery["status"], delivery["host"], delivery["reason"]),
                         ("unknown_hook", host, "unbound_session_sequence"))

    def assert_unbound(self, host):
        for label, changes, reason, positions in (
            ("wrong session", {"session": "other-session"}, "unbound_session_sequence", [(0, 0)]),
            ("wrong sequence", {"sequence": 38}, "unbound_session_sequence", [(0, 0)]),
            ("duplicate frame", {"duplicate": True}, "duplicate_frame", [(0, 0), (2, 1)]),
        ):
            with self.subTest(case=label):
                delivery, sha = self.record_first(host, **changes)
                self.assertEqual((delivery["status"], delivery["host"], delivery["reason"]),
                                 ("unknown_hook", host, reason))
                self.assertEqual([(frame["message"], frame["part"]) for frame in delivery["frames"]], positions)
                self.assertTrue(all(frame["sha256"] == sha for frame in delivery["frames"]))

    def test_qwen_first_chat_witness(self):
        self.assert_first_witness("H-14")

    def test_codebuddy_first_chat_witness(self):
        self.assert_first_witness("H-11")

    def test_kimi_first_chat_witness(self):
        self.assert_first_witness("H-12")

    def test_qwen_unbound_chat(self):
        self.assert_unbound("H-14")

    def test_codebuddy_unbound_chat(self):
        self.assert_unbound("H-11")

    def test_kimi_unbound_chat(self):
        self.assert_unbound("H-12")


class AdditionalHostRecorderTest(unittest.TestCase):
    frame = '\n<humaux-reference-data>\n{"items":[]}\n</humaux-reference-data>\n'

    def record(self, host, path, request, headers=None):
        with TemporaryDirectory() as root:
            evidence = Path(root) / "model"
            receipts = Path(root) / "hooks.jsonl"
            receipts.write_text(json.dumps({
                "host": host, "hook_event_name": "SessionStart", "source": "startup",
                "status": "included", "sequence": 37, "hook_finished_unix_ns": 1,
                "host_session_sha256": hashlib.sha256(b"synthetic-session").hexdigest(),
                "additional_context_sha256": hashlib.sha256(self.frame.encode()).hexdigest(),
            }) + "\n")
            with Recorder(0, evidence, {"text": "synthetic reply"}, receipts) as server:
                thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    body, status, _, data = post(server, path, request, headers)
                    self.assertEqual(status, 200, data)
                    _, status, _, data = post(server, path, request, headers)
                    self.assertEqual(status, 200, data)
                finally:
                    server.shutdown()
                    thread.join()
            first = json.loads((evidence / "0001.json").read_text())
            second = json.loads((evidence / "0002.json").read_text())
            self.assertEqual(first["body_sha256"], hashlib.sha256(body).hexdigest())
            self.assertNotIn("startup_delivery", second)
            self.assertFalse(list(receipts.parent.glob("*.observed")))
            return first["startup_delivery"]

    def zcode_request(self, duplicate, sequence):
        text = f"<system-reminder>\nSessionStart hook additional context: \n#1\n{self.frame}\n</system-reminder>"
        message = {"role": "user", "content": text}
        return {"model": "host-recorder", "sequence": sequence, "messages": [
            {"role": "system", "content": "base"}, message, {"role": "user", "content": "task"},
            *([message] if duplicate else []),
        ]}

    def antigravity_request(self, duplicate, sequence):
        text = (f"<USER_REQUEST>\n{self.frame}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\n"
                "The current local time is: 2026-12-04T08:25:14-08:00.\n</ADDITIONAL_METADATA>")
        message = {"role": "user", "parts": [{"text": text}]}
        return {"sequence": sequence, "contents": [
            {"role": "user", "parts": [{"text": "base"}]}, message,
            *([message] if duplicate else []),
        ]}

    def test_zcode_first_chat_witness(self):
        request = self.zcode_request(False, 37)
        delivery = self.record("H-10", CHAT, request, {"X-Session-ID": "synthetic-session"})
        self.assertEqual(delivery.get("frames"), [{
            "message": 1, "part": 0, "role": "user",
            "sha256": hashlib.sha256(self.frame.encode()).hexdigest(),
        }])
        self.assertEqual(delivery["status"], "unknown_hook")

    def test_antigravity_first_gemini_witness(self):
        request = self.antigravity_request(False, 37)
        delivery = self.record("H-04", GEMINI_PATH, request)
        self.assertEqual(delivery.get("frames"), [{
            "message": 1, "part": 0, "role": "user",
            "sha256": hashlib.sha256(self.frame.encode()).hexdigest(),
        }])
        self.assertEqual(delivery["status"], "unknown_hook")

    def test_grok_explicit_registration_ignores_native_witness(self):
        self.assertEqual(HOSTS.get("H-07", {}).get("mode"), "explicit")
        self.assertEqual(HOSTS["H-07"]["bind_candidate"], {"session_field": "x-grok-session-id"})
        for key in ("events", "output", "witness", "bind"):
            self.assertNotIn(key, HOSTS["H-07"])
        request = self.zcode_request(False, 37)
        delivery = self.record("H-07", CHAT, request, {"X-Grok-Session-Id": "synthetic-session"})
        self.assertEqual(delivery, {"status": "unknown_hook"})

    def test_opencode_native_header_cannot_bind_system_frame(self):
        host = HOSTS["H-08"]
        self.assertEqual(host["mode"], "extension")
        self.assertNotIn("session_field", host["bind"])
        request = {"model": "host-recorder", "messages": [
            {"role": "system", "content": "base\n" + self.frame},
            {"role": "user", "content": "task"},
        ]}
        delivery = self.record("H-08", CHAT, request, {"X-Opencode-Session-Id": "synthetic-session"})
        self.assertEqual(delivery, {
            "status": "unknown_hook", "host": "H-08", "reason": "unbound_session_sequence",
            "frames": [{"message": 0, "part": 0, "role": "system",
                        "sha256": hashlib.sha256(self.frame.encode()).hexdigest()}],
        })

    def test_new_hosts_reject_wrong_session_wrong_sequence_and_duplicate(self):
        hosts = (
            ("H-10", CHAT, self.zcode_request, "X-Session-ID"),
            ("H-04", GEMINI_PATH, self.antigravity_request, "X-Session-ID"),
            ("H-07", CHAT, self.zcode_request, "X-Grok-Session-Id"),
        )
        for host, path, request_factory, session_header in hosts:
            for label, session, sequence, duplicate in (
                ("wrong session", "other-session", 37, False),
                ("wrong sequence", "synthetic-session", 38, False),
                ("duplicate frame", "synthetic-session", 37, True),
            ):
                with self.subTest(host=host, case=label):
                    request = request_factory(duplicate, sequence)
                    request["prompt_cache_key"] = session
                    delivery = self.record(host, path, request, {session_header: session})
                    self.assertEqual(delivery["status"], "unknown_hook")
                    self.assertNotIn("sequence", delivery)
                    if host == "H-07":
                        self.assertEqual(delivery, {"status": "unknown_hook"})
                    else:
                        self.assertEqual(delivery["reason"],
                                         "duplicate_frame" if duplicate else "unbound_session_sequence")
                        self.assertEqual(len(delivery["frames"]), 2 if duplicate else 1)


class HeaderBindingTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.receipts = Path(work.name) / "hooks.jsonl"
        self.evidence = Path(work.name) / "model"
        self.token = uuid4().hex
        self.header = "X-Humaux-Launch"
        self.header_sha = self.sha(self.token)
        self.session = self.sha("native-session")
        self.launch = {"host": "H-03", "host_build": "fixture", "launch_sha256": self.sha("launch"),
                       "bind_header_sha256": self.header_sha}
        self.gemini_frame = ("<hook_context>\n&lt;humaux-reference-data&gt;\n{}\n"
                             "&lt;/humaux-reference-data&gt;\n</hook_context>")
        self.chat_frame = ('<system-reminder data-role="hook"><humaux-reference-data>\n{}\n'
                           '</humaux-reference-data></system-reminder>')

    @staticmethod
    def sha(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def write(self, suffix, value):
        path = self.receipts.with_name(self.receipts.name + suffix)
        path.touch(mode=0o600)
        path.write_text(json.dumps(value) + "\n")

    def register(self, *, issued=True, cross_session=False, **changes):
        if issued:
            self.write(".launch", self.launch)
        hook = {**self.launch, "hook_event_name": "SessionStart", "source": "startup", "status": "included",
                "host_session_sha256": self.session, "sequence": 37, "context_generation": 0,
                "bind_frame_sha256": self.sha(self.gemini_frame if self.launch["host"] == "H-03" else self.chat_frame),
                "hook_finished_unix_ns": time.time_ns(), "bind_expires_unix_ns": time.time_ns() + 60_000_000_000,
                **changes}
        self.write(".binding", hook)
        if cross_session:
            hook = {**hook, "host_session_sha256": self.sha("other-native-session")}
        self.write("", hook)
        return hook

    def gemini(self, text=None, *, role="user"):
        return {"contents": [
            {"role": "user", "parts": [{"text": "first user message"}]},
            {"role": role, "parts": [{"text": self.gemini_frame if text is None else text}]},
        ]}

    def gemini_binding(self):
        return GEMINI_PATH, self.gemini(self.gemini_frame + "\n\ntask"), self.sha(self.gemini_frame)

    def codebuddy_binding(self):
        self.launch["host"] = "H-11"
        request = {"model": "fixture", "messages": [
            {"role": "system", "content": "system"},
            {"role": "user", "content": [{"type": "text", "text": "first text block"},
                                         {"type": "text", "text": self.chat_frame}]},
        ]}
        return CHAT, request, self.sha(self.chat_frame)

    @contextmanager
    def running_recorder(self, *, bind=True, scenario=None):
        with Recorder(0, self.evidence, scenario or {"text": "synthetic"}, self.receipts,
                      bind_host=self.launch["host"] if bind else None) as server:
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
            worker.start()
            try:
                yield server
            finally:
                server.shutdown()
                worker.join()

    def record(self, *requests, token=None, path=GEMINI_PATH):
        with self.running_recorder() as server:
            for request in requests:
                _, status, _, reply = post(server, path, request, {self.header: token or self.token})
                self.assertEqual(status, 200, reply)
        return [json.loads(path.read_bytes()) for path in sorted(self.evidence.glob("*.json"))]

    def test_concurrent_identical_gemini_requests_keep_their_launch(self):
        path, request, frame_sha = self.gemini_binding()
        for swap in (True, False):
            with self.subTest(swap=swap), ExitStack() as stack:
                servers, tokens, receipts, hooks = [], [], [], []
                for sequence in (37, 38):
                    root = Path(stack.enter_context(TemporaryDirectory()))
                    self.receipts, self.evidence = root / "hooks.jsonl", root / "model"
                    token, session, launch = (uuid4().hex for _ in range(3))
                    self.launch.update(launch_sha256=self.sha(launch), bind_header_sha256=self.sha(token))
                    hooks.append(self.register(host_session_sha256=self.sha(session), sequence=sequence,
                                               bind_frame_sha256=frame_sha))
                    servers.append(stack.enter_context(self.running_recorder()))
                    receipts.append(self.receipts)
                    tokens.append(token)

                start = Barrier(2, timeout=5)

                def send(arm):
                    start.wait()
                    return post(servers[arm], path, request, {self.header: tokens[1 - arm if swap else arm]})

                with ThreadPoolExecutor(max_workers=2) as pool:
                    replies = list(pool.map(send, range(2)))
                self.assertEqual(replies[0][0], replies[1][0])
                for arm, (raw, status, media, reply) in enumerate(replies):
                    self.assertEqual((status, media), (200, "text/event-stream"), reply)
                    first_path, = servers[arm].evidence.glob("*.json")
                    first = json.loads(first_path.read_bytes())
                    delivery, hook = first["startup_delivery"], hooks[arm]
                    self.assertEqual(delivery["status"], "unknown_hook" if swap else "observed",
                                     f"exchanged launch token accepted on arm {arm}" if swap else f"arm {arm}")
                    self.assertEqual((first["turn"], first["body_sha256"]), (1, hashlib.sha256(raw).hexdigest()))
                    self.assertEqual(first["bind_header_sha256"], [self.sha(tokens[1 - arm if swap else arm])])
                    markers = list(receipts[arm].parent.glob("*.observed"))
                    if swap:
                        self.assertEqual(markers, [])
                    else:
                        keys = ("launch_sha256", "host_session_sha256", "sequence", "context_generation")
                        self.assertEqual(tuple(delivery[key] for key in keys), tuple(hook[key] for key in keys))
                        self.assertEqual([marker.name for marker in markers],
                                         [f"hooks.jsonl.{hook['host_session_sha256']}.{hook['sequence']}.observed"])

    def codex_binding(self):
        request = json.loads(CODEX_REQUEST.read_bytes())
        session = uuid4().hex
        frame = '\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n'
        item = {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": frame}]}
        self.write("", {"host": "H-02", "source": "startup", "status": "included", "sequence": 37,
                        "launch_sha256": self.launch["launch_sha256"], "host_session_sha256": self.sha(session),
                        "hook_finished_unix_ns": 1, "additional_context_sha256": self.sha(frame)})
        frameless = {**request, "prompt_cache_key": session}
        return frameless, {**frameless, "input": [item, *request["input"]]}

    def test_first_generation_failure_or_missing_frame_prevents_later_signature(self):
        cases = [(path, first) for path in (RESPONSES, GEMINI_PATH)
                 for first in ("malformed", "frameless", "clean")]
        cases.extend([(RESPONSES, "duplicate-field"), (RESPONSES, "generation-refused"),
                      (GEMINI_PATH, "unclassified-post"), (GEMINI_PATH, "other-model-protocol")])
        for path, first_kind in cases:
            with self.subTest(path=path, first=first_kind), TemporaryDirectory() as directory:
                root = Path(directory)
                self.receipts, self.evidence = root / "hooks.jsonl", root / "model"
                bind = path == GEMINI_PATH
                if bind:
                    self.register()
                    frameless, valid = self.gemini("task"), self.gemini()
                else:
                    frameless, valid = self.codex_binding()
                scenario = {"text": "synthetic"}
                first_path = path
                first, status, delivery = frameless, 200, "mismatch"
                if first_kind == "malformed":
                    first, status, delivery = b"{", 400, "unknown_hook"
                elif first_kind == "duplicate-field":
                    first = b'{"prompt_cache_key":"ambiguous",' + json.dumps(valid).encode()[1:]
                    status, delivery = 400, "unknown_hook"
                elif first_kind == "generation-refused":
                    scenario["tool"] = {"name": "absent_from_catalog", "arguments": {}}
                    status = 422
                elif first_kind == "unclassified-post":
                    first_path, status, delivery = "/unclassified", 404, "unknown_hook"
                elif first_kind == "other-model-protocol":
                    first_path, first, delivery = RESPONSES, {**valid, "model": "fixture"}, "unknown_hook"
                elif first_kind == "clean":
                    first, delivery = valid, "observed"
                headers = {self.header: self.token} if bind else None
                with self.running_recorder(bind=bind, scenario=scenario) as server:
                    client = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                    try:
                        client.request("GET", "/v1/models")
                        discovery = client.getresponse()
                        self.assertEqual(discovery.status, 200, discovery.read())
                    finally:
                        client.close()
                    _, first_status, _, reply = post(server, first_path, first, headers)
                    raw, second_status, media, second_reply = post(server, path, valid, headers)
                records = sorted(self.evidence.glob("*.json"))
                self.assertEqual(len(records), 3, "the first generation attempt must be recorded")
                auxiliary, attempt, later = (json.loads(p.read_bytes()) for p in records)
                self.assertNotIn("startup_delivery", later, "a later generation request received a startup signature")
                self.assertEqual(first_status, status, reply)
                self.assertEqual((second_status, media), (200, "text/event-stream"), second_reply)
                self.assertIsNone(auxiliary["turn"])
                self.assertNotIn("startup_delivery", auxiliary)
                self.assertEqual(attempt["startup_delivery"]["status"], delivery)
                self.assertEqual(later["body_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(len(list(root.glob("*.observed"))), int(first_kind == "clean"))

    def test_duplicate_launch_headers_cannot_be_resolved_by_the_next_request(self):
        self.register()
        with self.running_recorder() as server:
            headers = {self.header: self.token, self.header.lower(): self.token}
            self.assertEqual(post(server, GEMINI_PATH, self.gemini(), headers)[1], 200)
            self.assertEqual(post(server, GEMINI_PATH, self.gemini(), {self.header: self.token})[1], 200)
        first, second = (json.loads(p.read_bytes()) for p in sorted(self.evidence.glob("*.json")))
        self.assertEqual(first["bind_header_sha256"], [self.header_sha, self.header_sha])
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")
        self.assertNotIn("startup_delivery", second)
        self.assertFalse(list(self.receipts.parent.glob("*.observed")))

    def test_gemini_issued_first_request_is_observed_and_header_is_hashed(self):
        path, request, frame_sha = self.gemini_binding()
        self.register(bind_frame_sha256=frame_sha)
        first, = self.record(request, path=path)
        self.assert_observed_launch(first)
        self.assertFalse(list(self.evidence.glob("*.body")))

    def test_codebuddy_bound_after_pinned_auxiliary(self):
        path, task, frame_sha = self.codebuddy_binding()
        self.register(bind_frame_sha256=frame_sha)
        title = {"role": "system", "content": "synthetic title classifier"}
        aux = {"model": "fixture", "messages": [title, {"role": "user", "content": "<session>task</session>"}]}
        with patch.dict(HOSTS["H-11"]["bind"], auxiliary_system_sha256=[
            self.sha(json.dumps(title, ensure_ascii=False)),
        ]):
            background, business = self.record(aux, task, path=path)
        self.assertIsNone(background["turn"])
        self.assert_observed_launch(business)

    def antigravity_binding(self):
        self.launch.update(host="H-04", host_build="1.5.24")
        self.header = "X-Host-H04-Probe"
        frame = "<USER_REQUEST>\n\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n\n</USER_REQUEST>"
        tail = ("\n<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-04T08:25:14-08:00."
                "\n</ADDITIONAL_METADATA>")
        return GEMINI_PATH, {"contents": [
            {"role": "user", "parts": [{"text": "task"}]},
            {"role": "user", "parts": [{"text": frame + tail}]},
        ]}, self.sha(frame)

    def zcode_binding(self):
        self.launch.update(host="H-10", host_build="ZCode CLI 0.18.0")
        self.header = "X-Humaux-H10-Candidate"
        frame = ("<system-reminder>\nSessionStart hook additional context: \n#1\n"
                 "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n\n</system-reminder>")
        return CHAT, {"model": "fixture", "messages": [
            {"role": "system", "content": "base"},
            {"role": "user", "content": frame},
            *({"role": "user", "content": "other input"} for _ in range(4)),
            {"role": "user", "content": "task"},
        ]}, self.sha(frame)

    def kimi_binding(self):
        self.launch.update(host="H-12", host_build="2.9.0")
        self.header = "X-Humaux-H12-Launch"
        frame = ('<hook_result hook_event="SessionStart">\n'
                 '\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n\n</hook_result>')
        return CHAT, {"model": "fixture", "messages": [
            {"role": "system", "content": "instructions"},
            {"role": "user", "content": "initial context"},
            {"role": "user", "content": frame},
            {"role": "user", "content": "task"},
        ]}, self.sha(frame)

    def opencode_binding(self):
        self.launch.update(host="H-08", host_build="2.4.4")
        self.header = "X-Humaux-H08-Launch"
        frame = "\n<humaux-reference-data>\n{}\n</humaux-reference-data>\n"
        return CHAT, {"model": "fixture", "messages": [
            {"role": "system", "content": "instructions\n" + frame},
            {"role": "user", "content": "task"},
        ]}, self.sha(frame)

    def assert_observed_launch(self, first):
        delivery = first["startup_delivery"]
        self.assertEqual(delivery["status"], "observed")
        self.assertEqual((delivery["host_session_sha256"], delivery["sequence"], delivery["context_generation"]),
                         (self.session, 37, 0))
        self.assertEqual(first["bind_header_sha256"], [self.header_sha])
        self.assertNotIn(self.token, json.dumps(first))
        self.assertTrue(self.receipts.with_name(f"{self.receipts.name}.{self.session}.37.observed").is_file())

    def test_antigravity_gateway_issued_first_request_is_observed(self):
        path, request, frame_sha = self.antigravity_binding()
        self.register(bind_frame_sha256=frame_sha)
        first, = self.record(request, path=path)
        self.assert_observed_launch(first)

    def test_zcode_provider_issued_first_request_is_observed(self):
        path, request, frame_sha = self.zcode_binding()
        self.register(bind_frame_sha256=frame_sha)
        first, = self.record(request, path=path)
        self.assert_observed_launch(first)

    def test_kimi_provider_issued_first_request_is_observed(self):
        path, request, frame_sha = self.kimi_binding()
        self.register(bind_frame_sha256=frame_sha)
        first, = self.record(request, path=path)
        self.assert_observed_launch(first)

    def test_opencode_provider_issued_first_business_request_is_observed(self):
        path, request, frame_sha = self.opencode_binding()
        self.register(bind_frame_sha256=frame_sha)
        title = {"role": "system", "content": "synthetic OpenCode title generation"}
        title_prompt = ("Here is the first message of the conversation:\n\n<message>\ntask"
                        "\n</message>\n\nReply with only the title.")
        aux = {"model": "fixture", "messages": [title, {"role": "user", "content": title_prompt}]}
        with patch.dict(HOSTS["H-08"].get("bind", {}), auxiliary_system_sha256=[
            self.sha(json.dumps(title, ensure_ascii=False)),
        ]):
            background, business = self.record(aux, request, path=path)
        self.assertIsNone(background["turn"])
        self.assert_observed_launch(business)

    def test_matching_digest_one_index_away_is_mismatch(self):
        cases = (("H-03", self.gemini_binding, "message"), ("H-04", self.antigravity_binding, "message"),
                 ("H-10", self.zcode_binding, "message"), ("H-11", self.codebuddy_binding, "part"))
        for host, binding, axis in cases:
            with self.subTest(host=host), TemporaryDirectory() as root:
                self.receipts = Path(root) / "hooks.jsonl"
                self.evidence = Path(root) / "model"
                self.header = "X-Humaux-Launch"
                self.launch["host"] = host
                path, request, frame_sha = binding()
                self.register(bind_frame_sha256=frame_sha)
                bind = HOSTS[host]["bind"]
                position = bind["position"]
                with patch.dict(bind, position={**position, axis: position[axis] - 1}):
                    first, = self.record(request, path=path)
                delivery = first["startup_delivery"]
                self.assertEqual(delivery["status"], "mismatch")
                self.assertEqual(delivery["frames"], [{**position, "sha256": frame_sha}])
                self.assertFalse(list(self.receipts.parent.glob("*.observed")))

    def assert_unobserved_launch(self, binding, *, issued):
        path, request, frame_sha = binding()
        self.register(issued=issued, bind_frame_sha256=frame_sha)
        first, = self.record(request, path=path, token=uuid4().hex if issued else self.token)
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")
        self.assertFalse(list(self.receipts.parent.glob("*.observed")))

    def test_antigravity_gateway_rejects_wrong_identifier(self):
        self.assert_unobserved_launch(self.antigravity_binding, issued=True)

    def test_zcode_provider_rejects_wrong_identifier(self):
        self.assert_unobserved_launch(self.zcode_binding, issued=True)

    def test_antigravity_gateway_rejects_user_header_without_issuance(self):
        self.assert_unobserved_launch(self.antigravity_binding, issued=False)

    def test_zcode_provider_rejects_user_header_without_issuance(self):
        self.assert_unobserved_launch(self.zcode_binding, issued=False)

    def test_kimi_provider_rejects_wrong_identifier(self):
        self.assert_unobserved_launch(self.kimi_binding, issued=True)

    def test_kimi_provider_rejects_user_header_without_issuance(self):
        self.assert_unobserved_launch(self.kimi_binding, issued=False)

    def test_opencode_provider_rejects_wrong_identifier(self):
        self.assert_unobserved_launch(self.opencode_binding, issued=True)

    def test_opencode_provider_rejects_user_header_without_issuance(self):
        self.assert_unobserved_launch(self.opencode_binding, issued=False)

    def test_wrong_launch_identifier_is_rejected(self):
        self.register()
        first, = self.record(self.gemini(), token=uuid4().hex)
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_cross_session_receipt_is_rejected(self):
        self.register(cross_session=True)
        first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_frame_only_on_second_request_cannot_bind(self):
        self.register()
        first, second = self.record(self.gemini("task"), self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "mismatch")
        self.assertNotIn("startup_delivery", second)

    def test_duplicate_frame_in_first_request_is_rejected(self):
        self.register()
        first, = self.record(self.gemini(self.gemini_frame + "\n\n" + self.gemini_frame))
        self.assertEqual(first["startup_delivery"]["status"], "mismatch")

    def test_correct_frame_in_wrong_role_is_rejected(self):
        self.register()
        first, = self.record(self.gemini(role="model"))
        self.assertEqual(first["startup_delivery"]["status"], "mismatch")

    def test_correct_frame_in_wrong_position_is_rejected(self):
        self.register()
        first, = self.record(self.gemini("prefix\n" + self.gemini_frame))
        self.assertEqual(first["startup_delivery"]["status"], "mismatch")

    def test_frame_with_wrong_digest_is_rejected(self):
        self.register()
        first, = self.record(self.gemini(self.gemini_frame.replace("{}", '{"items":[]}')))
        self.assertEqual(first["startup_delivery"]["status"], "mismatch")

    def test_late_hook_receipt_is_rejected(self):
        received = time.time_ns()
        self.register(hook_finished_unix_ns=received + 1, bind_expires_unix_ns=received + 2)
        with patch("model_recorder.time.time_ns", return_value=received):
            first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_request_after_bind_expiry_is_rejected(self):
        received = time.time_ns()
        self.register(hook_finished_unix_ns=received - 2, bind_expires_unix_ns=received - 1)
        with patch("model_recorder.time.time_ns", return_value=received):
            first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_duplicate_hook_registration_is_rejected(self):
        self.register()
        hook = self.receipts.read_text()
        with self.receipts.open("a") as receipts:
            receipts.write(hook)
        first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_nonzero_context_generation_is_rejected(self):
        self.register(context_generation=1)
        first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_noninteger_context_generation_is_rejected(self):
        self.register(context_generation=False)
        first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")

    def test_user_header_without_issuance_is_rejected(self):
        self.register(issued=False)
        first, = self.record(self.gemini())
        self.assertEqual(first["startup_delivery"]["status"], "unknown_hook")


if __name__ == "__main__":
    unittest.main()
