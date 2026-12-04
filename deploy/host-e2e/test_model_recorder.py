import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from uuid import uuid4

from model_recorder import CHAT, MESSAGES, RESPONSES, Recorder, read_scenario, startup_delivery


SCENARIO = Path(__file__).with_name("model-scenario.json")
CODEX_REQUEST = Path(__file__).with_name("codex-0.169.0-responses.json")
RESULT = "synthetic context result"


def post(server, path, request):
    raw = (json.dumps(request, indent=2) + "\n").encode()
    client = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        client.request("POST", path, raw, {
            "Content-Type": "application/json", "aUtHoRiZaTiOn": "Bearer fixture",
            "X-Api-Key": "fixture", "Cookie": "fixture", "X-fixture": "preserved",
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

    def test_omitting_tool_call_fails_second_turn_evidence(self):
        scenario = read_scenario(SCENARIO)
        del scenario["tool"]
        for path in (MESSAGES, RESPONSES, CHAT):
            with self.subTest(path=path):
                with self.assertRaisesRegex(AssertionError, "missing second model request with tool result"):
                    self.exchange(path, True, scenario)


if __name__ == "__main__":
    unittest.main()
