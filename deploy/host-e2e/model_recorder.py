"""Record synthetic host model traffic and serve a scripted two-turn exchange."""

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4


MESSAGES = "/v1/messages"
RESPONSES = "/v1/responses"
CHAT = "/v1/chat/completions"
COUNT_TOKENS = MESSAGES + "/count_tokens"
GEMINI = "gemini-sse"
GEMINI_STREAM = re.compile(r"/v1beta/models/[a-zA-Z0-9_.-]+:streamGenerateContent")
MAX_BODY = 32 * 1024 * 1024
CREDENTIAL_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie"}
HOSTS = json.loads((Path(__file__).resolve().parents[2] / "config/startup_hosts.json").read_bytes())
REFERENCE_FRAME = re.compile(r"\n<humaux-reference-data>\n.*?\n</humaux-reference-data>\n", re.S)
ESCAPED_REFERENCE_FRAME = re.compile(r"\n&lt;humaux-reference-data&gt;\n[^\n]*\n&lt;/humaux-reference-data&gt;\n")


def gemini_parts(content):
    parts = content.get("parts") if isinstance(content, dict) else None
    return parts if isinstance(parts, list) else []


def escaped_startup_frames(request, witness):
    system, messages, parts = (witness[key] for key in ("system", "messages", "parts"))
    contents = request.get(messages)
    positions = [({"field": system, "role": "system"}, request.get(system))]
    if isinstance(contents, list):
        positions.extend(
            ({"field": messages, "message": index, "role": content.get("role")}, content)
            for index, content in enumerate(contents) if isinstance(content, dict)
        )
    tag = witness["wrapper"]
    prefix, suffix = f"<{tag}>", f"</{tag}>"
    for position, content in positions:
        blocks = content.get(parts) if isinstance(content, dict) else None
        for index, part in enumerate(blocks if isinstance(blocks, list) else []):
            value = part.get("text") if isinstance(part, dict) else None
            if not isinstance(value, str):
                continue
            for match in ESCAPED_REFERENCE_FRAME.finditer(value):
                start = match.start() - len(prefix)
                if start >= 0 and value.startswith(prefix, start) and value.startswith(suffix, match.end()):
                    frame = value[start:match.end() + len(suffix)]
                    yield {**position, "part": index, "sha256": hashlib.sha256(frame.encode()).hexdigest()}


def startup_frames(request, witness):
    if witness.get("escape_angles"):
        yield from escaped_startup_frames(request, witness)
        return
    messages = request.get(witness["messages"])
    part_key, text_type = witness["parts"], witness["text_type"]
    system = request.get(witness.get("system"))
    if isinstance(messages, list) and system:
        messages = [{"role": "system", part_key: system}, *messages]
    for index, message in enumerate(messages if isinstance(messages, list) else []):
        if not isinstance(message, dict):
            continue
        role, content = message.get("role"), message.get(part_key)
        if (("role" in witness and role != witness["role"])
                or ("message_type" in witness and message.get("type") != witness["message_type"])):
            continue
        if isinstance(content, str) and witness.get("string_content"):
            content = [{"type": text_type, "text": content}]
        for part, block in enumerate(content if isinstance(content, list) else []):
            if not isinstance(block, dict) or block.get("type") != text_type:
                continue
            text = block.get("text")
            if not isinstance(text, str):
                continue
            for match in REFERENCE_FRAME.finditer(text):
                frame = match.group()
                if wrapper := witness.get("wrapper"):
                    padding = witness.get("padding", "")
                    if f"<{wrapper}>{padding}{frame}{padding}</{wrapper}>" not in text:
                        continue
                yield {
                    "message": index, "part": part, "role": role,
                    "sha256": hashlib.sha256(frame.encode()).hexdigest(),
                }


def observation_path(receipts, session, sequence):
    if type(sequence) is not int or not 0 < sequence < 2**64:
        raise ValueError("missing startup sequence")
    return receipts.with_name(f"{receipts.name}.{session}.{sequence}.observed")


def unbound_delivery(host, witness, request):
    if not witness.get("record_unbound_frames"):
        return {"status": "unknown_hook"}
    frames = list(startup_frames(request, witness))
    return {"status": "unknown_hook", "host": host, "frames": frames,
            "reason": "duplicate_frame" if len(frames) > 1 else "unbound_session_sequence"}


def startup_delivery(receipts, request, received_at, *, protocol=None):
    candidates = [(host, spec["witness"]) for host, spec in HOSTS.items()
                  if spec["witness"]["protocol"] == protocol]
    if len(candidates) == 1:
        (host, witness), = candidates
        if witness.get("record_unbound_frames"):
            return unbound_delivery(host, witness, request)
    try:
        rows = [json.loads(line) for line in receipts.read_bytes().splitlines()]
        prior = []
        for row in rows:
            start = HOSTS.get(row.get("host"), {}).get("events", {}).get("start", "SessionStart")
            if row.get("hook_event_name", start) == start and row["hook_finished_unix_ns"] <= received_at:
                prior.append(row)
        hook = prior[-1]
        witness = HOSTS[hook["host"]]["witness"]
        if protocol is not None and witness["protocol"] != protocol:
            return {"status": "unknown_hook"}
        session_key = witness.get("session_key")
        if session_key is None:
            return unbound_delivery(hook["host"], witness, request)
        cache_key = request.get(session_key)
        if not isinstance(cache_key, str) or not cache_key:
            return {"status": "unknown_hook"}
        session = hashlib.sha256(cache_key.encode()).hexdigest()
        if session != hook["host_session_sha256"]:
            return {"status": "unknown_hook"}
        frames = list(startup_frames(request, witness))
        hook_status, source = hook["status"], hook["source"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return {"status": "unknown_hook"}
    keys = ("mode", "host", "host_build", "host_session_sha256", "launch_sha256", "source",
            "read_request_id", "sequence", "package_sha256", "read_slot_sha256",
            "hook_output_sha256", "hook_finished_unix_ns", "http_status")
    observed = {key: hook[key] for key in keys if key in hook}
    observed["hook_status"] = hook_status
    expected = hook.get("additional_context_sha256")
    previous = [row for row in prior[:-1] if row.get("host_session_sha256") == session
                and row.get("source") == "startup" and row.get("additional_context_sha256") is not None]
    try:
        if expected is not None:
            sequence = hook.get("sequence")
            if source != "startup" or any(row["additional_context_sha256"] == expected
                                          and row.get("sequence") != sequence for row in previous):
                return {"status": "unknown_hook"}
            marker = observation_path(receipts, session, sequence)
            status = "mismatch"
            if len(frames) == 1 and frames[0]["sha256"] == expected:
                try:
                    marker.touch(mode=0o600, exist_ok=False)
                    status = "observed"
                except FileExistsError:
                    status = "reused_hook"
        elif source == "resume":
            original = previous[-1]
            sequence = original.get("sequence")
            if (original["launch_sha256"] != hook["launch_sha256"]
                    or not observation_path(receipts, session, sequence).is_file()):
                return {"status": "unknown_hook"}
            observed["previous_sequence"] = sequence
            status = ("resume_no_reinjection" if len(frames) <= 1 and all(
                frame["sha256"] == original["additional_context_sha256"] for frame in frames
            ) else "unexpected_frame")
        else:
            status = "withheld" if not frames else "unexpected_frame"
    except (OSError, ValueError, KeyError, IndexError):
        return {"status": "unknown_hook"}
    return {**observed, "status": status, "frames": frames}


def messages(model, text, tool, stream, turn):
    block = (
        {"type": "tool_use", "id": f"toolu_{turn}", "name": tool["name"], "input": tool["arguments"]}
        if tool else {"type": "text", "text": text}
    )
    reason = "tool_use" if tool else "end_turn"
    message = {
        "id": f"msg_{turn}", "type": "message", "role": "assistant", "model": model,
        "content": [block], "stop_reason": reason, "stop_sequence": None,
        "usage": {"input_tokens": 8, "output_tokens": 3},
    }
    if not stream:
        return message
    start = {**block, "input": {}} if tool else {**block, "text": ""}
    delta = (
        {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        if tool else {"type": "text_delta", "text": text}
    )
    return [
        {"type": "message_start", "message": {
            **message, "content": [], "stop_reason": None, "usage": {"input_tokens": 8, "output_tokens": 0},
        }},
        {"type": "content_block_start", "index": 0, "content_block": start},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": reason, "stop_sequence": None},
         "usage": {"output_tokens": 3}},
        {"type": "message_stop"},
    ]


def chat(model, text, tool, stream, turn):
    message = {"role": "assistant", "content": text}
    deltas = [{"role": "assistant"}, {"content": text}]
    finish = "stop"
    if tool:
        call = {"id": f"call_{turn}", "type": "function", "function": {
            "name": tool["name"], "arguments": json.dumps(tool["arguments"]),
        }}
        message.update(content=None, tool_calls=[call])
        deltas = [{"role": "assistant"}, {"tool_calls": [{"index": 0, **call}]}]
        finish = "tool_calls"
    envelope = {"id": f"chatcmpl-{turn}", "created": 1, "model": model}
    usage = {"prompt_tokens": 8, "completion_tokens": 3, "total_tokens": 11}
    if not stream:
        return {**envelope, "object": "chat.completion", "usage": usage, "choices": [
            {"index": 0, "message": message, "finish_reason": finish},
        ]}
    envelope["object"] = "chat.completion.chunk"
    return [
        {**envelope, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]} for delta in deltas
    ] + [
        {**envelope, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
        {**envelope, "choices": [], "usage": usage},
        "[DONE]",
    ]


def responses(model, text, tool, stream, turn):
    part = {"type": "output_text", "text": text, "annotations": []}
    item = {"id": f"msg_{turn}", "type": "message", "role": "assistant",
            "status": "completed", "content": [part]}
    if tool:
        item = {"id": f"fc_{turn}", "type": "function_call", "status": "completed",
                "call_id": f"call_{turn}", "name": tool["name"], "arguments": json.dumps(tool["arguments"])}
        if "namespace" in tool:
            item["namespace"] = tool["namespace"]
    response = {
        "id": f"resp_{turn}", "object": "response", "created_at": 1, "model": model,
        "status": "completed", "output": [item], "error": None, "incomplete_details": None,
        "parallel_tool_calls": False, "tool_choice": "auto", "tools": [],
        "usage": {"input_tokens": 8, "output_tokens": 3, "total_tokens": 11,
                  "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}},
    }
    if not stream:
        return response
    location = {"item_id": item["id"], "output_index": 0}
    start = {**item, "status": "in_progress"}
    if tool:
        start["arguments"] = ""
        deltas = [
            {"type": "response.function_call_arguments.delta", **location, "delta": item["arguments"]},
            {"type": "response.function_call_arguments.done", **location, "arguments": item["arguments"],
             "name": item["name"]},
        ]
    else:
        start["content"] = []
        location["content_index"] = 0
        deltas = [
            {"type": "response.content_part.added", **location, "part": {**part, "text": ""}},
            {"type": "response.output_text.delta", **location, "delta": text, "logprobs": []},
            {"type": "response.output_text.done", **location, "text": text, "logprobs": []},
            {"type": "response.content_part.done", **location, "part": part},
        ]
    events = [
        {"type": "response.created", "response": {
            **response, "status": "in_progress", "output": [], "usage": None,
        }},
        {"type": "response.output_item.added", "output_index": 0, "item": start},
        *deltas,
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": response},
    ]
    return [{**event, "sequence_number": i} for i, event in enumerate(events)]


REPLIES = {MESSAGES: messages, CHAT: chat, RESPONSES: responses}


def gemini_reply(part):
    return [{"candidates": [{
        "content": {"role": "model", "parts": [part]},
        "finishReason": "STOP",
    }]}]


def gemini_function_response(request, call):
    contents = request.get("contents")
    if call is None or not isinstance(contents, list) or not contents:
        return False
    last = contents[-1]
    if not isinstance(last, dict) or last.get("role") != "user":
        return False
    responses = [part["functionResponse"] for part in gemini_parts(last)
                 if isinstance(part, dict) and "functionResponse" in part]
    if len(responses) != 1 or not isinstance(responses[0], dict):
        return False
    response = responses[0]
    return (response.get("name") == call["name"] and response.get("id") == call["id"]
            and isinstance(response.get("response"), dict))


def match_tool(path, catalog, tool, *, gemini=False):
    if not isinstance(catalog, list):
        return None
    for entry in catalog:
        if not isinstance(entry, dict):
            continue
        if gemini:
            functions = entry.get("functionDeclarations")
            if isinstance(functions, list) and any(
                isinstance(fn, dict) and fn.get("name") == tool["name"] for fn in functions
            ):
                return tool
            continue
        if path == RESPONSES and entry.get("type") == "namespace":
            namespace = entry.get("name")
            functions = entry.get("tools")
            if isinstance(namespace, str) and isinstance(functions, list):
                for function in functions:
                    if not isinstance(function, dict) or function.get("type") != "function":
                        continue
                    name = function.get("name")
                    if isinstance(name, str) and f"{namespace}__{name}" == tool["name"]:
                        return {**tool, "namespace": namespace, "name": name}
            continue
        definition = entry.get("function") if path == CHAT else entry
        if isinstance(definition, dict) and definition.get("name") == tool["name"]:
            return tool
    return None


def encode_stream(events):
    frames = []
    for event in events:
        if isinstance(event, str):
            frames.append(f"data: {event}\n\n")
        else:
            name = f"event: {event['type']}\n" if "type" in event else ""
            frames.append(f"{name}data: {json.dumps(event)}\n\n")
    return "".join(frames).encode()


class Recorder(HTTPServer):
    def __init__(self, port, evidence, scenario, startup_receipts=None):
        super().__init__(("127.0.0.1", port), Handler)
        try:
            evidence.mkdir(mode=0o700)
        except OSError:
            self.server_close()
            raise
        self.evidence = evidence
        self.scenario = scenario
        self.startup_receipts = startup_receipts
        self.requests = 0
        self.turns = 0
        self.gemini_call = None

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, stream=False):
        data = encode_stream(body) if stream else json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def record(self, raw, turn, request=None, *, gemini=False):
        received = time.time_ns()
        self.server.requests += 1
        stem = f"{self.server.requests:04}"
        (self.server.evidence / f"{stem}.body").write_bytes(raw)
        target = urlsplit(self.path)
        query = parse_qs(target.query, keep_blank_values=True)
        archived_target = target.path
        if gemini:
            archived_target += "?alt=sse"
        elif target.path == COUNT_TOKENS and query.get("beta") == ["true"]:
            archived_target += "?beta=true"
        metadata = {
            "request_id": stem, "method": self.command, "target": archived_target,
            "turn": turn, "received_unix_ns": received,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "headers": [(name, value) for name, value in self.headers.raw_items()
                        if name.lower() not in CREDENTIAL_HEADERS],
        }
        if turn == 1 and self.server.startup_receipts is not None:
            metadata["startup_delivery"] = startup_delivery(
                self.server.startup_receipts, request, received, protocol=GEMINI if gemini else target.path,
            )
        (self.server.evidence / f"{stem}.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8",
        )

    def do_GET(self):
        if urlsplit(self.path).path != "/v1/models":
            self.send_error(404)
            return
        self.record(b"", None)
        self.reply({"object": "list", "data": [{"object": "model", "id": "host-recorder"}]})

    def do_POST(self):
        target = urlsplit(self.path)
        path = target.path
        gemini = (GEMINI_STREAM.fullmatch(path) is not None
                  and parse_qs(target.query, keep_blank_values=True).get("alt") == ["sse"])
        if not gemini and path not in REPLIES and path != COUNT_TOKENS:
            self.send_error(404)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0]):
            self.send_error(400, "Expected a single Content-Length")
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.send_error(413)
            return
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.send_error(400, "Incomplete request body")
            return
        try:
            request = json.loads(raw)
        except (ValueError, UnicodeError):
            request = None
        if not isinstance(request, dict) or not (gemini or isinstance(request.get("model"), str)):
            self.record(raw, None, gemini=gemini)
            self.send_error(400, "Expected a JSON object" if gemini else "Expected a JSON object with a model")
            return
        if path == COUNT_TOKENS:
            self.record(raw, None)
            self.reply({"input_tokens": 8})
            return
        self.server.turns += 1
        turn = self.server.turns
        self.record(raw, turn, request, gemini=gemini)
        scenario = self.server.scenario
        tool = scenario.get("tool") if turn == 1 else None
        if tool:
            tool = match_tool(path, request.get("tools"), tool, gemini=gemini)
            if tool is None:
                self.send_error(422, "Scenario tool missing from first model request")
                return
        if gemini:
            if turn == 2 and scenario.get("tool") and not gemini_function_response(request, self.server.gemini_call):
                self.send_error(422, "Second Gemini request missing the matching functionResponse")
                return
            if tool:
                call = {"id": uuid4().hex, "name": tool["name"], "args": tool["arguments"]}
                self.reply(gemini_reply({"functionCall": call}), stream=True)
                self.server.gemini_call = call
            else:
                self.reply(gemini_reply({"text": scenario["text"]}), stream=True)
            return
        stream = request.get("stream") is True
        self.reply(REPLIES[path](request["model"], scenario["text"], tool, stream, turn), stream)


def read_scenario(path):
    scenario = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(scenario, dict) or not isinstance(scenario.get("text"), str):
        raise ValueError("Scenario requires a text string")
    tool = scenario.get("tool")
    if tool is not None and (
        not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]+", tool["name"])
        or not isinstance(tool.get("arguments"), dict)
    ):
        raise ValueError("Scenario tool requires a wire name and an arguments object")
    return scenario


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--startup-receipts", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with Recorder(args.port, args.evidence, read_scenario(args.scenario), args.startup_receipts) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
