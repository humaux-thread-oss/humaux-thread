"""Record synthetic host model traffic and serve a scripted two-turn exchange."""

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import stat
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
HEADER_BINDINGS = {host: spec["bind"] for host, spec in HOSTS.items()
                   if "bind_header" in spec.get("bind", {})}
BIND_HEADERS = {bind["bind_header"]["name"].lower() for bind in HEADER_BINDINGS.values()}
REFERENCE_FRAME = re.compile(r"\n<humaux-reference-data>\n.*?\n</humaux-reference-data>\n", re.S)
ESCAPED_REFERENCE_FRAME = re.compile(r"\n&lt;humaux-reference-data&gt;\n[^\n]*\n&lt;/humaux-reference-data&gt;\n")
BIND_FRAME = re.compile(r"(?:<humaux-reference-data>\n[^\n]*\n</humaux-reference-data>"
                        r"|&lt;humaux-reference-data&gt;\n[^\n]*\n&lt;/humaux-reference-data&gt;)")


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
    part_key, text_type = witness["parts"], witness.get("text_type")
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
            if not isinstance(block, dict) or (text_type is not None and block.get("type") != text_type):
                continue
            text = block.get("text")
            if not isinstance(text, str):
                continue
            for match in REFERENCE_FRAME.finditer(text):
                frame = match.group()
                if prefix := witness.get("prefix"):
                    if match.start() != len(prefix) or not text.startswith(prefix):
                        continue
                    if not text.startswith(witness["suffix"], match.end()):
                        continue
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


def binding_frames(request, spec):
    witness, bind = spec["witness"], spec["bind"]
    field = witness["messages"]
    messages = request.get(field)
    if not isinstance(messages, list):
        messages = []
    positions = [(field, index, message) for index, message in enumerate(messages)]
    system = bind.get("system", witness.get("system"))
    if system:
        positions.append((system, None, request.get(system)))
    escaped = witness.get("escape_angles")
    frame_at_end = bind.get("frame_at_end", False)
    if frame_at_end:
        prefix = suffix = "\n"
    elif "wrapper" in bind:
        wrapper = bind["wrapper"]
        prefix = f"<{wrapper}>" + ("\n" if escaped else "")
        suffix = ("\n" if escaped else "") + f"</{wrapper.split()[0]}>"
    else:
        carrier = bind if "prefix" in bind else witness
        prefix, suffix = carrier["prefix"] + "\n", "\n" + carrier["suffix"]
    tail_pattern = bind.get("tail_pattern")
    text_type = witness.get("text_type")
    for name, index, message in positions:
        if not isinstance(message, dict):
            continue
        blocks = message.get(witness["parts"])
        if isinstance(blocks, str) and witness.get("string_content"):
            blocks = [{"type": text_type, "text": blocks}]
        for part, block in enumerate(blocks if isinstance(blocks, list) else []):
            value = block.get("text") if isinstance(block, dict) else None
            if not isinstance(value, str):
                continue
            for match in BIND_FRAME.finditer(value):
                start = match.start() - len(prefix) if frame_at_end else 0
                end = match.end() + len(suffix)
                role = "system" if name == system else message.get("role")
                position = {"field": name, "message": index, "part": part,
                            "role": role if role in ("system", "user", "developer", "assistant", "model", "tool") else None}
                tail = value[end:]
                typed_text = escaped or block.get("type") == text_type
                valid_tail = (re.fullmatch(tail_pattern, tail) is not None if tail_pattern is not None
                              else not tail or escaped and tail.startswith("\n\n"))
                complete = (typed_text and start >= 0 and match.start() == start + len(prefix)
                            and value.startswith(prefix, start)
                            and value.startswith(suffix, match.end()) and valid_tail)
                frame = value[start:end] if complete else match.group()
                yield {**position, "sha256": hashlib.sha256(frame.encode()).hexdigest()}, complete


def private_rows(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("untrusted binding file")
        return [json.loads(line) for line in source]


def bind_delivery(receipts, host, request, received, header_digests):
    unknown = {"status": "unknown_hook", "host": host}
    if not isinstance(request, dict) or len(header_digests) != 1:
        return unknown
    try:
        (hook,) = private_rows(str(receipts) + ".binding")
        (launch,) = private_rows(str(receipts) + ".launch")
        rows = private_rows(receipts)
        keys = ("host", "host_build", "launch_sha256", "bind_header_sha256")
        if (launch["host"] != host or header_digests != [launch["bind_header_sha256"]]
                or any(launch[key] != hook[key] for key in keys)):
            return unknown
        spec = HOSTS[host]
        if launch["host_build"] != spec["bind"].get("host_build", launch["host_build"]):
            return unknown
        start = spec["events"]["start"]
        session = hook["host_session_sha256"]
        if (not re.fullmatch(r"[0-9a-f]{64}", session)
                or hook["hook_event_name"] != start or hook["source"] != "startup"
                or hook["status"] not in {"included", "clipped"}
                or type(hook["context_generation"]) is not int or hook["context_generation"] != 0
                or not hook["hook_finished_unix_ns"] < received < hook["bind_expires_unix_ns"]):
            return unknown
        registered = [row for row in rows if row.get("launch_sha256") == launch["launch_sha256"]
                      and row["hook_finished_unix_ns"] < received]
        if registered != [hook]:
            return unknown
        candidates = list(binding_frames(request, spec))
        frames = [frame for frame, _ in candidates]
        delivery = {**hook, "status": "mismatch", "hook_status": hook["status"], "frames": frames}
        expected = {**spec["bind"]["position"], "sha256": hook["bind_frame_sha256"]}
        if candidates == [(expected, True)]:
            marker = observation_path(receipts, session, hook["sequence"])
            marker.touch(mode=0o600, exist_ok=False)
            delivery["status"] = "observed"
        return delivery
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return unknown


def binding_auxiliary(request, hashes, wrapper=None):
    messages = request.get("messages")
    if (not hashes or request.get("tools") or not isinstance(messages, list) or len(messages) != 2
            or any(not isinstance(row, dict) for row in messages)
            or [row.get("role") for row in messages] != ["system", "user"]):
        return False
    if wrapper is not None:
        user = messages[1].get("content")
        if not isinstance(user, str) or not user.startswith(wrapper[0]) or not user.endswith(wrapper[1]):
            return False
    system = json.dumps(messages[0], ensure_ascii=False).encode()
    return hashlib.sha256(system).hexdigest() in hashes


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("ambiguous model request")
    return fields


def lookup_tool_frames(request, path, mode):
    if mode == "native" and path == RESPONSES:
        field, key, value = "input", "type", "function_call_output"
    elif mode == "header" and path == CHAT:
        field, key, value = "messages", "role", "tool"
    else:
        return []
    frames = request.get(field)
    return [frame for frame in frames
            if isinstance(frame, dict) and frame.get(key) == value] if isinstance(frames, list) else []


def startup_delivery(receipts, request, received_at, *, protocol=None):
    if not isinstance(request, dict):
        return {"status": "unknown_hook"}
    candidates = [(host, spec["witness"]) for host, spec in HOSTS.items()
                  if "witness" in spec and spec["witness"]["protocol"] == protocol]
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
        call = {"id": tool.get("call_id", f"call_{turn}"), "type": "function", "function": {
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
                "call_id": tool.get("call_id", f"call_{turn}"),
                "name": tool["name"], "arguments": json.dumps(tool["arguments"])}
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


def gemini_function_response(request, call, role="user"):
    contents = request.get("contents")
    if call is None or not isinstance(contents, list) or not contents:
        return False
    last = contents[-1]
    if not isinstance(last, dict) or last.get("role") != role:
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
    def __init__(self, port, evidence, scenario, startup_receipts=None, *, bind_host=None):
        lookup = scenario.get("lookup_witness")
        if (lookup == "header" and bind_host is None) or (lookup == "native" and bind_host is not None):
            raise ValueError("Lookup witness mode does not match the recorder binding")
        if bind_host is not None:
            info = startup_receipts.parent.stat() if startup_receipts is not None else None
            if (bind_host not in HEADER_BINDINGS or info is None
                    or info.st_uid != os.getuid() or info.st_mode & 0o077):
                raise ValueError("binding requires a registered host and private receipt directory")
        super().__init__(("127.0.0.1", port), Handler)
        try:
            evidence.mkdir(mode=0o700)
        except OSError:
            self.server_close()
            raise
        self.evidence = evidence
        self.scenario = scenario
        self.startup_receipts = startup_receipts
        self.bind_host = bind_host
        self.requests = 0
        self.turns = 0
        self.first_request_seen = False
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
        received = getattr(self, "startup_received", None) or time.time_ns()
        self.server.requests += 1
        stem = f"{self.server.requests:04}"
        if self.server.bind_host is None:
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
                        if name.lower() not in CREDENTIAL_HEADERS | BIND_HEADERS],
        }
        lookup = self.server.scenario.get("lookup_witness")
        if lookup and turn is not None and request is not None and request.get("model") == "gpt-oss-20b":
            metadata["lookup_witness"] = {
                "mode": lookup,
                "model": request["model"],
                "frames": lookup_tool_frames(request, target.path, lookup),
            }
        if self.server.bind_host is not None:
            host = self.server.bind_host
            name = HEADER_BINDINGS[host]["bind_header"]["name"]
            headers = [hashlib.sha256(value.encode("latin-1")).hexdigest()
                       for value in self.headers.get_all(name, [])]
            metadata["bind_header_sha256"] = headers
            if getattr(self, "startup_first", False):
                if HOSTS[host]["witness"]["protocol"] != (GEMINI if gemini else target.path):
                    request = None
                metadata["startup_delivery"] = bind_delivery(
                    self.server.startup_receipts, host, request, received, headers,
                )
        elif getattr(self, "startup_first", False):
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
        witness = self.server.startup_receipts is not None and path != COUNT_TOKENS
        if witness:
            self.startup_received = time.time_ns()
        if not gemini and path not in REPLIES and path != COUNT_TOKENS:
            if witness:
                self.claim_first(gemini)
            self.send_error(404)
            return
        bind_host = self.server.bind_host
        binding = bind_host is not None and HOSTS[bind_host]["witness"]["protocol"] == (
            GEMINI if gemini else path
        )
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0]):
            if witness:
                self.claim_first(gemini)
            self.send_error(400, "Expected a single Content-Length")
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            if witness:
                self.claim_first(gemini)
            self.send_error(413)
            return
        try:
            raw = self.rfile.read(length)
        except OSError:
            if witness:
                self.claim_first(gemini)
            return
        if len(raw) != length:
            if witness:
                self.claim_first(gemini, raw)
            self.send_error(400, "Incomplete request body")
            return
        try:
            request = json.loads(raw, object_pairs_hook=unique_fields if witness else None)
        except (ValueError, UnicodeError):
            request = None
        if not isinstance(request, dict) or not (gemini or isinstance(request.get("model"), str)):
            if witness:
                self.claim_first(gemini, raw)
            else:
                self.record(raw, None, gemini=gemini)
            self.send_error(400, "Expected a JSON object" if gemini else "Expected a JSON object with a model")
            return
        if path == COUNT_TOKENS:
            self.record(raw, None)
            self.reply({"input_tokens": 8})
            return
        if binding:
            spec = HEADER_BINDINGS[bind_host]
            if binding_auxiliary(request, spec.get("auxiliary_system_sha256"), spec.get("auxiliary_user_wrapper")):
                self.record(raw, None, request)
                stream = request.get("stream") is True
                self.reply(chat(request["model"], self.server.scenario["text"], None, stream, 0), stream)
                return
        if witness:
            self.claim_first(gemini, raw, request)
        self.server.turns += 1
        turn = self.server.turns
        if not witness:
            self.record(raw, turn, request, gemini=gemini)
        scenario = self.server.scenario
        tool = scenario.get("tool") if turn == 1 else None
        if tool:
            tool = match_tool(path, request.get("tools"), tool, gemini=gemini)
            if tool is None:
                self.send_error(422, "Scenario tool missing from first model request")
                return
            if scenario.get("lookup_witness"):
                if request["model"] != "gpt-oss-20b":
                    self.send_error(422, "Lookup witness model differs")
                    return
                call = {"call_id": f"call_{uuid4().hex}", "wire_name": scenario["tool"]["name"]}
                (self.server.evidence / "lookup-call.json").write_text(
                    json.dumps(call) + "\n", encoding="utf-8",
                )
                tool = {**tool, "call_id": call["call_id"]}
        if gemini:
            if turn == 2 and scenario.get("tool"):
                witness = HOSTS.get(scenario.get("host"), {}).get("witness", {})
                role = witness.get("function_response_role", "user")
                if not gemini_function_response(request, self.server.gemini_call, role):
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

    def claim_first(self, gemini, raw=b"", request=None):
        if self.server.bind_host is None:
            self.startup_first = not self.server.first_request_seen
            self.server.first_request_seen = True
        else:
            path = self.server.startup_receipts
            try:
                path.with_name(path.name + ".first-request").touch(mode=0o600, exist_ok=False)
                self.startup_first = True
            except OSError:
                self.startup_first = False
        self.record(raw, self.server.turns + 1 if request is not None else None, request, gemini=gemini)


def read_scenario(path):
    scenario = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(scenario, dict) or not isinstance(scenario.get("text"), str):
        raise ValueError("Scenario requires a text string")
    if "host" in scenario and (not isinstance(scenario["host"], str) or scenario["host"] not in HOSTS):
        raise ValueError("Scenario host must be registered")
    tool = scenario.get("tool")
    if tool is not None and (
        not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]+", tool["name"])
        or not isinstance(tool.get("arguments"), dict)
    ):
        raise ValueError("Scenario tool requires a wire name and an arguments object")
    if "lookup_witness" in scenario and (
        scenario["lookup_witness"] not in ("native", "header")
        or tool is None or not tool["name"].endswith("experience_lookup")
    ):
        raise ValueError("Lookup witness requires a native or header scenario for experience_lookup")
    return scenario


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--startup-receipts", type=Path)
    parser.add_argument("--bind-host", choices=HEADER_BINDINGS)
    args = parser.parse_args()
    os.umask(0o077)
    with Recorder(args.port, args.evidence, read_scenario(args.scenario), args.startup_receipts,
                  bind_host=args.bind_host) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
