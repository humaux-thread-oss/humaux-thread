"""ADR-0142 S-M6 reference client against the isolated OAuth Gateway fixture."""

from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run import Wire, gateway, query, run, runtime_env, s256, witness


HERE = Path(__file__).resolve().parent
CONTRACT = Path("contracts/mcp")
ADR = Path("docs/adr/0143-mcp-launch-tools-and-task-canvas.md")
PENDING = "PENDING_M26"
STATUS_INPUT = "launch-candidate/artifact-status.schema.json"
HANDOFF_INPUT = "launch-candidate/coordinate-handoff.schema.json"
HANDOFF_OUTPUT = "launch-candidate/coordinate-handoff.output.schema.json"
ACCEPTANCE_INPUT = "launch-candidate/coordinate-record-acceptance.schema.json"
ACCEPTANCE_OUTPUT = "launch-candidate/coordinate-record-acceptance.output.schema.json"
LOCK_RELEASE_FREEZE = "retired_by_adr_0105_v2_retained"
VERIFIER_AUTHORIZATION = "server_derived_evidence_origin"
FREEZE_GATE = "READY_PENDING_OWNER_GATE"
K3_CATALOG = Path("crates/protocol/src/mcp_catalog.rs")
K3_PROFILE = Path("crates/protocol/src/mcp_profile.rs")
K3_MCP = Path("crates/protocol/src/mcp.rs")
K4_ADAPTER = Path("bins/gateway/src/mcp_application.rs")
K5_TESTS = Path("bins/gateway/tests/mcp_gateway.rs")
LAUNCH_PROFILES = {"/mcp": "2026-07-28", "/mcp/legacy": "2025-06-18"}
LAUNCH_TOOLS = (
    "context", "continuity", "continuity_publish", "remember", "ingest_status",
    "recall", "memory", "experience_lookup", "memory_manage", "memory_forget",
    "artifact", "artifact_upload", "coordinate",
)
ORDINARY_METER = "mcp.billable_operations.per_period"
HANDOFF_INPUT_DIGEST = "fb633c179f8102101d42702872ef745082a8dc5643f48c39449af95e8c232e06"
HANDOFF_OUTPUT_DIGEST = "6feaf272f11f7d2708fc57ef42a1dd28c1522f5a4f459df7e588e448f1c9e098"
ACCEPTANCE_INPUT_DIGEST = "49494cec12bb228dab13bad295d6f887e1f873a65ab60890b13078c188e8c98b"
ACCEPTANCE_OUTPUT_DIGEST = "4c020d7b8c9922b947c4dd9060dfdbfdf6d54a7c8a3455b829c2f9827cf21a0d"
RESOLVED_LAUNCH = {
    "coordinate.handoff": {
        "input_schema": HANDOFF_INPUT,
        "output_schema": HANDOFF_OUTPUT,
        "confirmation": None,
        "meter": {
            "operation_key": "coordinate.handoff",
            "feature_key": ORDINARY_METER,
            "meter_kind": "ordinary1",
        },
    },
    "coordinate.record_acceptance": {
        "input_schema": ACCEPTANCE_INPUT,
        "output_schema": ACCEPTANCE_OUTPUT,
        "confirmation": None,
        "meter": {
            "operation_key": "coordinate.record_acceptance",
            "feature_key": ORDINARY_METER,
            "meter_kind": "ordinary1",
        },
        "verifier_authorization": VERIFIER_AUTHORIZATION,
    },
}
SCOPES = {"context:read", "coordination:manage"}
PROTOCOL = {"/mcp": "2026-07-28", "/mcp/legacy": "2025-06-18"}
PROFILES = (
    ("Generic reference client", "HTTP native + legacy", "OAuth DCR/PKCE", tuple(PROTOCOL), ("stdio", "HTTP+SSE")),
    ("Codex", "HTTP", "OAuth CIMD/DCR or bearer", ("/mcp/legacy",), ("stdio",)),
    ("Claude Platform / Claude Code", "HTTP", "caller bearer / OAuth CIMD/DCR", ("/mcp/legacy",), ("stdio", "HTTP+SSE")),
    ("Qwen Code", "HTTP", "OAuth DCR/PKCE", ("/mcp/legacy",), ("stdio", "HTTP+SSE")),
    ("Cursor", "HTTP", "OAuth DCR or static", ("/mcp/legacy",), ("stdio", "HTTP+SSE")),
    ("VS Code/Copilot", "HTTP", "OAuth CIMD/DCR or static", ("/mcp/legacy",), ("stdio", "HTTP+SSE")),
    ("Gemini CLI", "HTTP", "OAuth discovery/PKCE", ("/mcp/legacy",), ("stdio", "HTTP+SSE")),
)


class ReferenceWire(Wire):
    def record(self, parsed, body, response, output):
        super().record(parsed, body, response, output)
        if parsed.path != self.server.resource_path or not body:
            return
        method = json.loads(body).get("method")
        if method == "tools/list" and response.status == 200:
            self.server.events.append(("tool_hash", tools_digest(json.loads(output)["result"]["tools"])))
        if method == "tools/call":
            rpc = json.loads(output)
            code = rpc.get("error", {}).get("data", {}).get("code")
            if code is None and rpc.get("result", {}).get("isError"):
                code = rpc["result"]["structuredContent"]["code"]
            self.server.events.append(("call", (response.status, code)))
        if response.status == 401 and self.headers.get("Authorization"):
            challenge = response.getheader("WWW-Authenticate", "")
            self.server.events.append(("invalid_token", 'error="invalid_token"' in challenge))


@contextmanager
def loopback_callback():
    values = {}

    class Callback(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path != "/callback":
                self.send_error(404)
                return
            values.update(parse_qs(parsed.query))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            return

    with HTTPServer(("127.0.0.1", 0), Callback) as listener:
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.server_port}/callback", values
        finally:
            listener.shutdown()
            thread.join()


def oauth_json(url, values=None, *, form=False):
    data, headers = None, {}
    if values is not None:
        data = (urlencode(values) if form else json.dumps(values)).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    with build_opener(ProxyHandler({})).open(Request(url, data, headers), timeout=10) as response:
        return json.load(response)


def authorize(env, path, *, open_browser=None):
    origin = env["OAUTH_TEST_ORIGIN"]
    resource = origin + path
    prm = oauth_json(origin + "/.well-known/oauth-protected-resource" + path)
    assert prm["resource"] == resource and prm["authorization_servers"] == [origin], "resource discovery"
    issuer = oauth_json(origin + "/.well-known/oauth-authorization-server")
    assert issuer["issuer"] == origin and "S256" in issuer["code_challenge_methods_supported"], "issuer discovery"
    authorize_url, register_url, token_url = (origin + suffix for suffix in ("/oauth/authorize", "/oauth/register", "/oauth/token"))
    assert (issuer["authorization_endpoint"], issuer["registration_endpoint"], issuer["token_endpoint"]) == (
        authorize_url, register_url, token_url,
    ), "loopback issuer endpoints"
    scope = " ".join(sorted(SCOPES))
    with loopback_callback() as (redirect, callback):
        client = oauth_json(register_url, {
            "client_name": "Humaux reference matrix", "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none", "scope": scope,
        })
        client_id = str(UUID(client["client_id"]))
        verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
        common = {"client_id": client_id, "resource": resource}
        params = {
            **common, "redirect_uri": redirect, "scope": scope, "state": state,
            "response_type": "code", "code_challenge_method": "S256", "code_challenge": s256(verifier),
        }
        url = authorize_url + "?" + urlencode(params)
        workspace = env["OAUTH_TEST_WORKSPACE"]
        if open_browser is None:
            browser = run([env["BROWSER"], url, workspace], runtime_env(env, "reference-browser"),
                          timeout=30, client=True)
            assert browser.returncode == 0, "workspace consent browser"
        else:
            open_browser(url, workspace)
        assert callback.get("state") == [state], "workspace consent callback"
        code, = callback["code"]
        tokens = oauth_json(token_url, {
            **common, "grant_type": "authorization_code", "redirect_uri": redirect,
            "code": code, "code_verifier": verifier,
        }, form=True)
        assert set(tokens["scope"].split()) == SCOPES, "initial grant scope"
    return token_url, common, tokens


def rotate(token_url, common, tokens):
    rotated = oauth_json(token_url, {
        **common, "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
    }, form=True)
    assert rotated["token_type"] == "Bearer", "refresh token type"
    assert rotated["refresh_token"] != tokens["refresh_token"], "refresh rotation"
    assert set(rotated["scope"].split()) == SCOPES, "refresh grant scope"
    return rotated


def cli_receipt(command, env, payload):
    result = run(command, runtime_env(env, "reference-sdk"), timeout=40,
                 input_data=json.dumps(payload), client=True)
    assert result.returncode == 0, f"{Path(command[-1]).name}: SDK process exit {result.returncode}"
    return json.loads(result.stdout)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def tools_digest(tools):
    return digest(sorted(tools, key=lambda tool: tool["name"]))


def v2_inventory(manifest, lock, baseline):
    schemas = {}
    for name, expected_hash in lock["canonical_schema_sha256"].items():
        data = (CONTRACT / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == expected_hash, f"S-M1 schema digest: {name}"
        schemas[name] = json.loads(data)
    tools = {tool["name"]: tool for tool in manifest["tools"]}
    _, _, block = baseline.partition("<!-- humaux:declared-only-operation-keys:begin -->")
    block, marker, _ = block.partition("<!-- humaux:declared-only-operation-keys:end -->")
    assert marker, "v2 declared-only inventory anchor"
    declared_only = {line.strip() for line in block.splitlines() if line.strip() and not line.startswith("```")}
    inventory = {}
    for op in manifest["operations"]:
        key = op["op"]
        doc, _, pointer = op["input_schema"].partition("#")
        branch = schemas[doc]
        if pointer:
            branch = branch["oneOf"][int(pointer.removeprefix("/oneOf/"))]
        metadata = branch.get("x-humaux-operation") or tools[op["tool"]]["schema_operation"]
        assert key == metadata["operation_key"] and op["scope"] == metadata["required_scope"], key
        assert op["output_schema"] in schemas, f"{key}: v2 output schema is unlocked"
        inventory[key] = {
            **op,
            "confirmation": key if op["effect"] == "destructive" else None,
            "meter": {field: metadata[field] for field in ("operation_key", "feature_key", "meter_kind")},
            "gateway": "declared_only" if key in declared_only else "wired",
        }
    assert manifest["contract_version"] == "2" and len(tools) == 9 and len(inventory) == 55, "v2 9/55"
    assert declared_only <= inventory.keys() and len(declared_only) == 19, "v2 wired 36 / declared-only 19"
    return inventory


def check_status_input(schema, prior):
    assert prior["input_schema"] == "artifact.schema.json#/oneOf/1", "artifact.status: v2 input"
    uuid = {"type": "string", "format": "uuid"}
    expected = {
        "type": "object",
        "x-humaux-operation": {**prior["meter"], "required_scope": prior["scope"]},
        "properties": {"action": {"const": "status"}, "session_id": uuid, "workspace_id": uuid},
        "required": ["action", "session_id"],
        "additionalProperties": False,
    }
    assert digest(schema) == digest(expected), "artifact.status: launch input differs from upload session contract"


def pending_in(value):
    if value == PENDING:
        return True
    if isinstance(value, dict):
        return any(pending_in(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(pending_in(item) for item in value)
    return False


def operation_metadata(row):
    return {**row["meter"], "required_scope": row["scope"]}


def check_handoff_schemas(input_schema, output_schema, row):
    metadata = operation_metadata(row)
    assert input_schema.get("x-humaux-operation") == metadata, "coordinate.handoff: x-humaux-operation"
    assert input_schema.get("additionalProperties") is False, "coordinate.handoff: additionalProperties"
    assert output_schema.get("additionalProperties") is False, "coordinate.handoff: output additionalProperties"
    assert digest(input_schema) == HANDOFF_INPUT_DIGEST, "coordinate.handoff: launch input differs from candidate contract"
    required = ["handoff_id", "task_id", "project_id", "task_run_id", "fencing_token",
                "idempotency_key", "intent_sha256", "created_at"]
    assert output_schema.get("required") == required, "coordinate.handoff: output required fields"
    assert digest(output_schema) == HANDOFF_OUTPUT_DIGEST, "coordinate.handoff: launch output differs from candidate contract"


def check_acceptance_schemas(input_schema, output_schema, row):
    metadata = operation_metadata(row)
    properties = input_schema.get("properties") or {}
    result_enum = (properties.get("result") or {}).get("enum") or []
    gate_enum = (properties.get("gate_kind") or {}).get("enum") or []
    assert input_schema.get("x-humaux-operation") == metadata, "coordinate.record_acceptance: x-humaux-operation"
    assert input_schema.get("additionalProperties") is False, "coordinate.record_acceptance: additionalProperties"
    assert "WAIVED" not in result_enum and "WAIVED" not in gate_enum, "coordinate.record_acceptance: WAIVED excluded"
    assert "verifier" not in properties and "verifier_kind" not in properties, (
        "coordinate.record_acceptance: client verifier spoof"
    )
    assert input_schema.get("if") == {"properties": {"gate_kind": {"const": "INDEPENDENT_REVIEW"}},
                                      "required": ["gate_kind"]}, (
        "coordinate.record_acceptance: INDEPENDENT_REVIEW condition"
    )
    assert input_schema.get("then") == {"required": ["reviewer_instance_id"]}, (
        "coordinate.record_acceptance: INDEPENDENT_REVIEW reviewer_instance_id"
    )
    assert digest(input_schema) == ACCEPTANCE_INPUT_DIGEST, (
        "coordinate.record_acceptance: launch input differs from candidate contract"
    )
    required = ["acceptance_id", "task_id", "candidate_id", "gate_kind", "verifier_kind",
                "evidence_origin", "result", "receipt_head_sha", "receipt_environment",
                "receipt_attempt", "job_idempotency_key"]
    assert output_schema.get("additionalProperties") is False, "coordinate.record_acceptance: output additionalProperties"
    assert output_schema.get("required") == required, "coordinate.record_acceptance: output required fields"
    assert digest(output_schema) == ACCEPTANCE_OUTPUT_DIGEST, (
        "coordinate.record_acceptance: launch output differs from candidate contract"
    )


def launch_contract(adr, v2):
    revision = adr.split("## 首发范围修订", 1)[1].split("## 一页结论", 1)[0]
    summary = adr.split("## 一页结论", 1)[1].split("## 1.", 1)[0]
    compatibility = adr.split("## 1. 操作对账与兼容", 1)[1].split("## 2.", 1)[0]
    inventory_rows = re.findall(r"^\| (`[^\n]+?) \| (`[^\n]+?) \| (\d+) \|$", summary, re.M)
    targets = set()
    for tools, grouped_actions, count in inventory_rows:
        row = {f"{tool}.{action.strip()}"
               for tool, actions in zip(re.findall(r"`([^`]+)`", tools), re.findall(r"`([^`]+)`", grouped_actions), strict=True)
               for action in actions.split(",")}
        assert len(row) == int(count) and not row & targets, "ADR-0143 launch table row count"
        targets.update(row)

    held = set(re.findall(r"`([^`]+)`", re.search(r"\*\*首发目录\*\*[^\n]+?首发均不启用", revision)[0]))
    assert held <= targets, "ADR-0143 launch revision names unknown actions"
    targets -= held
    tools, actions = map(int, re.search(r"\*\*(\d+) 名、(\d+) 操作\*\*", revision).groups())
    assert (len({key.split(".")[0] for key in targets}), len(targets)) == (tools, actions), "ADR-0143 revised launch counts"

    optional_line = next(line for line in summary.splitlines() if re.match(r"- \*\*\d+ 项候选删除。\*\*", line))
    optional = {key: key for key in re.findall(r"`([^`]+)`", optional_line)}
    canvas = {}
    inputs = {}
    aliases, changed, new_scopes = {}, {}, {}
    for prior, planned, condition in re.findall(r"^\| (`[^\n]+?|无) \| ([^\n]+?) \| ([^\n]+?) \|$", compatibility, re.M):
        sources = re.findall(r"`([^`]+)`", prior)
        destinations = re.findall(r"`([^`]+)`", planned)
        if planned.startswith("同名"):
            destinations = sources
        if "（可选）" in planned:
            target, = destinations
            del optional[target]
            optional.update(dict.fromkeys(sources, target))
        elif "（待过闸）" in planned:
            canvas.update(zip(sources, destinations, strict=True))
        elif not sources:
            target, = destinations
            aliases[target] = None
            changed[target] = f"{condition.split(' 单一验收 action')[0]} {target.split('.')[1]}"
            tool = target.split(".")[0]
            new_scopes[target] = re.search(rf"`{re.escape(tool)}` 用 `([^`]+)`", compatibility)[1]
        else:
            aliases.update(zip(destinations, sources, strict=True))
            if planned.startswith("同名，映射为"):
                target, = destinations
                changed[target] = re.search(r"`([^`]+)`", planned)[1]
            elif planned.startswith("同名，按"):
                target, = destinations
                inputs[target] = tuple(re.findall(r"`([^`]+)`", planned))
    assert inputs == {"artifact.status": ("session_id", STATUS_INPUT)}, "ADR-0143 status input mapping"
    assert not inputs.keys() & changed.keys(), "input-only changes must keep v2 confirmations, outputs and meters"
    assert set(canvas.values()) == held and aliases.keys() <= targets, "ADR-0143 compatibility table disagrees with revision"

    removed_line = next(line for line in compatibility.splitlines() if line.startswith("- Memory 管理 action"))
    memory_actions, artifact, locks, relay = re.findall(r"`([^`]+)`", removed_line)
    lock_first, lock_last = locks.split("/")
    removed = {f"memory.{action.strip()}": "Memory 管理 action 留在 v2"
               for action in memory_actions.split(",")}
    removed[artifact] = "附件列表留在 v2"
    removed.update(dict.fromkeys((lock_first, f"{lock_first.split('.')[0]}.{lock_last}"), "锁随 ADR-0105 的 claim 和 fenced run 管理"))
    m16_line = next(line for line in compatibility.splitlines() if line.startswith("- M16 后置"))
    count, family, sync = re.search(r"\*\*(\d+) 项\*\* `([^`]+)\.\*`.*`(sync)`", m16_line).groups()
    deferred = {key: "M16 后置" for key in v2 if v2[key]["tool"] == family}
    assert len(deferred) == int(count), "ADR-0143 M16 count does not match locked v2"
    deferred[f"{family}.{sync}"] = "ADR-0114 淘汰服务端 sync，保留 v2 声明"
    relay_key = f"{lock_first.split('.')[0]}.{relay}"
    assert relay_key in removed and v2[relay_key]["relay_critical"], "ADR-0143 relay lock requires M26 disposition"
    retired = {
        key: {"anchor": f"{ADR}#1-操作对账与兼容",
              "locator": locator, "reason": reason,
              **({"freeze": LOCK_RELEASE_FREEZE} if key == relay_key else {})}
        for rows, locator in ((removed, "Memory 管理 action"), (deferred, "M16 后置")) for key, reason in rows.items()
    }
    return ({key: aliases.get(key, key) for key in sorted(targets)}, changed, inputs, new_scopes,
            {"canvas_hold": canvas, "optional": optional,
             "removed": dict.fromkeys(removed), "m16_deferred": dict.fromkeys(deferred)}, retired)


def check_profile_versions(mapping):
    if mapping != LAUNCH_PROFILES:
        raise ValueError("wrong profile/version")


def check_advertised_tools(names):
    listed = list(names)
    if len(listed) != len(set(listed)):
        raise ValueError("duplicate tool")
    if set(listed) != set(LAUNCH_TOOLS) or len(listed) != 13:
        raise ValueError("launch catalog must advertise 13 unique tools")


def check_launch_exclusions(candidate):
    launch = candidate["launch"]
    if "coordinate.lock_release" in launch:
        raise ValueError("coordinate.lock_release reintroduced")
    leaked = [key for key in launch if "canvas" in key or key.startswith("task_canvas")]
    tools = {key.split(".", 1)[0] for key in launch}
    if leaked or "task_canvas" in tools or "coordinate_board" in tools:
        raise ValueError("task_canvas leaked")
    if candidate.get("default_exposure") is not False:
        raise ValueError("candidate default exposure is forbidden")


K5_TEST_FNS = (
    "m26_k5_dual_profile_launch_catalog_parity_and_v2_replay",
    "m26_k5_s_m1_same_header_handshake_both_profiles",
)
ASSERT_RE = re.compile(r"\b(?:assert(?:_eq|_ne)?!|panic!)")
CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")


def strip_rust_comments(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        raw = _rust_raw_string_end(text, i)
        if raw is not None:
            out.append(text[i:raw])
            i = raw
            continue
        if text[i] == '"':
            end = _rust_quoted_end(text, i, '"')
            out.append(text[i:end])
            i = end
            continue
        if text[i] == "'" and _rust_char_literal(text, i):
            end = _rust_quoted_end(text, i, "'")
            out.append(text[i:end])
            i = end
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            if nl < 0:
                break
            out.append("\n")
            i = nl + 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                break
            out.append(" ")
            i = end + 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _rust_raw_string_end(text, i):
    if text[i] != "r":
        return None
    j = i + 1
    hashes = 0
    while j < len(text) and text[j] == "#":
        hashes += 1
        j += 1
    if j >= len(text) or text[j] != '"':
        return None
    closer = '"' + ("#" * hashes)
    end = text.find(closer, j + 1)
    return len(text) if end < 0 else end + len(closer)


def _rust_quoted_end(text, i, quote):
    j = i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote:
            return j + 1
        j += 1
    return len(text)


def _rust_char_literal(text, i):
    if i + 1 >= len(text):
        return False
    if text[i + 1] == "\\":
        return True
    return i + 2 < len(text) and text[i + 2] == "'"


def rust_balanced_span(text, open_idx, open_ch="{", close_ch="}"):
    if open_idx >= len(text) or text[open_idx] != open_ch:
        raise ValueError("unbalanced rust delimiter")
    depth = 0
    i = open_idx
    while i < len(text):
        raw = _rust_raw_string_end(text, i)
        if raw is not None:
            i = raw
            continue
        if text[i] == '"':
            i = _rust_quoted_end(text, i, '"')
            continue
        if text[i] == "'" and _rust_char_literal(text, i):
            i = _rust_quoted_end(text, i, "'")
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = len(text) if nl < 0 else nl + 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return open_idx, i + 1
        i += 1
    raise ValueError("unbalanced rust delimiter")


def rust_fn_body_span(text, name, start=0, end=None):
    limit = len(text) if end is None else end
    match = re.search(rf"\bfn\s+{re.escape(name)}\b", text[start:limit])
    if not match:
        return None
    i = start + match.end()
    paren = bracket = 0
    while i < limit:
        raw = _rust_raw_string_end(text, i)
        if raw is not None:
            i = raw
            continue
        if text[i] == '"':
            i = _rust_quoted_end(text, i, '"')
            continue
        if text[i] == "'" and _rust_char_literal(text, i):
            i = _rust_quoted_end(text, i, "'")
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = limit if nl < 0 else nl + 1
            continue
        if text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = limit if close < 0 else close + 2
            continue
        ch = text[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "{" and paren == 0 and bracket == 0:
            return rust_balanced_span(text, i)
        elif ch == ";" and paren == 0 and bracket == 0:
            return None
        i += 1
    return None


def rust_fn_body(text, name, start=0, end=None):
    span = rust_fn_body_span(text, name, start, end)
    if span is None:
        return None
    return text[span[0] + 1:span[1] - 1]


def rust_impl_span(text, name):
    match = re.search(rf"\bimpl(?:\s*<[^>]*>)?\s+{re.escape(name)}\b", text)
    if not match:
        return None
    brace = text.find("{", match.end())
    if brace < 0:
        return None
    return rust_balanced_span(text, brace)


def rust_array_body(text, decl):
    match = re.search(decl, text)
    if not match:
        return None
    open_idx = text.find("[", match.end() - 1)
    if open_idx < 0:
        open_idx = text.find("[", match.start())
    # The declaration itself contains `[Type; N]`; the initializer `[` is the next one after `=`.
    eq = text.find("=", match.start())
    open_idx = text.find("[", eq)
    if open_idx < 0:
        return None
    start, end = rust_balanced_span(text, open_idx, "[", "]")
    return text[start + 1:end - 1]


def camel_to_snake(name):
    return CAMEL_RE.sub("_", name).lower()


def require_nonempty_fn(text, name, label, start=0, end=None):
    body = rust_fn_body(text, name, start, end)
    if body is None:
        raise ValueError(f"{label} missing fn {name}")
    if not body.strip():
        raise ValueError(f"{label} empty fn body: {name}")
    return body


def check_k3_launch_catalog_text(catalog, profile, mcp, launch_tools):
    catalog = strip_rust_comments(catalog)
    profile = strip_rust_comments(profile)
    mcp = strip_rust_comments(mcp)
    if "pub struct LaunchCatalog" not in catalog:
        raise ValueError("K3 LaunchCatalog missing struct LaunchCatalog")
    native = re.search(r'pub const MCP_NATIVE_PROTOCOL: &str = "([^"]+)";', mcp)
    legacy = re.search(r'pub const MCP_LEGACY_PROTOCOL: &str = "([^"]+)";', mcp)
    if not native or native.group(1) != "2026-07-28" or not legacy or legacy.group(1) != "2025-06-18":
        raise ValueError("K3 wrong protocol version")
    array = rust_array_body(mcp, r"pub const LAUNCH_TOOL_SET: \[LaunchToolName; 13\] = \[")
    if array is None:
        raise ValueError("K3 missing LAUNCH_TOOL_SET")
    tools = [camel_to_snake(name) for name in re.findall(r"LaunchToolName::([A-Za-z0-9_]+)", array)]
    if len(tools) != 13 or len(set(tools)) != 13:
        raise ValueError("K3 LAUNCH_TOOL_SET must contain 13 unique tools")
    if set(tools) != set(launch_tools):
        raise ValueError("K3 LAUNCH_TOOL_SET drifted from launch_ops tools")
    if "task_canvas" in tools or "coordinate_board" in tools:
        raise ValueError("K3 LAUNCH_TOOL_SET leaked excluded tool")
    impl = rust_impl_span(catalog, "LaunchCatalog")
    if impl is None:
        raise ValueError("K3 LaunchCatalog missing impl")
    for name in ("load_for_protocol", "catalog_fingerprint", "trusted_catalog"):
        require_nonempty_fn(catalog, name, "K3", impl[0], impl[1])
    for name in ("flat_launch_profile", "validate_launch"):
        require_nonempty_fn(profile, name, "K3")


def check_k4_adapter_parity_text(adapter, launch):
    adapter = strip_rust_comments(adapter)
    array = rust_array_body(adapter, r"pub const LAUNCH_SUPPORTED_OPERATION_KEYS: \[&str; 26\] = \[")
    if array is None:
        raise ValueError("K4 26-op table missing")
    keys = re.findall(r'"([^"]+)"', array)
    if len(keys) != 26 or len(set(keys)) != 26:
        raise ValueError("K4 LAUNCH_SUPPORTED_OPERATION_KEYS must contain 26 unique ops")
    if "coordinate.lock_release" in keys:
        raise ValueError("K4 coordinate.lock_release reintroduced")
    if any("canvas" in key or key.startswith("task_canvas") for key in keys):
        raise ValueError("K4 task_canvas leaked")
    expected = set(launch)
    actual = set(keys)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing:
        raise ValueError("K4 adapter missing launch op: " + ", ".join(missing))
    if extra:
        raise ValueError("K4 adapter extra launch op: " + ", ".join(extra))
    body = require_nonempty_fn(adapter, "invoke_launch", "K4")
    if "LAUNCH_SUPPORTED_OPERATION_KEYS" not in body and "validated_launch" not in body:
        raise ValueError("K4 invoke_launch missing validation helper")


def index_rust_fns(text):
    found = {}
    for match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b", text):
        name = match.group(1)
        span = rust_fn_body_span(text, name, match.start())
        if span is None:
            continue
        found.setdefault(name, text[span[0] + 1:span[1] - 1])
    return found


def k5_reachable_names(text, roots):
    fns = index_rust_fns(text)
    pending = list(roots)
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        body = fns.get(name)
        if body is None:
            continue
        for called in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", body):
            if called in fns and called not in seen:
                pending.append(called)
    return seen, fns


def k5_reachable_evidence(text, roots):
    names, fns = k5_reachable_names(text, roots)
    return "\n".join(fns[name] for name in names if name in fns)


def check_k5_evidence_text(tests):
    tests = strip_rust_comments(tests)
    bodies = {}
    for name in K5_TEST_FNS:
        body = rust_fn_body(tests, name)
        if body is None:
            raise ValueError(f"K5 evidence missing {name}")
        if not body.strip():
            raise ValueError(f"K5 empty test body: {name}")
        bodies[name] = body
    evidence = k5_reachable_evidence(tests, K5_TEST_FNS)
    if not ASSERT_RE.search(evidence):
        raise ValueError("K5 missing active assertion")
    if "/mcp" not in evidence or "/mcp/legacy" not in evidence:
        raise ValueError("K5 missing /mcp or /mcp/legacy coverage")
    native_ok = "2026-07-28" in evidence or "MCP_NATIVE_PROTOCOL" in evidence
    legacy_ok = "2025-06-18" in evidence or "MCP_LEGACY_PROTOCOL" in evidence
    if not native_ok or not legacy_ok:
        raise ValueError("K5 missing protocol version coverage")
    if not re.search(r"\b13\b", evidence) or not re.search(r"\b26\b", evidence):
        raise ValueError("K5 missing 13-tool/26-op parity")
    if "lock_release" not in evidence or "task_canvas" not in evidence:
        raise ValueError("K5 missing lock_release or task_canvas exclusion")
    if "401" not in evidence or "unauthenticated" not in evidence:
        raise ValueError("K5 missing unauthenticated rejection")
    if "wrong native protocol" not in evidence or "400" not in evidence:
        raise ValueError("K5 missing wrong native protocol rejection")
    return bodies


def check_k3_launch_catalog():
    launch = json.loads((HERE / "launch_ops.json").read_text())["launch"]
    tools = sorted({action.split(".", 1)[0] for action in launch})
    check_k3_launch_catalog_text(
        K3_CATALOG.read_text(), K3_PROFILE.read_text(), K3_MCP.read_text(), tools
    )


def check_k4_adapter_parity(launch):
    check_k4_adapter_parity_text(K4_ADAPTER.read_text(), launch)


def check_k5_evidence_markers():
    check_k5_evidence_text(K5_TESTS.read_text())


def replace_rust_fn_body(text, name, inner):
    span = rust_fn_body_span(text, name)
    if span is None:
        raise ValueError(f"cannot replace missing fn {name}")
    return text[:span[0] + 1] + inner + text[span[1] - 1:]


def comment_rust_fn_asserts(text, names):
    lines = text.splitlines(keepends=True)
    spans = []
    for name in names:
        span = rust_fn_body_span(text, name)
        if span is None:
            raise ValueError(f"cannot comment missing fn {name}")
        spans.append(span)
    offsets = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line)
    out = []
    pos = 0
    for line in lines:
        start = pos
        pos += len(line)
        if any(span[0] <= start < span[1] for span in spans) and ASSERT_RE.search(line) and not line.lstrip().startswith("//"):
            out.append("// " + line)
        else:
            out.append(line)
    return "".join(out)


def reconcile_launch(candidate, v2, contract, *, freeze=False):
    actions, changed, inputs, new_scopes, v2_only, retired = contract
    launch = candidate["launch"]
    missing = actions.keys() - launch.keys()
    if missing:
        raise ValueError(f"missing launch action: {', '.join(sorted(missing))}")
    extra = launch.keys() - actions.keys()
    if extra:
        raise ValueError(f"unexpected launch action: {', '.join(sorted(extra))}")
    if candidate["default_exposure"] is not False:
        raise ValueError("candidate default exposure is forbidden")
    release = (candidate.get("retired") or {}).get("coordinate.lock_release")
    if not isinstance(release, dict) or release.get("freeze") != LOCK_RELEASE_FREEZE:
        raise ValueError("coordinate.lock_release retirement disposition missing or drifted")
    assert candidate["v2_only"] == v2_only, "ADR-0143 §1 v2-only dispositions or optional aliases changed"
    assert candidate["retired"] == retired, "ADR-0143 §1 retirement reasons or source anchors changed"
    mapped = {source: target for target, source in actions.items() if source is not None}
    excluded = {key: (disposition, alias) for disposition, rows in v2_only.items() for key, alias in rows.items()}
    assert (len(mapped) == sum(source is not None for source in actions.values())
            and not mapped.keys() & excluded.keys() and mapped.keys() | excluded.keys() == v2.keys()), "v2 55-action coverage"
    for action, row in launch.items():
        legacy = actions[action]
        assert row["v2"] == legacy, f"{action}: expected v2 alias {legacy}"
        prior = v2[legacy] if legacy else {}
        required_scope = prior["scope"] if legacy else new_scopes[action]
        if row["scope"] != required_scope:
            raise ValueError(f"wrong launch scope: {action} needs {required_scope}, got {row['scope']}")
        behavior = changed.get(action, "carry_forward")
        if action in inputs:
            behavior, schema = inputs[action]
            prior = {**prior, "input_schema": schema}
        assert row["behavior"] == behavior, f"{action}: ADR-0143 behavior"
        resolved = RESOLVED_LAUNCH.get(action)
        for field in ("input_schema", "output_schema", "confirmation", "meter"):
            expected = resolved[field] if resolved else prior[field]
            if resolved and pending_in(row.get(field)):
                raise ValueError(f"{action}: PENDING_M26 regression on {field}")
            assert row[field] == expected, f"{action}: {field} changed, expected {expected}"
        if action == "coordinate.record_acceptance":
            if "verifier_authorization" not in row or row["verifier_authorization"] in (None, PENDING):
                raise ValueError("coordinate.record_acceptance: missing verifier_authorization")
            if pending_in(row["verifier_authorization"]):
                raise ValueError("coordinate.record_acceptance: PENDING_M26 regression on verifier_authorization")
            assert row["verifier_authorization"] == VERIFIER_AUTHORIZATION, (
                f"{action}: M26 verifier authorization"
            )
        elif legacy is None:
            raise ValueError(f"{action}: unexpected launch action without v2 alias")
    if pending_in(launch) or pending_in(candidate["retired"]):
        raise ValueError("PENDING_M26 is forbidden in the reconciled launch fixture")
    review = {
        key: {"confirmation": v2[key]["confirmation"], "transaction": f"{v2[key]['action']}_candidate_atomically",
              "meter": v2[key]["meter"]}
        for key, target in v2_only["optional"].items() if target == "memory_manage.review_candidate"
    }
    if candidate["review_candidate"] != review:
        raise ValueError("review_candidate must preserve original confirmation, transaction and meter identities")
    pending = {action for action, row in launch.items() if pending_in(row)}
    pending.update(key for key, row in retired.items() if pending_in(row))
    if freeze and pending:
        raise ValueError(f"{PENDING}: cannot freeze {', '.join(sorted(pending))}")
    if freeze:
        raise ValueError("L3_OWNER_APPROVAL_REQUIRED: cannot freeze without owner approval")
    inventory = {}
    for key, op in v2.items():
        disposition, target = ("launch", mapped[key]) if key in mapped else excluded[key]
        inventory[key] = {**op, "candidate": target, "disposition": disposition, **retired.get(key, {})}
    return inventory


def candidate_gate(raw_lock, lock, *, freeze=False):
    baseline = Path("docs/architecture/Baseline_2.9.md").read_text()
    anchor = re.search(r"mcp_contract_lock_sha256` = `([a-f0-9]{64})`", baseline)
    assert anchor and hashlib.sha256(raw_lock).hexdigest() == anchor[1], "S-M1 Baseline lock anchor"
    manifest = (CONTRACT / "manifest.json").read_bytes()
    manifest_hash = hashlib.sha256(manifest).hexdigest()
    assert manifest_hash == lock["manifest_sha256"], "S-M1 manifest digest"
    v2 = v2_inventory(json.loads(manifest), lock, baseline)
    contract = launch_contract(ADR.read_text(), v2)
    status = json.loads((CONTRACT / STATUS_INPUT).read_text())
    check_status_input(status, v2["artifact.status"])
    handoff_input = json.loads((CONTRACT / HANDOFF_INPUT).read_text())
    handoff_output = json.loads((CONTRACT / HANDOFF_OUTPUT).read_text())
    acceptance_input = json.loads((CONTRACT / ACCEPTANCE_INPUT).read_text())
    acceptance_output = json.loads((CONTRACT / ACCEPTANCE_OUTPUT).read_text())
    candidate = json.loads((HERE / "launch_ops.json").read_text())
    launch = candidate["launch"]
    check_handoff_schemas(handoff_input, handoff_output, launch["coordinate.handoff"])
    check_acceptance_schemas(acceptance_input, acceptance_output, launch["coordinate.record_acceptance"])

    class LaunchReconciliation(unittest.TestCase):
        def test_rejects_status_input_from_other_version(self):
            key = "artifact.status"
            row, prior = launch[key], v2[key]
            invalid = {**launch, key: {**row, "input_schema": prior["input_schema"]}}
            with self.assertRaisesRegex(AssertionError, "artifact.status: input_schema"):
                reconcile_launch({**candidate, "launch": invalid}, v2, contract)
            with self.assertRaisesRegex(AssertionError, "artifact.status: v2 input"):
                check_status_input(status, {**prior, "input_schema": row["input_schema"]})

        def test_rejects_status_schema_drift(self):
            fields = status["properties"]
            metadata = status["x-humaux-operation"]
            for name, change in {
                "mixed": {"properties": {**fields, "artifact_id": fields["session_id"]}},
                "missing_session": {"required": ["action"]},
                "missing_workspace": {"properties": {k: v for k, v in fields.items() if k != "workspace_id"}},
                "scope": {"x-humaux-operation": {**metadata, "required_scope": "context:read"}},
                "feature": {"x-humaux-operation": {**metadata, "feature_key": "wrong"}},
                "meter": {"x-humaux-operation": {**metadata, "meter_kind": "zeroControl"}},
            }.items():
                with self.subTest(name=name), self.assertRaisesRegex(AssertionError, "artifact.status: launch input"):
                    check_status_input({**status, **change}, v2["artifact.status"])

        def test_rejects_status_identity_drift(self):
            key = "artifact.status"
            row = launch[key]
            invalid = {**launch, key: {**row, "scope": "context:read"}}
            with self.assertRaisesRegex(ValueError, "wrong launch scope: artifact.status"):
                reconcile_launch({**candidate, "launch": invalid}, v2, contract)
            for field, value in (("behavior", "carry_forward"), ("output_schema", PENDING),
                                 ("confirmation", PENDING), ("meter", launch["artifact.get"]["meter"])):
                invalid = {**launch, key: {**row, field: value}}
                reason = "ADR-0143 behavior" if field == "behavior" else field
                with self.subTest(field=field), self.assertRaisesRegex(AssertionError, "artifact.status: " + reason):
                    reconcile_launch({**candidate, "launch": invalid}, v2, contract)

        def test_rejects_missing_action(self):
            removed = next(iter(launch))
            incomplete = {key: row for key, row in launch.items() if key != removed}
            with self.assertRaisesRegex(ValueError, "missing launch action: " + re.escape(removed)):
                reconcile_launch({**candidate, "launch": incomplete}, v2, contract)

        def test_rejects_optional_action_on_launch(self):
            optional = next(iter(candidate["v2_only"]["optional"].values()))
            with self.assertRaisesRegex(ValueError, "unexpected launch action: " + re.escape(optional)):
                reconcile_launch({**candidate, "launch": {**launch, optional: {}}}, v2, contract)

        def test_rejects_wrong_scope(self):
            action, row = next(iter(launch.items()))
            wrong_scope = next(op["scope"] for op in v2.values() if op["scope"] != row["scope"])
            invalid = {**launch, action: {**row, "scope": wrong_scope}}
            with self.assertRaisesRegex(ValueError, "wrong launch scope: " + re.escape(action)):
                reconcile_launch({**candidate, "launch": invalid}, v2, contract)

        def test_rejects_wrong_review_identity(self):
            review = candidate["review_candidate"]
            first, second = review
            for action, other in ((first, second), (second, first)):
                for field in ("confirmation", "transaction", "meter"):
                    with self.subTest(action=action, field=field):
                        invalid = {**review, action: {**review[action], field: review[other][field]}}
                        with self.assertRaisesRegex(ValueError, "preserve original .* identities"):
                            reconcile_launch({**candidate, "review_candidate": invalid}, v2, contract)

        def test_rejects_default_exposure_of_pending_candidate(self):
            with self.assertRaisesRegex(ValueError, "default exposure"):
                reconcile_launch({**candidate, "default_exposure": True}, v2, contract)

        def test_rejects_freeze_with_pending_m26(self):
            pending_candidate = json.loads(json.dumps(candidate))
            pending_candidate["launch"]["coordinate.handoff"]["input_schema"] = PENDING
            pending_candidate["launch"]["coordinate.record_acceptance"]["meter"] = PENDING
            pending_candidate["retired"]["coordinate.lock_release"]["freeze"] = PENDING
            with self.assertRaisesRegex(ValueError, r"PENDING_M26|retirement disposition"):
                reconcile_launch(pending_candidate, v2, contract, freeze=True)

        def test_rejects_freeze_without_owner_approval(self):
            with self.assertRaisesRegex(ValueError, r"L3_OWNER_APPROVAL_REQUIRED: cannot freeze without owner approval"):
                reconcile_launch(candidate, v2, contract, freeze=True)

        def test_rejects_handoff_schema_meter_or_pending_regression(self):
            key = "coordinate.handoff"
            row = launch[key]
            for field, value, reason in (
                ("input_schema", "coordinate.schema.json#/oneOf/8", "input_schema"),
                ("output_schema", "coordinate.output.schema.json", "output_schema"),
                ("meter", {**row["meter"], "meter_kind": "zeroControl"}, "meter"),
                ("input_schema", PENDING, "PENDING_M26"),
            ):
                invalid = {**launch, key: {**row, field: value}}
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                    (AssertionError, ValueError), reason
                ):
                    reconcile_launch({**candidate, "launch": invalid}, v2, contract)

        def test_rejects_acceptance_schema_waived_verifier_or_pending_regression(self):
            key = "coordinate.record_acceptance"
            row = launch[key]
            for field, value, reason in (
                ("input_schema", "coordinate.schema.json#/oneOf/0", "input_schema"),
                ("output_schema", "coordinate.output.schema.json", "output_schema"),
                ("meter", PENDING, "PENDING_M26"),
            ):
                invalid = {**launch, key: {**row, field: value}}
                with self.subTest(field=field), self.assertRaisesRegex((AssertionError, ValueError), reason):
                    reconcile_launch({**candidate, "launch": invalid}, v2, contract)
            missing = {k: v for k, v in row.items() if k != "verifier_authorization"}
            with self.assertRaisesRegex(ValueError, "missing verifier_authorization"):
                reconcile_launch({**candidate, "launch": {**launch, key: missing}}, v2, contract)
            waived = {**acceptance_input, "properties": {
                **acceptance_input["properties"],
                "result": {**acceptance_input["properties"]["result"],
                           "enum": [*acceptance_input["properties"]["result"]["enum"], "WAIVED"]},
            }}
            with self.assertRaisesRegex(AssertionError, "WAIVED excluded"):
                check_acceptance_schemas(waived, acceptance_output, row)
            spoof = {**acceptance_input, "properties": {
                **acceptance_input["properties"],
                "verifier": {"type": "string"},
                "verifier_kind": {"type": "string"},
            }}
            with self.assertRaisesRegex(AssertionError, "client verifier spoof"):
                check_acceptance_schemas(spoof, acceptance_output, row)

        def test_rejects_lock_release_retirement_drift_or_omission(self):
            drifted = {**candidate["retired"], "coordinate.lock_release": {
                **candidate["retired"]["coordinate.lock_release"], "freeze": PENDING,
            }}
            with self.assertRaisesRegex(ValueError, "PENDING_M26|retirement disposition"):
                reconcile_launch({**candidate, "retired": drifted}, v2, contract)
            omitted = {key: row for key, row in candidate["retired"].items() if key != "coordinate.lock_release"}
            with self.assertRaisesRegex(ValueError, "retirement disposition missing or drifted"):
                reconcile_launch({**candidate, "retired": omitted}, v2, contract)
            missing_freeze = {**candidate["retired"], "coordinate.lock_release": {
                key: value for key, value in candidate["retired"]["coordinate.lock_release"].items()
                if key != "freeze"
            }}
            with self.assertRaisesRegex(ValueError, "retirement disposition missing or drifted"):
                reconcile_launch({**candidate, "retired": missing_freeze}, v2, contract)

        def test_rejects_wrong_profile_version(self):
            with self.assertRaisesRegex(ValueError, "wrong profile/version"):
                check_profile_versions({"/mcp": "2025-06-18", "/mcp/legacy": "2026-07-28"})
            with self.assertRaisesRegex(ValueError, "wrong profile/version"):
                check_profile_versions({"/mcp": "2026-07-28"})

        def test_rejects_duplicate_tool(self):
            with self.assertRaisesRegex(ValueError, "duplicate tool"):
                check_advertised_tools([*LAUNCH_TOOLS, "artifact"])

        def test_rejects_lock_release_reintroduced_into_launch(self):
            leaked = {**candidate, "launch": {**launch, "coordinate.lock_release": launch["coordinate.handoff"]}}
            with self.assertRaisesRegex(ValueError, "lock_release reintroduced"):
                check_launch_exclusions(leaked)
            with self.assertRaisesRegex(ValueError, "unexpected launch action: coordinate.lock_release"):
                reconcile_launch(leaked, v2, contract)

        def test_rejects_task_canvas_leak(self):
            leaked = {**candidate, "launch": {**launch, "coordinate.canvas_update": launch["coordinate.handoff"]}}
            with self.assertRaisesRegex(ValueError, "task_canvas leaked"):
                check_launch_exclusions(leaked)
            board = {**candidate, "launch": {**launch, "coordinate_board.canvas_get": launch["coordinate.handoff"]}}
            with self.assertRaisesRegex(ValueError, "task_canvas leaked"):
                check_launch_exclusions(board)

        def test_rejects_handoff_and_acceptance_schema_drift(self):
            with self.assertRaisesRegex(AssertionError, "coordinate.handoff: additionalProperties"):
                check_handoff_schemas({**handoff_input, "additionalProperties": True}, handoff_output,
                                      launch["coordinate.handoff"])
            with self.assertRaisesRegex(AssertionError, "coordinate.handoff: x-humaux-operation"):
                check_handoff_schemas({**handoff_input, "x-humaux-operation": {
                    **handoff_input["x-humaux-operation"], "meter_kind": "zeroControl",
                }}, handoff_output, launch["coordinate.handoff"])
            with self.assertRaisesRegex(AssertionError, "coordinate.record_acceptance: INDEPENDENT_REVIEW"):
                check_acceptance_schemas({**acceptance_input, "then": {"required": []}},
                                         acceptance_output, launch["coordinate.record_acceptance"])

        def test_rejects_k3_missing_or_renamed_launch_tool(self):
            mcp = K3_MCP.read_text().replace("LaunchToolName::Coordinate,", "LaunchToolName::Code,", 1)
            tools = sorted({action.split(".", 1)[0] for action in launch})
            with self.assertRaisesRegex(ValueError, "K3 LAUNCH_TOOL_SET drifted from launch_ops tools"):
                check_k3_launch_catalog_text(K3_CATALOG.read_text(), K3_PROFILE.read_text(), mcp, tools)

        def test_rejects_k3_wrong_protocol_version(self):
            mcp = K3_MCP.read_text().replace(
                'MCP_NATIVE_PROTOCOL: &str = "2026-07-28"',
                'MCP_NATIVE_PROTOCOL: &str = "2025-06-18"',
                1,
            )
            tools = sorted({action.split(".", 1)[0] for action in launch})
            with self.assertRaisesRegex(ValueError, "K3 wrong protocol version"):
                check_k3_launch_catalog_text(K3_CATALOG.read_text(), K3_PROFILE.read_text(), mcp, tools)

        def test_rejects_k3_commented_out_catalog_methods(self):
            tools = sorted({action.split(".", 1)[0] for action in launch})
            catalog = K3_CATALOG.read_text()
            profile = K3_PROFILE.read_text()
            mcp = K3_MCP.read_text()
            impl = rust_impl_span(catalog, "LaunchCatalog")
            self.assertIsNotNone(impl)
            for needle, missing in (
                ("    pub fn load_for_protocol", "load_for_protocol"),
                ("    pub fn catalog_fingerprint", "catalog_fingerprint"),
                ("    pub fn trusted_catalog(&self) -> Result<TrustedLaunchCatalog, ErrorCode>", "trusted_catalog"),
            ):
                commented = (
                    catalog[:impl[0]]
                    + catalog[impl[0]:impl[1]].replace(needle, "    // " + needle.strip(), 1)
                    + catalog[impl[1]:]
                )
                with self.subTest(method=missing), self.assertRaisesRegex(
                    ValueError, "K3 missing fn " + missing
                ):
                    check_k3_launch_catalog_text(commented, profile, mcp, tools)

        def test_rejects_k3_empty_validate_launch_body(self):
            profile = replace_rust_fn_body(K3_PROFILE.read_text(), "validate_launch", "\n")
            tools = sorted({action.split(".", 1)[0] for action in launch})
            with self.assertRaisesRegex(ValueError, "K3 empty fn body: validate_launch"):
                check_k3_launch_catalog_text(
                    K3_CATALOG.read_text(), profile, K3_MCP.read_text(), tools
                )

        def test_rejects_k4_missing_op(self):
            adapter = K4_ADAPTER.read_text().replace('"coordinate.handoff"', '"coordinate.task_block"', 1)
            with self.assertRaisesRegex(ValueError, "K4 adapter missing launch op: coordinate.handoff"):
                check_k4_adapter_parity_text(adapter, launch)

        def test_rejects_k4_reintroduced_lock_release_or_task_canvas(self):
            adapter = K4_ADAPTER.read_text()
            leaked_lock = adapter.replace(
                '    "coordinate.record_acceptance",\n',
                '    "coordinate.record_acceptance",\n    "coordinate.lock_release",\n',
                1,
            )
            with self.assertRaisesRegex(ValueError, "K4 LAUNCH_SUPPORTED_OPERATION_KEYS must contain 26 unique ops"):
                check_k4_adapter_parity_text(leaked_lock, launch)
            leaked_canvas = adapter.replace(
                '    "coordinate.record_acceptance",\n',
                '    "coordinate.record_acceptance",\n    "coordinate.canvas_update",\n',
                1,
            )
            with self.assertRaisesRegex(ValueError, "K4 LAUNCH_SUPPORTED_OPERATION_KEYS must contain 26 unique ops"):
                check_k4_adapter_parity_text(leaked_canvas, launch)
            swapped_lock = adapter.replace('"coordinate.handoff"', '"coordinate.lock_release"', 1)
            with self.assertRaisesRegex(ValueError, "K4 coordinate.lock_release reintroduced"):
                check_k4_adapter_parity_text(swapped_lock, launch)
            swapped_canvas = adapter.replace('"coordinate.handoff"', '"task_canvas.get"', 1)
            with self.assertRaisesRegex(ValueError, "K4 task_canvas leaked"):
                check_k4_adapter_parity_text(swapped_canvas, launch)

        def test_rejects_k4_duplicate_or_wrong_count(self):
            adapter = K4_ADAPTER.read_text().replace(
                '"coordinate.record_acceptance"', '"coordinate.handoff"', 1
            )
            with self.assertRaisesRegex(ValueError, "K4 LAUNCH_SUPPORTED_OPERATION_KEYS must contain 26 unique ops"):
                check_k4_adapter_parity_text(adapter, launch)

        def test_rejects_k4_empty_or_stub_invoke_launch(self):
            empty = replace_rust_fn_body(K4_ADAPTER.read_text(), "invoke_launch", "\n")
            with self.assertRaisesRegex(ValueError, "K4 empty fn body: invoke_launch"):
                check_k4_adapter_parity_text(empty, launch)
            stub = replace_rust_fn_body(
                K4_ADAPTER.read_text(),
                "invoke_launch",
                "\n        Err(ErrorCode::Internal)\n    ",
            )
            with self.assertRaisesRegex(ValueError, "K4 invoke_launch missing validation helper"):
                check_k4_adapter_parity_text(stub, launch)

        def test_rejects_k5_missing_test_function(self):
            tests = K5_TESTS.read_text().replace(
                "fn m26_k5_s_m1_same_header_handshake_both_profiles",
                "fn m26_k5_removed_handshake",
                1,
            )
            with self.assertRaisesRegex(
                ValueError, "K5 evidence missing m26_k5_s_m1_same_header_handshake_both_profiles"
            ):
                check_k5_evidence_text(tests)

        def test_rejects_k5_empty_test_body(self):
            tests = replace_rust_fn_body(
                K5_TESTS.read_text(),
                "m26_k5_dual_profile_launch_catalog_parity_and_v2_replay",
                "\n",
            )
            with self.assertRaisesRegex(
                ValueError,
                "K5 empty test body: m26_k5_dual_profile_launch_catalog_parity_and_v2_replay",
            ):
                check_k5_evidence_text(tests)

        def test_rejects_k5_commented_out_assertion(self):
            raw = K5_TESTS.read_text()
            reachable, _ = k5_reachable_names(strip_rust_comments(raw), K5_TEST_FNS)
            tests = comment_rust_fn_asserts(raw, reachable)
            with self.assertRaisesRegex(ValueError, "K5 missing active assertion"):
                check_k5_evidence_text(tests)

        def test_rejects_k5_dropped_legacy_or_wrong_protocol_assertion(self):
            tests = K5_TESTS.read_text().replace("/mcp/legacy", "/mcp/retired")
            with self.assertRaisesRegex(ValueError, "K5 missing /mcp or /mcp/legacy coverage"):
                check_k5_evidence_text(tests)
            dropped = K5_TESTS.read_text().replace("wrong native protocol", "native protocol ok")
            dropped = dropped.replace("assert_eq!(wrong_status, 400, \"{wrong}\");", "")
            with self.assertRaisesRegex(ValueError, "K5 missing wrong native protocol rejection"):
                check_k5_evidence_text(dropped)

    inventory = reconcile_launch(candidate, v2, contract)
    check_profile_versions(PROTOCOL)
    check_advertised_tools(sorted({action.split(".", 1)[0] for action in launch}))
    check_launch_exclusions(candidate)
    check_k3_launch_catalog()
    check_k4_adapter_parity(launch)
    check_k5_evidence_markers()
    cases = unittest.defaultTestLoader.loadTestsFromTestCase(LaunchReconciliation)
    assert unittest.TextTestRunner(verbosity=2).run(cases).wasSuccessful(), "M00-PRELOCK launch reconciliation failed"
    if freeze:
        reconcile_launch(candidate, v2, contract, freeze=True)
    print(f"M00-PRELOCK launch reconciliation pass: v2=9/{len(inventory)} "
          f"launch={len({action.split('.')[0] for action in launch})}/{len(launch)} "
          f"retired={len(candidate['retired'])} default_exposure=false freeze={FREEZE_GATE} "
          f"inventory_sha256={digest(inventory)} candidate_sha256={digest(candidate)}", flush=True)
    return manifest_hash, inventory


def normalized_context(reply):
    assert reply["isError"] is False, "authorized Context"
    result = reply["structuredContent"]
    handoff = result["handoff"]
    assert type(handoff.pop("context_snapshot_seq")) is int, "Context snapshot sequence"
    assert re.fullmatch(r"[0-9a-f]{64}", handoff.pop("snapshot_token_sha256")), "Context snapshot digest"
    return result


def reconnect_grant(path, env, token_url, common, tokens):
    ttl = int(env["HUMAUX_GATEWAY_AUTH_OAUTH_ACCESS_TTL_SECONDS"])
    initial_access = tokens["access_token"]
    for attempt in range(1, 6):
        rotated = rotate(token_url, common, tokens)
        access = rotated["access_token"]
        # M02 D3 signs whole-second expiry alongside stable grant claims.
        previous_expiry = int(bytes.fromhex(tokens["access_token"]).split(b"\x01", 2)[1])
        expiry = int(bytes.fromhex(access).split(b"\x01", 2)[1])
        same_access = access == tokens["access_token"]
        assert (expiry == previous_expiry) == same_access, f"{path} access token expiry equivalence"
        if same_access:
            assert rotated["expires_in"] == tokens["expires_in"] == ttl, f"{path} full access lifetime"
            print(f"{path} same-second OAuth witness: access_expiry_equal=true access_equal=true "
                  f"refresh_rotated=true scope={','.join(sorted(SCOPES))} attempts={attempt} "
                  f"reconnect_access_equals_initial={str(access == initial_access).lower()}", flush=True)
            return rotated
        tokens = rotated
    raise AssertionError(f"{path} no same-second refresh pair in five rotations")


def compare(path, env, commands, advertised_hash):
    workspace = env["OAUTH_TEST_WORKSPACE"]
    token_url, common, tokens = authorize(env, path)
    tokens = rotate(token_url, common, tokens)
    payload = {
        "url": common["resource"], "token": tokens["access_token"], "legacy": path.endswith("/legacy"),
        "expired": False, "calls": [
            ["context", {"action": "assemble", "workspace_id": workspace}],
            ["coordinate", {"action": "task_submit", "title": "S-M6 protocol fixture", "description": "Synthetic task"}],
            ["context", {"action": "assemble", "workspace_id": "8535189e-3f64-4737-a397-76b9c2882027"}],
            ["coordinate", {"action": "canvas_get", "workspace_id": workspace}],
        ],
    }
    contexts, tasks = [], []
    for label, command in commands:
        reply = cli_receipt(command, env, payload)
        assert reply["handshake"] == [PROTOCOL[path]], f"{path} {label} handshake revision"
        actual = tools_digest(reply["tools"])
        assert actual == advertised_hash, f"{path} {label} advertised tool drift: {actual} != {advertised_hash}"
        context, coordination, forbidden, unavailable = reply["calls"]
        contexts.append(normalized_context(context))
        assert coordination["isError"] is False, f"{path} {label} task_submit"
        tasks.append(UUID(coordination["structuredContent"]["task_id"]))
        assert forbidden == {"rejected": True}, f"{path} {label} FORBIDDEN"
        assert unavailable == {"isError": True, "structuredContent": {"code": "DEPENDENCY_UNAVAILABLE"}}, (
            f"{path} {label} DEPENDENCY_UNAVAILABLE"
        )
    assert len(set(tasks)) == len(commands), f"{path} each SDK submitted a distinct task"
    assert digest(contexts[0]) == digest(contexts[1]), f"{path} SDK Context field mismatch"

    tokens = reconnect_grant(path, env, token_url, common, tokens)
    payload = {**payload, "token": tokens["access_token"], "calls": payload["calls"][:1]}
    for (label, command), context in zip(commands, contexts, strict=True):
        reconnected = cli_receipt(command, env, payload)
        assert reconnected["handshake"] == [PROTOCOL[path]], f"{path} {label} reconnect handshake revision"
        replay_hash = tools_digest(reconnected["tools"])
        assert replay_hash == advertised_hash, f"{path} {label} reconnect advertised tool drift: {replay_hash}"
        replay, = reconnected["calls"]
        assert normalized_context(replay) == context, f"{path} {label} reconnect changed authorized v2 Context"
        print(f"{path} {label} v2 reconnect pass: protocol={PROTOCOL[path]} "
              f"tools_sha256={replay_hash} context_sha256={digest(context)}", flush=True)

    client_id = common["client_id"]
    changed = query(
        "UPDATE control.oauth_grants SET grant_max_expires_at=clock_timestamp()+interval '5 seconds' "
        f"WHERE client_id='{client_id}' RETURNING 'short grant';", env,
    )
    assert changed.splitlines().count("short grant") == 1, "one disposable OAuth grant"
    short = rotate(token_url, common, tokens)
    assert 0 < short["expires_in"] <= 5, "access lifetime capped by fixture grant"
    time.sleep(short["expires_in"] + 1)
    payload.update(token=short["access_token"], expired=True, calls=[])
    for label, command in commands:
        assert cli_receipt(command, env, payload) == {"handshake": {"rejected": True}}, f"{path} {label} expired bearer"
    return digest(contexts[0])


def main():
    raw_lock = (CONTRACT / "contract-lock.json").read_bytes()
    lock = json.loads(raw_lock)
    args = sys.argv[1:]
    assert args in ([], ["--candidate-only"], ["--freeze-candidate"]), "unknown reference matrix arguments"
    manifest, inventory = candidate_gate(raw_lock, lock, freeze=args == ["--freeze-candidate"])
    if args == ["--candidate-only"]:
        print(json.dumps(inventory, sort_keys=True))
        return
    if args:
        return
    python = str(Path(os.environ["OAUTH_CLIENT_TEMP"]) / "reference-python/bin/python")
    commands = (("TypeScript", ["node", str(HERE / "client.mjs")]), ("Python", [python, str(HERE / "client.py")]))
    with witness(wire=ReferenceWire, port=0) as proxy:
        assert proxy.server_port != 18171, "reserved host rig port"
        origin = f"http://127.0.0.1:{proxy.server_port}"
        with gateway(origin=origin) as gateway_env:
            contexts = compare_profiles(proxy, gateway_env, commands, lock)
    assert len(set(contexts.values())) == 1, "cross-profile Context field mismatch"
    print(f"contract manifest_sha256={manifest} dynamic_oauth_origin={origin}")
    for name, transport, auth, paths, missing in PROFILES:
        assert all(path in contexts for path in paths), f"{name} missing protocol receipt"
        print(f"{name} | {transport} | {auth} | tools/list + tools/call | supported | " + ", ".join(paths) + " pass")
        for unsupported in missing:
            print(f"{name} | {unsupported} | not_applicable (missing server transport: {unsupported})")


def compare_profiles(proxy, gateway_env, commands, lock):
    contexts = {}
    events = proxy.events
    for path, version in PROTOCOL.items():
        proxy.resource_path = path
        events.clear()
        contexts[path] = compare(path, gateway_env, commands, lock["advertised_tools_sha256"])
        for event in ("PRM", "ASM", "DCR", "authorize", "consent", "code", "protocol", "refresh"):
            assert (event, True) in events, f"{path} missing wire receipt: {event}"
        calls = [(200, None), (200, None), (403, "FORBIDDEN"), (200, "DEPENDENCY_UNAVAILABLE")]
        calls = calls * len(commands) + [(200, None)] * len(commands)
        assert [value for key, value in events if key == "call"] == calls, f"{path} tools/call wire semantics"
        list_hashes = [value for key, value in events if key == "tool_hash"]
        assert list_hashes == [lock["advertised_tools_sha256"]] * (2 * len(commands)), f"{path} raw tools/list drift"
        assert sum(event == ("invalid_token", True) for event in events) >= len(commands), f"{path} expired challenge"
        print(f"{path} {version} pass: SDKs=2 OAuth DCR/PKCE and refresh rotation context_sha256={contexts[path]} "
              f"advertised_sha256={lock['advertised_tools_sha256']} raw_lists={len(list_hashes)} task_submit=200 "
              "FORBIDDEN=403 DEPENDENCY_UNAVAILABLE=tool_error expired=401/invalid_token", flush=True)
    return contexts


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, RuntimeError, ValueError) as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(f"Reference matrix fixture failed: {type(error).__name__}")
