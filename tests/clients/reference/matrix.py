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
LAUNCH_ACTIONS = set("""
context.assemble continuity.get continuity_publish.publish
remember.put remember.begin_batch remember.put_batch ingest_status.batch_status
recall.search memory.get memory.enumerate memory.grep experience_lookup.lookup
memory_manage.correct memory_manage.supersede memory_forget.forget
artifact.status artifact.get artifact.search artifact_upload.create_upload
coordinate.task_submit coordinate.task_claim coordinate.task_heartbeat coordinate.task_complete
coordinate.task_fail coordinate.handoff coordinate.record_acceptance
""".split())
LAUNCH_ALIASES = {
    "continuity_publish.publish": "continuity.publish",
    "ingest_status.batch_status": "remember.batch_status",
    "memory_manage.correct": "memory.correct",
    "memory_manage.supersede": "memory.supersede",
    "memory_forget.forget": "memory.forget",
    "artifact_upload.create_upload": "artifact.create_upload",
    "coordinate.record_acceptance": None,
}
V2_ONLY = {
    "canvas_hold": {
        "coordinate.canvas_get": "coordinate_board.canvas_get",
        "coordinate.canvas_update": "coordinate.canvas_update",
    },
    "optional": {
        "memory.confirm": "memory_manage.review_candidate",
        "memory.reject": "memory_manage.review_candidate",
        "memory.note_put": "memory_manage.note_put",
        "coordinate.task_block": "coordinate.task_block",
        "coordinate.task_resume": "coordinate.task_resume",
        "coordinate.task_cancel": "coordinate.task_cancel",
    },
    "removed": dict.fromkeys("""
        memory.pin memory.unpin memory.bind memory.unbind memory.archive memory.unarchive
        memory.restore memory.subject_register memory.subject_link_key memory.annotate_affect
        artifact.list coordinate.lock_acquire coordinate.lock_release
    """.split()),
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
    assert declared_only <= inventory.keys() and len(declared_only) == 25, "v2 wired 30 / declared-only 25"
    return inventory


def reconcile_launch(candidate, v2):
    launch = candidate["launch"]
    missing = LAUNCH_ACTIONS - launch.keys()
    if missing:
        raise ValueError(f"missing launch action: {', '.join(sorted(missing))}")
    extra = launch.keys() - LAUNCH_ACTIONS
    if extra:
        raise ValueError(f"unexpected launch action: {', '.join(sorted(extra))}")
    v2_only = {**V2_ONLY, "m16_deferred": dict.fromkeys(key for key in v2 if key.startswith("code."))}
    assert candidate["v2_only"] == v2_only, "ADR-0143 §1 v2-only dispositions or optional aliases changed"
    mapped = {source: target for target in LAUNCH_ACTIONS if (source := LAUNCH_ALIASES.get(target, target))}
    excluded = {key: (disposition, alias) for disposition, rows in v2_only.items() for key, alias in rows.items()}
    assert not mapped.keys() & excluded.keys() and mapped.keys() | excluded.keys() == v2.keys(), "v2 55-action coverage"
    for action, row in launch.items():
        legacy = LAUNCH_ALIASES.get(action, action)
        assert row["v2"] == legacy, f"{action}: expected v2 alias {legacy}"
        prior = v2[legacy] if legacy else {}
        required_scope = prior.get("scope", "coordination:manage")
        if row["scope"] != required_scope:
            raise ValueError(f"wrong launch scope: {action} needs {required_scope}, got {row['scope']}")
        behavior = {
            "coordinate.handoff": "run_yield(HANDOFF)",
            "coordinate.record_acceptance": "ADR-0106 D-D record_acceptance",
        }.get(action, "carry_forward")
        assert row["behavior"] == behavior, f"{action}: ADR-0143 behavior"
        for field in ("input_schema", "output_schema", "confirmation", "meter"):
            expected = None if field.endswith("_schema") and behavior != "carry_forward" else prior.get(field)
            assert row[field] == expected, f"{action}: {field} changed, expected {expected}"
    inventory = {}
    for key, op in v2.items():
        disposition, target = ("launch", mapped[key]) if key in mapped else excluded[key]
        inventory[key] = {**op, "candidate": target, "disposition": disposition}
    return inventory


def candidate_gate(raw_lock, lock):
    baseline = Path("docs/architecture/Baseline_2.9.md").read_text()
    anchor = re.search(r"mcp_contract_lock_sha256` = `([a-f0-9]{64})`", baseline)
    assert anchor and hashlib.sha256(raw_lock).hexdigest() == anchor[1], "S-M1 Baseline lock anchor"
    manifest = (CONTRACT / "manifest.json").read_bytes()
    manifest_hash = hashlib.sha256(manifest).hexdigest()
    assert manifest_hash == lock["manifest_sha256"], "S-M1 manifest digest"
    v2 = v2_inventory(json.loads(manifest), lock, baseline)
    candidate = json.loads((HERE / "launch_ops.json").read_text())
    launch = candidate["launch"]

    class LaunchReconciliation(unittest.TestCase):
        def test_rejects_missing_action(self):
            removed = next(iter(launch))
            incomplete = {key: row for key, row in launch.items() if key != removed}
            with self.assertRaisesRegex(ValueError, "missing launch action: " + re.escape(removed)):
                reconcile_launch({**candidate, "launch": incomplete}, v2)

        def test_rejects_wrong_scope(self):
            action, row = next(iter(launch.items()))
            wrong_scope = next(op["scope"] for op in v2.values() if op["scope"] != row["scope"])
            invalid = {**launch, action: {**row, "scope": wrong_scope}}
            with self.assertRaisesRegex(ValueError, "wrong launch scope: " + re.escape(action)):
                reconcile_launch({**candidate, "launch": invalid}, v2)

    inventory = reconcile_launch(candidate, v2)
    cases = unittest.defaultTestLoader.loadTestsFromTestCase(LaunchReconciliation)
    assert unittest.TextTestRunner(verbosity=2).run(cases).wasSuccessful(), "M00-PREP launch reconciliation failed"
    print(f"M00-PREP launch reconciliation pass: v2=9/{len(inventory)} "
          f"launch={len({action.split('.')[0] for action in launch})}/{len(launch)} "
          f"inventory_sha256={digest(inventory)} candidate_sha256={digest(candidate)}", flush=True)
    return manifest_hash, inventory


def normalized_context(reply):
    assert reply["isError"] is False, "authorized Context"
    result = reply["structuredContent"]
    handoff = result["handoff"]
    assert type(handoff.pop("context_snapshot_seq")) is int, "Context snapshot sequence"
    assert re.fullmatch(r"[0-9a-f]{64}", handoff.pop("snapshot_token_sha256")), "Context snapshot digest"
    return result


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

    refreshed = rotate(token_url, common, tokens)
    assert refreshed["access_token"] != tokens["access_token"], f"{path} reconnect must use a fresh bearer"
    tokens = refreshed
    payload = {**payload, "token": refreshed["access_token"], "calls": payload["calls"][:1]}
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
    manifest, inventory = candidate_gate(raw_lock, lock)
    if sys.argv[1:] == ["--candidate-only"]:
        print(json.dumps(inventory, sort_keys=True))
        return
    assert not sys.argv[1:], "expected no arguments or --candidate-only"
    python = str(Path(os.environ["OAUTH_CLIENT_TEMP"]) / "reference-python/bin/python")
    commands = (("TypeScript", ["node", str(HERE / "client.mjs")]), ("Python", [python, str(HERE / "client.py")]))
    contexts = {}
    with gateway() as gateway_env:
        for path, version in PROTOCOL.items():
            with witness(path, ReferenceWire) as events:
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
    assert len(set(contexts.values())) == 1, "cross-profile Context field mismatch"
    print(f"contract manifest_sha256={manifest}")
    for name, transport, auth, paths, missing in PROFILES:
        assert all(path in contexts for path in paths), f"{name} missing protocol receipt"
        print(f"{name} | {transport} | {auth} | tools/list + tools/call | supported | " + ", ".join(paths) + " pass")
        for unsupported in missing:
            print(f"{name} | {unsupported} | not_applicable (missing server transport: {unsupported})")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, RuntimeError) as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(f"Reference matrix fixture failed: {type(error).__name__}")
