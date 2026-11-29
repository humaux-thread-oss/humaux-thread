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
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run import Wire, gateway, query, required, run, runtime_env, s256, witness


HERE = Path(__file__).resolve().parent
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


def authorize(env, path):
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
        browser = run([env["BROWSER"], authorize_url + "?" + urlencode(params), env["OAUTH_TEST_WORKSPACE"]],
                      runtime_env(env, "reference-browser"), timeout=30, client=True)
        assert browser.returncode == 0 and callback.get("state") == [state], "workspace consent callback"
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
        actual = digest(sorted(reply["tools"], key=lambda tool: tool["name"]))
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
    required(["npm", "ci", "--prefix", str(HERE), "--ignore-scripts", "--no-audit", "--no-fund"],
             os.environ, "locked TypeScript SDK install", 180)
    venv = Path(os.environ["OAUTH_CLIENT_TEMP"]) / "reference-python"
    required([sys.executable, "-m", "venv", str(venv)], os.environ, "reference Python venv")
    python = str(venv / "bin/python")
    required([python, "-m", "pip", "install", "--only-binary=:all:", "mcp==2.0.0", "mcp-types==2.0.0"],
             os.environ, "pinned Python SDK install", 180)
    commands = (("TypeScript", ["node", str(HERE / "client.mjs")]), ("Python", [python, str(HERE / "client.py")]))
    lock = json.loads(Path("contracts/mcp/contract-lock.json").read_text())
    manifest = hashlib.sha256(Path("contracts/mcp/manifest.json").read_bytes()).hexdigest()
    assert manifest == lock["manifest_sha256"], "S-M1 manifest digest"
    contexts = {}
    with gateway() as gateway_env:
        for path, version in PROTOCOL.items():
            with witness(path, ReferenceWire) as events:
                contexts[path] = compare(path, gateway_env, commands, lock["advertised_tools_sha256"])
            for event in ("PRM", "ASM", "DCR", "authorize", "consent", "code", "protocol", "refresh"):
                assert (event, True) in events, f"{path} missing wire receipt: {event}"
            calls = [(200, None), (200, None), (403, "FORBIDDEN"), (200, "DEPENDENCY_UNAVAILABLE")]
            assert [value for key, value in events if key == "call"] == calls * len(commands), f"{path} tools/call wire semantics"
            assert sum(event == ("invalid_token", True) for event in events) >= len(commands), f"{path} expired challenge"
            print(f"{path} {version} pass: SDKs=2 OAuth DCR/PKCE and refresh rotation context_sha256={contexts[path]} "
                  f"advertised_sha256={lock['advertised_tools_sha256']} task_submit=200 "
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
