"""S-M6 TypeScript reference client against the containerized S-M3 fixture."""

import hashlib
import json
import os
from pathlib import Path
import re
from socketserver import BaseRequestHandler, UnixStreamServer
import subprocess
import sys
import threading
from uuid import UUID


root = Path(sys.argv[1])
clients = Path("tests/clients").resolve()
sys.path.insert(0, str(clients / "reference"))
sys.path.insert(0, str(clients))
os.environ.update(OAUTH_CLIENT_TEMP=str(root), OAUTH_CLIENT_FAULT="none")
from browser import open_authorization
from matrix import authorize, digest, normalized_context, PROTOCOL


class LoginCode(BaseRequestHandler):
    def handle(self):
        try:
            code = subprocess.check_output(
                ["bash", "deploy/host-e2e/rig.sh", "code", str(root)], timeout=8, text=True,
            ).strip()
            if re.fullmatch(r"[0-9]{6}", code):
                self.request.sendall((code + "\n").encode())
        except (OSError, subprocess.SubprocessError):
            pass


def main():
    workspace = str(UUID((root / "workspace").read_text().strip()))
    origin = "http://127.0.0.1:18171"
    lock = json.loads(Path("contracts/mcp/contract-lock.json").read_text())
    socket_path = root / "code.sock"
    os.environ.update(OAUTH_TEST_ORIGIN=origin, OAUTH_TEST_EMAIL="host-e2e@example.test",
                      OAUTH_TEST_CODE_SOCKET=str(socket_path), OAUTH_TEST_WORKSPACE=workspace)
    profiles = {}
    with UnixStreamServer(str(socket_path), LoginCode) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path, version in PROTOCOL.items():
                _, common, tokens = authorize(os.environ, path, open_browser=open_authorization)
                payload = {
                    "url": common["resource"], "token": tokens["access_token"],
                    "legacy": path.endswith("/legacy"),
                    "calls": [["context", {"action": "assemble", "workspace_id": workspace}]],
                }
                reply = subprocess.run(
                    ["node", str(root / "reference/client.mjs")], input=json.dumps(payload), text=True,
                    capture_output=True, check=True, timeout=30,
                    env={"PATH": os.environ["PATH"], "HOME": str(root / "npm-home")},
                )
                reply = json.loads(reply.stdout)
                assert reply["handshake"] == [version], "protocol revision"
                tools = digest(sorted(reply["tools"], key=lambda tool: tool["name"]))
                assert tools == lock["advertised_tools_sha256"], "S-M1 tool digest"
                context, = reply["calls"]
                handoff = context["structuredContent"]["handoff"]
                snapshot = handoff["snapshot_token_sha256"]
                sequence = handoff["context_snapshot_seq"]
                profiles[path] = {
                    "protocol": version, "oauth": "DCR + S256 + workspace consent",
                    "context_sha256": digest(normalized_context(context)),
                    "snapshot_token_sha256": snapshot, "context_snapshot_seq": sequence,
                }
        finally:
            server.shutdown()
            thread.join()
            socket_path.unlink()
    assert len({profile["context_sha256"] for profile in profiles.values()}) == 1, "profile Context parity"
    print(json.dumps({
        "source_sha": (root / "artifact/SOURCE_SHA").read_text().strip(),
        "build_run": (root / "artifact/BUILD_RUN").read_text().strip(),
        "artifact_sha256": (root / "artifact/bin.tar.gz.sha256").read_text().split()[0],
        "workspace_id": workspace, "sdk": "S-M6 TypeScript",
        "manifest_sha256": hashlib.sha256(Path("contracts/mcp/manifest.json").read_bytes()).hexdigest(),
        "profiles": profiles,
    }, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Host E2E reference check failed: {type(error).__name__}")
