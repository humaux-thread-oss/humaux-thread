"""One synthetic projection for the optional host startup rig."""

from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
from socketserver import UnixStreamServer
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


VECTOR = [1.0, 0.0, 0.0, 0.0]
EMBEDDING = {
    "schema_version": 1, "outcome": "EMBEDDED", "vector": VECTOR, "dimension": len(VECTOR),
    "provider_id": "host-fixture", "model_id": "fixed-vector", "model_revision": "1",
}


def seed_qdrant(fixture):
    client = build_opener(ProxyHandler({}))

    def put(path, body):
        request = Request("http://127.0.0.1:6333/collections/startup_fixture" + path,
                          json.dumps(body).encode(), {"Content-Type": "application/json"}, method="PUT")
        with client.open(request, timeout=5) as reply:
            if json.load(reply)["status"] != "ok":
                raise RuntimeError("synthetic Qdrant seed refused")

    try:
        with client.open("http://127.0.0.1:6333/collections/startup_fixture", timeout=5):
            pass
    except HTTPError as error:
        if error.code != 404:
            raise
        error.close()
        put("", {"vectors": {"size": len(VECTOR), "distance": "Cosine"},
                 "sparse_vectors": {"bm25": {"modifier": "idf"}}})
    put("/index?wait=true", {"field_name": "tenant_id", "field_schema": {"type": "keyword", "is_tenant": True}})
    put("/index?wait=true", {"field_name": "subject_ids", "field_schema": "uuid"})
    now = int(time.time())
    put("/points?wait=true", {"points": [{
        "id": fixture["point"], "vector": VECTOR,
        "payload": {
            "memory_id": fixture["memory"], "tenant_id": fixture["tenant"],
            "workspace_id": fixture["workspace"], "visibility_workspace_id": fixture["workspace"],
            "visibility_class": "WORKSPACE_SHARED", "object_type": "memory_record",
            "memory_type": "LESSON", "status": "active", "authority": "PrivateKnowledge",
            "created_at": now, "effective_at": now, "embedding_version": "host-fixture-v1",
            "projection_version": "v1", "source_stream_seq": 0, "archived": False,
            "data_class": "INTERNAL", "egress_disposition": "ALLOWED",
        },
    }]})


class EmbeddingHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, payload):
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/internal/v1/retrieval/readyz":
            self.send_error(404)
            return
        self.reply({"status": "ready"})

    def do_POST(self):
        if self.path != "/internal/v1/retrieval/query-embedding":
            self.send_error(404)
            return
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 4096:
                raise ValueError
            request = json.loads(self.rfile.read(length))
            if (request["schema_version"] != 1 or request["tenant_hint"] != self.server.fixture["tenant"]
                    or request["query"] != self.server.fixture["marker"]):
                raise ValueError
            call_id = request["call_id"]
        except (KeyError, TypeError, ValueError):
            self.send_error(400)
            return
        self.reply({**EMBEDDING, "call_id": call_id})


if __name__ == "__main__":
    fixture = json.loads(Path("/seed.json").read_bytes())
    socket = Path("/tmp/embedding.sock")
    socket.unlink(missing_ok=True)
    seed_qdrant(fixture)
    with UnixStreamServer(str(socket), EmbeddingHandler) as server:
        server.fixture = fixture
        socket.chmod(0o660)
        server.serve_forever()
