import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import runner


class FailClosed(unittest.TestCase):
    def manifest(self, **changes):
        payload = {"corpus_sha256": "sha256:" + "a" * 64, "index_generation": "gen-1", "cases": [
            {"id": "one", "query": "test", "workspace_id": "00000000-0000-0000-0000-000000000001",
             "slices": sorted(runner.SLICES), "forbidden_memory_ids": []}]}
        payload.update(changes)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps(payload))
            return runner.manifest_cases(path)

    def test_missing_slice(self):
        with self.assertRaisesRegex(ValueError, "missing matrix slices"):
            self.manifest(cases=[{"id": "one", "query": "q", "workspace_id": "w", "slices": ["degree_low"], "forbidden_memory_ids": []}])

    def test_non_object_manifest(self):
        with self.assertRaisesRegex(ValueError, "manifest root must be an object"):
            self.manifest_root_list()

    def manifest_root_list(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text("[]")
            return runner.manifest_cases(path)

    def test_missing_pin(self):
        with self.assertRaisesRegex(ValueError, "pinned corpus"):
            self.manifest(corpus_sha256=None)

    def test_reject_insecure_gateway_and_redirect(self):
        self.assertFalse(runner.secure_gateway_url("http://example.com/mcp"))
        self.assertFalse(runner.secure_gateway_url("http://localhost/mcp"))
        self.assertTrue(runner.secure_gateway_url("http://127.0.0.1:8080/mcp"))
        self.assertTrue(runner.secure_gateway_url("https://example.com/mcp"))
        self.assertIsNone(runner.NoRedirects().redirect_request(None, None, 307, "", {}, "https://elsewhere/mcp"))

    def test_mcp_accepts_json_and_events(self):
        with patch.object(runner, "build_opener") as opener:
            opener.return_value.open.side_effect = OSError("no live gateway")
            with self.assertRaises(OSError):
                runner.recall("https://example.com/mcp", "test-token", {"query": "q", "workspace_id": "w"})
            self.assertEqual(opener.return_value.open.call_args.args[0].get_header("Accept"), "application/json, text/event-stream")

    def test_wrong_hash_prefix(self):
        with self.assertRaisesRegex(ValueError, "pinned corpus"):
            self.manifest(corpus_sha256="shaXYZ:" + "a" * 64)

    def test_missing_artifacts(self):
        self.assertFalse(runner.check_artifact(None, None))
        self.assertFalse(runner.check_postgres("postgres://localhost/postgres"))
        self.assertFalse(runner.check_qdrant("", ""))

    def test_degraded_or_unauthenticated_gateway(self):
        case = {"forbidden_memory_ids": []}
        for body in ({"result": {"isError": True}}, {"result": {"structuredContent": {}}}):
            with self.assertRaises(ValueError):
                runner.validate_envelope(body, case)

    def test_top25_rerank_with_five_returned_is_valid_probe(self):
        envelope = {"result": {"structuredContent": {"provenance": {
            "embedding_model_id": {"status": "used", "id": "embed@v1"},
            "rerank_model_id": {"status": "used", "id": "rerank@v1"},
            "projection_version": {"status": "used", "id": "v1"},
            "profile": {"top_k": 5, "lanes": ["dense", "sparse"]}},
            "completeness": {"lanes": {"dense": "ok", "sparse": "ok"},
                "candidate_count": 25, "reranked_count": 25, "degradations": []},
            "items": [{"kind": "memory", "memory_id": "m1"}]}}}
        self.assertEqual(runner.validate_envelope(envelope, {"forbidden_memory_ids": []})["reranked_count"], 25)
        envelope["result"]["structuredContent"]["items"] = []
        empty = runner.validate_envelope(envelope, {"forbidden_memory_ids": []})
        self.assertEqual(empty["seed_status"], {"status": "NOT_RUN"})
        self.assertEqual(empty["seed_memory_ids"], [])

    def test_missing_dependencies_never_calls_gateway(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "manifest.json"
            report = Path(directory) / "receipt.json"
            manifest.write_text(json.dumps({"corpus_sha256": "sha256:" + "a" * 64,
                "index_generation": "gen-1", "cases": [{"id": "one", "query": "q", "workspace_id": "w",
                "slices": sorted(runner.SLICES), "forbidden_memory_ids": []}]}))
            with patch.object(runner, "recall", side_effect=AssertionError("must not call gateway")):
                self.assertEqual(runner.main(["--manifest", str(manifest), "--report", str(report)]), 2)
            receipt = json.loads(report.read_text())
            self.assertEqual(receipt["verdict"], "NOT_RUN")
            self.assertTrue(all(gate["status"] == "NOT_RUN" for gate in receipt["gates"].values()))


if __name__ == "__main__":
    unittest.main()
