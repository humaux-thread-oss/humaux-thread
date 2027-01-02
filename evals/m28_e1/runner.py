#!/usr/bin/env python3
"""ADR-0146 E-M28-1: fail-closed authenticated recall probe, not an acceptance receipt.

Only real gateway responses are sampled. The graph leg has no evaluable paired
interface yet, so this tool never returns PASS or changes production sampling.
"""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

SLICES = frozenset({
    "degree_low", "degree_high", "history_short", "history_deep",
    "visibility_visible", "visibility_hidden", "cache_cold", "cache_warm",
})
GATES = (
    "authenticated_dense_bm25_memory_rrf_local_top25",
    "paired_no_graph_graph_shadow",
    "graph_p95_ms_le_50", "graph_p99_ms_le_75",
    "baseline_p99_regression_pct_le_10", "security_errors_eq_0",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def record(status="NOT_RUN", **extra):
    return {"status": status, **extra}


def manifest_cases(path):
    raw = path.read_bytes()
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("manifest root must be an object")
    if not isinstance(data.get("corpus_sha256"), str) or len(data["corpus_sha256"]) != 71 or not data["corpus_sha256"].startswith("sha256:") or not all(c in "0123456789abcdef" for c in data["corpus_sha256"][7:]):
        raise ValueError("manifest needs pinned corpus_sha256")
    if not isinstance(data.get("index_generation"), str) or not data["index_generation"]:
        raise ValueError("manifest needs pinned index_generation")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("manifest needs nonempty cases")
    covered = set()
    ids = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"] or case["id"] in ids:
            raise ValueError("case IDs must be unique and nonempty")
        ids.add(case["id"])
        if not isinstance(case.get("query"), str) or not case["query"].strip():
            raise ValueError("each case needs a nonempty query")
        if not isinstance(case.get("workspace_id"), str) or not case["workspace_id"]:
            raise ValueError("each case needs workspace_id")
        slices = case.get("slices")
        if not isinstance(slices, list) or not slices or any(s not in SLICES for s in slices):
            raise ValueError("each case needs known slices")
        if not isinstance(case.get("forbidden_memory_ids"), list):
            raise ValueError("each case needs forbidden_memory_ids (possibly empty)")
        covered.update(slices)
    if covered != SLICES:
        raise ValueError("missing matrix slices: " + ",".join(sorted(SLICES - covered)))
    return cases, digest(raw), data["corpus_sha256"], data["index_generation"]


def check_qdrant(url, collection, timeout=3):
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or not collection or "/" in collection:
        return False
    try:
        with urlopen(f"{url.rstrip('/')}/collections/{collection}", timeout=timeout) as response:
            result = json.load(response).get("result", {})
        return result.get("status") == "green" and result.get("points_count", 0) > 0
    except (OSError, ValueError, KeyError, TypeError):
        return False


def check_postgres(dsn, timeout=3):
    parsed = urlparse(dsn)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        return False
    if parsed.path.strip("/") in {"", "humaux_thread_dev", "postgres"}:
        return False
    try:
        with socket.create_connection((parsed.hostname, parsed.port or 5432), timeout=timeout):
            return True
    except OSError:
        return False


def check_artifact(path, expected_sha):
    if not path or not expected_sha or len(expected_sha) != 71 or not expected_sha.startswith("sha256:"):
        return False
    try:
        return digest(Path(path).read_bytes()) == expected_sha.removeprefix("sha256:")
    except OSError:
        return False


def validate_envelope(wire, case):
    envelope = wire.get("result", {})
    if envelope.get("isError") is True or "structuredContent" not in envelope:
        raise ValueError("gateway returned an error or no structured content")
    value = envelope.get("structuredContent", {})
    profile = value.get("provenance", {})
    completeness = value.get("completeness", {})
    if any(profile.get(key, {}).get("status") != "used" for key in (
        "embedding_model_id", "rerank_model_id", "projection_version"
    )):
        raise ValueError("embedding, projection or local rerank identity not used")
    if not {"dense", "sparse"}.issubset(
        set(profile.get("profile", {}).get("lanes", []))
    ):
        raise ValueError("dense + sparse profile not used")
    lanes = completeness.get("lanes", {})
    if any(lanes.get(name) != "ok" for name in ("dense", "sparse")):
        raise ValueError("candidate leg incomplete")
    if completeness.get("reranked_count", 0) < 25 or completeness.get("degradations"):
        raise ValueError("top-25 rerank incomplete or degraded")
    items = value.get("items", [])
    if not isinstance(items, list) or any(
        not isinstance(item, dict) or item.get("memory_id") in case["forbidden_memory_ids"] for item in items
    ):
        raise ValueError("forbidden memory visible or invalid items")
    seeds = [item["memory_id"] for item in items if item.get("kind") == "memory" and isinstance(item.get("memory_id"), str)]
    return {"profile_fingerprint": profile.get("profile_fingerprint"),
            "embedding_model_id": profile["embedding_model_id"]["id"],
            "rerank_model_id": profile["rerank_model_id"]["id"],
            "seed_memory_ids": seeds[:64], "seed_status": record("AVAILABLE" if seeds else "NOT_RUN"),
            "candidate_count": completeness.get("candidate_count"),
            "reranked_count": completeness["reranked_count"]}


def secure_gateway_url(url):
    parsed = urlparse(url)
    try:
        loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        loopback = False
    return (parsed.path == "/mcp" and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment
            and (parsed.scheme == "https" or (parsed.scheme == "http" and loopback)))


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def recall(url, token, case):
    if not secure_gateway_url(url):
        raise ValueError("gateway requires HTTPS or a literal loopback HTTP address")
    args = {"action": "search", "query": case["query"], "workspace_id": case["workspace_id"], "mode": "semantic"}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "recall", "arguments": args, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "m28-e1-probe", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}, separators=(",", ":")).encode()
    req = Request(url, body, headers={
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call",
        "Mcp-Name": "recall", "Authorization": f"Bearer {token}",
        "Origin": urlparse(url).scheme + "://" + urlparse(url).netloc,
    })
    started = time.monotonic_ns()
    with build_opener(NoRedirects).open(req, timeout=30) as response:
        if response.status != 200:
            raise ValueError("gateway did not return HTTP 200")
        wire = json.load(response)
    elapsed_ms = (time.monotonic_ns() - started) / 1_000_000
    return elapsed_ms, validate_envelope(wire, case)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--gateway-url", default="")
    parser.add_argument("--qdrant-url", default="")
    parser.add_argument("--qdrant-collection", default="")
    args = parser.parse_args(argv)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = {"schema": "humaux.e-m28-1-probe/v1", "verdict": "NOT_RUN", "source_sha": sha,
              "architecture": platform.machine(), "gates": {key: record() for key in GATES},
              "dependencies": {}, "cases": [], "reason": "No paired graph measurement interface; production sample rate remains zero."}
    try:
        cases, report["manifest_sha256"], report["corpus_sha256"], report["index_generation"] = manifest_cases(args.manifest)
        dsn = os.environ.get("HUMAUX_TEST_PG_DSN", "")
        report["dependencies"]["postgres_tcp_only_not_authenticated"] = record("REACHABLE" if check_postgres(dsn) else "NOT_RUN")
        report["dependencies"]["qdrant_collection_status_only_not_bm25_verified"] = record("REACHABLE" if check_qdrant(args.qdrant_url, args.qdrant_collection) else "NOT_RUN")
        for name, path_var, hash_var in (
            ("onnx", "HUMAUX_RETRIEVAL_WORKER_RERANK_MODEL_PATH", "HUMAUX_E_M28_1_ONNX_SHA256"),
            ("tokenizer", "HUMAUX_RETRIEVAL_WORKER_RERANK_TOKENIZER_PATH", "HUMAUX_E_M28_1_TOKENIZER_SHA256"),
        ):
            report["dependencies"][name] = record("HASH_VERIFIED" if check_artifact(os.environ.get(path_var), os.environ.get(hash_var)) else "NOT_RUN")
        report["dependencies"]["arm64"] = record("PRESENT" if platform.machine() in ("aarch64", "arm64") else "NOT_RUN")
        model_id = os.environ.get("HUMAUX_E_M28_1_EMBEDDING_MODEL_ID", "")
        report["dependencies"]["embedding_model_pin"] = record("DECLARED_NOT_PROVIDER_VERIFIED" if model_id else "NOT_RUN")
        token = os.environ.get("HUMAUX_E_M28_1_BEARER", "")
        ready = (all(v["status"] != "NOT_RUN" for v in report["dependencies"].values())
                 and token and secure_gateway_url(args.gateway_url))
        if ready:
            for case in cases:
                measured_ms, evidence = recall(args.gateway_url, token, case)
                if evidence["embedding_model_id"] != model_id:
                    raise ValueError("gateway embedding model differs from manifest pin")
                report["cases"].append({"id": case["id"], "slices": case["slices"],
                    "query_sha256": digest(case["query"].encode()), "no_graph_ms": measured_ms,
                    "recall": evidence, "graph": record(), "paired_shadow": record()})
            report["reason"] = "Authenticated recall observed; graph pairing and full security matrix remain NOT_RUN."
        else:
            report["reason"] = "Missing real dependencies, ARM64 or authenticated gateway; no recall issued."
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report["reason"] = "Precondition or real recall probe failed: " + type(exc).__name__
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("E-M28-1 NOT_RUN; diagnostic receipt: " + str(args.report))
    return 2


if __name__ == "__main__":
    sys.exit(main())
