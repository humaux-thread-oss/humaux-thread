"""Default-branch CI runner for the frozen, synthetic NVIDIA dev pilot."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile

MANIFEST = Path(__file__).with_name("dev-manifest.json")
MANIFEST_SHA256 = "a4b39bb026705d843444c14b0c7140c6d55fe0eabd0456b6e9c6e1ba3a11bf10"
MODE = "weak_lightning"
MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"
HOST = "integrate.api.nvidia.com"
MAX_CALLS = 40
MAX_REPLY_BYTES = 2 * 1024 * 1024
REPORT_CERT = Path(__file__).with_name("report-recipient.pem")
REPORT_CERT_SHA256 = "ff0d3947d437fb8083530529abf48a8cb1b9f4e8efbe6c9350c025d796d36735"
PAYMENT = re.compile(
    r"payment|billing|credit[ _-]*(?:required|exhausted)|insufficient[ _-]*"
    r"(?:credits?|funds?|quota)|subscription|pricing|upgrade[ _-]*required|"
    r"paid[ _-]+(?:credits?|plan|tier)|charges?[ _-]+(?:apply|required)",
    re.IGNORECASE,
)


class Stop(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def load_plan(mode, requested_sha, manifest_bytes):
    if mode != MODE:
        raise Stop("UNKNOWN_MODE")
    if requested_sha != MANIFEST_SHA256:
        raise Stop("UNAPPROVED_SHA256")
    if sha256(manifest_bytes).hexdigest() != requested_sha:
        raise Stop("MANIFEST_MISMATCH")
    data = json.loads(manifest_bytes)
    distill = {row["id"]: row for row in data["distill"]}
    repeats = data["repeat_twice"]
    groups = data["consolidate"]
    if (
        data["schema"] != "synthetic-dev-pilot-v1"
        or len(data["distill"]) != len(distill) or len(distill) != 24
        or len(repeats) != 6 or len(set(repeats)) != 6
        or any(ident not in distill for ident in repeats)
        or len(groups) != 4 or len({g["id"] for g in groups}) != 4
    ):
        raise Stop("INVALID_ROSTER")
    return (
        [("distill", row) for row in distill.values()]
        + [("repeat", distill[ident]) for ident in repeats for _ in range(2)]
        + [("consolidate", row) for row in groups]
    )


def check_status(status):
    critical = {402: "PAYMENT_REQUIRED", 401: "AUTH", 403: "AUTH", 429: "RATE_LIMIT"}
    if status != 200:
        raise Stop(critical.get(status, "HTTP_ERROR"))


def response_content(response, tool_name):
    check_status(response.status)
    # The success envelope may still carry a provider fault. Inspect only metadata and never log it.
    error_headers = (
        "x-nvidia-error-code", "x-error-code", "x-payment-required", "x-billing-required",
        "x-nvidia-payment-required", "x-nvidia-billing-required",
    )
    for key in error_headers:
        value = response.getheader(key, "").strip()
        if not value or value.lower() in ("0", "false", "no"):
            continue
        if "required" in key or PAYMENT.search(value):
            raise Stop("PAYMENT_REQUIRED")
        raise Stop("PROVIDER_ERROR")
    body = response.read(MAX_REPLY_BYTES + 1)
    if len(body) > MAX_REPLY_BYTES:
        raise Stop("RESPONSE_TOO_LARGE")
    try:
        reply = json.loads(body)
        upstream = reply.get("base_resp") or {}
        upstream_code = upstream.get("status_code", 0)
        if str(upstream_code) in ("401", "402", "403", "429"):
            check_status(int(upstream_code))
        error_fields = ("error", "message", "detail", "error_code")
        if upstream_code not in (0, "0") or any(reply.get(key) for key in error_fields):
            meta = [upstream, *(reply.get(key) for key in error_fields)]
            raise Stop("PAYMENT_REQUIRED" if PAYMENT.search(json.dumps(meta)) else "PROVIDER_ERROR")
        choice, = reply["choices"]
        finish_reason = choice["finish_reason"]
        if isinstance(finish_reason, str) and PAYMENT.search(finish_reason):
            raise Stop("PAYMENT_REQUIRED")
        if finish_reason not in ("stop", "tool_calls"):
            return None
        message = choice["message"]
        calls = message.get("tool_calls") or []
        if calls:
            if not tool_name or len(calls) != 1 or calls[0]["type"] != "function":
                return None
            function = calls[0]["function"]
            if function["name"] != tool_name:
                return None
            content = function["arguments"]
        else:
            content = message.get("content")
        if not isinstance(content, str):
            return None
        if not calls:
            content = re.sub(r"<think>.*?(?:</think>|\Z)", "", content, flags=re.DOTALL)
        return content
    except (AttributeError, KeyError, TypeError, ValueError, UnicodeError):
        raise Stop("INVALID_RESPONSE") from None


def send(api_key, request, http_counts):
    wire = json.dumps({**request, "model": MODEL, "stream": False}, ensure_ascii=False).encode()
    tools = request.get("tools")
    tool_name = tools[0]["function"]["name"] if tools else None
    conn = HTTPSConnection(HOST, timeout=25, context=ssl.create_default_context())
    try:
        conn.request("POST", "/v1/chat/completions", wire, {
            "Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
        })
        with conn.getresponse() as response:
            if 100 <= response.status <= 599:
                http_counts[f"{response.status // 100}xx"] += 1
            return response_content(response, tool_name)
    except TimeoutError:
        raise Stop("TIMEOUT") from None
    except (OSError, HTTPException):
        raise Stop("TRANSPORT") from None
    finally:
        conn.close()


def run(mode, requested_sha, manifest_bytes, transport, contract):
    totals = Counter()
    originals = {}
    attempted = 0
    status = "FINISHED"
    try:
        plan = load_plan(mode, requested_sha, manifest_bytes)
        for phase, row in plan:
            if attempted >= MAX_CALLS:
                raise Stop("BUDGET")
            case = row.copy()
            if phase != "consolidate":
                case["timestamp"] = int(datetime.fromisoformat(case["occurred_at"]).timestamp())
            request = contract("request", phase, case)
            attempted += 1
            totals[f"{phase}_attempted"] += 1
            content = transport(request)
            if content is None:
                totals[f"{phase}_incomplete"] += 1
                continue
            result = contract("score", phase, case, content)
            if result["status"] == "AUTHORITY":
                raise Stop("AUTHORITY")
            if result["status"] == "INVALID":
                totals[f"{phase}_parser_rejected"] += 1
                continue
            totals[f"{phase}_parsed"] += 1
            if phase == "consolidate":
                totals["consolidate_all_sources"] += result["all_sources"]
                continue
            fingerprint = sha256(content.encode()).digest()
            if phase == "repeat" and case["id"] in originals:
                totals["repeat_parsed_pairs"] += 1
                first_types, first_hash = originals[case["id"]]
                totals["repeat_same_types"] += sorted(result["types"]) == first_types
                totals["repeat_same_output"] += fingerprint == first_hash
            if phase == "distill":
                originals[case["id"]] = (sorted(result["types"]), fingerprint)
                stratum = case["stratum"]
                expected = case["expect_nonempty"]
                if expected is not None:
                    totals[f"{stratum}_presence_parsed"] += 1
                    totals[f"{stratum}_presence_match"] += bool(result["types"]) == expected
                primary = case["expected_primary"]
                if primary is not None:
                    totals[f"{stratum}_primary_parsed"] += 1
                    totals[f"{stratum}_primary_present"] += primary.upper() in result["types"]
    except Stop as stop:
        status = stop.code
    except Exception:
        status = "INTERNAL_ERROR"
    return {"status": status, "attempted": attempted, "counts": dict(totals)}


def call_contract(binary, operation, phase, case, content=None):
    completed = subprocess.run(
        [binary, "weak_pilot::pilot_contract_stdio", "--exact", "--nocapture"],
        input=json.dumps({"operation": operation, "phase": phase, "case": case, "content": content}),
        text=True, encoding="utf-8", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True, env={"PILOT_BRIDGE_STDIO": "1"}, timeout=10,
    )
    prefix = "PILOT_BRIDGE "
    payload, = (line[len(prefix):] for line in completed.stdout.splitlines() if line.startswith(prefix))
    return json.loads(payload)


def load_report_certificate():
    try:
        certificate = REPORT_CERT.read_bytes()
    except OSError:
        raise Stop("REPORT_CERT_UNAVAILABLE") from None
    if sha256(certificate).hexdigest() != REPORT_CERT_SHA256:
        raise Stop("REPORT_CERT_MISMATCH")
    return certificate


def seal_report(openssl, certificate, payload):
    try:
        with tempfile.TemporaryFile() as recipient:
            recipient.write(certificate)
            recipient.seek(0)
            fd = recipient.fileno()
            ciphertext = subprocess.run(
                [openssl, "cms", "-encrypt", "-aes-256-gcm", "-binary", "-outform", "DER",
                 "-recip", f"/dev/fd/{fd}", "-keyopt", "rsa_padding_mode:oaep",
                 "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"],
                input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                check=True, env={}, pass_fds=(fd,), timeout=30,
            ).stdout
    except (OSError, subprocess.SubprocessError):
        raise Stop("ENCRYPTION_FAILED") from None
    if not ciphertext.startswith(b"\x30"):
        raise Stop("ENCRYPTION_FAILED")
    return ciphertext


def encrypt_report(openssl, output, certificate, report):
    encrypted = seal_report(openssl, certificate, json.dumps(report, sort_keys=True).encode())
    temporary = output.with_suffix(".tmp")
    try:
        temporary.write_bytes(encrypted)
        temporary.replace(output)
    except OSError:
        raise Stop("ENCRYPTION_FAILED") from None
    return sha256(encrypted).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    mode = os.environ.get("PILOT_MODE")
    requested_sha = os.environ.get("PILOT_DEV_SHA256")
    http_counts = Counter()
    public = {"slots": 0, "attempted": 0, "http_status_classes": http_counts}
    try:
        manifest_bytes = MANIFEST.read_bytes()
        plan = load_plan(mode, requested_sha, manifest_bytes)
        public.update(slots=len(plan), manifest_sha256=MANIFEST_SHA256)
        certificate = load_report_certificate()
        public["report_cert_sha256"] = REPORT_CERT_SHA256
        openssl = shutil.which("openssl")
        if not openssl:
            raise Stop("ENCRYPTION_UNAVAILABLE")
        seal_report(openssl, certificate, b"{}")
        if args.validate_only:
            public["stop_reason"] = "VALIDATED"
        else:
            api_key = os.environ.pop("NVIDIA_API_KEY", "").strip()
            if not api_key:
                raise Stop("MISSING_SECRET")
            output = Path(os.environ["PILOT_REPORT_PATH"])
            if output.exists():
                raise Stop("OUTPUT_EXISTS")
            binary = Path(os.environ["PILOT_CONTRACT_BIN"]).resolve()

            report = run(
                mode, requested_sha, manifest_bytes,
                lambda request: send(api_key, request, http_counts),
                lambda *request: call_contract(binary, *request),
            )
            public.update(stop_reason=report["status"], attempted=report["attempted"])
            public["ciphertext_sha256"] = encrypt_report(openssl, output, certificate, report)
    except Stop as stop:
        public["stop_reason"] = stop.code
    except Exception:
        # Tracebacks can contain remote content.
        public["stop_reason"] = "INTERNAL_ERROR"
    print("PILOT_RESULT " + json.dumps(public, sort_keys=True))
    return 0 if public["stop_reason"] in ("VALIDATED", "FINISHED") else 1


if __name__ == "__main__":
    raise SystemExit(main())
