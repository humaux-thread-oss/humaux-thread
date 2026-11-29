"""Default-branch CI runner for the frozen, synthetic NVIDIA dev pilot."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException
import json
from math import isfinite
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
from time import perf_counter_ns

MANIFEST = Path(__file__).with_name("dev-manifest.json")
MANIFEST_SHA256 = "a4b39bb026705d843444c14b0c7140c6d55fe0eabd0456b6e9c6e1ba3a11bf10"
PROMPT_AB_MANIFEST = Path(__file__).with_name("prompt-ab-manifest.json")
PROMPT_AB_SHA256 = "bc26e0bb006668be6858a8eee38daa3ede6ba329b6a80955cd27ccfd6c0d3940"
PROMPT_AB_MAX_CALLS = 24
TWOSTAGE_MANIFEST = Path(__file__).with_name("twostage-manifest.json")
TWOSTAGE_SHA256 = "c77e94a141c67dcd2579a40491bc05c493a5465067ef1c932963ca2779eb6935"
TWOSTAGE_MAX_CALLS = 21
SCREEN_DECISIONS = ("YES", "NO", "INSUFFICIENT")
MODE = "weak_lightning"
MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"
MODELS = {
    MODE: MODEL,
    "strong_super": "nvidia/nemotron-3.5-super-vl-120b-a12b",
}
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


def manifest_path(requested_sha):
    if requested_sha == TWOSTAGE_SHA256:
        return TWOSTAGE_MANIFEST
    return PROMPT_AB_MANIFEST if requested_sha == PROMPT_AB_SHA256 else MANIFEST


def twostage_cases(data):
    source_bytes = PROMPT_AB_MANIFEST.read_bytes()
    if (data["source_prompt_ab_sha256"] != PROMPT_AB_SHA256
            or sha256(source_bytes).hexdigest() != PROMPT_AB_SHA256):
        raise Stop("MANIFEST_MISMATCH")
    source = json.loads(source_bytes)
    return source, [*source["d3"], data["mixed"]]


def twostage_plan(mode, data):
    if mode != "strong_super":
        raise Stop("UNKNOWN_MODE")
    source, cases = twostage_cases(data)
    if (data["schema"] != "synthetic-twostage-v1" or len(cases) != 7
            or len({case["id"] for case in cases}) != 7 or not data["screen_prompt"]):
        raise Stop("INVALID_ROSTER")
    rule = source["abstain_rule"]
    plan = []
    for index, case in enumerate(cases):
        row = {key: case[key] for key in ("text", "origin", "occurred_at")}
        row.update(stratum="twostage", expect_nonempty=bool(case["gold"]),
                   expected_primary=None, prompt_arm=(rule, rule, source["boundary_example"]))
        baseline = ("distill", {**row, "id": f"{case['id']}-A"})
        candidate = {**row, "id": f"{case['id']}-B"}
        gated = [
            ("screen", {**candidate, "screen_prompt": data["screen_prompt"]}),
            ("distill", {**candidate, "needs_screen": True}),
        ]
        plan.extend([baseline, *gated] if index % 2 == 0 else [*gated, baseline])
    return plan


def prompt_ab_plan(mode, data):
    if mode != "strong_super":
        raise Stop("UNKNOWN_MODE")
    d3, d2 = data["d3"], data["d2"]
    if (data["schema"] != "synthetic-prompt-ab-v1"
            or len(d3) != 6 or len({row["id"] for row in d3}) != 6
            or len(d2) != 6 or len(set(d2)) != 6
            or not all(data[key] for key in ("baseline_rule", "abstain_rule", "boundary_example"))
            or data["baseline_rule"] == data["abstain_rule"]):
        raise Stop("INVALID_ROSTER")
    original = {
        row["id"]: row for phase, row in load_plan(mode, MANIFEST_SHA256, MANIFEST.read_bytes())
        if phase == "distill"
    }
    d3_rows = [
        {key: row[key] for key in ("id", "text", "origin", "occurred_at")}
        | {"stratum": "d3", "expect_nonempty": bool(row["gold"]), "expected_primary": None}
        for row in d3
    ]
    if not set(d2) <= original.keys() or {row["id"] for row in d3_rows} & set(d2):
        raise Stop("INVALID_ROSTER")
    plan = []
    for group, rows in (("d3", d3_rows), ("d2", [original[ident] for ident in d2])):
        for index, row in enumerate(rows):
            for arm in ("AB" if index % 2 == 0 else "BA"):
                rule = data["abstain_rule"] if group == "d3" and arm == "B" else data["baseline_rule"]
                example = data["boundary_example"] if group == "d2" and arm == "B" else ""
                plan.append(("distill", {
                    **row, "id": f"{row['id']}-{arm}",
                    "prompt_arm": (data["abstain_rule"], rule, example),
                }))
    return plan


def load_plan(mode, requested_sha, manifest_bytes):
    if mode not in MODELS:
        raise Stop("UNKNOWN_MODE")
    if requested_sha not in (MANIFEST_SHA256, PROMPT_AB_SHA256, TWOSTAGE_SHA256):
        raise Stop("UNAPPROVED_SHA256")
    if sha256(manifest_bytes).hexdigest() != requested_sha:
        raise Stop("MANIFEST_MISMATCH")
    data = json.loads(manifest_bytes)
    if requested_sha == TWOSTAGE_SHA256:
        return twostage_plan(mode, data)
    if requested_sha == PROMPT_AB_SHA256:
        return prompt_ab_plan(mode, data)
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


def apply_prompt_arm(request, arm):
    expected, rule, example = arm
    messages = request["messages"]
    system = [item for item in messages if item["role"] == "system"]
    if len(system) != 1 or system[0]["content"].count(expected) != 1:
        raise Stop("PROMPT_RULE_MISMATCH")
    content = system[0]["content"].replace(expected, rule, 1)
    if example:
        content += "\n\n" + example
    return {
        **request,
        "messages": [{**item, "content": content} if item is system[0] else item for item in messages],
    }


def screen_request(request, prompt):
    return {
        **request,
        "messages": [
            {**item, "content": prompt} if item["role"] == "system" else item
            for item in request["messages"]
        ],
        "max_tokens": 128,
        "tools": [{
            "type": "function",
            "function": {
                "name": "judge_retention",
                "parameters": {
                    "type": "object",
                    "properties": {"decision": {"type": "string", "enum": list(SCREEN_DECISIONS)}},
                    "required": ["decision"],
                    "additionalProperties": False,
                },
            },
        }],
    }


def screen_decision(content):
    try:
        pairs = json.loads(content, object_pairs_hook=tuple)
    except (ValueError, RecursionError):
        return None
    if (type(pairs) is tuple and len(pairs) == 1
            and pairs[0][0] == "decision" and pairs[0][1] in SCREEN_DECISIONS):
        return pairs[0][1]
    return None


def check_status(status):
    critical = {402: "PAYMENT_REQUIRED", 401: "AUTH", 403: "AUTH", 429: "RATE_LIMIT"}
    if status != 200:
        raise Stop(critical.get(status, "HTTP_ERROR"))


def response_content(response, tool_name, slot):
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
        usage = reply.get("usage")
        if isinstance(usage, dict):
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                count = usage.get(key)
                if type(count) is int and count >= 0:
                    slot["usage"][key] = count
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


def send(api_key, request, http_counts, slot):
    wire = json.dumps({**request, "stream": False}, ensure_ascii=False).encode()
    tools = request.get("tools")
    tool_name = tools[0]["function"]["name"] if tools else None
    conn = HTTPSConnection(HOST, timeout=25, context=ssl.create_default_context())
    try:
        conn.request("POST", "/v1/chat/completions", wire, {
            "Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
        })
        with conn.getresponse() as response:
            slot["http_status"] = response.status
            if 100 <= response.status <= 599:
                http_counts[f"{response.status // 100}xx"] += 1
            return response_content(response, tool_name, slot)
    except TimeoutError:
        raise Stop("TIMEOUT") from None
    except (OSError, HTTPException):
        raise Stop("TRANSPORT") from None
    finally:
        conn.close()


def slot_record(number, phase, case):
    return {
        "slot": number, "phase": phase, "case_id": case["id"], "status": "NOT_RUN",
        "attempted": False, "http_status": None, "output": None, "usage": {},
        "provider_ms": None, "elapsed_ms": None,
    }


def scoring_slots(report):
    if report.get("schema_version") != 2 or not isinstance(report.get("slots"), list):
        raise ValueError("NOT_SCORABLE: missing slot records")
    mode = next((key for key, model in MODELS.items() if model == report.get("model")), None)
    if mode is None:
        raise ValueError("NOT_SCORABLE: unapproved model")
    slots = report["slots"]
    try:
        sha = report.get("manifest_sha256")
        plan = load_plan(mode, sha, manifest_path(sha).read_bytes())
    except (OSError, Stop):
        raise ValueError("NOT_SCORABLE: unverified manifest") from None
    if len(slots) != len(plan):
        raise ValueError("NOT_SCORABLE: incomplete slot coverage")
    screens = {}
    for number, ((phase, case), slot) in enumerate(zip(plan, slots, strict=True), 1):
        required = slot_record(number, phase, case)
        if (not isinstance(slot, dict) or not required.keys() <= slot.keys()
                or any(slot[key] != required[key] for key in ("slot", "phase", "case_id"))
                or type(slot["attempted"]) is not bool):
            raise ValueError("NOT_SCORABLE: incomplete or mismatched slot record")
        if slot["status"] == "NOT_RUN" and any(slot[key] != value for key, value in required.items()):
            raise ValueError("NOT_SCORABLE: unrun slot has attempt evidence")
        if slot["status"] in ("PARSED", "AUTHORITY") and (
            not slot["attempted"] or not isinstance(slot["output"], dict)
        ):
            raise ValueError("NOT_SCORABLE: completed proposal has no attempt or structured output")
        if slot["attempted"] and (
            not isinstance(slot["usage"], dict)
            or any(type(slot[key]) not in (int, float) or not isfinite(slot[key]) or slot[key] < 0
                   for key in ("provider_ms", "elapsed_ms"))
        ):
            raise ValueError("NOT_SCORABLE: missing per-call usage or timing record")
        if phase == "screen" and slot["status"] == "PARSED":
            if (set(slot["output"]) != {"decision"} or slot["output"]["decision"] not in SCREEN_DECISIONS):
                raise ValueError("NOT_SCORABLE: invalid retention decision")
            screens[case["id"]] = slot["output"]["decision"]
        if case.get("needs_screen") and slot["attempted"] and screens.get(case["id"]) != "YES":
            raise ValueError("NOT_SCORABLE: extraction without an affirmative decision")
    if sum(slot["attempted"] for slot in slots) != report.get("attempted"):
        raise ValueError("NOT_SCORABLE: incomplete slot coverage")

    return slots


def run(mode, requested_sha, manifest_bytes, transport, contract):
    totals = Counter()
    originals = {}
    screens = {}
    slots = []
    attempted = 0
    status = "FINISHED"
    model = MODELS.get(mode)
    limit = PROMPT_AB_MAX_CALLS if requested_sha == PROMPT_AB_SHA256 else MAX_CALLS
    if requested_sha == TWOSTAGE_SHA256:
        limit = TWOSTAGE_MAX_CALLS
    try:
        plan = load_plan(mode, requested_sha, manifest_bytes)
        slots = [slot_record(number, phase, row) for number, (phase, row) in enumerate(plan, 1)]
        for slot, (phase, row) in zip(slots, plan, strict=True):
            if attempted >= limit:
                raise Stop("BUDGET")
            if row.get("needs_screen") and screens.get(row["id"]) != "YES":
                continue
            started = perf_counter_ns()
            try:
                case = row.copy()
                if phase != "consolidate":
                    case["timestamp"] = int(datetime.fromisoformat(case["occurred_at"]).timestamp())
                arm = case.pop("prompt_arm", None)
                case.pop("needs_screen", None)
                prompt = case.pop("screen_prompt", None)
                bridge_phase = "distill" if phase == "screen" else phase
                request = {**contract("request", bridge_phase, case), "model": model}
                if arm is not None:
                    request = apply_prompt_arm(request, arm)
                if phase == "screen":
                    request = screen_request(request, prompt)
                attempted += 1
                slot["attempted"] = True
                totals[f"{phase}_attempted"] += 1
                provider_started = perf_counter_ns()
                try:
                    content = transport(request, slot)
                finally:
                    slot["provider_ms"] = (perf_counter_ns() - provider_started) / 1_000_000
                if content is None:
                    slot["status"] = "INCOMPLETE"
                    totals[f"{phase}_incomplete"] += 1
                    continue
                if phase == "screen":
                    decision = screen_decision(content)
                    if decision is None:
                        slot["status"] = "INVALID"
                        totals["screen_parser_rejected"] += 1
                    else:
                        slot.update(status="PARSED", output={"decision": decision})
                        screens[case["id"]] = decision
                        totals["screen_parsed"] += 1
                    continue
                result = contract("score", phase, case, content)
                slot["status"] = result["status"]
                if slot["status"] in ("PARSED", "AUTHORITY"):
                    slot["output"] = json.loads(content)
                if slot["status"] == "AUTHORITY":
                    raise Stop("AUTHORITY")
                if slot["status"] == "INVALID":
                    totals[f"{phase}_parser_rejected"] += 1
                    continue
            except Stop as stop:
                slot["status"] = stop.code
                raise
            except Exception:
                slot["status"] = "INTERNAL_ERROR"
                raise
            finally:
                slot["elapsed_ms"] = (perf_counter_ns() - started) / 1_000_000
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
    return {
        "schema_version": 2, "manifest_sha256": requested_sha, "model": model,
        "status": status, "attempted": attempted, "counts": dict(totals), "slots": slots,
    }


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
        manifest_bytes = manifest_path(requested_sha).read_bytes()
        plan = load_plan(mode, requested_sha, manifest_bytes)
        public.update(slots=len(plan), manifest_sha256=requested_sha)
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
                lambda request, slot: send(api_key, request, http_counts, slot),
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
