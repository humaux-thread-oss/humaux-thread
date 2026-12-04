"""ADR-0142 startup and retirement bridge for H-01 through H-03."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

from package import HOSTS, POLICY_PATH, Refused, active_profile, compose, digest, encode


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def post(endpoint, bearer, body, *, timeout=5):
    url = urlsplit(endpoint)
    if (
        url.path not in {"/startup/v1", "/startup/v1/legacy"}
        or not url.hostname or url.username is not None or url.password is not None
        or url.query or url.fragment
        or not (url.scheme == "https"
                or url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"})
    ):
        raise Refused("invalid startup endpoint")
    request = Request(endpoint, encode(body), {
        "Authorization": f"Bearer {bearer}",
        "Content-Type": "application/json",
    }, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=timeout) as reply:
        received = reply.read(16_385)
    if len(received) > 16_384:
        raise Refused("oversized startup response")
    return json.loads(received)


def session_start(event, plan, bearer):
    host = plan["host"]
    kind = event["hook_event_name"]
    registration = HOSTS.get(host)
    if registration is None or kind not in registration["events"].values():
        raise Refused("unsupported session event")
    if not event["session_id"]:
        raise Refused("missing host session")
    receipt = {
        "mode": "native",
        "host": host,
        "host_build": plan["host_build"],
        "host_session_sha256": digest(event["session_id"].encode()),
        "launch_sha256": digest(UUID(plan["claim"]["session_id"]).bytes),
        "hook_event_name": kind,
    }
    if kind == registration["events"]["start"]:
        receipt["source"] = event["source"]
        if event["source"] != "startup":
            return None, {**receipt, "status": "event_omitted"}
    state = Path(plan["receipt_path"] + ".registration-" + receipt["host_session_sha256"])
    binding = digest(encode([host, plan["endpoint"], plan["claim"]]))
    try:
        if kind == registration["events"]["end"]:
            status = retire(plan, bearer, state, binding)
            return None, {**receipt, "status": status}
        wire, details = start(event, plan, bearer, state, binding, receipt["launch_sha256"])
    except HTTPError as error:
        error.close()
        return None, {**receipt, "status": "http_refused", "http_status": error.code}
    return wire, {**receipt, **details}


def start(event, plan, bearer, state, binding, launch_sha256):
    cwd = event.get("cwd")
    if "cwd" not in event:
        cwd_env = HOSTS[plan["host"]].get("cwd_env")
        if cwd_env is not None:
            cwd = os.environ.get(cwd_env)
    if not isinstance(cwd, str) or not Path(cwd).is_absolute():
        raise Refused("invalid startup directory")
    if Path(cwd).resolve() != Path(plan["cwd"]).resolve():
        raise Refused("unexpected startup directory")
    base = Path(plan["base_path"]).read_bytes()
    if plan["base_status"] != "established" or digest(base) != plan["base_sha256"]:
        return None, {"status": "base_unestablished"}
    policy = json.loads(POLICY_PATH.read_bytes())
    budget = min(plan["supplemental_tokens"], policy["max_tokens"])
    if budget <= 0:
        return None, {"status": "no_budget"}
    active = active_profile(
        Path(plan["profile"]), trust_key=Path(plan["trust_key"]).read_bytes(),
        expected_contract=plan["contract_sha256"], crypto_tool=Path(plan["crypto_tool"]),
    )
    if active is None or not bearer:
        raise Refused("missing startup authority")
    wire, details = read_package(plan, bearer, base, policy, budget, launch_sha256, state, binding)
    return wire, {**details, "profile_sha256": active["artifact_sha256"]}


def read_package(plan, bearer, base, policy, budget, launch_sha256, state, binding):
    def call(operation, **fields):
        return post(plan["endpoint"], bearer, {"operation": operation, "claim": plan["claim"], **fields})

    registration = call("begin", supplemental_tokens=budget)
    if registration["task_id"] != plan["task_id"] or registration["supplemental_tokens"] != budget:
        raise Refused("registration differs from launcher")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(state, flags, 0o600), "wb") as output:
        output.write(encode({"binding": binding, "registration": registration}))
    package = call("read", registration=registration, query=plan["query"])
    read_receipt = package["receipt"]
    if (
        read_receipt["sequence"] != registration["sequence"]
        or read_receipt["session_sha256"] != launch_sha256
        or read_receipt["context_generation"] != 0
        or read_receipt["package_version"] != 1
        or read_receipt["supplemental_tokens"] != budget
        or not package["read_slot_sha256"]
    ):
        raise Refused("read receipt differs from registration")
    reference = package["reference_json"]
    _, wire, result = compose(
        base, "established", reference.encode() if reference is not None else None, read_receipt,
        server_clipped=package["reference_clipped"], policy=policy, host=plan["host"],
    )
    expiry = datetime.fromisoformat(registration["expires_at"].replace("Z", "+00:00"))
    if expiry <= datetime.now(timezone.utc):
        raise Refused("startup publication is no longer live")
    result.update(
        read_request_id=read_receipt["request_id"], sequence=read_receipt["sequence"],
        package_sha256=read_receipt["package_sha256"], read_slot_sha256=package["read_slot_sha256"],
    )
    if wire is not None:
        output = HOSTS[plan["host"]]["output"]
        text = json.loads(wire)[output["container"]][output["context"]]
        result["additional_context_sha256"] = digest(text.encode())
    return wire, result


def retire(plan, bearer, state, binding):
    try:
        fd = os.open(state, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "no_registration"
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("untrusted registration state")
        saved = json.load(source)
    if not bearer or saved["binding"] != binding:
        raise Refused("registration authority differs from launcher")
    result = post(plan["endpoint"], bearer, {
        "operation": "retire", "claim": plan["claim"], "registration": saved["registration"],
    }, timeout=2)
    if result != {"retired": True}:
        raise Refused("startup retirement was not confirmed")
    state.unlink(missing_ok=True)
    return "retired"


def write_receipt(path, receipt):
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "ab") as output:
        output.write(encode({**receipt, "hook_finished_unix_ns": time.time_ns()}) + b"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.plan.open("rb") as plan_file:
            info = os.fstat(plan_file.fileno())
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise Refused("untrusted launcher plan")
            plan = json.load(plan_file)
        event = json.load(sys.stdin)
        wire, receipt = session_start(event, plan, os.environ.get("HUMAUX_STARTUP_OAUTH_BEARER"))
        write_receipt(plan["receipt_path"], receipt)
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        print("Humaux session hook refused", file=sys.stderr)
        return
    if wire is not None:
        sys.stdout.buffer.write(wire)


if __name__ == "__main__":
    main()
