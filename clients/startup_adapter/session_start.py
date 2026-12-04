"""ADR-0142 startup and retirement bridge for registered host hooks."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

from package import HOSTS, POLICY_PATH, Refused, active_profile, compose, digest, encode, hook_text


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def private_bytes(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise Refused("untrusted startup file")
        return source.read()


def private_json(path):
    return json.loads(private_bytes(path))


def write_private_json(path, value):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(path, flags, 0o600), "wb") as output:
        output.write(encode(value) + b"\n")


def launch_identity(plan):
    return {
        "host": plan["host"], "host_build": plan["host_build"],
        "launch_sha256": digest(UUID(plan["claim"]["session_id"]).bytes),
    }


def zcode_chat_api(provider):
    config = provider["config"]
    selected = config["defaultModelSelection"]["providerId"]
    rules = config["providerConfigRules"]["providerRules"]
    matches = [rule["config"]["api"] for rule in rules if rule["providerId"] == selected]
    if len(matches) != 1 or matches[0]["type"] != "openai-chat-completions":
        raise Refused("binding requires a single selected Chat Completions provider")
    return matches[0]


def provider_headers(host, config):
    if host == "H-12":
        (provider_id,) = config["providers"]
        provider = config["providers"][provider_id]
        if (provider["type"] != "openai"
                or any(model["provider"] != provider_id for model in config["models"].values())):
            raise Refused("binding requires the isolated Kimi Chat Completions provider")
        return provider, "custom_headers", provider["base_url"]
    if host == "H-08":
        (provider_id,) = config["providers"]
        provider = config["providers"][provider_id]
        if (provider_id != "local" or provider["package"] != "@opencode/ai/providers/openai-compatible"
                or any(not config[key].startswith("local/") for key in ("model", "small_model"))):
            raise Refused("binding requires the isolated OpenCode Chat Completions provider")
        return provider, "headers", provider["settings"]["baseURL"]
    api = zcode_chat_api(config)
    return api, "headers", api["baseUrl"]


def provider_config(host, location):
    if host != "H-12":
        return private_json(location), None
    if tomllib is None:
        raise Refused("Kimi launch header binding requires Python 3.11 or newer")
    raw = private_bytes(Path(location) / "config.toml").decode()
    return tomllib.loads(raw), raw


def write_provider_config(path, config, raw, name, token):
    if raw is None:
        write_private_json(path, config)
        return
    match = rf'("{re.escape(name)}"[ \t]*=[ \t]*)"[a-zA-Z0-9_-]*"'
    changed, count = re.subn(match, lambda field: field[1] + f'"{token}"', raw)
    if count != 1 or tomllib.loads(changed) != config:
        raise Refused("Kimi configuration requires one inline launch header")
    path.mkdir(mode=0o700)
    with os.fdopen(os.open(path / "config.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(changed.encode())


def launch_environment(plan, inherited):
    host = plan["host"]
    bind = HOSTS[host].get("bind", {})
    binding = bind.get("bind_header")
    if binding is None:
        return inherited
    if plan["host_build"] != bind.get("host_build", plan["host_build"]):
        raise Refused("binding requires a pinned host build")
    provider_env = binding.get("provider_env")
    if provider_env is not None:
        config, raw = provider_config(host, inherited[provider_env])
        api, headers_key, origin = provider_headers(host, config)
    else:
        origin = inherited.get(binding["origin_env"], "")
    endpoint = urlsplit(origin)
    if (endpoint.scheme not in binding.get("origin_schemes", ["http"])
            or endpoint.hostname != "127.0.0.1" or not endpoint.port
            or endpoint.netloc != f"127.0.0.1:{endpoint.port}" or endpoint.path != binding["origin_path"]
            or endpoint.query or endpoint.fragment):
        raise Refused("binding requires an isolated loopback model endpoint")
    receipts = Path(plan["receipt_path"])
    directory = receipts.parent.stat()
    if (not receipts.is_absolute() or directory.st_uid != os.getuid() or directory.st_mode & 0o077
            or receipts.exists()):
        raise Refused("binding requires a fresh private receipt path")
    token = secrets.token_hex(16)
    name = binding["name"]
    if provider_env is not None:
        headers = api.get(headers_key, {})
        if not isinstance(headers, dict):
            raise Refused("invalid provider headers")
        api[headers_key] = {key: value for key, value in headers.items() if key.lower() != name.lower()}
        api[headers_key][name] = token
        launch_config = Path(str(receipts) + (".kimi" if raw is not None else ".provider.json"))
        write_provider_config(launch_config, config, raw, name, token)
        launch_env = {provider_env: str(launch_config)}
        if host == "H-08":
            launch_env["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1"
    else:
        launch_env = {binding["env"]: f"{name}: {token}"}
    write_private_json(plan["receipt_path"] + ".launch", {
        **launch_identity(plan), "bind_header_sha256": digest(token.encode()),
    })
    return {**inherited, **launch_env}


def hook_binding(plan, binding):
    try:
        issued = private_json(plan["receipt_path"] + ".launch")
    except FileNotFoundError:
        return {}
    if provider_env := binding.get("provider_env"):
        host = plan["host"]
        launch_config = plan["receipt_path"] + (".kimi" if host == "H-12" else ".provider.json")
        if os.environ.get(provider_env) != launch_config:
            raise Refused("missing launcher provider config")
        config, _ = provider_config(host, launch_config)
        api, headers_key, _ = provider_headers(host, config)
        token = api[headers_key][binding["name"]]
    else:
        prefix = binding["name"] + ": "
        value = os.environ.get(binding["env"], "")
        token = value.removeprefix(prefix) if value.startswith(prefix) else ""
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
        raise Refused("missing launcher header")
    correlation = {"bind_header_sha256": digest(token.encode())}
    if issued != {**launch_identity(plan), **correlation}:
        raise Refused("header differs from launcher")
    return correlation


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
    registration = HOSTS.get(host, {})
    mode = registration.get("mode", "native")
    events = registration.get("events", {})
    fields = registration.get("input")
    kind = event.get(fields["event"] if fields else "hook_event_name")
    if kind not in events.values():
        raise Refused("unsupported session event")
    session = event.get(fields["session"] if fields else "session_id")
    if not isinstance(session, str) or not session:
        raise Refused("missing host session")
    receipt = {
        "mode": mode,
        **launch_identity(plan),
        "host_session_sha256": digest(session.encode()),
        "hook_event_name": kind,
    }
    bind = registration.get("bind", {})
    header = bind.get("bind_header")
    if header is not None:
        receipt.update(hook_binding(plan, header))
    state = Path(plan["receipt_path"] + ".registration-" + receipt["host_session_sha256"])
    if mode == "extension":
        receipts = Path(plan["receipt_path"])
        directory = receipts.parent.stat()
        if (plan["host_build"] != registration["host_build"] or not receipts.is_absolute()
                or directory.st_uid != os.getuid() or directory.st_mode & 0o077):
            raise Refused("extension requires a pinned host and private receipt directory")
    if kind == events["start"]:
        receipt["source"] = event.get("source", "startup") if fields else event["source"]
        if receipt["source"] != "startup" or (fields and state.exists()):
            return None, {**receipt, "status": "event_omitted"}
        if mode == "extension":
            try:
                write_private_json(plan["receipt_path"] + ".extension-started", launch_identity(plan))
            except FileExistsError:
                return None, {**receipt, "status": "event_omitted"}
    binding = digest(encode([host, plan["endpoint"], plan["claim"]]))
    try:
        if kind == events.get("end"):
            status = retire(plan, bearer, state, binding)
            return None, {**receipt, "status": status}
        wire, details = start(event, plan, bearer, state, binding, receipt["launch_sha256"],
                             header_bound="bind_header_sha256" in receipt)
    except HTTPError as error:
        error.close()
        return None, {**receipt, "status": "http_refused", "http_status": error.code}
    if wire is not None and "bind_header_sha256" in receipt:
        text = hook_text(host, wire)
        witness = registration["witness"]
        if witness.get("escape_angles"):
            frame_sha = details["model_template_sha256"]
        elif bind.get("frame_at_end"):
            frame_sha = digest(text.encode())
        elif "prefix" in bind:
            frame_sha = digest((bind["prefix"] + text + bind["suffix"]).encode())
        elif "prefix" in witness:
            frame_sha = digest((witness["prefix"] + text + witness["suffix"]).encode())
        else:
            wrapper = bind["wrapper"]
            frame = f"<{wrapper}>{text.strip()}</{wrapper.split()[0]}>"
            frame_sha = digest(frame.encode())
        receipt["bind_frame_sha256"] = frame_sha
    return wire, {**receipt, **details}


def start(event, plan, bearer, state, binding, launch_sha256, *, header_bound):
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
    wire, details = read_package(
        plan, bearer, base, policy, budget, launch_sha256, state, binding, header_bound=header_bound,
    )
    return wire, {**details, "profile_sha256": active["artifact_sha256"]}


def read_package(plan, bearer, base, policy, budget, launch_sha256, state, binding, *, header_bound):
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
    if header_bound and wire is not None:
        result.update(context_generation=read_receipt["context_generation"],
                      bind_expires_unix_ns=int(expiry.timestamp() * 1_000_000_000))
    if wire is not None:
        text = hook_text(plan["host"], wire)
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
    receipt = {**receipt, "hook_finished_unix_ns": time.time_ns()}
    if "bind_frame_sha256" in receipt:
        write_private_json(path + ".binding", receipt)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "ab") as output:
        output.write(encode(receipt) + b"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--host")
    parser.add_argument("--launch", nargs=argparse.REMAINDER, metavar="COMMAND")
    args = parser.parse_args()
    try:
        if args.launch is not None:
            if not args.launch:
                parser.error("--launch requires a host command")
            plan = private_json(args.plan)
            os.chdir(plan["cwd"])
            os.execvpe(args.launch[0], args.launch, launch_environment(plan, os.environ))
        if args.host is not None:
            plan = private_json(args.plan)
            if plan["host"] != args.host:
                raise Refused("host differs from launcher")
        else:
            with args.plan.open("rb") as plan_file:
                info = os.fstat(plan_file.fileno())
                if info.st_uid != os.getuid() or info.st_mode & 0o022:
                    raise Refused("untrusted launcher plan")
                plan = json.load(plan_file)
        event = json.load(sys.stdin)
        wire, receipt = session_start(event, plan, os.environ.get("HUMAUX_STARTUP_OAUTH_BEARER"))
        write_receipt(plan["receipt_path"], receipt)
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        if args.launch is not None:
            raise SystemExit("Humaux host launch refused") from None
        print("Humaux session hook refused", file=sys.stderr)
        return
    if wire is not None:
        sys.stdout.buffer.write(wire)


if __name__ == "__main__":
    main()
