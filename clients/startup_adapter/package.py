"""ADR-0142 startup hook composition and signed profile activation."""

import argparse
import base64
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


POLICY_PATH = Path(__file__).resolve().parents[2] / "config/startup_reference.json"
HOSTS = json.loads(POLICY_PATH.with_name("startup_hosts.json").read_bytes())
PACKAGE_FORMAT = "humaux-host-adapter-v2"
PROFILE = "session-start-json-v1"


class Refused(ValueError):
    pass


def digest(data):
    return sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def reference_text(title, items):
    # ADR-0142 H3: retrieved strings cannot construct a new control frame.
    data = encode({"items": items, "title": title}).decode()
    for char in ("<", ">", "\u2028", "\u2029"):
        data = data.replace(char, f"\\u{ord(char):04x}")
    return f"\n<humaux-reference-data>\n{data}\n</humaux-reference-data>\n"


def hook_frames(host, text):
    registration = HOSTS.get(host, {})
    if "output" not in registration:
        raise Refused("unsupported startup host")
    output, witness = registration["output"], registration["witness"]
    if steps := output.get("steps"):
        wire = encode({steps: [{output["context"]: text}]}) + b"\n"
    else:
        wire = encode({output["container"]: {
            output["event"]: registration["events"]["start"], output["context"]: text,
        }}) + b"\n"
    if witness.get("escape_angles"):
        text = text.replace("<", "&lt;").replace(">", "&gt;")
    if "prefix" in witness:
        model = (witness["prefix"] + text + witness["suffix"] + witness.get("model_tail", "")).encode()
    elif wrapper := witness.get("wrapper"):
        padding = witness.get("padding", "")
        model = f"<{wrapper}>{padding}{text}{padding}</{wrapper}>".encode()
    else:
        message = {"role": witness.get("role", "developer"), witness["parts"]: [
            {"type": witness["text_type"], "text": text},
        ]}
        if "message_type" in witness:
            message["type"] = witness["message_type"]
        model = encode(message)
    return wire, model


def hook_text(host, wire):
    output = HOSTS[host]["output"]
    payload = json.loads(wire)
    if steps := output.get("steps"):
        (step,) = payload[steps]
        return step[output["context"]]
    return payload[output["container"]][output["context"]]


def compose(base, base_status, reference, read_receipt, *, server_clipped, policy, host):
    receipt = {
        "base_sha256": digest(base), "reference_sha256": None,
        "hook_output_sha256": None, "model_template_sha256": None,
        "host": host, "token_basis": "byte_bpe_utf8_upper_bound",
        "included": 0, "omitted_items": 0, "omitted_tokens": 0,
        "server_clipped": server_clipped, "token_upper_bound": 0, "status": base_status,
    }
    if base_status != "established":
        return base, None, receipt
    if reference is None:
        receipt["status"] = "server_clipped" if server_clipped else read_receipt["outcome"]
        return base, None, receipt

    reference_sha = digest(reference)
    if read_receipt["outcome"] != "included" or read_receipt["package_sha256"] != reference_sha:
        receipt["status"] = "reference_mismatch"
        return base, None, receipt
    receipt["reference_sha256"] = reference_sha
    token_limit = min(policy["max_tokens"], read_receipt["supplemental_tokens"])
    receipt["token_limit"] = token_limit
    if token_limit <= 0:
        receipt["status"] = "no_budget"
        return base, None, receipt
    if "output" not in HOSTS.get(host, {}):
        receipt["status"] = "budget_unknown"
        return base, None, receipt

    section = json.loads(reference)["reference"]
    candidates = section["items"]
    items = []
    wire = model = None
    for item in candidates:
        if len(items) >= policy["max_items"]:
            receipt["omitted_items"] += 1
            continue
        candidate_wire, candidate_model = hook_frames(host, reference_text(section["title"], [*items, item]))
        # ADR-0142 H3: literal byte-level BPE starts at one token per byte and only merges.
        upper_bound = max(len(candidate_wire), len(candidate_model))
        if upper_bound > token_limit:
            receipt["omitted_tokens"] += 1
            continue
        items.append(item)
        wire, model = candidate_wire, candidate_model
        receipt["token_upper_bound"] = upper_bound

    receipt.update(included=len(items), status=(
        "clipped" if wire and (len(items) < len(candidates) or server_clipped)
        else "included" if wire
        else "no_fit" if candidates
        else "no_hits"
    ))
    if wire is not None:
        receipt.update(hook_output_sha256=digest(wire), model_template_sha256=digest(model))
    return base, wire, receipt


def crypto_command(tool, action):
    if not tool.is_absolute():
        raise Refused("crypto tool requires an absolute path")
    return [str(tool), "startup-adapter-crypto", action]


def signed_message(manifest):
    return b"humaux.host-adapter.v2\n" + encode(manifest)


def contract_hash(value):
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
        raise Refused("invalid contract hash")
    return value


def check_manifest(manifest):
    fields = {"format", "adapter", "version", "server_contract_sha256", "signer_sha256", "profile"}
    if not isinstance(manifest, dict) or set(manifest) != fields:
        raise Refused("invalid manifest fields")
    if manifest["format"] != PACKAGE_FORMAT or manifest["profile"] != PROFILE:
        raise Refused("unsupported adapter format or profile")
    if not isinstance(manifest["adapter"], str) or not re.fullmatch("[a-z0-9][a-z0-9-]*", manifest["adapter"]):
        raise Refused("invalid adapter identity")
    if type(manifest["version"]) is not int or manifest["version"] <= 0:
        raise Refused("invalid version")
    contract_hash(manifest["server_contract_sha256"])
    contract_hash(manifest["signer_sha256"])


def public_fingerprint(public_key):
    if len(public_key) != 32:
        raise Refused("trust key must be a raw Ed25519 public key")
    return digest(public_key)


def publish_test(adapter, versions, contract, crypto_tool):
    with subprocess.Popen(crypto_command(crypto_tool, "test-sign"), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as signer:
        public_key = signer.stdout.read(32)
        try:
            fingerprint = public_fingerprint(public_key)
            manifests = [{
                "format": PACKAGE_FORMAT, "adapter": adapter, "version": version,
                "server_contract_sha256": contract, "signer_sha256": fingerprint,
                "profile": PROFILE,
            } for version in versions]
            for manifest in manifests:
                check_manifest(manifest)
        except Refused:
            signer.communicate()
            raise
        messages = [signed_message(manifest).decode() for manifest in manifests]
        signatures, _ = signer.communicate(encode(messages))
        if signer.returncode != 0 or len(signatures) != 64 * len(manifests):
            raise Refused("test signature generation failed")
    artifacts = []
    for index, manifest in enumerate(manifests):
        signature = signatures[index * 64:(index + 1) * 64]
        artifacts.append(encode({"manifest": manifest, "signature": base64.b64encode(signature).decode()}))
    return public_key, artifacts


def verified_manifest(artifact, *, trust_key, expected_contract, crypto_tool):
    envelope = json.loads(artifact)
    if not isinstance(envelope, dict) or set(envelope) != {"manifest", "signature"}:
        raise Refused("invalid adapter envelope")
    if artifact != encode(envelope):
        raise Refused("noncanonical adapter envelope")
    manifest = envelope["manifest"]
    check_manifest(manifest)
    if manifest["signer_sha256"] != public_fingerprint(trust_key):
        raise Refused("untrusted signer")
    signature = base64.b64decode(envelope["signature"], validate=True)
    if len(signature) != 64:
        raise Refused("invalid Ed25519 signature size")
    result = subprocess.run(crypto_command(crypto_tool, "verify"),
                            input=trust_key + signature + signed_message(manifest),
                            capture_output=True, check=False)
    if result.returncode != 0:
        raise Refused("Ed25519 signature rejected")
    if manifest["server_contract_sha256"] != contract_hash(expected_contract):
        raise Refused("server contract mismatch")
    return manifest


def witness(artifact, **trust):
    if artifact is None:
        return None
    raw = artifact.encode("utf-8")
    return {"manifest": verified_manifest(raw, **trust), "artifact_sha256": digest(raw)}


def active_profile(state_path, **trust):
    return witness(json.loads(state_path.read_bytes())["active"], **trust)


def compose_active(state_path, base, base_status, reference, read_receipt, *, host,
                   server_clipped, trust_key, expected_contract, crypto_tool):
    active = active_profile(state_path, trust_key=trust_key, expected_contract=expected_contract,
                            crypto_tool=crypto_tool)
    policy = json.loads(POLICY_PATH.read_bytes())
    ordinary, hook_output, receipt = compose(
        base, base_status, reference, read_receipt, policy=policy, host=host, server_clipped=server_clipped,
    )
    receipt["adapter"] = active
    return ordinary, hook_output, receipt


def activate(state_path, action, *, artifact, **trust):
    if action not in {"install", "upgrade", "rollback"}:
        raise Refused("unknown operation")
    if (artifact is None) != (action == "rollback"):
        raise Refused("install and upgrade require an artifact; rollback uses its recorded input")

    with state_path.with_suffix(state_path.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(state_path.read_bytes()) if state_path.exists() else {
            "active": None, "previous": None,
        }
        current = state["active"]
        before = witness(current, **trust)
        next_artifact = state["previous"] if action == "rollback" else artifact.decode("utf-8")
        after = witness(next_artifact, **trust)
        if after is None or (before is None) != (action == "install"):
            raise Refused("invalid transition")
        if before:
            old, new = before["manifest"], after["manifest"]
            version_order = new["version"] > old["version"] if action == "upgrade" else new["version"] < old["version"]
            if old["adapter"] != new["adapter"] or not version_order:
                raise Refused("adapter or version transition refused")
        next_state = {"active": next_artifact, "previous": current if action == "upgrade" else None}
        with tempfile.NamedTemporaryFile(dir=state_path.parent, delete=False) as stream:
            temp = Path(stream.name)
            try:
                stream.write(encode(next_state))
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temp, state_path)
            finally:
                temp.unlink(missing_ok=True)
        return {"action": action, "before": before, "after": after}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crypto-tool", type=Path, required=True,
                        help="absolute path to the trusted workspace xtask binary")
    commands = parser.add_subparsers(dest="action", required=True)
    publish = commands.add_parser("publish-test")
    publish.add_argument("--adapter", required=True)
    publish.add_argument("--version", type=int, nargs="+", required=True)
    publish.add_argument("--contract", required=True)
    publish.add_argument("--out", type=Path, required=True)
    for action in ("install", "upgrade", "rollback", "inspect"):
        command = commands.add_parser(action)
        command.add_argument("--state", type=Path, required=True)
        command.add_argument("--trust-key", type=Path, required=True)
        command.add_argument("--contract", required=True)
        if action in ("install", "upgrade"):
            command.add_argument("--artifact", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "publish-test":
            if len(set(args.version)) != len(args.version):
                raise Refused("duplicate versions")
            public_key, artifacts = publish_test(args.adapter, args.version, args.contract, args.crypto_tool)
            args.out.mkdir()
            (args.out / "test-publisher.pub").write_bytes(public_key)
            for version, artifact in zip(args.version, artifacts, strict=True):
                with (args.out / f"{version}.json").open("xb") as destination:
                    destination.write(artifact)
        else:
            trust = {"trust_key": args.trust_key.read_bytes(), "expected_contract": args.contract,
                     "crypto_tool": args.crypto_tool}
            if args.action == "inspect":
                result = active_profile(args.state, **trust)
            else:
                artifact = args.artifact.read_bytes() if hasattr(args, "artifact") else None
                result = activate(args.state, args.action, artifact=artifact, **trust)
            print(encode(result).decode())
    except (OSError, TypeError, ValueError, KeyError) as error:
        parser.exit(1, f"Adapter refused: {error}\n")


if __name__ == "__main__":
    main()
