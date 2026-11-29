"""Publish test artifacts and manage the active ADR-0142 adapter profile."""

import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from adapter import compose, digest, encode


class Refused(ValueError):
    pass


def openssl(*args, data=None):
    run = subprocess.run(["openssl", *args], input=data, capture_output=True, check=False)
    if run.returncode != 0:
        raise Refused("OpenSSL rejected the key or signature")
    return run.stdout


def signed_message(manifest):
    return b"humaux.host-adapter.v1\n" + encode(manifest)


def contract_hash(value):
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
        raise Refused("invalid contract hash")
    return value


def check_manifest(manifest):
    fields = {"format", "adapter", "version", "server_contract_sha256", "signer_sha256", "profile"}
    if not isinstance(manifest, dict) or set(manifest) != fields:
        raise Refused("invalid manifest fields")
    if manifest["format"] != "humaux-host-adapter-v1" or manifest["profile"] != "utf8-json-suffix-v1":
        raise Refused("unsupported adapter format or profile")
    if not isinstance(manifest["adapter"], str) or not re.fullmatch("[a-z0-9][a-z0-9-]*", manifest["adapter"]):
        raise Refused("invalid adapter identity")
    if type(manifest["version"]) is not int or manifest["version"] <= 0:
        raise Refused("invalid version")
    contract_hash(manifest["server_contract_sha256"])
    contract_hash(manifest["signer_sha256"])


def public_fingerprint(public_key):
    der = openssl("pkey", "-pubin", "-outform", "DER", data=public_key)
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise Refused("trust key must be Ed25519")
    return digest(der)


def publish_test(adapter, versions, contract):
    """Each call generates one ephemeral Ed25519 test key in memory."""
    private_key = openssl("genpkey", "-algorithm", "ED25519")
    public_key = openssl("pkey", "-pubout", data=private_key)
    fingerprint = public_fingerprint(public_key)
    artifacts = []
    with tempfile.TemporaryDirectory() as temp:
        message = Path(temp) / "message"
        for version in versions:
            manifest = {
                "format": "humaux-host-adapter-v1", "adapter": adapter, "version": version,
                "server_contract_sha256": contract, "signer_sha256": fingerprint,
                "profile": "utf8-json-suffix-v1",
            }
            check_manifest(manifest)
            message.write_bytes(signed_message(manifest))
            signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin",
                                "-in", str(message), data=private_key)
            artifacts.append(encode({"manifest": manifest, "signature": base64.b64encode(signature).decode()}))
    return public_key, artifacts


def verified_manifest(artifact, *, trust_key, expected_contract):
    envelope = json.loads(artifact)
    if not isinstance(envelope, dict) or set(envelope) != {"manifest", "signature"}:
        raise Refused("invalid adapter envelope")
    if artifact != encode(envelope):
        raise Refused("noncanonical adapter envelope")
    manifest = envelope["manifest"]
    check_manifest(manifest)
    if manifest["signer_sha256"] != public_fingerprint(trust_key):
        raise Refused("untrusted signer")
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        (directory / "key").write_bytes(trust_key)
        (directory / "signature").write_bytes(base64.b64decode(envelope["signature"], validate=True))
        (directory / "message").write_bytes(signed_message(manifest))
        openssl("pkeyutl", "-verify", "-pubin", "-rawin", "-inkey", str(directory / "key"),
                "-sigfile", str(directory / "signature"), "-in", str(directory / "message"))
    if manifest["server_contract_sha256"] != contract_hash(expected_contract):
        raise Refused("server contract mismatch")
    return manifest


def witness(artifact, trust_key, expected_contract):
    if artifact is None:
        return None
    raw = artifact.encode("utf-8")
    return {
        "manifest": verified_manifest(raw, trust_key=trust_key, expected_contract=expected_contract),
        "artifact_sha256": digest(raw),
    }


def active_profile(state_path, *, trust_key, expected_contract):
    state = json.loads(state_path.read_bytes())
    return witness(state["active"], trust_key, expected_contract)


def compose_active(state_path, base, base_status, reference, read_receipt, *,
                   trust_key, expected_contract, tokenizer, count_tokens, server_clipped):
    active = active_profile(state_path, trust_key=trust_key, expected_contract=expected_contract)
    policy = json.loads(Path(__file__).with_name("policy.json").read_bytes())
    request, receipt = compose(base, base_status, reference, read_receipt, policy=policy,
                               tokenizer=tokenizer, count_tokens=count_tokens, server_clipped=server_clipped)
    receipt["adapter"] = active
    return request, receipt


def activate(state_path, action, *, artifact, trust_key, expected_contract):
    """Serialize changes and atomically replace both active and rollback slots."""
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
        before = witness(current, trust_key, expected_contract)
        next_artifact = state["previous"] if action == "rollback" else artifact.decode("utf-8")
        after = witness(next_artifact, trust_key, expected_contract)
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
            public_key, artifacts = publish_test(args.adapter, args.version, args.contract)
            args.out.mkdir()
            (args.out / "test-publisher.pub").write_bytes(public_key)
            for version, artifact in zip(args.version, artifacts, strict=True):
                with (args.out / f"{version}.json").open("xb") as destination:
                    destination.write(artifact)
        else:
            trust = {"trust_key": args.trust_key.read_bytes(), "expected_contract": args.contract}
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
