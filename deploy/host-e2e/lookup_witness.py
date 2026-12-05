"""Correlate one rig lookup with an actual host model request and count its rendered tool message."""

import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import re


EXPECTED_TOKENIZER = "0.0.8"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def result_texts(payload):
    if isinstance(payload, str):
        yield payload
        try:
            payload = json.loads(payload)
        except ValueError:
            return
    if isinstance(payload, dict):
        payload = payload.get("content")
    for block in payload if isinstance(payload, list) else []:
        if (isinstance(block, dict) and block.get("type") in {"text", "input_text", "output_text"}
                and isinstance(block.get("text"), str)):
            yield block["text"]


def load_record(path):
    return json.loads(path.read_bytes())


def correlate(evidence, publication):
    call = load_record(evidence / "lookup-call.json")
    rows = [load_record(path) for path in sorted(evidence.glob("[0-9][0-9][0-9][0-9].json"))]
    first, second = [row for row in rows if row.get("lookup_witness")]
    require((first["turn"], second["turn"]) == (1, 2), "Expected the first tool call and its next request")
    require(first["received_unix_ns"] < publication["published_unix_ns"] < second["received_unix_ns"],
            "Gateway publication must occur between the two requests")
    lookup = second["lookup_witness"]
    require(first["lookup_witness"]["model"] == lookup["model"] == "gpt-oss-20b",
            "Unexpected witness model")
    require(first["lookup_witness"]["mode"] == lookup["mode"], "Witness correlation mode changed")
    require(not first["lookup_witness"]["frames"], "Lookup result appeared before Gateway publication")
    (frame,) = lookup["frames"]
    mode = lookup["mode"]
    binding = None
    if mode == "native":
        require(first["target"] == second["target"] == "/v1/responses", "Unexpected native protocol")
        require(frame.get("call_id") == call["call_id"], "Native tool call identifier differs")
        payload = frame["output"]
    else:
        require(mode == "header", "Unknown lookup correlation")
        require(first["target"] == second["target"] == "/v1/chat/completions", "Unexpected header protocol")
        binding = first["startup_delivery"]
        require(binding["status"] == "observed", "H2 trusted launch registration did not validate")
        require(first["bind_header_sha256"] == second["bind_header_sha256"] == [binding["bind_header_sha256"]]
                and second["received_unix_ns"] < binding["bind_expires_unix_ns"],
                "Delivery request does not match the live registered H2 launch")
        payload = frame["content"]
    matched = [value for value in result_texts(payload) if sha(value) == publication["result_sha256"]]
    require(len(matched) == 1, "Tool role must contain the exact Gateway result once")
    require(bool(json.loads(matched[0])["items"]), "The result must contain eligible experience")
    return call, second, binding, payload


def count_tokens(tool, payload):
    from openai_harmony import Author, HarmonyEncodingName, Message, Role, load_harmony_encoding

    require(version("openai-harmony") == EXPECTED_TOKENIZER, "Unexpected Harmony tokenizer version")
    if isinstance(payload, str):
        text = payload
    else:
        require(isinstance(payload, list) and len(payload) == 1,
                "Tokenizer witness requires a single text block")
        (text,) = result_texts(payload)
    message = (
        Message.from_author_and_content(Author.new(Role.TOOL, f"functions.{tool}"), text)
        .with_channel("commentary")
        .with_recipient("assistant")
    )
    encoding = load_harmony_encoding(HarmonyEncodingName.HARMONY_GPT_OSS)
    tokens = encoding.render(message)
    require(bool(tokens), "Missing tokenizer output")
    return len(tokens), sha(encoding.decode_utf8(tokens))


def run(args):
    source = (args.artifact / "SOURCE_SHA").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", source), "Missing artifact source SHA")
    records = [json.loads(line) for line in args.gateway_receipts.read_text().splitlines()]
    (publication,) = [row for row in records if row["task"] == args.task]
    call, request, binding, payload = correlate(args.evidence, publication)
    mode = request["lookup_witness"]["mode"]
    if binding is not None:
        require(binding["host_build"] == args.host_build, "Pinned host build differs")
    tokens, frame_digest = count_tokens(call["wire_name"], payload)
    bound = publication["server_token_bound"]
    passed = 0 < bound <= tokens
    print(json.dumps({
        "status": "observed" if passed else "hold_token_ratio",
        "host_build": args.host_build,
        "source_sha": source,
        "build_run": (args.artifact / "BUILD_RUN").read_text().strip(),
        "artifact_sha256": (args.artifact / "bin.tar.gz.sha256").read_text().split()[0],
        "correlation": mode,
        "native_tool_call_id": call["call_id"] if mode == "native" else None,
        "bound_launch": binding["launch_sha256"] if binding else None,
        "model_request_id": request["request_id"],
        "model_request_sha256": request["body_sha256"],
        "model": request["lookup_witness"]["model"],
        "gateway": publication,
        "renderer": f"openai-harmony=={EXPECTED_TOKENIZER}/HarmonyGptOss",
        "model_tool_frame_sha256": frame_digest,
        "actual_tokens": tokens,
        "server_over_actual": bound / tokens,
    }, indent=2))
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--gateway-receipts", type=Path, required=True)
    parser.add_argument("--host-build", required=True)
    parser.add_argument("--task", required=True)
    args = parser.parse_args()
    try:
        return run(args)
    except (ImportError, OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"status": "hold_missing_witness", "reason": str(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
