"""Host boundary for ADR-0142 H3. Call with the final host framing and tokenizer."""

import json
from hashlib import sha256


def digest(data):
    return sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def reference_frame(title, items):
    # ADR-0142 H3: retrieved strings cannot create host framing or control tags.
    data = encode({"items": items, "title": title})
    for char, escape in [("<", rb"\u003c"), (">", rb"\u003e"),
                         ("\u2028", rb"\u2028"), ("\u2029", rb"\u2029")]:
        data = data.replace(char.encode(), escape)
    return b"\n<humaux-reference-data>\n" + data + b"\n</humaux-reference-data>\n"


def compose(base, base_status, reference, read_receipt, *, policy, tokenizer, count_tokens):
    """Append a supplement to the unmodified ordinary input from this kickoff.

    The trusted host supplies its actual literal-text counter for the bytes it
    sends, including the frame. Any additional host framing belongs in its
    counter. A missing count or an unverified base suppresses the supplement.
    """
    receipt = {
        "base_sha256": digest(base), "reference_sha256": None,
        "supplement_sha256": None, "tokenizer": tokenizer,
        "included": 0, "omitted_items": 0, "omitted_tokens": 0,
        "server_clipped": read_receipt.get("reference_clipped", False),
        "tokens": 0, "status": base_status,
    }
    if base_status != "established":
        return base, receipt
    if reference is None:
        receipt["status"] = read_receipt["outcome"]
        return base, receipt

    reference_sha = digest(reference)
    if read_receipt["outcome"] != "included" or read_receipt["package_sha256"] != reference_sha:
        receipt["status"] = "reference_mismatch"
        return base, receipt
    receipt["reference_sha256"] = reference_sha
    token_limit = min(policy["max_tokens"], read_receipt["supplemental_tokens"])
    if token_limit <= 0:
        receipt["status"] = "no_budget"
        return base, receipt
    if not tokenizer or count_tokens is None:
        receipt["status"] = "budget_unknown"
        return base, receipt

    section = json.loads(reference)["reference"]
    candidates = section["items"]
    items = []
    supplement = b""
    for item in candidates:
        if len(items) >= policy["max_items"]:
            receipt["omitted_items"] += 1
            continue
        frame = reference_frame(section["title"], [*items, item])
        try:
            tokens = count_tokens(frame)
        except (OSError, ValueError, TimeoutError):
            tokens = None
        if type(tokens) is not int or tokens <= 0:
            receipt.update(status="budget_unknown", tokens=0)
            return base, receipt
        if tokens > token_limit:
            receipt["omitted_tokens"] += 1
            continue
        items.append(item)
        supplement = frame
        receipt["tokens"] = tokens

    receipt.update(included=len(items), token_limit=token_limit, status=(
        "clipped" if supplement and (len(items) < len(candidates) or receipt["server_clipped"])
        else "included" if supplement
        else "no_fit" if candidates
        else "no_hits"
    ))
    if supplement:
        receipt["supplement_sha256"] = digest(supplement)
    return base + supplement, receipt
