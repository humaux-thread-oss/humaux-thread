import argparse
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
import sys
import unicodedata
from uuid import UUID

import pilot

SYNONYMS = Path(__file__).with_name("semantic-synonyms.json")
GOLD_PINS = {
    "manifest.json": "31927b01ffa92c6e073160f1edec78454f3eeab4184185d2f7babcd7b47f5a32",
    "cases.json": "fa214961d86af552978f11f1c94345f258ed6835408b50ed678969695a491035",
    "evidence/a-blind-receipt.json": "9c00d9fb221785118e58d9910f6478e59b436b195b1fef0995a8edc5e0c742b8",
    "evidence/b-blind-receipt.json": "f39f7364d8b2be514d8a3fb57ecf8ce9296261f85a0b03b3ed5c245c1516cc28",
    "evidence/adjudicated-conflicts-gold.json": "b65c0fdd48b6631236c74d696648a9f23dae8db00659f8b4f7f281f24663933b",
    "evidence/adjudicated-alignments.json": "d887595fd54abe6672618e4f5c574807cb642f711e24df254336724eafca7772",
}
UNITS = {
    "Pa": ("pa", 1), "pa": ("pa", 1), "kPa": ("pa", 1000), "kpa": ("pa", 1000),
    "MPa": ("pa", 1000000), "mPa": ("pa", Decimal("0.001")), "psi": ("psi", 1),
    "ms": ("ms", 1), "millisecond": ("ms", 1), "milliseconds": ("ms", 1),
}
QUANTITY = re.compile(
    r"(?<![A-Za-z0-9.,+\-])([+-]?[0-9]{1,16}(?:\.[0-9]{1,16})?)\s*("
    + "|".join(sorted(UNITS, key=len, reverse=True))
    # NFKC turns the superscript ² into 2. Leave compound units unconverted.
    + r")(\s*\^\s*2|2)?(?![A-Za-z0-9_]|\s*[\^*/·⋅×÷⁄∕]|\.[A-Za-z0-9]|[-+−][0-9])"
)
SEPARATOR = re.compile(r"[;；。\n]+|\.(?=\s+[A-Z])")
DEPENDENT = re.compile(
    r"^(?:if|unless|when|until|before|after|except|while|because|otherwise|only|"
    r"and|or|nor|then|it|its|this|that|these|those)\b|^(?:若|如果|除非|否则|只要|只有|直到|并|且|或|因此|随后)",
    re.IGNORECASE,
)
COUNTS = (
    "slots", "attempted", "first_attempted", "first_parsed", "atom_cases", "atom_deferred",
    "gold_atoms", "prediction_clauses", "matched", "retype", "retype_comparable",
    "retype_ambiguous", "rollup_attempted", "rollup_parsed",
    "rollup_bound_refs", "rollup_refs", "rollup_supported_clauses", "rollup_clauses",
)
SCORES = ("atomic_f1",)


def text_form(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().strip().rstrip(".。").split())


def quantity_form(text):
    def quantity(match):
        base, factor = UNITS[match[2]]
        power = 2 if match[3] else 1
        with localcontext() as ctx:
            ctx.prec = 48
            value = Decimal(match[1]) * factor ** power
            unit = f"{base}^2" if power == 2 else base
            return f"{value.normalize():f} [{unit}]"

    return text_form(QUANTITY.sub(quantity, unicodedata.normalize("NFKC", text)))


def normalize(text, replacements):
    text = quantity_form(text)
    rules = {quantity_form(alias): quantity_form(canonical) for alias, canonical in replacements.items()}
    if not rules:
        return text
    pattern = "|".join(
        (r"(?<![a-z0-9])" if re.match("[a-z0-9]", alias) else "")
        + re.escape(alias)
        + (r"(?![a-z0-9])" if re.search("[a-z0-9]$", alias) else "")
        for alias in sorted(rules, key=lambda item: (-len(item), item))
    )
    return re.sub(pattern, lambda match: rules[match[0]], text)


def clauses(text):
    parts = [part.strip() for part in SEPARATOR.split(text) if part.strip()]
    if len(parts) < 2 or re.search(r"[()（）\[\]【】「」“”<>\"]", text):
        return [text]
    if any(DEPENDENT.match(part) or re.search(r"[:：,，]$", part) for part in parts):
        return [text]
    return parts


def load_gold(folder, manifest, synonyms):
    documents = {}
    for name, pin in GOLD_PINS.items():
        raw = (folder / name).read_bytes()
        if sha256(raw).hexdigest() != pin:
            raise ValueError("unverified gold")
        documents[name] = json.loads(raw)
    a = {row["id"]: row for row in documents["evidence/a-blind-receipt.json"]["rows"]}
    b = {row["id"]: row for row in documents["evidence/b-blind-receipt.json"]["rows"]}
    sources = {row["id"]: row for row in documents["cases.json"]}
    adjudicated = documents["evidence/adjudicated-conflicts-gold.json"]
    aligned = documents["evidence/adjudicated-alignments.json"]
    if manifest["source_dev_sha256"] != GOLD_PINS["manifest.json"]:
        raise ValueError("unverified gold manifest")

    gold = {}
    for case in manifest["distill"]:
        ident = case["id"]
        if case["text"] != sources[ident]["text"] or case["origin"] != sources[ident]["context"]["origin"]:
            raise ValueError("gold evidence mismatch")
        if ident in adjudicated:
            row = adjudicated[ident]
            atoms = row["final_atoms"]
        else:
            row = a[ident]
            atoms = row["atoms"]
            other = b[ident]
            pairs = aligned[ident]["pairs"]
            if (row["decision"], row["primary"]) != (other["decision"], other["primary"]) or (
                {i for i, _ in pairs} != set(range(len(atoms)))
                or {j for _, j in pairs} != set(range(len(other["atoms"])))
            ):
                raise ValueError("unverified consensus")
            for i, j in pairs:
                left, right = atoms[i], other["atoms"][j]
                if (text_form(left["claim"]), left["memory_type"], left["polarity"]) != (
                    text_form(right["claim"]), right["memory_type"], right["polarity"]
                ) or min(left["span"][1], right["span"][1]) <= max(left["span"][0], right["span"][0]):
                    raise ValueError("unverified atom pair")
        for atom in atoms:
            start, end = atom["span"]
            if not 0 <= start < end <= len(case["text"]) or case["text"][start:end] != atom["quote"]:
                raise ValueError("unverified source span")
        if row["primary"] != case["expected_primary"]:
            raise ValueError("unverified primary type")
        gold[ident] = row["decision"], atoms
    for ident, pairs in synonyms.items():
        for alias, canonical in pairs.items():
            if not any(text_form(alias) in text_form(a["quote"]) and text_form(canonical) in text_form(a["claim"])
                       for a in adjudicated[ident]["final_atoms"]):
                raise ValueError("unverified synonym")
    return gold


def score(rows, gold, rollups, synonyms):
    stats = Counter({key: 0 for key in COUNTS})
    stats["slots"] = len(rows)
    for row in rows:
        if not row["attempted"]:
            continue
        stats["attempted"] += 1
        accepted = row["status"] == "PARSED"
        if row["phase"] == "consolidate":
            stats["rollup_attempted"] += 1
            if accepted:
                score_rollup(stats, row["output"], rollups[row["case_id"]])
            continue
        if row["phase"] != "distill":
            continue
        stats["first_attempted"] += 1
        stats["first_parsed"] += accepted
        decision, atoms = gold[row["case_id"]]
        if decision == "defer":
            stats["atom_deferred"] += 1
            continue
        stats["atom_cases"] += 1
        rules = synonyms.get(row["case_id"], {})
        expected, actual = defaultdict(list), defaultdict(list)
        for atom in atoms:
            expected[normalize(atom["claim"], rules)].append(atom["memory_type"])
        for memory in row["output"]["memories"] if accepted else ():
            for clause in clauses(memory["content"]):
                actual[normalize(clause, rules)].append(memory["memory_type"])
        stats["gold_atoms"] += len(atoms)
        stats["prediction_clauses"] += sum(map(len, actual.values()))
        for key in expected.keys() & actual.keys():
            left, right = expected[key], actual[key]
            stats["matched"] += min(len(left), len(right))
            if len(left) == len(right) == 1 and left[0] is not None:
                stats["retype_comparable"] += 1
                stats["retype"] += left[0] != right[0]
            elif any(kind is not None for kind in left):
                stats["retype_ambiguous"] += min(len(left), len(right))
    denominator = stats["gold_atoms"] + stats["prediction_clauses"]
    return dict(stats, atomic_f1=2 * stats["matched"] / denominator if denominator else None)


def score_rollup(stats, output, inputs):
    sources = {raw if type(raw) is int else UUID(raw["memory_id"] if isinstance(raw, dict) else raw).int
               for raw in output["sources"]}
    stats["rollup_parsed"] += 1
    indexed = {index: normalize(text, {}) for index, text in enumerate(inputs, 1)}
    stats["rollup_refs"] += len(sources)
    stats["rollup_bound_refs"] += len(sources & indexed.keys())
    supported = {indexed[index] for index in sources & indexed.keys()}
    for clause in clauses(output["content"]):
        stats["rollup_clauses"] += 1
        stats["rollup_supported_clauses"] += normalize(clause, {}) in supported


def emit_aggregate(result, stdout):
    if (set(result) != set(COUNTS) | set(SCORES)
            or any(type(result[key]) is not int or result[key] < 0 for key in COUNTS)
            or any(result[key] is not None and (
                type(result[key]) not in (int, float) or not isfinite(result[key])
                or not 0 <= result[key] <= 1
            ) for key in SCORES)):
        raise ValueError("NON_AGGREGATE_OUTPUT")
    print(json.dumps(result, sort_keys=True, allow_nan=False), file=stdout)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", required=True, type=Path)
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    try:
        manifest_bytes = pilot.MANIFEST.read_bytes()
        pilot.load_plan(pilot.MODE, pilot.MANIFEST_SHA256, manifest_bytes)
        manifest = json.loads(manifest_bytes)
        synonyms = json.loads(SYNONYMS.read_bytes())
        gold = load_gold(args.gold, manifest, synonyms)
        rollups = {row["id"]: row["inputs"] for row in manifest["consolidate"]}
        rows = [] if args.validate_only else pilot.scoring_slots(json.load(sys.stdin))
        emit_aggregate(score(rows, gold, rollups, synonyms), sys.stdout)
    except Exception:
        # Parser exceptions can include proposal text.
        print("SEMANTIC_SCORING_FAILED", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
