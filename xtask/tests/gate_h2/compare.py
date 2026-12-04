"""Compare ADR-0139 compiler-shadow receipts from two pinned revisions."""

from collections import Counter, defaultdict
from difflib import SequenceMatcher
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile

from shadow import dump, first_red, output, row_hashes


def git(*args):
    return output(["git", *args])


def line_maps(base, head):
    changed = git("diff", "--no-renames", "--name-only", "-z", base, head, "--").split("\0")
    maps = {}
    for path in filter(None, changed):
        if not path.endswith(".rs"):
            continue
        maps[path] = {}
        if not all(git("ls-tree", rev, "--", path) for rev in (base, head)):
            continue
        old, new = (git("show", f"{rev}:{path}").splitlines() for rev in (base, head))
        maps[path] = {
            a + offset + 1: b + offset + 1
            for a, b, size in SequenceMatcher(None, old, new, autojunk=False).get_matching_blocks()
            for offset in range(size)
        }
    return maps


def census(rows, maps):
    positions = defaultdict(Counter)
    denies = Counter()
    allows = Counter()
    for row in rows:
        verdict, reason = row["verdict"], row["reason"]
        span = row["span"] or row["expansion_span"] or {}
        file, line = span.get("file"), span.get("line")
        source, crate, features, target, _ = row["unit"]
        profile = (re.sub(r"^.*?/(?=(?:bins|crates)/)", "", source), crate, features, target)
        definitions = []
        for role in ("declared", "selected"):
            definition = row[role] or {}
            definitions.append((definition.get("crate"), definition.get("path"),
                                (definition.get("span") or {}).get("file")))
        identity = (file, row["owner"], profile, row["kind"], row["spelling"],
                    *definitions, row["source_role"], row["target_role"], reason)
        if verdict == "DENY":
            denies[identity] += 1
        if verdict == "ALLOW" and reason != "standard-library":
            for role, (_, _, definition_file) in zip(("declared", "selected"), definitions):
                if definition_file and definition_file != file:
                    allows[(role, *identity)] += 1
        if file in maps:
            line = maps[file].get(line)
        if line is not None:
            position = (file, line, span["column"], profile, row["owner"], row["kind"], row["spelling"])
            positions[position][(*definitions, verdict, reason)] += 1
    return positions, denies, allows


def position_changed(before, after):
    if before == after:
        return False
    totals = []
    by_definition = []
    for counts in (before, after):
        total = Counter()
        definitions = defaultdict(Counter)
        for (declared, selected, verdict, reason), count in counts.items():
            total[verdict, reason] += count
            definitions[declared, selected][verdict, reason] += count
        totals.append(total)
        by_definition.append(definitions)
    old, new = by_definition
    return totals[0] != totals[1] or any(old[key] != new[key] for key in old.keys() & new.keys())


def delta(base_rows, head_rows, maps):
    old, old_denies, old_allows = census(base_rows, maps)
    new, new_denies, new_allows = census(head_rows, {})
    aligned = old.keys() & new.keys()
    changed = sorted(key for key in aligned if position_changed(old[key], new[key]))
    unexpected = sorted(key for key in old.keys() ^ new.keys() if key[0] not in maps)
    added_allows = new_allows - old_allows
    added_denies, removed_denies = new_denies - old_denies, old_denies - new_denies
    return {
        "rows": [len(base_rows), len(head_rows)],
        "aligned_positions": len(aligned),
        "added_cross_file_allow": added_allows.total(),
        "deny_added": added_denies.total(),
        "deny_removed": removed_denies.total(),
        "changed_verdict_positions": len(changed),
        "unexpected_positions_in_unchanged_files": len(unexpected),
        "examples": {
            "added_cross_file_allow": list(added_allows.items())[:10],
            "deny_added": list(added_denies.items())[:10],
            "deny_removed": list(removed_denies.items())[:10],
            "changed_verdict_positions": [(key, list(old[key].items()), list(new[key].items()))
                                          for key in changed[:10]],
            "unexpected_positions_in_unchanged_files": unexpected[:10],
        },
    }


def check(report):
    assert report["aligned_positions"], "H2 comparison has no aligned positions"
    assert not report["added_cross_file_allow"], "H2 new cross-file ALLOW"
    assert not (report["deny_added"] or report["deny_removed"]), "H2 DENY multiset changed"
    assert not report["changed_verdict_positions"], "H2 aligned position verdict changed"
    assert not report["unexpected_positions_in_unchanged_files"], "H2 positions drifted in unchanged files"


def receipt(open_file, phase):
    with open_file(f"{phase}-snapshot.json") as stream:
        snapshot = json.load(stream)
    with open_file(f"{phase}-positions.jsonl") as stream:
        rows = [json.loads(line) for line in stream]
    assert len(rows) == snapshot["rows"] > 0, f"H2 incomplete {phase} callable census"
    for field, label in (("before", "baseline"), ("after", "effective")):
        with open_file(f"{phase}-{label}-row-hashes.txt") as stream:
            hashes = stream.read()
        assert len(hashes.splitlines()) == len(rows), f"H2 incomplete {phase} {label} hashes"
        assert sha256(hashes).hexdigest() == snapshot[field], f"H2 {phase} {label} digest mismatch"
        if field == "after":
            assert hashes.decode().splitlines() == row_hashes(rows), f"H2 {phase} effective rows mismatch"
    return snapshot, rows


def compare(base_zip, evidence, base, head):
    assert re.fullmatch(r"[0-9a-f]{40}", base) and re.fullmatch(r"[0-9a-f]{40}", head)
    assert git("rev-parse", "HEAD").strip() == head, "H2 checkout is not the candidate"
    read_head = lambda name: (evidence / name).read_bytes()
    with ZipFile(base_zip) as artifact:
        old_pin, new_pin = (json.loads(read("pin.json")) for read in (artifact.read, read_head))
        assert old_pin["head"] == base and new_pin["head"] == head, "H2 artifact revision mismatch"
        assert all(old_pin[key] == new_pin[key] for key in ("compiler", "matrix")), "H2 compilation pin changed"
        maps = line_maps(base, head)
        release_changed = git("diff", "--name-only", base, head, "--", "bins", "crates", "Cargo.toml",
                              "Cargo.lock", "deploy/release", ".cargo", "docs/architecture/modules.toml",
                              "rust-toolchain.toml")
        snapshots = {}
        for phase in ("cold", "warm"):
            old_snapshot, old_rows = receipt(artifact.open, phase)
            new_snapshot, new_rows = receipt(lambda name: (evidence / name).open("rb"), phase)
            report = delta(old_rows, new_rows, maps)
            del old_rows, new_rows
            dump(evidence / f"{phase}-main-delta.json", {"base": base, "head": head, **report})
            check(report)
            if not release_changed:
                assert old_snapshot == new_snapshot, "H2 snapshot drift without release input changes"
            snapshots[phase] = old_snapshot, new_snapshot
            print(f"H2 {phase} vs {base}: rows={report['rows']} aligned={report['aligned_positions']} "
                  "new cross-file ALLOW=0 DENY differences=0 verdict changes=0", flush=True)
        assert snapshots["cold"] == snapshots["warm"], "H2 cold/warm snapshot mismatch"


def controls(evidence):
    span = {"file": "bins/demo/src/main.rs", "line": 1, "column": 1}
    local = {"path": "demo::local", "crate": "demo", "span": span}
    other = {"path": "adapter::callee", "crate": "adapter",
             "span": {**span, "file": "crates/adapter/src/lib.rs"}}
    clean_allow = {"span": span, "expansion_span": None, "owner": "demo::main", "kind": "call",
                   "spelling": "local", "unit": [span["file"], "demo", "", "test-target", ""],
                   "declared": local, "selected": local, "source_role": "inbound", "target_role": "inbound",
                   "verdict": "ALLOW", "reason": "same-file-role"}
    deny = {**clean_allow, "span": {**span, "line": 2}, "declared": other, "selected": other,
            "verdict": "DENY", "reason": "direct-layer-direction"}
    local_alt = {**local, "path": "demo::local_alt"}
    hold = {**clean_allow, "declared": local_alt, "selected": local_alt,
            "verdict": "H", "reason": "unproved-facade-route"}
    base = [clean_allow, hold, deny, deny]
    clean = {"base": base, "head": base}
    faults = {
        "cross-file-allow": ([*base, {**clean_allow, "span": {**span, "line": 3},
                                      "declared": other, "reason": "qualified-application-port"}],
                             "H2 new cross-file ALLOW"),
        "deny-multiset": ([clean_allow, hold, deny], "H2 DENY multiset changed"),
        "position-verdict": ([{**clean_allow, "verdict": hold["verdict"], "reason": hold["reason"]},
                              {**hold, "verdict": clean_allow["verdict"], "reason": clean_allow["reason"]},
                              deny, deny], "H2 aligned position verdict changed"),
    }
    evidence.mkdir(parents=True, exist_ok=True)
    for name, (fault, expected) in faults.items():
        first_red(evidence, name, "verify-delta", clean, {**clean, "head": fault}, expected, __file__)
        check(delta(base, base, {}))
        print(f"RESTORED GREEN {name} EXIT=0", flush=True)


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "verify-delta":
        payload = json.load(sys.stdin)
        check(delta(payload["base"], payload["head"], {}))
    elif command == "controls":
        controls(Path(args[0]))
    else:
        assert command == "compare"
        base_zip, evidence, base, head = args
        compare(Path(base_zip), Path(evidence), base, head)
