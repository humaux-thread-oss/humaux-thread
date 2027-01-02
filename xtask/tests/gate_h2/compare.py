"""Compare ADR-0139 compiler-shadow receipts from two pinned revisions."""

from collections import Counter, defaultdict
from difflib import SequenceMatcher
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
import tomllib
from zipfile import ZipFile

from shadow import compiler_identity, dump, first_red, output, row_hashes


MIGRATIONS = "xtask/tests/gate_h2/migrations.d"
LEGACY_MIGRATIONS = "xtask/tests/gate_h2/migrations.toml"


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


# These full lock blobs bind the reviewed #217 archives, registry and dependency graph.
SERDE_LOCKS = ("d4aa1d596ec2b84396bc09fce3456cff7c8362cf", "79616204d0bf973ca360148bf03920c38feb03c5")
SERDE_REGISTRY = "/home/runner/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f"
SERDE_TRAITS = {"serde::Serialize::serialize": ("ser", 265), "serde::Deserialize::deserialize": ("de", 561)}


def declared_file(definition, version):
    span = definition.get("span") or {}
    file = span.get("file")
    trait = SERDE_TRAITS.get(definition.get("path"))
    if definition.get("crate") == "serde_core" and trait:
        module, line = trait
        expected = f"{SERDE_REGISTRY}/serde_core-{version}/src/{module}/mod.rs"
        if (file, span.get("line"), span.get("column")) == (expected, line, 5):
            return ("#217", module, line, 5)
    return file


def census(rows, maps, serde_version=None):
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
            file_id = (definition.get("span") or {}).get("file")
            if (serde_version and role == "declared" and verdict == "ALLOW"
                    and reason == "same-file-role" and row.get("registration") is None
                    and row.get("declared_role") is None and row["source_role"] == row["target_role"]
                    and ((row["selected"] or {}).get("span") or {}).get("file") == file):
                file_id = declared_file(definition, serde_version)
            definitions.append((definition.get("crate"), definition.get("path"), file_id))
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


def migration_declarations(*documents):
    declarations = []
    for document in documents:
        assert not document.keys() - {"migration"}, "H2 unknown migration declaration fields"
        entries = document.get("migration", [])
        assert isinstance(entries, list), "H2 migration declarations must be an array of tables"
        declarations.extend(entries)
    seen = {"old": set(), "new": set()}
    for item in declarations:
        assert set(item) == {"card", "reason", "old", "new", "target_kind"}, "H2 incomplete migration declaration"
        assert item["target_kind"] in {"exact-registration", "same-file-role"}, "H2 unknown migration target kind"
        assert all(isinstance(item[k], str) and item[k].strip() for k in ("card", "reason")), (
            "H2 migration needs a card and reason"
        )
        for side, keys in seen.items():
            key = item[side]
            assert set(key) == {"site", "symbol", "definition", "facades"}, "H2 incomplete migration key"
            assert (len(key["site"]) == 5 and key["site"][4] == "call"
                    and all(isinstance(value, str) and value for value in key["site"])
                    and isinstance(key["symbol"], str) and "::" in key["symbol"]
                    and isinstance(key["definition"], str) and key["definition"].endswith(".rs")
                    and isinstance(key["facades"], list)
                    and all(isinstance(value, str) and value for value in key["facades"])), (
                "H2 malformed migration key"
            )
            site = tuple(key["site"])
            assert site not in keys, f"H2 duplicate migration endpoint: {side} {site}"
            keys.add(site)
    return declarations


def migrated_receipts(base_rows, head_rows, migrations):
    sites = {tuple(item[side]["site"]) for item in migrations for side in ("old", "new")}
    positions = []
    for rows in (base_rows, head_rows):
        matches = defaultdict(list)
        for row in rows:
            site = tuple(row.get("observer_key") or ())
            if site in sites:
                matches[site].append(row)
        positions.append(matches)
    for item in migrations:
        pair = []
        for side, matches, opposite in zip(("old", "new"), positions, reversed(positions)):
            key = item[side]
            site = tuple(key["site"])
            receipts = matches[site]
            assert len(receipts) == 1, f"H2 migration needs one {side} receipt: {item['card']} {site}"
            row, = receipts
            identity = (key["symbol"], key["definition"], key["facades"])
            assert (not row["from_expansion"] and row["kind"] == "call"
                    and row["declared"] == row["selected"]
                    and compiler_identity(row, {"key": site}) == identity), (
                f"H2 migration receipt does not match {side} key: {item['card']} {site}"
            )
            assert not any(compiler_identity(other, {"key": site}) == identity for other in opposite[site]), (
                f"H2 declared migration did not occur: {item['card']} {site}"
            )
            if side == "old":
                assert (row["verdict"], row["reason"]) == ("DENY", "direct-layer-direction"), (
                    f"H2 migration needs a direct DENY: {item['card']} {site}"
                )
            else:
                assert (row["verdict"], row["reason"]) == ("ALLOW", item["target_kind"]), (
                    f"H2 migration target kind mismatch: {item['card']} {site}"
                )
            if side == "new" and item["target_kind"] == "exact-registration":
                registration = row.get("registration") or {}
                assert all(registration.get(k) == key[k] for k in ("symbol", "definition", "facades")) and (
                    registration.get("key") == key["site"]
                ), f"H2 migration needs a matching registration: {item['card']} {site}"
            if side == "new" and item["target_kind"] == "same-file-role":
                assert (row["span"]["file"] == key["definition"]
                        and row["source_role"] == row["target_role"] == "outbound"
                        and row.get("registration") is None), (
                    f"H2 migration same-file factory mismatch: {item['card']} {site}"
                )
            pair.append(row)
        yield item, pair


def delta(base_rows, head_rows, maps, migrations=(), locks=()):
    versions = ("1.0.229", "1.0.230") if tuple(locks) == SERDE_LOCKS else (None, None)
    old, old_denies, old_allows = census(base_rows, maps, versions[0])
    new, new_denies, new_allows = census(head_rows, {}, versions[1])
    aligned = old.keys() & new.keys()
    changed = sorted(key for key in aligned if position_changed(old[key], new[key]))
    unexpected = sorted(key for key in old.keys() ^ new.keys() if key[0] not in maps)
    added_allows = new_allows - old_allows
    added_denies, removed_denies = new_denies - old_denies, old_denies - new_denies
    admitted = []
    for item, (before, after) in migrated_receipts(base_rows, head_rows, migrations):
        _, expected_denies, _ = census([before], {})
        _, _, expected_allows = census([after], {})
        assert expected_denies and bool(expected_allows) == (item["target_kind"] == "exact-registration") and not (
            expected_denies - removed_denies or expected_allows - added_allows
        ), f"H2 declared migration did not occur: {item['card']} {item['old']['site']}"
        removed_denies -= expected_denies
        added_allows -= expected_allows
        admitted.append({**item, "before": before["span"], "after": after["span"]})
    return {
        "rows": [len(base_rows), len(head_rows)],
        "aligned_positions": len(aligned),
        "added_cross_file_allow": added_allows.total(),
        "deny_added": added_denies.total(),
        "deny_removed": removed_denies.total(),
        "changed_verdict_positions": len(changed),
        "unexpected_positions_in_unchanged_files": len(unexpected),
        "migrations": admitted,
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


def verify_delta(payload):
    migrations = migration_declarations(payload.get("declarations", {}))
    maps = {file: {int(old): new for old, new in lines.items()}
            for file, lines in payload.get("maps", {}).items()}
    check(delta(payload["base"], payload["head"], maps, migrations, payload.get("locks", ())))


def migration_files(paths, read):
    return migration_declarations(*(tomllib.loads(read(path)) for path in paths))


def revision_declarations(revision, *, allow_legacy=False):
    entries = git("ls-tree", "-r", "--name-only", "-z", revision, "--", MIGRATIONS, LEGACY_MIGRATIONS)
    paths = [path for path in entries.split("\0") if path.endswith(".toml")]
    if LEGACY_MIGRATIONS in paths:
        assert allow_legacy and paths == [LEGACY_MIGRATIONS], "H2 use migrations.d/<card>.toml"
    return migration_files(paths, lambda path: git("show", f"{revision}:{path}"))


def migration_controls(evidence, base_rows, head_rows, maps, migrations):
    files = {item[side]["site"][0] for item in migrations for side in ("old", "new")}
    clean = {
        "base": [row for row in base_rows if (row["span"] or row["expansion_span"] or {}).get("file") in files],
        "head": [row for row in head_rows if (row["span"] or row["expansion_span"] or {}).get("file") in files],
        "maps": {file: maps[file] for file in files if file in maps},
        "declarations": {"migration": migrations},
    }
    entry, *rest = migrations
    new = entry["new"]
    wrong = {**entry, "new": {**new, "symbol": new["symbol"] + "_wrong"}}
    exact = entry["target_kind"] == "exact-registration"
    wrong_kind = {**entry, "target_kind": "same-file-role" if exact else "exact-registration"}
    nonexistent = lambda key: {**key, "site": [*key["site"][:3], "body.s999999.c0.n1", "call"]}
    stale = {**entry, "old": nonexistent(entry["old"]), "new": nonexistent(new)}
    extra_target = {**entry, "new": nonexistent(new)}
    without_receipt = {**clean, "head": [row for row in clean["head"] if row.get("observer_key") != new["site"]]}
    faults = {
        "missing-declaration": (clean, rest, "H2 new cross-file ALLOW" if exact else "H2 DENY multiset changed"),
        "wrong-pair": (clean, [wrong, *rest], "H2 migration receipt does not match new key"),
        "wrong-target-kind": (clean, [wrong_kind, *rest], "H2 migration target kind mismatch"),
        "stale-declaration": (clean, [*migrations, stale], "H2 migration needs one old receipt"),
        "undeclared-removal": (without_receipt, rest, "H2 DENY multiset changed"),
        "one-to-many": (clean, [*migrations, extra_target], "H2 duplicate migration endpoint"),
    }
    for name, (payload, declarations, expected) in faults.items():
        first_red(evidence, f"migration-{name}", "verify-delta", clean,
                  {**payload, "declarations": {"migration": declarations}}, expected, __file__)
        verify_delta(clean)
        print(f"RESTORED GREEN migration-{name} EXIT=0", flush=True)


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


def registered_sites(snapshot, rows):
    sites = []
    for row in rows:
        registration = row.get("registration")
        exact = (row["verdict"], row["reason"]) == ("ALLOW", "exact-registration")
        assert exact == (registration is not None), f"invalid exact registration verdict at {row.get('span')}"
        if registration is not None:
            site = row.get("observer_key")
            assert site == registration["key"], f"invalid exact registration receipt at {site}"
            sites.append(site)
    assert sorted(sites) == snapshot["registrations"] and len(sites) == len(set(map(tuple, sites))), (
        "exact registration rows do not match the snapshot"
    )
    return set(map(tuple, sites))


def registration_audit(old_snapshot, new_snapshot, old_rows, new_rows, report):
    try:
        before, after = registered_sites(old_snapshot, old_rows), registered_sites(new_snapshot, new_rows)
        added, removed = after - before, before - after
        migrated = {tuple(item["new"]["site"]) for item in report["migrations"]
                    if item["target_kind"] == "exact-registration"}
        assert not removed, f"pinned main registration removed or swapped: {sorted(removed)}"
        assert not (added - migrated), f"new registrations without an exact migration: {sorted(added - migrated)}"
        check(report)
    except (AssertionError, KeyError, TypeError, ValueError) as exc:
        return {"status": "fail", "reason": f"{exc}. Preserve pinned main registrations and verify the exact "
                "migration through xtask/tests/gate_h2/migrations.d/<card>.toml and native H2 compare."}
    return {"status": "pass", "added": [list(key) for key in sorted(added)], "removed": []}


def assert_compilation_pin(old_pin, new_pin, head_toolchain):
    if old_pin["compiler"] != new_pin["compiler"]:
        raise AssertionError("H2 compilation pin changed")
    old_matrix, new_matrix = old_pin["matrix"], new_pin["matrix"]
    if old_matrix == new_matrix:
        return
    old_rest = {k: v for k, v in old_matrix.items() if k != "builder_images"}
    new_rest = {k: v for k, v in new_matrix.items() if k != "builder_images"}
    old_images = old_matrix.get("builder_images")
    new_images = new_matrix.get("builder_images")
    if (
        old_rest != new_rest
        or not isinstance(old_images, dict)
        or not isinstance(new_images, dict)
        or not all(new_images.get(k) == v for k, v in old_images.items())
        or set(new_images) - set(old_images) != {head_toolchain}
    ):
        raise AssertionError("H2 compilation pin changed")


def verify_local_preflight(source, archive, base_zip, base, head):
    if source.get("source") != "same-job-pr-preflight":
        return
    assert os.environ.get("GITHUB_EVENT_NAME") == "pull_request", "H2 local baseline requires PR event"
    assert (source["head"], source["actual_sha"], source["pinned_sha"], source["candidate_sha"],
            source["run"]) == (base, base, base, head, os.environ["GITHUB_RUN_ID"]), (
        "H2 local baseline revision or run mismatch"
    )
    assert sha256(base_zip.read_bytes()).hexdigest() == source["archive_sha256"], (
        "H2 local baseline archive changed"
    )
    anchor = json.loads(archive.read("main-artifact.json"))
    assert anchor == source["anchor"] and anchor["pinned_sha"] == base and anchor["actual_sha"] != base, (
        "H2 local baseline anchor mismatch"
    )
    assert json.loads(archive.read("pin.json"))["head"] == base, "H2 local baseline was not native main"
    comparison = json.loads(archive.read("upload-u3-compare.json"))
    assert (comparison["mode"], comparison["result"], comparison["base"], comparison["head"],
            comparison["pinned"]) == ("bootstrap", "preserved", anchor["actual_sha"], base, base), (
        "H2 local baseline bootstrap proof missing"
    )


def compare(base_zip, evidence, base, head, bootstrap=False):
    assert re.fullmatch(r"[0-9a-f]{40}", base) and re.fullmatch(r"[0-9a-f]{40}", head)
    assert git("rev-parse", "HEAD").strip() == head, "H2 checkout is not the candidate"
    if bootstrap:
        ancestors = git("rev-list", "--first-parent", "--max-count=61", head).splitlines()
        assert base in ancestors[1:], "H2 bootstrap anchor must be a recent first-parent ancestor"
    previous = revision_declarations(base, allow_legacy=True)
    declared = revision_declarations(head)
    assert all(item in declared for item in previous), "H2 prior migration declaration altered"
    migrations = [item for item in declared if item not in previous]
    read_head = lambda name: (evidence / name).read_bytes()
    with ZipFile(base_zip) as artifact:
        old_pin, new_pin = (json.loads(read("pin.json")) for read in (artifact.read, read_head))
        assert old_pin["head"] == base and new_pin["head"] == head, "H2 artifact revision mismatch"
        head_toolchain = tomllib.loads(git("show", f"{head}:rust-toolchain.toml"))["toolchain"]["channel"]
        assert_compilation_pin(old_pin, new_pin, head_toolchain)
        import upload
        member = "upload-u3.json"
        old_upload = json.loads(artifact.read(member)) if member in artifact.namelist() else None
        new_upload = json.loads(read_head(member))
        artifact_source = json.loads(read_head("main-artifact.json"))
        verify_local_preflight(artifact_source, artifact, base_zip, base, head)
        pinned = artifact_source["pinned_sha"]
        if bootstrap:
            assert artifact_source["actual_sha"] == base and pinned == head, "H2 bootstrap source revision mismatch"
        if old_upload is None:
            assert not git("ls-tree", base, "--", "xtask/tests/gate_h2/upload.py").strip(), "U3 missing existing base inventory"
        previous_upload = upload.sealed(artifact.open) if old_upload is not None else None
        current_upload = upload.sealed(lambda name: (evidence / name).open("rb"))
        for revision, witness in ((base, previous_upload), (head, current_upload)):
            if witness is not None:
                catalog = tomllib.loads(git("show", f"{revision}:docs/architecture/modules.toml"))
                upload.catalog_role(catalog, witness)
        admission = upload.transition(old_upload, new_upload, base, head, pinned, previous_upload, current_upload, bootstrap=bootstrap)
        dump(evidence / "upload-u3-compare.json", {"base": base, "head": head, "pinned": pinned,
                                                   "mode": "bootstrap" if bootstrap else "strict", "result": admission})
        maps = line_maps(base, head)
        release_changed = git("diff", "--name-only", base, head, "--", "bins", "crates", "Cargo.toml",
                              "Cargo.lock", "deploy/release", ".cargo", "docs/architecture/modules.toml",
                              "rust-toolchain.toml")
        locks = [git("rev-parse", f"{rev}:Cargo.lock").strip() for rev in (base, head)]
        snapshots, admitted = {}, {}
        for phase in ("cold", "warm"):
            old_snapshot, old_rows = receipt(artifact.open, phase)
            new_snapshot, new_rows = receipt(lambda name: (evidence / name).open("rb"), phase)
            report = delta(old_rows, new_rows, maps, migrations, locks)
            report["registration_audit"] = registration_audit(old_snapshot, new_snapshot, old_rows, new_rows, report)
            dump(evidence / f"{phase}-main-delta.json", {"base": base, "head": head, **report})
            print(f"H2 {phase} registration audit: {json.dumps(report['registration_audit'])}", flush=True)
            check(report)
            if phase == "cold" and migrations:
                migration_controls(evidence, old_rows, new_rows, maps, migrations)
            del old_rows, new_rows
            if not release_changed:
                assert old_snapshot == new_snapshot, "H2 snapshot drift without release input changes"
            snapshots[phase] = old_snapshot, new_snapshot
            admitted[phase] = report["migrations"]
            print(f"H2 {phase} vs {base}: rows={report['rows']} aligned={report['aligned_positions']} "
                  f"migrations={len(report['migrations'])} "
                  "residual new cross-file ALLOW=0 DENY differences=0 verdict changes=0", flush=True)
        assert snapshots["cold"] == snapshots["warm"], "H2 cold/warm snapshot mismatch"
        assert admitted["cold"] == admitted["warm"], "H2 cold/warm migration receipt mismatch"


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

    symbol = "serde::Deserialize::deserialize"

    def serde_row(version):
        location = {"file": f"{SERDE_REGISTRY}/serde_core-{version}/src/de/mod.rs", "line": 561, "column": 5}
        return {**clean_allow, "declared": {"crate": "serde_core", "path": symbol, "span": location}}

    before, after = serde_row("1.0.229"), serde_row("1.0.230")
    clean = {"base": [before], "head": [after], "locks": SERDE_LOCKS}
    declaration = after["declared"]
    for name, fault in {
        "dependency-lock": {"locks": [SERDE_LOCKS[0], "different-lock"]},
        "declaration": {"head": [{**after, "declared": {**declaration, "path": symbol + "_other"}}]},
        "definition-span": {"head": [{**after, "declared": {**declaration, "span": {**declaration["span"], "line": 562}}}]},
        "registry": {"head": [{**after, "declared": {**declaration, "span": {
            **declaration["span"], "file": declaration["span"]["file"].replace("index.crates.io", "mirror"),
        }}}]},
        "selected": {"head": [{**after, "selected": local_alt}]},
        "declared-role": {"head": [{**after, "declared_role": "outbound"}]},
        "registration": {"head": [{**after, "registration": {"key": ["unexpected"]}}]},
        "direction": {"head": [{**after, "target_role": "outbound"}]},
        "verdict": {"head": [{**after, "verdict": "DENY", "reason": "direct-layer-direction"}]},
    }.items():
        expected = "H2 DENY multiset changed" if name == "verdict" else "H2 new cross-file ALLOW"
        first_red(evidence, f"serde-{name}", "verify-delta", clean, {**clean, **fault}, expected, __file__)
        verify_delta(clean)
        print(f"RESTORED GREEN serde-{name} EXIT=0", flush=True)

    migration = """[[migration]]
card = "demo"
reason = "H2 control"
target_kind = "exact-registration"
old = { site = ["bins/demo/src/main.rs", "demo::main", "demo/bin []", "body.s0.c0.n1", "call"], symbol = "adapter::old", definition = "crates/adapter/src/lib.rs", facades = [] }
new = { site = ["bins/demo/src/main.rs", "demo::main", "demo/bin []", "body.s0.c0.n0", "call"], symbol = "adapter::new", definition = "crates/adapter/src/lib.rs", facades = [] }
"""
    files = [str(evidence / f"migration-endpoint-{card}.toml") for card in ("a", "b")]
    Path(files[0]).write_text(migration)
    Path(files[1]).write_text(migration.replace('card = "demo"', 'card = "demo-b"')
                             .replace("body.s0.c0.n1", "body.s0.c0.n2"))
    first_red(evidence, "migration-cross-file-duplicate-endpoint", "verify-migration-files",
              files[:1], files, "H2 duplicate migration endpoint", __file__)
    assert all(len(migration_files([path], lambda name: Path(name).read_text())) == 1 for path in files)
    print("RESTORED GREEN migration-cross-file-duplicate-endpoint EXIT=0", flush=True)

    base_pin = {
        "compiler": "rustc 1.94.0-nightly",
        "matrix": {
            "target": "aarch64-unknown-linux-gnu",
            "builder_images": {"1.100.0": "rust:1.100.0-slim-trixie@sha256:aaa"},
        },
    }
    appended_pin = {
        "compiler": base_pin["compiler"],
        "matrix": {
            "target": "aarch64-unknown-linux-gnu",
            "builder_images": {
                "1.100.0": "rust:1.100.0-slim-trixie@sha256:aaa",
                "1.101.0": "rust:1.101.0-slim-trixie@sha256:bbb",
            },
        },
    }
    clean_pin = {"old_pin": base_pin, "new_pin": appended_pin, "head_toolchain": "1.101.0"}
    pin_faults = {
        "pin-target-changed": {
            **clean_pin,
            "new_pin": {**appended_pin, "matrix": {**appended_pin["matrix"], "target": "x86_64-unknown-linux-gnu"}},
        },
        "pin-builder-image-modified": {
            **clean_pin,
            "new_pin": {
                **appended_pin,
                "matrix": {
                    **appended_pin["matrix"],
                    "builder_images": {
                        "1.100.0": "rust:1.100.0-slim-trixie@sha256:tampered",
                        "1.101.0": "rust:1.101.0-slim-trixie@sha256:bbb",
                    },
                },
            },
        },
        "pin-builder-image-unmatched": {**clean_pin, "head_toolchain": "1.102.0"},
    }
    for name, fault in pin_faults.items():
        first_red(evidence, name, "verify-pin", clean_pin, fault, "H2 compilation pin changed", __file__)
        assert_compilation_pin(clean_pin["old_pin"], clean_pin["new_pin"], clean_pin["head_toolchain"])
        print(f"RESTORED GREEN {name} EXIT=0", flush=True)


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "verify-delta":
        verify_delta(json.load(sys.stdin))
    elif command == "verify-migration-files":
        migration_files(json.load(sys.stdin), lambda path: Path(path).read_text())
    elif command == "verify-pin":
        payload = json.load(sys.stdin)
        assert_compilation_pin(payload["old_pin"], payload["new_pin"], payload["head_toolchain"])
    elif command == "controls":
        controls(Path(args[0]))
    else:
        assert command in ("compare", "bootstrap")
        base_zip, evidence, base, head = args
        compare(Path(base_zip), Path(evidence), base, head, bootstrap=command == "bootstrap")
