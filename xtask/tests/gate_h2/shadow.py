"""ADR-0139 H2: collect callable identities for one release configuration."""

from collections import Counter, defaultdict
from difflib import unified_diff
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NIGHTLY = "+nightly-2026-11-23"
STABLE = "+1.100.0"
FIXTURE = {
    ("inbound.rs", 8): ("inbound.rs", 6, "ALLOW"),
    ("inbound.rs", 12): ("public_projection.rs", 8, "DENY"),
    ("inbound.rs", 19): ("public_projection.rs", 4, "DENY"),
    ("inbound.rs", 27): ("public_projection.rs", 4, "DENY"),
    ("inbound.rs", 31): (None, None, "H"),
    ("model.rs", 9): ("public_projection.rs", 4, "DENY"),
    ("model.rs", 19): ("model.rs", 16, "ALLOW"),
    ("inbound.rs", 61): ("public_projection.rs", 8, "ALLOW"),
    ("inbound.rs", 62): ("public_projection.rs", 4, "DENY"),
}


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def run(args, **kwargs):
    args = list(map(str, args))
    print("$", shlex.join(args), flush=True)
    return subprocess.run(args, check=True, text=True, **kwargs)


def output(args):
    return run(args, stdout=subprocess.PIPE).stdout


def relative(path):
    return Path(path).resolve().relative_to(ROOT).as_posix()


def position(raw):
    if raw == "-":
        return None
    path, line, column = raw.rsplit(":", 2)
    path = Path(path)
    if path.is_absolute() and path.is_relative_to(ROOT):
        path = path.relative_to(ROOT)
    return {"file": path.as_posix(), "line": int(line), "column": int(column)}


def definition(fields):
    if fields[0] == "-":
        return None
    return dict(zip(("def_id", "path", "crate", "span"), [*fields[:3], position(fields[3])]))


def extract(raw, roles):
    units = []
    rows = []
    for receipt in sorted(raw.glob("*.tsv")):
        *records, header = receipt.read_text().splitlines()
        tag, source, crate, features, target, out_dir = header.split("\t")
        assert tag == "unit", receipt
        unit = [source, crate, features, target, out_dir]
        units.append(unit)
        for record in records:
            (start, end, expansion, owner, kind, spelling, expanded,
             qualified_trait, unresolved, *defs) = record.split("\t")
            route = defs[9:]
            assert (len(route) == 1 and not route[0]) or len(route) % 6 == 0, record
            row = {
                "span": position(start), "span_end": position(end),
                "expansion_span": position(expansion), "from_expansion": expanded == "true",
                "owner": owner, "kind": kind, "spelling": spelling, "unit": unit,
                "qualified_trait": qualified_trait == "true",
                "declared": definition(defs[:4]), "selected": definition(defs[4:8]),
                "registration_symbol": defs[8] or None,
                "route": [{"kind": route[i], "binding": route[i + 1], **definition(route[i + 2:i + 6])}
                          for i in range(0, len(route) - 1, 6)],
                "unresolved": unresolved or None,
            }
            row["source_role"] = roles(row["span"])
            row["declared_role"] = roles(row["declared"]["span"])
            selected = row["selected"]
            row["target_role"] = roles(selected["span"]) if selected else None
            for hop in row["route"]:
                hop["role"] = roles(hop["span"])
            row["verdict"], row["reason"] = verdict(row)
            rows.append(row)
    return units, rows


def verdict(row):
    source, target = row["source_role"], row["target_role"]
    if not row["selected"]:
        return "H", row["unresolved"]
    if any(hop["kind"] == "export" and forbidden(source, hop["role"]) for hop in row["route"]):
        return "DENY", "facade-layer-direction"
    if source and row["selected"]["crate"] in {"std", "core", "alloc", "proc_macro"}:
        return "ALLOW", "standard-library"
    if not source or not target:
        return "H", "unmapped-role"
    if source == target and row["span"]["file"] == row["selected"]["span"]["file"]:
        return "ALLOW", "same-file-role"
    if (source == "inbound" and target == "outbound" and row["kind"] == "call"
            and row["qualified_trait"] and not row["from_expansion"]
            and row["declared_role"] == "application"):
        return "ALLOW", "qualified-application-port"
    if forbidden(source, target):
        return "DENY", "direct-layer-direction"
    return "H", "facade-or-cross-file-role-review"


def forbidden(source, target):
    return target == "test" or source in {"domain", "contracts", "application", "inbound"} and target == "outbound"


def qualified(symbol, profile):
    head, sep, rest = symbol.partition("::")
    package, kind = profile.split(" ", 1)[0].rsplit("/", 1)
    if head == f"{package}@{kind}":
        head = package.replace("-", "_")
    return head + sep + rest


def compiler_identity(row, site):
    selected = row["selected"]
    if not selected or not selected["span"]:
        return None, None, None
    symbol = row["registration_symbol"]
    exports = [hop for hop in row["route"] if hop["kind"] == "export"
               and hop["span"] and hop["span"]["file"] != site["key"][0]]
    # A syntactic facade with no compiler receipt remains unproved.
    traces = site["traces"]
    facades = list(dict.fromkeys(f'{hop["binding"]}@{hop["span"]["file"]}' for hop in exports))
    if len(traces) > 1 or any(len(trace) - 1 > len(facades) for trace in traces):
        facades = None
    return symbol, selected["span"]["file"], facades


def certify(row, site, registrations):
    symbol, definition, facades = compiler_identity(row, site)
    registered = None
    if registrations:
        profile = site["key"][2]
        if len(registrations) == 1:
            entry = registrations[0]
            registered_facades = [
                qualified(hop.rsplit("@", 1)[0], profile) + "@" + hop.rsplit("@", 1)[1]
                for hop in entry["facades"]
            ]
            if (row["kind"] == "call" and not site["deferred"] and not row["from_expansion"]
                and row["source_role"] in {"inbound", "outbound"} and row["target_role"] == "outbound"
                and (entry["kind"] == "OutboundItem" or row["source_role"] == "inbound")
                and row["selected"]["def_id"] == row["declared"]["def_id"]
                and row["reason"] != "facade-layer-direction"
                and (symbol, definition, facades) ==
                    (qualified(entry["symbol"], profile), entry["definition"], registered_facades)):
                registered = entry
        if registered:
            return "ALLOW", "exact-registration", registered
        return "H", "stale-compiler-registration", None
    if facades is None and row["verdict"] == "ALLOW":
        return "H", "unproved-facade-route", None
    return row["verdict"], row["reason"], None


def fixture_check(rows):
    for (file, line), expected in FIXTURE.items():
        matches = [r for r in rows if location(r) == (file, line)]
        actual = []
        for row in matches:
            dest = row["selected"]["span"] if row["selected"] else None
            actual.append((dest and dest["file"], dest and dest["line"], row["verdict"]))
        assert actual == [expected], f"fixture {file}:{line}: expected {expected}, got {actual}"
    port, concrete = [next(r for r in rows if location(r) == ("inbound.rs", line))
                      for line in (61, 62)]
    assert (port["declared"]["path"].endswith("StoreRead::load_via_trait")
            and port["declared"]["def_id"] != port["selected"]["def_id"]), port
    assert concrete["declared"] == concrete["selected"], concrete


def h3_fixture_check(payload):
    rows, sites, ledger = (payload[key] for key in ("rows", "sites", "ledger"))
    targets = {(row["unit"][0], row["unit"][1]): {"name": "r4", "kind": ["lib"]} for row in rows}
    observer = "\n".join(
        label + "\t" + json.dumps(row)
        for label, records in (("compiler-site", sites), ("compiler-registration", ledger))
        for row in records
    )
    proved, entries = compiler_sites(observer, rows, targets)
    assert sum(bool(site.get("registration")) for site in proved.values()) == len(entries) == 1, (
        "stale-compiler-registration"
    )
    wire, second, runtime, hidden = (site["compiler"] for site in proved.values())
    assert wire["verdict"] == "ALLOW" and wire["reason"] == "exact-registration"
    assert second["verdict"] == "DENY" and wire["span"]["line"] == second["span"]["line"]
    assert second["span"]["column"] > wire["span"]["column"], "same-line position collapsed"
    assert runtime["verdict"] == "DENY" and "{closure#" in runtime["owner"]
    exports = [hop for hop in hidden["route"] if hop["kind"] == "export"]
    assert hidden["verdict"] == "DENY" and [hop["span"]["file"] for hop in exports] == [
        "facade2.rs", "facade.rs",
    ] and len({hop["def_id"] for hop in exports}) == 2, "facade-chain-not-proved"


def h3_fixtures(evidence, rows):
    calls = {name: sorted(
        (row for row in rows if row["owner"].split("::")[1:2] == [name] and row["kind"] == "call"),
        key=lambda row: row["span"]["column"],
    ) for name in ("wire", "runtime", "hidden", "changed")}
    wire, second = calls["wire"]
    runtime, = calls["runtime"]
    hidden, = calls["hidden"]
    changed, = calls["changed"]
    sites = [
        {"key": ["inbound.rs", name, "r4/lib []", ast, "call"],
         "start": [row["span"]["line"], row["span"]["column"]], "deferred": name == "runtime",
         "traces": []}
        for row, name, ast in [
            (wire, "wire", "body.s1.c0.n1"), (second, "wire", "body.s2.c0.n1"),
            (runtime, "runtime", "body.s1.c1.n1"), (hidden, "hidden", "body.s1.c0.n1"),
        ]
    ]
    registration = {"key": sites[0]["key"], "kind": "WiringItem", "facades": [],
                    "definition": "public_projection.rs", "symbol": "r4::model::Concept::load_from_store"}
    clean = {"rows": [wire, second, runtime, hidden], "sites": sites, "ledger": [registration]}
    dump(evidence / "h3-fixture.json", clean)
    h3_fixture_check(json.loads(json.dumps(clean)))
    for name, changes in (
        ("wrong-position", {"key": [*sites[0]["key"][:3], "body.s3.c0.n1", "call"]}),
        ("wrong-definition", {"definition": "model.rs"}),
        ("same-count-replacement", {"symbol": "r4::model::Concept::replacement"}),
        ("runtime-closure", {"key": sites[2]["key"]}),
    ):
        first_red(evidence, name, "verify-h3", clean, {**clean, "ledger": [{**registration, **changes}]},
                  "stale-compiler-registration")
    retargeted = {**wire, **{field: changed[field]
                            for field in ("declared", "selected", "registration_symbol")}}
    first_red(evidence, "changed-compiler-definition", "verify-h3", clean,
              {**clean, "rows": [retargeted, second, runtime, hidden]}, "stale-compiler-registration")
    lost_hop = {**hidden, "route": [hop for hop in hidden["route"] if hop["kind"] != "export"]}
    first_red(evidence, "hidden-facade", "verify-h3", clean,
              {**clean, "rows": [wire, second, runtime, lost_hop]}, "facade-chain-not-proved")
    h3_fixture_check(json.loads(json.dumps(clean)))
    (evidence / "h3-fixture-green.log").write_text("Exact registration, runtime, same-line and facade controls passed\n")


def location(row):
    span = row["span"] or {}
    return span.get("file"), span.get("line")


def first_red(evidence, name, checker, clean, fault, expected):
    clean_text = json.dumps(clean, indent=2, sort_keys=True).splitlines(keepends=True)
    fault_text = json.dumps(fault, indent=2, sort_keys=True).splitlines(keepends=True)
    (evidence / f"{name}.patch").write_text("".join(
        unified_diff(clean_text, fault_text, fromfile="clean.json", tofile="fault.json")
    ))
    raw = json.dumps(fault)
    cmd = [sys.executable, str(Path(__file__).resolve()), checker]
    result = subprocess.run(cmd, input=raw, text=True, capture_output=True)
    log = f"{shlex.join(cmd)} < fault.json\nEXIT={result.returncode}\n{result.stderr}"
    (evidence / f"{name}-red.log").write_text(log)
    assert result.returncode == 1 and expected in result.stderr, log
    print(f"FIRST RED {name} EXIT=1 {expected}", flush=True)


def fixtures(work, evidence, driver, rustc, sysroot):
    fixture = work / "fixture"
    fixture.mkdir()
    for template in (HERE / "fixture").glob("*.rs.in"):
        shutil.copyfile(template, fixture / template.stem)
    (fixture / "lib.rs").write_text(
        "#![allow(dead_code)]\nmod model;\nmod public_projection;\nmod inbound;\nmod facade;\nmod facade2;\n"
    )
    (fixture / "facade.rs").write_text("pub(crate) use crate::model::Concept as Store;\n")
    (fixture / "facade2.rs").write_text("pub(crate) use crate::facade::Store as Hidden;\n")
    (fixture / "included.rs").write_text(
        "pub fn included_case() { crate::model::Concept::load_from_store(); }\n"
    )
    run([*rustc, "--edition=2024", "--crate-type=proc-macro", "route_macro.rs",
         "-o", "libroute_macro.so"], cwd=fixture)
    base = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
            "--crate-name", "r4", "--crate-type=lib", "--emit=metadata",
            "--extern", "route_macro=libroute_macro.so", "lib.rs"]
    cases = {}
    roles = {"public_projection.rs": "outbound", "facade.rs": "application", "facade2.rs": "application"}

    def role(span):
        if span and (span["file"], span["line"]) == ("model.rs", 4):
            return "application"
        return roles.get((span or {}).get("file"), "inbound")

    for cfg, flags in [("on", ["--cfg", "gate_route"]), ("off", [])]:
        raw = work / f"fixture-{cfg}"
        raw.mkdir()
        run([*base, *flags], cwd=fixture, env={**os.environ, "H2_RAW": str(raw)})
        _, cases[cfg] = extract(raw, role)
    on, off = cases["on"], cases["off"]
    for file, line in list(FIXTURE)[:6]:
        first_red(evidence, f"missing-r4-{file}-{line}", "verify-fixture", on,
                  [r for r in on if location(r) != (file, line)], f"fixture {file}:{line}:")
    for line, wrong_verdict in [(61, "DENY"), (62, "ALLOW")]:
        first_red(evidence, f"d03-inbound-{line}", "verify-fixture", on,
                  [{**r, "verdict": wrong_verdict} if location(r) == ("inbound.rs", line) else r
                   for r in on], f"fixture inbound.rs:{line}:")
    fixture_check(on)
    fixture_check(off)
    toggled = {"active_macro", "generated_proc", "included_case", "inactive_cfg"}
    for rows, expected in [(on, toggled - {"inactive_cfg"}), (off, {"inactive_cfg"})]:
        actual = {r["owner"].split("::")[-1]: (r["verdict"], r["from_expansion"])
                  for r in rows if r["owner"].split("::")[-1] in toggled}
        assert actual == {name: ("DENY", name in {"active_macro", "generated_proc"})
                          for name in expected}, actual
    h3_fixtures(evidence, on)
    dump(evidence / "fixtures.json", cases)
    (evidence / "fixtures-green.log").write_text("R4 and D03 positions and both macro cfg modes passed\n")


def coverage_check(coverage):
    planned = {tuple(unit) for unit in coverage["planned"]}
    compiled = {tuple(unit[:2]) for unit in coverage["cargo"]}
    missing = planned - compiled
    assert not missing, f"missing Cargo unit: {sorted(missing)}"
    receipts = Counter(map(tuple, coverage["driver"]))
    required = Counter(map(tuple, coverage["cargo"]))
    missing = required - receipts
    assert not missing, f"missing driver unit: {sorted(missing.elements())}"
    assert receipts == required and all(n == 1 for n in required.values()), (
        f"unexpected or duplicate units: Cargo={required - Counter(required.keys())}, driver={receipts - required}"
    )


def collect_production(work, evidence, driver, cargo, matrix, roles):
    target = matrix["target"]
    flags = ["--target", target]
    if not matrix["default_features"]:
        flags.append("--no-default-features")
    if matrix["features"]:
        flags.extend(["--features", ",".join(matrix["features"])])
    metadata = json.loads(output([*cargo, "metadata", "--no-deps", "--locked", "--format-version", "1"]))
    packages = {p["id"]: p for p in metadata["packages"]
                if p["id"] in metadata["workspace_members"]
                and relative(p["manifest_path"]).split("/")[0] in {"bins", "crates"}
                and roles["direction_package"][relative(p["manifest_path"]).split("/")[1]] != "test"}
    assert packages, "release matrix produced no production packages"
    kinds = {"bin", "lib", "proc-macro", "custom-build"}
    targets = {(t["src_path"], t["name"].replace("-", "_")): t
               for p in packages.values() for t in p["targets"] if set(t["kind"]) & kinds}
    assert not any(t.get("required-features") for t in targets.values()), (
        "feature-gated production targets require an explicit release-matrix coverage rule"
    )
    planned = list(targets)
    assert planned, "release matrix produced no required units"
    selections = [arg for p in packages.values() for arg in ("-p", p["name"])]
    env = {**os.environ, "RUSTC_WORKSPACE_WRAPPER": str(driver), "CARGO_INCREMENTAL": "0",
           "CARGO_PROFILE_DEV_DEBUG_ASSERTIONS": "false", "CARGO_PROFILE_DEV_OVERFLOW_CHECKS": "false",
           "CARGO_TARGET_DIR": str(work / "target")}

    def role(span):
        if span:
            file = span["file"]
            parts = file.split("/")
            if len(parts) > 2 and parts[0] in {"bins", "crates"}:
                return roles["direction_file"].get(file, roles["direction_package"].get(parts[1]))
        return None

    times = {}
    positions = {}
    for phase in ("cold", "warm"):
        start = time.monotonic()
        raw = work / phase
        raw.mkdir()
        log = evidence / f"{phase}-cargo.jsonl"
        if phase == "warm":
            run([*cargo, "clean", "--locked", *selections], env=env)
            run([*cargo, "clean", "--locked", "--target", target, *selections], env=env)
        try:
            with log.open("w") as stdout:
                run([*cargo, "check", "--locked", "--message-format=json-render-diagnostics",
                     "--lib", "--bins", *flags, *selections], stdout=stdout, env={**env, "H2_RAW": str(raw)})
        finally:
            times[phase] = round(time.monotonic() - start, 3)
            dump(evidence / "timing.json", {**times, "warm_budget_seconds": 900})
            print(f"H2 {phase} seconds={times[phase]}", flush=True)
        units, rows = extract(raw, role)
        artifacts = []
        for line in log.read_text().splitlines():
            if not line.startswith("{"):
                continue
            item = json.loads(line)
            if item["reason"] == "compiler-artifact" and item["package_id"] in packages:
                t = item["target"]
                key = (t["src_path"], t["name"].replace("-", "_"))
                if key in targets:
                    assert not item["fresh"], f"stale project unit {key}"
                    host = set(t["kind"]) & {"proc-macro", "custom-build"}
                    outputs = {str(Path(f).parent) for f in item["filenames"]}
                    assert len(outputs) == 1, item
                    artifacts.append([*key, ",".join(sorted(item["features"])),
                                      "host" if host else target, outputs.pop()])
        coverage = {"planned": sorted(planned), "cargo": sorted(artifacts), "driver": sorted(units)}
        dump(evidence / f"{phase}-coverage.json", coverage)
        positions[phase] = rows
        if phase == "cold":
            fault = {**coverage, "driver": coverage["driver"][1:]}
            first_red(evidence, "missing-unit", "verify-coverage", coverage, fault, "missing driver unit:")
        coverage_check(coverage)
        print(f"COVERAGE GREEN {phase} units={len(units)} positions={len(rows)}", flush=True)
    print(f"H2 warm budget {'PASS' if times['warm'] <= 900 else 'OVER'}", flush=True)
    return positions, targets, times


def real_controls(rows):
    controls = {}
    for spelling, file, expected in [
        ("BootstrapError::new", "bins/gateway/src/bootstrap.rs", ("inbound", "inbound", "ALLOW")),
        ("humaux_adapters::continuity_repo::PostgresFacetPublication::new",
         "crates/adapters/src/continuity_repo.rs", ("inbound", "outbound", "DENY")),
        ("humaux_application::recall_read::ContextAssemblyReadPort::assemble_context",
         "crates/adapters/src/context_repo.rs", ("inbound", "outbound", "ALLOW")),
    ]:
        matches = [r for r in rows if location(r)[0] == "bins/gateway/src/bootstrap.rs"
                   and r["spelling"] == spelling and r["selected"] and r["selected"]["span"]
                   and r["selected"]["span"]["file"] == file]
        assert matches, f"missing production impl: {spelling}"
        assert all((r["source_role"], r["target_role"], r["verdict"]) == expected for r in matches), matches
        controls[spelling] = matches
    return controls


def compiler_sites(observer, rows, targets):
    by_span = defaultdict(list)
    for row in rows:
        if not row["span"] or row["from_expansion"]:
            continue
        source, crate, features, *_ = row["unit"]
        target = targets[(source, crate)]
        profile = f'{target["name"]}/{target["kind"][0]} [{features}]'
        by_span[(profile, *location(row), row["span"]["column"], row["kind"])].append(row)
    sites = {}
    ambiguous = set()
    ledger = defaultdict(list)
    for line in observer.splitlines():
        label, _, payload = line.partition("\t")
        if label == "compiler-site":
            site = json.loads(payload)
            key = tuple(site["key"])
            if key in sites:
                ambiguous.add(key)
            sites[key] = site
        elif label == "compiler-registration":
            registration = json.loads(payload)
            ledger[tuple(registration["key"])].append(registration)
    for key in ambiguous:
        del sites[key]
    for key, site in sites.items():
        file, _, profile, _, kind = key
        candidates = by_span[(profile, file, *site["start"], kind)]
        if len(candidates) == 1:
            row = candidates[0]
            row["verdict"], row["reason"], registration = certify(row, site, ledger.get(key))
            row["observer_key"] = site["key"]
            row["registration"] = registration
            site["compiler"] = row
            site["registration"] = registration
    return sites, ledger


def decisions(sites):
    for site in sites.values():
        row = site.get("compiler")
        if not row or row["kind"] != "call" or not row["selected"]:
            continue
        record = {field: site[field] for field in ("key", "start")}
        record.update(def_id=row["selected"]["def_id"], verdict=row["verdict"], reason=row["reason"])
        if entry := site["registration"]:
            record.update({field: entry[field] for field in ("symbol", "definition", "facades")})
        yield record


def compare(observer, sites):
    profiles = set()
    positions = defaultdict(list)
    for key, site in sites.items():
        profile = key[2]
        profiles.add(profile)
        if row := site.get("compiler"):
            positions[key].append(row)

    syn = defaultdict(set)
    summary = {}
    for line in observer.splitlines():
        label, *fields = line.split("\t")
        if label == "direction-observe":
            summary = {k: int(v) for k, v in (f.split("=") for f in fields)}
        if label not in {"H", "unmatched"}:
            continue
        loc, reason, *details = fields
        file, lineno = loc.rsplit(":", 1)
        if len(details) == 1:
            values = dict(re.findall(r'(item|profile|position|kind|symbol|definition): "([^"]*)"', details[0]))
            item, profile, symbol, ast, kind, target = (
                values[k] for k in ("item", "profile", "symbol", "position", "kind", "definition")
            )
        else:
            item, profile, symbol, ast, kind = details
            target = ""
        syn[(label, file, item, profile, ast, kind)].add((int(lineno), symbol, target, reason))

    counts = {"H": Counter(), "unmatched": Counter()}
    results = []
    for (label, file, item, profile, ast, kind), diagnostics in sorted(syn.items()):
        found = {}
        holds = set()
        for lineno, symbol, target, reason in diagnostics:
            if reason == "unproved-transaction-binding":
                holds.add("transaction-binding")
            elif profile not in profiles:
                holds.add("profile-not-compiled")
            elif kind not in {"call", "value"}:
                holds.add(f"uncertified-syn-{kind}")
            else:
                candidates = positions[(file, item, profile, ast, kind)]
                if len(candidates) == 1:
                    row = candidates[0]
                    key = json.dumps([row["unit"], row["span"], row["declared"]["def_id"]], sort_keys=True)
                    found[key] = row
                else:
                    holds.add("ambiguous-location" if candidates else "no-callable-span-match")
        row = next(iter(found.values())) if len(found) == 1 and not holds else None
        result, reason = (row["verdict"], row["reason"]) if row else (
            "H", ",".join(sorted(holds)) if holds else "ambiguous-location"
        )
        counts[label][result] += 1
        if result == "H":
            counts[label][f"H:{reason}"] += 1
        results.append({"cohort": label, "file": file, "item": item, "profile": profile,
                        "position": ast, "kind": kind, "syn": sorted(diagnostics),
                        "verdict": result, "reason": reason, "compiler": row})
    for label, count in counts.items():
        assert sum(count[v] for v in ("ALLOW", "DENY", "H")) == summary[label], (count, summary)
        count["decided"] = count["ALLOW"] + count["DENY"]
        for v in ("ALLOW", "DENY", "H"):
            count[v] += 0
    return {"observer": summary, "cohorts": counts, "positions": results}


def main(evidence):
    work = evidence.parent / "h2-work"
    work.mkdir()
    evidence.mkdir()
    rustc = ["rustc", NIGHTLY]
    cargo = ["cargo", NIGHTLY]
    matrix_source = (ROOT / "deploy/release/matrix.toml").read_text()
    matrix = tomllib.loads(matrix_source)
    version = output([*rustc, "-vV"])
    assert f'host: {matrix["host"]}\n' in version and matrix["host"] == matrix["target"], version
    assert "commit-hash: 137d1d49458b73b7b85d2c1599d8730886d65e47" in version, version
    head = output(["git", "rev-parse", "HEAD"]).strip()
    run(["git", "diff", "--quiet", "HEAD", "--"])
    dump(evidence / "pin.json", {"head": head, "compiler": version, "matrix": matrix})
    sysroot = Path(output([*rustc, "--print", "sysroot"]).strip())
    lib = sysroot / "lib"
    driver = work / "h2-driver"
    source = work / "driver.rs"
    shutil.copyfile(HERE / "driver.rs.in", source)
    run([*rustc, "--edition=2024", "-L", f"native={lib}", "-C", f"link-arg=-Wl,-rpath,{lib}",
         source, "-o", driver])
    fixtures(work, evidence, driver, rustc, sysroot)
    roles = tomllib.loads((ROOT / "docs/architecture/modules.toml").read_text())
    phases, targets, times = collect_production(work, evidence, driver, cargo, matrix, roles)
    dump(evidence / "production-controls.json", real_controls(phases["warm"]))
    env = {**os.environ, "CARGO_TARGET_DIR": str(work / "stable-target"), "CARGO_TERM_COLOR": "never"}
    run(["cargo", STABLE, "fetch", "--locked", "--target", matrix["target"]], env=env)
    observer = ["cargo", STABLE, "run", "--locked", "--quiet", "-p", "xtask", "--",
                "architecture-check", "--direction-observe-h2"]
    scan = run(observer, stdout=subprocess.PIPE, env=env).stdout
    inputs = {"compiler-site", "compiler-registration"}
    syn = "\n".join(line for line in scan.splitlines() if line.partition("\t")[0] not in inputs) + "\n"
    (evidence / "syn.tsv").write_text(syn)
    outcomes = {}
    for phase, rows in phases.items():
        sites, ledger = compiler_sites(scan, rows, targets)
        outcomes[phase] = {key: sites.get(key, {}).get("registration") is not None for key in ledger}
        with (evidence / f"{phase}-positions.jsonl").open("w") as stream:
            for row in rows:
                stream.write(json.dumps(row, sort_keys=True) + "\n")
    assert outcomes["cold"] == outcomes["warm"], "compiler registration differs between cold and warm"
    proof = evidence / "compiler-proof.json"
    dump(proof, {"head": head, "matrix_source": matrix_source, "decisions": list(decisions(sites))})
    with (evidence / "syn-with-proof.tsv").open("w") as stdout:
        run([*observer, proof], stdout=stdout, env=env)
    report = compare(syn, sites)
    report["registrations"] = dict(Counter("exact-match" if match else "stale"
                                           for match in outcomes["warm"].values()))
    position_rows = report.pop("positions")
    with (evidence / "comparison.jsonl").open("w") as stream:
        for row in position_rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    report["timing_seconds"] = times
    report["warm_budget"] = "PASS" if times["warm"] <= 900 else "OVER"
    report["scope"] = "Callable identities, compiler re-export receipts and exact U3 calls. D7a remains separate."
    dump(evidence / "report.json", report)
    print(json.dumps(report, indent=2), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a") as stream:
            stream.write("## H2 shadow evidence\n\n```json\n" + json.dumps(report, indent=2) + "\n```\n")


if __name__ == "__main__":
    if sys.argv[1] == "verify-fixture":
        fixture_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-coverage":
        coverage_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3":
        h3_fixture_check(json.load(sys.stdin))
    else:
        assert sys.argv[1] == "run"
        main(Path(sys.argv[2]).resolve())
