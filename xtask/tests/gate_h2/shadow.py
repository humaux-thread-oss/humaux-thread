"""ADR-0139 H2: collect callable identities for one release configuration."""

from collections import Counter, defaultdict
from difflib import unified_diff
from hashlib import sha256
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
# ADR-0139 snapshot from D13 artifact 15187885564 and #925 artifact 15186610398.
BASELINE = {
    "rows": 90765,
    "before": "3822e152c172f321012a21496a5727a074e462f0bd8420983e5d1b611a8ad1e2",
    "after": "5576e4112cf4822bc57104c207a1aa09c4beb346d177ac46c555dc7b246f189f",
    "registrations": [
        ["bins/admin/src/mechanism.rs","mechanism::connect_pool","humaux-admin/bin []","body.s3.c0.n1","call"],
        ["bins/consolidation-worker/src/bootstrap.rs","bootstrap::connect_pool","humaux-consolidation-worker/bin []","body.s3.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::policy_facts","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::record","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::reserve","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::settle","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::drill_tenant_catalog","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/rebuild_cli.rs","rebuild_cli::wiring","humaux-maintenance/bin []","body.s3.c0.n2","call"],
        ["bins/maintenance/src/serve.rs","serve::connect_pool","humaux-maintenance/bin []","body.s3.c0.n1","call"],
        ["bins/private-worker/src/main.rs","connect_pool","humaux-private-worker/bin []","body.s3.c0.n1","call"],
        ["bins/public-worker/src/main.rs","connect_pool","humaux-public-worker/bin []","body.s3.c0.n1","call"],
        ["bins/retrieval-worker/src/main.rs","connect_pool","humaux-retrieval-worker/bin []","body.s2.c0.n1","call"],
    ],
}
CALLABLE_IDENTITY = (
    "span", "span_end", "expansion_span", "from_expansion", "owner", "kind", "spelling",
    "unit", "declared", "selected", "source_role", "target_role", "qualified_trait", "unresolved",
)
NATIVE_WIDTH = 94
IMMEDIATE = {"option-and-then", "runtime-block-on"}

# Exact production positions from DENY-REG-A's h3-admission-audit.tsv and H2 artifact 15184848790.
H3C_SITES = {
    "007": ("bins/gateway/src/bootstrap.rs", "bootstrap::GatewayBootstrap::build", "humaux_gateway/lib []", "body.s3.c0.n1", 608, 20),
    "027": ("bins/gateway/src/bootstrap.rs", "bootstrap::passwordless_login_port", "humaux_gateway/lib []", "body.s1.c0.n1", 2618, 15),
    "028": ("bins/gateway/src/bootstrap.rs", "bootstrap::passwordless_login_port", "humaux_gateway/lib []", "body.s1.c0.n2", 2619, 17),
    "050": ("bins/maintenance/src/member.rs", "member::run_inner", "humaux_maintenance/lib []", "body.s12.s1.c1.n1", 113, 20),
    "055": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s8.s2.c0.n1", 198, 24),
    "056": ("bins/maintenance/src/roles.rs", "roles::rotate", "humaux-maintenance/bin []", "body.s8.c0.n1", 113, 16),
    "068": ("bins/private-worker/src/route_providers.rs", "route_providers::RouteProviders::provider_for", "humaux_private_worker/lib []", "body.s9.c0.n3", 435, 17),
    "077": ("bins/gateway/src/bootstrap.rs", "bootstrap::GatewayBootstrap::build", "humaux_gateway/lib []", "body.s2.c0.n1", 601, 9),
    "078": ("bins/gateway/src/bootstrap.rs", "bootstrap::NoteStoreFactory::create", "humaux_gateway/lib []", "body.s1.c0.n2", 2708, 13),
    "079": ("bins/gateway/src/bootstrap.rs", "bootstrap::RememberStoreFactory::create", "humaux_gateway/lib []", "body.s1.c0.n2", 2697, 72),
    "080": ("bins/gateway/src/bootstrap.rs", "bootstrap::lifecycle_store", "humaux_gateway/lib []", "body.s1.c0.n2", 2949, 9),
    "085": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::audit_redrive", "humaux-maintenance/bin []", "body.s2.c0.n1", 153, 9),
    "086": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::audit_retention", "humaux-maintenance/bin []", "body.s1.c0.n1", 167, 9),
    "087": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::install_tenant", "humaux-maintenance/bin []", "body.s1.c0.n1", 126, 9),
    "088": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::require_retention_admin", "humaux-maintenance/bin []", "body.s1.c0.n1", 135, 9),
    "099": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s2.c1.n1", 184, 25),
    "100": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s8.s1.c0.n1", 194, 25),
    "102": ("bins/maintenance/src/roles.rs", "roles::maintenance_dsn", "humaux-maintenance/bin []", "body.s4.s1.c0.n1", 160, 13),
    "serve-assembly": ("bins/maintenance/src/bootstrap.rs", "bootstrap::maintenance_serve", "humaux-maintenance/bin []", "body.s1.c0.n1", 65, 5),
    "retention-assembly": ("bins/maintenance/src/bootstrap.rs", "bootstrap::partition_retention", "humaux-maintenance/bin []", "body.s1.c0.n1", 87, 5),
}
H3C_TARGETS = dict(zip(H3C_SITES, (
    "postgres::RuntimeDbPool::connect_with",
    "email::RecipientAllowlist::allow_all", "email::RecipientAllowlist::parse",
    "postgres::MaintenanceDbPool::connect", "postgres::MaintenanceDbPool::connect",
    "postgres::MigratorDbPool::connect",
    "byok::ssrf::CustomEndpointPolicy#core::default::Default#default",
    "retrieve::install_token_keys",
    *["postgres::commercial_write_quota"] * 3,
    "provisioning::audit_maintenance_redrive", "provisioning::audit_retention_effect",
    "provisioning::install_maintenance_tenant", "provisioning::require_retention_admin",
    "role_hygiene::dsn_user", "role_hygiene::probe_options", "role_hygiene::role_dsn",
    "maintenance_repo::MaintenanceServe::new", "maintenance_repo::PartitionRetention::new",
), strict=True))
POOL_FACTS = {"instantiated_pool", "propagates_error", "resource_sink", "single_connection_site"}
ALLOWLIST_FACTS = {"allowlist_value", "allowlist_branch", "login_sink"}
QUOTA_FACTS = {"quota_reference", "quota_constructor"}
GUARD_FACTS = {"guard_impl", "mutable_argument"}
ASSEMBLY_FACTS = {"concrete_guard", "application_port"}
H3C_REQUIRED = {
    "007": POOL_FACTS,
    "027": ALLOWLIST_FACTS, "028": ALLOWLIST_FACTS,
    "050": POOL_FACTS | {"block_on_first"}, "055": POOL_FACTS | {"result_arm"},
    "056": POOL_FACTS | {"parameter_validation"},
    "068": {"static_default", "policy_slot"},
    "077": {"unit_result", "propagates_error", "before_pool", "before_listener", "unique_compiled_install"},
    "078": QUOTA_FACTS, "079": QUOTA_FACTS, "080": QUOTA_FACTS,
    "085": GUARD_FACTS, "086": GUARD_FACTS, "087": GUARD_FACTS, "088": {"guard_impl"},
    "099": {"optional_user", "async_and_then", "deploy_use"},
    "100": {"probe_options", "propagates_error", "probe_sink"},
    "102": {"optional_dsn", "derived_success", "single_deploy_caller"},
    "serve-assembly": ASSEMBLY_FACTS, "retention-assembly": ASSEMBLY_FACTS,
}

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


def extract(raw, roles, include_origin=False):
    units = []
    rows = []
    body_records = defaultdict(list)
    for receipt in sorted(raw.glob("*.tsv")):
        *records, header = receipt.read_text().splitlines()
        tag, source, crate, features, target, out_dir = header.split("\t")
        assert tag == "unit", receipt
        unit = [source, crate, features, target, out_dir]
        units.append(unit)
        for record in records:
            if record.startswith("body\t"):
                _, fingerprint, *body = record.split("\t")
                assert len(body) == 5 and body[2] == crate, record
                body_records[fingerprint].append("\t".join([*unit, record]))
                continue
            (start, end, expansion, owner, kind, spelling, expanded,
             qualified_trait, unresolved, *defs) = record.split("\t")
            native = defs[10:10 + NATIVE_WIDTH]
            assert len(native) == NATIVE_WIDTH, record
            route = defs[10 + NATIVE_WIDTH:]
            assert (len(route) == 1 and not route[0]) or len(route) % 6 == 0, record
            row = {
                "span": position(start), "span_end": position(end),
                "expansion_span": position(expansion), "from_expansion": expanded == "true",
                "owner": owner, "kind": kind, "spelling": spelling, "unit": unit,
                "qualified_trait": qualified_trait == "true",
                "declared": definition(defs[:4]), "selected": definition(defs[4:8]),
                "registration_symbol": defs[8] or None,
                "selected_name": position(defs[9]),
                "route": [{"kind": route[i], "binding": route[i + 1], **definition(route[i + 2:i + 6])}
                          for i in range(0, len(route) - 1, 6)],
                "unresolved": unresolved or None, "native": native,
            }
            row["source_role"] = roles(row["span"])
            row["declared_role"] = roles(row["declared"]["span"])
            selected = row["selected"]
            row["target_role"] = roles(selected["span"]) if selected else None
            owner_trait, sink, port = (definition(native[i:i + 4]) for i in (20, 30, 34))
            row["owner_trait_role"] = roles(owner_trait["span"]) if owner_trait else None
            row["port_role"] = roles(port["span"]) if port else None
            row["sink_role"] = roles(sink["span"]) if sink else None
            outer_port = definition(native[46:50])
            row["outer_port_role"] = roles(outer_port["span"]) if outer_port else None
            for hop in row["route"]:
                hop["role"] = roles(hop["span"])
            row["verdict"], row["reason"] = verdict(row)
            if include_origin:
                row["_origin"] = "\t".join([*unit, record])
            rows.append(row)
    for row in rows:
        for field, fingerprint in zip(("body_origin", "sink_body_origin"), row["native"][44:46]):
            found = body_records.get(fingerprint, [])
            if len(found) == 1:
                row[field] = found[0]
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
    exports = [hop for hop in row["route"] if hop["kind"] == "export"]
    if any(not hop["span"] or not hop["def_id"] for hop in exports):
        return symbol, selected["span"]["file"], None
    exports = [hop for hop in exports if hop["span"]["file"] != site["key"][0]]
    facades = list(dict.fromkeys(f'{hop["binding"]}@{hop["span"]["file"]}' for hop in exports))
    return symbol, selected["span"]["file"], facades


def span_key(span):
    return (span.get("file"), span.get("line"), span.get("column")) if span else None


def native_use(row, site, kind):
    native = row["native"]
    owner, impl, trait_item, trait, self_type, owner_trait, deferred = (
        definition(native[i:i + 4]) for i in range(0, 28, 4)
    )
    sink, port = (definition(native[i:i + 4]) for i in (30, 34))
    wiring, outbound = site["usage"]
    if kind == "OutboundItem":
        if not (outbound and row["source_role"] == "outbound" and row.get("owner_trait_role") == "application" and owner_trait and impl and trait_item == row["declared"]
                and trait and self_type and sink and row.get("body_origin") and native[43] == "true"):
            return False
        return row["declared_role"] == "outbound" and sink["def_id"] == owner["def_id"]
    deferred_wiring = (site.get("deferred_wiring") and deferred and deferred["path"] in IMMEDIATE)
    startup = native[50] != "-" and native[52] == row["unit"][1] and native[54] != "-"
    if not (startup and (wiring or deferred_wiring) and not impl and row.get("body_origin")
            and sink and port and port["span"]):
        return False
    if row["port_role"] == "application" and sink["def_id"] == owner["def_id"]:
        return True
    forwarded = row.get("sink_body_origin", "").rsplit("\t", 1)[-1].split(",")
    return bool(native[42] in forwarded and row["outer_port_role"] == "application"
                and (row["port_role"] == row["sink_role"] == "application"
                     or row["sink_role"] == "outbound"
                     and (row["port_role"] == "application"
                          or row["port_role"] == "outbound" and port["crate"] == sink["crate"])))


def legacy_use(symbol, row, site, kind, assemblies):
    key = site["key"]
    if key not in BASELINE["registrations"]:
        return False
    item = key[1]
    wiring, outbound = site["usage"]
    if item.startswith("bootstrap::GuardPersistence::"):
        expected = ("humaux_adapters::independent_audit::PostgresIndependentAudit::new"
                    if item.endswith("::record")
                    else "humaux_adapters::audited_read_quota::PostgresReadQuota::new")
        return kind == "OutboundItem" and outbound and symbol == expected
    if kind == "OutboundItem" or not wiring or span_key(row["selected_name"]) not in assemblies:
        return False
    if item == "bootstrap::drill_tenant_catalog":
        return symbol == "humaux_adapters::maintenance_repo::drill_tenant_catalog"
    if item == "rebuild_cli::wiring":
        return symbol == "humaux_adapters::rebuild::maintenance_port"
    return symbol == "humaux_adapters::postgres::load_pool_settings"


def certify(row, site, registrations, assemblies):
    if not registrations:
        return row["verdict"], row["reason"], None
    symbol, definition, facades = compiler_identity(row, site)
    if len(registrations) == 1:
        profile = site["key"][2]
        entry = registrations[0]
        legal_use = legacy_use(symbol, row, site, entry["kind"], assemblies) or native_use(row, site, entry["kind"])
        registered_facades = [qualified(hop.rsplit("@", 1)[0], profile) + "@" + hop.rsplit("@", 1)[1]
                              for hop in entry["facades"]]
        if (entry["key"] == site["key"] and legal_use and row["kind"] == "call" and not row["from_expansion"]
            and row["target_role"] == "outbound"
            and (row["selected"]["def_id"] == row["declared"]["def_id"]
                 or entry["kind"] == "OutboundItem" and symbol and "#" in symbol)
            and row["reason"] != "facade-layer-direction"
            and (symbol, definition, facades) ==
                (qualified(entry["symbol"], profile), entry["definition"], registered_facades)):
            return "ALLOW", "exact-registration", entry
    return "H", "stale-compiler-registration", None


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
        for label, records in (("compiler-site", sites), ("compiler-registration", ledger),
                               ("compiler-assembly", payload["assemblies"]))
        for row in records
    )
    proved, entries = compiler_sites(observer, rows, targets)
    assert sum(bool(site.get("registration")) for site in proved.values()) == len(entries) == 1, (
        "stale-compiler-registration"
    )
    wire, second, runtime, hidden, execute, hidden_hop = (site["compiler"] for site in proved.values())
    assert wire["verdict"] == "ALLOW" and wire["reason"] == "exact-registration"
    assert second["verdict"] == "DENY" and wire["span"]["line"] == second["span"]["line"]
    assert second["span"]["column"] > wire["span"]["column"], "same-line position collapsed"
    assert runtime["verdict"] == "DENY" and "{closure#" in runtime["owner"]
    assert execute["verdict"] == "DENY"
    assert hidden_hop["reason"] == "facade-layer-direction", "outbound-facade-hop"
    exports = [hop for hop in hidden["route"] if hop["kind"] == "export"]
    assert hidden["verdict"] == "DENY" and [hop["span"]["file"] for hop in exports] == [
        "facade2.rs", "facade.rs",
    ] and len({hop["def_id"] for hop in exports}) == 2, "facade-chain-not-proved"


def h3_fixtures(evidence, rows):
    calls = {name: sorted(
        (row for row in rows if row["owner"].split("::")[1:2] == [name] and row["kind"] == "call"
         and (name not in {"wire", "wire_second"} or row["spelling"] == "Concept::make_pool")),
        key=lambda row: row["span"]["column"],
    ) for name in ("wire", "wire_second", "runtime", "hidden", "changed", "execute", "hidden_hop")}
    wire, = calls["wire"]
    second, = calls["wire_second"]
    runtime, = calls["runtime"]
    hidden, = calls["hidden"]
    changed, = calls["changed"]
    execute, = calls["execute"]
    hidden_hop, = calls["hidden_hop"]
    sites = [
        {"key": ["inbound.rs", name, "r4/lib []", ast, "call"],
         "start": [row["span"]["line"], row["span"]["column"]], "usage": [name != "runtime", False]}
        for row, name, ast in [
            (wire, "wire", "body.s1.c0.n1"), (second, "wire_second", "body.s1.c0.n1"),
            (runtime, "runtime", "body.s1.c1.n1"), (hidden, "hidden", "body.s1.c0.n1"),
            (execute, "execute", "body.s1.c0.n1"), (hidden_hop, "hidden_hop", "body.s1.c0.n1"),
        ]
    ]
    registration = {"key": sites[0]["key"], "kind": "WiringItem", "facades": [],
                    "definition": "public_projection.rs", "symbol": "r4::model::Concept::make_pool"}
    clean = {"rows": [wire, second, runtime, hidden, execute, hidden_hop], "sites": sites,
             "ledger": [registration], "assemblies": [span_key(row["selected_name"]) for row in (wire, changed)]}
    dump(evidence / "h3-fixture.json", clean)
    h3_fixture_check(json.loads(json.dumps(clean)))
    for name, changes in (
        ("wrong-position", {"key": [*sites[0]["key"][:3], "body.s3.c0.n1", "call"]}),
        ("wrong-definition", {"definition": "model.rs"}),
        ("same-count-replacement", {"symbol": "r4::model::Concept::replacement"}),
        ("runtime-closure", {"key": sites[2]["key"]}),
        ("outbound-without-port-trait", {"kind": "OutboundItem"}),
        ("execution-is-not-wiring", {"key": sites[4]["key"], "symbol": execute["registration_symbol"]}),
    ):
        first_red(evidence, name, "verify-h3", clean, {**clean, "ledger": [{**registration, **changes}]},
                  "stale-compiler-registration")
    retargeted = {**wire, **{field: changed[field]
                            for field in ("declared", "selected", "registration_symbol", "selected_name")}}
    first_red(evidence, "changed-compiler-definition", "verify-h3", clean,
              {**clean, "rows": [retargeted, *clean["rows"][1:]]}, "stale-compiler-registration")
    lost_hop = {**hidden, "route": [hop for hop in hidden["route"] if hop["kind"] != "export"]}
    first_red(evidence, "hidden-facade", "verify-h3", clean,
              {**clean, "rows": [wire, second, runtime, lost_hop, execute, hidden_hop]}, "facade-chain-not-proved")
    lost_outbound = {**hidden_hop, "route": [hop for hop in hidden_hop["route"] if hop["kind"] != "export"]}
    lost_outbound["verdict"], lost_outbound["reason"] = verdict(lost_outbound)
    first_red(evidence, "outbound-facade-hop", "verify-h3", clean,
              {**clean, "rows": [*clean["rows"][:-1], lost_outbound]}, "outbound-facade-hop")
    h3_fixture_check(json.loads(json.dumps(clean)))
    (evidence / "h3-fixture-green.log").write_text("Exact registration, runtime, same-line and facade controls passed\n")


def h3b_fixture_check(payload):
    row, site, entry = (payload[field] for field in ("row", "site", "registration"))
    decision, reason, registered = certify(row, site, [entry], set())
    assert (decision, reason, registered) == ("ALLOW", "exact-registration", entry), reason


def h3b_fixtures(evidence, rows):
    def pick(owner, spelling):
        row, = (row for row in rows if row["owner"].split("::{closure#")[0].endswith(owner)
                and row["spelling"] == spelling)
        return row

    def payload(row, owner, kind="WiringItem", deferred=False):
        site = {"key": [row["span"]["file"], owner, "r4/lib []", "body.s1.c0.n1", "call"],
                "usage": [kind == "WiringItem" and not deferred, kind == "OutboundItem"],
                "deferred_wiring": deferred}
        return {"row": row, "site": site, "registration": {
            "key": site["key"], "kind": kind, "symbol": row["registration_symbol"],
            "facades": compiler_identity(row, site)[2],
            "definition": row["selected"]["span"]["file"],
        }}

    def reject(name, clean, replacement):
        first_red(evidence, f"h3b-{name}", "verify-h3b", clean, replacement,
                  "stale-compiler-registration")

    quota = "crate::public_projection::quota"
    concrete = "crate::public_projection::FixtureDbPool::build"
    generic = "crate::public_projection::generic_quota::<crate::public_projection::FixtureDbPool>"
    wire = payload(pick("::wire_reference", quota), "inbound::wire_reference")
    immediate = payload(pick("::immediate", quota), "inbound::immediate", deferred=True)
    internal = payload(pick(">::create", "<SelfasInternal>::policy"), "public_projection::Policy::create",
                       kind="OutboundItem")
    default = payload(pick(">::create", "Default::default"), "public_projection::Policy::create",
                      kind="OutboundItem")
    for owner in ("stored", "spawned", "returned", "repeated", "replaced"):
        reject(owner, immediate, {**immediate, "row": pick(f"::{owner}", quota)})
    for name, owner, spelling in (
            ("reference-same-name", "wire_same_name", "crate::public_projection::fake_quota"),
            ("reference-effects", "wire_effect", "crate::public_projection::effectful_quota"),
            ("reference-unused", "wire_ignore", quota),
            ("reference-escape", "wire_escape", quota),
    ):
        other = pick(f"::{owner}", spelling)
        reject(name, wire, {**wire, "row": other, "registration": {
            **wire["registration"], "symbol": other["registration_symbol"]}})
    for name, owner, positive, deferred in (
        ("same-file-handler", "handler", wire, False),
        ("same-file-handler-immediate", "handler_immediate", immediate, True),
        ("startup-also-used-at-runtime", "wire_reused", wire, False),
        ("startup-preceded-by-request", "wire_after_request", immediate, True),
    ):
        reject(name, positive, payload(pick(f"::{owner}", quota), f"inbound::{owner}", deferred=deferred))
    for name, clean, fields in (
            ("trait-other-self", internal, {"registration_symbol": "r4::Other#r4::public_projection::Internal#policy"}),
            ("trait-inbound", internal, {"owner_trait_role": "inbound"}),
            ("associated-declared", internal, {"declared": {**internal["row"]["declared"], "def_id": "forged"}}),
            ("associated-selected", internal, {"selected": {**internal["row"]["selected"], "span": None}}),
    ):
        reject(name, clean, {**clean, "row": {**clean["row"], **fields}})
    for name, clean, owner, spelling in (
        ("default-inbound", default, "::default_inbound", "Default::default"),
        ("default-other-self", default, ">::create", "Other::default"),
        ("default-open-dispatch", default, "::default_open", "T::default"),
        ("trait-same-name", internal, ">::create", "<Selfasimpostor::Internal>::policy"),
    ):
        reject(name, clean, {**clean, "row": pick(owner, spelling)})
    fake = pick("::wire_fake_wrapper", "crate::public_projection::fake_wrapper")
    reject("reference-fake-wrapper", wire, {**wire, "row": fake, "registration": {
        **wire["registration"], "symbol": fake["registration_symbol"]}})
    txn = payload(pick(">::same_txn", "<SelfasInternal>::in_txn"),
                  "public_projection::Policy::same_txn", kind="OutboundItem")
    for negative in ("wrong_txn", "reassigned_txn", "another_connection"):
        reject(negative, txn, {**txn, "row": pick(f">::{negative}", "<SelfasInternal>::in_txn")})
    nested = payload(pick("::wire_nested", quota), "inbound::wire_nested")
    reject("reference-effectful-injector", nested, {**nested, "row": pick("::wire_nested_effect", quota)})
    local_quota = payload(pick("::wire_local_quota", "crate::public_projection::local_quota"),
                          "inbound::wire_local_quota")
    reject("default-discarded", internal, default)
    for name, owner in (("nested-substituted", "wire_nested_substitute"), ("local-use-unproved", "wire_indirect")):
        reject(name, nested, payload(pick(f"::{owner}", quota), f"inbound::{owner}"))
    reject("async-startup-unproved", wire,
           payload(pick("::wire_async", "crate::public_projection::async_quota"), "inbound::wire_async"))
    positives = [wire, immediate, internal, txn, nested, local_quota]
    for owner, spelling in (("wire_generic", generic), ("wire_boxed", concrete),
                            ("wire_opaque", concrete)):
        positives.append(payload(pick(f"::{owner}", spelling), f"inbound::{owner}"))
    for positive in positives:
        h3b_fixture_check(positive)
    dump(evidence / "h3b-fixtures.json", positives)
    (evidence / "h3b-fixture-green.log").write_text("Native deferred, associated and reference witnesses passed\n")


def h3c_async_check(row):
    assert async_and_then(row), "missing generated async function and direct Option::and_then witness"


def async_and_then(row):
    native = row["native"]
    return native[25:27] == ["option-and-then", "core"] and native[55] not in {"-", native[0]}


def static_default(row, policy):
    n = row["native"]
    return bool(n[59] == policy and n[4] != "-" and n[8] == row["declared"]["def_id"]
                and n[14] == "core" and n[16] == n[38]
                and row["declared"] != row["selected"] and row.get("body_origin"))


def h3c_async_fixtures(evidence, rows):
    cases = {}
    for row in rows:
        owner = row["owner"].split("::{closure#")[0]
        if owner.startswith("inbound::h3c_option") and row["spelling"] == "crate::public_projection::h3c_dsn":
            assert owner not in cases, owner
            cases[owner] = row
    clean = cases.pop("inbound::h3c_option")
    assert len(cases) == 6, cases.keys()
    for name, fault in cases.items():
        first_red(evidence, name.split("::")[-1], "verify-h3c-async", clean, fault,
                  "missing generated async function and direct Option::and_then witness")
    h3c_async_check(clean)
    dump(evidence / "h3c-option-green.json", clean)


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


def write_fixture(fixture):
    fixture.mkdir(parents=True)
    for template in (HERE / "fixture").glob("*.rs.in"):
        shutil.copyfile(template, fixture / template.stem)
    model = fixture / "model.rs"
    with model.open("a") as stream:
        stream.write(
            "\npub trait StoreReadDyn {}\n"
            "pub struct Wired<T>(T);\n"
            "impl<T> StoreReadDyn for Wired<T> {}\n"
            "pub fn assemble<T>(port: T) -> Wired<T> { Wired(port) }\n"
            "pub fn assemble_box(port: Box<dyn StoreReadDyn>) -> Wired<Box<dyn StoreReadDyn>> { Wired(port) }\n"
            "pub fn inject(port: &dyn StoreReadDyn) -> &dyn StoreReadDyn { port }\n"
            "pub fn inject_option(port: Option<&(dyn StoreReadDyn + Sync)>) -> Option<&(dyn StoreReadDyn + Sync)> { port }\n"
            "pub trait Factory {\n"
            "    fn create() -> crate::public_projection::Policy;\n"
            "    fn other_self() -> crate::public_projection::Policy;\n"
            "    fn same_txn(txn: &mut crate::public_projection::FixtureTxn) -> crate::public_projection::Policy;\n"
            "    fn wrong_txn(txn: &mut crate::public_projection::FixtureTxn) -> crate::public_projection::Policy;\n"
            "    fn another_connection(txn: &mut crate::public_projection::FixtureTxn) -> crate::public_projection::Policy;\n"
            "    fn reassigned_txn<'a>(txn: &'a mut crate::public_projection::FixtureTxn, "
            "alternate: &'a mut crate::public_projection::FixtureTxn) -> crate::public_projection::Policy;\n"
            "}\n"
            "pub fn inject_box(port: Box<dyn StoreReadDyn>) -> Box<dyn StoreReadDyn> { port }\n"
            "pub fn inject_fake(_: crate::public_projection::FakeOption<&(dyn StoreReadDyn + Sync)>) {}\n"
        )
    (fixture / "facade.rs").write_text("pub(crate) use crate::model::Concept as Store;\n")
    (fixture / "facade2.rs").write_text("pub(crate) use crate::facade::Store as Hidden;\n")
    (fixture / "facade_outbound.rs").write_text("pub(crate) use crate::inbound::local_inherent as relay;\n")
    (fixture / "included.rs").write_text(
        "pub fn included_case() { crate::model::Concept::load_from_store(); }\n"
    )


def write_entry(path, owner, before="()"):
    path.write_text(
        "#![allow(dead_code)]\nmod model;\nmod public_projection;\nmod inbound;\nmod facade;\nmod facade2;\n"
        "mod facade_outbound;\n"
        "fn main() {\n"
        f"  let _ports = ({before}, inbound::{owner}());\n"
        "  for _ in 0..2 {\n"
        "    let _ = inbound::handler();\n"
        "    let _ = inbound::handler_immediate();\n"
        "    let _ = inbound::wire_reused();\n"
        "  }\n"
        "}\n"
    )


def fixtures(work, evidence, driver, rustc, sysroot):
    fixture = work / "fixture"
    write_fixture(fixture)
    write_entry(fixture / "main.rs", "wire")
    proc_macro = "libroute_macro.dylib" if sys.platform == "darwin" else "libroute_macro.so"
    run([*rustc, "--edition=2024", "--crate-type=proc-macro", "route_macro.rs",
         "-o", proc_macro], cwd=fixture)
    base = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
            "--crate-name", "r4", "--crate-type=bin", "--emit=metadata",
            "--extern", f"route_macro={proc_macro}", "main.rs"]
    cases = {}
    roles = {"public_projection.rs": "outbound", "facade_outbound.rs": "outbound",
             "facade.rs": "application", "facade2.rs": "application"}

    def role(span):
        if span and span["file"] == "model.rs" and (span["line"] == 4 or span["line"] > 20):
            return "application"
        return roles.get((span or {}).get("file"), "inbound")

    for cfg, flags in [("on", ["--cfg", "gate_route"]), ("off", [])]:
        raw = work / f"fixture-{cfg}"
        raw.mkdir()
        run([*base, *flags], cwd=fixture, env={**os.environ, "H2_RAW": str(raw)})
        _, cases[cfg] = extract(raw, role)
    on, off = cases["on"], cases["off"]
    h3c_async_fixtures(evidence, on)
    behavioral = fixture / "h3c-async-run"
    run([*rustc, "--test", "--edition=2024", "--extern", f"route_macro={proc_macro}", "main.rs", "-o", behavioral], cwd=fixture)
    result = run([behavioral, "inbound::h3c_option_calls_once_only_for_some", "--exact"], stdout=subprocess.PIPE)
    assert "1 passed" in result.stdout, result.stdout
    (evidence / "h3c-option-behavior-green.log").write_text(result.stdout)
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
    witnesses_by_owner = list(on)
    for owner in ("wire_reference", "immediate", "wire_nested", "wire_nested_effect",
                  "wire_local_quota", "wire_generic", "wire_boxed", "wire_opaque",
                  "wire_nested_substitute", "wire_indirect", "wire_reused", "wire_after_request"):
        write_entry(fixture / "main.rs", owner)
        raw = work / f"fixture-{owner}"
        raw.mkdir()
        run(base, cwd=fixture, env={**os.environ, "H2_RAW": str(raw)})
        _, rooted = extract(raw, role)
        def is_owner(row):
            return row["owner"].split("::{closure#")[0] == f"inbound::{owner}"
        witnesses_by_owner = [row for row in witnesses_by_owner if not is_owner(row)]
        witnesses_by_owner.extend(row for row in rooted if is_owner(row))
    h3b_fixtures(evidence, witnesses_by_owner)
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
        units, rows = extract(raw, role, include_origin=phase == "warm")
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
    quota = [r for r in rows if location(r)[0] == "bins/gateway/src/bootstrap.rs"
             and r["registration_symbol"] == "humaux_adapters::postgres::commercial_write_quota"]
    assert len(quota) == 3, f"expected three gateway quota injections, got {len(quota)}"
    for row in quota:
        assert all(row.get(field) for field in ("body_origin", "sink_body_origin")), row
        assert (row["port_role"], row["outer_port_role"]) == ("outbound", "application"), row
    controls["commercial_write_quota"] = quota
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
    assemblies = set()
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
        elif label == "compiler-assembly":
            assemblies.add(tuple(json.loads(payload)))
    for key in ambiguous:
        del sites[key]
    for key, site in sites.items():
        file, _, profile, _, kind = key
        candidates = by_span[(profile, file, *site["start"], kind)]
        if len(candidates) == 1:
            row = candidates[0]
            result, reason, registration = certify(row, site, ledger.get(key), assemblies)
            if key not in ledger:
                assert (result, reason) == (row["verdict"], row["reason"]), f"unregistered-verdict-changed: {key}"
            row["verdict"], row["reason"] = result, reason
            row["observer_key"] = site["key"]
            row["registration"] = registration
            site["compiler"] = row
            site["registration"] = registration
    return sites, ledger


def witness(site):
    compiler = site["compiler"]
    return {"key": site["key"], "start": site["start"], "origin": compiler["_origin"],
            "compiler": {key: value for key, value in compiler.items() if key != "_origin"}}


def witnesses(sites):
    return (witness(site) for site in sites.values() if site.get("registration"))


def h3c_checks(row):
    n = row["native"]
    symbol = row["registration_symbol"] or ""
    shape = n[59]
    if symbol.startswith("humaux_adapters::postgres::") and symbol.endswith(("::connect", "::connect_with")):
        pool = symbol.rsplit("::", 1)[0]
        return {"instantiated_pool": n[74] == pool and shape == f"Future<core::result::Result<{pool}>>",
                "propagates_error": n[88] != "-",
                "result_arm": n[93] == "true",
                "resource_sink": n[92] == "true" or n[81] in {"humaux_application::membership_admin::apply",
                                            "humaux_application::role_rotation::rotate",
                                            "humaux_adapters::role_hygiene::deploy_checks"} and n[82] == "0",
                "block_on_first": n[25] == "runtime-block-on" and n[24] != "-" and n[89] == "0"}
    if symbol == "humaux_adapters::retrieve::install_token_keys":
        return {"unit_result": shape == "core::result::Result<()>", "propagates_error": n[88] != "-"}
    if symbol.startswith("humaux_adapters::email::RecipientAllowlist::"):
        return {"allowlist_value": shape == "humaux_adapters::email::RecipientAllowlist",
                "allowlist_branch": (symbol.endswith("::allow_all") and n[90] == "blank")
                                    or (symbol.endswith("::parse") and n[90] == "configured"),
                "login_sink": n[81:83] == ["humaux_adapters::login_repo::PostgresPasswordlessLogin::new", "5"]}
    if symbol == "humaux_adapters::role_hygiene::dsn_user":
        return {"optional_user": shape == "core::option::Option<alloc::string::String>",
                "async_and_then": async_and_then(row),
                "deploy_use": n[83] != "-" and n[87] == "humaux_application::role_rotation::deploy_check"}
    if symbol == "humaux_adapters::role_hygiene::probe_options":
        return {"probe_options": shape == "core::option::Option<sqlx_postgres::options::PgConnectOptions>",
                "propagates_error": n[88] != "-",
                "probe_sink": n[81:83] == ["humaux_adapters::role_hygiene::deploy_checks", "1"]}
    if symbol == "humaux_adapters::role_hygiene::role_dsn":
        return {"optional_dsn": shape == "core::option::Option<alloc::string::String>", "derived_success": n[91] == "true"}
    if symbol == "humaux_adapters::postgres::commercial_write_quota":
        forwarded = row.get("sink_body_origin", "").rsplit("\t", 1)[-1].split(",")
        return {"quota_reference": shape == "&dyn humaux_adapters::quota_reservation_port::QuotaReservationPort",
                "quota_constructor": bool(row.get("body_origin") and n[42] == "1" and "1" in forwarded
                                          and n[60] in {
                                              "humaux_adapters::operation_receipt::PostgresNoteStore::new",
                                              "humaux_adapters::remember::PostgresRememberStore::new",
                                              "humaux_adapters::memory_governance_repo::PostgresLifecycleStore::new",
                                          } and row["outer_port_role"] == "application")}
    policy = "humaux_adapters::byok::ssrf::CustomEndpointPolicy"
    if symbol == f"{policy}#core::default::Default#default":
        return {"static_default": static_default(row, policy),
                "policy_slot": n[42] == "4" and n[60] == "humaux_adapters::byok::OpenAiCompatibleProvider::with_egress_transport"}
    if symbol.startswith("humaux_adapters::provisioning::"):
        return {"guard_impl": n[61] != "-" and n[65] != "-" and n[70] == "bootstrap::MaintenanceGuard"
                and n[21] == "humaux_adapters::maintenance_repo::MaintenanceGuardPort",
                "mutable_argument": n[43] == "true" and not symbol.endswith("::require_retention_admin")}
    if symbol in {"humaux_adapters::maintenance_repo::MaintenanceServe::new",
                  "humaux_adapters::maintenance_repo::PartitionRetention::new"}:
        wrapper = symbol.removesuffix("::new")
        return {"concrete_guard": shape == f"{wrapper}<humaux_maintenance::bootstrap::MaintenanceGuard>",
                "application_port": n[30] == n[0] and n[36] == "humaux_application"}
    return {}


def h3c_positions(sites, rows):
    focused = {}
    for point, (file, owner, profile, ast, _, _) in H3C_SITES.items():
        key = (file, owner, profile, ast, "call")
        site = sites.get(key)
        row = h3c_position({"point": point, "site": site})
        checks = h3c_checks(row)
        assert checks, (point, key, row["registration_symbol"])
        focused[point] = (site, checks)
    install_site, install_checks = focused["077"]
    install = install_site["compiler"]["native"]
    connect = focused["007"][0]["compiler"]["native"]
    install_checks["before_pool"] = (install[0] == connect[0] and install[88] == connect[88] != "-"
                                      and int(install[89]) < int(connect[89]))
    install_checks["unique_compiled_install"] = sum(
        row["kind"] == "call" and not row["from_expansion"]
        and row["registration_symbol"] == "humaux_adapters::retrieve::install_token_keys" for row in rows
    ) == 1
    def startup(spelling, kind, line, column, selected):
        return [row["native"] for row in rows if row["kind"] == kind and row["spelling"] == spelling
                and row["span"] == {"file": "bins/gateway/src/main.rs", "line": line, "column": column}
                and not row["from_expansion"] and (row["selected"] or {}).get("path") == selected]
    builds = startup("build", "method", 161, 33, "humaux_gateway::bootstrap::GatewayBootstrap::build")
    listeners = startup("tokio::net::TcpListener::bind", "call", 184, 20, "tokio::net::TcpListener::bind")
    install_checks["before_listener"] = (len(builds) == len(listeners) == 1 and
        builds[0][0] == listeners[0][0] and builds[0][88] == listeners[0][88] != "-"
        and int(builds[0][89]) < int(listeners[0][89]))
    callers = [row for row in rows if row["registration_symbol"] == "humaux_maintenance::roles::maintenance_dsn"]
    focused["102"][1]["single_deploy_caller"] = (len(callers) == 1 and callers[0]["kind"] == "call"
        and not callers[0]["from_expansion"] and callers[0].get("observer_key") == [
            "bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s6.c0.n1", "call"])
    for point in ("007", "050", "055", "056"):
        site, checks = focused[point]
        call = site["compiler"]
        following = [row for row in rows if row["kind"] == "call" and not row["from_expansion"]
                     and row["unit"] == call["unit"] and row["native"][0] == call["native"][0]]
        checks["single_connection_site"] = sum(row["registration_symbol"] == call["registration_symbol"] for row in following) == 1
        if point == "056":
            checked = {row["registration_symbol"] for row in following
                       if row["native"][88] == call["native"][88] != "-" and int(row["native"][89]) < int(call["native"][89])}
            checks["parameter_validation"] = {
                "humaux_application::role_rotation::rotation_targets", "humaux_application::role_rotation::prepare_passwords",
                "humaux_maintenance::roles::placeholders_from",
            } <= checked
    return focused


def h3c_position(payload):
    point, site = payload["point"], payload["site"]
    file, owner, profile, ast, line, column = H3C_SITES[point]
    assert site and site.get("compiler"), f"H3C {point} missing native receipt"
    row = site["compiler"]
    assert (site["key"] == [file, owner, profile, ast, "call"] and site["start"] == [line, column]
            and row["span"] == {"file": file, "line": line, "column": column}
            and row["kind"] == "call" and row["verdict"] == "DENY" and not row["from_expansion"]), f"H3C {point} position changed"
    assert row["registration_symbol"] == f"humaux_adapters::{H3C_TARGETS[point]}", f"H3C {point} definition changed"
    return row


def h3c_requirements(report):
    assert set(report) == set(H3C_REQUIRED), "H3C position inventory changed"
    missing = {point: sorted(fields - {key for key, present in report[point][1].items() if present is True})
               for point, fields in H3C_REQUIRED.items()}
    assert not any(missing.values()), f"missing required H3C compiler facts: {missing}"


def observer_fixture(observer, env, work, evidence, driver, sysroot, matrix_source):
    root = work / "observer-fixture"
    proof_dir = root / "proof"
    raw = proof_dir / "warm"
    raw.mkdir(parents=True)
    source = root / "bins/r4/src"
    write_fixture(source)
    (root / "Cargo.toml").write_text('[workspace]\nmembers = ["bins/r4"]\nresolver = "3"\n')
    roots = {
        "r4": ("wire_reference", "()"),
        "r4-immediate": ("immediate", "()"),
        "r4-nested": ("wire_nested", "()"),
        "r4-reused": ("wire_reused", "()"),
        "r4-after-request": ("wire_after_request", "()"),
        "r4-substitute": ("wire_nested_substitute", "()"),
        "r4-indirect": ("wire_indirect", "()"),
        "r4-entry-prefix": ("wire_reference", "inbound::next_request()"),
        "r4-discarded": ("discarded_sink", "()"),
        "r4-discarded-immediate": ("discarded_immediate", "()"),
    }
    manifest = '[package]\nname = "r4"\nversion = "0.0.0"\nedition = "2024"\nautobins = false\n'
    for name, (owner, before) in roots.items():
        write_entry(source / f"{name}.rs", owner, before)
        manifest += f'\n[[bin]]\nname = "{name}"\npath = "src/{name}.rs"\n'
    (source.parent / "Cargo.toml").write_text(manifest)
    (root / "deploy/release").mkdir(parents=True)
    (root / "deploy/release/matrix.toml").write_text(matrix_source)
    catalog = root / "docs/architecture/modules.toml"
    catalog.parent.mkdir(parents=True)
    roles = {"public_projection.rs": "outbound", "model.rs": "application",
             "facade.rs": "application", "facade2.rs": "application", "facade_outbound.rs": "outbound"}
    catalog.write_text('module = []\n[direction_package]\nr4 = "inbound"\n[direction_file]\n'
                       + "".join(f'"bins/r4/src/{file}" = "{role}"\n' for file, role in roles.items()))
    run(["cargo", STABLE, "generate-lockfile", "--offline"], cwd=root)
    for name in roots:
        run([driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
             "--crate-name", name.replace("-", "_"), "--crate-type=bin", "--emit=metadata",
             "--out-dir", proof_dir, (source / f"{name}.rs").relative_to(root)],
            cwd=root, env={**env, "H2_RAW": str(raw)})
    run([driver, "--seal-h2-fixture-job"], env=env)

    def role(span):
        return roles.get(Path(span["file"]).name, "inbound") if span and span["file"].startswith("bins/r4/src/") else None

    units, rows = extract(raw, role, include_origin=True)
    targets = {(source, crate): {"name": Path(source).stem, "kind": ["bin"]} for source, crate, *_ in units}
    command = [*observer, "--fixture"]
    scan = run(command, stdout=subprocess.PIPE, env=env).stdout
    sites, _ = compiler_sites(scan, rows, targets)
    quota = "crate::public_projection::quota"
    assoc = "<SelfasInternal>::policy"
    cases = [
        ("startup-direct", "r4", "wire_reference", quota, "wiring-item", True),
        ("startup-immediate", "r4-immediate", "immediate", quota, "wiring-item", True),
        ("startup-forwarded", "r4-nested", "wire_nested", quota, "wiring-item", True),
        ("associated", "r4", "create", assoc, "outbound-item", True),
        ("handler", "r4", "handler", quota, "wiring-item", False),
        ("handler-immediate", "r4-immediate", "handler_immediate", quota, "wiring-item", False),
        ("startup-reused", "r4-reused", "wire_reused", quota, "wiring-item", False),
        ("startup-after-request", "r4-after-request", "wire_after_request", quota, "wiring-item", False),
        ("nested-substitute", "r4-substitute", "wire_nested_substitute", quota, "wiring-item", False),
        ("local-unproved", "r4-indirect", "wire_indirect", quota, "wiring-item", False),
        ("default-discarded", "r4", "create", "Default::default", "outbound-item", False),
        ("other-self", "r4", "other_self", "<OtherasInternal>::policy", "outbound-item", False),
        ("entry-prefix-unproved", "r4-entry-prefix", "wire_reference", quota, "wiring-item", False),
        ("discarded-sink", "r4-discarded", "discarded_sink", quota, "wiring-item", False),
        ("discarded-immediate", "r4-discarded-immediate", "discarded_immediate", quota, "wiring-item", False),
    ]
    bindings = {}
    registrations = defaultdict(lambda: defaultdict(list))
    for name, binary, owner, spelling, kind, allowed in cases:
        site, = (site for site in sites.values()
                 if site["key"][2] == f"{binary}/bin []"
                 and (row := site.get("compiler")) and row["spelling"] == spelling
                 and row["owner"].split("::{closure#")[0].endswith("::" + owner))
        bindings[name] = (tuple(site["key"]), allowed)
        file, item, profile, ast, reference = site["key"]
        symbol, definition_path, facades = compiler_identity(site["compiler"], site)
        if name == "other-self":
            symbol = next(iter(registrations[(*bindings["associated"][0][:3], kind)]))[0]
        registrations[(file, item, profile, kind)][(symbol, definition_path, tuple(facades))].append(f"{ast}:{reference}")
    with catalog.open("a") as stream:
        for (file, item, profile, kind), targets_for_item in registrations.items():
            stream.write('\n[[direction_wiring]]\n' + "".join(
                f"{field} = {json.dumps(value)}\n" for field, value in
                (("file", file), ("item", item), ("profile", profile), ("kind", kind),
                 ("basis", "ADR-0139 R926 fixture"))))
            stream.write("targets = [\n")
            for (symbol, definition_path, facades), refs in targets_for_item.items():
                stream.write("  { " + ", ".join(f"{field} = {json.dumps(value)}"
                    for field, value in (("symbol", symbol), ("definition", definition_path),
                                         ("facades", facades), ("sites", refs))) + " },\n")
            stream.write("]\n")
    run(["git", "init", "-q"], cwd=root)
    run(["git", "add", "Cargo.toml", "Cargo.lock", "bins", "deploy", "docs"], cwd=root)
    run(["git", "-c", "user.name=H2 fixture", "-c", "user.email=h2@example.invalid",
         "-c", "core.hooksPath=/dev/null", "commit", "-qm", "R926 fixture"], cwd=root)
    head = run(["git", "rev-parse", "HEAD"], cwd=root, stdout=subprocess.PIPE).stdout.strip()
    scan = run(command, stdout=subprocess.PIPE, env=env).stdout
    _, rows = extract(raw, role, include_origin=True)
    sites, ledger = compiler_sites(scan, rows, targets)
    assert set(ledger) == {key for key, _ in bindings.values()}, ledger
    approved = {key for key, allowed in bindings.values() if allowed}
    def fixture_row(name):
        return sites[bindings[name][0]]["compiler"]

    for name, positive in (("handler", "startup-direct"), ("handler-immediate", "startup-immediate")):
        candidate, control = fixture_row(name), fixture_row(positive)
        assert candidate["native"][50] == "-" and control["native"][50] != "-"
        assert candidate["native"][25] == control["native"][25]
        assert candidate["body_origin"] == control["body_origin"]
        assert candidate["sink_body_origin"] == control["sink_body_origin"]
    candidate, control = fixture_row("nested-substitute"), fixture_row("startup-forwarded")
    assert candidate["native"][50] != "-" and candidate["outer_port_role"] == "application"
    slot = candidate["native"][42]
    assert slot == control["native"][42]
    assert slot in control["sink_body_origin"].rsplit("\t", 1)[-1].split(",")
    assert slot not in candidate["sink_body_origin"].rsplit("\t", 1)[-1].split(",")
    h3c_fixtures = {}
    for site in sites.values():
        row = site.get("compiler")
        if site["key"][2] != "r4/bin []" or not row:
            continue
        owner = row["owner"].split("::{closure#")[0]
        if row["registration_symbol"] == "r4::public_projection::h3c_dsn":
            checks = {"async_and_then": async_and_then(row)}
        elif row["spelling"] == "Default::default" and ("::h3c_default_" in owner or owner.endswith(">::create")):
            forwarded = row.get("sink_body_origin", "").rsplit("\t", 1)[-1].split(",")
            checks = {"static_default": static_default(row, "r4::public_projection::Policy"),
                      "policy_slot": row["native"][42] == "4" and "4" in forwarded}
        else:
            continue
        assert owner not in h3c_fixtures, owner
        h3c_fixtures[owner] = (site, checks)
    assert len(h3c_fixtures) == 10
    all_witnesses = [*(witness(sites[key]) for key in ledger),
                     *(witness(site) for site, _ in h3c_fixtures.values() if tuple(site["key"]) not in ledger)]
    pinned = {"head": head, "matrix_source": matrix_source, "witnesses": all_witnesses,
              "h3c": {owner: site["key"] for owner, (site, _) in h3c_fixtures.items()}}

    def observe(payload):
        dump(proof_dir / "compiler-proof.json", payload)
        return run([*command, "--job"], stdout=subprocess.PIPE, env=env).stdout

    def decisions(observed):
        return {tuple(json.loads(line.split("\t", 1)[1])["key"])
                for line in observed.splitlines() if line.startswith("compiler-decision\t")}

    def red(name, clean, fault, observed, detail):
        patch = unified_diff(json.dumps(clean, indent=2, sort_keys=True).splitlines(keepends=True),
                             json.dumps(fault, indent=2, sort_keys=True).splitlines(keepends=True),
                             fromfile="clean.json", tofile="fault.json")
        (evidence / f"rust-{name}.patch").write_text("".join(patch))
        (evidence / f"rust-{name}-red.log").write_text(
            shlex.join(map(str, [*command, "--job"])) + "\n" + detail + "\n" + observed)
        print(f"FIRST RED rust-{name}: {detail}", flush=True)

    observed = observe(pinned)
    assert "compiler-proof-rejected\t" not in observed, observed
    fixture_report, = (json.loads(line.split("\t", 1)[1]) for line in observed.splitlines() if line.startswith("compiler-h3c\t"))
    assert fixture_report == {owner: [site["key"], checks] for owner, (site, checks) in h3c_fixtures.items()}
    passed = {owner for owner, (_, checks) in fixture_report.items() if all(checks.values())}
    assert passed == {"inbound::h3c_option", "public_projection::h3c_default_policy"}, fixture_report
    for owner, (site, checks) in h3c_fixtures.items():
        if owner not in passed:
            control = "inbound::h3c_option" if "async_and_then" in checks else "public_projection::h3c_default_policy"
            red(site["key"][1].rsplit("::", 1)[-1], witness(h3c_fixtures[control][0]), witness(site),
                json.dumps(fixture_report[owner]), "compiled fixture rejected by the focused native predicate")
    dump(evidence / "h3c-fixture-rust-checks.json", fixture_report)
    actual = decisions(observed)
    assert actual == approved, {name: ("ALLOW" if key in actual else "H", allowed)
                                for name, (key, allowed) in bindings.items() if (key in actual) != allowed}
    assert {key for key in ledger if sites[key].get("registration")} == approved
    entry = fixture_row("entry-prefix-unproved")
    assert entry["native"][50] == "-" and entry["outer_port_role"] == "application"
    for name in ("discarded-sink", "discarded-immediate"):
        row = fixture_row(name)
        assert row["native"][50] != "-" and row["sink_role"] == "application"
        assert row["native"][42] in row["sink_body_origin"].rsplit("\t", 1)[-1].split(",")
        assert row["outer_port_role"] is None
    holds = h2_hold_lines(observed, set())
    for name, (key, allowed) in bindings.items():
        if allowed:
            continue
        file, item, profile, ast, reference = key
        expected = f"\t{item}\t{profile}\t"
        assert any(line.startswith(f"H\t{file}:") and "stale-compiler-registration" in line
                   and expected in line and line.endswith(f"\t{ast}\t{reference}") for line in holds), (name, key)
        red(name, {"candidate": witness(sites[bindings["startup-direct"][0]])},
            {"candidate": witness(sites[key]), "registration": ledger[key]}, observed,
            f"{name}: H/stale-compiler-registration with sealed native witness and matched location")
    first = witness(sites[bindings["startup-direct"][0]])
    rest = [row for row in all_witnesses if row["key"] != first["key"]]
    drop = {**pinned, "witnesses": rest}
    missing = observe(drop)
    assert decisions(missing) == approved - {tuple(first["key"])}
    red("missing", pinned, drop, missing, "exact site has no witness")
    native = first["compiler"]["native"].copy()
    native[50] = "DefId(999:999 ~ forged entry)"
    forged = {**pinned, "witnesses": [
        {**first, "compiler": {**first["compiler"], "native": native}}, *rest]}
    invalid = observe(forged)
    assert not decisions(invalid) and "compiler-proof-rejected\tcompiler witness does not match a native driver receipt" in invalid
    red("forged", pinned, forged, invalid, "compiler witness does not match a native driver receipt")
    green = observe(pinned)
    assert green == observed
    (evidence / "rust-fixture-green.log").write_text(green)
    dump(evidence / "rust-fixture-cases.json", bindings)


def row_hashes(rows):
    hashes = []
    for row in rows:
        fields = [row.get(field) for field in CALLABLE_IDENTITY if field != "unit"]
        source, crate, features, target, out_dir = row["unit"]
        profile = [re.sub(r"^.*?/(?=(?:bins|crates)/)", "", source), crate, features, target,
                   out_dir.split("/h2-work/target/", 1)[-1]]
        row_bytes = json.dumps([*fields, profile, row["verdict"], row["reason"]],
                               sort_keys=True, separators=(",", ":")).encode()
        hashes.append(sha256(row_bytes).hexdigest())
    return sorted(hashes)


def native_digest(rows):
    receipts = sorted(json.dumps([row["span"], row["unit"], row["native"], row.get("body_origin"), row.get("sink_body_origin")],
                                 sort_keys=True, separators=(",", ":")) for row in rows)
    return sha256(("\n".join(receipts) + "\n").encode()).hexdigest()


def snapshot_check(report):
    assert report["registrations"] == BASELINE["registrations"], "H2 registration snapshot changed"
    assert report["rows"] == BASELINE["rows"], "H2 callable snapshot row count changed"
    assert report["before"] == BASELINE["before"], "H2 baseline callable snapshot changed"
    assert report["after"] == BASELINE["after"], "H2 effective callable snapshot changed"


def compare_snapshot(evidence, phase, before, rows, outcomes):
    after = row_hashes(rows)
    digest = lambda hashes: sha256(("\n".join(hashes) + "\n").encode()).hexdigest()
    for label, hashes in (("baseline", before), ("effective", after)):
        (evidence / f"{phase}-{label}-row-hashes.txt").write_text("\n".join(hashes) + "\n")
    report = {"rows": len(before), "before": digest(before), "after": digest(after),
              "registrations": sorted(list(key) for key, admitted in outcomes.items() if admitted)}
    dump(evidence / f"{phase}-snapshot.json", report)
    snapshot_check(report)
    if phase == "cold":
        first_red(evidence, "snapshot-common-missing-registration", "verify-snapshot", report,
                  {**report, "registrations": []}, "H2 registration snapshot changed")
        replaced = [key.copy() for key in report["registrations"]]
        replaced[0][3] = "body.s999.c0.n1"
        first_red(evidence, "snapshot-same-count-replacement", "verify-snapshot", report,
                  {**report, "registrations": replaced}, "H2 registration snapshot changed")
        example = next(row for row in rows if not row.get("registration") and row["reason"] == "standard-library")
        original_hash, = row_hashes([example])
        downgraded_hash, = row_hashes([{**example, "verdict": "H", "reason": "unproved-facade-route"}])
        fault_hashes = after.copy()
        fault_hashes.remove(original_hash)
        fault_hashes.append(downgraded_hash)
        first_red(evidence, "snapshot-unregistered-drift", "verify-snapshot", report,
                  {**report, "after": digest(sorted(fault_hashes))}, "H2 effective callable snapshot changed")
        (evidence / "snapshot-green.log").write_text("Full baseline and effective row hashes and registration keys matched\n")


def h2_hold_lines(tsv, registered):
    holds = []
    for line in tsv.splitlines():
        if not line.startswith("H\t"):
            continue
        _, location, _, item, profile, _, ast, kind = line.split("\t")
        key = (location.rsplit(":", 1)[0], item, profile, ast, kind)
        if key not in registered:
            holds.append(line)
    return holds


def proof_controls(observer, env, work, evidence, pinned, syn, ledger, h3c):
    proof = work / "compiler-proof.json"
    dump(proof, pinned)
    shutil.copyfile(proof, evidence / proof.name)
    original = proof.read_bytes()
    expected = {tuple(key) for key in BASELINE["registrations"]}
    original_holds = h2_hold_lines(syn, ledger)

    def reject(name, args, reason, test_env):
        observed = run([*observer, *args], stdout=subprocess.PIPE, env=test_env).stdout
        assert "compiler-decision\t" not in observed and f"compiler-proof-rejected\t{reason}" in observed, name
        assert h2_hold_lines(observed, ledger) == original_holds, f"unregistered-observer-hold-changed: {name}"
        lines = [line for line in observed.splitlines() if reason in line or line.startswith("direction-observe\t")]
        (evidence / f"proof-{name}-red.log").write_text(
            shlex.join(map(str, [*observer, *args])) + "\n" + "\n".join(lines) + "\n"
        )
        print(f"FIRST RED proof-{name}: {reason}", flush=True)

    digest = sha256(original).hexdigest()
    reject("outside-job", ["--job"], "compiler receipts require the same H2 CI job",
           {**env, "GITHUB_ACTIONS": "false"})
    reject("alternate-path", [evidence / proof.name, digest],
           "compiler receipts require the fixed H2 job path", env)
    native = work / "driver-receipts.tsv"
    size = native.stat().st_size
    try:
        with native.open("ab") as stream:
            stream.write(b"tampered driver receipt\n")
        (evidence / "proof-digest.patch").write_text("Append to driver-receipts.tsv: tampered driver receipt\n")
        reject("digest", ["--job"], "driver-recorded SHA-256 mismatch", env)
    finally:
        with native.open("r+b") as stream:
            stream.truncate(size)
    moved = native.with_suffix(".alternate")
    native.rename(moved)
    try:
        native.symlink_to(moved.name)
        (evidence / "proof-redirect.patch").write_text(f"Replace {native.name} with symlink to {moved.name}\n")
        reject("redirect", ["--job"], "compiler receipts require a fixed job path", env)
    finally:
        native.unlink(missing_ok=True)
        moved.rename(native)

    first, *rest = pinned["witnesses"]
    row = first["compiler"]
    fake_id = "DefId(999:999 ~ fabricated)"
    changed = {**row, "declared": {**row["declared"], "def_id": fake_id},
               "selected": {**row["selected"], "def_id": fake_id}}
    forged = {**first, "compiler": changed,
              "origin": first["origin"].replace(row["selected"]["def_id"], fake_id)}
    native = row["native"].copy()
    native[0] = fake_id
    faults = [
        ("native", {**pinned, "witnesses": [{**first, "compiler": {**row, "native": native}}, *rest]},
         "compiler witness does not match a native driver receipt"),
        ("sha", {**pinned, "head": "0" * 40}, "compiler proof requires the same clean SHA and release matrix"),
        ("matrix", {**pinned, "matrix_source": ""}, "compiler proof requires the same clean SHA and release matrix"),
        ("forged", {**pinned, "witnesses": [forged, *rest]},
         "compiler witness does not match a native driver receipt"),
        ("definition", {**pinned, "witnesses": [{**first, "compiler": changed}, *rest]},
         "compiler witness does not match a native driver receipt"),
    ]
    focus = pinned["h3c"]["099"]
    without = [row for row in pinned["witnesses"] if row["key"] != focus]
    focused, = (row for row in pinned["witnesses"] if row["key"] == focus)
    moved_key = [*focus[:3], "body.s999.c0.n1", focus[4]]
    different = next(row for row in pinned["witnesses"] if row["key"] == pinned["h3c"]["100"])
    faults.extend([
        ("h3c-missing", {**pinned, "witnesses": without}, "missing focused compiler witness"),
        ("h3c-duplicate", {**pinned, "witnesses": [*pinned["witnesses"], focused]}, "duplicate compiler witness"),
        ("h3c-moved", {**pinned, "h3c": {**pinned["h3c"], "099": moved_key},
                       "witnesses": [{**focused, "key": moved_key}, *without]}, "missing focused source site"),
        ("h3c-replacement", {**pinned, "witnesses": [{**different, "key": focus}, *without]},
         "focused compiler witness does not match its source site"),
    ])
    try:
        for name, payload, reason in faults:
            dump(proof, payload)
            broken = evidence / f"proof-{name}.json"
            shutil.copyfile(proof, broken)
            (evidence / f"proof-{name}.patch").write_text("".join(unified_diff(
                original.decode().splitlines(keepends=True), proof.read_text().splitlines(keepends=True),
                fromfile=proof.name, tofile=broken.name,
            )))
            reject(name, ["--job"], reason, env)
    finally:
        proof.write_bytes(original)
    confirmed = run([*observer, "--job"], stdout=subprocess.PIPE, env=env).stdout
    approvals = {tuple(json.loads(line.split("\t", 1)[1])["key"])
                 for line in confirmed.splitlines() if line.startswith("compiler-decision\t")}
    assert approvals == expected and "compiler-proof-rejected\t" not in confirmed
    assert h2_hold_lines(confirmed, ledger) == original_holds, "unregistered-observer-hold-changed"
    report, = (json.loads(line.split("\t", 1)[1]) for line in confirmed.splitlines() if line.startswith("compiler-h3c\t"))
    assert report == h3c, f"focused Python and Rust evidence differ: {report} != {h3c}"
    dump(evidence / "h3c-rust-checks.json", report)
    (evidence / "syn-with-proof.tsv").write_text(confirmed)
    (evidence / "proof-green.log").write_text(f"{len(approvals)} verified registrations; unregistered H preserved\n")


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
    assert os.environ.get("GITHUB_ACTIONS") == "true", "H2 requires its CI job"
    work = evidence.parent / "h2-work"
    assert work.parent == Path(os.environ["RUNNER_TEMP"]).resolve(), "H2 requires its runner scratch directory"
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
    run([driver, "--seal-h2-job"])
    for name in ("driver-receipts.tsv", "driver-receipts.sha256"):
        shutil.copyfile(work / name, evidence / name)
    dump(evidence / "production-controls.json", real_controls(phases["warm"]))
    env = {**os.environ, "CARGO_TARGET_DIR": str(work / "stable-target"), "CARGO_TERM_COLOR": "never"}
    run(["cargo", STABLE, "fetch", "--locked", "--target", matrix["target"]], env=env)
    observer = ["cargo", STABLE, "run", "--locked", "--quiet", "-p", "xtask", "--",
                "architecture-check", "--direction-observe-h2"]
    observer_fixture(observer, env, work, evidence, driver, sysroot, matrix_source)
    scan = run(observer, stdout=subprocess.PIPE, env=env).stdout
    inputs = {"compiler-site", "compiler-registration", "compiler-assembly"}
    syn = "\n".join(line for line in scan.splitlines() if line.partition("\t")[0] not in inputs) + "\n"
    (evidence / "syn.tsv").write_text(syn)
    outcomes = {}
    native = {}
    h3c = {}
    for phase, rows in phases.items():
        native[phase] = native_digest(rows)
        before = row_hashes(rows)
        sites, ledger = compiler_sites(scan, rows, targets)
        focused = h3c_positions(sites, rows)
        h3c[phase] = {point: [site["key"], checks] for point, (site, checks) in focused.items()}
        dump(evidence / f"{phase}-h3c-checks.json", h3c[phase])
        if phase == "cold":
            site, _ = focused["099"]
            clean = {"point": "099", "site": site}
            first_red(evidence, "h3c-python-missing", "verify-h3c", clean, {**clean, "site": None}, "missing native receipt")
            first_red(evidence, "h3c-python-moved", "verify-h3c", clean,
                      {**clean, "site": {**site, "key": [*site["key"][:3], "body.s999.c0.n1", "call"]}}, "position changed")
            first_red(evidence, "h3c-python-replacement", "verify-h3c", clean,
                      {**clean, "site": {**site, "compiler": {**site["compiler"], "registration_symbol": H3C_TARGETS["100"]}}},
                      "definition changed")
            h3c_position(clean)
        outcomes[phase] = {key: sites.get(key, {}).get("registration") is not None for key in ledger}
        with (evidence / f"{phase}-positions.jsonl").open("w") as stream:
            for row in rows:
                stream.write(json.dumps({k: v for k, v in row.items() if k != "_origin"}, sort_keys=True) + "\n")
        compare_snapshot(evidence, phase, before, rows, outcomes[phase])
    assert outcomes["cold"] == outcomes["warm"], "compiler registration differs between cold and warm"
    assert native["cold"] == native["warm"], "native proofs differ between cold and warm"
    assert h3c["cold"] == h3c["warm"], "focused native checks differ between cold and warm"
    dump(evidence / "native-digests.json", native)
    proof_controls(observer, env, work, evidence,
                   {"head": head, "matrix_source": matrix_source,
                    "witnesses": [*witnesses(sites), *(witness(site) for site, _ in focused.values())],
                    "h3c": {point: site["key"] for point, (site, _) in focused.items()}},
                   syn, ledger, h3c["warm"])
    h3c_requirements(h3c["warm"])
    report = compare(syn, sites)
    report["registrations"] = dict(Counter("exact-match" if match else "stale"
                                           for match in outcomes["warm"].values()))
    position_rows = report.pop("positions")
    with (evidence / "comparison.jsonl").open("w") as stream:
        for row in position_rows:
            if row["compiler"]:
                row["compiler"].pop("_origin", None)
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    report["timing_seconds"] = times
    report["warm_budget"] = "PASS" if times["warm"] <= 900 else "OVER"
    report["scope"] = "Callable identities, compiler re-export receipts, exact U3 calls and focused H3C evidence."
    report["h3c"] = {"positions": len(h3c["warm"]), "evidence_only": True,
                     "production_pg_085_088": "HOLD", "checks": "warm-h3c-checks.json"}
    dump(evidence / "report.json", report)
    print(json.dumps(report, indent=2), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a") as stream:
            stream.write("## H2 shadow evidence\n\n```json\n" + json.dumps(report, indent=2) + "\n```\n")




def source_cases():
    gateway = "bins/gateway/src/bootstrap.rs"
    roles = "bins/maintenance/src/roles.rs"
    member = "bins/maintenance/src/member.rs"
    guard = "bins/maintenance/src/bootstrap.rs"
    provider = "bins/private-worker/src/route_providers.rs"
    quota = "crates/adapters/src/postgres.rs"
    initial = '''        install_token_keys(self.token_keys).map_err(|_| {
            BootstrapError::new(
                "HUMAUX_GATEWAY_TOKEN_HMAC_KEY",
                "a different key set is already installed",
            )
        })?;'''
    pool = '''        let pool = RuntimeDbPool::connect_with(&self.pg_dsn, &self.pool_settings)
            .await
            .map_err(|_| BootstrapError::new("HUMAUX_GATEWAY_PG_DSN", "connection rejected"))?;'''
    quota_target = "postgres::commercial_write_quota"
    cases = [
        ("007-drop-named-wiring", "gateway", {"007": "resource_sink"}, gateway,
         "        let pool = Arc::new(pool);", "        let pool = Arc::new(pool);\n        std::hint::black_box(&pool);"),
        ("007-trap-connect-error", "gateway", {"007": "propagates_error"}, gateway, pool,
         pool.replace('.map_err(|_| BootstrapError::new("HUMAUX_GATEWAY_PG_DSN", "connection rejected"))?', '.expect("source control")')),
        ("007-second-connect", "gateway", {"007": "single_connection_site"}, gateway, pool,
         pool + "\n        drop(RuntimeDbPool::connect_with(&self.pg_dsn, &self.pool_settings).await);"),
        ("027-028-wrong-empty-arm", "gateway", {"027": "allowlist_branch", "028": "allowlist_branch"}, gateway,
         '        "" => RecipientAllowlist::allow_all(),', '        " " => RecipientAllowlist::allow_all(),'),
        ("028-bypass-configured-value", "gateway", {"028": "allowlist_branch"}, gateway,
         '        list => RecipientAllowlist::parse(Some(list)),', '        _ => RecipientAllowlist::parse(None),'),
        ("027-028-discard-enqueue-policy", "gateway", {"027": "login_sink", "028": "login_sink"}, gateway,
         '        allowlist,\n        humaux_application::session::SessionPolicy::from(&config.auth),',
         '        RecipientAllowlist::default(),\n        humaux_application::session::SessionPolicy::from(&config.auth),'),
        ("050-action-before-connect", "maintenance", {"050": "block_on_first"}, member,
         "    rt.block_on(async {\n", "    rt.block_on(async {\n        std::hint::black_box(());\n"),
        ("050-second-connect", "maintenance", {"050": "single_connection_site"}, member,
         "        let outcome = membership_admin::apply", "        drop(MaintenanceDbPool::connect(&dsn).await);\n        let outcome = membership_admin::apply"),
        ("050-pool-escapes", "maintenance", {"050": "resource_sink"}, member,
         "        let outcome = membership_admin::apply", "        std::hint::black_box(&pool);\n        let outcome = membership_admin::apply"),
        ("055-bypass-result-arm", "maintenance", {"055": "result_arm"}, roles,
         '''    let catalog = match maintenance {
        Err(missing) => Err(missing),
        Ok((dsn, _)) => {''',
         '''    let catalog = {
        let (dsn, _) = maintenance.map_err(Failure::Usage)?;
        {'''),
        ("055-discard-pool", "maintenance", {"055": "resource_sink"}, roles,
         "            Ok(role_hygiene::deploy_checks(pool, probe))", "            std::hint::black_box(&pool);\n            Ok(role_hygiene::deploy_checks(pool, probe))"),
        ("056-no-validation-propagation", "maintenance", {"056": "parameter_validation"}, roles,
         "    let placeholders = placeholders_from(args)?;\n    let rotated =", '    let placeholders = placeholders_from(args).unwrap_or_else(|_| panic!("source control"));\n    let rotated ='),
        ("056-pool-escapes", "maintenance", {"056": "resource_sink"}, roles,
         "    role_rotation::rotate(\n", "    std::hint::black_box(&pool);\n    role_rotation::rotate(\n"),
        ("068-nonconstructing-default", "private-worker", {"068": "static_default"}, "crates/adapters/src/byok/ssrf.rs",
         "            max_response_bytes: 4 * 1024 * 1024,", "            max_response_bytes: std::hint::black_box(4 * 1024 * 1024),"),
        ("068-policy-escapes-argument", "private-worker", {"068": "policy_slot"}, provider,
         "        let built: Arc<dyn UserReasoningProvider> = Arc::new(",
         "        let policy = ssrf::CustomEndpointPolicy::default();\n        let built: Arc<dyn UserReasoningProvider> = Arc::new(",
         "                ssrf::CustomEndpointPolicy::default(),", "                policy,"),
        ("077-swallow-install-error", "gateway", {"077": "propagates_error"}, gateway, initial,
         initial.replace("        install_token_keys", "        let _ = install_token_keys").removesuffix("?;") + ";"),
        ("077-install-after-pool", "gateway", {"077": "before_pool"}, gateway, initial, "",
         pool, pool + "\n" + initial),
        ("077-start-without-error-propagation", "gateway", {"077": "before_listener"}, "bins/gateway/src/main.rs",
         "    let mut runtime = bootstrap.build().await?;", '    let mut runtime = bootstrap.build().await.expect("source control");'),
        ("077-second-install", "gateway", {"077": "unique_compiled_install"}, gateway, initial,
         initial + '\n        let _ = install_token_keys(TokenKeys::new(vec![0x9d; 32], None).expect("source control"));'),
        ("078-080-borrow-producer-side-effect", "gateway", {p: "quota_constructor" for p in ("078", "079", "080")}, quota,
         "pub fn commercial_write_quota() -> &'static dyn QuotaReservationPort {", "pub fn commercial_write_quota() -> &'static dyn QuotaReservationPort {\n    std::hint::black_box(());"),
        ("085-088-and-assembly-other-self", "maintenance", {**{p: "guard_impl" for p in ("085", "086", "087", "088")},
         "serve-assembly": "concrete_guard", "retention-assembly": "concrete_guard"}, guard, r"\bMaintenanceGuard\b", "OtherMaintenanceGuard"),
        ("085-087-rebind-txn", "maintenance", {p: "mutable_argument" for p in ("085", "086", "087")}, guard,
         r"(?m)^(        provisioning::(?:install_maintenance_tenant|audit_maintenance_redrive|audit_retention_effect)\()", r"        let txn = &mut *txn;\n\1"),
        ("serve-concrete-return", "maintenance", {"serve-assembly": "application_port"}, guard,
         "-> impl MaintenanceServePort + '_ {", "-> MaintenanceServe<'_, MaintenanceGuard> {",
         "struct MaintenanceGuard;", "pub(super) struct MaintenanceGuard;"),
        ("retention-concrete-return", "maintenance", {"retention-assembly": "application_port"}, guard,
         "-> impl PartitionRetentionPort<Error = MaintenanceError> {", "-> PartitionRetention<MaintenanceGuard> {",
         "struct MaintenanceGuard;", "pub(super) struct MaintenanceGuard;"),
        ("099-read-escapes-deploy-input", "maintenance", {"099": "deploy_use"}, roles,
         "    probed.extend(superuser.clone());", "    probed.extend(superuser.clone());\n    std::hint::black_box(&superuser);"),
        ("100-trap-parser-failure", "maintenance", {"100": "propagates_error"}, roles,
         '''.ok_or_else(|| {
                Failure::Usage(format!("{MAINTENANCE_DSN}: not a PostgreSQL URL"))
            })?;''', '.expect("source control");'),
        ("100-parser-value-escapes", "maintenance", {"100": "probe_sink"}, roles,
         "            Ok(role_hygiene::deploy_checks(pool, probe))", "            std::hint::black_box(&probe);\n            Ok(role_hygiene::deploy_checks(pool, probe))"),
        ("102-wrong-derived-source", "maintenance", {"102": "derived_success"}, roles,
         "                .map(|dsn| (dsn, DERIVED_SOURCE))", '                .map(|dsn| (dsn, "env"))'),
        ("102-extra-rotation-caller", "maintenance", {"102": "single_deploy_caller"}, roles,
         "    let create_missing = args.0", "    let _ = maintenance_dsn(|_| None);\n    let create_missing = args.0"),
    ]
    return cases



def source_type_cases():
    roles = "bins/maintenance/src/roles.rs"
    hygiene = "crates/adapters/src/role_hygiene.rs"
    quota = "crates/adapters/src/postgres.rs"
    email = "crates/adapters/src/email/mod.rs"
    gateway = "bins/gateway/src/bootstrap.rs"
    retrieve = "crates/adapters/src/retrieve.rs"
    return [
        ("027-028-wrong-concrete-value", "gateway", {p: "allowlist_value" for p in ("027", "028")},
         (email, gateway),
         "pub fn allow_all() -> Self {\n        Self(None)", "pub fn allow_all() -> Box<Self> {\n        Box::new(Self(None))",
         "pub fn parse(setting: Option<&str>) -> Self {", "pub fn parse(setting: Option<&str>) -> Box<Self> {",
         "            Some(csv) => Self::only(csv.split(',')),", "            Some(csv) => Box::new(Self::only(csv.split(','))),",
         "        allowlist,\n        humaux_application::session::SessionPolicy::from(&config.auth),",
         "        *allowlist,\n        humaux_application::session::SessionPolicy::from(&config.auth),"),
        ("077-wrong-result-success-type", "gateway", {"077": "unit_result"}, retrieve,
         "pub fn install_token_keys(keys: TokenKeys) -> Result<(), &'static str>", "pub fn install_token_keys(keys: TokenKeys) -> Result<bool, &'static str>",
         "        None => Ok(()),\n        Some(keys) if installed.same_keys(&keys) => Ok(()),",
         "        None => Ok(true),\n        Some(keys) if installed.same_keys(&keys) => Ok(false),"),
        ("077-listener-before-startup", "gateway", {"077": "before_listener"}, "bins/gateway/src/main.rs",
         "    let mut runtime = bootstrap.build().await?;",
         "    let listener = tokio::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).await?;\n    let mut runtime = bootstrap.build().await?;",
         "    let listener = tokio::net::TcpListener::bind(runtime.bind_addr()).await?;", ""),
        ("078-080-concrete-borrow", "gateway", {p: "quota_reference" for p in ("078", "079", "080")}, quota,
         "pub fn commercial_write_quota() -> &'static dyn QuotaReservationPort", "pub fn commercial_write_quota() -> &'static impl QuotaReservationPort"),
        ("099-boxed-user", "maintenance", {"099": "optional_user"}, (hygiene, roles),
         "pub fn dsn_user(dsn: &str) -> Option<String>", "pub fn dsn_user(dsn: &str) -> Option<Box<str>>",
         "        .map(|o| o.get_username().to_owned())", "        .map(|o| Box::<str>::from(o.get_username()))",
         "    probed.extend(superuser.clone());", "    probed.extend(superuser.as_ref().map(ToString::to_string));"),
        ("100-boxed-probe", "maintenance", {"100": "probe_options"}, (hygiene, roles),
         "pub fn probe_options(dsn: &str) -> Option<PgConnectOptions> {\n    dsn.parse().ok()", 
         "pub fn probe_options(dsn: &str) -> Option<Box<PgConnectOptions>> {\n    dsn.parse().ok().map(Box::new)",
         "            Ok(role_hygiene::deploy_checks(pool, probe))", "            Ok(role_hygiene::deploy_checks(pool, *probe))"),
        ("102-boxed-dsn", "maintenance", {"102": "optional_dsn"}, (hygiene, roles),
         "pub fn role_dsn(dsn: &str, role: &str, password: &str) -> Option<String>", 
         "pub fn role_dsn(dsn: &str, role: &str, password: &str) -> Option<Box<str>>",
         '    Some(format!("{scheme}://{role}:{encoded}@{host}{tail}"))',
         '    Some(format!("{scheme}://{role}:{encoded}@{host}{tail}").into_boxed_str())',
         "                .map(|dsn| (dsn, DERIVED_SOURCE))", "                .map(|dsn| (String::from(dsn), DERIVED_SOURCE))"),
    ]



def source_role_cases():
    postgres = "crates/adapters/src/postgres.rs"
    gateway = "bins/gateway/src/bootstrap.rs"
    member = "bins/maintenance/src/member.rs"
    roles = "bins/maintenance/src/roles.rs"
    boot = "bins/maintenance/src/bootstrap.rs"
    cli = "bins/maintenance/src/main.rs"
    projection = "bins/maintenance/src/projection_serve/bootstrap.rs"
    drill = "bins/maintenance/src/drill.rs"
    maintenance_fn = """    pub async fn connect(dsn: &str) -> Result<Self, PoolInitError> {
        connect_checked(dsn, ROLE_MAINTENANCE, None).await.map(Self)
    }"""
    migrator_fn = """    pub async fn connect(dsn: &str) -> Result<Self, PoolInitError> {
        const EXPECTED: &str"""
    return [
        ("007-boxed-pool-result", "gateway", {"007": "instantiated_pool"}, (postgres, gateway),
         """    pub async fn connect_with(dsn: &str, settings: &PoolSettings) -> Result<Self, PoolInitError> {
        connect_checked(dsn, ROLE_GATEWAY, Some(settings))
            .await
            .map(Self)
    }""",
         """    pub async fn connect_with(dsn: &str, settings: &PoolSettings) -> Result<Box<Self>, PoolInitError> {
        connect_checked(dsn, ROLE_GATEWAY, Some(settings))
            .await
            .map(|pool| Box::new(Self(pool)))
    }""",
         "        let pool = Arc::new(pool);", "        let pool = Arc::new(*pool);"),
        ("050-055-boxed-pool-result", "maintenance", {"050": "instantiated_pool", "055": "instantiated_pool"},
         (postgres, roles, boot, cli, projection, drill, member),
         maintenance_fn, maintenance_fn.replace("Result<Self,", "Result<Box<Self>,").replace(".map(Self)", ".map(|pool| Box::new(Self(pool)))"),
         "            Ok(role_hygiene::deploy_checks(pool, probe))", "            Ok(role_hygiene::deploy_checks(*pool, probe))",
         '.map_err(|e| crate::Failure::Infra(format!("connect {PG_DSN}: {e}")))', '.map(|pool| *pool)\n        .map_err(|e| crate::Failure::Infra(format!("connect {PG_DSN}: {e}")))',
         '.map_err(|e| Failure::Infra(format!("connect HUMAUX_MAINTENANCE_PG_DSN: {e}")))\n}', '.map(|pool| *pool)\n        .map_err(|e| Failure::Infra(format!("connect HUMAUX_MAINTENANCE_PG_DSN: {e}")))\n}',
         '.map_err(|e| format!("maintenance pool: {e:?}"))', '.map(|pool| *pool)\n        .map_err(|e| format!("maintenance pool: {e:?}"))',
         """                Ok(pool) => break pool,
                Err(e) if started.elapsed() >= self.timeout""", """                Ok(pool) => break *pool,
                Err(e) if started.elapsed() >= self.timeout""",
         "membership_admin::apply(&pool, tenant_id", "membership_admin::apply(&*pool, tenant_id"),
        ("056-boxed-pool-result", "maintenance", {"056": "instantiated_pool"}, (postgres, roles),
         migrator_fn, migrator_fn.replace("Result<Self,", "Result<Box<Self>,"),
         """        Ok(Self(pool))
    }

    /// `adapters::role_hygiene`""", """        Ok(Box::new(Self(pool)))
    }

    /// `adapters::role_hygiene`""",
         "        Ok(Self(migrator))", "        Ok(Self(*migrator))",
         "    role_rotation::rotate(\n        &pool,", "    role_rotation::rotate(\n        &*pool,"),
        ("050-trap-connect-error", "maintenance", {"050": "propagates_error"}, member,
         '.map_err(|e| format!("cannot connect to ${MAINTENANCE_DSN_ENV}: {e}"))?;', '.expect("source control");'),
        ("055-trap-connect-error", "maintenance", {"055": "propagates_error"}, roles,
         '.map_err(|e| Failure::Infra(format!("connect {MAINTENANCE_DSN}: {e}")))?;', '.unwrap_or_else(|_| panic!("source control"));'),
        ("056-trap-connect-error", "maintenance", {"056": "propagates_error"}, roles,
         '.map_err(|e| Failure::Infra(format!("connect HUMAUX_MIGRATOR_PG_DSN: {e}")))?;', '.unwrap_or_else(|_| panic!("source control"));'),
        ("055-second-connect", "maintenance", {"055": "single_connection_site"}, roles,
         "            Ok(role_hygiene::deploy_checks(pool, probe))",
         "            drop(MaintenanceDbPool::connect(&dsn).await);\n            Ok(role_hygiene::deploy_checks(pool, probe))"),
        ("056-second-connect", "maintenance", {"056": "single_connection_site"}, roles,
         "    let pairs: Vec<RoleCredential<'_>>", "    drop(MigratorDbPool::connect(&dsn).await);\n    let pairs: Vec<RoleCredential<'_>>"),
    ]



def source_python_checks(actual, rows):
    focused = {point: (site, h3c_checks(site["compiler"])) for point, site in actual.items()}
    if "077" in focused:
        install_site, install_checks = focused["077"]
        install = install_site["compiler"]["native"]
        connect = focused["007"][0]["compiler"]["native"]
        install_checks["before_pool"] = (install[0] == connect[0] and install[88] == connect[88] != "-"
                                          and int(install[89]) < int(connect[89]))
        install_checks["unique_compiled_install"] = sum(
            row["kind"] == "call" and not row["from_expansion"]
            and row["registration_symbol"] == "humaux_adapters::retrieve::install_token_keys" for row in rows
        ) == 1
        def startup(spelling, kind, line, column, selected):
            return [row["native"] for row in rows if row["kind"] == kind and row["spelling"] == spelling
                    and row["span"] == {"file": "bins/gateway/src/main.rs", "line": line, "column": column}
                    and not row["from_expansion"] and (row["selected"] or {}).get("path") == selected]
        builds = startup("build", "method", 161, 33, "humaux_gateway::bootstrap::GatewayBootstrap::build")
        listeners = startup("tokio::net::TcpListener::bind", "call", 184, 20, "tokio::net::TcpListener::bind")
        install_checks["before_listener"] = (len(builds) == len(listeners) == 1 and
            builds[0][0] == listeners[0][0] and builds[0][88] == listeners[0][88] != "-"
            and int(builds[0][89]) < int(listeners[0][89]))
    if "102" in focused:
        callers = [row for row in rows if row["registration_symbol"] == "humaux_maintenance::roles::maintenance_dsn"]
        focused["102"][1]["single_deploy_caller"] = (len(callers) == 1 and callers[0]["kind"] == "call"
            and not callers[0]["from_expansion"] and callers[0].get("observer_key") == [
                "bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s6.c0.n1", "call"])
    for point in set(focused) & {"007", "050", "055", "056"}:
        site, checks = focused[point]
        call = site["compiler"]
        following = [row for row in rows if row["kind"] == "call" and not row["from_expansion"]
                     and row["unit"] == call["unit"] and row["native"][0] == call["native"][0]]
        checks["single_connection_site"] = sum(row["registration_symbol"] == call["registration_symbol"] for row in following) == 1
        if point == "056":
            checked = {row["registration_symbol"] for row in following
                       if row["native"][88] == call["native"][88] != "-" and int(row["native"][89]) < int(call["native"][89])}
            checks["parameter_validation"] = {
                "humaux_application::role_rotation::rotation_targets", "humaux_application::role_rotation::prepare_passwords",
                "humaux_maintenance::roles::placeholders_from",
            } <= checked
    return focused


def source_controls(evidence):
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ["GITHUB_REF"].startswith("refs/heads/ci/h3c-source-")
    work = evidence.parent / "h2-work"
    work.mkdir()
    evidence.mkdir()
    harness_head = output(["git", "rev-parse", "HEAD"]).strip()
    head = "86d7de8d1d43e4d70ba1910c3489737f990acf97"
    parent = output(["git", "cat-file", "-p", harness_head]).splitlines()[1]
    assert parent == f"parent {head}", parent
    run(["git", "fetch", "--no-tags", "--depth=1", "origin", head])
    run(["git", "diff", "--quiet", "HEAD", "--"])
    assert output(["git", "diff", "--name-only", head, harness_head]).splitlines() == ["xtask/tests/gate_h2/shadow.py"]
    run(["git", "switch", "--detach", head])
    matrix_source = (ROOT / "deploy/release/matrix.toml").read_text()
    matrix = tomllib.loads(matrix_source)
    assert matrix["default_features"] and not matrix["features"]
    rustc = ["rustc", NIGHTLY]
    version = output([*rustc, "-vV"])
    assert f'host: {matrix["target"]}\n' in version and "137d1d49458b73b7b85d2c1599d8730886d65e47" in version
    dump(evidence / "source-pin.json", {"head": head, "harness_head": harness_head, "compiler": version, "matrix": matrix})
    lib = Path(output([*rustc, "--print", "sysroot"]).strip()) / "lib"
    driver = work / "h2-driver"
    source = work / "driver.rs"
    shutil.copyfile(HERE / "driver.rs.in", source)
    run([*rustc, "--edition=2024", "-L", f"native={lib}", "-C", f"link-arg=-Wl,-rpath,{lib}", source, "-o", driver])
    stable_target = work / "stable"
    run(["cargo", STABLE, "fetch", "--locked", "--target", matrix["target"]])
    run(["cargo", STABLE, "build", "--locked", "--quiet", "-p", "xtask"], env={**os.environ, "CARGO_TARGET_DIR": str(stable_target)})
    observer = [stable_target / "debug/xtask", "architecture-check", "--direction-observe-h2"]
    packages = json.loads(output(["cargo", NIGHTLY, "metadata", "--locked", "--no-deps", "--format-version", "1"]))["packages"]
    targets = {(t["src_path"], t["name"].replace("-", "_")): t for p in packages for t in p["targets"]}
    roles = tomllib.loads((ROOT / "docs/architecture/modules.toml").read_text())

    def role(span):
        if span:
            file = span["file"]
            pieces = file.split("/")
            if len(pieces) > 2 and pieces[0] in {"bins", "crates"}:
                return roles["direction_file"].get(file, roles["direction_package"].get(pieces[1]))
        return None

    def repoint(sites, point, changed_self=False):
        file, item, profile, _, _, _ = H3C_SITES[point]
        if changed_self:
            item = item.replace("::MaintenanceGuard::", "::OtherMaintenanceGuard::")
        matching = [entry for key, entry in sites.items() if key[:3] == (file, item, profile)
                    and entry.get("compiler", {}).get("registration_symbol") == f"humaux_adapters::{H3C_TARGETS[point]}"
                    and key[4] == "call"]
        assert matching, (point, item, "missing actual source-compiled candidate")
        return min(matching, key=lambda entry: entry["start"])

    def probe(name, package, wanted, revision, changed_self=False):
        warm = work / "warm"
        if warm.exists():
            shutil.rmtree(warm)
        warm.mkdir()
        for filename in ("driver-receipts.tsv", "driver-receipts.sha256"):
            (work / filename).unlink(missing_ok=True)
        release_env = {**os.environ, "RUSTC_WORKSPACE_WRAPPER": str(driver), "CARGO_INCREMENTAL": "0",
                       "CARGO_TARGET_DIR": str(work / "release"), "CARGO_PROFILE_DEV_DEBUG_ASSERTIONS": "false",
                       "CARGO_PROFILE_DEV_OVERFLOW_CHECKS": "false", "H2_RAW": str(warm)}
        selected = ["-p", f"humaux-{package}", "-p", "humaux-adapters"]
        release = ["cargo", NIGHTLY, "check", "--locked", "--lib", "--bins", "--target", matrix["target"], *selected]
        run(["cargo", NIGHTLY, "clean", "--locked", *selected], env=release_env)
        run(["cargo", NIGHTLY, "clean", "--locked", "--target", matrix["target"], *selected], env=release_env)
        with (evidence / f"{name}-compile.log").open("w") as log:
            result = subprocess.run(release, env=release_env, stdout=log, stderr=subprocess.STDOUT)
        assert result.returncode == 0, (name, "source mutant did not compile")
        units, rows = extract(warm, role, include_origin=True)
        scan = output(observer)
        sites, _ = compiler_sites(scan, rows, targets)
        points = set(wanted)
        if "077" in points:
            points.add("007")
        for point in points:
            file, item, profile, *_ = H3C_SITES[point]
            target_symbol = f"humaux_adapters::{H3C_TARGETS[point]}"
            details = {"units": units, "row_count": len(rows), "site_count": len(sites),
                       "point": [file, item, profile, target_symbol],
                       "rows": [[row["span"], row["owner"], row["unit"], row["registration_symbol"]]
                                for row in rows if (row["span"] or {}).get("file") == file and
                                row["registration_symbol"] == target_symbol],
                       "sites": [[key, entry["start"], entry.get("compiler", {}).get("registration_symbol")]
                                 for key, entry in sites.items() if key[:2] == (file, item)]}
            dump(evidence / f"{name}-diagnostic.json", details)
            print("SOURCE DIAGNOSTIC", json.dumps({**details, "sites": details["sites"][:45]}), flush=True)
        actual = {point: repoint(sites, point, changed_self) for point in sorted(points)}
        run([driver, "--seal-h2-job"])
        dump(work / "compiler-proof.json", {"head": revision, "matrix_source": matrix_source,
             "witnesses": [witness(site) for site in actual.values()],
             "h3c": {point: site["key"] for point, site in actual.items()}})
        observed = output([*observer, "--job"])
        assert "compiler-proof-rejected\t" not in observed, next((line for line in observed.splitlines() if line.startswith("compiler-proof-rejected")), "")
        report, = (json.loads(line.split("\t", 1)[1]) for line in observed.splitlines() if line.startswith("compiler-h3c\t"))
        python = source_python_checks(actual, rows)
        assert report == {point: [site["key"], checks] for point, (site, checks) in python.items()}, (name, python.keys())
        dump(evidence / f"{name}-native.json", {"head": revision, "units": units, "report": report,
             "driver_sha256": (work / "driver-receipts.sha256").read_text().strip(),
             "witnesses": [witness(site) for site in actual.values()]})
        return {point: report[point][1] for point in wanted}

    cases = [case for case in source_cases() if case[0] == "099-read-escapes-deploy-input"]
    probe("diagnostic-clean", "maintenance", {"099": "deploy_use"}, head)
    reports = []
    for name, package, wanted, file, *replacements in cases:
        files = (file,) if isinstance(file, str) else file
        edited = {file: (ROOT / file).read_text() for file in files}
        for before, after in zip(replacements[::2], replacements[1::2], strict=True):
            if before.startswith((r"\b", "(?m)")):
                owners = [file for file, text in edited.items() if re.search(before, text)]
                assert len(owners) == 1, (name, owners)
                source = owners[0]
                edited[source], count = re.subn(before, after, edited[source])
                assert count in {3, 4}, (name, count)
            else:
                owners = [file for file, text in edited.items() if before in text]
                assert len(owners) == 1 and edited[owners[0]].count(before) == 1, (name, before, owners)
                source = owners[0]
                edited[source] = edited[source].replace(before, after)
        for file, source in edited.items():
            (ROOT / file).write_text(source)
        run(["git", "add", "--", *files])
        patch = output(["git", "diff", "--cached", "--", *files])
        assert patch
        (evidence / f"{name}.patch").write_text(patch)
        try:
            run(["git", "-c", "user.name=H3C CI", "-c", "user.email=h3c@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", name])
            revision = output(["git", "rev-parse", "HEAD"]).strip()
            checks = probe(name, package, wanted, revision, name == "085-088-and-assembly-other-self")
            assert all(checks[point].get(fact) is False for point, fact in wanted.items()), (name, wanted, checks)
            report = {"case": name, "package": package, "red_head": revision, "required_false": wanted,
                      "patch_sha256": sha256(patch.encode()).hexdigest(), "first_red": checks}
            print(f"SOURCE FIRST RED {name}: {wanted}", flush=True)
            reports.append(report)
        except Exception as error:
            print(f"SOURCE CONTROL ERROR {name}: {error}", flush=True)
            reports.append({"case": name, "error": str(error), "required_false": wanted})
        finally:
            run(["git", "restore", "--source", head, "--staged", "--worktree", "--", *files])
            run(["git", "reset", "--soft", head])
        dump(evidence / "source-results.json", reports)
    for package in sorted({case[1] for case in cases}):
        relevant = [r for r in reports if r.get("package") == package]
        wanted = {point: fact for r in relevant for point, fact in r["required_false"].items()}
        if not wanted:
            continue
        checks = probe(f"restored-{package}", package, wanted, head)
        for report in relevant:
            assert all(checks[point].get(fact) is True for point, fact in report["required_false"].items()), (report, checks)
            report["restored_green"] = head
            print(f'SOURCE RESTORED GREEN {report["case"]}: {report["required_false"]}', flush=True)
        dump(evidence / "source-results.json", reports)
    run(["git", "diff", "--quiet", "HEAD", "--"])
    assert all("restored_green" in report for report in reports), reports

if __name__ == "__main__":
    if sys.argv[1] == "verify-fixture":
        fixture_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-coverage":
        coverage_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3":
        h3_fixture_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3b":
        h3b_fixture_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-snapshot":
        snapshot_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3c":
        h3c_position(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3c-async":
        h3c_async_check(json.load(sys.stdin))
    else:
        assert sys.argv[1] == "run"
        source_controls(Path(sys.argv[2]).resolve())
