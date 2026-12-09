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
from tempfile import TemporaryDirectory
import time
import tomllib


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NIGHTLY = "+nightly-2026-11-23"
STABLE = "+1.100.0"
BASELINE = {
    "registrations": [
        ["bins/admin/src/mechanism.rs","mechanism::connect_pool","humaux-admin/bin []","body.s3.c0.n1","call"],
        ["bins/consolidation-worker/src/bootstrap.rs","bootstrap::connect_pool","humaux-consolidation-worker/bin []","body.s3.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::policy_facts","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::record","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::reserve","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::GuardPersistence::settle","humaux_gateway/lib []","body.s1.c0.n1","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::build_semantic_recall_runtime","humaux_gateway/lib []","body.s6.c0.n2","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::build_semantic_recall_runtime","humaux_gateway/lib []","body.s7.s1.c1.n3","call"],
        ["bins/gateway/src/bootstrap.rs","bootstrap::build_semantic_recall_runtime","humaux_gateway/lib []","body.s9.c0.n2","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::DrillTarget::closed_pass","humaux-maintenance/bin []","body.s2.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::Qdrant::activation_port","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::drill_target","humaux-maintenance/bin []","body.s1.c0.n2","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::drill_tenant_catalog","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::maintenance_serve","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::partition_retention","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::qdrant","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/bootstrap.rs","bootstrap::reasoning_routes","humaux-maintenance/bin []","body.s1.c0.n1","call"],
        ["bins/maintenance/src/rebuild_cli.rs","rebuild_cli::wiring","humaux-maintenance/bin []","body.s3.c0.n2","call"],
        ["bins/maintenance/src/serve.rs","serve::connect_pool","humaux-maintenance/bin []","body.s3.c0.n1","call"],
        ["bins/private-worker/src/bootstrap.rs","bootstrap::dns_resolver","humaux_private_worker/lib []","body.s1.c0.n1","call"],
        ["bins/private-worker/src/bootstrap.rs","bootstrap::reasoner_config","humaux_private_worker/lib []","body.s1.c0.n1","call"],
        ["bins/private-worker/src/main.rs","connect_pool","humaux-private-worker/bin []","body.s3.c0.n1","call"],
        ["bins/private-worker/src/route_providers.rs","route_providers::RouteProviders::provider_for","humaux_private_worker/lib []","body.s9.c0.n3","call"],
        ["bins/public-worker/src/main.rs","connect_pool","humaux-public-worker/bin []","body.s3.c0.n1","call"],
        ["bins/retrieval-worker/src/main.rs","connect_pool","humaux-retrieval-worker/bin []","body.s2.c0.n1","call"],
        ["bins/retrieval-worker/src/main.rs","rpc_mode::run","humaux-retrieval-worker/bin []","body.s14.c0.n2","call"],
        ["bins/retrieval-worker/src/main.rs","rpc_mode::run","humaux-retrieval-worker/bin []","body.s7.c0.n1","call"],
    ],
}
CALLABLE_IDENTITY = (
    "span", "span_end", "expansion_span", "from_expansion", "owner", "kind", "spelling",
    "unit", "declared", "selected", "source_role", "target_role", "qualified_trait", "unresolved",
)
NATIVE_WIDTH = 99
IMMEDIATE = {"option-and-then", "runtime-block-on"}
H3D_PORTS = {
    "humaux_gateway::retrieval_embedding_client::GatewayRetrievalEmbeddingClient::new":
        "humaux_application::retrieval_embedding_port::RetrievalEmbeddingPort",
    "humaux_gateway::rerank_client::GatewayRerankClient::new":
        "humaux_application::recall_read::RerankPort",
    "humaux_gateway::cached_embedding::CachedEmbeddingPort::new":
        "humaux_application::retrieval_embedding_port::RetrievalEmbeddingPort",
}
H3D_FIXTURE_PORTS = {"h3d_fixture::outbound::resource": "h3d_fixture::application::Port"}

# Exact production positions from DENY-REG-A's h3-admission-audit.tsv and H2 artifact 15184848790.
H3C_SITES = {
    "007": ("bins/gateway/src/bootstrap.rs", "bootstrap::GatewayBootstrap::build", "humaux_gateway/lib []", "body.s3.c0.n1", 610, 20),
    "027": ("bins/gateway/src/bootstrap.rs", "bootstrap::passwordless_login_port", "humaux_gateway/lib []", "body.s1.c0.n1", 2661, 15),
    "028": ("bins/gateway/src/bootstrap.rs", "bootstrap::passwordless_login_port", "humaux_gateway/lib []", "body.s1.c0.n2", 2662, 17),
    "050": ("bins/maintenance/src/member.rs", "member::run_inner", "humaux_maintenance/lib []", "body.s12.s1.c1.n1", 113, 20),
    "055": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s8.s2.c0.n1", 198, 24),
    "056": ("bins/maintenance/src/roles.rs", "roles::rotate", "humaux-maintenance/bin []", "body.s8.c0.n1", 113, 16),
    "068": ("bins/private-worker/src/route_providers.rs", "route_providers::RouteProviders::provider_for", "humaux_private_worker/lib []", "body.s9.c0.n3", 435, 17),
    "077": ("bins/gateway/src/bootstrap.rs", "bootstrap::GatewayBootstrap::build", "humaux_gateway/lib []", "body.s2.c0.n1", 603, 9),
    "078": ("bins/gateway/src/bootstrap.rs", "bootstrap::NoteStoreFactory::create", "humaux_gateway/lib []", "body.s1.c0.n2", 2751, 13),
    "079": ("bins/gateway/src/bootstrap.rs", "bootstrap::RememberStoreFactory::create", "humaux_gateway/lib []", "body.s1.c0.n2", 2740, 72),
    "080": ("bins/gateway/src/bootstrap.rs", "bootstrap::lifecycle_store", "humaux_gateway/lib []", "body.s1.c0.n2", 2993, 9),
    "085": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::audit_redrive", "humaux-maintenance/bin []", "body.s2.c0.n1", 151, 9),
    "086": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::audit_retention", "humaux-maintenance/bin []", "body.s1.c0.n1", 165, 9),
    "087": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::install_tenant", "humaux-maintenance/bin []", "body.s1.c0.n1", 124, 9),
    "088": ("bins/maintenance/src/bootstrap.rs", "bootstrap::MaintenanceGuard::require_retention_admin", "humaux-maintenance/bin []", "body.s1.c0.n1", 133, 9),
    "099": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s2.c1.n1", 184, 25),
    "100": ("bins/maintenance/src/roles.rs", "roles::deploy_check", "humaux-maintenance/bin []", "body.s8.s1.c0.n1", 194, 25),
    "102": ("bins/maintenance/src/roles.rs", "roles::maintenance_dsn", "humaux-maintenance/bin []", "body.s4.s1.c0.n1", 160, 13),
    "serve-assembly": ("bins/maintenance/src/bootstrap.rs", "bootstrap::maintenance_serve", "humaux-maintenance/bin []", "body.s1.c0.n1", 63, 5),
    "retention-assembly": ("bins/maintenance/src/bootstrap.rs", "bootstrap::partition_retention", "humaux-maintenance/bin []", "body.s1.c0.n1", 85, 5),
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
    "maintenance_repo::resident_port", "maintenance_repo::retention_port",
), strict=True))
H3C_FACTORY_TYPES = {
    "humaux_adapters::maintenance_repo::resident_port": "humaux_adapters::maintenance_repo::MaintenanceServe",
    "humaux_adapters::maintenance_repo::retention_port": "humaux_adapters::maintenance_repo::PartitionRetention",
}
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


def i888_report(origins, root):
    counts = Counter()
    evidence = set()
    transaction_origins = set()

    def point(raw):
        if raw == "-":
            return ("", 0, 0)
        file, line, column = raw.rsplit(":", 2)
        return (file.removeprefix(f"{root}/"), int(line), int(column))

    for origin in origins:
        unit = origin.split("\t", 5)
        if len(unit) != 6 or not unit[5].startswith("i888-position\t"):
            continue
        _, start, target, definition, kind, resolution, field, receiver, owner, begin, origin = unit[5].split("\t")
        site = point(start)
        if not site[0].startswith(("bins/", "crates/")):
            continue
        key = (*site, target, point(definition))
        counts[key] += 1
        if kind != "callable":
            evidence.add((key, kind, resolution, field, point(receiver), owner))
        if kind == "transaction" and field != "-":
            start = point(origin)
            assert begin != "-" and start[1] > 0, "missing transaction origin"
            transaction_origins.add((key, begin, start))
    return {
        "before": sum(counts.values()), "after": len(counts),
        "before_minus_after": [(key, n - 1) for key, n in sorted(counts.items()) if n > 1],
        "after_minus_before": [], "evidence": sorted(evidence),
        "transaction_denials": sorted({key for key, kind, _, field, _, _ in evidence
                                       if kind == "transaction" and field == "-"}),
        "transaction_origins": sorted(transaction_origins),
    }


def i888_check(report, check):
    evidence = report["evidence"]
    if check == "definitions":
        methods = [key for key, kind, resolution, *_ in evidence
                   if kind == "associated-call" and resolution == "selected" and key[3].startswith("i888::")]
        assert len(methods) == 4 and {key[3] for key in methods} == {
            "i888::left::{impl#0}::new", "i888::right::{impl#0}::new"
        }, "same-named constructors lost their distinct compiler definitions"
        assert len({tuple(key[4]) for key in methods}) == 2, methods
        literals = [key for key, kind, resolution, *_ in evidence
                    if kind == "constructor" and resolution == "selected" and key[3] == "i888::Record"]
        assert len(literals) == 2 and literals[0][4] == literals[1][4], literals
    elif check == "positions":
        repeated = [key for key, removed in report["before_minus_after"]
                    if key[3] == "i888::left::{impl#0}::new" and removed == 1]
        assert len(repeated) == 3 and len({tuple(key[:3]) for key in repeated}) == 3, (
            "two columns must survive repeated compiler positions"
        )
        assert len({key[1] for key in repeated}) == 2, repeated
        assert report["before"] == 2 * report["after"], report
    else:
        assert check == "transactions"
        bindings = {owner.rsplit("::", 1)[-1]: (key, field, receiver)
                    for key, kind, _, field, receiver, owner in evidence if kind == "transaction"}
        assert set(bindings) in ({"original_receiver"},
                                 {"original_receiver", "wrong_field", "shadowed_receiver", "reassigned_field"}), (
            "missing compiler transaction controls"
        )
        key, field, receiver = bindings.pop("original_receiver")
        denied = report.get("transaction_denials", [key for key, field, _ in bindings.values() if field == "-"])
        assert field == "i888::Exchange::txn" and receiver[1] > 0 and key not in denied, (
            "original receiver needs a field binding"
        )
        if "transaction_origins" in report:
            (begin, source), = [(begin, source) for site, begin, source in report["transaction_origins"] if site == key]
            assert begin.startswith("sqlx_core::pool::") and begin.endswith("::begin") and source[0] == key[0]
        assert all(field == "-" and not receiver[1] and key in denied for key, field, receiver in bindings.values()), (
            "another field, shadowed receiver or reassigned field acquired transaction evidence"
        )


def i888_origins(raw):
    for receipt in sorted(raw.glob("*.tsv")):
        *rows, footer = receipt.read_text().splitlines()
        tag, unit = footer.split("\t", 1)
        assert tag == "unit", receipt
        for row in rows:
            if row.startswith("i888-position\t"):
                yield f"{unit}\t{row}"


def i888_fixture(work, evidence, driver, cargo):
    root = work / "i888-fixture"
    source = root / "crates/i888/src/lib.rs"
    source.parent.mkdir(parents=True)
    original = (HERE / "fixture/i888.rs.in").read_text()
    (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/i888"]\nresolver = "3"\n')
    (source.parent.parent / "Cargo.toml").write_text(
        '[package]\nname = "i888"\nversion = "0.0.0"\nedition = "2024"\n'
        '[features]\nfirst = []\nsecond = []\n'
        '[dependencies]\nsqlx = { version = "=0.8.6", default-features = false, features = ["postgres"] }\n'
    )
    shutil.copyfile(ROOT / "Cargo.lock", root / "Cargo.lock")
    env = {**os.environ, "CARGO_TARGET_DIR": str(work / "i888-target"),
           "RUSTC_WORKSPACE_WRAPPER": str(driver)}

    def compile_fixture(case, text):
        source.write_text(text)
        origins = []
        for profile in ("first", "second"):
            raw = root / case / profile
            raw.mkdir(parents=True)
            run([*cargo, "check", "--offline", "--features", profile], cwd=root, env={**env, "H2_RAW": str(raw)})
            origins.extend(i888_origins(raw))
        return i888_report(origins, root)

    report = compile_fixture("green", original)
    dump(evidence / "i888-fixture.json", report)
    door = "        read_effective_entitlements_in_txn(&mut self.txn);"
    for case, check, before, after, expected in (
        ("definitions", "definitions", "use right::Port", "use left::Port",
         "same-named constructors lost their distinct compiler definitions"),
        ("positions", "positions", "left::Port::new(), left::Port::new()", "left::Port::new()",
         "two columns must survive repeated compiler positions"),
        ("transactions", "transactions", "in_txn(&mut self.txn)", "in_txn(&mut self.other)",
         "original receiver needs a field binding"),
        ("transactions-swap", "transactions", door,
         "        std::mem::swap(&mut self.txn, &mut self.other);\n" + door,
         "original receiver needs a field binding"),
        ("transactions-helper", "transactions", door,
         "        let slot = &mut self.txn;\n"
         "        replace_slot(slot, _replacement);\n" + door,
         "original receiver needs a field binding"),
        ("transactions-connections", "transactions", door,
         "        std::mem::swap(&mut *self.txn, &mut *self.other);\n" + door,
         "original receiver needs a field binding"),
        ("transactions-ambiguous-begin", "transactions", "let txn = pool.begin().await?;",
         "let txn = if _alternate { pool.begin().await? } else { pool.begin().await? };",
         "original receiver needs a field binding"),
    ):
        assert before in original, check
        changed = original.replace(before, after, 1)
        fault = compile_fixture(case, changed)
        if case.startswith("transactions-"):
            _, = (key for key, kind, _, _, _, owner in fault["evidence"]
                  if kind == "transaction" and owner.endswith("::original_receiver")
                  and key in fault["transaction_denials"])
        (evidence / f"i888-{case}-source.patch").write_text("".join(unified_diff(
            original.splitlines(keepends=True), changed.splitlines(keepends=True),
            fromfile="green/lib.rs", tofile=f"{case}/lib.rs",
        )))
        first_red(evidence, f"i888-{case}", "verify-i888", {"report": report, "check": check},
                  {"report": fault, "check": check}, expected)
    source.write_text(original)
    for check in ("definitions", "positions", "transactions"):
        run([sys.executable, HERE / "shadow.py", "verify-i888"],
            input=json.dumps({"report": report, "check": check}))
    legacy_report = {key: value for key, value in report.items() if key != "transaction_denials"}
    run([sys.executable, HERE / "shadow.py", "verify-i888"],
        input=json.dumps({"report": legacy_report, "check": "transactions"}))
    (evidence / "i888-fixture-green.log").write_text("verify-i888 JSON EXIT=0: definitions, positions, transactions\n")


def i888_production_check(report):
    source = "crates/adapters/src/oauth_repo.rs"
    target = "humaux_adapters::request_guard_repo::read_effective_entitlements_in_txn"
    doors = [(key, field, receiver, owner.rsplit("::", 1)[-1])
             for key, kind, resolution, field, receiver, owner in report["evidence"]
             if key[0] == source and key[3] == target and kind == "transaction" and resolution == "selected"]
    assert {(owner, field, receiver[0]) for _, field, receiver, owner in doors} == {
        (owner, "humaux_adapters::oauth_repo::OAuthTxn::txn", source)
        for owner in ("admit_consent", "issue_consent_code")
    } and len(doors) == 2, f"OAuth transaction binding missing: {doors}"
    origins = {(begin, start) for site, begin, start in report["transaction_origins"]
               if any(site == key for key, *_ in doors)}
    assert len(origins) == 1 and origins.pop()[1][0] == source, "OAuth begin origin missing or ambiguous"
    continuity = "crates/adapters/src/continuity_repo.rs"
    constructor = "humaux_adapters::continuity_repo::{impl#0}::new"
    calls = [key for key, kind, resolution, *_ in report["evidence"]
             if kind == "associated-call" and resolution == "selected"
             and key[0] == key[4][0] == continuity and key[3] == constructor]
    assert len(calls) == 1, f"continuity publication constructor definition missing or ambiguous: {calls}"
    assert report["before"] == report["after"] + sum(count for _, count in report["before_minus_after"])
    assert not report["after_minus_before"]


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
            if record.startswith(("i888-position\t", "w2-binding\t", "upload-u3\t")):
                continue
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
    if item in {"bootstrap::maintenance_serve", "bootstrap::partition_retention"}:
        return False
    return symbol == "humaux_adapters::postgres::load_pool_settings"


def maintenance_factory_use(row, key):
    file, item, profile, _, kind = key
    if (file, profile, kind) != ("bins/maintenance/src/bootstrap.rs", "humaux-maintenance/bin []", "call"):
        return False
    native = row["native"]
    if native[24] != "-":
        return False
    match item, row["registration_symbol"]:
        case "bootstrap::Qdrant::activation_port", "humaux_adapters::retrieval_provisioning::workspace_activation_port":
            return native[30] == native[0] and native[35] == "humaux_application::operator_provisioning::WorkspaceActivationPort"
        case "bootstrap::reasoning_routes", "humaux_adapters::reasoning_route_onboarding::operator_route_port":
            return native[30] == native[0] and native[35] == "humaux_application::reasoning_route_admin::ReasoningRoutePort"
        case ("bootstrap::qdrant", "humaux_adapters::retrieval_provisioning::provisioning_qdrant_face") | (
                "bootstrap::drill_target", "humaux_adapters::rebuild::drill_qdrant_face"):
            return native[59] == "core::result::Result<humaux_adapters::retrieval_provisioning::QdrantFace>"
        case "bootstrap::DrillTarget::closed_pass", "humaux_adapters::rebuild::drill_recovery_inputs":
            return native[59] == "core::result::Result<humaux_adapters::rebuild::ClosedDeps>"
    return False


def certify(row, site, registrations, assemblies, h3d=None):
    policy_site = h4_policy_site(site)
    if not registrations:
        if policy_site and row["verdict"] != "DENY":
            return "DENY", "unproved-selected-policy", None
        return row["verdict"], row["reason"], None
    symbol, definition, facades = compiler_identity(row, site)
    if len(registrations) == 1:
        profile = site["key"][2]
        entry = registrations[0]
        proof = (h3d or {}).get(symbol, {})
        async_serve = (entry["kind"] == "WiringItem" and (site["usage"][0] or site.get("deferred_wiring"))
                       and proof.get("application_port") and proof.get("chain")
                       and proof["chain"][0] == h3d_location(row))
        guard_factory = (symbol in H3C_FACTORY_TYPES and site["usage"][0]
                         and entry["kind"] == "WiringItem" and all(h3c_checks(row).values()))
        maintenance_factory = (entry["kind"] == "WiringItem" and site["usage"][0]
                               and maintenance_factory_use(row, site["key"]))
        legal_use = (guard_factory or maintenance_factory or legacy_use(symbol, row, site, entry["kind"], assemblies)
                     or native_use(row, site, entry["kind"]) or async_serve)
        if policy_site:
            policy, sink = policy_site
            legal_use = (entry["kind"] == "WiringItem" and site["usage"][0]
                         and entry["symbol"] == f"{policy}#core::default::Default#default"
                         and static_default(row, policy) and row["native"][30] != "-"
                         and row["native"][42] == "4" and row["native"][60] == sink)
        registered_facades = [qualified(hop.rsplit("@", 1)[0], profile) + "@" + hop.rsplit("@", 1)[1]
                              for hop in entry["facades"]]
        if (entry["key"] == site["key"] and legal_use and row["kind"] == "call" and not row["from_expansion"]
            and row["target_role"] == "outbound"
            and (row["selected"]["def_id"] == row["declared"]["def_id"]
                 or (entry["kind"] == "OutboundItem" or policy_site) and symbol and "#" in symbol)
            and row["reason"] != "facade-layer-direction"
            and (symbol, definition, facades) ==
                (qualified(entry["symbol"], profile), entry["definition"], registered_facades)):
            return "ALLOW", "exact-registration", entry
    if policy_site:
        return "DENY", "unproved-selected-policy", None
    return "H", "stale-compiler-registration", None


def h4_policy_site(site):
    if list(site["key"]) == [*H3C_SITES["068"][:4], "call"]:
        return ("humaux_adapters::byok::ssrf::CustomEndpointPolicy",
                "humaux_adapters::byok::OpenAiCompatibleProvider::with_egress_transport")
    if list(site["key"]) == ["bins/r4/src/inbound.rs", "inbound::h4_policy", "r4/bin []", "body.s1.c0.n2", "call"]:
        return "r4::public_projection::Policy", "r4::public_projection::h4_install_policy"
    return None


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


def first_red(evidence, name, checker, clean, fault, expected, script=__file__):
    with TemporaryDirectory(dir=evidence) as work:
        dump(Path(work) / "clean.json", clean)
        dump(Path(work) / "fault.json", fault)
        patch = subprocess.run(
            ["git", "diff", "--no-index", "--no-prefix", "--no-color", "--no-ext-diff", "--no-textconv",
             "--text", "--diff-algorithm=myers", "--unified=3", "--", "clean.json", "fault.json"],
            cwd=work, capture_output=True, text=True,
        )
        assert patch.returncode in (0, 1) and not patch.stderr, patch.stderr
    (evidence / f"{name}.patch").write_text(patch.stdout)
    raw = json.dumps(fault)
    cmd = [sys.executable, "-B", str(Path(script).resolve()), checker]
    result = subprocess.run(cmd, input=raw, text=True, capture_output=True)
    log = f"{shlex.join(cmd)} < fault.json\nEXIT={result.returncode}\n{result.stderr}"
    (evidence / f"{name}-red.log").write_text(log)
    assert result.returncode == 1 and expected in result.stderr, log
    print(f"FIRST RED {name} EXIT=1 {expected}", flush=True)


def write_fixture(fixture):
    fixture.mkdir(parents=True)
    for template in (HERE / "fixture").glob("*.rs.in"):
        if not template.name.startswith("async_serve"):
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


def h4_method_checks(case):
    expected = {
        "override": ["Primary::assemble", "<Overridden as Primary>::assemble", None],
        "default": ["Primary::assemble", "Primary::assemble", None],
        "same-name": ["Other::assemble", "Other::assemble", None],
        "generic": ["Primary::assemble", None, "open-dispatch"],
    }
    name = case["name"]
    assert case["dispatch"] == expected[name], f"H4 source {name} selected a different definition"
    if name == "generic":
        expected_mono = sorted(item for concrete in ("GenericInherited", "GenericOverride")
                               for item in (f"generic::<{concrete}>", f"<{concrete} as Primary>::assemble"))
        assert case["mono"] == expected_mono, "H4 source generic lost a monomorphized selection"


def h4_method_fixtures(work, evidence, driver, sysroot):
    template = (HERE / "fixture/h4_methods.rs.in").read_text()
    cases = {
        "override": ("override_case", "Primary::assemble(&Overridden)", "Primary::assemble(&Inherited)"),
        "default": ("default_case", "Inherited.assemble()", "Primary::assemble(&Overridden)"),
        "same-name": ("same_name_case", "Other::assemble(&Overridden)", "Primary::assemble(&Overridden)"),
        "generic": ("generic", "generic(&GenericInherited)", "generic(&GenericOverride)"),
    }

    def compile_source(label, source):
        fixture = work / f"h4-methods-{label}"
        raw = fixture / "raw"
        raw.mkdir(parents=True)
        (fixture / "h4_methods.rs").write_text(source)
        command = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
                   "--crate-name", "h4_methods", "-Zprint-mono-items=yes", "-Zmir-opt-level=0",
                   "h4_methods.rs", "-o", fixture / "h4-methods"]
        result = run(command, cwd=fixture, env={**os.environ, "H2_RAW": str(raw)}, stdout=subprocess.PIPE)
        mono = sorted(line.removeprefix("MONO_ITEM fn ").split(" @@ ")[0]
                      for line in result.stdout.splitlines()
                      if line.startswith("MONO_ITEM fn ") and "Generic" in line)
        (evidence / f"h4-methods-{label}-mono.log").write_text(result.stdout)
        receipt, = raw.glob("*.tsv")
        shutil.copyfile(receipt, evidence / f"h4-methods-{label}-receipt.tsv")
        _, rows = extract(raw, lambda _: "inbound")
        result = {}
        for name, (owner, _, _) in cases.items():
            row, = (row for row in rows if row["owner"] == owner and row["spelling"].endswith("assemble"))
            result[name] = {"name": name, "mono": mono,
                            "dispatch": [row["declared"]["path"], (row["selected"] or {}).get("path"),
                                         row["unresolved"]]}
        return result

    for name, (_, before, after) in cases.items():
        assert template.count(before) == 1, name
        mutated = template.replace(before, after)
        (evidence / f"h4-methods-{name}-source.patch").write_text("".join(unified_diff(
            template.splitlines(keepends=True), mutated.splitlines(keepends=True),
            fromfile="h4_methods.rs", tofile="h4_methods.rs")))
        fault = compile_source(name, mutated)[name]
        detail = "lost a monomorphized selection" if name == "generic" else "selected a different definition"
        first_red(evidence, f"h4-methods-{name}", "verify-h4-method", {"name": name}, fault,
                  f"H4 source {name} {detail}")
    restored = compile_source("restored", template)
    for case in restored.values():
        h4_method_checks(case)
    dump(evidence / "h4-methods-green.json", restored)


def fixtures(work, evidence, driver, rustc, sysroot):
    h4_method_fixtures(work, evidence, driver, sysroot)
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


def release_cargo_flags(matrix):
    flags = ["--target", matrix["target"]]
    if not matrix["default_features"]:
        flags.append("--no-default-features")
    if matrix["features"]:
        flags.extend(["--features", ",".join(matrix["features"])])
    return flags


def collect_production(work, evidence, driver, cargo, matrix, roles):
    target = matrix["target"]
    flags = release_cargo_flags(matrix)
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


W2_BINDINGS = {
    "invoke-reader": "W2 reader must call only the injected PostgreSQL reader factory",
    "adapter-reader": "W2 bootstrap must bind the exact PostgreSQL reader constructor (adapter)",
    "startup-reader": "W2 bootstrap must bind the exact PostgreSQL reader constructor (startup)",
    "adapter-publisher": "W2 adapter must bind the exact PostgreSQL publisher factory",
    "startup-publisher": "W2 startup must bind the exact PostgreSQL publisher factory",
    "wiring": "W2 production composition root must inject the reader factory (wiring)",
    "composition": "W2 production composition root must inject the reader factory (startup)",
}


def w2_bindings(driver, raw, production=False):
    gate = subprocess.run([driver, "--verify-w2-bindings", raw], capture_output=True, text=True)
    assert gate.returncode == 0, gate.stderr.strip()
    bindings = defaultdict(list)
    for receipt in sorted(raw.glob("*.tsv")):
        *rows, footer = receipt.read_text().splitlines()
        tag, unit = footer.split("\t", 1)
        assert tag == "unit", receipt
        crate = unit.split("\t")[1]
        for row in rows:
            if row.startswith("w2-binding\t"):
                _, edge, site, owner, target, owner_id, target_id = row.split("\t")
                assert edge in W2_BINDINGS, row
                bindings[edge].append({
                    "crate": crate, "site": position(site), "owner": position(owner),
                    "target": position(target), "owner_id": owner_id, "target_id": target_id,
                })
    for edge, diagnostic in W2_BINDINGS.items():
        matches = bindings[edge]
        assert len(matches) == 1, f"{diagnostic}: {matches}"
        if production:
            row, = matches
            crate, site, owner, target = (row[key] for key in ("crate", "site", "owner", "target"))
            reader = "crates/adapters/src/continuity_read.rs"
            publisher = "crates/adapters/src/continuity_repo.rs"
            bootstrap = "bins/gateway/src/bootstrap.rs"
            source = {"adapter-reader": reader, "adapter-publisher": publisher}.get(edge, bootstrap)
            definition = {"startup-reader": reader, "startup-publisher": publisher}.get(edge, source)
            assert (crate == ("humaux_gateway" if source == bootstrap else "humaux_adapters")
                    and site and owner and target
                    and (site["file"], owner["file"], target["file"]) == (source, source, definition)), (
                        f"{diagnostic}: {matches}")
    return dict(bindings)


def w2_fixture(work, evidence, driver, sysroot):
    root = work / "w2-fixture"
    root.mkdir()
    original = (HERE / "fixture/w2.rs.in").read_text()
    adapter = "pub const FACTORY: ContinuityReaderFactory = Self::new;"
    postgres = """const POSTGRES: Self = Self {
            reader: humaux_adapters::continuity_read::PostgresContinuityReadPort::FACTORY,
            publisher: humaux_adapters::continuity_repo::CONTINUITY_PUBLISHER_FACTORY,
        };"""
    factory = "humaux_adapters::continuity_read::PostgresContinuityReadPort::FACTORY"
    reader = "(self.1.reader)(Arc::clone(&self.0))"
    wiring = "continuity: ContinuityFactory(runtime_pool, &ContinuityFactories::POSTGRES),"
    composition = "McpWiring::new(Arc::clone(&pool))"
    substitute = postgres.replace(factory, "|_| unreachable!()")
    cases = [
        ("direct-reader", reader, "PostgresContinuityReadPort::new(Arc::clone(&self.0))", "invoke-reader"),
        ("missing-reader", reader, "unreachable!()", "invoke-reader"),
        ("adapter-substitute", adapter, adapter.replace("Self::new", "Self::substitute"), "adapter-reader"),
        ("inactive-adapter", adapter, "#[cfg(any())] " + adapter + "\n"
         + adapter.replace("Self::new", "Self::substitute"), "adapter-reader"),
        ("startup-substitute", postgres, substitute, "startup-reader"),
        ("inactive-postgres", postgres, "#[cfg_attr(all(), cfg(any()))] " + postgres + "\n" + substitute,
         "startup-reader"),
        ("macro-postgres", postgres,
         "macro_rules! factory { () => { " + postgres + " } }", "startup-reader"),
        ("misplaced-wiring", wiring,
         "continuity: ContinuityFactory(runtime_pool, &ContinuityFactories::SUBSTITUTE),"
         "\n            }\n        }\n        fn misplaced(runtime_pool: Arc<()>) -> Self {\n"
         "            Self { " + wiring, "wiring"),
        ("inactive-composition", composition, "replacement(pool)", "composition"),
    ]
    base = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
            "--crate-type=rlib", "--emit=metadata", "-Awarnings"]

    def compile_case(name, source):
        path = root / name
        path.mkdir()
        raw = path / "raw"
        raw.mkdir()
        env = {**os.environ, "H2_RAW": str(raw)}
        (path / "lib.rs").write_text(source)
        run([*base, "--crate-name", "humaux_adapters", "--cfg", "w2_adapter", "lib.rs"],
            cwd=path, env=env)
        run([*base, "--crate-name", "humaux_protocol", "--cfg", "w2_protocol", "lib.rs"],
            cwd=path, env=env)
        run([*base, "--crate-name", "humaux_gateway", "--extern", "humaux_adapters=libhumaux_adapters.rmeta",
             "--extern", "humaux_protocol=libhumaux_protocol.rmeta", "lib.rs"], cwd=path, env=env)
        return raw

    log = []
    for name, old, new, edge in cases:
        assert original.count(old) == 1, name
        mutation = original.replace(old, new)
        if name == "macro-postgres":
            mutation = mutation.replace("    impl ContinuityFactories {", new + "\n    impl ContinuityFactories {")
            mutation = mutation.replace("        " + new, "        factory!();", 1)
        if name == "inactive-composition":
            mutation = mutation.replace("    pub struct GatewayBootstrap;",
                "    #[cfg(any())] async fn decoy(pool: Arc<()>) { let _ = " + composition + "; }\n"
                "    fn replacement(pool: Arc<()>) -> McpWiring { McpWiring::new(pool) }\n"
                "    pub struct GatewayBootstrap;")
        raw = compile_case(name, mutation)
        try:
            w2_bindings(driver, raw)
        except AssertionError as error:
            assert str(error).startswith(W2_BINDINGS[edge]), (name, error)
            log.append(f"RED {name}: {error}")
        else:
            raise AssertionError(f"{name} passed W2")
    green = w2_bindings(driver, compile_case("restored", original))
    inactive_decoys = original.replace(adapter, "#[cfg_attr(all(), cfg(any()))] "
        + adapter.replace("Self::new", "Self::substitute") + "\n" + adapter)
    inactive_decoys = inactive_decoys.replace(postgres, "#[cfg(any())] " + substitute + "\n" + postgres)
    w2_bindings(driver, compile_case("inactive-decoys", inactive_decoys))
    log.append("GREEN restored and inactive decoys")
    (evidence / "w2-fixture.log").write_text("\n".join(log) + "\n")
    dump(evidence / "w2-fixture-green.json", green)


def real_controls(rows):
    controls = {}
    for spelling, file, expected in [
        ("BootstrapError::new", "bins/gateway/src/bootstrap.rs", ("inbound", "inbound", "ALLOW")),
        ("humaux_application::recall_read::ContextAssemblyReadPort::assemble_context",
         "crates/adapters/src/context_repo.rs", ("inbound", "outbound", "ALLOW")),
    ]:
        matches = [r for r in rows if location(r)[0] == "bins/gateway/src/bootstrap.rs"
                   and r["spelling"] == spelling and r["selected"] and r["selected"]["span"]
                   and r["selected"]["span"]["file"] == file]
        assert matches, f"missing production impl: {spelling}"
        assert all((r["source_role"], r["target_role"], r["verdict"]) == expected for r in matches), matches
        controls[spelling] = matches
    constructor = "continuity_repo::PostgresFacetPublication::new"
    source = "crates/adapters/src/continuity_repo.rs"
    publication = [r for r in rows if r["kind"] == "call" and r["selected"]
                   and r["selected"]["crate"] == "humaux_adapters"
                   and r["selected"]["path"] in (constructor, f"humaux_adapters::{constructor}")]
    assert len(publication) == 1, f"expected one publication constructor call: {publication}"
    row, = publication
    assert row["owner"] == "continuity_repo::facet_publication", row
    assert location(row)[0] == row["selected"]["span"]["file"] == source, row
    assert (row["source_role"], row["target_role"], row["verdict"], row["reason"]) == (
        "outbound", "outbound", "ALLOW", "same-file-role",
    ), row
    controls["PostgresFacetPublication::new"] = publication
    quota = [r for r in rows if location(r)[0] == "bins/gateway/src/bootstrap.rs"
             and r["registration_symbol"] == "humaux_adapters::postgres::commercial_write_quota"]
    assert len(quota) == 3, f"expected three gateway quota injections, got {len(quota)}"
    for row in quota:
        assert all(row.get(field) for field in ("body_origin", "sink_body_origin")), row
        assert (row["port_role"], row["outer_port_role"]) == ("outbound", "application"), row
    controls["commercial_write_quota"] = quota
    return controls


def compiler_sites(observer, rows, targets, h3d=None):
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
            result, reason, registration = certify(row, site, ledger.get(key), assemblies, h3d)
            if key not in ledger:
                assert ((result, reason) == (row["verdict"], row["reason"])
                        or h4_policy_site(site) and result == "DENY"), f"unregistered-verdict-changed: {key}"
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
    if wrapper := H3C_FACTORY_TYPES.get(symbol):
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
        row["kind"] == "call"
        and row["registration_symbol"] == "humaux_adapters::retrieve::install_token_keys" for row in rows
    ) == 1
    def startup(spelling, kind, line, column, selected):
        return [row["native"] for row in rows if row["kind"] == kind and row["spelling"] == spelling
                and row["span"] == {"file": "bins/gateway/src/main.rs", "line": line, "column": column}
                and not row["from_expansion"] and (row["selected"] or {}).get("path") == selected]
    builds = startup("build", "method", 116, 33, "humaux_gateway::bootstrap::GatewayBootstrap::build")
    listeners = startup("tokio::net::TcpListener::bind", "call", 139, 20, "tokio::net::TcpListener::bind")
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
    assembly = H3C_TARGETS[point].startswith("maintenance_repo::")
    expected = ((row["verdict"], row["reason"]) == ("ALLOW", "exact-registration")
                if assembly else verdict(row)[0] == "DENY")
    assert (site["key"] == [file, owner, profile, ast, "call"] and site["start"] == [line, column]
            and row["span"] == {"file": file, "line": line, "column": column}
            and row["kind"] == "call" and expected and not row["from_expansion"]), f"H3C {point} position changed"
    assert row["registration_symbol"] == f"humaux_adapters::{H3C_TARGETS[point]}", f"H3C {point} definition changed"
    return row


def h3c_requirements(report):
    assert set(report) == set(H3C_REQUIRED), "H3C position inventory changed"
    missing = {point: sorted(fields - {key for key, present in report[point][1].items() if present is True})
               for point, fields in H3C_REQUIRED.items()}
    assert not any(missing.values()), f"missing required H3C compiler facts: {missing}"


def h3d_location(row):
    span = row["span"]
    return f'{span["file"]}:{span["line"]}:{span["column"]}'


def h3d_checks(rows, ports):
    incoming = defaultdict(list)
    for row in rows:
        incoming[row["native"][44]].append(row)

    def trace(row):
        chain = []
        seen = set()
        while row["native"][95] in {"direct", "await", "cli-await"}:
            chain.append(row)
            if row["native"][95] == "cli-await":
                return chain
            parent = row["native"][94]
            callers = incoming[parent]
            if parent in seen or len(callers) != 1:
                break
            seen.add(parent)
            row, = callers
        return []

    report = {}
    listeners = [row["native"] for row in rows if row["span"]
                 and row["span"]["file"] == "bins/gateway/src/main.rs" and not row["from_expansion"]
                 and row["kind"] == "call" and (row["selected"] or {}).get("path") == "tokio::net::TcpListener::bind"]
    for symbol, port in sorted(ports.items()):
        candidate, = (row for row in rows if row["kind"] == "call"
                      and row["registration_symbol"] == symbol)
        chain = trace(candidate)
        if symbol in H3D_PORTS and chain:
            expected = ["humaux_gateway::bootstrap::build_semantic_recall_runtime",
                        "humaux_gateway::bootstrap::GatewayBootstrap::build", "humaux_gateway::serve"]
            if [row["registration_symbol"] for row in chain[1:]] != expected or len(listeners) != 1:
                chain = []
            else:
                build, listener = chain[2]["native"], listeners[0]
                if (build[0] != listener[0] or build[88] != listener[88] or build[88] == "-"
                        or int(build[89]) >= int(listener[89])):
                    chain = []
        report[symbol] = {"chain": [h3d_location(row) for row in chain],
                          "application_port": candidate["native"][96] == port}
    return report


H3E_TARGETS = {
    "humaux_adapters::byok::ssrf::PinnedDnsResolver::parse": ("private-worker", "bootstrap.rs"),
    "humaux_adapters::consolidation_reasoner::consolidation_prompt_contract": ("private-worker", "bootstrap.rs"),
    "humaux_adapters::postgres::RetrievalPostgresReadinessProbe::new": ("retrieval-worker", "main.rs"),
    "humaux_retrieval_worker::rerank::boot": ("retrieval-worker", "main.rs"),
}
H3E_FLAGS = {"entry:--serve-rpc", "entry:--distill-once", "entry:--distill-serve"}


def h3e_checks(rows, fixture=False):
    incoming = defaultdict(list)
    for row in rows:
        incoming[row["native"][44]].append(row)

    def trace(row, path=()):
        owner, phase = (row["native"][index] for index in (94, 97))
        if len(path) == 5 or any(ancestor["native"][94] == owner for ancestor in path):
            return []
        path = (*path, row)
        if phase == "entry" or phase in H3E_FLAGS:
            return [path]
        if phase not in {"direct", "await", "mode:--serve-rpc"}:
            return []
        routes = [trace(caller, path) for caller in incoming[owner]]
        return [entry for route in routes for entry in route] if all(routes) else []

    conversions = {row["native"][94] for row in rows if row["native"][98] == "conversion"}
    report = {}
    targets = {"h3e_fixture::outbound::resource": ("", "")} if fixture else H3E_TARGETS
    for symbol, (binary, file) in targets.items():
        candidates = [row for row in rows if row["kind"] == "call" and row["registration_symbol"] == symbol
                      and (fixture or (row["unit"][1] == "humaux_" + binary.replace("-", "_")
                                       and row["span"]["file"].endswith(f"bins/{binary}/src/{file}")))]
        paths = trace(candidates[0]) if len(candidates) == 1 else []
        phases = [[row["native"][97] for row in path] for path in paths]
        uses = [[row["native"][98] for row in path] for path in paths]
        symbols = [[row["registration_symbol"] for row in path] for path in paths]
        if binary == "private-worker":
            helper = "dns_resolver" if symbol.endswith("::parse") else "reasoner_config"
            valid = (len(paths) == 3 and all(len(path) == 4 for path in paths)
                     and {path[3] for path in phases} == H3E_FLAGS
                     and all(phase[:3] == ["direct", "direct", "await"]
                             and names[1:] == [f"humaux_private_worker::bootstrap::{helper}",
                                               "humaux_private_worker::bootstrap",
                                               "humaux_private_worker::" + ("serve_rpc" if phase[3] == "entry:--serve-rpc"
                                                                          else "distill_mode")]
                             for phase, names in zip(phases, symbols)))
            port = valid and all(use == ["returned", "returned",
                                         "rpc" if phase[3] == "entry:--serve-rpc" else "distill", "-"]
                                 for phase, use in zip(phases, uses))
        else:
            delegated = phases == [["direct", "mode:--serve-rpc", "entry"]]
            if fixture:
                shared = (len(paths) == 3 and all(len(path) == 3 and path[:2] == ["direct", "await"] for path in phases)
                          and {path[2] for path in phases} == H3E_FLAGS)
                valid = delegated or shared
            else:
                valid = delegated and symbols[0][1:] == ["humaux_retrieval_worker::rpc_mode::run",
                                                         "humaux_retrieval_worker::run"]
            port = valid and (uses[0][0] == "consumed" or
                              uses[0][0].startswith("convert:") and uses[0][0][8:] in conversions)
        chains = sorted([h3d_location(row) for row in path] for path in paths) if valid else []
        report[symbol] = {"chain": chains[0] if chains else [], "paths": chains, "application_port": port,
                          "site": h3d_location(candidates[0]) if len(candidates) == 1 else None}
    return report


def startup_exact_controls(sites, proofs):
    for symbol, proof in proofs.items():
        site, = (site for site in sites.values() if site.get("compiler", {}).get("registration_symbol") == symbol
                 and h3d_location(site["compiler"]) == proof["chain"][0])
        row = site["compiler"].copy()
        row["verdict"], row["reason"] = verdict(row)
        _, definition, facades = compiler_identity(row, site)
        entry = {"key": site["key"], "symbol": symbol, "definition": definition,
                 "facades": facades, "kind": "WiringItem"}
        assert certify(row, site, [], set(), proofs)[0] == "DENY", symbol
        assert certify(row, site, [entry], set(), proofs)[:2] == ("ALLOW", "exact-registration"), symbol
        assert certify(row, site, [entry], set())[0] == "H", symbol


def h3d_fixture_sources(root, raw, work, evidence, driver, matrix_source, env):
    target = tomllib.loads(matrix_source)["target"]
    lock = ROOT / "Cargo.lock"
    tokio, = {item["version"] for item in tomllib.loads(lock.read_text())["package"] if item["name"] == "tokio"}
    source = (HERE / "fixture" / "async_serve.rs.in").read_text()
    branch = '[] => { let _ = serve().await; }\n        ["--version"] => println!("1"),'
    install = "let resource = Box::new(outbound::resource());\n    application::install(resource)"
    cases = {
        "clean": source,
        "option-map": source.replace(install, "Some(()).map(|()| application::install(Box::new(outbound::resource())))")
            .replace("fn wire() -> Box<dyn application::Port>", "fn wire() -> Option<Box<dyn application::Port>>"),
        "fake-cli": source.replace("args.iter().map(String::as_str).collect::<Vec<_>>()",
                                   "Vec::<&str>::new()"),
        "fake-entry": source.replace("async fn main()", "async fn pretend_startup()")
            .replace('#[tokio::main(flavor = "current_thread")]\n', '')
            + "\nfn main() { std::mem::drop(pretend_startup()); }\n",
        "non-serve": source.replace(branch, '[] => (),\n        ["--version"] => { let _ = serve().await; }'),
        "discarded-port": source.replace("fn wire() -> Box<dyn application::Port>", "fn wire()")
            .replace("application::install(resource)", "let _: Box<dyn application::Port> = resource;"),
        "untyped-sink": source.replace("fn install(port: Box<dyn Port>) -> Box<dyn Port>",
                                       "fn install<T: Port + 'static>(port: Box<T>) -> Box<dyn Port>"),
        "deferred-closure": source.replace(install, "|| application::install(Box::new(outbound::resource()))")
            .replace("fn wire() -> Box<dyn application::Port>", "fn wire() -> impl FnOnce() -> Box<dyn application::Port>"),
        "request-loop": source.replace("let _port = wire();", "for _ in 0..2 { let _port = wire(); }"),
        "error-arm": source.replace("let _pool = checked_pool().await?;\n    let _port = wire();\n    Ok(())",
                                    "match checked_pool().await { Ok(()) => Ok(()), Err(()) => { let _ = wire(); Err(()) } }"),
        "reused": source.replace("let _port = wire();", "let _port = wire();\n    for _ in 0..2 { let _ = wire(); }"),
        "unpolled": source.replace("serve().await", "serve()"),
        "substitute-await": source.replace("serve().await", "ignore(serve()).await")
            + "\nasync fn ignore<F: Future>(future: F) { drop(future); }\n",
    }
    directory = root / "proof" / "h3d"
    directory.mkdir()
    shutil.copyfile(lock, directory / "Cargo.lock")
    outbound = HERE / "fixture" / "async_serve_outbound.rs.in"
    shutil.copyfile(outbound, directory / "outbound.rs")
    manifest = directory / "Cargo.toml"
    compile_env = {**env, "H2_RAW": str(raw), "CARGO_TARGET_DIR": str(work / "h3d-target"),
                   "RUSTC_WORKSPACE_WRAPPER": str(driver)}
    check = ["cargo", NIGHTLY, "check", "--offline", "--target", target]
    for name, code in cases.items():
        if name == "clean":
            tracked = root / "bins/r4/src/h3d"
            tracked.mkdir()
            (tracked / "clean.rs").write_text(code)
            shutil.copyfile(outbound, tracked / "outbound.rs")
            run([*check, "-p", "r4", "--bin", "h3d-fixture"], cwd=root, env=compile_env)
            continue
        fixture = directory / f"{name}.rs"
        fixture.write_text(code)
        assert source != code, name
        (evidence / f"h3d-{name}.patch").write_text("".join(unified_diff(
            source.splitlines(keepends=True), code.splitlines(keepends=True),
            fromfile="async_serve.rs", tofile=f"{name}.rs")))
        manifest.write_text('[package]\nname = "h3d-fixture"\nversion = "0.0.0"\nedition = "2024"\n'
                            f'[[bin]]\nname = "h3d-fixture"\npath = "{name}.rs"\n'
                            f'[dependencies]\ntokio = {{ version = "={tokio}", features = ["rt", "macros"] }}\n'
                            '[workspace]\n')
        run(check, cwd=directory, env=compile_env)
    return cases


def h3e_fixture_sources(root, raw, work, evidence, driver, matrix_source, env):
    target = tomllib.loads(matrix_source)["target"]
    lock = ROOT / "Cargo.lock"
    tokio, = {item["version"] for item in tomllib.loads(lock.read_text())["package"] if item["name"] == "tokio"}
    delegated = (HERE / "fixture" / "literal_cli.rs.in").read_text()
    main_start = delegated.index("    let _ = run().await;")
    main_end = delegated.index("\nasync fn rpc()")
    dispatch = delegated[delegated.index("    let args ="):main_end]
    shared = delegated[:main_start] + dispatch.replace(
        '        "--serve-rpc" => rpc().await,',
        '''        mode @ ("--serve-rpc" | "--distill-once" | "--distill-serve") => {
            match mode {
                "--serve-rpc" => rpc_mode().await,
                "--distill-once" => distill_mode().await,
                _ => distill_mode().await,
            }
        }''').replace("return Err(());", "return;").replace("    match args", "    let _ = match args").replace(
            "    }\n}\n", "    };\n}\n") + '''
async fn rpc_mode() -> Result<(), ()> { rpc().await }
async fn distill_mode() -> Result<(), ()> { rpc().await }
''' + delegated[main_end:]
    cases = {
        "delegated": (delegated, delegated, None),
        "shared": (shared, shared, None),
        "nonliteral-flag": (delegated, delegated.replace('"--serve-rpc" =>', 'RPC =>')
                            + '\nconst RPC: &str = "--serve-rpc";\n', "chain"),
        "dynamic-mode": (shared, shared.replace("match mode {",
                         'match std::env::var("MASK").as_deref().unwrap_or(mode) {'), "chain"),
        "no-length-guard": (delegated, delegated.replace("    if args.len() != 1 {\n        return Err(());\n    }\n", ""), "chain"),
        "discarded": (delegated, delegated.replace("inbound::router(port.into())", "inbound::router(Some(Arc::new(Fallback)))")
                      + "\nstruct Fallback;\nimpl application::Port for Fallback {}\n", "application_port"),
        "conversion-discards-input": (delegated, delegated.replace(
            "lane.0.map(|resource| -> Arc<dyn application::Port> { resource })", "None"), "application_port"),
        "conversion-result-discarded": (delegated, delegated.replace(
            "inbound::serve(listener, inbound::router(port.into()));",
            "let _: Option<Arc<dyn application::Port>> = port.into();\n    inbound::serve(listener, inbound::router(None));"), "application_port"),
        "request-loop": (delegated, delegated.replace("    let port =", "    loop {\n    let port =")
                         .replace("inbound::router(port.into()));", "inbound::router(port.into()));\n    break;\n    }"), "chain"),
        "outside-mode": (delegated, delegated.replace("    let _ = run().await;", "    let _ = rpc().await;\n    let _ = run().await;")
                         .replace('"--serve-rpc" => rpc().await', '"--serve-rpc" => Ok(())'), "chain"),
        "shared-missing-mode": (shared, shared.replace('"--distill-once" => distill_mode().await',
                                                       '"--distill-once" => Ok(())'), "chain"),
        "unawaited": (delegated, delegated.replace('"--serve-rpc" => rpc().await,',
                                                   '"--serve-rpc" => { drop(rpc()); Ok(()) },'), "chain"),
        "after-bind": (delegated, delegated.replace("    let port = outbound::resource();\n    let listener = inbound::bind()?;",
                                                  "    let listener = inbound::bind()?;\n    let port = outbound::resource();"),
                       "application_port"),
    }
    directory = root / "proof/h3e"
    directory.mkdir()
    shutil.copyfile(lock, directory / "Cargo.lock")
    manifest = directory / "Cargo.toml"
    compile_env = {**env, "H2_RAW": str(raw), "CARGO_TARGET_DIR": str(work / "h3d-target"),
                   "RUSTC_WORKSPACE_WRAPPER": str(driver)}
    outbound = HERE / "fixture/literal_cli_outbound.rs.in"
    shutil.copyfile(outbound, directory / "outbound.rs")
    for name, (clean, code, fault) in cases.items():
        if name == "delegated":
            tracked = root / "bins/r4/src/h3e"
            tracked.mkdir()
            (tracked / "delegated.rs").write_text(code)
            shutil.copyfile(outbound, tracked / "outbound.rs")
            run(["cargo", NIGHTLY, "check", "--offline", "--target", target,
                 "-p", "r4", "--bin", "h3e-fixture"], cwd=root, env=compile_env)
            continue
        (directory / f"{name}.rs").write_text(code)
        if fault:
            assert clean != code, name
            (evidence / f"h3e-{name}.patch").write_text("".join(unified_diff(
                clean.splitlines(keepends=True), code.splitlines(keepends=True),
                fromfile="literal_cli.rs", tofile=f"{name}.rs")))
        manifest.write_text('[package]\nname = "h3e-fixture"\nversion = "0.0.0"\nedition = "2024"\n'
                            f'[[bin]]\nname = "h3e-fixture"\npath = "{name}.rs"\n'
                            f'[dependencies]\ntokio = {{ version = "={tokio}", features = ["rt", "macros"] }}\n'
                            '[workspace]\n')
        run(["cargo", NIGHTLY, "check", "--offline", "--target", target], cwd=directory, env=compile_env)
    return {name: fault for name, (_, _, fault) in cases.items()}


def h3e_fixture_controls(rows, observed, cases, evidence):
    native, = (json.loads(line.split("\t", 1)[1]) for line in observed.splitlines()
               if line.startswith("compiler-h3e\t"))
    shadow = {name: h3e_checks([row for row in rows if row["unit"][1] == "h3e_fixture"
                              and Path(row["unit"][0]).stem == name], fixture=True)
              for name in cases}
    assert native == shadow, (native, shadow)
    for name, fault in cases.items():
        proof, = native[name].values()
        if not fault:
            assert proof["chain"] and proof["application_port"], (name, proof)
        else:
            if fault == "application_port":
                assert proof["chain"], (name, proof)
            result = subprocess.run([sys.executable, "-c",
                "import json, sys; assert bool(json.load(sys.stdin)[sys.argv[1]]), 'H3E rejected ' + sys.argv[1]",
                fault], input=json.dumps(proof), text=True, capture_output=True)
            assert result.returncode == 1 and f"H3E rejected {fault}" in result.stderr, (name, proof, result)
            (evidence / f"h3e-{name}-red.log").write_text(f"EXIT=1\n{json.dumps(proof)}\n{result.stderr}")
            print(f"FIRST RED H3E {name}: {fault}", flush=True)
    dump(evidence / "h3e-fixture-green.json", {name: native[name] for name, fault in cases.items() if not fault})
    return shadow["delegated"]


def startup_registration_controls(root, catalog, sites, proofs, pinned, observe, command, env, evidence, series):
    symbol, = proofs
    label = series.upper()
    site, = (site for site in sites.values()
             if site.get("compiler", {}).get("registration_symbol") == symbol)
    file, item, profile, ast, reference = key = tuple(site["key"])
    row = site["compiler"]
    _, definition, facades = compiler_identity(row, site)
    assert row["verdict"] == "DENY" and definition == f"bins/r4/src/{series}/outbound.rs", row["verdict"]
    base = catalog.read_text()
    block = "\n[[direction_wiring]]\n" + "".join(
        f"{name} = {json.dumps(value)}\n" for name, value in (
            ("file", file), ("item", item), ("profile", profile),
            ("kind", "wiring-item"), ("basis", f"ADR-0139 {label} fixture")))

    def exercise(name, target=symbol, position=ast, complete=True):
        entry = (f'targets = [{{ symbol = {json.dumps(target)}, definition = {json.dumps(definition)}, '
                 f'facades = {json.dumps(facades)}, sites = ["{position}:{reference}"] }}]\n')
        catalog.write_text(base if target is None else base + block + entry)
        run(["git", "add", str(catalog)], cwd=root)
        run(["git", "-c", "user.name=H2 fixture", "-c", "user.email=h2@example.invalid",
             "-c", "core.hooksPath=/dev/null", "commit", "--allow-empty", "-qm", f"{label} {name}"], cwd=root)
        head = output(["git", "-C", root, "rev-parse", "HEAD"]).strip()
        payload = {**pinned, "head": head, series: complete, "witnesses": [*pinned["witnesses"], witness(site)]}
        rust = observe(payload)
        assert "compiler-proof-rejected\t" not in rust, name
        approvals = {tuple(json.loads(line.split("\t", 1)[1])["key"])
                     for line in rust.splitlines() if line.startswith("compiler-decision\t")}
        prefix = f"{file}:{row['span']['line']}"
        suffix = f"\t{item}\t{profile}\t"
        stale = any(line.startswith(f"H\t{prefix}\tstale-compiler-registration{suffix}")
                    and line.endswith(f"\t{ast}\t{reference}") for line in rust.splitlines())
        missing = any(line.startswith(f"unmatched\t{prefix}\tunregistered\t")
                      and f'position: "{ast}", kind: "{reference}"' in line for line in rust.splitlines())
        rejected = any(line.startswith(f"unmatched\t{prefix}\tdirect-layer-direction{suffix}")
                       and line.endswith(f"\t{ast}\t{reference}") for line in rust.splitlines())
        if position != ast:
            assert any(line.startswith("registration-error\tdocs/architecture/modules.toml\tunused-stale-or-moved\t")
                       and f'file: "{file}"' in line and f'position: "{position}"' in line for line in rust.splitlines()), name
        assert not rejected or (series == "h3e" and stale and not missing), name
        actual, = [result for result, seen in (
            ("ALLOW", key in approvals), ("H", stale and not rejected),
            ("DENY", missing or rejected)) if seen]
        scan = run(command, stdout=subprocess.PIPE, env=env).stdout
        registrations = [json.loads(line.split("\t", 1)[1]) for line in scan.splitlines()
                         if line.startswith("compiler-registration\t")]
        shadow = certify(row, site, [entry for entry in registrations if tuple(entry["key"]) == key],
                         set(), proofs if complete else None)[0]
        if rejected:
            assert shadow == "H" and verdict(row)[0] == "DENY", name
        else:
            assert actual == shadow, (name, actual, shadow)
        (evidence / f"{series}-registration-{name}.tsv").write_text(rust)
        return {"rust": actual, "python": "DENY" if rejected else shadow, "fixture_head": head,
                "catalog_suffix": catalog.read_text()[len(base):], "complete": complete, "series": label}

    green = exercise("exact")
    startup_registration_green(green)
    rejected = "DENY" if series == "h3e" else "H"
    for name, expected, change in (
        ("missing", "DENY", {"target": None}),
        ("wrong-target", rejected, {"target": symbol.replace("::resource", "::other_resource")}),
        ("wrong-position", "DENY", {"position": "body.s999.c0.n1"}),
        ("missing-proof", rejected, {"complete": False}),
    ):
        fault = exercise(name, **change)
        assert fault["rust"] == expected, fault
        first_red(evidence, f"{series}-registration-{name}", "verify-startup-registration", green, fault,
                  f"{label} exact registration expected ALLOW, got {expected}")
    restored = exercise("restored")
    startup_registration_green(restored)
    dump(evidence / f"{series}-registration-green.json", restored)


def startup_registration_green(result):
    assert result["rust"] == result["python"] == "ALLOW", f"{result['series']} exact registration expected ALLOW, got {result['rust']}"


def h4_registration_green(result):
    assert result["rust"] == result["python"] == "ALLOW", "H4 exact registration rejected selected impl"


def h4_registration_controls(root, catalog, sites, pinned, approved, observe, command, env, evidence):
    site, = (site for site in sites.values() if site["key"][2] == "r4/bin []"
             and site["key"][1] == "inbound::h4_policy"
             and site.get("compiler", {}).get("spelling") == "crate::public_projection::Policy::default")
    row = site["compiler"]
    key = site["key"]
    file, item, profile, position, reference = key
    symbol, definition, facades = compiler_identity(row, site)
    base = catalog.read_text()
    block = '\n[[direction_wiring]]\n' + "".join(
        f"{field} = {json.dumps(value)}\n" for field, value in
        (("file", file), ("item", item), ("profile", profile), ("kind", "wiring-item"),
         ("basis", "ADR-0139 H4 fixture")))

    def exercise(name, target=symbol, incomplete=False):
        entry = (f'targets = [{{ symbol = {json.dumps(target)}, definition = {json.dumps(definition)}, '
                 f'facades = {json.dumps(facades)}, sites = ["{position}:{reference}"] }}]\n')
        catalog.write_text(base if target is None else base + block + entry)
        run(["git", "add", str(catalog)], cwd=root)
        run(["git", "-c", "user.name=H2 fixture", "-c", "user.email=h2@example.invalid",
             "-c", "core.hooksPath=/dev/null", "commit", "--allow-empty", "-qm", f"H4 {name}"], cwd=root)
        head = output(["git", "-C", root, "rev-parse", "HEAD"]).strip()
        receipt = witness(site)
        if incomplete:
            del receipt["compiler"]["body_origin"]
        observed = observe({**pinned, "head": head, "witnesses": [*pinned["witnesses"], receipt]})
        (evidence / f"h4-registration-{name}.tsv").write_text(observed)
        assert "compiler-proof-rejected\t" not in observed, name
        approvals = [json.loads(line.split("\t", 1)[1])["key"] for line in observed.splitlines()
                     if line.startswith("compiler-decision\t")]
        assert {tuple(other) for other in approvals if other != key} == approved, name
        prefix = f"unmatched\t{file}:{row['span']['line']}\tunproved-selected-policy\t{item}\t{profile}\t"
        deny = [line for line in observed.splitlines()
                if line.startswith(prefix) and line.endswith(f"\t{position}\t{reference}")]
        assert approvals.count(key) + len(deny) <= 1, name
        actual = "ALLOW" if key in approvals else "DENY" if deny else "H"
        scan = run(command, stdout=subprocess.PIPE, env=env).stdout
        entries = [json.loads(line.split("\t", 1)[1]) for line in scan.splitlines()
                   if line.startswith("compiler-registration\t")]
        shadow = certify(receipt["compiler"], site, [entry for entry in entries if entry["key"] == key], set())[0]
        return {"rust": actual, "python": shadow, "fixture_head": head,
                "catalog_suffix": catalog.read_text()[len(base):], "incomplete": incomplete}

    green = exercise("exact")
    h4_registration_green(green)
    for name, fault in (
        ("missing", {"target": None}),
        ("wrong-target", {"target": "r4::public_projection::h4_install_policy"}),
        ("missing-proof", {"incomplete": True}),
    ):
        rejected = exercise(name, **fault)
        assert rejected["rust"] == rejected["python"] == "DENY", (name, rejected)
        first_red(evidence, f"h4-registration-{name}", "verify-h4-registration", green, rejected,
                  "H4 exact registration rejected selected impl")
    restored = exercise("restored")
    h4_registration_green(restored)
    dump(evidence / "h4-registration-green.json", restored)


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
    tokio, = {item["version"] for item in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
              if item["name"] == "tokio"}
    manifest += ('\n[[bin]]\nname = "h3d-fixture"\npath = "src/h3d/clean.rs"\n'
                 '\n[[bin]]\nname = "h3e-fixture"\npath = "src/h3e/delegated.rs"\n'
                 f'\n[dependencies]\ntokio = {{ version = "={tokio}", features = ["rt", "macros"] }}\n')
    (source.parent / "Cargo.toml").write_text(manifest)
    (root / "deploy/release").mkdir(parents=True)
    (root / "deploy/release/matrix.toml").write_text(matrix_source)
    catalog = root / "docs/architecture/modules.toml"
    catalog.parent.mkdir(parents=True)
    roles = {"public_projection.rs": "outbound", "model.rs": "application",
             "facade.rs": "application", "facade2.rs": "application", "facade_outbound.rs": "outbound"}
    catalog.write_text('module = []\n[direction_package]\nr4 = "inbound"\n[direction_file]\n'
                       + "".join(f'"bins/r4/src/{file}" = "{role}"\n' for file, role in roles.items())
                       + '"bins/r4/src/h3d/outbound.rs" = "outbound"\n'
                       + '"bins/r4/src/h3e/outbound.rs" = "outbound"\n')
    shutil.copyfile(ROOT / "Cargo.lock", root / "Cargo.lock")
    for name in roots:
        run([driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
             "--crate-name", name.replace("-", "_"), "--crate-type=bin", "--emit=metadata",
             "--out-dir", proof_dir, (source / f"{name}.rs").relative_to(root)],
            cwd=root, env={**env, "H2_RAW": str(raw)})
    h3d_cases = h3d_fixture_sources(root, raw, work, evidence, driver, matrix_source, env)
    h3e_cases = h3e_fixture_sources(root, raw, work, evidence, driver, matrix_source, env)
    run([driver, "--seal-h2-fixture-job"], env=env)

    def role(span):
        if span and span["file"].startswith("bins/r4/src/"):
            return "outbound" if span["file"] in {"bins/r4/src/h3d/outbound.rs", "bins/r4/src/h3e/outbound.rs"} else roles.get(Path(span["file"]).name, "inbound")
        return None

    units, rows = extract(raw, role, include_origin=True)
    targets = {(source, crate): {"name": Path(source).stem, "kind": ["bin"]} for source, crate, *_ in units}
    targets[(str(source / "h3d/clean.rs"), "h3d_fixture")]["name"] = "h3d-fixture"
    targets[(str(source / "h3e/delegated.rs"), "h3e_fixture")]["name"] = "h3e-fixture"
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
              "h3c": {owner: site["key"] for owner, (site, _) in h3c_fixtures.items()}, "h3d": True}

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
    h3e_proof = h3e_fixture_controls(rows, observed, h3e_cases, evidence)
    h3d_native, = (json.loads(line.split("\t", 1)[1]) for line in observed.splitlines()
                   if line.startswith("compiler-h3d\t"))
    h3d_shadow = {name: h3d_checks([row for row in rows if row["unit"][1] == "h3d_fixture"
                                   and Path(row["unit"][0]).stem == name], H3D_FIXTURE_PORTS)
                  for name in h3d_cases}
    assert h3d_native == h3d_shadow, (h3d_native, h3d_shadow)
    for name, report in h3d_native.items():
        proof, = report.values()
        checks = (bool(proof["chain"]), proof["application_port"])
        positive = name in {"clean", "option-map"}
        port_fault = name in {"discarded-port", "untyped-sink"}
        expected = (positive or port_fault, not port_fault)
        assert checks == expected, (name, proof)
        if not positive:
            field = "application_port" if port_fault else "chain"
            result = subprocess.run([sys.executable, "-c",
                "import json, sys; assert bool(json.load(sys.stdin)[sys.argv[1]]), 'H3D rejected ' + sys.argv[1]",
                field], input=json.dumps(proof), text=True, capture_output=True)
            assert result.returncode == 1 and f"H3D rejected {field}" in result.stderr, (name, result)
            (evidence / f"h3d-{name}-red.log").write_text(f"EXIT=1\n{json.dumps(proof)}\n{result.stderr}")
            print(f"FIRST RED H3D {name}: {field}", flush=True)
    dump(evidence / "h3d-fixture-green.json", {name: h3d_native[name] for name in ("clean", "option-map")})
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
    for series, proof in (("h3d", h3d_shadow["clean"]), ("h3e", h3e_proof)):
        startup_registration_controls(root, catalog, sites, proof, pinned, observe, command, env, evidence, series)
        run(["git", "checkout", pinned["head"], "--", str(catalog)], cwd=root)
        run(["git", "-c", "user.name=H2 fixture", "-c", "user.email=h2@example.invalid",
             "-c", "core.hooksPath=/dev/null", "commit", "-qm", f"Reset {series} registration fixture"], cwd=root)
    h4_registration_controls(root, catalog, sites, pinned, approved, observe, command, env, evidence)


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
        (evidence / "snapshot-green.log").write_text("Exact registration keys matched\n")
    else:
        assert report == json.loads((evidence / "cold-snapshot.json").read_text()), (
            "H2 callable snapshots differ between cold and warm"
        )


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


def proof_controls(observer, env, work, evidence, pinned, syn, ledger, h3c, h3d, h3e):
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
    async_report, = (json.loads(line.split("\t", 1)[1]) for line in confirmed.splitlines()
                     if line.startswith("compiler-h3d\t"))
    assert async_report == h3d, f"H3D Python and Rust evidence differ: {async_report} != {h3d}"
    dump(evidence / "h3d-rust-checks.json", async_report)
    modes, = (json.loads(line.split("\t", 1)[1]) for line in confirmed.splitlines()
              if line.startswith("compiler-h3e\t"))
    assert modes == h3e, f"H3E Python and Rust evidence differ: {modes} != {h3e}"
    dump(evidence / "h3e-rust-checks.json", modes)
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


def build_driver(work, rustc):
    sysroot = Path(output([*rustc, "--print", "sysroot"]).strip())
    lib = sysroot / "lib"
    driver = work / "h2-driver"
    source = work / "driver.rs"
    shutil.copyfile(HERE / "driver.rs.in", source)
    shutil.copyfile(HERE / "upload_driver.rs.in", work / "upload_driver.rs.in")
    run([*rustc, "--edition=2024", "-L", f"native={lib}", "-C", f"link-arg=-Wl,-rpath,{lib}",
         source, "-o", driver])
    return driver, sysroot


def release_compiler_version(rustc, matrix):
    version = output([*rustc, "-vV"])
    assert f'host: {matrix["host"]}\n' in version and matrix["host"] == matrix["target"], version
    assert "commit-hash: 137d1d49458b73b7b85d2c1599d8730886d65e47" in version, version
    return version


def check_w2(work, cargo, driver, matrix):
    flags = release_cargo_flags(matrix)
    workspace = run([*cargo, "tree", "--color", "never", "--locked", "--workspace", "--edges", "normal,build",
                     "--prefix", "none", "--format", "{p}\t{f}", *flags],
                    cwd=ROOT, stdout=subprocess.PIPE).stdout
    packages = {"humaux-adapters", "humaux-gateway"}
    release_features = defaultdict(set)
    for line in workspace.splitlines():
        package, _, features = line.partition("\t")
        name = package.split(" ", 1)[0]
        if name in packages:
            release_features[name].add(features.removesuffix("(*)").strip())
    assert release_features.keys() == packages and all(len(values) == 1 for values in release_features.values()), (
        f"W2 release feature graph is missing or ambiguous: {dict(release_features)}")
    expected = {package.replace("-", "_"): values.pop() for package, values in release_features.items()}
    extra = [f"{package}/{feature}" for package in sorted(packages)
             for feature in expected[package.replace("-", "_")].split(",") if feature]
    if extra:
        flags.extend(["--features", ",".join(extra)])
    raw = work / "raw"
    raw.mkdir()
    env = {**os.environ, "RUSTC_WORKSPACE_WRAPPER": str(driver), "H2_RAW": str(raw), "H2_W2_ONLY": "1",
           "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG_ASSERTIONS": "false",
           "CARGO_PROFILE_DEV_OVERFLOW_CHECKS": "false", "CARGO_TARGET_DIR": str(work / "target")}
    run([*cargo, "check", "--locked", "-p", "humaux-gateway", "--lib", *flags],
        cwd=ROOT, env=env)
    units = []
    for receipt in sorted(raw.glob("*.tsv")):
        tag, _, crate, features, target, _ = receipt.read_text().splitlines()[-1].split("\t")
        assert (tag, target) == ("unit", matrix["target"]), receipt
        units.append((crate, features))
    assert sorted(units) == sorted(expected.items()), f"W2 observed incorrect release units: {units}"
    return w2_bindings(driver, raw, production=True)


def required_w2():
    assert os.environ.get("GITHUB_ACTIONS") == "true", "W2 requires its CI job"
    work = Path(os.environ["RUNNER_TEMP"]).resolve() / "w2-required"
    work.mkdir()
    matrix = tomllib.loads((ROOT / "deploy/release/matrix.toml").read_text())
    rustc = ["rustc", NIGHTLY]
    release_compiler_version(rustc, matrix)
    run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT)
    driver, _ = build_driver(work, rustc)
    bindings = check_w2(work, ["cargo", NIGHTLY], driver, matrix)
    print("W2 compiler bindings verified:", json.dumps(bindings, sort_keys=True), flush=True)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as stream:
        stream.write("verified=true\n")


def active_adr_evidence(evidence):
    def read(name):
        value = (evidence / name).read_text().strip()
        data = json.loads(value) if name.endswith(".json") else value
        assert data, f"empty {name}"
        return data

    def phases(stem):
        cold, warm = (read(f"{phase}-{stem}.json") for phase in ("cold", "warm"))
        assert cold == warm, f"cold/warm {stem} evidence differs"
        return warm

    def w2():
        bindings = read("w2-bindings.json")
        assert set(bindings) == {"cold", "warm"} and bindings["cold"] == bindings["warm"], (
            "W2 release bindings differ between cold and warm"
        )
        for edges in (bindings["warm"], read("w2-fixture-green.json")):
            assert set(edges) == set(W2_BINDINGS) and all(len(rows) == 1 for rows in edges.values()), (
                "W2 acceptance requires one compiler binding for each active edge"
            )
            assert all(all(row[key] for key in ("site", "owner", "target", "owner_id", "target_id"))
                       for row, in edges.values()), "W2 binding lacks a native definition or source site"

    def u2():
        for phase in ("cold", "warm"):
            coverage = read(f"{phase}-coverage.json")
            assert coverage["planned"], f"empty {phase} release census"
            coverage_check(coverage)
        controls = read("production-controls.json")
        assert real_controls([row for rows in controls.values() for row in rows]) == controls, (
            "U2 production role controls differ from their compiler receipts"
        )

    def u3():
        snapshot_check(phases("snapshot"))
        read("proof-green.log")

    def startup(stem, targets):
        checks = phases(f"{stem}-checks")
        assert checks.keys() == targets.keys() and all(
            proof["chain"] and proof["application_port"] is True for proof in checks.values()
        ), f"{stem} exact startup targets or application ports missing"
        startup_registration_green(read(f"{stem}-registration-green.json"))

    def h4():
        methods = read("h4-methods-green.json")
        assert methods.keys() == {"default", "generic", "override", "same-name"}, "H4 method cases missing"
        for case in methods.values():
            h4_method_checks(case)
        h4_registration_green(read("h4-registration-green.json"))

    bundles = {
        "W2 injected reader and publisher": w2,
        "U2 inbound and outbound callable roles": u2,
        "U3 precise composition and outbound registrations": u3,
        "H3C focused app ports and composition": lambda: h3c_requirements(phases("h3c-checks")),
        "H3D gateway serve composition": lambda: startup("h3d", H3D_PORTS),
        "H3E worker serve and distill composition": lambda: startup("h3e", H3E_TARGETS),
        "H4 selected policy implementation": h4,
    }
    report = {}
    for clause, check_bundle in bundles.items():
        try:
            check_bundle()
        except (AssertionError, LookupError, OSError, TypeError, ValueError, AttributeError) as exc:
            report[clause] = {"status": "fail", "reason": f"Invalid acceptance evidence: {exc}; "
                              "recover the files from the same ADR-0139 H2 compiler shadow run"}
        else:
            report[clause] = {"status": "pass"}
    for scope in ("full direction matrix for kernel and domain", "full application and port directions",
                  "full projection and retrieval directions", "full technical support directions",
                  "full protocol directions", "remaining inbound, outbound and composition paths",
                  "H3C production PG 085–088", "H4 enforcement"):
        report[scope] = {"status": "not_applicable", "state": "HOLD"}
    return {"status": "fail" if any(item["status"] == "fail" for item in report.values()) else "pass",
            "bundles": report}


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
    version = release_compiler_version(rustc, matrix)
    head = output(["git", "rev-parse", "HEAD"]).strip()
    run(["git", "diff", "--quiet", "HEAD", "--"])
    dump(evidence / "pin.json", {"head": head, "compiler": version, "matrix": matrix})
    driver, sysroot = build_driver(work, rustc)
    import upload
    upload.fixture(work, evidence, driver, sysroot)
    fixtures(work, evidence, driver, rustc, sysroot)
    w2_fixture(work, evidence, driver, sysroot)
    roles = tomllib.loads((ROOT / "docs/architecture/modules.toml").read_text())
    phases, targets, times = collect_production(work, evidence, driver, cargo, matrix, roles)
    uploads = {}
    for phase in ("cold", "warm"):
        with (evidence / f"upload-{phase}-driver.tsv").open("w") as original:
            uploads[phase] = upload.verify(*upload.collect(work / phase, original))
        upload.catalog_role(roles, uploads[phase])
    assert uploads["cold"] == uploads["warm"], "U3 startup upload evidence drifted"
    dump(evidence / "upload-u3.json", {"head": head, "phases": uploads})
    w2 = {phase: w2_bindings(driver, work / phase, production=True) for phase in ("cold", "warm")}
    assert w2["cold"] == w2["warm"], "W2 compiler binding evidence drifted"
    dump(evidence / "w2-bindings.json", w2)
    i888_fixture(work, evidence, driver, cargo)
    run([driver, "--seal-h2-job"])
    for name in ("driver-receipts.tsv", "driver-receipts.sha256"):
        shutil.copyfile(work / name, evidence / name)
    native_observations = {phase: i888_report(i888_origins(work / phase), ROOT)
                           for phase in ("cold", "warm")}
    for phase, observation in native_observations.items():
        dump(evidence / f"i888-{phase}.json", observation)
    assert native_observations["cold"] == native_observations["warm"], "I888 compiler observations drifted"
    i888_production_check(native_observations["warm"])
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
    h3d = {}
    h3e = {}
    for phase, rows in phases.items():
        native[phase] = native_digest(rows)
        before = row_hashes(rows)
        h3d[phase] = h3d_checks(rows, H3D_PORTS)
        h3e[phase] = h3e_checks(rows)
        assert all(proof["chain"] and proof["application_port"] for proof in h3e[phase].values()), h3e[phase]
        sites, ledger = compiler_sites(scan, rows, targets, {**h3d[phase], **h3e[phase]})
        dump(evidence / f"{phase}-h3e-checks.json", h3e[phase])
        focused = h3c_positions(sites, rows)
        h3c[phase] = {point: [site["key"], checks] for point, (site, checks) in focused.items()}
        assert all(len(proof["chain"]) == 4 and proof["application_port"]
                   for proof in h3d[phase].values()), h3d[phase]
        assert h3c[phase]["077"][1]["before_listener"], "H3D gateway build must precede listener bind"
        startup_exact_controls(sites, {**h3d[phase], **h3e[phase]})
        dump(evidence / f"{phase}-h3d-checks.json", h3d[phase])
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
    assert h3d["cold"] == h3d["warm"], "async serve-only evidence differs between cold and warm"
    assert h3e["cold"] == h3e["warm"], "literal CLI evidence differs between cold and warm"
    dump(evidence / "native-digests.json", native)
    proof_controls(observer, env, work, evidence,
                   {"head": head, "matrix_source": matrix_source,
                    "witnesses": [*witnesses(sites), *(witness(site) for site, _ in focused.values()
                                                       if not site.get("registration"))],
                    "h3c": {point: site["key"] for point, (site, _) in focused.items()}, "h3d": True},
                   syn, ledger, h3c["warm"], h3d["warm"], h3e["warm"])
    confirmed = (evidence / "syn-with-proof.tsv").read_text()
    native_report, = (json.loads(line.split("\t", 1)[1]) for line in confirmed.splitlines()
                      if line.startswith("compiler-observation\t"))
    assert native_report == json.loads(json.dumps(native_observations["warm"])), "I888 Python and Rust observations differ"
    dump(evidence / "i888-rust.json", native_report)
    h3c_requirements(h3c["warm"])
    report = compare(syn, sites)
    report["registrations"] = dict(Counter("exact-match" if match else "stale"
                                           for match in outcomes["warm"].values()))
    position_rows = report.pop("positions")
    policy_key = [*H3C_SITES["068"][:4], "call"]
    policy, = (row for row in position_rows if [row[field] for field in
               ("file", "item", "profile", "position", "kind")] == policy_key)
    assert (policy["verdict"], policy["reason"]) == ("ALLOW", "exact-registration"), policy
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
    report["h3d"] = {"positions": len(h3d["warm"]), "registrations_added": 0,
                     "checks": "warm-h3d-checks.json"}
    report["h3e"] = {"positions": len(h3e["warm"]), "checks": "warm-h3e-checks.json",
                     "fixture": "h3e-fixture-green.json",
                     "registration_fixture": "h3e-registration-green.json"}
    report["i888"] = {key: native_observations["warm"][key] for key in ("before", "after")}
    report["i888"].update({"evidence": "i888-rust.json", "enforce": "HOLD", "new_allow": 0})
    report["active_adr_evidence"] = active_adr_evidence(evidence)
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
    elif sys.argv[1] == "verify-h3b":
        h3b_fixture_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-snapshot":
        snapshot_check(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3c":
        h3c_position(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h3c-async":
        h3c_async_check(json.load(sys.stdin))
    elif sys.argv[1] in {"verify-h3d-registration", "verify-startup-registration"}:
        startup_registration_green({"series": "H3D", **json.load(sys.stdin)})
    elif sys.argv[1] == "verify-h4-method":
        h4_method_checks(json.load(sys.stdin))
    elif sys.argv[1] == "verify-h4-registration":
        h4_registration_green(json.load(sys.stdin))
    elif sys.argv[1] == "verify-i888":
        i888_check(**json.load(sys.stdin))
    elif sys.argv[1] == "run-w2":
        required_w2()
    elif sys.argv[1] == "audit-active":
        print(json.dumps(active_adr_evidence(Path(sys.argv[2])), indent=2))
    else:
        assert sys.argv[1] == "run"
        main(Path(sys.argv[2]).resolve())
