"""Exact ADR-0139 U3 proof for the release gateway's document upload factory."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

TABLE = "humaux_gateway::bootstrap::RequestStoreFactories"
READS = "humaux_gateway::bootstrap::ContextRecallReadWiring"
APP = "humaux_gateway::mcp_application::GatewayMcpApplication"
TARGET = "humaux_adapters::document_repo::document_upload_port"
CONSTANT = "humaux_adapters::document_repo::DOCUMENT_UPLOAD_PORT_FACTORY"
CONFIGURE = "humaux_gateway::bootstrap::configure_artifact_upload"
GATEWAY_FILE = "bins/gateway/src/bootstrap.rs"
POLICY = {"file": GATEWAY_FILE, "profile": "humaux_gateway/lib []", "kind": "wiring-item", "item": CONFIGURE, "field": TABLE + "::document_upload",
          "target": TARGET, "sink": APP + "::artifact_upload"}
REQUIRED = {"adapter", "table", "receiver", "invoke", "configure", "install", "getter", "startup",
            "field-use", "factory-use", "target-use", "configure-use", "invoke-use", "install-use", "table-literal", "signature", "facade", "wiring", "application", "concrete-port"}


def unpack(records):
    tags, profiles = {}, {}
    for unit, row in records:
        source, crate, features, target, _ = unit
        assert source and crate and target, "U3 incomplete compiler unit"
        edge, owner, symbol, site, owner_id, target_id, owner_site, definition = row
        assert all((owner, symbol, site, owner_id, target_id)) and site != "-", "U3 incomplete native evidence"
        tags.setdefault(edge, []).append([owner, symbol, site, owner_id, target_id, owner_site, definition])
        profiles.setdefault(edge, []).append([crate, features, target])
    return tags, profiles


def collect(raw, original=None):
    def records():
        for receipt in sorted(raw.glob("*.tsv")):
            rows = []
            unit = None
            with receipt.open() as stream:
                for line in stream:
                    if line.startswith("upload-u3\t"):
                        rows.append(line.rstrip("\n").split("\t")[1:])
                    elif line.startswith("unit\t"):
                        assert unit is None, "U3 duplicate compiler unit"
                        unit = line.rstrip("\n").split("\t")[1:]
            assert unit and len(unit) == 5, "U3 missing compiler unit"
            for row in rows:
                if original is not None:
                    original.write("\t".join([*unit, "upload-u3", *row]) + "\n")
                yield unit, row
    return unpack(records())


def compiler_rows(stream, digest=None):
    records = []
    for line in stream:
        if digest is not None:
            digest.update(line)
        if b"\tupload-u3\t" in line:
            fields = line.rstrip(b"\n").decode().split("\t")
            if fields[5] == "upload-u3":
                records.append((fields[:5], fields[6:]))
    return verify(*unpack(records))


def sealed(open_file):
    digest = sha256()
    with open_file("driver-receipts.tsv") as stream:
        observed = compiler_rows(stream, digest)
    with open_file("driver-receipts.sha256") as stream:
        assert digest.hexdigest() == stream.read().decode().strip(), "U3 driver seal mismatch"
    for phase in ("cold", "warm"):
        with open_file(f"upload-{phase}-driver.tsv") as stream:
            assert compiler_rows(stream) == observed, f"U3 {phase} compiler rows differ from sealed driver"
    return observed


def verify(tags, profiles):
    assert len(tags.get("inventory", [])) == 1, "U3 missing or ambiguous release table inventory"
    inventory, = tags["inventory"]
    if inventory[1] == "absent":
        assert not set(tags) - {"inventory", "adapter", "signature", "receiver", "table-literal", "wiring", "concrete-port", "target-use"}, "U3 endpoint present outside the release table"
        return {"state": "absent", "profile": profiles["inventory"][0], "inventory": inventory}
    assert inventory[1] == "present", "U3 invalid table inventory"
    expected = REQUIRED | {"inventory"}
    assert set(tags) == expected, f"U3 incomplete factory, startup or port injection proof: {sorted(expected ^ set(tags))}"
    assert all(len(rows) == 1 for rows in tags.values()), "U3 duplicate endpoint or runtime reuse"
    assert tags["table"][0][4] == tags["adapter"][0][3], "U3 table selected another adapter constant"
    for use, selection in (("target-use", "adapter"), ("factory-use", "table")):
        assert tags[use][0][3:5] == tags[selection][0][3:5], "U3 factory used outside its selected startup binding"
    assert tags["adapter"][0][1] == TARGET and tags["table"][0][1] == CONSTANT, "U3 wrong adapter endpoint"
    for used, definition in (("configure-use", "configure"), ("invoke-use", "invoke"), ("install-use", "install")):
        assert tags[used][0][4] == tags[definition][0][3], "U3 selected another callable"
    assert tags["facade"][0][1] == "humaux_adapters::DOCUMENT_UPLOAD_PORT_FACTORY", "U3 changed re-export chain"
    assert tags["signature"][0][1].startswith("fn("), "U3 missing compiler function pointer signature"
    assert tags["invoke"][0][3:] == tags["field-use"][0][3:], "U3 field selection mismatch"
    assert tags["table-literal"][0][3:] == inventory[3:], "U3 another table initializer"
    assert tags["wiring"][0][4] == tags["receiver"][0][3], "U3 wrong application wiring"
    assert tags["adapter"][0][4] == tags["concrete-port"][0][3], "U3 wrong concrete port constructor"
    assert tags["receiver"][0][4] == inventory[3], "U3 wrong receiver table"
    for edge in REQUIRED - {"adapter", "signature", "concrete-port", "target-use"}:
        assert profiles[edge] == profiles["inventory"], "U3 mixed gateway profiles"
    assert all(profiles[edge] == profiles["adapter"] for edge in ("signature", "target-use", "concrete-port")), "U3 mixed adapter profiles"
    assert profiles["adapter"][0][2] == profiles["inventory"][0][2], "U3 mixed adapter target"
    return {"state": "proved", "policy": POLICY, "profiles": profiles, "edges": tags}


def catalog_role(catalog, observation):
    for item in catalog.get("direction_wiring", []):
        if item["file"] == GATEWAY_FILE and item["item"] == "bootstrap::configure_artifact_upload":
            assert item["kind"] == POLICY["kind"], "U3 upload assembly must be a wiring-item"
    # A fresh indirect call has no direct-site key in direction_wiring or historic DENY to migrate.
    declared = catalog.get("direction_factory_wiring", [])
    if observation["state"] == "absent":
        assert not declared, "U3 stale registration for absent upload endpoint"
        return
    assert declared == [POLICY], "U3 requires one exact catalog wiring-item for the upload endpoint"
    configure, = observation["edges"]["configure"]
    assert configure[0] == POLICY["item"] and configure[5].rsplit(":", 2)[0] == POLICY["file"], "U3 registered item source mismatch"
    crate, features, _ = observation["profiles"]["configure"][0]
    assert POLICY["profile"] == f"{crate}/lib [{features}]", "U3 registered profile mismatch"


def fixture(work, evidence, driver, sysroot):
    original = (Path(__file__).parent / "fixture/upload.rs.in").read_text()
    cases = {
        "clean": None,
        "absent": None,
        "alternate-table": ("    pub struct ContextRecallReadWiring", """    const OTHER: RequestStoreFactories =
        RequestStoreFactories { document_upload: humaux_adapters::document_repo::replacement };
    pub struct ContextRecallReadWiring"""),
        "alternative-return": ("            (self.request_stores.document_upload)", "            if root.is_absolute() { return Ok(Arc::new(())); }\n            (self.request_stores.document_upload)"),
        "wrong-factory": ("Factory = document_upload_port;", "Factory = replacement;"),
        "runtime-reuse": ("pub fn configure_artifact_upload(", "pub fn reuse(app: &mut GatewayMcpApplication) { let _ = configure_artifact_upload(app, None); }\n    pub fn configure_artifact_upload("),
        "runtime-factory": ("    pub struct GatewayBootstrap", "    fn request(pool: Arc<()>, root: PathBuf) { let _ = (humaux_adapters::DOCUMENT_UPLOAD_PORT_FACTORY)(pool, root); }\n    pub struct GatewayBootstrap"),
        "changed-sink": ("self.artifact_upload = Some(port);", "let mut other = None; other = Some(port);"),
        "substituted-port": ("application.install_artifact_upload(port)", "application.install_artifact_upload(Arc::new(()))"),
        "second-field-call": ("pub(crate) fn document_upload_port(&self", "fn other(&self, root: PathBuf) -> io::Result<Arc<dyn DocumentUploadPort>> { (self.request_stores.document_upload)(self.pool.clone(), root) }\n        pub(crate) fn document_upload_port(&self"),
    }
    command = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
               "--crate-type=rlib", "--emit=metadata", "-Awarnings"]
    receipts = {}
    expected_errors = {
        "alternate-table": "duplicate endpoint", "wrong-factory": "incomplete factory",
        "alternative-return": "incomplete factory", "runtime-reuse": "duplicate endpoint", "substituted-port": "incomplete factory",
        "runtime-factory": "duplicate endpoint", "changed-sink": "incomplete factory", "second-field-call": "duplicate endpoint",
    }
    for name, mutation in cases.items():
        path = work / "upload-fixture" / name
        path.mkdir(parents=True)
        source = original
        if name == "absent":
            source = original[:original.index("#[cfg(not(any(adapter, protocol)))]")] + """
#[cfg(not(any(adapter, protocol)))]
mod bootstrap {
    struct RequestStoreFactories {}
    impl RequestStoreFactories { const POSTGRES: Self = Self {}; }
}
"""
        if mutation:
            assert original.count(mutation[0]) == 1
            source = original.replace(*mutation)
        source_digest = sha256(source.encode()).hexdigest()
        sources = {"humaux_adapters": "crates/adapters/src/document_repo.rs",
                   "humaux_protocol": "crates/protocol/src/mcp.rs", "humaux_gateway": GATEWAY_FILE}
        for file in sources.values():
            src = path / file
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text(source)
        if not mutation:
            bundle = evidence / "upload-fixture-objects" / name
            bundle.mkdir(parents=True, exist_ok=True)
            (bundle / "source.rs").write_text(source)
        phases = {}
        for phase in (("cold",) if mutation else ("cold", "warm")):
            raw = path / phase
            raw.mkdir()
            outputs = (path / "metadata") if mutation else (bundle / phase)
            outputs.mkdir()
            artifacts = {}
            for crate, flags in [("humaux_adapters", ["--cfg", "adapter"]),
                                 ("humaux_protocol", ["--cfg", "protocol"]),
                                 ("humaux_gateway", ["--extern", f"humaux_adapters={outputs}/libhumaux_adapters.rmeta",
                                                      "--extern", f"humaux_protocol={outputs}/libhumaux_protocol.rmeta"])]:
                subprocess.run([*command, "--crate-name", crate, *flags, "--out-dir", outputs, sources[crate]], cwd=path,
                               env={**os.environ, "H2_RAW": str(raw)}, check=True)
                if not mutation:
                    result = outputs / f"lib{crate}.rmeta"
                    artifacts[crate] = {"source": sources[crate], "source_sha256": source_digest,
                                        "metadata": str(result.relative_to(evidence)),
                                        "metadata_sha256": sha256(result.read_bytes()).hexdigest()}
            try:
                with (evidence / f"upload-{name}-{phase}-driver.tsv").open("w") as witness:
                    phases[phase] = verify(*collect(raw, witness))
            except AssertionError as error:
                if not mutation:
                    raise
                assert expected_errors[name] in str(error), (name, error)
                (evidence / f"upload-{name}-red.log").write_text(str(error) + "\n")
            else:
                assert not mutation, f"U3 accepted {name}"
                assert phases[phase]["state"] == ("absent" if name == "absent" else "proved")
                rows = evidence / f"upload-{name}-{phase}-driver.tsv"
                (outputs / "manifest.json").write_text(json.dumps({"phase": phase, "revision": source_digest,
                    "units": artifacts, "driver": rows.name, "driver_sha256": sha256(rows.read_bytes()).hexdigest()}, indent=2))
        if phases:
            receipts[name] = {"head": source_digest, "phases": phases}

    before, after = receipts["absent"], receipts["clean"]
    absent, clean = before["phases"]["warm"], after["phases"]["warm"]
    approved = {"direction_factory_wiring": [POLICY]}
    wrong_role = {"file": GATEWAY_FILE, "item": "bootstrap::configure_artifact_upload", "kind": "outbound-item"}
    for name, catalog, witness, reason in (
        ("catalog-role", {**approved, "direction_wiring": [wrong_role]}, clean, "must be a wiring-item"),
        ("missing-registration", {}, clean, "one exact catalog wiring-item"),
        ("wrong-registration-role", {"direction_factory_wiring": [{**POLICY, "kind": "outbound-item"}]}, clean, "one exact catalog wiring-item"),
        ("duplicate-registration", {"direction_factory_wiring": [POLICY, POLICY]}, clean, "one exact catalog wiring-item"),
        ("wrong-registration-target", {"direction_factory_wiring": [{**POLICY, "target": CONSTANT}]}, clean, "one exact catalog wiring-item"),
        ("stale-registration", approved, absent, "stale registration"),
    ):
        try:
            catalog_role(catalog, witness)
        except AssertionError as error:
            assert reason in str(error), (name, error)
            (evidence / f"upload-{name}-red.log").write_text(str(error) + "\n")
        else:
            raise AssertionError(f"U3 accepted {name}")
    catalog_role({}, absent)
    catalog_role(approved, clean)
    (evidence / "upload-fixture-green.json").write_text(json.dumps(clean, indent=2))

    def compare(old, new, previous, current):
        return transition(old, new, before["head"], after["head"], before["head"], previous, current)

    mislabeled = {phase: {**observation, "policy": {**POLICY, "kind": "outbound-item"}}
                  for phase, observation in after["phases"].items()}
    for name, old, new, previous, reason in (
        ("outbound-role", before, {**after, "phases": mislabeled}, absent, "invalid role"),
        ("fabricated-old", before, after, clean, "sealed compiler"),
        ("missing-old", None, after, None, "exact observed base"),
        ("divergent-phase", before, {**after, "phases": {"cold": clean, "warm": absent}}, absent, "cold/warm"),
    ):
        try:
            compare(old, new, previous, clean)
        except AssertionError as error:
            assert reason in str(error), (name, error)
            (evidence / f"upload-{name}-red.log").write_text(str(error) + "\n")
        else:
            raise AssertionError(f"U3 accepted {name}")
    assert compare(before, after, absent, clean) == "new-startup-endpoint"
    prior = {"head": before["head"], "phases": {"cold": clean, "warm": clean}}
    assert transition(prior, after, before["head"], after["head"],
                      after["head"], clean, clean, bootstrap=True) == "preserved"
    for name, old, pinned, witness, expected in (
        ("normal-still-exact", prior, after["head"], clean, "exact observed base"),
        ("bootstrap-missing-old", None, after["head"], None, "prior proved endpoint"),
        ("bootstrap-absent-old", before, after["head"], absent, "prior proved endpoint"),
        ("bootstrap-wrong-head", prior, before["head"], clean, "exact main head"),
    ):
        try:
            transition(old, after, before["head"], after["head"], pinned,
                       witness, clean, bootstrap=name != "normal-still-exact")
        except AssertionError as error:
            assert expected in str(error), (name, error)
        else:
            raise AssertionError(f"U3 accepted {name}")
    altered = {**clean, "edges": {**clean["edges"], "signature": [
        [*clean["edges"]["signature"][0][:1], "fn() -> AnotherPort", *clean["edges"]["signature"][0][2:]]
    ]}}
    changed = {**after, "phases": {"cold": altered, "warm": altered}}
    try:
        transition(prior, changed, before["head"], after["head"], after["head"],
                   clean, altered, bootstrap=True)
    except AssertionError as error:
        assert "signature changed" in str(error), error
    else:
        raise AssertionError("U3 bootstrap accepted a changed signature")
    (evidence / "upload-transition-green.json").write_text(json.dumps({"base": before, "head": after}, indent=2))


def transition(old, new, base, head, pinned, old_witness, new_witness, bootstrap=False):
    def phases(receipt, revision):
        assert set(receipt) == {"head", "phases"} and receipt["head"] == revision, "U3 unexpected or stale endpoint receipt"
        cold, warm = (receipt["phases"][phase] for phase in ("cold", "warm"))
        assert set(receipt["phases"]) == {"cold", "warm"} and cold == warm, "U3 cold/warm receipt mismatch"
        if cold["state"] == "proved":
            assert cold["policy"] == POLICY and verify(cold["edges"], cold["profiles"]) == cold, "U3 invalid role or endpoint"
        else:
            assert cold["state"] == "absent" and set(cold) == {"state", "profile", "inventory"}, "U3 invalid absence proof"
            assert len(cold["inventory"]) == 7 and cold["inventory"][1] == "absent", "U3 invalid absence inventory"
        return cold

    after = phases(new, head)
    before = phases(old, base) if old is not None else None
    assert before == old_witness and after == new_witness, "U3 comparison differs from sealed compiler observations"
    if after["state"] == "proved":
        if bootstrap:
            assert pinned == head and base != head and before is not None and before["state"] == "proved", "U3 bootstrap requires prior proved endpoint and exact main head"
        else:
            assert base == pinned and before is not None, "U3 admission requires exact observed base"
        assert (before.get("profile") or before["profiles"]["inventory"][0]) == after["profiles"]["inventory"][0], "U3 base profile mismatch"
        if before["state"] == "proved":
            assert before["edges"]["signature"][0][1] == after["edges"]["signature"][0][1], "U3 admitted signature changed"
            return "preserved"
        return "new-startup-endpoint"
    assert before is None or before["state"] == "absent", "U3 admitted endpoint removed"
    return "absent"
