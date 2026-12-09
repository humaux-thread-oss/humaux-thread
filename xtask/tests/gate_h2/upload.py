"""Exact ADR-0139 U3 proof for the release gateway's document upload factory."""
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
POLICY = {"kind": "wiring-item", "item": CONFIGURE, "field": TABLE + "::document_upload",
          "target": TARGET, "sink": APP + "::artifact_upload"}
REQUIRED = {"adapter", "table", "receiver", "invoke", "configure", "install", "getter", "startup",
            "field-use", "configure-use", "invoke-use", "install-use"}


def collect(raw):
    tags = {}
    profiles = {}
    for receipt in sorted(raw.glob("*.tsv")):
        with receipt.open() as stream:
            rows = []
            for line in stream:
                if line.startswith("upload-u3\t"):
                    rows.append(line.rstrip("\n").split("\t")[1:])
                elif line.startswith("unit\t"):
                    _, _, crate, features, target, _ = line.rstrip("\n").split("\t")
            if rows:
                profile = [crate, features, target]
                for edge, owner, symbol, path, owner_id, target_id in rows:
                    tags.setdefault(edge, []).append([owner, symbol, path, owner_id, target_id])
                    profiles.setdefault(edge, []).append(profile)
    return tags, profiles


def verify(tags, profiles):
    assert len(tags.get("inventory", [])) == 1, "U3 missing or ambiguous release table inventory"
    inventory, = tags["inventory"]
    if inventory[1] == "absent":
        assert not set(tags) - {"inventory", "adapter", "receiver"}, "U3 endpoint present outside the release table"
        return {"state": "absent", "profile": profiles["inventory"][0], "inventory": inventory}
    assert inventory[1] == "present", "U3 invalid table inventory"
    expected = REQUIRED | {"inventory"}
    assert set(tags) == expected, f"U3 incomplete factory, startup or port injection proof: {sorted(expected ^ set(tags))}"
    assert all(len(rows) == 1 for rows in tags.values()), "U3 duplicate endpoint or runtime reuse"
    assert tags["table"][0][4] == tags["adapter"][0][3], "U3 table selected another adapter constant"
    assert tags["adapter"][0][1] == TARGET and tags["table"][0][1] == CONSTANT, "U3 wrong adapter endpoint"
    for used, definition in (("configure-use", "configure"), ("invoke-use", "invoke"), ("install-use", "install")):
        assert tags[used][0][4] == tags[definition][0][3], "U3 selected another callable"
    for edge in REQUIRED - {"adapter"}:
        assert profiles[edge] == profiles["inventory"], "U3 mixed gateway profiles"
    assert profiles["adapter"][0][2] == profiles["inventory"][0][2], "U3 mixed adapter target"
    return {"state": "proved", "policy": POLICY, "profiles": profiles, "edges": tags}


def fixture(work, evidence, driver, sysroot):
    original = (Path(__file__).parent / "fixture/upload.rs.in").read_text()
    cases = {
        "clean": None,
        "wrong-factory": ("Factory = document_upload_port;", "Factory = replacement;"),
        "runtime-reuse": ("pub fn configure_artifact_upload(", "pub fn reuse(app: &mut GatewayMcpApplication) { let _ = configure_artifact_upload(app, None); }\n    pub fn configure_artifact_upload("),
        "substituted-port": ("application.install_artifact_upload(port)", "application.install_artifact_upload(Arc::new(()))"),
        "second-field-call": ("pub(crate) fn document_upload_port(&self", "fn other(&self, root: PathBuf) -> io::Result<Arc<()>> { (self.request_stores.document_upload)(self.pool.clone(), root) }\n        pub(crate) fn document_upload_port(&self"),
    }
    command = [driver, sysroot / "bin/rustc", "--sysroot", sysroot, "--edition=2024",
               "--crate-type=rlib", "--emit=metadata", "-Awarnings"]
    for name, mutation in cases.items():
        path = work / "upload-fixture" / name
        path.mkdir(parents=True)
        raw = path / "raw"
        raw.mkdir()
        source = original
        if mutation:
            assert original.count(mutation[0]) == 1
            source = original.replace(*mutation)
        (path / "lib.rs").write_text(source)
        for crate, flags in [("humaux_adapters", ["--cfg", "adapter"]),
                             ("humaux_protocol", ["--cfg", "protocol"]),
                             ("humaux_gateway", ["--extern", "humaux_adapters=libhumaux_adapters.rmeta",
                                                  "--extern", "humaux_protocol=libhumaux_protocol.rmeta"])]:
            subprocess.run([*command, "--crate-name", crate, *flags, "lib.rs"], cwd=path,
                           env={**os.environ, "H2_RAW": str(raw)}, check=True)
        try:
            report = verify(*collect(raw))
        except AssertionError as error:
            if not mutation:
                raise
            (evidence / f"upload-{name}-red.log").write_text(str(error) + "\n")
        else:
            assert not mutation and report["state"] == "proved", f"U3 accepted {name}"
            (evidence / "upload-fixture-green.json").write_text(json.dumps(report, indent=2))

def transition(old, new, base, head, pinned):
    def phases(receipt, revision):
        assert set(receipt) == {"head", "phases"} and receipt["head"] == revision, "U3 unexpected or stale endpoint receipt"
        cold, warm = (receipt["phases"][phase] for phase in ("cold", "warm"))
        assert set(receipt["phases"]) == {"cold", "warm"} and cold == warm, "U3 cold/warm receipt mismatch"
        if cold["state"] == "proved":
            assert cold["policy"] == POLICY and verify(cold["edges"], cold["profiles"]) == cold, "U3 invalid role or endpoint"
        else:
            assert cold["state"] == "absent" and set(cold) == {"state", "profile", "inventory"}, "U3 invalid absence proof"
            assert len(cold["inventory"]) == 5 and cold["inventory"][1] == "absent", "U3 invalid absence inventory"
        return cold

    after = phases(new, head)
    before = phases(old, base) if old is not None else None
    if after["state"] == "proved":
        assert base == pinned and before is not None, "U3 admission requires exact observed base"
        assert (before.get("profile") or before["profiles"]["inventory"][0]) == after["profiles"]["inventory"][0], "U3 base profile mismatch"
        return "preserved" if before["state"] == "proved" else "new-startup-endpoint"
    assert before is None or before["state"] == "absent", "U3 admitted endpoint removed"
    return "absent"
