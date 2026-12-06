"""Report the exact card write set and evidence-backed COMMON exemptions."""

import argparse
import ast
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from zipfile import BadZipFile, ZipFile


GENERATED = ("docs/architecture/db_objects.md", "docs/architecture/dependency_map.md")
SHADOW = "xtask/tests/gate_h2/shadow.py"
CATALOG = "docs/architecture/backup_catalog.toml"
RLS = "bins/maintenance/src/rls_check.rs"
MODULES = "docs/architecture/modules.toml"
OPERATIONS = "bins/gateway/src/mcp_application.rs"
POOL_TEST = "bins/maintenance/src/deploy_check.rs"
GROUPS = {"entry", "application", "outbound", "test", "catalog", "other"}
OID = r"[a-f0-9]{40}"
ZERO_DELTAS = ("added_cross_file_allow", "deny_added", "deny_removed", "changed_verdict_positions")
TABLE = r"[a-z_][a-z_0-9]*\.[a-z_][a-z_0-9]*"


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True, check=True)
    return result.stdout


def changed_files(base, head):
    raw = git("diff", "--raw", "-z", "--no-renames", base, head, "--").split(b"\0")
    for info, path in zip(raw[0:-1:2], raw[1::2]):
        old, new, _, _, status = info.decode().split()
        yield os.fsdecode(path), old == ":100644" and new == "100644" and status == "M"


def patch(base, head, paths, context=0):
    return git("--literal-pathspecs", "-c", "core.abbrev=7", "diff", "--no-ext-diff",
               "--no-textconv", "--no-color", "--no-renames", "--binary",
               "--diff-algorithm=myers", "--no-indent-heuristic", "--src-prefix=a/",
               "--dst-prefix=b/", f"-U{context}", base, head, "--", *paths)


def blob(revision, path):
    return git("show", f"{revision}:{path}").decode("utf-8")


def optional_blob(revision, path):
    try:
        return blob(revision, path)
    except (subprocess.CalledProcessError, UnicodeDecodeError):
        return ""


def hunks(diff):
    pattern = rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@"
    for match in re.finditer(pattern, diff, re.MULTILINE):
        old, old_size, new, new_size = match.groups()
        yield (range(int(old), int(old) + int(old_size or 1)),
               range(int(new), int(new) + int(new_size or 1)))


def fenced(body, label):
    blocks = re.findall(rf"^```{label}[ \t]*\n([\s\S]*?)^```[ \t]*$", body, re.M)
    return blocks[0] if len(blocks) == 1 else None


def exact_paths(lines):
    paths = lines.strip().splitlines()
    if not paths or len(set(paths)) != len(paths) or any(
        not re.fullmatch(r"[\w./-]+", path) or any(part in ("", ".", "..") for part in path.split("/"))
        for path in paths
    ):
        return None
    return set(paths)


def whitelist(card):
    sections = re.findall(r"^## (?:写集|Write set)[ \t]*\n([\s\S]*?)(?=^#{1,2} |\Z)", card, re.M)
    if len(sections) != 1:
        return None
    paths = []
    for line in sections[0].strip().splitlines():
        match = re.fullmatch(r"- `([\w./-]+)`", line)
        if not match:
            return None
        paths.append(match[1])
    return exact_paths("\n".join(paths))


def json_object(raw):
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def h2_receipt_matches(evidence, base, head):
    receipt = evidence.get("h2")
    if not isinstance(receipt, dict):
        return False
    for phase in ("cold", "warm"):
        delta = receipt.get(phase)
        if (not isinstance(delta, dict) or delta.get("base") != base or delta.get("head") != head
                or any(type(delta.get(key)) is not int or delta[key] != 0 for key in ZERO_DELTAS)):
            return False
    return True


def header_fields(text):
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines)
                  if line.strip() and not re.match(r"\s*//(?![!/])", line)), len(lines))
    fields = {}
    field = None
    for i, line in enumerate(lines[start:], start + 1):
        if not line.startswith("//!"):
            break
        match = re.fullmatch(r"//! (Depends-on|Called-by): (.+)", line)
        if match:
            name = match[1]
            if name in fields:
                return {}
            field = fields[name] = [i]
        elif field and re.fullmatch(r"//! {2,}[^\s].*", line):
            field.append(i)
        else:
            field = None
    for name, positions in list(fields.items()):
        value = " ".join(lines[i - 1][3:].strip() for i in positions).split(": ", 1)[1]
        items = r"\[(?:[\w.:@/<>*+-]+(?:,\s*[\w.:@/<>*+-]+)*)?\]"
        service = rf"\w+\([\w:-]+\)(?: [rwx]={items})*"
        services = rf"\[(?:{service}(?:,\s*{service})*)?\]"
        pattern = (rf"(?P<callers>{items})" if name == "Called-by" else
                   rf"crates=(?P<crates>{items}); services=(?P<services>{services}); "
                   rf"env=(?P<env>{items}); modules=(?P<modules>{items})")
        match = re.fullmatch(pattern, value)
        if not match:
            return {}
        fields[name] = (set(positions), {key: set(re.findall(service if key == "services" else r"[\w.:@/<>*+-]+", entries))
                                         for key, entries in match.groupdict().items()})
    return fields


def header_ranges(path, old, new):
    if not path.startswith(("bins/", "crates/", "xtask/")):
        return set(), set()
    if path.endswith(".rs"):
        return tuple(set().union(*(i for i, _ in header_fields(source).values())) for source in (old, new))
    if path.endswith("/Cargo.toml"):
        def comments(source):
            lines = source.splitlines()
            return {i: (match[1], lines[i]) for i, line in enumerate(lines, 1) if i < len(lines)
                    and (match := re.fullmatch(r"(# why: .+; used-by: )\[[\w:., -]*\]", line))
                    and re.match(r"[\w-]+\s*=", lines[i])}

        before, after = comments(old), comments(new)
        return ({i for i, value in before.items() if value in after.values()},
                {i for i, value in after.items() if value in before.values()})
    return set(), set()


def snapshot_lines(text):
    match = re.search(r'^BASELINE = \{\n    "rows": [1-9][0-9]*,\n'
                      r'    "before": "[a-f0-9]{64}",\n    "after": "[a-f0-9]{64}",$', text, re.M)
    if not match:
        return set()
    start = text.count("\n", 0, match.start()) + 2
    return set(range(start, start + 3))


def h2_registration_block(source):
    try:
        assignments = [node for node in ast.parse(source).body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "BASELINE" for target in node.targets)]
        assignment, = assignments
        target, = assignment.targets
        literal = assignment.value
        if not isinstance(target, ast.Name) or not isinstance(literal, ast.Dict) or len(literal.keys) != 1:
            return None
        value = ast.literal_eval(literal)
        keys = value.get("registrations")
        if not isinstance(keys, list) or any(not isinstance(key, list) or len(key) != 5 or key[4] != "call"
                                             or any(not isinstance(part, str) or not part for part in key)
                                             for key in keys):
            return None
        if keys != [list(key) for key in sorted(set(map(tuple, keys)))]:
            return None
        rows, = literal.values
        if not isinstance(rows, ast.List):
            return None
        lines = source.encode().splitlines(keepends=True)
        outside = (b"".join(lines[:rows.lineno - 1]) + lines[rows.lineno - 1][:rows.col_offset],
                   lines[rows.end_lineno - 1][rows.end_col_offset:] + b"".join(lines[rows.end_lineno:]))
        return keys, outside
    except (SyntaxError, TypeError, ValueError):
        return None


def h2_registration_receipt(evidence, base, head, added):
    if not h2_receipt_matches(evidence, base, head):
        return False
    cold, warm = (evidence["h2"][phase] for phase in ("cold", "warm"))
    try:
        migrations = cold["migrations"]
        proved = [item["new"]["site"] for item in migrations if item["target_kind"] == "exact-registration"]
        return migrations == warm["migrations"] and all(key in proved for key in added) and all(
            phase.get("registration_audit") == {"status": "pass", "added": added, "removed": []}
            and type(phase.get("unexpected_positions_in_unchanged_files")) is int
            and phase["unexpected_positions_in_unchanged_files"] == 0
            and type(phase.get("aligned_positions")) is int and phase["aligned_positions"] > 0
            for phase in (cold, warm)
        )
    except (KeyError, TypeError):
        return False


def h2_registration_audit(old, new, pinned, evidence, base, head):
    previous, candidate = h2_registration_block(old), h2_registration_block(new)
    if previous is None and candidate is None:
        return {"status": "not_applicable"}
    if previous is not None and candidate is not None and previous[0] == candidate[0]:
        return {"status": "not_applicable"}
    if previous is None or candidate is None or previous[1] != candidate[1]:
        return {"status": "fail", "reason": "H2 edits outside the registration literal or an invalid literal; "
                "keep shadow.py BASELINE registration edits separate from observer logic"}
    main = h2_registration_block(pinned)
    if main is None or any(key not in candidate[0] for key in main[0]):
        return {"status": "fail", "reason": "H2 pinned main registration missing; keep main keys and add only "
                "sites proved by xtask/tests/gate_h2/migrations.d/<card>.toml"}
    added = [key for key in candidate[0] if key not in main[0]]
    if not h2_registration_receipt(evidence, base, head, added):
        return {"status": "fail", "reason": "H2 cold/warm registered keys lack matching zero-residual proof; "
                "attach the pinned-main *-main-delta.json from the native H2 job"}
    return {"status": "pass"}


def declared_change(evidence, group, path):
    declarations = evidence.get(group)
    item = declarations.get(path) if isinstance(declarations, dict) else None
    if isinstance(item, dict) and isinstance(item.get("reason"), str) and item["reason"].strip():
        return item
    return {}


def migration_evidence(base, head, paths):
    return "\n".join("\n".join(line[1:] for line in patch(base, head, [path]).decode().splitlines()
                              if line.startswith("+") and not line.startswith("+++ "))
                     for path in sorted(paths) if re.fullmatch(r"migrations/[^/]+\.sql", path))


def registration_edit(path, old, new, ranges):
    if path == CATALOG:
        try:
            before, after = tomllib.loads(old), tomllib.loads(new)
        except ValueError:
            return None
        added = after.keys() - before.keys()
        if len(added) != 1 or any(after.get(key) != value for key, value in before.items()):
            return None
        table, = added
        inserted = set().union(*(set(right) for _, right in ranges))
        if not any(left for left, _ in ranges):
            lines = new.split("\n")
            start = next((i for i, line in enumerate(lines, 1) if line == f'["{table}"]'), None)
            if start is not None:
                end = next((i for i in range(start, len(lines)) if lines[i].startswith("[")), len(lines))
                if all(start <= i <= end or not lines[i - 1].strip() for i in inserted):
                    return table, None, None
    if path == RLS and len(ranges) == 1:
        left, right = ranges[0]
        lines = new.split("\n")
        if not left and len(right) == 1:
            line = lines[right.start - 1]
            match = re.fullmatch(r'    cell!\("(' + TABLE + r')", "(role_[a-z_]+)", '
                                 r'\[((?:"[A-Z]+"(?:, "[A-Z]+")*)?)\]\),', line)
            prefix = ("\n".join(lines[:right.start - 1]) + "\n").rsplit("const MATRIX: &[Cell] = &[\n", 1)
            if match and len(prefix) == 2 and "\n];" not in prefix[1]:
                return match[1], match[2], set(re.findall(r'"([A-Z]+)"', match[3]))
    return None


def registration_matches(edit, sql):
    table, role, privileges = edit
    if not re.search(r"^\s*CREATE TABLE\s+(?:IF NOT EXISTS\s+)?" + re.escape(table) + r"\s*\(",
                     sql, re.M | re.I):
        return False
    if role is None:
        return True
    grants = set()
    for match in re.finditer(r"\bGRANT\s+([A-Z ,]+?)\s+ON\s+(?:TABLE\s+)?" + re.escape(table)
                             + r"\s+TO\s+([^;]+);", sql, re.I):
        roles = set(re.findall(r"\b\w+\b", match[2].lower()))
        if "public" in roles or "with" in roles:
            return False
        if role in roles:
            grants.update(part.strip().upper() for part in match[1].split(","))
    return grants == privileges


def count_edit(path, old, new, ranges):
    if not re.fullmatch(r"(?:[^/]+/)*tests/[^/]+\.rs", path) or len(ranges) != 1:
        return None
    left, right = ranges[0]
    if len(left) != 1 or len(right) != 1:
        return None
    before, after = old.split("\n")[left.start - 1], new.split("\n")[right.start - 1]
    for pattern in (
        r'(\s*assert_eq!\([\w.]+\.len\(\), )([0-9]+)(\);)',
        r'(\s*assert!\(\w+\.contains\("SUPPORTED_OPERATION_KEYS: \[&str; )([0-9]+)(\]"\)\);)',
    ):
        a, b = re.fullmatch(pattern, before), re.fullmatch(pattern, after)
        if a and b and a[1] == b[1] and a[3] == b[3] and int(b[2]) == int(a[2]) + 1:
            return right.start, int(a[2]), int(b[2]), "operations" if "SUPPORTED_OPERATION_KEYS" in before else None
    return None


def operation_keys(source):
    match = re.search(r"^pub const SUPPORTED_OPERATION_KEYS: \[&str; (\d+)\] = \[\n(.*?)^\];", source, re.M | re.S)
    if not match:
        return set()
    keys = [line.strip().removesuffix(",") for line in match[2].splitlines() if line.strip()]
    if len(set(keys)) == len(keys) == int(match[1]) and all(
        re.fullmatch(r'"[a-z_]+\.[a-z_]+"|\w+::\w+\.operation_key\(\)', key) for key in keys
    ):
        return set(keys)
    return set()


def tool_keys(source):
    manifest = json_object(source).get("tools")
    if isinstance(manifest, list) and all(isinstance(item, dict) and isinstance(item.get("name"), str)
                                          for item in manifest):
        return {item["name"] for item in manifest}
    return set()


def count_matches(edit, declaration, base, head, paths):
    line, old_count, new_count, source_kind = edit
    sources = {"operations": (OPERATIONS, operation_keys), "tools": ("contracts/mcp/manifest.json", tool_keys)}
    kind = declaration.get("source", source_kind)
    if (not isinstance(kind, str) or kind not in sources or (source_kind and kind != source_kind)
            or type(declaration.get("line")) is not int or declaration["line"] != line):
        return False
    path, keys = sources[kind]
    if path not in paths:
        return False
    before, after = (keys(optional_blob(ref, path)) for ref in (base, head))
    return len(before) == old_count and len(after) == new_count and before < after


def owners(catalog, path):
    return {row["id"] for row in catalog.get("module", []) if path in row.get("files", [])} | {
        owner for row in catalog.get("shared_file", []) if row.get("path") == path for owner in row["contexts"]
    }


def owner_edit(old, new, ranges, added_paths):
    try:
        before, after = tomllib.loads(old), tomllib.loads(new)
        previous, current = before.pop("shared_file", []), after.pop("shared_file", [])
        added = [row for row in current if row not in previous]
        if before != after or len(added) != 1 or [row for row in current if row != added[0]] != previous:
            return False
        row, = added
        path, contexts = row["path"], set(row["contexts"])
        if (set(row) != {"path", "contexts"} or not contexts or path not in added_paths
                or "/tests/" not in path or not path.endswith(".rs")):
            return False
        neighbor = any(Path(other["path"]).parent == Path(path).parent and set(other["contexts"]) == contexts
                       for other in previous)
        inserted = "\n".join(new.splitlines()[i - 1] for left, right in ranges for i in right)
        return (neighbor and not any(left for left, _ in ranges)
                and tomllib.loads(inserted) == {"shared_file": [row]})
    except (KeyError, TypeError, ValueError):
        return False


def empty_env_key(path, old, new, ranges):
    if not re.fullmatch(r"deploy/env/values/[a-z-]+\.env", path) or len(ranges) != 1:
        return None
    left, right = ranges[0]
    if left or len(right) != 1:
        return None
    match = re.fullmatch(r"(HUMAUX_[A-Z0-9_]+)=", new.splitlines()[right.start - 1])
    if match and not re.search(rf"^{match[1]}=", old, re.M):
        return match[1]


def native_evidence(run_id, head, event):
    if type(run_id) is not int or run_id <= 0:
        return {}, False
    repo = event["repository"]["full_name"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        return {}, False

    def api(endpoint):
        return subprocess.run(["gh", "api", f"repos/{repo}/actions/{endpoint}"], capture_output=True,
                              check=True, timeout=20).stdout

    try:
        run = json.loads(api(f"runs/{run_id}"))
        if (run["path"] != ".github/workflows/ci.yml" or run["event"] != "pull_request"
                or run["head_sha"] != head or run["status"] != "completed"):
            return {}, False
        jobs = json.loads(api(f"runs/{run_id}/attempts/{run['run_attempt']}/jobs?per_page=100"))["jobs"]
        steps = {(job["name"], step["name"]) for job in jobs for step in job["steps"]
                 if step["conclusion"] == "success"}
        generated = ("fmt + check + clippy + xtask gates", "cargo xtask dep-map --check") in steps
        if ("ADR-0139 H2 compiler shadow", "Compare H2 with the pinned main artifact") not in steps:
            return {}, generated
        artifacts = json.loads(api(f"runs/{run_id}/artifacts?per_page=100"))["artifacts"]
        artifact, = (item for item in artifacts if item["name"] == f"direction-shadow-{head}" and not item["expired"])
        with ZipFile(BytesIO(api(f"artifacts/{artifact['id']}/zip"))) as archive:
            return {phase: json.loads(archive.read(f"{phase}-main-delta.json")) for phase in ("cold", "warm")}, generated
    except (OSError, ValueError, KeyError, BadZipFile, subprocess.SubprocessError):
        return {}, False


def approved_edit(base, head, path, approval, evidence):
    entries = approval.get("paths")
    entry = entries.get(path) if isinstance(entries, dict) else None
    if (not isinstance(entry, dict) or not declared_change(evidence, "approved_paths", path)
            or entry.get("patch_sha256") != sha256(patch(base, head, [path])).hexdigest()):
        return None
    kind = entry.get("kind")
    group = entry.get("group")
    if kind == "entry" and group == "entry" and path.startswith("bins/") and path.endswith(".rs"):
        return group, False
    if kind == "owner" and isinstance(group, str) and group in GROUPS:
        catalog = tomllib.loads(optional_blob(base, MODULES))
        if entry.get("owner") in owners(catalog, path):
            return group, False
    if kind == "pool" and path == POOL_TEST and group == "test" and pool_topology_matches(base, head, entry):
        return group, True
    if (kind == "normalize-reexport" and group == "application" and "NORMALIZE" in approval["id"]
            and type(approval.get("limit")) is int and approval["limit"] > 10
            and path == "crates/domain/src/lib.rs"):
        return group, False
    return None


def pool_topology_matches(base, head, approval):
    def topology(revision):
        source = blob(revision, POOL_TEST)
        body = re.search(r"^    fn pool_budget_every_binary_topology\(\).*?(?=^    }$)", source, re.M | re.S)
        if not body:
            return {}
        expected = re.search(r"assert_eq!\(\s*sites,\s*BTreeMap::from\(\s*\[(.*?)\]", body[0], re.S)
        if not expected:
            return {}
        names = dict(re.findall(r'\b(?:let|const) (\w+)(?:: &str)?\s*=\s*"([^"\n]+)";', source))
        entries = re.findall(r'\(("[^"\n]+"|\w+), (\d+)\)', expected[1])
        return {names.get(key, key.strip('"')): int(count) for key, count in entries}

    # COMMON L76 binds the factory split to the owner-approved patch and keys.
    old, new = topology(base), topology(head)
    keys = approval.get("keys")
    if not old or not new or not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
        return False
    return (sum(old.values()) == sum(new.values())
            and {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)} == set(keys))


def main_merge_issues(base, head, pr_base):
    issues = []
    for merge in git("rev-list", "--first-parent", "--merges", f"{base}..{head}").decode().splitlines():
        parents = git("rev-list", "--parents", "-n", "1", merge).decode().split()[1:]
        if len(parents) != 2:
            continue
        before, incoming = parents
        if subprocess.run(["git", "merge-base", "--is-ancestor", incoming, pr_base]).returncode != 0:
            continue
        old_base = git("merge-base", before, incoming).decode().strip()
        old_paths = dict(changed_files(old_base, before))
        new_paths = dict(changed_files(incoming, merge))
        if old_paths.keys() != new_paths.keys():
            issues.append(f"main merge {merge} changed the net path set ({', '.join(sorted(old_paths.keys() ^ new_paths.keys()))}); "
                          "restore the exact card scope or obtain a named scope decision")
        for path in old_paths.keys() & new_paths.keys() & dict(changed_files(old_base, incoming)).keys():
            old, main, result = (optional_blob(ref, path) for ref in (before, incoming, merge))
            if path == RLS:
                cells = lambda source: set(re.findall(r"\bcell!\([\s\S]*?\),", source))
                if not (cells(old) | cells(main)) <= cells(result):
                    issues.append(f"{path}: main merge removed ACL cells; retain the union or ask the coordinator")
            elif path.endswith(".rs"):
                fields = header_fields(result)
                for parent in (old, main):
                    if any(not entries <= fields.get(name, (None, {}))[1].get(key, set())
                           for name, (_, groups) in header_fields(parent).items() for key, entries in groups.items()):
                        issues.append(f"{path}: main merge removed header metadata; retain the union or ask the coordinator")
                        break
    return issues


def default_group(path):
    if path.endswith(".rs"):
        if "/tests/" in path:
            return "test"
        if path.startswith("bins/"):
            return "entry"
        if path.startswith("crates/application/"):
            return "application"
        if path.startswith(("crates/adapters/", "crates/domain/")):
            return "outbound"
    if path == MODULES or path in GENERATED:
        return "catalog"
    return "other"


def classify(base, head, pr_base, allowed, evidence, policy, approval, *, cmt=False, generated_verified=False):
    changes = list(changed_files(base, head))
    paths = {path for path, _ in changes}
    allowed_paths = paths & (allowed or set())
    generated = [path for path, regular in changes if regular and path in GENERATED]
    generated_hash = sha256(patch(base, head, generated, context=3)).hexdigest() if generated else None
    generated_verified |= bool(generated_hash and approval.get("generated_patch_sha256") == generated_hash)
    h2_ok = h2_receipt_matches(evidence, pr_base, head)
    h2_audit = {"status": "not_applicable"}
    files, review, violations, charged = [], [], [], []
    groups = policy.get("groups", {})
    if not isinstance(groups, dict) or any(not isinstance(group, str) or group not in GROUPS
                                          for group in groups.values()) or set(groups) - (allowed or set()):
        groups = {}
        violations.append("invalid file groups; copy the exact card group assignments into write-set-policy")
    sql = migration_evidence(base, head, allowed_paths)
    added_paths = ({path for path in allowed_paths if not git("ls-tree", "-z", base, "--", path)}
                   if MODULES in paths else set())
    for path, regular in changes:
        ranges = list(hunks(patch(base, head, [path])))
        old = new = ""
        if regular and ranges:
            try:
                old, new = blob(base, path), blob(head, path)
            except UnicodeDecodeError:
                regular = False
        headers = header_ranges(path, old, new)
        snapshots = (snapshot_lines(old), snapshot_lines(new)) if path == SHADOW else (set(), set())
        if regular and path == SHADOW:
            try:
                pinned = old if base == pr_base else blob(pr_base, path)
            except (subprocess.CalledProcessError, UnicodeDecodeError):
                pinned = ""
            h2_audit = h2_registration_audit(old, new, pinned, evidence, pr_base, head)
        row = registration_edit(path, old, new, ranges) if regular else None
        count = count_edit(path, old, new, ranges) if regular else None
        env_key = empty_env_key(path, old, new, ranges) if regular else None
        owner = regular and path == MODULES and owner_edit(old, new, ranges, added_paths)
        entries = []
        outside = None if allowed is None else path not in allowed
        special = approved_edit(base, head, path, approval, evidence) if approval else None
        exempt = True
        reasons = []
        for left, right in ranges or [(range(0), range(0))]:
            category = "substantive"
            reason = "substantive change outside the card; restore the line or obtain a named scope decision"
            if special:
                category, reason = "approved-exception", None
            elif not (regular and (left or right)):
                reason = "substantive file addition, removal, mode change or non-text diff; check the exact card paths"
            elif path in GENERATED:
                category = "generated"
                reason = None if generated_verified and generated_hash == evidence.get("generated_patch_sha256") else (
                    "generated patch SHA-256 or provenance missing; use native dep-map output and attach its CI run")
            elif path == SHADOW and h2_audit["status"] == "pass":
                category, reason = "h2-registrations", None
            elif path == SHADOW and h2_audit["status"] == "fail":
                reason = h2_audit["reason"]
            elif set(left) <= headers[0] and set(right) <= headers[1]:
                category, reason = "header-metadata", None
            elif left and right and set(left) <= snapshots[0] and set(right) <= snapshots[1]:
                category, reason = "h2-values", None
            elif row:
                category = "registration-row"
                declaration = declared_change(evidence, "registrations", path)
                reason = None if declaration.get("table") == row[0] and registration_matches(row, sql) else (
                    "registration is missing its reason, new table or exact ACL; match the allowlisted migration and rls-check")
            elif owner:
                category = "owner-row"
                reason = None if declared_change(evidence, "registrations", path) else (
                    "list the single new shared_file and its same-directory owner in PR evidence")
            elif env_key:
                category = "env-row"
                declaration = declared_change(evidence, "env", path)
                source = declaration.get("source")
                reason = (None if declaration.get("key") == env_key and isinstance(source, str)
                          and source in allowed_paths and source.endswith(".rs")
                          and f'"{env_key}"' not in optional_blob(base, source)
                          and f'"{env_key}"' in optional_blob(head, source) else
                          "empty env key lacks a new allowlisted source declaration; run deploy-env-check")
            elif count:
                category = "count-row"
                reason = None if count_matches(count, declared_change(evidence, "counts", path), base, head, allowed_paths) else (
                    "count increment is not backed by the canonical operation/tool set; declare the exact line and source")
            if category in ("generated", "header-metadata", "h2-values") and not h2_ok:
                reason = (reason + "; " if reason else "") + (
                    "missing, stale or nonzero H2 cold/warm delta receipt; attach the native exact-base/head H2 run")
            entry = dict(old_line=left.start, new_line=right.start, category=category)
            if outside is None:
                reason = "card write set is missing or unsupported" + (f"; {reason}" if reason else "")
            exempt &= reason is None
            if reason:
                reasons.append(dict(path=path, **entry, reason=reason))
            entries.append(entry)
        if (outside is not False or all(entry["category"] != "substantive" for entry in entries)
                or (path == SHADOW and h2_audit["status"] == "fail")):
            review.extend(reasons)
        if (isinstance(policy.get("id"), str) and "NORMALIZE" in policy["id"] and path == "crates/domain/src/lib.rs"
                and not special and (not exempt or "crates/application/src/remember.rs" not in allowed_paths)):
            violations.append(f"{path}: NORMALIZE belongs in crates/application/src/remember.rs; use a named approval for a temporary re-export")
        if not exempt or (special and not special[1]):
            if special:
                group = special[0]
            elif path in groups:
                group = groups[path]
            else:
                group = default_group(path) if not cmt else "other"
            charged.append((path, group))
        files.append(dict(path=path, outside_write_set=outside, exempt=exempt and not (special and not special[1]), hunks=entries))
    limit = approval.get("limit", 10)
    if type(limit) is not int or limit < 10:
        limit = 10
    counts = Counter(group for _, group in charged)
    if allowed is not None:
        if not cmt and len(charged) > limit:
            violations.append(f"{len(charged)} net non-exempt files exceeds {limit}; split the card or attach a named approval")
        violations.extend(f"{group}: {count} net files exceeds 2; split the card's {group} group"
                          for group, count in sorted(counts.items()) if group != "other" and count > 2)
        violations.extend(f"{entry['path']}:{entry['new_line']}: {entry['reason']}" for entry in review)
        violations.extend(main_merge_issues(base, head, pr_base))
    if allowed is None:
        status = "not_applicable"
        violations = ["HOLD: exact card write set missing; copy the original card or CMT .files into the PR body"]
    else:
        status = "fail" if violations else "pass"
    outside = None if allowed is None else any(item["outside_write_set"] for item in files)
    return dict(mode="report-only", status=status, merge_base=base, pr_base=pr_base, head=head,
                violations=violations, charged_files=[path for path, _ in charged], groups=dict(counts), limit=limit,
                outside_write_set=outside, all_outside_exempt=None if outside is None else not any(
                    entry["path"] not in allowed for entry in review),
                generated_patch_sha256=generated_hash, h2_registration_audit=h2_audit, files=files, review=review)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--card", type=Path)
    parser.add_argument("--authority", type=Path)
    parser.add_argument("--native-dir", type=Path)
    args = parser.parse_args()
    if not all(re.fullmatch(OID, revision) for revision in (args.base, args.head)):
        parser.error("base and head must be full Git commit SHAs")
    try:
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        event = json.loads(Path(event_path).read_text()) if event_path and not args.card else {}
        pr = event.get("pull_request", {})
        body = (args.card.read_text() if args.card else pr.get("body") or "").replace("\r\n", "\n")
        title = pr.get("title", "")
        cmt = bool(re.fullmatch(r"no-card: docs\(src\): trim comments in \S.* batch B[0-9]{2}", title)
                   or (args.card and fenced(body, "cmt-files") is not None))
        allowed = exact_paths(fenced(body, "cmt-files") or "") if cmt else whitelist(body)
        policy = json_object(fenced(body, "write-set-policy")) if not cmt else {}
        raw_authority = args.authority.read_text() if args.authority else os.getenv("WRITE_SET_AUTHORITY")
        approval = json_object(raw_authority)
        card_id = policy.get("id")
        if (not isinstance(card_id, str) or not re.fullmatch(r"[A-Z0-9][A-Z0-9-]*", card_id)
                or approval.get("id") != card_id or not isinstance(approval.get("approval"), str)
                or not approval["approval"].strip() or approval.get("base") != args.base
                or approval.get("head") != args.head):
            approval = {}
        evidence = json_object(fenced(body, "write-set-evidence"))
        evidence.pop("h2", None)
        base = git("merge-base", args.base, args.head).decode().strip()
        native_generated = False
        if args.native_dir:
            evidence["h2"] = {phase: json_object((args.native_dir / f"{phase}-main-delta.json").read_text())
                              for phase in ("cold", "warm")}
        elif allowed is not None and event.get("repository") and not patch(args.base, args.head, [".github/workflows/ci.yml"]):
            evidence["h2"], native_generated = native_evidence(evidence.get("ci_run"), args.head, event)
            native_generated &= not bool(patch(args.base, args.head, ["xtask/src/dep_map.rs"]))
        result = classify(base, args.head, args.base, allowed, evidence, policy, approval, cmt=cmt,
                          generated_verified=native_generated)
        result["card_id"] = card_id
        result["approval"] = approval.get("approval")
        result["allowed_unchanged"] = sorted((allowed or set()) - {file["path"] for file in result["files"]})
    except (OSError, ValueError, subprocess.SubprocessError):
        result = {"mode": "report-only", "status": "fail", "head": args.head, "pr_base": args.base,
                  "violations": ["cannot read the card or complete net diff; fetch the exact base and head and check the input"]}
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
