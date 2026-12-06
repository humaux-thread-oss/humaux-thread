"""Report candidate COMMON exemptions for the net PR diff."""

import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib


GENERATED = ("docs/architecture/db_objects.md", "docs/architecture/dependency_map.md")
SHADOW = "xtask/tests/gate_h2/shadow.py"
CATALOG = "docs/architecture/backup_catalog.toml"
RLS = "bins/maintenance/src/rls_check.rs"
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
               "--diff-algorithm=myers", f"-U{context}", base, head, "--", *paths)


def blob(revision, path):
    return git("show", f"{revision}:{path}").decode("utf-8")


def hunks(diff):
    pattern = rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@"
    for match in re.finditer(pattern, diff, re.MULTILINE):
        old, old_size, new, new_size = match.groups()
        yield (range(int(old), int(old) + int(old_size or 1)),
               range(int(new), int(new) + int(new_size or 1)))


def whitelist(card):
    sections = re.findall(r"^## (?:写集|Write set)[ \t]*\n([\s\S]*?)(?=^#{1,2} |\Z)", card, re.M)
    if len(sections) != 1:
        return None
    paths = set()
    for line in sections[0].strip().splitlines():
        match = re.fullmatch(r"- `([\w./-]+)`", line)
        if not match or any(part in ("", ".", "..") for part in match[1].split("/")):
            return None
        paths.add(match[1])
    return paths or None


def evidence_block(body):
    blocks = re.findall(r"^```write-set-evidence\n([\s\S]*?)^```[ \t]*$", body, re.M)
    if len(blocks) == 1:
        try:
            evidence = json.loads(blocks[0])
            if isinstance(evidence, dict):
                return evidence
        except ValueError:
            pass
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


def header_lines(text):
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines)
                  if line.strip() and not re.match(r"\s*//(?![!/])", line)), len(lines))
    fields = set()
    metadata = False
    for i, line in enumerate(lines[start:], start + 1):
        if not line.startswith("//!"):
            break
        if not line.startswith("//!  "):
            metadata = line.startswith(("//! Depends-on: ", "//! Called-by: "))
        if metadata:
            fields.add(i)
    return fields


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


def created_tables(base, head, paths):
    names = set()
    for path in paths:
        if re.fullmatch(r"migrations/[^/]+\.sql", path):
            delta = patch(base, head, [path]).decode("utf-8", "replace")
            names.update(re.findall(r"^\+\s*CREATE TABLE\s+(?:IF NOT EXISTS\s+)?(" + TABLE + r")\s*\(",
                                    delta, re.M | re.I))
    return names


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
                    return table
    if path == RLS and len(ranges) == 1:
        left, right = ranges[0]
        lines = new.split("\n")
        if not left and len(right) == 1:
            line = lines[right.start - 1]
            match = re.fullmatch(r'    cell!\("(' + TABLE + r')", "role_[a-z_]+", '
                                 r'\[(?:"[A-Z]+"(?:, "[A-Z]+")*)?\]\),', line)
            prefix = "\n".join(lines[:right.start - 1]).rsplit("const MATRIX: &[Cell] = &[\n", 1)
            if match and len(prefix) == 2 and "\n];" not in prefix[1]:
                return match[1]
    return None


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
            return right.start
    return None


def classify(base, head, pr_base, allowed, evidence):
    changes = list(changed_files(base, head))
    generated = [path for path, regular in changes if regular and path in GENERATED]
    generated_hash = sha256(patch(base, head, generated, context=3)).hexdigest() if generated else None
    h2_ok = h2_receipt_matches(evidence, pr_base, head)
    h2_audit = {"status": "not_applicable"}
    files, review = [], []
    tables = created_tables(base, head, {path for path, _ in changes} & (allowed or set()))
    for path, regular in changes:
        ranges = list(hunks(patch(base, head, [path])))
        old = new = ""
        if regular and ranges:
            try:
                old, new = blob(base, path), blob(head, path)
            except UnicodeDecodeError:
                regular = False
        headers = (set(), set())
        if path.startswith(("bins/", "crates/", "xtask/")) and path.endswith(".rs"):
            headers = header_lines(old), header_lines(new)
        snapshots = (snapshot_lines(old), snapshot_lines(new)) if path == SHADOW else (set(), set())
        if regular and path == SHADOW:
            try:
                pinned = old if base == pr_base else blob(pr_base, path)
            except (subprocess.CalledProcessError, UnicodeDecodeError):
                pinned = ""
            h2_audit = h2_registration_audit(old, new, pinned, evidence, pr_base, head)
        table = registration_edit(path, old, new, ranges) if regular else None
        count = count_edit(path, old, new, ranges) if regular else None
        entries = []
        outside = None if allowed is None else path not in allowed
        for left, right in ranges or [(range(0), range(0))]:
            category, reason = "substantive", "substantive change outside the card"
            if not (regular and (left or right)):
                reason = "substantive file addition, removal, mode change or non-text diff"
            elif path in GENERATED:
                category = "generated"
                reason = None if generated_hash == evidence.get("generated_patch_sha256") else (
                    "missing or mismatched generated patch SHA-256")
            elif path == SHADOW and h2_audit["status"] == "pass":
                category, reason = "h2-registrations", None
            elif path == SHADOW and h2_audit["status"] == "fail":
                reason = h2_audit["reason"]
            elif set(left) <= headers[0] and set(right) <= headers[1]:
                category, reason = "header-metadata", None
            elif left and right and set(left) <= snapshots[0] and set(right) <= snapshots[1]:
                category, reason = "h2-values", None
            elif table:
                category = "registration-row"
                declaration = declared_change(evidence, "registrations", path)
                reason = None if (declaration.get("table") == table and
                                  table in tables) else (
                    "missing registration reason or matching new table in an allowlisted migration")
            elif count:
                category = "count-row"
                reason = None if declared_change(evidence, "counts", path).get("line") == count else (
                    "missing count line and operation/tool reason in PR body")
            if category in ("generated", "header-metadata", "h2-values") and not h2_ok:
                reason = (reason + "; " if reason else "") + "missing, stale or nonzero H2 cold/warm delta receipt"
            entry = dict(old_line=left.start, new_line=right.start, category=category)
            if outside is None:
                reason = "card write set is missing or unsupported" + (f"; {reason}" if reason else "")
            if outside is not False and reason:
                review.append(dict(path=path, **entry, reason=reason))
            entries.append(entry)
        files.append(dict(path=path, outside_write_set=outside, hunks=entries))
    outside = None if allowed is None else any(item["outside_write_set"] for item in files)
    return dict(mode="report-only", merge_base=base, pr_base=pr_base, head=head,
                outside_write_set=outside, all_outside_exempt=None if outside is None else not review,
                generated_patch_sha256=generated_hash, h2_registration_audit=h2_audit, files=files, review=review)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--card", type=Path)
    args = parser.parse_args()
    if not all(re.fullmatch(r"[a-f0-9]{40}", revision) for revision in (args.base, args.head)):
        parser.error("base and head must be full Git commit SHAs")
    event = os.environ.get("GITHUB_EVENT_PATH")
    if args.card:
        body = args.card.read_text()
    else:
        body = (json.loads(Path(event).read_text())["pull_request"]["body"] or "") if event else ""
    base = git("merge-base", args.base, args.head).decode().strip()
    result = classify(base, args.head, args.base, whitelist(body), evidence_block(body))
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
