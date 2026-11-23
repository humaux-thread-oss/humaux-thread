"""Public fixture generator. It creates no model inputs from real data and makes no calls."""
import argparse
from collections import Counter
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path

SEED = 20261123
COUNT = 125
SETTINGS = (
    ("island greenhouse", "frost valve", "transplant rack"),
    ("repair workshop", "battery cabinet", "calibration tray"),
    ("delivery station", "sorting chute", "dispatch cart"),
    ("membership cooperative", "intake desk", "renewal ledger"),
)
SHIFTS = ("Monday dawn", "Tuesday dusk", "Thursday noon", "Saturday evening")
PROJECT_PLANTS = ("Alder", "Bay", "Cedar", "Dogwood", "Elm")
PROJECT_TOOLS = ("Beacon", "Caliper", "Gauge", "Lantern", "Pulley")
ROLE = ("keeper", "trainee", "inspector", "dispatcher", "steward")
TEMPLATES = {
    "preference": ("I prefer to review the {asset} at {shift}.", "When would the steward like to do the review?"),
    "decision": ("The team decided to review the {asset} at {shift}.", "When did the team agree to check it?"),
    "rejection": ("The team rejected moving the {asset} to the {decoy}.", "Which move did the team rule out?"),
    "state": ("The {asset} is offline awaiting a second inspection.", "Can the crew currently use the equipment?"),
    "issue": ("The {asset} misses alarms when the {decoy} loses power.", "Under what condition do alarms go missing?"),
    "lesson": ("A handoff that omits the {asset} creates duplicate inspections.", "What should the crew document to avoid repeating work?"),
    "constraint": ("Use of the {asset} requires two staff members.", "What staffing rule applies before anyone can use it?"),
    "procedure": ("Isolate the {asset}, record the indicator and then reopen.", "What actions precede reopening?"),
    "reference": ("The calibration sheet is displayed beside the {decoy}.", "Where is the crew meant to look up calibration?"),
    "subject": ("The steward for the {asset} checks this record at {shift}.", "What check is assigned to this steward?"),
    "affect": ("The steward feels relieved after fixing the {asset}.", "Which record captures relief after the repair?"),
    "project": ("The current project target is to resume the {asset} by {shift}.", "What is the project trying to restore, and by when?"),
    "latest": ("Approval to reopen the {asset} moved to {shift}.", "When is reopening currently authorized?"),
    "continuity": ("The next shift needs to verify the {asset} before opening.", "What should the incoming operator do first?"),
}
# Distill's current reasoner schema accepts six types; unsupported write routes stay explicit.
ENTRY = {
    "preference": "remember.put", "decision": "remember.put", "rejection": "remember.put",
    "state": "remember.put", "issue": "remember.put", "lesson": "memory.note_put",
    "constraint": None, "procedure": None, "reference": None,
    "subject": "remember.put", "affect": "remember.put", "project": "continuity.publish",
    "latest": "memory.note_put", "continuity": "continuity.publish",
}
NEGATIVE = {
    "cross_tenant": "must_exclude", "cross_workspace": "must_exclude",
    "other_user_private": "must_exclude", "wrong_subject": "must_exclude",
    "cross_affect_rows": "must_exclude", "superseded": "must_exclude",
    "archived": "must_exclude", "authoritative_tombstone": "must_exclude",
    "empty_authorized": "legitimate_empty", "unsupported_mode": "dependency_unavailable",
    "embedding_dependency_failure": "dependency_unavailable", "sparse_leg_failure": "degraded_dense",
    "permissive_projection_lag": "degraded_best_effort", "strict_uncovered": "projection_lag_terminal",
    "strict_scope": "terminal", "strict_expiry": "terminal", "strict_family": "terminal",
    "strict_retired_generation": "terminal", "strict_late_frontier": "covered_overlay_or_terminal",
    "strict_no_serving": "pg_only_or_terminal", "wrong_project_continuity": "refuse",
}
NOT_RUN = {
    "customer_session": "no dedicated customer conversation authorization surface",
    "as_of": "no arbitrary as-of recall input",
    "action_precheck": "full before-action SUT absent",
    "dense_failure_bm25_product": "D-G full implementation at the pinned SHA absent",
    "career_subject": "no independent CAREER subject kind",
    "agent_filter": "no agent_id recall filter",
}


def select(row, axis, size):
    material = f"{SEED}:synthetic:{row//5}:{row}:{row}:{axis}".encode()
    return int.from_bytes(sha256(material).digest()[:8], "big") % size


def generate():
    for row in range(COUNT):
        setting, asset, decoy = SETTINGS[select(row, "setting", len(SETTINGS))]
        shift = SHIFTS[select(row, "shift", len(SHIFTS))]
        project, role = divmod(row, len(ROLE))
        plant, tool = divmod(project, len(PROJECT_TOOLS))
        name = f"{PROJECT_PLANTS[plant]} {PROJECT_TOOLS[tool]}"
        speaker = ROLE[role]
        for axis, (statement, reading) in TEMPLATES.items():
            values = {"asset": asset, "decoy": decoy, "shift": shift}
            source_key = f"fiction-{row}-{axis}"
            expected = {"source_key": source_key, "axis": axis}
            if axis == "subject":
                expected["subject_role"] = "steward"
            elif axis == "affect":
                expected["affect"] = {"kind": "EMOTION", "label": "RELIEF"}
            elif axis == "latest":
                expected["requires_replacement_of"] = source_key + "-predecessor"
            elif axis in ("project", "continuity"):
                expected["facet"] = "CURRENT_STATE" if axis == "project" else "NEXT_ACTIONS"
            evidence = f"The {name} {setting} received this handoff from the {speaker}: {statement.format(**values)}"
            prompt = f"For the {speaker}'s handoff at {name}, {reading}"

            yield {
                "project": name,
                "session": f"shift-{row}",
                "axis": axis,
                "entry": ENTRY[axis],
                "evidence": evidence,
                "candidate_prompt": prompt,
                "expected": expected,
            }


def negatives():
    for case, expected in NEGATIVE.items():
        yield {"case": case, "gold_source": None, "expected": expected}


def digest(rows):
    data = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return sha256(data).hexdigest()


def report(rows):
    counts = Counter(row["axis"] for row in rows)
    sources = {row["expected"]["source_key"] for row in rows}
    assert all(n == COUNT for n in counts.values()) and set(counts) == set(TEMPLATES)
    assert len(sources) == len(rows)
    assert all(row["expected"]["source_key"] not in row["candidate_prompt"] for row in rows)
    assert all("http" not in row["evidence"] for row in rows)
    assert len({row["candidate_prompt"] for row in rows}) == len(rows)
    assert all(set(item) == set(TEMPLATES) for item in
               ({r["axis"]: r for r in rows if r["session"] == f"shift-{i}"} for i in range(COUNT)))
    assert all(row["entry"] is None for row in rows if row["axis"] in {"constraint", "procedure", "reference"})
    return {
        "seed": SEED,
        "candidate_scenarios": len(rows),
        "project_clusters": len({row["project"] for row in rows}),
        "scenarios_by_axis": dict(counts),
        "routed_scenarios": sum(row["entry"] is not None for row in rows),
        "unavailable_write_axes": [axis for axis, entry in ENTRY.items() if entry is None],
        "negative_fixture_requirements": list(negatives()),
        "fixture_sha256": digest([rows, list(negatives())]),
        "holdout_locked": False,
        "model_calls": 0,
    }


def lock(rows, key):
    projects = sorted({r["project"] for r in rows},
                      key=lambda name: sha256(f"{SEED}:project:{name}".encode()).digest())
    tune_projects = set(projects[:15])
    tune = [r for r in rows if r["project"] in tune_projects]
    holdout = [r for r in rows if r["project"] not in tune_projects]
    assert not {r["project"] for r in tune} & {r["project"] for r in holdout}

    def commit(label, terms):
        mac = hmac.new(key, f"humaux-newarch-synthetic-v2/{label}\0".encode(), sha256)
        for term in terms:
            mac.update(json.dumps(term, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        return mac.hexdigest()

    cells = {k: dict(Counter(r["axis"] for r in values)) for k, values in (("tune", tune), ("holdout", holdout))}
    assert all(n == 75 for n in cells["tune"].values())
    assert all(n == 50 for n in cells["holdout"].values())
    return {
        "logical_inputs_hmac": commit("corpus", [(r["entry"], r["evidence"], r["expected"]["source_key"]) for r in rows]),
        "candidate_questions_hmac": commit("questions", [(r["candidate_prompt"], r["expected"]) for r in rows]),
        "negative_contract_hmac": commit("negatives", list(negatives())),
        "tune_hmac": commit("tune", tune),
        "holdout_hmac": commit("holdout", holdout),
        "project_counts": {"tune": len(tune_projects), "holdout": len(projects) - len(tune_projects)},
        "candidate_counts": cells,
        "materialized_gold_locked": False,
        "holdout_locked": True,
        "not_run": NOT_RUN,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path)
    parser.add_argument("--lesson-sources", action="store_true")
    parser.add_argument("--lesson-binding", type=Path)
    parser.add_argument("--lock", action="store_true")
    args = parser.parse_args()
    if args.lesson_binding:
        if not args.report or args.lock or args.lesson_sources:
            parser.error("binding requires a report and no alternate mode")
        import re

        binding = json.loads(args.lesson_binding.read_text())
        assert set(binding) == {"n", "canonical_sha256", "issued_ids_sha256"}
        assert binding["n"] == COUNT
        assert all(re.fullmatch(r"[0-9a-f]{64}", binding[name]) for name in ("canonical_sha256", "issued_ids_sha256"))
        key = os.environ.pop("HUMAUX_EVAL_PACK_KEY", "").strip().encode()
        if not key:
            raise SystemExit("synthetic lock key unavailable")
        for name in ("canonical", "issued_ids"):
            data = ("humaux-newarch-lesson-binding-v1/" + name + "\0" + binding[name + "_sha256"]).encode()
            binding[name + "_hmac"] = hmac.new(key, data, sha256).hexdigest()
        binding["holdout_evaluations"] = 0
        args.report.write_text(json.dumps(binding, sort_keys=True, indent=2) + "\n")
        return
    rows = list(generate())
    assert rows == list(generate())
    if args.lesson_sources and not args.lock and not args.report:
        # Consumed directly by the controlled CI fixture. Contains Evidence, never prompts.
        print(json.dumps([{"source_key": r["expected"]["source_key"], "evidence": r["evidence"]}
                          for r in rows if r["axis"] == "lesson"]))
        return
    if args.lesson_sources or not args.report:
        parser.error("provide exactly one output mode")
    summary = report(rows)
    if args.lock:
        key = os.environ.pop("HUMAUX_EVAL_PACK_KEY", "").strip().encode()
        if not key:
            raise SystemExit("synthetic lock key unavailable")
        summary.update(lock(rows, key))
    args.report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
