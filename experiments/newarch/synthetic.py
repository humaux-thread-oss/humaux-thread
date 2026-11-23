"""Public fixture generator. It creates no model inputs from real data and makes no calls."""
import argparse
from collections import Counter
from hashlib import sha256
import json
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
NEGATIVE = ("cross_tenant", "cross_workspace", "other_user_private", "wrong_subject", "cross_affect_rows",
            "superseded", "archived", "projection_pending", "lane_failure", "empty_authorized", "unsupported_mode")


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
    # A frozen requirement is not an implemented gate. The independent expected outcome
    # drives the CI fixture when the corresponding product route has been wired.
    for axis in NEGATIVE:
        yield {
            "case": axis,
            "gold_source": None,
            "expected": "reject_unsupported" if axis == "unsupported_mode" else
                        "cannot_establish" if axis in ("projection_pending", "lane_failure") else
                        "empty" if axis == "empty_authorized" else "must_exclude",
        }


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    rows = list(generate())
    assert rows == list(generate())
    args.report.write_text(json.dumps(report(rows), indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
