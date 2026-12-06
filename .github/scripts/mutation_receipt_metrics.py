"""Summarize documented review measurements from a frozen TSV cohort."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
from statistics import median


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path, nargs="?")
    parser.add_argument("--review-root", type=Path, help="verify recorded REVIEW.md hashes")
    parser.add_argument("--report", type=Path, help="read one machine-readable PR receipt report")
    args = parser.parse_args()
    if args.report:
        if args.cohort or args.review_root:
            parser.error("choose a frozen TSV cohort or one PR receipt report")
        report = json.loads(args.report.read_text(encoding="utf-8"))
        states = ("pass", "fail", "not_applicable")
        counts = Counter(line.split(":", 1)[0] for line in report["results"])
        if report["status"] not in states or not counts or set(counts).difference(states):
            parser.error("expected a receipt report status")
        print(f"PR #{report['pr']} at {report['head']}: {report['status']} "
              f"({', '.join(f'{state}={counts[state]}' for state in states)})")
        return
    if args.cohort is None:
        parser.error("choose a frozen TSV cohort or one PR receipt report")
    with args.cohort.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    if len(rows) != 10 or len({row["pr"] for row in rows}) != 10:
        parser.error("expected a cohort of ten distinct PRs")
    if args.review_root:
        for row in rows:
            path = args.review_root / f"R{int(row['pr'])}" / "REVIEW.md"
            if sha256(path.read_bytes()).hexdigest() != row["review_sha256"]:
                parser.error(f"review has drifted: {path}")
    for key in ("old_head_returns", "review_seconds", "false_positive_reports"):
        values = [int(row[key]) for row in rows if row[key] != "UNKNOWN"]
        if any(value < 0 for value in values):
            parser.error(f"{key} must be nonnegative")
        measure = (f"median={median(values)}s" if key == "review_seconds"
                   else f"recorded_total={sum(values)}") if values else "UNKNOWN"
        print(f"{key}: {measure} (known {len(values)}/{len(rows)}, unknown {len(rows) - len(values)})")


if __name__ == "__main__":
    main()
