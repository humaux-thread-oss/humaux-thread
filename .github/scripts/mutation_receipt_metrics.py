"""Summarize documented review measurements from a frozen TSV cohort."""

import argparse
import csv
from hashlib import sha256
from pathlib import Path
from statistics import median


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path)
    parser.add_argument("--review-root", type=Path, help="verify recorded REVIEW.md hashes")
    args = parser.parse_args()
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
