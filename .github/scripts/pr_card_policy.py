import os
import re
import subprocess


M01_TITLE = r"M01-5-DIRECTION-REPAIR-[A-Z0-9]+(?:-[A-Z0-9]+)*: \S.* \(ADR-0139\)"
CMT_TITLE = r"no-card: docs\(src\): trim comments in \S.* batch B[0-9]{2}"
SECTION = r"§[0-9]+(?:\.[0-9]+)*"
CARD = r"(?=[A-Z0-9 -]*[A-Z][0-9])[A-Z][A-Z0-9]*(?:[- ][A-Z0-9]+)*"
REFERENCE = rf"(?:{SECTION}(?: / {CARD})?|{CARD})"
COMMIT_SUBJECT = rf"[A-Za-z0-9][\w./-]*(?:\([\w./-]+\))?: \S.* \({REFERENCE}\)"


def title_report(title, branch, body):
    branch = branch.rsplit("/", 1)[-1]
    if "M01-5-DIRECTION-REPAIR" in title or branch.startswith("m01-5-r-"):
        if re.fullmatch(M01_TITLE, title):
            return "pass: m01-5-title"
        return ("fail: m01-5-title (title does not match the M01-5 COMMON format; "
                "set the PR title to M01-5-DIRECTION-REPAIR-<scope>: <what> (ADR-0139))")
    cmt_branch = re.fullmatch(r"cmt-(b[0-9]{2})", branch)
    if cmt_branch or re.match(
        r"(?:no-card: )?docs\(src\): trim comments in\b", title
    ):
        if (re.fullmatch(CMT_TITLE, title) and body.strip()
                and (not cmt_branch or title.endswith(cmt_branch[1].upper()))):
            return "pass: cmt-title"
        return ("fail: cmt-title (CMT title or exception body is missing or malformed; "
                "use no-card: docs(src): trim comments in <crate> batch Bxx with the card's batch "
                "and explain the exception in the PR body)")
    return "not_applicable: specialized-pr-title (generic PR execution card applies)"


def commit_report(base, head):
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        return ["not_applicable: commit-subject (PR base and head must be full Git SHAs)"]
    try:
        raw = subprocess.check_output(
            ["git", "log", "--no-show-signature", "-z", "--format=%H%x00%P%x00%s", f"{base}..{head}", "--"],
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError):
        return ["not_applicable: commit-subject (PR history unavailable; fetch the base and head with full history)"]

    fields = raw.decode("utf-8", errors="replace").split("\0")[:-1]
    checked = 0
    failures = []
    for sha, parents, subject in zip(fields[::3], fields[1::3], fields[2::3], strict=True):
        if len(parents.split()) >= 2:
            continue
        checked += 1
        if not re.fullmatch(COMMIT_SUBJECT, subject):
            failures.append(f"fail: commit-subject {sha} (subject does not match the CLAUDE.md Git format; "
                            "use <area>: <what> (§ref / T-card) with a section or execution card reference)")
    if checked == 0:
        return ["not_applicable: commit-subject (no non-merge commits in the PR)"]
    return failures or [f"pass: commit-subject ({checked} non-merge commits checked)"]


if __name__ == "__main__":
    print(title_report(os.environ["PR_TITLE"], os.environ["PR_BRANCH"], os.environ["PR_BODY"]))
    print(*commit_report(os.environ["PR_BASE"], os.environ["PR_HEAD"]), sep="\n")
