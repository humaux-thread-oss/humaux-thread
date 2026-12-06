# Exact PR write-set report

The **Exact write set and exemptions (report only)** job in PR card compares the
PR head with its merge base. `pass` means the declared card scope and the
available evidence satisfy the mechanical checks. `fail` lists the paths and
corrections. `not_applicable` includes `HOLD` for cards whose exact allowlist has
yet to be supplied. All three are advisory and exit zero. The PR execution
card job continues to check titles separately.

Orca execution cards are outside the Git checkout. Copy their exact
repository-relative allowlist into the PR description as a standalone section.
For local runs, pass the same section from the original card with `--card`.

```markdown
## Write set
- `crates/application/src/remember.rs`
- `migrations/0329_example.sql`
```

Use a level-two heading `Write set` or `写集` and one exact path per bullet. The
net limit is 10 files after whole-file exemptions. Count each charged file once,
even when it has several hunks. Each of `entry`, `application`, `outbound`,
`test`, and `catalog` is limited to two charged files. `other` covers work outside
those groups, such as CI or documentation. Give the card ID and the exact group
assignments in a separate fenced block. Without an explicit group the report uses
the repository's path conventions.

```write-set-policy
{"id":"M01-5-EXAMPLE","groups":{"crates/application/src/remember.rs":"application","migrations/0329_example.sql":"other"}}
```

For a CMT batch use the existing `cmt-files` block copied from the original batch
`.files`. The report lists allowlisted paths left untouched. Main merge commits
are checked against their first parent's net paths. Shared Rust header and ACL
changes must retain both parents' entries.

Add a fenced `write-set-evidence` JSON block under a separate heading for any
applicable evidence:

- `ci_run` is the numeric native PR CI run for this exact head. When it is
  available, re-run the advisory report by editing the PR description to include
  the run ID. The workflow verifies the named H2 comparison step and reads the
  native cold and warm deltas from `direction-shadow-<head>`. Both must bind the
  current PR base and head and have zero new cross-file ALLOW, zero DENY changes
  and zero verdict changes. For local verification, supply the downloaded native
  artifact folder via `--native-dir`. A baseline fallback to another SHA remains
  visible as `fail` for the exemption.
- `generated_patch_sha256` binds the two generated documentation paths to the
  canonical net diff shown by the report. The workflow also checks for a native
  exact-head green `cargo xtask dep-map --check`. If changes touch the generator
  or the CI workflow, obtain an independently verified patch digest through the
  authority input below.
- `registrations` maps a path to `{"table":"schema.table","reason":"..."}`.
  Supported shapes are one new TOML table entry in `backup_catalog.toml` or one
  new single-line `cell!` in `rls_check.rs`. The latter must match the named
  roles and privileges of the allowlisted migration. Use the same evidence
  object with a reason for one new `shared_file` owner entry copied from a
  same-directory test owner.
- `env` maps a path to `{"key":"HUMAUX_EXAMPLE","source":"path/to/config.rs","reason":"..."}`.
  Only an added empty default with a new key reference in an allowlisted Rust
  source qualifies. The native deploy environment gate checks actual wiring.
- `counts` maps a test path to `{"line":123,"source":"operations","reason":"..."}`.
  The test delta must match an actual +1 addition to the canonical gateway
  operation array or MCP manifest (`"tools"`).

For named exceptions, use `approved_paths` in the PR evidence to record each
path and its reason. The separate coordinator input is a JSON object supplied
through the repository variable `HUMAUX_WRITE_SET_AUTHORITY` or, locally,
`--authority /path/to/coordinator-receipt.json`. It identifies `id`, `approval`
(the decision reference), exact `base` and `head`, and optionally `limit`,
`generated_patch_sha256` or a `paths` map. Each path entry gives `kind`, `group`
and `patch_sha256`. `entry` allows a named wiring patch and charges its group.
`owner` also requires `owner` from the base module catalog. `pool` requires
the exact changed topology `keys` and a preserved total for the approved test
patch. `normalize-reexport` applies to a named NORMALIZE over-limit exception.
Compute an approved file's digest from the command below. An author-supplied
approval or H2 JSON embedded in the PR body conveys no authority.

```sh
python3 -I -B .github/scripts/pr_write_set.py <pr-base-sha> <pr-head-sha> --card /path/to/card.md
python3 -I -B .github/scripts/test_pr_write_set.py -v
git --literal-pathspecs -c core.abbrev=7 diff --no-ext-diff --no-textconv --no-color --no-renames --binary --diff-algorithm=myers --no-indent-heuristic --src-prefix=a/ --dst-prefix=b/ -U0 <merge-base> <head> -- <path> | shasum -a 256
```

## Current controls

The same synthetic card has a permitted production change and an independent
Rust metadata exemption. Inject an unlisted production change, an eleventh
charged file, production code in the metadata hunk, a modified existing
registry entry beside a new one, a count increment without a new operation, or
a missing H2 head SHA. Each input reports `fail` with its reason and returns to
`pass` when withdrawn. The fixture also checks named approvals, ACL and owner
registration, generated-diff provenance and CMT paths.

## Earlier pilot controls

Each fault was injected separately into a temporary copy of the classifier.
The named test first failed with `AssertionError: True is not false` (exit 1)
and then passed against the restored implementation (exit 0).

| Test | Injected fault | Red → restored |
| --- | --- | --- |
| `test_header_and_logic` | Accept a hunk when either side touches any metadata line | 1 → 0 |
| `test_h2_missing_receipt` | Suppress the H2 receipt requirement | 1 → 0 |
| `test_header_in_unapproved_directory` | Remove the approved metadata directory check | 1 → 0 |

The other fixtures include a pure header change and an H2 three-value change
with matching receipts, both reported exempt. The
`test_header_only` fixture with an inherited `GITHUB_EVENT_PATH` reproduced
the first native failure. It passed after the explicit `--card` input took
precedence. `test_workflow_event_body` covers the workflow's event input.

## Baseline and follow-up

Cutoff is the pilot card dispatch at 2026-12-05 13:20:17 UTC. The sample is the
10 newest code execution PRs by open time before dispatch. ADR-only PRs and the
`no-card:` infrastructure exception are excluded. Count one per Orca
`question` message matching `写集|Called-by|生成物` after matching the message's
`taskId` to the execution card. Source was
`orca orchestration inbox --run run_ce38a230ce85 --limit 400 --full --json`
joined with that Run's tasks and GitHub PRs. Retained messages span the whole
sample from 2026-11-29 11:43:29 UTC through the dispatch cutoff.

| PR | Card | Matching questions | Historically avoidable |
| --- | --- | ---: | ---: |
| #133 | D18-A | 0 | 0 |
| #131 | XBIZ-F1 | 0 | 0 |
| #129 | D23-B | 0 | 0 |
| #128 | CORE D06 | 0 | 0 |
| #127 | CORE D11 | 1 | 1 |
| #126 | CORE Q06 | 0 | 0 |
| #125 | CORE D09 | 0 | 0 |
| #124 | D23-A | 1 | 0 |
| #123 | XBIZ-C3 | 0 | 0 |
| #122 | §69 VERIFIER | 0 | 0 |
| **Total** | **10 cards** | **2** | **1** |

D11 `msg_ea94821b2f8e` asked about a pure `Called-by` change and native
generated files. The PR documents that the coordinator confirmed the standing
exemption. The original PR lacks the pilot's structured H2 attachment, so
automatic replay is UNKNOWN. D23-A `msg_0c215fa073d9` asked to change
comparison logic and legitimately needed a decision.

Use the same sampling and question criteria for the next 10 code execution
cards after rollout. For each PR record the card ID, report head/job URL,
matching and avoidable question counts, and coordinator decision with path
and hunk for each false positive (mechanical exemption sent to review) and
false negative (substantive or insufficiently evidenced change reported
exempt). Record missing card/evidence coverage and keep the cohort PENDING
until 10 usable comparisons exist. No follow-up measurements yet.
