# Write-set exemption pilot

The **Write-set exemptions (report only)** job in PR card compares the PR head
with its merge base. It reports hunk categories, whether any changed paths fall
outside the card, whether every outside hunk meets the pilot rules, and the paths
and reasons requiring a decision. The existing PR execution card check runs
separately. A report or its absence does not authorize changes.

Orca execution cards are outside the Git checkout. Copy their exact
repository-relative allowlist into the PR description as a standalone section.
For local runs, pass the same section from the original card with `--card`.

```markdown
## Write set
- `crates/application/src/remember.rs`
- `migrations/0329_example.sql`
```

Use a level-two heading `Write set` or `写集` and one exact path per bullet. Start
the next section with a level-one or level-two heading. An unavailable or
free-form list yields `null` (unknown) for both judgments. Existing cards can
remain free-form while the pilot is collecting results.

Add a fenced `write-set-evidence` JSON block under a separate heading for any
applicable evidence:

- `h2.cold` and `h2.warm` contain the native `*-main-delta.json` receipts from
  `direction-shadow-<head>`. The pilot checks the PR base and head and integer
  zeros for `added_cross_file_allow`, `deny_added`, `deny_removed` and
  `changed_verdict_positions`. Include the run or artifact link in the PR so the
  reviewer can corroborate the attachment. COMMON requires this evidence for
  header metadata, generated output and legacy H2 three-value synchronization.
  New main revisions no longer pin the three values in `shadow.py`.
- `generated_patch_sha256` is the native patch SHA-256 for the two generated
  documentation paths covered here. The report also gives the canonical net
  diff SHA-256 for those paths (three context lines, seven-character short
  indexes for text, Git binary patch format). If the native artifact covers
  other paths or uses different patch formatting, use the report's mismatch
  for manual comparison with the linked original artifact.
- `registrations` maps a path to `{"table":"schema.table","reason":"..."}`.
  Supported shapes are one new TOML table entry in `backup_catalog.toml` or one
  new `cell!` in the `rls_check.rs` matrix. The pilot checks for a matching
  new `CREATE TABLE schema.table (` in an allowlisted migration.
- `counts` maps a test file path to `{"line":123,"reason":"..."}`.
  Give the head line and the operation/tool addition behind the one-line
  increment. The pilot recognizes exact collection length assertions and the
  `SUPPORTED_OPERATION_KEYS` assertion in Rust integration tests.

The pilot recognizes Rust `//! Depends-on:` and `//! Called-by:` inside the
file header in `bins/`, `crates/` and `xtask/`. Every changed line of a hunk
must be in those fields. A file outside the card requires a decision if any
hunk requires one. Additional registry formats or assertion forms require
manual review. The report validates attachment contents and patch identity
against the net diff. Native CI and the linked artifacts establish provenance
and actual correctness.

```sh
python3 -B .github/scripts/pr_write_set.py <pr-base-sha> <pr-head-sha> --card /path/to/card.md
python3 -B -m unittest discover -s .github/scripts -p test_pr_write_set.py -v
```

## Red and green controls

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
