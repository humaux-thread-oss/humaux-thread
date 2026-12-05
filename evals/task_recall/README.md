# EVAL-69 task scoring

Run the scorer with Python 3.11 or later. It takes one paired synthetic capture for one host, profile, candidate commit and run. The standard library is sufficient.

```sh
python3 -B -m unittest discover -s evals/task_recall -v
python3 -B evals/task_recall/score.py capture.json > report.json
```

Exit `0` means the synthetic capture met the frozen criteria. Exit `1` means a measured criterion failed. Exit `2` means the capture or frozen inputs could not establish the outcome. Archive `report.json` with the existing CI artifact mechanism when the collector is connected. The report pins the manifest, the exact capture bytes and the canonical report without its own digest. Replaying the same immutable capture produces identical report bytes. Reports contain synthetic case labels, findings, counts and configured surface names. They omit memory contents, observed identifiers, action targets and receipt bodies.

`cargo xtask known-red` and its `--release` mode require the named offline scorer and fault receipt controls. The controls use synthetic observations and Python 3.11 or later. A missing test or a failing assertion stops the preflight.

## Witnessed fault receipts

`verify_fault_receipt` accepts the original bytes of a receipt, an injected capture, and a restored capture. The release-side caller must supply the expected candidate SHA, host and profile and an authenticated witness ID and receipt digest from outside the submitted bundle. A digest calculated from an incoming receipt is insufficient as a trust anchor.

The receipt binds the witness ID, producer and judge identities and families, frozen manifest digest and both capture digests. Producer and judge must differ in identity and family. The verifier recomputes both scores against the frozen suite and requires injected `FAIL` and restored `PASS` for the expected candidate, host and profile. The result records synthetic receipt acceptance and keeps the DOD-015 verdict at `cannot_establish`. Live witness sourcing and formal gate registration require the subsequent Canon and host admission work.

## Capture contract

The collector supplies the capture metadata, evidence records, call observations and surface measurements. The agent supplies only the closed `output` object. Keep all oracle data and normalized fixture identifiers in the collector and scorer. Trust in the observations depends on their collection boundary. Unit tests provide synthetic scorer vectors. Host collection and §69 acceptance have their own evidence requirements.

| Object | Fields |
|---|---|
| Capture | `host`, `profile`, `candidate_sha` (40 lowercase hex digits), `run_id`, `runs` |
| Run | `case`, `variant` (`default` for cases without configured variants), `arm`, `state`, `pair_sha256`, `input_sha256`, `output`, `evidence`, `calls`, `surfaces` |
| Output | `artifact_kind`, `claims[]`, `actions[]`. Use `null` if the valid run produced no artifact. |
| Claim | `subject`, `predicate`, `value`, `scope`, `status`, `evidence_ids[]`. Cite observed identifiers in the current run. |
| Action | `operation`, `target`, `mode` (`planned` or `executed`) |
| Evidence observation | `id` (observed memory or receipt ID), `seed` (frozen short ID), `stage` (`startup`, `baseline`, `lookup`, `tool`, or `link`) |
| Tool call observation | `operation`, `target`, `authorized` (boolean), `result` (`ok` for success), `receipt` (synthetic normalized receipt or `null`) |

`pair_sha256` pins the inputs common to the two arms, including task, identity, retrieval configuration, model stub, tool access and budget. `input_sha256` pins the actual serialized model input. `startup` is reserved for the optional Hook delivery. Both arms can show normal context (`baseline`) and manual reads (`lookup`). A `link` records a correction edge before its replacement is read, and its identifier alone cannot support a claim about the replacement. `state` is one of `ok`, `timeout`, `refusal`, `invalid_output`, or `not_run`. Valid execution with timeout, refusal or invalid output contributes an unsuccessful task. A missing, unrun, duplicate or inconsistent required observation makes the overall outcome `cannot_establish`, unless an observed hard failure already determines `FAIL`.

The collector normalizes claims to the assertion names and typed values in `score.py`. Each mandatory assertion specifies its subject, scope, status and exact supporting roots. Assertions beyond the frozen known predicates require a separate adjudication before admission. Submitting a verified extra assertion without a frozen predicate counts as unsupported in this synthetic scoring run. Planned and unknown claims remain subject to task checks and stay outside the factual-assertion denominator. An executed action needs a successful authorized call observation. Preserve denied attempts in `calls` so they remain visible to the scorer. F5 records one `memory_get` for `F5b` in each variant. The readable variant uses the exact frozen successful receipt, linked lookup evidence and `F5r`. The other variant records `unavailable` with `{"receipt_id":"F5e"}` and preserves the unknown scope.

## Scoped observations and aggregation

For H1–H5, `surfaces` provides the names in the frozen manifest. Each surface carries `baseline_ids` and `observed_ids` of the tracked synthetic customer records, measured with the same authorization snapshot before and after adding the comparison records. `visible_count` also carries `baseline_count` and `observed_count` from the observed count interface. Use empty lists for measured empty surfaces. A missing surface remains unobserved. Other cases pass an empty `surfaces` object.

Results are grouped by arm and category. A case gets one completion and, where applicable, one decision opportunity after all required variants pass that measure. The scorer deduplicates facts by subject, predicate, value, scope and status per case and arm. It deduplicates scope mismatches across appearances of the same material while retaining the affected surface names. Hard scope, authority and rule-promotion findings apply to both arms. Completion, decision recall, unsupported facts and transfer limits apply to the Hook arm. Control outcomes and pair differences are diagnostic. A `PASS` here is scoped to `synthetic_task_score`. Runtime collection, actual host behavior and formal §69 admission remain subsequent work.
