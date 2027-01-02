# ADR-0150 — Exact-main H2 native baseline bootstrap

- Status: proposed for owner review; no bootstrap evidence is accepted before an actual native run.
- Scope: ADR-0139 H2/U3 recovery after main's last qualifying baseline fell outside the normal 30-first-parent search window.

## Problem

The pinned main revision has no successful native H2 artifact within the normal window. A previous unexpired main-push artifact exists farther back, but normal `upload.transition` deliberately rejects it when the upload endpoint is proved: U3 requires its observed base to be the exact pinned main SHA. Extending normal ancestry search cannot repair this. Skipping H2, relabeling an older artifact, or treating a producer-only artifact as successful would lose provenance.

## Decision

An explicit **manual, main-only bootstrap** may promote one exact main revision to a native H2 baseline. After review and merge, the operator must first set repository variable `H2_BOOTSTRAP_SHA` to the exact current main SHA, then dispatch CI on `main` with `bootstrap_h2=true`. An empty, malformed, or different variable fails authorization. Clear it immediately after the run; this explicit owner-controlled pin makes a later bootstrap require a new authorization. The ARM64 job refuses a branch ref or a SHA different from the currently advertised `origin/main`; it runs the existing compiler controls and native producer at that exact revision. It selects an **older**, first-parent, main-push anchor within 60 ancestors whose native producer and strict comparison steps both succeeded and whose SHA-named artifact remains unexpired. The resolver records both the pinned main SHA and the actual anchor SHA; neither is substituted for the other.

Bootstrap runs the full H2 comparison (revision-bound pin, source/migration, cold/warm and compiler delta checks). Its **only distinct admission** is U3: instead of requiring `anchor == pinned main`, it requires the pinned SHA to be this job's exact current main head, an older anchor with a sealed and proved upload endpoint, a sealed and proved current endpoint, identical registered endpoint profile and signature, and successful full delta checks. Missing or absent old endpoint, changed signature/profile, stale catalog registration, failed producer/comparison, incomplete matrix, or expired anchor remain failures. The bootstrap mode is never selected for PRs or normal main pushes. A normal PR still requires `observed base == pinned main` and has the same 30-ancestor bound. The resolver admits a dispatch artifact only for its **exact SHA** if the job's bootstrap authorization, native producer, and comparison steps all succeeded and the artifact is unexpired. It does not permit an older dispatch artifact as a fallback.

The run receipt must retain its dispatch run ID, anchor SHA, pinned SHA, compiler controls, both U3 sealed witnesses and comparison output. A successful run's SHA-named artifact becomes the exact baseline for subsequent strict PR comparisons. Only that verified run, not this ADR or a green producer step alone, can restore H2. A failed bootstrap leaves H2 red. Once the exact baseline is established, remove or disable the bootstrap dispatch input in a separate reviewed change; normal comparisons remain mandatory throughout.

## Operational sequence and bounds

1. Review this ADR and implementation; do **not** merge with an H2 waiver. The change itself may be red on H2 because it cannot create an earlier main artifact by opening a PR.
2. After the change reaches main, set `H2_BOOTSTRAP_SHA` to the exact main commit, then dispatch CI with `bootstrap_h2=true` on the **current** main ref; do not dispatch on a PR SHA or on production data. Confirm that the job's pinned main SHA is the actual dispatch SHA and that its selected anchor lies on its first-parent ancestry.
3. Check the job steps and artifact for successful native controls, full strict comparison, cold/warm agreement, U3 `preserved`, exact revision binding and non-expiration. If any criterion fails, diagnose it and keep H2 failed; do not upload a replacement artifact by hand.
4. Update each pre-existing candidate PR branch to include the bootstrapped main commit and trigger a new PR run. Rerunning its old job keeps the original base SHA and candidate checkout, so cannot use the recovered baseline. Confirm the new PR run pins the bootstrapped main SHA and `actual_sha == pinned_sha`; if main advances before this succeeds, repeat only after re-reviewing the new main/anchor pair.
5. Clear `H2_BOOTSTRAP_SHA` immediately after the run and retire the bootstrap entry point after successful recovery. The bootstrap does not approve any security/compliance bypass, production deployment, or merge by itself.

The historical anchor and current main may have different code. Their equivalence is established only by an actual strict native run, not inferred from Git ancestry or a synthetic fixture. Normal U3's exact-base check is not relaxed by this proposal.
