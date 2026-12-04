# ADR-0121 — Knowledge export: one exported snapshot, a classified catalog, latest verified only, and a scratch-postmaster drill

- Status: Accepted (2026-10-23). Card M23-1 (docs only, wave F, module M23). Content authority: module design note M23
  v2, §3 (C7 v2, C-M23-0, C-M23-4), §7 D1–D11, §9 and §13. This ADR records those decisions and re-decides none of
  them, except the labelled lead ruling on issue #332 (D-A, D-F). No code, migration, gate or deployment lands with it.
- DR-01b-2c amendment status: **Proposed** (2026-12-04), pending Owner approval. See D-E.1.
- Supersedes in scope: ADR-0064 (note :192). One pointer line is added to ADR-0064; its text is not rewritten.
- Amends: Baseline §44 (backup/DR) and §66 (automatic operation); the C7 recovery contract shared with M10 (note :46,
  :192). The M10 note's ADR-M10-b has no real ADR id in this tree; the C7 amendment is recorded here only.
- Relates to: Baseline §16.3, §37, §44, §66, §81, §78.2; ADR-0064 (backup/PITR, drill, Qdrant rebuild); ADR-0062
  (bounded owner purge doors); ADR-0063 (partitions and retention); ADR-0084 (local rerank); ADR-0092 D-F (the erasure
  ledger and restore re-apply, M19); module design notes M10 (C7), M19 (D6/D8) and M21 (schedule register).

## Context

- The owner's ruling of 2026-10-23 is the highest authority: "只要把知识备份出来就行了，不要备份整个系统。备份到oracle服务器就好了，
  没有其他的异地备份地方。" (note :7-8). The lead interpretation recorded with it is memory `dc5792f5` `[decision] …
  backup = KNOWLEDGE only` (note :8). Still in force: keep only the latest backup (`06d03e76`); OSS users deploy
  locally to a standard (`29f37ded` → charter `829c952f`); Linux arm64 containers + compose, launchd/systemd rejected
  (`2614a613`) (note :8-10).
- Today backup is ADR-0064: pgBackRest (backup types full/diff/incr, WAL archiving, `restore drill|pitr`) and a host
  crontab (note :30-35, :137-138). Host loss = total loss (L37; note :36, :141-142).
- The only all-tenant reader today is the superuser one-shot; `rls_check.rs:2405` asserts every login role is NOT
  SUPERUSER / NOBYPASSRLS (note :39-40).
- M23 v2 supersedes its own v1 where it says so: the single pgBackRest full, the WAL boundary (the disk guard is kept),
  the Qdrant snapshot in the recovery generation, C7 v1 contents, `ops.recovery_items`, the v1 cards and gates, and
  the pgBackRest sidecar experiment (note :14-16).

## Decisions

### D-A Knowledge only, every table classified by a catalog

The export is the KNOWLEDGE catalog only (note :74-78): `private.{events, evidence_*, event_identity, messages,
conversations, observations, memory_records, memory_evidence, memory_subjects, memory_subject_*, memory_affects,
memory_projects, memory_project_revocations, memory_consolidation_inputs, note_heads, subjects, subject_keys,
subject_roles, relations, entities, continuity_*}`, `public.*` (pool knowledge + provenance),
`coord.{tasks, canvases, canvas_elements, handoffs}` and `ops.memory_lifecycle_events`; ownership tables
`control.{tenants, users, user_emails, workspaces, memberships, workspace_memberships, agents}`; governance tables
`control.{deletion_requests, retention_policies, partition_registry, contribution_policies,
contribution_confirmations}` plus M19's `deletion_targets` and `erasure_ledger` (note :78-82). A proposed knowledge
table (graph versions, applicability, `run_acceptances`, attribution columns on `memory_records`) joins by a catalog
row in its own card (note :82-83).

EXCLUDED: `projection.*` (derived), all other `ops.*` (logs, query log, jobs, outbox, receipts),
`coord.{leases, locks, task_runs}` (ephemeral/past retention), billing/quota/credit/referral (`credit_ledger` is
unused by any billing flow; Creem rebuilds the rest), credentials/sessions/challenges (D9),
`private.{ingest_tickets, distill_candidates, processing_runs, code_*, memory_rollups*, worktree_overlays}` (derived
or re-indexable), images/binaries/caches and Qdrant (note :83-87). Every catalog row is reviewed by
the table's owner module in M23-2 (note :87-88). Rejected: a physical full (owner: not the whole system) and a
schema-wide dump (drags derived data) (note :88).

> Resolution 2026-11-15: the `credentials/sessions/challenges` exclusion above has exactly one exception — API-key **hashes** (`control.api_keys.key_hash`, never plaintext, never the pepper); sessions, challenges and every other credential stay excluded. Full text in D-I.

**Lead ruling (2026-10-26, issue #332; draft authority, the owner may revise):** the catalog is closed under foreign
keys. For every NOT NULL foreign key from a KNOWLEDGE table, the referenced table is KNOWLEDGE too, or the
referencing table leaves KNOWLEDGE; the catalog row records which. `private.processing_runs` moves to KNOWLEDGE:
`private.observations.processing_run_id` references it NOT NULL (migrations/0005_private_pipeline.sql:33), and
observations without their run lose provenance. Every other crossing is resolved by this rule in M23-2's catalog
review, not here. The crossings known on 2026-10-26 (static read of `migrations/*.sql`):
`private.evidence_task_runs` → EXCLUDED `coord.task_runs` (0251:32, :39); and, to tables in neither list,
`private.evidence_objects` → `control.private_reasoning_domains` (0004:31, 0159:26-29),
`private.memory_consolidation_inputs` → `private.memory_consolidation_runs` (0005:64), and
`control.contribution_confirmations` → `staging.contribution_candidates` (0107:125-126). A nullable foreign key from
KNOWLEDGE to a non-KNOWLEDGE table (known: three to `staging.contribution_releases`, 0104:48-50, 0106:73, 0106:115)
is a catalog error unless its catalog row names the restore action `set_null`. M23-2 decides where that action
runs (the M23-4 drill and the M23-5 restore), before the restore FK audit.

### D-B Format: PG logical, `pg_dump -Fd --compress=zstd:3`, data-only, as the superuser

The dump is `pg_dump -Fd --compress=zstd:3`, data-only, run as the PG superuser (note :89). PG 18 defaults
`row_security=off`, and a user without bypass privilege gets an error, so a mis-roled run fails loudly rather than
producing a silently tenant-filtered dump (note :90-91). `--enable-row-security` is forbidden (G-M23-2; note :91-92).
Partitioned parents are selected with `--table-and-children` because `-t` does not add partitions (note :92-93).

A controller transaction in REPEATABLE READ calls `pg_export_snapshot()`, counts rows per table, and runs `pg_dump
--snapshot=<id>`, so the manifest counts and the dump see one snapshot (note :93-94). `-j` starts at 1 (the directory
format is the only parallel format) on 4 vCPU (note :94-95). The weighing recorded: exact rows, ids, enums
and timestamps over JSONL needing an unbuilt importer; superuser bypass with the docs' error-not-filter default over
an app JSONL loop where a missed tenant is silent; zstd binary COPY over per-row JSON; and no per-tenant reuse,
because `pg_dump` cannot filter by tenant, so M19 D8 keeps its own JSONL for user export while the shared fact is the
catalog (note :95-99).

Rejected: app JSONL per tenant (fidelity, silent-miss risk); a BYPASSRLS `role_backup` (§6.2.0 frozen set,
`rls_check`); `-Fc` (single file, no parallel dump, no per-table checksums) (note :99-100).

### D-C Embeddings are not part of the export

No embeddings sidecar (note :101). At 1024-d and fp16 the sidecar is ≈ 2,048 B/point × ≈ 1.1 points/memory ≈
2,250 B/memory (22% of the R11 ≤ 10,000 B/memory budget, held permanently); float32 is ≈ 4,500 B (45%). Qdrant's
turbo4 bytes are not exportable as stored, and a dequantized re-upsert is not guaranteed bit-stable (note :101-104).
Re-embed on restore is ≈ 15M tokens ≈ $1 and ≈ 50 min per 50k memories, unconfirmed until R11-K; OSS e5-small
re-embed is free CPU (note :104-105). Restore is rare and owner-run (note :105). The upgrade signal: R11-K re-embed
time above an owner-stated RTO, or measured B_all-in leaving ≥ 2.5 KB/memory headroom, reopens the question as an
fp16 `vectors/<fingerprint>.f16` sidecar with per-file sha256 (note :105-107). Rejected now: an fp16/fp32 sidecar
(budget for a ≈ $1 saving) (note :107).

### D-D Latest verified export only, swapped after the drill

Nightly: write `<ts>.partial/` → fsync → rename `<ts>/` → verify (sha256 every file, `pg_restore --list`, counts) →
drill (D-F) → write the `VERIFIED` marker → atomically swap the `current` symlink → delete the previous export
directory (note :108-110). A failure before swap leaves the previous `current` untouched and removes the failed
candidate. The receipt is FAILED and an alert fires (note :110-111). Peak disk is one old export + candidate +
drill scratch (note :111). Authority: the owner's "latest only" (`06d03e76`) and "verify before removing"
(`dc5792f5`) (note :111-112). Rejected: keeping 2 (owner); delete-then-write (a gap with no backup) (note :112).

When the previous export directory is retired, the ledger and journal carry its replay coverage obligation for
any copies that remain recoverable. Their replay records live outside the rotated export directories and follow
D-E for pruning.

### D-E Restores never resurrect deleted data

The export carries `deletion_requests/targets/erasure_ledger` as of its snapshot (note :113-114). M19's executor
appends the content-free v1 record to `erasure/journal.jsonl` on the export volume as its first daemon step after
confirm. That file serves live purge. Retain the v2 journal and head independently of ordinary C7 as prescribed
by ADR-0092 D-F.

D-C and D-G of [ADR-0092](0092-m19-deletion-scopes-purge-door-erasure-ledger-export-compression.md) supersede
the next-verified-export age-out window for replay records, pruning those records on swap, and reopening after
the drill (note :114–119). After verified swap, keep ledger and journal replay records until the verified generation
handoff proves coverage of every still-recoverable generation, including backups outside the rotated export
directories. An uncovered recoverable generation blocks pruning of the replay records. On restore, prove the
authoritative confirmation inventory and continuous v2 journal coverage. Bind `erasure_journal_upto` to the
backup's trusted `(generation, ordinal, digest)` prefix. Check the full linked sequence from that generation's
genesis against the independently trusted fenced cutover head and complete confirmation inventory. A watermark
or inventory supplied only by the candidate cannot establish coverage. Missing records, a broken chain, wrong
generation, unknown inventory or any legacy v1 confirmation keeps startup closed. Validate exact typed targets
and the 0323 manifest digest under ADR-0092 D-C. Replay the covered tail after `erasure_journal_upto` and the exported nonterminal requests through the real
request-scoped purge door, then verify the live census before reopening.

DR-01b-2a adds the maintenance-only scratch replay door
`control.replay_erasure_journal(jsonb)`. The trusted restore control plane stages both checkpoints and the complete
confirmation inventory in an owner-only table excluded from C7. Confirmed requests and live purge receipts in
the restored snapshot must agree with the validated backup prefix. The door reconstructs the exact typed targets
and the original manifest, uses the same physical clear operations as live purge, and performs a final census in the
same transaction. Historical confirmation actors and consumed tokens are unnecessary on this path. Unsupported
TENANT scope, unprovable target identity, unproved external copies and version gaps without independent evidence
keep the restore closed. Identity and email cutover, swap, all-generation pruning and the second receipt require
their own proofs before opening service.

For issue #73, DR-01b must prove restored suppression of both retired key identities and retirement of any
restored exact COMMITTED/CONSUMED pairs under ADR-0092 D-C. The knowledge export excludes
`control.operation_receipts` and `control.usage_reservations`. Their absence from a restored export therefore
cannot establish that either key is available for execution. Prove both keys remain occupied from authoritative
recovery evidence before either retry entry opens. Unknown confirmation inventory, incomplete journal coverage,
unresolved target association, or unproved key occupancy keeps serving and processing closed. Check separately
for fingerprint copies still recoverable from older backup/WAL or external stores. Any unresolved in-scope
copy or missing DR-01b proof blocks the second receipt. [S5–S8, S13, S17, LEDGER-ERASURE-WEBGPT]

#### D-E.1 DR-01b-2c evidence and pruning contract (Proposed)

This amendment specifies the proofs required before DR-01b-2c-b can prune replay records. The choices marked
**UNKNOWN** require Owner approval. Until then, retain the full replay evidence and enforce D-E as written.
[PR #96](https://github.com/humaux-thread-oss/humaux-thread/pull/96) is the 2c-a handoff for scratch replay and logical
export retirement. A directory retired from `current` can still contain a recoverable copy.

**Generation and confirmation authority.** The restore control plane must read an authenticated inventory from
an Owner-approved entry point before accepting any candidate. The inventory binds the deployment and fence epoch,
each artifact's immutable identity and digest, its backup-time journal tuple `(generation, ordinal, digest)`,
and the fenced cutover tuple and complete confirmation inventory for its journal lineage. Capture each backup
tuple with its snapshot and authenticate the cutover tuple and exact confirmation set at the source fence. Bind
all of them to the inventory version. Evidence must survive loss of the primary, rotation of the export and pruning
of the journal. A candidate's manifest, a post-prune scan of the journal or a fresh hash of a shortened chain
cannot supply this authority. A known empty confirmation set is valid only when the independent evidence proves it.

**UNKNOWN G1 — inventory entry point, storage and issuer.** Choose one:

1. An append-only recovery registry in a separately recoverable control-plane store. The backup control plane
   signs its generation inventory from mandatory producer registrations. The M19 confirmation authority
   independently signs the fenced confirmation set and journal head.
2. Signed catalog snapshots in a protected recovery evidence repository outside the database and export rotation.
   Each backup/archive custodian signs its complete source inventory and sealed cursor. M19 signs confirmation and
   head evidence. A DR inventory publisher signs the reconciled index that restore consumes.

**Proving all-generation coverage.** Start from an approved closed set of creation, copy, archive and import entry
points, including legacy pgBackRest and WAL under ADR-0064, retired exports and retained copies outside the rotated
directory. Reconcile the authoritative inventory with each source's fenced enumeration, including continuation
pages, versions and source watermarks. For physical recovery, enumerate each base backup and reachable timeline and
WAL interval (including forks and dependencies) and prove coverage for the entire recoverable range, with exact
partitioning at relevant proof boundaries. A confirmed baseline reconciliation is required for pre-registry copies.
Subsequent writes, copies and imports must register before becoming recoverable. Close this race with a fence
through activation or a compare-and-swap on the sealed epoch and source cursors that rejects concurrent changes.

Require exact reconciliation by artifact identity and digest, plus exactly one proved disposition for every
recoverable generation or range at the fence. A still-supported restore path must have the chain, prefix, replay and
occupancy proofs in this section. A retired path must have independent proof that none of its copies or dependent
recovery paths can still restore it. Track quarantined but recoverable copies as coverage obligations and keep
them closed to serving. Missing sources, incomplete enumeration, conflicting dispositions, stale fences or an
unproved WAL range mean coverage is unknown. Preserve the replay evidence and refuse pruning. The same rule applies
when the configured archive or a copied generation cannot be reached. A latest-export count only describes D-D.

**Retired-key authority.** Independently recover the exact operation receipt key from migration 0158
(`tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key`) and the usage redispatch key from
migration 0113 (`tenant_id, request_id`, bound to the reservation, principal, scope and operation at retry
authorization). Bind the pair to the retirement event, authorized deletion request and frozen-target provenance
under ADR-0092 D-C, with terminal COMMITTED/CONSUMED status and reconciliation of the approved settlement facts.
Capture the atomic pair transition from the M19 retirement authority and prove exact, complete coverage through
the fenced cutover. Preserve permanent occupancy on both retry entries even if no ledger rows exist in C7. Evidence
may carry only the fields needed to prove occupancy, authorization, exact linkage and settlement. It cannot carry
the old request fingerprint, a derivative of it, old response data or erased payload. Replay must reconcile an
exact pre-retirement pair within the same fenced admission. An absent, mismatched or half-retired pair without
independent proof keeps the restore closed. Install or prove both barriers before either retry path can run, with
the fixed authorized conflict and authorization before lookup as required by ADR-0092.

**UNKNOWN G2 — occupancy storage and issuer.** Choose one:

1. The M19 retirement owner records a minimal proof in the retirement transaction. A dedicated M19 evidence signer
   publishes it to a separately recoverable registry. A fenced high-water acknowledgment covers every committed
   retirement before readiness can use the registry.
2. The M19 retirement owner signs a complete occupancy baseline and ordered deltas from fenced source-side
   retirement transitions. A backup custodian persists the signed bundles in the separately retained restricted
   evidence repository, outside C7 and independently of journal compaction. Missing baselines or deltas block use.

**Pruning checkpoint.** Before freeing any journal or ledger replay record, prove the full prior chain and
confirmation set against the independent cutover head, validate the active `VERIFIED` snapshot against its actual
prefix, prove all-generation coverage, and recover both retired-key barriers. Prove that any record still needed to
resolve a target, replay a nonterminal request, compare a ledger row or complete a census remains usable. Record the
deployment, journal generation, covered ordinal interval and digest, prior checkpoint and next-link binding, inventory
epoch and artifact digests, confirmation and occupancy proof references, and the exact replay material eligible to
prune. The approved recovery evidence issuer attests the checkpoint under G1 and G3. Verify durable readback and a
scratch restore using only inputs available after pruning before activating the checkpoint.
Publish the evidence and checkpoint before removing their old inputs. Fence activation against changes to `current`,
the source heads and the inventory. Before activation, failure leaves the old path usable. After activation, a retry
can finish the same bounded cleanup against the same checkpoint. Any later rollback must preserve proof back to the
prior restore state and must never advance a pointer to missing evidence.

At baseline `2c4b0b719c4572fe124554652bb524664ad8aecd`, migration 0331:129–174 requires a non-null complete
confirmation list, exactly the cutover ordinal's worth of records and confirmations, and continuous genesis-to-head
verification. A checkpoint digest plus a suffix fails the current verifier. Migration 0332:710–731 separately
matches snapshot confirmations (request, scope, timestamp and manifest digest) and ledger entries (request, scope,
timestamp) to records at or before the trusted backup ordinal. It also checks exact targets, ledger target hashes,
the replay plan and final census (0332:734–830). Keep those checks for the latest export and every supported restore,
including a snapshot whose prefix falls inside a pruned interval. A forged prefix proof or a row found only after
the backup ordinal must still fail. New confirmations after the checkpoint extend the same independently anchored
history. The restored state still goes through request-scoped purge and census before opening.

**UNKNOWN G3 — checkpoint representation and pruning scope.** Choose one:

1. Archive the exact content-free genesis-to-checkpoint records and required ledger replay proof independently.
   Bind and verify archive segments and the retained suffix, and reconstruct full inputs for unchanged 0331/0332.
   Prune only redundant online copies. Archive availability remains a restore dependency.
2. Retain an authenticated prefix commitment with count, head link, exact confirmation membership and snapshot
   ledger-prefix proofs, plus all typed-target and replay material still required. A successor validator must prove
   equivalent genesis, per-row prefix, target, replay and census semantics, including proofs inside the compacted
   prefix, before any original records can be discarded. Preserve rejection by the existing verifier until the
   successor and the format transition pass the gate. A hash chain tip alone cannot provide these proofs.

**2c-b acceptance (G-M23-7 / G-M19-10).** In the existing real PostgreSQL scratch coverage, run a positive
pre/post-prune restore of the latest verified export and a subsequent export with a new journal tail. Exercise
an earlier recoverable generation or PITR range outside export rotation as an explicit obligation. In the positive
path check prefix, typed replay and census, deny both retired keys without side effects, and accept an unrelated
authorized key. Reconcile settlement and prove replay and cleanup are idempotent after restarting. Inject faults
one at a time and capture the named first RED assertion, then restore the path and capture GREEN on the candidate SHA.

| Injection | Required failing assertion (protection expected on the unmodified path) |
|---|---|
| Drop a source, an outside copy or a needed WAL interval. Advance a source cursor during handoff. | Inventory equality, range coverage or fence freshness prevents pruning even after verified swap. |
| Remove the independent confirmation inventory, substitute a candidate-generated inventory, splice an older checkpoint, or truncate and rehash the chain. | Missing authority, epoch, generation, head or ordinal verification refuses activation and restore. |
| Remove a snapshot confirmation's prefix member, change its manifest, move a ledger member past the backup ordinal, or alter its target hashes. | The corresponding 0332-equivalent confirmation, ledger or target check keeps startup closed. |
| Skip the replay of a post-snapshot erasure or an exported nonterminal request. | The real replay/census assertion catches surviving content and prevents opening. |
| Omit either retired key, substitute its tenant/scope, split a pair, or include an old fingerprint in the independent proof. | Exact proof and settlement checks reject the input or the retry gate detects re-execution. Neither retry entry opens and denied calls disclose no occupancy. |
| Interrupt before activation and again after activation but before cleanup. Retry the same handoff. | The recovery assertions catch a dangling pointer, incomplete proof, double effects or access to an unverified generation. |
| Omit each ADR-0092 D-B completion proof in turn, retain an old in-flight output, or leave a recoverable fingerprint copy outside rotation. | ADR-0092 D-B blocks `COMPLETED` and the second receipt. |

**First-party references (checked 2026-12-04).**

- PostgreSQL 19 describes a physical recovery path as a base backup plus continuous WAL and timeline history.
  A logical dump supplies a different kind of restore. Its `pg_verifybackup` verifies a single base backup and
  needed WAL, with test restores still required. [PITR](https://www.postgresql.org/docs/19/continuous-archiving.html),
  [pg_verifybackup](https://www.postgresql.org/docs/19/app-pgverifybackup.html).
- NIST SP 800-88 Rev. 2 (September 2025), §4.5, distinguishes verifying the execution of sanitization from
  validating that it was effective. This distinction informs retirement proof and copy-clearance evidence.
  [Guidelines for Media Sanitization](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf).
- IETF RFC 9162 (December 2021, Experimental), §2.1.3–4, illustrates separate inclusion and append-only
  consistency proofs. It supplies a mechanism example for G3, with applicability to this journal still to prove.
  [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1).

### D-F The drill is a scratch postmaster inside the `dr` sidecar, with no Docker socket

The `dr` target is rebuilt FROM the pg image (the same PG 18.6 `pg_dump`/`pg_restore`/`initdb` as the server) plus
`humaux-maintenance` (note :120-121). Drill: `initdb` on a temporary directory → `migrate` to `schema_version` →
create `partition_months` → `pg_restore --data-only --disable-triggers` → per-table counts equal the manifest →
journal re-apply → `rls-check` → witness rows (note :121-123). The nightly drill is PG-only; the Qdrant rebuild leg
runs in CI/conformance with a stub or local embedder, with no weekly paid re-embed (note :123-124). The testkit
disposable guard refuses a live DSN (the G-M19-11 pattern; note :124-125). Rejected: a drill DB in the live cluster
(production DDL nightly); a compose project via `docker.sock` (no Docker socket, ADR-0064 L21) (note :125-126). The
gate is X-M23-1 (note :125).

**Lead ruling (2026-10-26, issue #332; draft authority, the owner may revise):** before the counts are accepted, the
drill audits every foreign key among the restored tables and fails naming any constraint with an orphan row, because
`--disable-triggers` skips FK checks and equal counts do not prove referential integrity.

### D-G Restore path

`restore knowledge --from <dir>` (runbook §11 rewrite) is: fresh install of the manifest's release → PG only → the
steps of D-F against the real cluster with the D-E replay rules → M04 Creem reconciliation (until then tenants read as
Free, data kept, owner `c1152a05`) → prove the ADR-0092 D-C startup requirements → open the gateway with exact/lexical
lanes and resume background processing → M10 creates the generation for `embedding_fingerprint`,
paced re-embed, §16.3 switch → the semantic lane serves (note :127-130). Users sign in by email code (note :130). D7's
step said agents get new API keys (D9) (note :131); the owner's Q3 answer carries API-key hashes, so agents keep
working after a restore (note :254). Rejected: re-attaching the surviving Qdrant (the point registry is not exported
and A2 is unprovable) (note :131).

ADR-0092 D-C/D-G supersede the earlier drill-to-gateway sequence, the next-verified-export window for replay
records and pruning those records on swap. Keep the gateway and background processing closed until the
confirmation inventory, journal coverage, real purge replay and census are proved. An empty journal with an
unknown confirmation inventory fails this gate.
The D-E pruning rule still applies after a successful swap.

### D-H Disk guard

`DR_EVIDENCE` publishes `disk_used_ratio`; M03 refuses space-consuming work at 65% and warns at 60% (note :132-133).
The export preflight is estimate(previous export × 1.2) + drill scratch, and the export is refused if that does not
fit (note :133).

### D-I Credentials: the default is excluded; the owner answer carries API-key hashes

D9 records credentials as excluded under the owner's "knowledge only" — no secret hashes in files beside the data,
pepper rotation unaffected — with every agent re-keying after a restore, and D9 itself says the owner Q3 can flip it
(note :134-135). The owner answered Q3 on 2026-10-23: the export carries API-key **hashes** (never plaintext), so
agents keep working after a restore (note :254).

**Lead question (unresolved):** D-A excludes credentials/sessions/challenges (note :85-86) and D-G records the note's D7 step
"agents get new API keys" (note :130-131) beside the Q3 answer, which has the export carrying API-key hashes
(note :254). The exclusion and the answer are both recorded here; this ADR does not resolve the tension.

> Resolution 2026-11-15 (R3; owner Q3 choice 2026-10-22, memory `9f4d3305-f6a2-4b93-a4b9-362ed5b29b80`「按推荐」— the option text was drafted by the agent and the owner's verbatim is the choice itself, see OWNER_RULINGS_RECONCILE §3 U1): the credential exclusion of D-A/D9 has exactly one exception — API-key **hashes**, i.e. the hash column of `control.api_keys` (`key_hash`, the keyed HMAC-SHA256 verifier at `migrations/0037_edge_security.sql:27`), never plaintext and never the pepper. D-G's "agents get new API keys" (note :131) is the old default and is superseded by that answer; sessions, challenges and every other credential stay excluded. For the hashes to verify after a restore, the restore host must hold the same pepper secret (from the deployment secret store, never the export) and the export must also carry the non-secret pepper epoch row `control.credential_pepper_state`; moving both `backup_catalog.toml` rows (`control.api_keys`, `control.credential_pepper_state`) off EXCLUDED is an M02 follow-up card.

> Errata 2026-11-15 (independent-707 P012-F4)：该 lead question 当时按「未裁决（owner-only）」登记；现由上面的 Resolution 2026-11-15 收敛，不再按「未决」处理——restore 规划以该 Resolution 为准（credentials 排除的唯一例外是 `control.api_keys` 的哈希列，不含明文/pepper；会话/挑战等其余凭据仍排除；D-G 的「agents get new API keys」为旧默认、已被取代）。D-A/D-G 正文不改写；`docs/architecture/backup_catalog.toml` 的 `control.api_keys` 行仍标 EXCLUDED，按该 Resolution 调整属 M02 的后续卡。

#### M02-BACKUP-CONTRACT — Restricted credential export and restore admission

This design amendment specifies the 2026-11-15 D-I resolution for DR-01b. Baseline §6.2.2
(SEC-1 / 0260) supplies the table set and live grants. [ADR-0059 D-H](0059-deploy-time-secret-hygiene.md#d-h--api-key-pepper-dual-verify-window-and-epoch-gated-rehash-on-use)
supplies the rotation state machine. [ADR-0128](0128-billing-ledger-knowledge-backup.md) supplies the separate
seven-table billing exception. This card defines a contract. The runnable catalog, export and restore gates land in
follow-up work. Until the gates below pass, the two current `EXCLUDED` catalog rows and DR-01b production HOLD apply.

| SEC-1 table | Disposition | Restore behavior |
|---|---|---|
| `control.api_keys` | Encrypted verifier and allowlisted binding metadata in the restricted directory | Preserve the existing key only if the pepper and authorization gates below pass. Preserve terminal state. |
| `control.sessions` | Excluded, including metadata | Start with no restored sessions. Eligible users sign in again with a fresh email code. |
| `control.email_challenges` | Excluded, including metadata | Issue fresh login challenges only for bindings that pass the email gate below. |
| `control.password_reset_challenges` | Excluded, including metadata | Discard outstanding challenges. Password reset is unwired. |
| `control.email_change_requests` | Excluded, including metadata | Discard pending requests. Reconcile committed mailbox changes through the journal. |
| `control.recovery_codes` | Excluded, including metadata | Schema reserve. Recovery-code sign-in and reissue are unwired. |
| `control.password_credentials` | Excluded, including metadata | The password schema exists. Password sign-in and enrollment are unwired. |
| `control.team_invitations` | Excluded, including metadata | An authorized inviter may issue a fresh invitation. |

`control.credential_pepper_state` is outside the SEC-1 eight. It contributes only the typed singleton metadata
`id, epoch, rehash_open` to the same encrypted artifact. The API-key pepper, previous pepper, raw API keys, and
every other credential family (including OAuth verifiers) are excluded. The restore secret store supplies the
pepper independently of the artifact and its encryption key.

**Export and access.** Under the same REPEATABLE READ snapshot as the C7 dump, the socket-only privileged exporter
counts and explicitly projects the following columns from `control.api_keys`:

- Identity and binding: `api_key_id, tenant_id, prefix, authorization_version, user_id, workspace_id,
  tenant_security_epoch, user_security_epoch`.
- Authorization and lifecycle: `scopes, allowed_cidrs, status, expires_at, revoked_at, created_at, updated_at`.
- Verification: `key_hash, pepper_epoch`. `last_used_at` is omitted and restores as NULL.

The import validates exact field names, types, nullability, binding and lifecycle constraints against the pinned
release. Keep tenant/user/workspace FK closure and the v1 authorization binding from migrations 0037 and 0111. A
legacy NULL binding stays inert. `prefix` is the stored lookup identifier. `key_hash` is a 32-byte verifier.
Neither is printed in receipts. The two projections are versioned, enumerated by the export and restore checker
independently of the candidate manifest, and use explicit columns throughout. Future columns are outside the
allowlist until reviewed. No `SELECT *`, generic table serializer, or full table dump of either relation.

`restricted/` is an exporter-owned directory (0700, files 0600, no symlinks or shared volume mounts into runtime
containers). Stream projections directly into one authenticated encrypted envelope before writing any backup file.
Only the socket-only export identity can extract across tenants and write the restricted path. The privileged
handoff supplies the isolated DR verification/restore identity a read-only handle to just the selected
candidate's envelope. It preserves the directory permissions. Runtime DB roles (including `role_gateway`
and `role_maintenance`), PUBLIC and ordinary C7 readers have neither directory access nor decrypt permission.
This adds no DB grant, LOGIN or BYPASSRLS role. The privileged source/target DB and host administrators remain
inside the trust boundary. Keep plaintext projections out of temporary files, stdout, diagnostics and receipts.
D-K's ordinary local archive rule does not apply to this credential artifact.

**Envelope key custody.** A trusted deployment key service outside the backup provisions the envelope key
and controls its versions. Deployment policy grants the export identity encryption only, with no decrypt or
unwrap capability and no access to reusable decryption key material. The isolated DR identity receives a
separate decrypt authorization bound to the selected candidate, its authenticated context and the approved
key version. A trusted restore control plane supplies that candidate binding, authorizes the version
independently of the candidate, and checks which version the key service used. A manifest or envelope cannot
grant decryption or select the approved key. Reject a missing, wrong or unauthorized version, or a grant for
another candidate, before importing the restricted projection. Do not fall back to a default, backup-supplied
or exporter-shared decryption key. The pepper and the envelope key are separately authorized.

Bind the envelope's authenticated context to the source deployment, format, generation and digest of the ordinary
snapshot manifest (excluding the restricted artifact's own descriptor). The ordinary C7 manifest may name the
restricted artifact with its format, size, digest and table-level counts only. Check them against the actual
artifact and snapshot before the shared scratch drill can mark the candidate VERIFIED. For the ordinary archive,
compare the actual `pg_restore --list` TOC with the approved TABLE DATA set (including partition children) and
permitted owned sequences. Both restricted relations and all excluded credential tables must be absent. For the
restricted artifact, verify the authenticated envelope and compare the actual decoded tables, typed columns and
counts with the independent release allowlist in isolation. TOC names alone provide no column evidence.
Verification summaries contain check names and counts only. [PostgreSQL 19 pg_dump](https://www.postgresql.org/docs/19/app-pgdump.html)
and [pg_restore](https://www.postgresql.org/docs/19/app-pgrestore.html) document the respective archive and list
interfaces.

**Restore admission.** Keep the gateway, credential issuance and background processing closed during import.
Compare the captured epoch and opaque pepper version binding with the active, independently authorized deployment
secret-store binding for that source. The exporter must obtain non-secret deployment evidence that the active
gateway configuration, binding and SQL epoch describe the same stable rotation state. Hold the source rotation
fence across capture of the SQL epoch and verification of the active deployment version. Refuse the candidate
before marking it VERIFIED or changing `current` if that stability cannot be proved. The restorer must prove
the version it actually loads.
An epoch number, an operator-supplied label, or a value read back from the backup alone does not
prove which pepper was used. The binding is an opaque version identifier inside the envelope, never pepper bytes
or a derivative of them. The target must match the captured epoch and version and have no previous pepper configured.
An unavailable, mismatched, or ambiguous binding (including a higher or lower target epoch) blocks credential
admission and keeps serving closed. Never select an older secret version to make a backup pass.

An open source rehash window or an open/ambiguous target rotation blocks credential admission. Take a new candidate
after the source window closes. Check the target DB's live `rehash_open` before setting the restore singleton or
admitting verifier rows. An open target DB window blocks restore even when the deployment has no previous pepper.
When the comparison passes, initialize the restore singleton to that epoch with `rehash_open=false` before opening
service. Preserve captured per-key epochs. A row ahead of the singleton is
invalid. A behind-epoch row may authenticate only if it verifies against the current pepper and passes the normal
authorization checks. An older verifier that needs the previous pepper remains unusable and can be replaced by
normal authorized issuance. Do not advance the epoch, relabel rows, reopen rehash, or enable previous-pepper
verification as part of restore. Drill and target restore share this admission rule.

An eligible key also needs authorization evidence beyond the snapshot. Prove the complete post-snapshot changes
through the cutover boundary from an authoritative source outside the candidate. A current inventory can substitute
only if it includes authoritative, non-reused generations or terminal records that prove continuity for the same
credential and bindings. An active membership after revoke and regrant cannot prove that an older key survived.
Fence source writes at the final check until the target's live authorization takes over. Apply revocations and
deletions, tenant and user security epochs, membership changes and binding reductions before opening. Current
evidence may only narrow the captured grant. Missing independent evidence, ambiguous coverage, or an unfenced
cutover blocks credential admission. The snapshot, including its captured authorization state or an empty log
tail, cannot prove coverage of itself. An explicitly authorized recovery that keeps all imported credentials
disabled and uses fresh issuance is a separate recovery outcome. A failed continuity gate cannot silently select
it or claim preserved credentials.

**Email sign-in.** [ADR-0125 D2](0125-auth-server-in-gateway-and-passwordless-pages.md#d2--login-is-an-email-one-time-code-one-flow-for-sign-up-and-sign-in)
defines the deployed sign-in path. A user whose current mailbox can be verified signs in again with a fresh
email code, without a password reset. Accounts without a usable mailbox require controlled manual handling.
There is no automatic recovery entry for them. Password and recovery-code paths are unwired. Enabling future
password enrollment/reset or recovery-code issuance requires separately authorized, controlled identity
verification and cannot widen the account's access.

Before opening email sign-in, prove the currentness of `control.user_emails` with the same independent coverage
and cutover fence required for API keys. Replay every committed mailbox revocation or replacement after the
snapshot from an authoritative identity journal through the fenced cutover. A stale binding must not reach
challenge issuance, delivery or code redemption. Hold login for the affected account if proof is missing or
ambiguous. If the affected accounts cannot be identified, keep email sign-in closed. Preserve the uniform
response in ADR-0125 D5 so a held login does not reveal account state.

**Final erasure proof.** Finish loading the restricted verifier projection and applying authorization and
mailbox changes before the final erasure replay and census. Apply the journal tail and snapshot nonterminal
requests through the real [ADR-0092 D-C](0092-m19-deletion-scopes-purge-door-erasure-ledger-export-compression.md)
request-scoped purge door, `control.purge_deletion_request(request_id)`. Resolve the exact authorized typed
targets, include restored verifier rows within their erasure scope, and prove the resulting payload and
derived-copy census. Missing coverage or an unproved target keeps serving and background processing closed.
Any later import or reconciliation affecting the proven state invalidates the proof. Repeat the full replay and
census against the resulting state before opening. Keep D-E's confirmation inventory and ADR-0092 D-F/D-G's
replay coverage for every still-recoverable generation.

**DR-01b acceptance.** Use the same export checker and restore admission path in scratch and at the target. Run
the gates on an isolated PostgreSQL instance with synthetic secrets and two tenants. In each case make the intended
assertion fail under its own injection, retain red and fixed-green results, and verify no rejected candidate
advances `VERIFIED`/`current` and no rejected restore opens serving. Runtime results for this design card are
NOT_RUN.

| Gate | Inject | Required rejection and positive control |
|---|---|---|
| Scope and field boundary (G-M23-4/5) | Add each excluded credential table or either restricted table to the ordinary TOC. Add a synthetic pepper, raw key, extra field or wrong type to the decoded projection, or remove a required field. Recompute candidate counts/digests and attempt to skip the checker in separate cases. | The corresponding TOC, field or mandatory admission assertion rejects. Exact ordinary TOC and both typed restricted projections pass for two tenants. This also checks ADR-0128's seven billing tables remain in the ordinary scope. |
| Snapshot and envelope (G-M23-5/6) | Read a projection/count from a second snapshot after a concurrent insert. Separately read after a status-only update that leaves counts unchanged. Substitute another valid restricted envelope, change its ciphertext, or drop the epoch singleton. | The corresponding fixture row-state, count, context, authentication or cardinality assertion rejects. Matching ordinary and restricted parts from the pinned snapshot pass. |
| Restricted path and output (new DR-01b gate) | Broaden file permissions, substitute a symlink, or write synthetic plaintext to an output sink, in separate cases. | The corresponding file, path or plaintext-sentinel assertion fails. Correct permissions, safe path and ciphertext-only output pass. G-M23-8 remains the separate disposable/live-DSN guard. |
| Export key access (new DR-01b gate) | Grant decrypt or unwrap to the export identity. Attempt decryption using that identity on a valid candidate. | The export-only authorization assertion fails if decryption succeeds. Restore encrypt-only access and verify normal export still seals the candidate. |
| DR key admission (new DR-01b gate) | In separate cases bypass the checks for a missing trusted version, a different otherwise approved version, an unauthorized version, and another candidate's valid decrypt grant. | Each admission assertion fails if the invalid grant or version reaches restricted import. Only the independently granted version and selected candidate decrypt in the positive control. |
| Ordinary C7 access (new DR-01b gate) | Grant an ordinary C7 reader directory access. Separately hand it a ciphertext copy and grant it decryption. | The respective read- and decrypt-denial assertions fail. With policy restored, ordinary C7 readers and runtime roles cannot read the directory or decrypt a copy. An authorized DR identity can read and decrypt the selected artifact. |
| Pepper and window (ADR-0059 D-H) | Use a different pepper version at the same epoch, change target epoch in either direction, lose trusted binding evidence, set the captured window open, inject a future row epoch, or boot with a previous pepper. Bypass the close/admission path in a separate case. | Each scenario blocks serving at its own assertion. Matching stable current pepper allows an eligible existing key to authenticate. A previous-only key fails, a behind-epoch current key can verify, and the rehash door changes no rows. |
| Source rotation fence | Remove the source rotation fence and switch the active source deployment version after reading the SQL epoch, before sealing the candidate. | The stability assertion goes red if the capture accepts the mixed binding. Refuse it before VERIFIED or swap, preserve the old `current` hash and pointer, keep the already-serving source up, and verify the unrelated tenant's key and binding are unchanged. A stable capture passes. |
| Target DB window | Ignore the target DB window check while its `rehash_open` is true and no previous pepper is configured. | The target-window assertion goes red if restore proceeds. Refuse before singleton initialization or verifier import, preserve the old `current` hash and pointer, keep target ingress and processing closed, and verify the other tenant's persisted state is unchanged. The corrected closed-window control opens and accepts its witness key. |
| Authorization continuity (D-E, D-G) | After export revoke a key, delete a binding, suspend a user, or remove a membership, each in a separate fixture. Regrant the same membership in a separate case. Skip replay, supply an incomplete tail with a new digest, or admit a key on present-day status alone. Inject a revocation between reconciliation and serving. | The restored authentication/authorization assertions catch each attempted resurrection, including when final membership fields match the snapshot. Unknown coverage keeps the gateway closed. An unaffected key in the other tenant still authenticates after complete reconciliation and erasure checks. |
| Email change replay | After capture replace a mailbox, then skip the binding replay. Submit a login from the old address and inspect the delivery sink. | The no-challenge and no-delivery assertions for the old address go red under the injection. With replay restored, only the replacement can receive and redeem a fresh code. |
| Email admission and sign-in | Remove independent currentness evidence for one account and bypass its hold. In a separate positive control, restore a proved current binding and use the deployed email-code flow with no password or recovery-code rows. | The unproved account produces no code and cannot open a session. The positive control issues and redeems a fresh code and creates a session without any reset or recovery-code step. |
| Restricted verifier erasure ordering (G-M23-7) | Confirm an erasure after capture and restore the old envelope containing an in-scope verifier after the final replay and census. Skip the required reproof. | The final census or closed-serving assertion catches the late import. The fixed path proves the verifier absent, denies the old key through authentication and accepts the other tenant's witness key. |
| Restricted verifier erasure replay (G-M23-7) | Load the same envelope in the right order but skip the real request-scoped purge replay of the post-snapshot erasure. | The replay or verifier census assertion fails independently before opening. Restore real replay and prove verifier absence, old-key denial and the other tenant's successful witness authentication. |

### D-J Schedule: `dr serve` inside the compose bundle

The nightly export + verify + drill + swap and the daily `deploy-check --running` drift check run from `dr serve` in
compose, driven by the M21 `resident.rs` loop; the export key defaults to 00:30 UTC (note :136-137). This retires the
host crontab and pgBackRest/WAL archiving: `archive_mode=off`, RPO = the last verified export (≤ ~24 h), and PITR is
gone (accepted with the owner scope) (note :137-139). Retiring pgBackRest and WAL archiving is card M23-7, after the
first verified production export, owner-gated (note :198, :239). It connects to PG as superuser over the shared unix
socket, with the secret via render-secrets (note :139). Rejected: host cron (outside the bundle); systemd timers
(rejected); the `--serve` daemon (`role_maintenance` cannot read all tenants) (note :139-140).

### D-K Stated risk: one disk, no offsite copy

The export lives on the same disk as the database; if that disk is lost, the data and the backup are lost together
(note :141-142). No off-host copy exists (owner) (note :142). The export protects against logical damage — bad
migration, operator error, corruption — only (note :143). The local export is unencrypted (same disk as plaintext
PGDATA; encrypt if a copy ever leaves the host) (note :143-144).

## Contracts

- **C7 v2 (with M10), knowledge export**: a `pg_dump` directory of the KNOWLEDGE catalog plus `manifest.json`
  `{format "humaux-knowledge-export/1", created_at, release digests, schema_version (last migration), pg_version,
  catalog_sha256, embedding_fingerprint, partition_months, tables[{name, rows}], files[{path, bytes, sha256}],
  erasure_journal_upto}` and a `VERIFIED` marker written last; Qdrant is NOT in C7 and is rebuilt from PG by M10
  re-embed (note :46-49).
- **C-M23-0** `docs/architecture/backup_catalog.toml`: every table → `KNOWLEDGE | EXCLUDED(reason)` (note :50).
- **C-M23-4 restore hooks**: erasure re-apply (M19 C-M19-2 + journal, D-E), Creem reconciliation before billing
  state is trusted, and the M10 rebuild before the semantic lane serves (note :52-53).
- Consumed: M10 rebuild/generation switch (§16.3), M19 erasure ledger + journal writer (M19-9 scope grows), M21
  resident loop + schedule register, M22 families, M04 reconciliation, M24 `experiment.yml` + image jobs, M11 rerank
  (note :54-55).

## Consequences

- Positive: the backup matches the owner's scope; one snapshot backs the manifest and the dump; the drill runs the
  same PostgreSQL binaries as the server without a Docker socket; a restore cannot resurrect a deletion that reached
  the journal; there is a single verified export on disk.
- Cost: RPO grows to the last verified export and PITR is gone (note :137-139); peak disk is old + candidate +
  drill scratch (note :111); a restore is owner-run and needs a re-embed before the semantic lane serves
  (note :104-105, :127-130). The owner's Q3 answer has the export carrying API-key hashes (note :254); the conflict
  with D-A's credential exclusion and D-G's re-key step is listed above as a lead question and resolved 2026-11-15 in
  D-I (API-key hashes only).
- Neutral for this card: no code, DDL, config key or gate is added; the gates below belong to later cards.

## Gates

Planned and tri-state (§57.1); none exists here. DB/compose tests treat a missing
`HUMAUX_TEST_PG_DSN`/Docker in CI as fail (ADR-0050) (note :165).

| gate | test file | inject | expected red |
|---|---|---|---|
| G-M23-1 latest-only swap | `bins/maintenance/tests/knowledge_export.rs` | In separate runs, delete the previous export before `VERIFIED` or skip its deletion after verified swap. | Early deletion fails the failed-candidate assertion that the previous verified export remains. Skipped deletion fails the successful-swap assertion that the old directory is gone and only the new verified export remains on disk. Exercise that assertion with an uncovered backup outside the export directories that blocks replay record pruning under D-E (note :168). |
| G-M23-2 not RLS-filtered | same, two-tenant fixture | add `--enable-row-security` and run as a NOBYPASSRLS role | restored rows for tenant B ≠ manifest count (or run must exit non-zero) (note :169) |
| G-M23-3 catalog complete | `xtask` architecture check | add a table with no `backup_catalog.toml` row | check fails naming the table (note :170) |
| G-M23-3b FK closure (lead ruling, #332) | same `xtask` check + `knowledge_export.rs` drill | catalog `processing_runs` as EXCLUDED; skip the restore FK audit | check fails naming (`private.observations`, `private.processing_runs`); a restored orphan passes the drill |
| G-M23-4 scope honest | `knowledge_export.rs` | add `projection.memory_vectors` / a billing table; drop `memory_evidence` | excluded table in TOC; drill provenance check red (note :171) |
| G-M23-5 integrity | same | flip one byte; delete one file; edit a manifest count | verify refuses, no `VERIFIED`, `current` unchanged (note :172) |
| G-M23-6 one snapshot | same, concurrent-writer fixture | count rows in a separate txn | manifest counts ≠ restored counts (note :173) |
| G-M23-7 no resurrection | `bins/maintenance/tests/restore_erasure.rs` (shared G-M19-10) | skip journal re-apply; open serving first | deleted tenant readable after restore (note :174) |
| G-M23-7 settled fingerprint recovery | same (ADR-0092 ledger fingerprint acceptance) | In separate runs, truncate the tail and recompute its digest, lose the independent confirmation inventory, drop a retired key, bypass replay, or retain a fingerprint copy. [S5–S8, S13, S17, LEDGER-ERASURE-WEBGPT] | Early open, either old key replaying as new, or a second receipt without copy clearance fails its own assertion. After full replay and coverage verification, both old keys return the fixed terminal response and an unrelated authorized key still works. |
| G-M23-8 drill isolation | `crates/testkit/tests/disposable_guard.rs` (extend) | point drill at the live DSN | drill runs instead of refusing (note :175) |
| G-M23-9 Qdrant from PG | `bins/maintenance/tests/restore_rebuild.rs` (stub embedder) | skip one stream; wrong fingerprint | A2 visible ≠ expected; switch refused (note :176) |
| G-M23-11 schedule runs | `bins/maintenance/tests/dr_serve.rs` + promtool | disable the export task | no `VERIFIED` in 26 h → `KnowledgeExportStale` fires; test red (note :178) |
| G-M23-12 no socket | `deploy-check` rule + compose test | mount `docker.sock` in `dr serve` | deploy-check exits 3 naming the service (note :179) |
| G-M23-13 disk preflight | `knowledge_export.rs` | omit scratch from preflight | test passes when it must refuse (note :180) |
| G-M23-19 backup_type enum | contract test (§78.2) | add `'knowledge'` in Rust only | Rust ≠ DB CHECK (note :186) |

Kept green: the card-39 deploy-check and rehearsal gates and `c39_budget_sums` (note :187). The card-37 suites retire
with M23-7 (note :187).

## Owner-gated (listed, not decided)

- **Q3** (genuine): "After a restore, should API keys survive (export credential hashes) or must every agent re-key
  (default, D9)?" (note :236). Owner answer 2026-10-23: "the export carries API-key **hashes** (never plaintext), so
  agents keep working after a restore." (note :254).
- Red lines (owner only, not decided here): "Running anything against production: first export / verify / drill on
  [the production node], enabling `dr serve` in prod, any `restore knowledge` or upgrade, retiring pgBackRest/WAL archiving and
  its repo in prod (M23-7)." — "Deleting the old export in production for the first time (first automatic
  swap-and-delete)." — "Also: live keys in any env." (note :237-241).

## Open research

- **U3** Whether the 12 GiB repo image exists on the production node (note :226). Fallback: bind directory + the D8
  guard; no production action (note :226).
- **U4** Whether the M10 rebuild works from KNOWLEDGE tables alone (empty outbox/stream_log/registry) (note :227).
  Fallback: add the minimal stream rows to the catalog as KNOWLEDGE (catalog change only); proven by G-M23-9
  (note :227-228).
- **U5** A DegradeCode for "semantic lane rebuilding" may not exist (note :229). Fallback: the gateway stays closed
  until the §16.3 switch (note :229).
- **U6** Exact KNOWLEDGE membership of borderline tables (`identity_note_materializations`, `memory_rollups*`,
  `public.poisoning_signals`) (note :230-231). Fallback: the owner module decides in M23-2; default EXCLUDED only if
  rebuildable without an LLM (note :231).
- Measurements that gate the cards, not open questions: X-M23-1 (scratch postmaster on arm64: initdb + restore of the
  10k fixture, RAM ≤ 1.5 GiB, no socket, no write to the live cluster → M23-4) (note :213-214); X-M23-4 (export at
  10k/50k: bytes/memory zstd:3 vs gzip, wall time `-j1`/`-j2`, p95 impact on live queries, drill time → M23-3/-4
  keys; with R11-K → the D-C revisit and the RTO statement) (note :218-219).

## Alternatives rejected

- A physical full backup (owner: not the whole system) and a schema-wide dump (drags derived data) (note :88).
- App JSONL per tenant (fidelity, silent-miss risk); a BYPASSRLS `role_backup` (§6.2.0 frozen set, `rls_check`); `-Fc`
  (single file, no parallel dump, no per-table checksums) (note :99-100).
- An fp16/fp32 embeddings sidecar (budget for a ≈ $1 saving) (note :107).
- Keeping 2 exports (owner); delete-then-write (a gap with no backup) (note :112).
- A drill DB in the live cluster (production DDL nightly); a compose project via `docker.sock` (no Docker socket,
  ADR-0064 L21) (note :125-126).
- Re-attaching the surviving Qdrant (point registry not exported; A2 unprovable) (note :131).
- Host cron (outside the bundle); systemd timers (rejected); the `--serve` daemon (`role_maintenance` cannot read all
  tenants) (note :139-140).

## References

Module design note M23 v2, §3, §7 D1–D11, §9, §11, §12, §13 and the owner answers of 2026-10-23; module design
notes M10 (C7) and M19 (D6/D8); Baseline §16.3, §37, §44, §66, §78.2, §81; ADR-0062; ADR-0063; ADR-0064; ADR-0084;
ADR-0092.

## Amendments

- **Amended (M23-2):** the `set_null` restore action named in D-A is one restore step, shared by the M23-5 `restore knowledge` and the M23-4 drill, run right after `pg_restore` and before the restore FK audit (D-F): for every `set_null` column of every KNOWLEDGE row of `docs/architecture/backup_catalog.toml` (C-M23-0) it sets the column to NULL, because the referenced table is not exported and every non-NULL value would dangle. G-M23-3b checks the catalog against the `fk:` lines of `db_objects.md`, which `dep-map` generates from `pg_constraint` (static half; the drill's orphan audit stays M23-4).
- **Amendment (M23-2 fix 1, 2026-10-27; lead ruling, draft authority, the owner may revise):** restores never resurrect (note D5; D-E above). Review rv-384 of PR #384 showed that D-A's "all other `ops.*`" EXCLUDED line puts revocation fences and opt-outs on the wrong side of the export.
  - **Named KNOWLEDGE exceptions to D-A's EXCLUDED list:** `ops.public_release_revocations`, `ops.anonymous_public_revocations`, `ops.outbox`, `ops.email_suppressions`, `ops.deletion_plan_steps`; plus `control.notification_preferences` and `staging.sanitized_public_candidates`, which M23-2 had classed EXCLUDED by the D1 principle. `ops.data_disclosures` and `ops.data_disclosure_sources` stay EXCLUDED (an egress log with no serving or purge reader).
  - **Reason, D5:** a restore that omits these brings back a revoked claim as served and an opted-out address as mailable. The two revocation facts are serving fences (`public._legacy_receipt_match_basis`, 0135:93-97; `public.anonymous_trust_receipt_matches`, 0134:186-191) and the revoke survivor check reads them (`public_repo.rs:810`, `:847`). `email_suppressions` (`adapters/src/email/outbox.rs:100`) and `notification_preferences` (`email` defaults true, 0036:58) are opt-outs. `deletion_plan_steps` keeps the EXTERNAL_PENDING outcomes the D5 resume reads (`forget_repo.rs:240`).
  - **Reason, closure rule (D-A, #332):** `revoke_event_id` is NOT NULL into `ops.outbox` (0106:18, 0122:91), so the outbox is KNOWLEDGE rather than the facts leaving it. The outbox is also the trigger parent of the release rows (0126:59-65, :201), and `staging.sanitized_public_candidates` is the other trigger parent of the assessed branch (0126:97-106, :113-119, raise :121-126), fired by 0126:197 and :201. A restored withdraw or revoke, and the `set_null` UPDATE of `staging.contribution_candidates`, need both; their foreign keys point only at KNOWLEDGE tables, so no new `set_null` and no demotion follows.
  - **No trigger bypass:** the `set_null` step of the amendment above runs with triggers enabled. A restore step that disables them would weaken the 0126 invariant, so none is added.
  - **U4 consequence:** the restore no longer starts with an empty outbox (`stream_log` and the registry stay excluded). The M23-4 drill must cover the restored outbox rows, including a withdraw and a revoke after restore. Trigger dependencies are outside G-M23-3b, which reads foreign keys only.
  - **Pin:** G-M23-3b also fails unless every entry of `D5_RESTORE_DEPENDENCIES` in `xtask/src/architecture_check.rs` (the two revocation tables, `ops.outbox`, `ops.email_suppressions`, `control.notification_preferences`, `staging.sanitized_public_candidates`) is a KNOWLEDGE catalog row; the count of matching parsed rows must equal the list length.
  - **Red record r6 (append only):** `red/m23-2-r6` flips `ops.public_release_revocations` to EXCLUDED (one row, valid TOML). `targeted.yml` run 40498437286 with `-p xtask -- repository_backup_catalog_pins_d5_restore_dependencies` fails at `xtask/src/architecture_check.rs:24020` with `M23 D5 pin: ... ops.public_release_revocations must be a KNOWLEDGE row` (left 5, right 6). The branch is deleted; the green side is the PR CI. Records r1-r5 are in the PR #384 body.
  - **Fix 2 (rv-384b P2): a restore must reseed `ops.commit_seq_seq`.** Before writes open, the restore `setval`s `ops.commit_seq_seq` (0043:9) past `max(commit_seq)` over every restored table that carries `commit_seq`, `ops.outbox` included. `projection.stream_log` is EXCLUDED, and `adapters/src/note_repo.rs:141`, `remember.rs:744` and `memory_governance_repo.rs:334` join the outbox to the stream on `(tenant_id, commit_seq)`, so a reused sequence number would join a new row to a restored outbox row. This is a requirement on the M23-5 restore step; no restore code lands with this text.
  - **Fix 2 (rv-384b P1): dynamic-DDL tables.** `dep-map` resolves a live table that no static `CREATE TABLE` names to the first migration holding `EXECUTE format(` and `CREATE TABLE` and the table's bare name as a quoted literal (`created in: <stem> (dynamic DDL)`), and a live table no migration creates is the violation `db-object-uncreated`. So `db_objects.md` and G-M23-3 now list `private.project_task_relations`, `private.project_subject_relations` and `private.subject_relations` (0249:150), classed KNOWLEDGE (D1 private knowledge relations, served by 0271:63).
  - **Red record r7 (fix 2, append only):** `red/m23-2-r7` deletes the `if closure {` pin wiring in `backup_catalog_gate`. `targeted.yml` run 40507285261 with `-p xtask -- backup_catalog_gate_runs_the_d5_pin_end_to_end` fails at `xtask/src/architecture_check.rs:24028` (24023 on the five-line-shorter mutated branch) with `an EXCLUDED D5 row must fail G-M23-3b, got Pass`.
  - **Red record r8 (fix 2, append only):** `red/m23-2-r8` silently drops uncreated live tables (no `db-object-uncreated` finding, the old `retain`). `targeted.yml` run 40508199925 with `-p xtask -- db_objects_resolve_dynamic_ddl_and_flag_uncreated_tables` fails at `xtask/src/dep_map.rs:7279` (7269 on the mutated branch): `findings.len()` is 0, expected 1.
