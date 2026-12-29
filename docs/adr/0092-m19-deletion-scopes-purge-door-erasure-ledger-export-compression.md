# ADR-0092 — M19 deletion: one pipeline for five scopes, a narrow physical purge door, an erasure ledger, Export Manifest v1, and compression that never deletes knowledge

- Status: Accepted (2026-10-23). Card M19-1 (docs only, wave D, module M19). Content authority: module design note M19
  (§4 D1–D11, §12), whose owner answers of 2026-10-22 accepted the lead's defaults. This ADR is the repository home of
  those decisions and re-decides none of them. No code, migration or gate lands with it.
- Erasure amendment status: Accepted (2026-11-28, M19-ERASURE-ADR). Owner: 「擦除设计的两项决定。你决定就行」.
  Under that delegation the lead accepted the same-ID, content-free anchor in D-C and the two receipts in D-B.
  E1–E4 of the ERASURE-WEBGPT research informed the amendment. Implementation and production enablement remain gated.
- DR-01b-2c amendment status: **Accepted** (Owner 2026-12-04 批准). See D-B and ADR-0121 D-E.1.
- Ledger fingerprint amendment (2026-11-29, M19-LEDGER-ERASURE-ADR, issue #73): the owner delegated the erasure
  design to the lead. Research references S1–S18 below are entries in `LEDGER-ERASURE-WEBGPT/SOURCES.tsv`
  (L1–L3 in `REPORT.md`, SHA-256 `140dee951a880ba282ee8f0f8e2f5f290d68877cc73b5276de512e02702fe2df`).
- Amends: Baseline §6.2.1 and §37.2 ("physical delete only by the migration owner's partition drop" — a second, narrow
  owner door is added); §37 (one pipeline, the erasure ledger, compression); §81 (the Export Manifest's v1 shape).
  Corrects the earlier plan-v2 forget ruling's "logical deletion only" (module design note M19 §2).
- Relates to: §6.2.1, §6.3, §33.10 rule 9, §37, §37.1, §37.2, §41.2, §48.1, §78.6, §81; ADR-0018 (two-step confirm),
  ADR-0062 (bounded owner purge doors), ADR-0063 (retention and partitions), ADR-0079 D-J (document deletion closure),
  ADR-0081 (retrieval query log). Cross-module: module design notes M17 (v2), M23 (v2), M25, M26.

## Context

- The deletion pipeline exists as a plan with one row per `stream_seq` (migration 0054): `DeletionStep::ORDER` (eight
  steps, tombstone first), `DeletionPlan`, `DeletionState` (seven states, legal transitions) and
  `DeletionGraph::cascade_closure` in `application::forget`; `adapters::forget_repo` owns the sole `TOMBSTONED` writer
  and the step receipts. No caller outside tests.
- `control.deletion_requests` has no request/target split and no confirm binding; `ops.deletion_plan_steps` records
  outcomes. There is no MCP `memory.forget`, no `DestructiveOp` variant for forget or account deletion, no per-person
  delete, no account deletion, no export (audit finding E182) and no compression.
- Retention has a register and an executor (`bins/maintenance/src/retention.rs`, ADR-0063 D-H/D-I; one-shot superuser,
  owner functions), but `control.retention_policies` v2 holds 0 rows and EVENTS / AUDIT_EVENTS are excluded from drops
  by CHECK. The PITR-coverage hold and the partition-error mapping are unmerged.
- §6.2.1 and §37.2 require runtime roles to hold no DELETE and name the migration owner's partition drop as the only
  physical delete. The owner's account-deletion ruling (immediate deletion of live data) therefore had no physical path;
  the earlier plan promised logical deletion only. Restores had no mechanism against resurrecting deleted data.
- A large library must be compressed automatically, with the user emailed **before** compression; stopping payment
  keeps all data (Free), and account deletion deletes live data immediately while backups age out by rotation. Deleting
  production data stays an owner act (module design note M19 §12).

## Decisions

### D-A  One pipeline, five scopes

`control.deletion_requests` becomes one row per request (`scope_kind` = `MEMORY` | `EVIDENCE_CLOSURE` | `SUBJECT` |
`DOCUMENT` | `TENANT`, scope id, state, requested_by, `manifest_hash`, confirm-token id, `logical_deleted_at`,
`completed_at`), and `control.deletion_targets(request_id, kind, id)` holds the frozen closure. The 0054 per-seq rows
become targets; the migration prechecks 0 rows and refuses otherwise. Closure rules: `MEMORY` keeps its source
Evidence (`source_retained = true`, R-43); `EVIDENCE_CLOSURE` starts from explicit roots; `DOCUMENT` is ADR-0079 D-J
closure C; every Memory with **any** input in the closure loses eligibility as a whole (ADR-0079 common dependency).

**Version erasure.** Freeze the typed target set by authorization and provenance. A supersede edge records a decision
in history and never grants authority to erase another version. Erase authorized payloads and derivatives. Preserve the
original lineage as an explicit, irreversible gap, with only approved historical metadata. For `A → B → C` and `D → B`
in the stored old-to-new direction, erasing B leaves A and D superseded. C may survive with proven independent
provenance. If C depends on erased material, suppress it as a whole under the applicable closure. Erasing the current
version never automatically reactivates a predecessor or branch. Do not null, redirect, or splice existing pointers to
make purge pass, and do not widen the frozen set to satisfy a foreign key.

Until the separate G59-4 amendment proves this representation for existing rows and undo paths, the `MEMORY` scope
admits only targets with provably exact scope and no retained incoming reference or required pointer change.
Inside the confirm transaction, recheck for retained incoming references and outgoing pointers that acceptance
would change, including edges added after freeze. Refuse before changing any `superseded_by` pointer, accepting
the request, consuming the token, or recording a lifecycle receipt. Already accepted, blocked requests stay
suppressed and pending.
For `source_retained=true`, retries and rebuilds must also suppress the same erased derivation under a new Memory ID.
This scope retains the source Evidence. Erasure of the source requires its own authorized closure.

Rejected: one pipeline per scope; taking the closure from the generic `evidence_edges` `DERIVED_FROM` (ADR-0079 D-J);
`ON DELETE CASCADE`.

### D-B  Two-step confirm, no exceptions

Round 1 returns the impact preview — counts and titles only of objects the caller may read, `restore_supported:false`,
multi-person Evidence listed — plus a token bound to `manifest_hash`; round 2 executes. A closure that changed between
rounds is refused. The legacy `memory_delete` through the M25 facade is the same two rounds, with
`source_retained=true` in the preview. Account deletion additionally needs a fresh login proof (M02 email code, ≤ 10 min,
config). `DestructiveOp` gains `MemoryForget` and `AccountDelete`, with the scope inside the digest. Authority:
ADR-0018, §33.10 rule 9, owner instruction.

**Two receipts.** The confirm transaction composes the first receipt with the suppression write and returns it only
after commit: “accepted, hidden in the live database.” For `MEMORY` and `EVIDENCE_CLOSURE`, that same transaction
appends the D-F v2 journal record and advances its head. It requires `fsync=on` and synchronous commit, so rollback
leaves neither a record nor a head advance. This is the confirm receipt mentioned in D-E. Issue the
separate “erasure complete” receipt only after the durable journal receipt, physical purge of the authorized payload
and in-scope copies, live census, and restore coverage are all proved for that request. A tombstone, a successful
delete statement, or a durable journal receipt alone cannot close the request. Outstanding work stays pending or
uses the existing external-copy states in D-E, without claiming full erasure. The first receipt conveys only the
live-database result. It makes no claim about backup recovery.

For a request covered by the ledger fingerprint amendment, the second receipt also requires proof of D-C fingerprint
retirement for every authorized pair, drain or rejection of in-flight old-generation outputs, and DR-01b recovery
coverage, including durable key occupancy on restore. Missing any proof keeps the request pending. During recovery,
require independently retained journal and confirmation evidence. Total primary loss can still lose evidence that
was durable on the primary. Uncertainty about a legacy confirmation or missing independent v2 coverage keeps
serving and processing closed. [S6, S7, S16, S18]

**DR-01b-2c second receipt (Accepted).** Issue `erasure-complete` and enter `COMPLETED` only when all of the
following proofs bind to the same authorized request and frozen manifest at a current completion fence:

1. The committed confirm and durable journal receipt agree on the request, scope and targets. For v2 scopes,
   the independently retained confirmation inventory and chain prove the confirmation through the fenced head.
   The v1 live purge prerequisite in D-F still applies where required.
2. The request-scoped purge cleared the authorized payload and all in-scope copies. For each applicable
   fingerprint pair, prove atomic retirement and unchanged approved settlement. Establish clearance of old tuple
   versions, backup/WAL copies and external copies containing the fingerprint by their applicable proof.
3. The live census proves the required absence and allowed retention under D-C or D-E. Drain outstanding old
   work or prove the generation fence rejects old commits and outputs, including downstream publications.
4. The ADR-0121 D-E.1 fenced inventory proves all-generation restore coverage. Each supported path proves
   its backup prefix, replays the required erasures and verifies the resulting census. For fingerprint retirement,
   it independently recovers durable occupancy for both exact retry keys before admission. Keep strict-read anchor
   obligations under D-G. Restore coverage and effective copy clearance are separate proofs. A successful scratch
   replay or logical export retirement alone leaves clearance of the underlying copies open.

If any proof is missing, stale or contradictory, retain the first receipt's “accepted, hidden in the live database”
claim. Keep completion pending and use `EXTERNAL_PENDING` or `PARTIAL_CANNOT_ERASE` when the corresponding D-E
state applies. Suppress the second receipt and leave `COMPLETED` unset. Re-evaluate every required proof after
resolving the missing work. If recovery proof is missing, ADR-0121 D-E separately keeps restore serving and
background processing closed. This amendment establishes no new wire status and grants no TENANT replay authority.

Rejected: facade auto-confirm (owner); a single call for an author's own memory; a cooling-off period for accounts
(owner: immediate).

### D-C  Logical at commit, physical by a narrow door

The accept transaction tombstones every outbox seq of the closure (step 1, all event types — ADR-0079 D-J), appends
`FORGOTTEN` to `ops.memory_lifecycle_events` (ids only), and the overlay hides everything from that commit. Late writers
(distill, consolidation, rollup, projection publish) re-check their inputs against the overlay in their own commit
transaction and return `STALE_INPUT` (ADR-0079 shape; no separate fence table).

Amended (M19-3a, lead resume2/3 ruling):
- "FORGOTTEN" is the existing op `TOMBSTONE`, reason `USER_DELETE`, one event per MEMORY target.
- MEMORY targets are hidden by `status='revoked'`; only EVIDENCE targets' seqs are tombstoned. The §41.2 gauge counts deletion targets past SLA without a DONE QDRANT_POINTS step.
- The deletion accept door (owner, EXECUTE role_gateway only) is the second `* -> TOMBSTONED` exit, limited to the frozen EVIDENCE targets of the request it accepts; 0278 adds the owner arm to the stream_log state guard.
- 0278 adds a tenant-bounded, revoke-only `role_migration_owner` arm to `memory_records` WITH CHECK so the accept door can revoke closure Memories the accepter cannot read (WITH CHECK sees only the new row: an owner door can write an invisible row only by leaving it revoked); USING and every other branch are unchanged.
- **Amended (M19-3a, M26-1 reconciliation):** `DestructiveOp::wire()` classifies each confirm-gated op as Mcp | McpPending | Rest. The M26-1 catalog invariant covers Mcp ops only, both directions. `memory.forget` is McpPending until M19-6 adds its registry row; `account.delete` is Rest (C-M19-1).
- **Red records (M19-3a-wire, `targeted.yml`, one mutation per throwaway branch, deleted after recording; lines are on head 7c3cf86e):** w1 run 40430976221, `MemoryForget` moved to `Mcp` at `crates/domain/src/confirm.rs:113`: `registry omits DestructiveOp: memory.forget` at `xtask/src/architecture_check.rs:12189`, the catalog load unwrap at `crates/protocol/src/mcp_catalog.rs:732`, and the pin at `confirm.rs:258` are red. w2 run 40428911565, a `memory.forget` destructive row added to `contracts/mcp/manifest.json` (before `memory.grep`) while it is McpPending: `registry carries McpPending DestructiveOp: memory.forget` at `architecture_check.rs:12189`. w3 run 40428916550, `AccountDelete` removed from the pinned set at `confirm.rs:251`: `non_mcp_wire_ops_are_pinned_exactly` red at `confirm.rs:258`. (The first w1 dispatch, 40428905139, failed on cargo argument syntax before any code ran and is not a record.)
- **Red records correction (M19-3a-wire, head f92c5fa6; lines are on that head):** w2 (run 40428911565) fails with two lines, `registry operation is not admitted by wire schemas: memory.forget` and `registry carries McpPending DestructiveOp: memory.forget`; its row has no schema branch, so the schema check alone keeps w2 red and it does not isolate the reverse rule (no `McpPending` / `Rest` op in the registry). The reverse rule is isolated by two further reds on `targeted.yml`, one mutation per throwaway branch, deleted after recording: w4 run 40441778018 empties the xtask reverse arm (`xtask/src/architecture_check.rs:9117-9119`) and `mcp_tool_surface_truth_registry_confirm_wire_both_ways` fails on its own assertion (`architecture_check.rs:12418`, left empty, right `registry carries McpPending DestructiveOp: memory.forget`); w5 run 40441782877 drops the reverse half of `confirm_wire_holds` (`crates/protocol/src/mcp_catalog.rs:392`) and `registry_carries_exactly_the_mcp_wire_confirm_ops` fails on its own assertion (`mcp_catalog.rs:775`). No test fixture was added.

After the durable journal receipt, physical erasure of live PostgreSQL rows runs through one owner `SECURITY DEFINER` function,
`control.purge_deletion_request(request_id)`: owner `role_migration_owner`, EXECUTE to `role_maintenance` only. It
removes exactly the authorized frozen PostgreSQL payloads and copies in FK order. The deletion pipeline clears other
in-scope copies and verifies the live census. The `TENANT` census and its explicit retain inventory are in D-E.
Runtime roles have no table DELETE grant. This amends §6.2.1 and §37.2 and supersedes the "logical deletion only" promise.

**Canonical Evidence anchor.** For non-`TENANT` erasure, retain the same original ID and only the ID, tenant,
commit/stream association, time and event order needed by the canonical proof. Review each retained field for
identifiability, including joins with other retained data. Physically remove the body, content hash, object locator, linkable mappings, and provenance or
visibility summaries from the erased representation and in-scope copies. User-role queries and exports must not
return the erased anchor's ID, visibility, or summary. Keep the real referential link and proof join on the original
identity. ADR-0062 E11 and ADR-0138 Coverage apply. Replay settles an erased anchor as suppression, without
hydration, rematerialization, or repetition of business side effects. Whole-tenant erasure retires the anchor
with the tenant under D-E.

**Settled request fingerprints (issue #73).** After the existing durable journal step, the request-scoped owner
door resolves the confirmed frozen typed targets and proves each
`control.operation_receipts` ↔ `control.usage_reservations` ↔ frozen-target association.
Verify the receipt's reservation reference, tenant, request identity, principal, scope, operation and original target
provenance. Tenant and commit sequence alone are insufficient. The receipt must be COMMITTED and the reservation
CONSUMED. For multiple receipts, shared provenance or missing legacy edges, prove authorization for each pair or
HOLD the unresolved work. This amendment is limited to non-`TENANT` requests. [S1, S9, S13, S15]

Under the existing key locks, the owner door atomically retires both `request_fingerprint` values and records an
event without request payload, old fingerprint, or any derivative of it. An explicit, irreversible retired state
replaces the fingerprint. Plain NULL, an all-zero digest and an FK cleared by an older purge are insufficient evidence
of retirement or authority. Preserve both rows, their keys as permanent replay barriers, and the approved settlement
facts: units, window, status, `finished_at` and monetary amounts. Repeating a proven retirement changes zero rows and
emits zero events. A partial failure rolls back the whole work, including its event. ADR-0062 E11 grants the bounded
column exception. Baseline §34.0.1 and §72.2.1 bind both retry entries to the same terminal response. Enable those
entries' retired-state checks before enabling the write door. [S1, S4, S5, S13–S16]

Confirm revokes eligibility for new dispatch. Drain already claimed work or reject old-generation commits and
outputs at the receiving boundary, including downstream publication. A generation fence prevents new writes from old
work. Copies created earlier still need clearance evidence. Include old tuple versions, backups/WAL and any in-scope
stores or proofs carrying the old fingerprint in the clearance inventory. Verify reconciliation against the approved
settlement facts and verify the applicable copy clearance separately. Unknown retention authority or unresolved
copies keep the second receipt pending. [S1, S2, S3, S6–S9, S18]

**Cutover and restore.** Keep serving and background processing closed while validating the backup and the
authoritative confirmation inventory at the fenced cutover. Verify the journal generation, the compatible
snapshot receipts and continuous watermark prefix. Apply the journal tail and snapshot nonterminal requests through
the real request-scoped purge door, verify the affected payload and derived-copy census, and only then reopen.
The maintenance-only `control.erasure_journal_covers` boolean proves coverage of receipts already recorded in that
generation. It cannot authenticate the journal tail, authorize a target, or account for confirmations missing before
fsync. Only the validated v2 journal authorizes recovery replay for `MEMORY` and `EVIDENCE_CLOSURE`. Match each
typed hash to an exact candidate and verify the reconstructed set against the confirmed manifest digest. A missing,
truncated, or wrong-generation journal, an unproved confirmation inventory, or an ambiguous target keeps the startup
gate closed. Legacy untyped v1 confirmations require a hold, including when the restored database has no matching
request. An empty journal with an unknown confirmation inventory keeps
serving and background processing closed. This is the serving condition for D-F and ADR-0121 D-E/D-G.

Rejected: logical-only (fails the owner's ruling); granting DELETE to `role_maintenance` (whole-table blast radius);
per-tenant partitions (partitions are by time, ADR-0063).

### D-D  Per-person delete is `SUBJECT` scope

The closure is the Evidence linked to the subject in `evidence_subjects` (any role) ∪ the Evidence behind memories in
`memory_subjects`; derived memories go whole (D-A); `subject_keys` rows and the subject row are purged. Reminders for the
person die at M22's recheck once the Evidence is gone. A multi-person source (an email thread with A and B) is deleted
whole and named in the preview, including what is lost about B. Identity is a registered subject id only (N09).

**Shared Evidence.** Apply three checks to every shared root. First, resolve the root under the requester's existing
visibility scope. Second, verify the action-specific erasure authority and recheck it and the typed frozen manifest
inside confirm, including changes to permissions, dependencies or retention requirements. Workspace access alone
grants no right to erase a shared original. An authorized local unlink or independent copy deletion is limited to its
own scope. Third, let maintenance execute only the confirmed request in the bounded owner door and prove the exact
effect under the frozen tenant and target scope. RLS-filtered zero rows cannot prove that the request is complete.
Keep the existing RLS and narrow ACL boundary. Unreadable workspaces and dependencies must not be inferable from
preview counts, conflict detail, FK errors, status or timing. Shared originals remain HOLD until a separate
action-specific authorization contract and purge proof are accepted. A private root with unproved scope is refused.

For an admitted `EVIDENCE_CLOSURE` request, the public preview, manifest digest, request ID, confirmation conflict
and status depend only on the requester's visible closure. Unreadable dependencies stay outside the public manifest
and survive the request. They continue to reference the D-C same-ID minimal anchor after the root payload is cleared.
Independent controllers handle their own dependencies. The complete dependency closure is only an internal census
input. It cannot alter the public result. See ERASURE-WEBGPT/REPORT.md E3 and the Humaux decision
「EVIDENCE_CLOSURE 公开结果只取决于请求者可见闭包」 (`96e39e8b-ddf7-4d7f-a58f-5d940086cbd1`, R64).

A duplicate open request with the same requester and typed visible manifest may be frozen again only if its old
proof is missing or its issued tokens are all expired or revoked. Retire that unaccepted request to a terminal
state in the new freeze transaction, retain it for audit and reject its old tokens. A request with a valid proof
and live confirmation retains the existing idempotency and conflict behavior.

Rejected: B20's "block until a sanitized replacement" (it rewrites immutable Evidence, §8.2, or manufactures content);
name matching.

### D-E  Account deletion is `TENANT` scope, immediate

The confirm transaction moves the tenant to `DELETING`, revokes every credential and session (M02 port) in the same
transaction, and tombstones every seq. The daemon (M21) runs this request ahead of all other work (B17 priority:
revocation/forget first): public contributions revoked first through `PublicRevocationPort::revoke_scope` (M20; order
per ADR-0091 D-E (ADR-0091 lands with PR #237) and module_design_M20.md:140, "revoke_scope runs BEFORE M19's purge
(FKs)") → purge door
(PostgreSQL) → Qdrant delete-by-tenant filter (M10 guest) → object prefix, all versions (M17; receipt is a no-op until
the object store exists) → cache epoch bump (M12) → disclosure ledger: per processor `DONE` / `EXTERNAL_PENDING` /
`PARTIAL_CANNOT_ERASE` (open research R1–R2).

The anchor retention obligation ends with the whole tenant because no reader remains in that tenant's strict-read
scope. The request-scoped purge physically removes the Evidence anchors and their outbox rows in FK order. Record
the count of cleared anchors and the clearance generation in the erasure ledger. The live census requires zero
rows for the tenant in every table with `tenant_id` except the erasure ledger and billing rows approved under Q3.

Enter `COMPLETED` and issue the second receipt only after all four D-B proofs hold for the request: journal
durability, physical clearance of the authorized payload and in-scope copies, live census, and restore coverage.
`EXTERNAL_PENDING` and `PARTIAL_CANNOT_ERASE` stay nonterminal. After resolving the blocked work, re-establish all
four proofs before completing. The UI shows the first receipt at confirm. There is no completion email because
the address is erased. The live-data SLA is measured (X-M19-1) and disclosed with the backup age-out window.

The settled fingerprint amendment is limited to non-`TENANT` erasure. Its column permission cannot authorize
retirement based on a tenant-wide scan or a tenant/commit sequence join. Whole-tenant billing retention stays
governed by Q3 and the D-E census. [S1, S9, S14]

### D-F  Restores never resurrect deleted data

`control.erasure_ledger` is content-free. It records the request ID, scope kind, target-ID hash set, completion time,
and the D-E clearance proof for whole-tenant anchors. Each backup manifest carries a ledger copy. As its first
daemon step after confirm, the M19-9 executor writes `{request_id, scope_kind, target sha256 set, confirmed_at}` to
`erasure/journal.jsonl` on the export volume. That v1 file and its durable ledger receipt remain the live purge
prerequisite. They cannot authorize recovery replay and are never backfilled into v2.

Migration 0331 writes the v2 confirmation journal to `control.erasure_journal_v2` and its single head to
`control.erasure_journal_v2_head`. Alongside the existing request receipt ID, scope and confirmation time, each
record carries the 0323 typed `manifest_hash` and `{kind, sha256}` for each target, with the digest computed as
`SHA-256(UTF-8(kind) || uuid_send(id))`. The journal contains no target ID, source content or target mapping.
A record carries its generation UUID, contiguous ordinal and predecessor SHA-256. Its SHA-256 covers those link
fields and the confirmation fields and typed targets. Keep this evidence outside ordinary C7. Independently pin
the backup prefix and fenced cutover head, and compare the journal with the authoritative confirmation inventory
before replay. [ADR-0121 D-E](0121-knowledge-export-snapshot-verified-swap-and-restore.md)

D-C and D-G supersede the old next-verified-export window for replay records (module_design_M23.md:118–119),
pruning those records on swap, and reopening after the drill. Keep the replay records until the D-G verified generation
handoff proves coverage of every still-recoverable generation. On restore, prove the confirmation inventory
and complete D-C replay and census before reopening serving or background processing.

Rejected: relying on age-out alone (a restore inside the window brings deleted users back).

### D-G  Retention register: user knowledge is never age-dropped

EVENTS, evidence, memories and messages are kept forever (owner ruling); operational tables use the ADR-0063 machinery.
M19 proposes values and the owner approves them with `retention approve` (§12 Q1–Q2): `RETRIEVAL_QUERY_LOG` 1 month,
`MODEL_CALL_LEDGER` 13 months, `STAGE_RUNS` 3 months, `MAINTENANCE_RECEIPTS` 13 months, notifications 90 days (M22),
usage journal 7 days (M04 D6); terminal outbox is never dropped by age (card 35 rejection: outbox rows are the existence
authority; M09-3 conditional). No drop runs without the PITR-coverage hold (37c content, card M19-10).

Retention applies to live knowledge. Authorized erasure removes its payload and copies under D-C, with the anchor
retained for non-`TENANT` erasure and retired under D-E for whole-tenant erasure. Neither age nor journal compaction
permits dropping an anchor required by a valid strict-read prefix. Keep older backup and WAL copies isolated and
beyond use until controlled replay or retirement. ADR-0121 D-D governs export directory retirement. The ledger
and journal carry replay coverage for any copies still recoverable after that retirement. Prune those records
only after a verified generation handoff proves coverage of every generation still eligible for restore,
including backups outside the rotated export directories. An uncovered recoverable generation blocks replay
record pruning after swap. Clock expiry or an incomplete export never substitutes for that proof.

Rejected: per-tenant retention (ADR-0063 D-A: per table, all tenants).

### D-H  Export is §81's Export Manifest v1

An asynchronous job (`ops.jobs` kind `EXPORT`, zero-meter per M04) runs under the user's own RLS context and writes a tar
of JSONL per entity — tenant/workspace metadata, Evidence with payload, Memory revisions with provenance,
subjects/relations, lifecycle events, applications/acceptances, tasks/canvas/handoffs, artifact bytes once M17 exists,
processor/projection metadata as fingerprints — plus `manifest.json` (version, counts, sha256 per file). No vectors
(re-embeddable, vendor-specific). It is stored on the node's export directory (object store once M17 lands), fetched
once through a signed console URL (M26), expires in 7 days (config); "export ready" goes through M22. Space-consuming
work is refused above the 65% disk guard (B23b). Import is M25's replay path consuming the same schema
(`contracts/export/manifest.v1.schema.json`, fingerprinted).

Rejected: synchronous MCP export; base64 in MCP; CSV.

### D-I  Compression: plan → notice → accepted → wait → execute

The trigger is per tenant (B23b start values as config; numbers after R11 and M04's storage allowance): ≥ 100,000
retained memories, or ≥ 1 GB attributed, or forecast exhaustion ≤ 30 days. The plan lists actions, a byte estimate and
its guarantees. M22 sends the notice to the verified address; execution starts only when the provider reports
`ACCEPTED` (`BOUNCED` / `SUBMISSION_UNKNOWN` / suppressed → `BLOCKED`, visible) and the notice period has passed (§12
Q4). Allowed actions never lose current knowledge: (a) a per-tenant payload codec rewrite only if R11-C/D adopts
application zstd (M07-7); (b) retire vector/chunk points of superseded, archived and forgotten memories (history stays
exact/lexical-readable; current memories keep their embeddings — owner "embed all content"); (c) drop stale derived
products (rollups/caches, rebuildable). It never deletes Evidence or current Memories; disk pressure blocks ingestion,
never deletes (B23b).

Rejected: semantic summarisation that replaces sources (§11.6); compression without notice (owner); deleting old
memories.

### D-J  Downgrade keeps data

Stopping payment makes the tenant Free; no retention applies to user data for Free. Above the storage allowance, D-I
runs first, then M04 admission refuses new space-consuming writes — never deletion.

### D-K  Throwaway databases only

Every destructive test runs on a disposable cluster/schema (`HUMAUX_TEST_PG_DSN`; DDL in the serial lane, #146) and
test Qdrant collections. A testkit guard refuses to call the purge door or the retention executor unless the database
name carries the disposable prefix (G-M19-11). Running any of it against production data is an owner red line. Tests
assert exact counts and sets, never a non-empty check.

## Consequences

- Positive: the owner's immediate account deletion has a real physical path without a runtime DELETE grant; one request
  model covers memory, Evidence closure, subject, document and tenant; a restore cannot resurrect a deleted tenant;
  users can leave with an export (§81, no lock-in); compression protects capacity without losing knowledge.
- Cost: the purge door is the widest delete surface in the system, so it is one owner function per request, audited and
  narrowly granted; the tenant completion census must read every `tenant_id` table and will fail closed on a new table
  without a catalog row; export duplicates disk on a single node until M17; compression needs an accepted email and a
  waiting period before any byte is saved; the erasure ledger grows with deletions and is content-free by design.
- Neutral for this card: no table, migration, gate, config key or wire format changes. The gates below belong to later
  cards and are listed so each card starts from a recorded expected red.

## Baseline text changed in this PR

- §6.2.1, the fenced global-constraint block: "物理删行唯一出口" becomes an explicit list of three exits — the
  partition drop, the ADR-0062 sweep doors and the ADR-0092 door named as owner-owned, `role_maintenance` EXECUTE only,
  frozen targets only, with its §6.2.2 row landing with M19-5.
- §37, new closing paragraphs after the `DeletionGraph` states: the five scopes and the frozen closure, the two-step
  confirm bound to `manifest_hash`, logical-at-commit / physical-by-door, the erasure ledger and restore re-apply, the
  retention register, compression with notice first. Normative detail stays in this ADR.
- §37.2, first paragraph: the physical-delete sentence now names the ADR-0092 door beside the partition drop, and says
  the runtime-role DELETE prohibition is unchanged.
- §81, after the Export Manifest contents list: the v1 shape (JSONL per entity, `manifest.json` with counts and per-file
  sha256, no vectors, tenant-scoped, 7-day expiry, M25 replay for import), pointing at this ADR.

## Contracts and table ownership

Produced: **C-M19-1** `application::forget::{preview, confirm, status}` → M26 `memory.forget` (two rounds),
`memory.forget_status`, REST `account.delete`; M25 facade row `memory_delete`. **C-M19-2** erasure ledger plus the
restore re-apply hook (M23). **C-M19-3** Export Manifest v1 schema (M25 import, OSS users). **C-M19-4** purge catalog
`docs/architecture/purge_catalog.toml` (every `tenant_id` table → PURGE | RETAIN(reason)), checked by xtask (M24).
**C-M19-5** compression plan plus the `STORAGE_NOTICE` category (M22).

Consumed: M09 tombstone door and tickets; M10 `retire_points_for_memory` and a new `delete_points_by_tenant`; M12 epoch
bump; M17 object delete (all versions, ADR-0079 D-J); M20 revoke/rebuild; M02 credential revocation, re-auth and email
door; M22 notification record and delivery state; M04 storage allowance and usage summary; M08 read gate (preview);
ADR-0079 T-DOC-6 document closure; M21 daemon scheduling; M23 backup manifest.

Owned today: `control.{retention_policies, partition_registry, deletion_requests}`, `ops.deletion_plan_steps`; the
retention executor and owner functions of ADR-0063. New: `control.deletion_targets`, `control.erasure_ledger`,
`control.export_artifacts(export_id, tenant, sha256, bytes, expires_at, fetched_at)`, `ops.compression_plans(plan_id,
tenant, trigger, actions jsonb, bytes_est, notification_id, state PLANNED | NOTICE_SENT | NOTICE_ACCEPTED | BLOCKED |
EXECUTING | DONE)`. Reads only: `evidence_subjects`, `memory_subjects`, `memory_evidence`, `ops.outbox`,
`projection.stream_log`, `document_excerpts` (ADR-0079), M22 delivery state. Layer L5; may depend on M01, M02, M04, M07,
M08, M09, M10, M12, M17, M20 ports; forbidden: other modules' tables except through their doors, and any cloud crate
(deletion is core).

## Cards and order

M19-1 (this ADR plus Baseline text) → M19-2 (requests v2, targets, closures, preview, throwaway guard) → M19-3a (accept
transaction, confirm tokens, `FORGOTTEN` event) → (M19-3b, M19-4, M19-6) → M19-5 (physical purge door, purge catalog,
completeness gate) → (M19-7, M19-8a → M19-8b, M19-9). M19-10 and M19-11a start in parallel; M19-12a/-12b follow
M04/M22. ADR-0079 T-DOC-6 lands on top of M19-5. Sixteen cards: twelve unconditional, four waiting on other modules or
R11 (M19-11b, M19-12a, M19-12b, M19-8a's M02 re-auth). Deletion cards get two reviewers (card 43 rule) and an
injected-red record per gate.

## Gates

Each gate exists only once its card builds it and CI has recorded inject → red → fix → green (§80.1). This docs card
adds none and has no red record of its own.

| gate | test file | injected fault | expected red |
|---|---|---|---|
| G-M19-1 preview honesty | `crates/adapters/tests/forget_preview.rs` | count before the visibility filter | an unreadable memory changes the impact count |
| G-M19-2 two-step bound to manifest | `crates/adapters/tests/forget_confirm.rs` + gateway MCP test | accept round 2 without a token; ignore `manifest_hash` | executes without a token; executes after the closure grew |
| G-M19-3 tombstone first | `crates/adapters/tests/forget_confirm.rs` | skip step 1 | recall/get/grep/enumerate still show the memory after confirm |
| G-M19-4 late publish | `crates/adapters/tests/forget_race.rs` | remove the commit-time re-check in distill | a memory derived from a forgotten source is published |
| G-M19-5 failure keeps tombstone | `bins/maintenance/tests/forget_steps.rs` | revert the tombstone on step failure | memory visible again after a failed step 5 |
| G-M19-6 purge exactness | `crates/adapters/tests/purge_door.rs` | widen the predicate to the tenant | another document's memory or another tenant's row disappears |
| G-M19-7 catalog completeness | `xtask architecture_check.rs` | add a `tenant_id` table without a catalog row | architecture-check fails, naming the table |
| G-M19-8 per person | `crates/adapters/tests/forget_subject.rs` | keep a memory while another source remains; match by name | thread-derived memory survives; homonym deleted |
| G-M19-9 account deletion | `crates/adapters/tests/forget_tenant.rs` | skip one catalog table; revoke credentials at the end | census > 0; a key works after confirm |
| G-M19-10 no resurrection | `bins/maintenance/tests/restore_erasure.rs` | skip the ledger re-apply | restored database serves the deleted tenant |
| G-M19-11 throwaway guard | `crates/testkit/tests/disposable_guard.rs` | point the DSN at a non-prefixed database | the purge test runs instead of refusing |
| G-M19-12 export round-trip | `crates/adapters/tests/export_manifest.rs` | drop a file; flip a byte | checksum verification passes |
| G-M19-13 export isolation | same | drop the tenant predicate (RLS off) | tenant B rows in A's export |
| G-M19-14 notice first | `crates/adapters/tests/compression.rs` | start on `NOTICE_SENT`; ignore `BOUNCED` | compression runs without an accepted notice |
| G-M19-15 compression keeps knowledge | same | include current memories in (b) | a current memory has no point; Evidence count changes |
| G-M19-16 PITR hold | `bins/maintenance/tests/retention.rs` (extend) | drop the hold predicate | leaf dropped with no verified backup covering it |
| G-M19-17 closed set | domain contract test (§78.2) | add a `DestructiveOp` only in Rust | Rust ≠ DB CHECK / catalog |

### M19-ERASURE-ADR implementation acceptance

Use the existing gates below with disposable PostgreSQL, real runtime roles and the real purge door. Capture fixture
state and run each injection separately against its named assertion, then restore the intended behavior and rerun
green on the implementation head. The docs amendment defines these witnesses. Their execution is pending.

| Existing gate | Positive witness | Injected fault → required red |
|---|---|---|
| G-M19-6 and ADR-0138 Coverage | Old issued token proves suppression through the exact original anchor. In-scope bodies and disallowed metadata disappear from live data, replay, reads, index and export. Unaffected Evidence and a public-guard control remain valid. | Drop or substitute the anchor, retain a forbidden field, or hydrate an erased slot, one at a time. The corresponding prefix, census or non-disclosure assertion fails. A genuine missing anchor yields terminal `PROJECTION_LAG`. |
| G-M19-6 and G59-4 | Freeze A→B→C with D→B. Erase B's authorized payload while preserving the version gap, A/D's superseded state and independently sourced C. For `MEMORY`, keep source Evidence and prove restore and retry cannot publish the erased derivation under a new ID. | Null or splice a retained edge, widen the frozen set, or rematerialize a forgotten derivation. The corresponding lineage, scope or non-resurrection assertion fails. |
| G59-4 confirm rejection (real PG) | Exercise two separate confirm transactions: a target with a retained incoming edge, and a target given an outgoing edge after freeze and before confirm. Assert refusal and unchanged original `superseded_by` pointers, request acceptance state, token consumption state, and lifecycle receipts in each case. Verify the refused request performs no physical work. | Skip the confirm-time version-edge recheck alone. The required G59-4 check must go red on this refusal and zero-change witness. |
| G-M19-1/2/6 and rls-check | Compare two A/B fixtures that differ only in a hidden dependency. The unauthorized caller gets indistinguishable preview, confirm result and status. Withdraw authority before confirm and assert no write. The authorized exact purge preserves outside-scope rows. | Count before RLS, leak an FK detail, skip the authority recheck, or treat an owner-visible zero as proof of purge. The paired scope, non-disclosure or census assertion fails. |
| G-M19-9 account deletion | Use three controls. A `TENANT` with anchors clears the anchor and outbox rows, records their cleared-anchor count and generation in the ledger, and passes the D-E zero-row census before completion. A request with an unresolved in-scope external copy stays nonterminal with no second receipt. Exercise both `EXTERNAL_PENDING` and `PARTIAL_CANNOT_ERASE`. A request missing only restore coverage also stays nonterminal with no second receipt. | Keep a tenant anchor, omit its ledger proof, complete with the external copy unresolved, or complete without restore coverage. Each separate injection fails its corresponding census, ledger or completion assertion. |
| G-M19-10 / G-M23-7 | A known erased witness is absent after an older backup is restored. Admit the journal tail plus snapshot nonterminal requests, verify duplicate replay, and keep the non-target witness. Exercise loss before fsync, fsync before DB receipt, and a snapshot missing the frozen request. | Skip the cutover inventory, advance a watermark past an unproved record, accept a wrong or truncated generation, bypass exact target resolution, or open before real replay. The first affected assertion detects wrongful opening or the witness's return. |
| G-M19-10 / G-M23-7 startup | Restore an older backup with an empty journal and an unknown confirmation inventory. Assert the gateway cannot open and background processing stays closed. | Treat an empty journal as proof of a complete confirmation inventory. The startup refusal assertion fails. |
| G-M19-10 / G-M23-7 replay record pruning | Complete verified swap and retire the previous export directory while an uncovered backup outside the rotated export directories remains eligible for restore. Assert no ledger or journal replay records needed by that generation are pruned. | Prune ledger or journal replay records on swap without proving coverage of every recoverable generation. The retained-replay assertion fails. |
| G-M19-5/6/10 completion | Observe the accepted receipt at commit and the complete receipt only when each D-B proof exists. | Omit journal durability, physical clearing, the live census, or restore coverage in turn. An early complete receipt fails the corresponding missing-proof assertion. |

### Ledger fingerprint acceptance (issue #73)

Extend G-M19-6, G-M19-10 and G-M23-7 using disposable PostgreSQL and the deployed entry points for the operation
receipt and usage reservation. Each fault below must fail its own assertion before restoration and green on the
implementation head. These are acceptance requirements for the implementation. [S6, S7, S11–S16, S18]

**Authorization before either lookup (R75 P1.1).** Run two independent tests with real roles and disposable
PostgreSQL. Test external retries through the gateway using the full operation receipt key
`(tenant_id, principal_id, scope_kind, scope_id, operation, idempotency_key)`. The server mints a fresh
`request_id` for each HTTP request. External callers can retry only through the operation receipt key and
cannot resubmit a usage reservation key. Test the usage reservation key `(tenant_id, request_id)` through
trusted server-side redispatch carrying the stable server-issued key from the original dispatch.

At each entry, verify the current tenant, principal, scope and operation authorization before lookup.
Exercise an unauthorized principal, a foreign tenant and a caller with the wrong or revoked scope. For each
denial, pair a retired occupied key with an unoccupied key in the same denied namespace. Both produce the same
existing denial at that entry, including code, body and headers for HTTP, and the same typed denial for internal
redispatch. Observe zero retired-state or old-fingerprint reads for both keys, zero handler calls and zero
business or metering changes. For an authorized caller, the same retired key with matching and different
arguments yields the identical fixed non-retryable `CONFLICT` / `Request key retired.` without reading the old
fingerprint, returning the old receipt or calling the handler.

The global pre-authentication IP bucket remains in force as a safety gate outside this metering assertion.
Zero metering means zero BMO/quota consumption and zero billing or rate-limit records attributed to the subject.
Check retirement under the existing key lock and short-circuit before any post-authentication bucket debit or use
an equivalent check with zero debit. Verify zero business changes, zero new usage reservations and zero subject
attributed limit or billing changes for the retired path. [S11–S13, S15]

The trusted usage-reservation retry entry is `adapters::quota_repo::redispatch_usage_key`. It accepts only a
server-held stable `request_id` plus the original tenant, principal, workspace and operation. Current
`AuthorizationScope` is checked before any ledger or quota lookup. A retired key returns the non-retryable
`UsageRedispatch::Retired` terminal for matching and different arguments. HTTP continues to mint a fresh
`request_id` and cannot select this entry. Production purge remains an L3 Owner gate and is not claimed here.

**EC-3 completion through the existing guard (R75 P1.2).** Use the same real, confirmed EC-3 request with an
exactly linked COMMITTED receipt and CONSUMED reservation. Run the maintenance purge/census and completion paths
against PostgreSQL with the `evidence_closure_completion_guard` trigger enabled (migration 0325, PR #70). Show the
recorded `AUTHORITY_ROWS` detail `REQUEST_FINGERPRINT_PENDING` and the live fingerprint predicate each reject
completion independently with SQLSTATE `23514`, leaving the request pending with no second receipt. With the
marker absent, a live, half-retired or unproved pair must still block. With the live blocker resolved, a lingering
marker must still block. The legacy tenant/commit sequence join is a conservative blocker and cannot establish
authority to retire either fingerprint. After the authorized door proves exact retirement of every applicable
pair, verify the request-scoped census closes the pending detail and the live predicate clears despite the
retained rows and keys. LR-2 proves that the same request passes the fingerprint completion guard in a
rollback-only PostgreSQL fixture. DR-01b proves that the request receives the second receipt through the real
completion path when all remaining D-B proofs hold. Withhold one other D-B proof in that path and verify
completion is still withheld even after both fingerprint blockers clear. [S13, S14, S16]

| Existing gate | Inject one fault at a time | Required red and restored green |
|---|---|---|
| G-M19-6 | Widen EXECUTE or allow a direct column write. Separately omit the tenant, scope or exact reservation/target binding, admit an unconfirmed or unsettled pair, or accept an ambiguous legacy/shared association. | Any unauthorized change fails the permission, association or untouched-neighbor assertion. Restore refusal or HOLD with both rows and accounting unchanged. |
| G-M19-6 | Permit a second retirement, revive either fingerprint, or fail between the two updates. | An extra event, restored fingerprint or half-retired pair fails its own assertion. Restore repeat with zero changes, reversal refusal and full transaction rollback. |
| G-M19-6 | Treat a retired key as new, compare its old fingerprint first, or return its old receipt. | Either retry entry fails if authorized same/different arguments produce different terminal responses, if it reads the fingerprint, returns old data, calls the handler, changes state or meters usage. Restore the identical terminal response and keep active same/different-argument controls green. |
| G-M19-6 operation receipt retry | Move the retired-state lookup before the tenant, principal or scope check, each in a separate run through the receipt entry. | The receipt-specific denial or zero-lookup assertion goes red. Restore authorization before lookup and verify the denied pair and authorized terminal controls above. |
| G-M19-6 usage reservation retry | Move the retired-state lookup before the tenant, principal or scope check, each in a separate run through trusted server-side redispatch. | The reservation-specific denial or zero-lookup assertion goes red. Restore authorization before lookup and verify the denied pair and authorized terminal controls above. |
| G-M19-6 external usage key | Allow an HTTP caller-supplied old `request_id` or usage key to select the internal redispatch entry. | On the real HTTP route, pair an attempt carrying a retired usage key with a control carrying an unoccupied usage key. Keep their operation receipt keys equivalent and unrelated to the retired usage row. Assert each HTTP call has a distinct server-minted request ID and follows its receipt-key or new-request path. Any adoption or lookup of the supplied usage key, retirement result from that key, or old result returned through it fails this assertion. Restore the boundary and keep the trusted internal redispatch control green. |
| G-M19-6 pre-authentication IP bucket | Skip the global IP bucket for an HTTP retry of a retired operation receipt key. | On the real HTTP route, an available bucket must record the debit before authentication and the retired conflict. An exhausted bucket must produce the existing pre-authentication refusal with zero retired-state lookup. Skipping the debit or returning the retired conflict despite exhaustion fails this assertion. Restore the IP gate and verify the admitted retry short-circuits after authorization with zero post-authentication debit. |
| G-M19-6 / G-M19-10 EC-3 completion | Substitute marker-only cleanup for retirement. Separately bypass the live blocker while the marker is clear, or bypass the recorded blocker after the live predicate clears. | Marker-only cleanup fails the positive completion witness. Each guard bypass fails its own refusal witness. Restore both guards and verify authorized retirement closes both blockers and permits completion with the remaining D-B proofs. |
| G-M19-6 / G-M19-10 | Pause a worker after claim, confirm erasure, then bypass the old-generation check at commit or downstream publication. | The old-generation write or output fails the suppression assertion. Restore drain or rejection and prove fresh dispatch blocked after confirm. |
| G-M19-10 / G-M23-7 | Drop the confirmation inventory, truncate the tail and recompute its digest, bypass replay before opening, or drop a retired key when restoring an older generation. | Startup or retry assertions fail on early opening or re-execution. Restore closed startup until independent inventory, full tail, exact replay and key occupancy are proved. Exercise both retry entries and keep an unrelated authorized key usable. |
| G-M19-6 / G-M19-10 / G-M23-7 | Retain one in-scope fingerprint copy, omit the in-flight or recovery proof, or change approved units, window, status, `finished_at` or amount. | A premature second receipt or altered settlement fails the copy census, completion or reconciliation assertion. Restore the missing proof and verify exact per-row and aggregate reconciliation. |

### Implementation splits after approval

- **EVIDENCE_CLOSURE:** same-ID anchor and payload separation, shared-scope authorization, physical door and census.
  Preserve strict prefix and public guard proofs. Reference-blocked targets remain held until the G59-4 card qualifies them.
- **LR-1 → LR-2:** define the retry entries and metering contract first. Then implement both checks, the owner
  retirement door, and the PostgreSQL evidence for the two fingerprint completion blockers.
- **DR-01b:** connect the existing journal and watermark to verified swap, startup refusal, typed request replay and
  the restore-coverage proof for the final receipt. Prove issuance of the second receipt with all D-B proofs.
  Confirm with G-M19-10 / G-M23-7 on the authentic purge door.
- **G59-4:** design and prove a version gap for referenced targets, old rows and undo. Preserve the existing constraint
  until that amendment and its native tests pass. The existing real-PG assertion in
  `crates/adapters/tests/forget_confirm.rs:1058–1100` permits accepting a target added to the version chain after
  freeze, revoking it and clearing its outgoing `superseded_by`. Tighten that assertion at G59-4 rollout to require
  the confirm rejection and unchanged state above. No pointer rewrite or closure expansion serves as a fallback.

## Owner answers in force

- 2026-10-15: stopping payment → Free, data kept permanently; a too-large library is compressed automatically and the
  user is emailed **before** compressing; account deletion deletes live data at once, backups age out by rotation,
  disclosed. 2026-10-22: embed all content (M10-8 won't-do).
- Q1 `RETRIEVAL_QUERY_LOG` retention = 1 month.
- Q2 `MODEL_CALL_LEDGER` 13 months, `STAGE_RUNS` 3 months, `MAINTENANCE_RECEIPTS` 13 months, notifications 90 days.
- Q3 keep anonymous billing rows after account deletion (no name, no email).
- Q4 7-day notice period; compression may retire the vectors of superseded and archived memories, history staying
  exact/lexical-readable.

## Owner gates (not decided here)

Any deletion, purge or retention drop against production data, including the first production enable of `memory.forget`
and `account.delete`; `retention execute` on production; the first live send of a compression notice or an export-ready
email; live provider keys in tests.

- **Owner ruling (2026-10-24, AskUserQuestion; recorded in this PR's body):** account deletion covers the new system
  only. The 1,041 legacy originals in the old MinIO are deleted when the old system is retired as a whole, an owner step
  in the M25 retirement runbook; the new system never writes to or deletes from the old store. The deletion receipt
  discloses this, and the TENANT completion census excludes the old MinIO and carries the disclosure line instead
  (module_design_M17.md:192-198, C-M17-6: deleting there is owner-only).

## Open research

1. Alibaba Model Studio text-embedding-v4 (DashScope): are request inputs retained or logged, for how long, and is there
   a customer deletion procedure? (sets the disclosure-ledger state at step 6 of a deletion)
2. Resend: are sent message bodies stored, for how long, and can they be deleted by API? (notification copies of a
   deleted account)
3. With Creem as merchant of record, which payment records must we (not Creem) keep after an account is deleted, and for
   how long, in the owner's jurisdiction? (feeds Q3)

## UNKNOWNs and fallbacks

- Account-deletion live-data SLA → until X-M19-1, disclose "within 24 hours" and alert on
  `tombstoned_unpurged_over_sla`.
- Backup age-out window → D-C and D-G supersede the next-verified-export window for replay records, pruning those
  records on swap, and reopening after the drill. Keep replay records until every still-recoverable generation is proved covered
  at the verified handoff. Keep serving and background processing closed until D-C proves the confirmation
  inventory, real replay and census.
- External processors' deletion → `EXTERNAL_PENDING`, then `PARTIAL_CANNOT_ERASE` with the processor named (§37: never
  claim deletion on a 200).
- Compression trigger numbers → B23b start values as config, disabled until R11 and M04's storage-allowance numbers
  exist.
- Org tenants (several owners) → not built (no seats); §6.3's last-owner rule stays M02's.

## Rejected alternatives

Consolidated from the decisions above: one pipeline per scope; a closure from generic `evidence_edges`; `ON DELETE
CASCADE`; facade auto-confirm; a single-call delete of the author's own memory; a cooling-off period for accounts;
logical-only deletion; a table-wide DELETE grant to `role_maintenance`; per-tenant partitions; B20's sanitized
replacement of immutable Evidence; name matching for a person; relying on backup age-out without an erasure ledger;
per-tenant retention; synchronous MCP export, base64 in MCP, CSV; semantic summarisation that replaces sources;
compression without notice; deleting old memories.

## References

- Baseline §6.2.1, §6.3, §33.10 rule 9, §37, §37.1, §37.2, §41.2, §48.1, §78.6, §81.
- ADR-0018 (confirm token, two-step confirm), ADR-0062 (bounded owner purge doors, receipts), ADR-0063 (per-table
  retention and partition drops), ADR-0079 D-J (document deletion closure and commit-time overlay), ADR-0081
  (`ops.retrieval_query_log`).
- Module design note M19 §4 (D1–D11), §8 (gates), §10 (UNKNOWNs), §12 (owner questions and red lines); the M23 v2
  follow-up. Module design notes M17 (v2) and M23 (v2) as cited by their module names.

Amended (M19-6): memory.forget is Mcp; round 1 = freeze + preview + token bound to (request_id, confirmation_digest); round 2 = request_id + confirm_token → accept_in_txn; the legacy memory_delete maps to round 1 {memory_id} and is never auto-confirmed (M25-10b)
M19-6 red records (targeted.yml, each on a throwaway branch that was deleted afterwards):
- r1 run 40650932796 (round one calls accept): g_m19_2_wire_round_one_previews_and_forgets_nothing fails at bins/gateway/tests/mcp_forget.rs:369.
- r2 run 40651507469 (a door refusal is swallowed): g_m19_2_wire_foreign_token_is_conflict and g_m19_2_wire_closure_grew_is_conflict fail at :441 and :455.
- r3 run 40652443591 (accept is never called): g_m19_3_wire_accept_hides_memory_from_get_grep_enumerate fails at :557.
- r4 run 40652943409 (a second `control.deletion_request_accept(` call site): m19_accept_sole_call_real_repo fails at xtask/src/architecture_check.rs:17834.
- r5 run 40653456537 (MemoryForget back to McpPending): 7 mcp_tool_surface_truth_* tests fail at xtask/src/architecture_check.rs:13327–13644.
- r6 run 40651949788 (the mcp_application shape guard is skipped): g_m19_2_wire_round_two_without_token_is_invalid_input fails at mcp_forget.rs:449.
