# ADR-0149 — Creating and revising notes with supporting evidence

- Status: Proposed (2026-12-13 UTC, M06-4, documentation only).
- Authority: [Baseline 2.9](../architecture/Baseline_2.9.md) §§7.5.1, 8.6, 10.1, 33.1, 34.0.1 and 78.6.
  `module_design_M06.md` D3–D4, G-M06-5/6 and M06-4, SHA-256
  `c2b99e9215bf5b6dcdb5c6bd6075cd2c79780bdbae0eed04486d620a6fea5be8`.

## Context

One user receives the same promise by email and in a chat. The messages retain their
[separate event identities](0098-ingest-source-identity-and-classification.md). Two agents
acting for that user may write the same verbatim note. Returning the first note as a success
for the second source would imply that both messages were saved as evidence. Appending the
chat silently would let its withdrawal hide a note that previously depended only on the email.

At `9ac5301f03b5460626b0c1e54aa58203b1f8e168`, the [schema](../../contracts/mcp/memory.schema.json)
allows up to 16 distinct Evidence UUIDs. The [gateway](../../bins/gateway/src/mcp_application.rs)
rejects every nonempty `evidence_refs` list before admission. [NoteIntake](../../crates/application/src/remember.rs)
carries no references. [Receipt replay](../../crates/adapters/src/operation_receipt.rs)
checks the primary Evidence. The [v1 replacement digest](0067-verbatim-note-lane.md) binds
the edit and its target but omits sources.

## Proposed decision

**Keep creation disabled for nonempty references until the user can also revise those notes.**
This proposal adds no client parameter, grant or active behavior.

### Creation and retries

1. Keep admission, scope narrowing, input bounds and exact authority checks. An omitted or
   empty list requests an ordinary note. Reject malformed, duplicate or excess references
   without truncation. Initially accept only direct original Evidence with a verifiable version
   and a visibility scope that covers the note's audience. Exclude nested evidence-backed notes,
   unresolved versions, unproven scope and public knowledge revision IDs. This deliberately
   limits coverage. Do not widen access or reveal which source failed.
2. Keep the original receipt lock and raw request byte fingerprint for creation. Check an
   existing key first. Changed bytes, including reordered references, still conflict. Preserve
   expiry and retired-key rules. For a matching live receipt, recheck the original version and
   all its sources under current access before returning the original IDs or issuing a token.
   Never substitute the latest head, repeat the write or charge again. Resolve an unknown
   commit with the same key and bytes.
3. For a fresh key keep the [D3 lock and unique key](../../migrations/0269_identity_note_exact_dedupe.sql)
   over tenant, owner and visibility scope, kind and exact body digest. Only an active,
   unarchived first version qualifies. Adding references to the key would duplicate the note.
   In the same transaction check every requested and stored source before comparing complete
   `SUPPORTING` ID sets, excluding `PRIMARY`. Missing, hidden or withdrawn evidence gives the
   same `NOT_FOUND` with no IDs, counts or differences. Never compare filtered subsets.
4. Equal sets in any order reuse the original version and ticket coordinates with a fresh
   receipt and the existing per-operation charge. Different sets, including empty versus
   nonempty, give `CONFLICT`. Leave the note and both sources intact. Save no new links,
   success receipt or charge. Never report the new references as saved or infer a specific
   cause from a generic conflict.
5. On a miss preserve the [single transaction](../../crates/adapters/src/note_repo.rs)
   for Evidence, one Memory, identity contract, head, stream ticket, outbox, quota settlement,
   audit and receipt. Keep one `PRIMARY` at ordinal zero. Add exactly one version-bound
   `SUPPORTING` link per validated reference. Any failure before commit rolls back the whole write.

### Authority, classification and reads

Give a creation with references its own producer in the [M07 mapping](../../crates/adapters/src/memory_repo.rs)
to `INTERPRETATION`. Keep [ADR-0124](0124-note-kinds-and-epistemic-status.md) intact for
ordinary `NotePut` and `Correction` (`SOURCE_REPORTED`), `Distill` and `Confirm` (`INTERPRETATION`).
For this producer take the minimum of the [domain ceilings](../../crates/domain/src/policy.rs)
for the primary and every supporting origin at the note's Memory type. The general multi-origin
policy takes a maximum. Retain exact grant or refusal, with no clamping or global policy change.

Apply [the strictest data class](../../crates/domain/src/dataclass.rs) across all bound
Evidence to the note, its raw text and every [projection](../../crates/adapters/src/projection_worker.rs),
whichever ticket triggered it. Keep secret material excluded. Use the [M08 gate](../../crates/adapters/src/read_gate.rs)
for visibility in the caller's tenant and transaction. Check Evidence IDs as Evidence,
preserve hidden links and apply [source lineage checks](../../crates/adapters/src/retrieve.rs).

After withdrawal, every new read must suppress the note, including history, search, context,
continuity, [exact counts](../../crates/adapters/src/exact_census.rs) across streams and replay.
An old consistency token must not return the raw note event through the
[read-your-writes overlay](../../crates/adapters/src/read_materialize.rs). Removing only its
linked IDs still leaves the payload. Strict ordering of a concurrent withdrawal between the
last check and commit remains unproven.

### Revision before release

Preserve ordinary v1 edits. Refuse nonempty references on v1 replacement. Refuse a v1 edit
of an evidence-backed head even when references are omitted or empty. Check both challenge
and commit before minting or spending a token.

Require a separately versioned confirmation that binds the original edit fields, expected
head and complete final source set with exact versions. Show the user the proposed text,
final sources and withdrawal consequences. Require the same user's explicit confirmation.
Under the head lock recheck the version, intent, access, source versions, visibility and
authority before consuming confirmation and writing a new version. Reject stale heads with
`STALE_NOTE_VERSION`. Changed sources invalidate confirmation. A v1 token cannot authorize
this edit. The revision protocol remains to be designed.

## Required evidence before activation

Use real PostgreSQL with synthetic data. Preserve existing assertions and require each fault
to fail its intended assertion, then pass after restoration.

- **G-M06-5 and G22.** Keep [the note tests](../../crates/adapters/tests/note_put.rs),
  including `identical_note_two_agents` and `note_put_waits_on_exact_dedupe_lock`. Removing
  the lock must break the wait check. Two concurrent same-set creates yield one Memory and
  two receipts. Different sets in either order yield one winner and one conflict. An ordinary
  three-statement note stays verbatim, one Memory, no candidates or derivation jobs.
- **G-M06-6.** Add the specified `crates/adapters/tests/note_put.rs::evidence_refs_*` cases
  alongside the existing tests. Verify exact links and status. Foreign and unreadable sources
  must yield `NOT_FOUND` and zero writes on both a miss and a hit. Skip the source check
  and require failure at that assertion, not an unrelated foreign key error. A readable `ExternalContent` email plus
  `UserPreference` must yield adapter `FORBIDDEN`. Preserve the gateway's existing
  `AUTHORITY_CEILING_EXCEEDED` business refusal for exceeding the fixed primary ceiling.
- **Independent ceiling fault.** The real `AuthenticatedAgent` primary and `ExternalContent`
  both cap at `PrivateKnowledge`. The preceding refusal cannot distinguish a primary-only
  implementation. Test the private production calculation in `note_repo.rs` itself.
  Use a synthetic `DirectUserInput` primary and `UserConfirmed` support for `MemoryType::Note`.
  Adding `ExternalContent` first or last must lower the ceiling from `UserCorrection`
  to `PrivateKnowledge`. Returning only the
  primary ceiling must fail this test. Keep the fixed production origin and public API unchanged.
- **M08.** Prove visibility first, then tombstone the email and repeat the
  [read checks](../../crates/adapters/tests/read_gate_closure.rs), old-token reads and both
  creation and reuse receipt replays. Require no body, digest, snippet, count or token leak.
  Preserve G-M08-1 and the G-M08-2 visibility call-site checks.

Activation also requires successful revision, stale and altered confirmation refusals,
legacy compatibility, rollback and replay accounting. Separate approved work must cover
the M26 contract lock, Baseline update, implementation, CI and independent review.
None of these acceptance results follows from this proposal.
