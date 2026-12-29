# ADR-0145 — Graph identity and temporal relations

- Status: Accepted (2026-12-29, Owner decision Humaux 7a27fb1c-6b5b-421e-8bf1-3be081a4878a; originally proposed 2026-12-11 in M28-1).
- Authority: `module_design_M28.md` D2–D7 and C-M28-4/5, SHA-256
  `81873a3b98c0dd6f8ab045026aed794cf16f7bce6c0dad9e4d5ce28a03de901f`.
- Amends on acceptance: [ADR-0078](0078-work-attribution-axis.md) D-B/D-C for the later graph slice.
  D-E (N09), D-F's write-time caveat and D-G remain binding.

## Context

At `14ca8e9953f1588a3b2bda32bbcb4ee5c5fcbc70`, [Subject keys](../../crates/domain/src/subject.rs)
use the CRM namespace and the existing tenant-scoped unique key. The current
[Subject kind declaration](../../crates/domain/src/lifecycle_types.rs) includes DOCUMENT in addition to the
original six kinds in the M28 snapshot. [Document storage](../../migrations/0348_document_storage.sql)
also excludes DOCUMENT as a merge target, and the
[document version migration](../../migrations/0345_document_version_read.sql) disallows merging a DOCUMENT source.
The three [relation pairs](../../migrations/0249_relation_kernel.sql)
have valid time, recorded time, revision CAS, immutable endpoints and factual evidence IDs checked at write time.
The proposals below add known-time exclusion and read-time dependency checks to that kernel. The accepted first
slice remains the current contract.

## Identity and mentions (D2–D4)

- **M07 / `knowledge_lifecycle`, C-M28-4.** Reuse `subject_keys` with
  `UNIQUE(tenant_id, key_kind, key_value)`. Add immutable `normalize_subject_key(kind, value)` with an equality
  CHECK using NOT VALID → VALIDATE. `ensure_subject_by_key_in_txn` creates the subject and tries to claim the
  normalized key in a savepoint with `ON CONFLICT DO NOTHING RETURNING`. If a competing writer wins, roll back
  the speculative subject and return the authorized winner. Keep ordinary registration semantics. SOFTWARE,
  ERROR_CLASS and PURL/SQLSTATE/RUSTC are proposed candidates for X-M28-1 under the D-B E-C admission shape.
  Shared locators never become exclusive keys. Package URL normalization remains open pending the implementation card.
- **M07 / `knowledge_lifecycle`.** Proposed `subject_aliases` allow the same normalized label on multiple
  subjects and preserve language, author/rule version and evidence. `pg_trgm` blocking returns at most 20
  candidates and can propose `IDENTITY_MERGE` through M15's candidate contract. Candidate-kind admission
  belongs to M15. An alias match grants no identity, merge or relation write. Merge/unmerge needs D-G's manifest,
  trusted user entry and confirmation token. Append `subject_resolution_events` (MERGE, UNMERGE, KEY_LINK,
  ALIAS_ADD) with provenance and replay protection. Only the authorized merge/unmerge door changes `merged_into`,
  preserving the existing DOCUMENT exclusions. M29 retains vocabulary labels under D-H.
- **M28 / `knowledge_association`.** Proposed `evidence_mentions` bind tenant and Evidence by composite FK,
  validate `payload_sha256` against the immutable payload and store half-open byte spans, normalized surface,
  optional Subject ID, rule version and RESOLVED/UNRESOLVED/NO_ENTITY/FAILED. The first extractor is deterministic.
  An exact key hit can become a durable link only through M07's EXTERNAL_KEY resolver. Mentions and co-occurrence
  supply no fact edge. The existing [memory mention locator](../../migrations/0154_memory_subjects.sql) stays under
  M07 with M19 erasure obligations. Its post-M07-3 source binding is a separate M07 decision.

## Relation protocol (D5–D7, C-M28-5)

- **Versions and context.** M29 / `work_attribution` keeps the same three relation pairs and stable
  `relation_id`. Expose `recorded_at` as `known_from`, add close-once nullable `known_to`, and generate stored
  `known_during` as `tstzrange(recorded_at, known_to, '[)')`. The `valid` multirange is `valid_periods`.
  Empty means a retraction. NULL means unknown and is allowed only by the predicate dictionary. It never
  means all time. The proposed `relation_versions_v` exposes both axes. D-F's clock measures write time,
  with the existing distinction from commit order.
- **Declarative constraints.** Backfill a TENANT_GLOBAL `assertion_contexts` row per tenant, require a non-null
  tenant-qualified context per version, and bind `single_valued` and `time_mode` by composite FK to the
  shared `relation_predicates` dictionary with a Rust mirror (§78.2). Time modes are TEMPORAL,
  UNKNOWN_ALLOWED and ATEMPORAL. Single-valued predicates must be TEMPORAL. With `btree_gist`, exclude
  overlaps of `known_during` per tenant/relation, and, for single-valued predicates, overlaps on both
  `valid` and `known_during` per tenant/source/predicate/context. Start with OWNED_BY as specified in D5.
  Precheck existing conflicts and record them for disposition before imposing the constraint. Conformance
  on the target PostgreSQL image and ARM64 remains an implementation gate.
- **Writer.** Take ordered locks, sample `clock_timestamp()` after locking, close the predecessor and insert
  its successor at the same cut point. Preserve CAS and immutable endpoints. Allow only one NULL-to-closed
  `known_to` update at or after `recorded_at`, with a narrow column grant. Write dependencies and any
  successful transaction's event and ticket atomically. Core authority stays in the relation adapter.
- **Evidence.** Each proposed `<pair>_evidence` child has tenant-qualified composite FKs to the version and
  Evidence. A deferred owner-rights constraint trigger verifies the declared `dependency_count` at COMMIT.
  A reader admits the version only if the caller-visible child count matches the declared count. This is
  all-required visibility within the initial proof group. The write authorization evidence has its own role.
  Backfill the factual evidence array and keep the child and array equal until M29's later contract step.
- **Conflicts.** Append `assertion_conflict_events`. Record STRUCTURAL_BLOCKED for a caught exclusion
  violation (23P01) in a fresh transaction after rollback. SEMANTIC_OPEN may lead to RESOLVED_BY_RULE,
  RESOLVED_BY_USER or DISMISSED. Replay is idempotent by pair, relation, revision and kind. M15 owns
  CONTRADICTION candidates. Conflict and staleness notification use existing M09 tickets / job contracts.
  Arrival order confers no authority to overwrite a fact.

## Gates and enablement

M28-3/4 retain G-M28-5 (80 concurrent writers converge under normalization) and X-M28-1 / §78.2 for new
namespaces. M28-5 retains G-M28-1 and G-M28-19 for Evidence mention visibility and bridge quality. M28-6a
keeps the homonym negative and G-N09-2. M28-6b and M28-11 retain G-M28-13 for order and replay.
M28-8/9 retain G-M28-9/10/11 and §78.2 where assigned: as-of reads and retraction/unknown cases, competing
OWNED_BY writes, dictionary forgery, immutable endpoints and reopening a closed revision. M28-10 retains
G-M28-12: a hidden or missing dependency closes the read, and count tampering fails at COMMIT. The original
fixtures and injections are in M28 §9. No schema, enum, extension, capability or writer is enabled here.
