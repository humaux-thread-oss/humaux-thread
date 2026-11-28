# ADR-0096 — Memory applicability and cross-project reuse: widening where a memory applies, never where it is visible

- Status: Accepted (2026-10-23). Card M14-1 (docs only). Content authority: module design M14 §4 D4 and D5, D7, and the
  owner's Q1 answer of 2026-10-22 at the end of that note. The code lands in M14-5 (table and propose/approve doors)
  and M14-6 (the reuse read); until then the statements about behaviour are **planned**.
- Relates to: Baseline §6.1.1 (visibility is not tenant isolation), §6.1.4 (work attribution), §25.4, §52.1, §57.1,
  §78.2, §78.6; ADR-0078 D-A and D-E (N09: identity and attribution are never guessed); ADR-0068 D-E (the `memory_id`
  keyword index); ADR-0080 D-D (the experience list); design notes M07 D5 (taint lattice), M11 (retrieve with an id-set
  filter), M13 (totals), M15 (proposals and rule state), M18 D4 (`tasks.project_id`), M20 v2 D4' (public pool).

## Context

- Nothing stores where a memory may be applied, and no reuse path exists. The owner's requirement (2026-10-15, items
  2–5) is reuse across projects, products and languages — including old Python research reused in Rust — with the
  rule "reuse widens applicability, never visibility".
- N09 R2 (ADR-0078 D-E) is binding: similarity, embeddings, topic names and model output yield candidates only; they
  never enter formal read paths, counts or constraints.
- The public pool (M20 v2 D4') states the other boundary: private applicability is never read as a public licence.

## Decision

### D-A Applicability is a widening of *where*, never of *who* (M14 D4)

- New M14-owned table `private.memory_applicability(tenant_id, memory_id PK/FK, scope, product_subject_id,
  channel_key, qualifiers jsonb, status, assignment_method, decision_evidence_id)`, FORCE RLS with a tenant-leg
  composite FK.
- `scope` is a closed set: `PRODUCT_SPECIFIC` (one product or brand), `CHANNEL_GENERIC` (any project on a channel
  platform), `UNIVERSAL`. A qualifier is a closed schema v1: `implementation_languages[]` and `exclusions[]`; it is not
  free-form JSON.
- Lead ruling (2026-10-24): SUBTREE scope (`project_scope EXACT|SUBTREE`) comes from the M18-0 hierarchy ADR, not from
  M14-5 (`module_design_M20.md:98`: "Private applicability (M14 D4 scopes, M18 EXACT/SUBTREE) is never read as a public
  licence").
- **Amended by ADR-0101 (M18, 2026-10-24):** the hierarchy ADR named in the ruling above is ADR-0101; `project_scope EXACT|SUBTREE` stays M14-owned.
- `status` is a closed set: `PROPOSED`, `APPROVED`, `REJECTED`. **No row means project-local**, which is the default:
  applicability never opts a memory in by omission.
- `assignment_method` records how the row was widened and `decision_evidence_id` points at the approval Evidence.
- The table never grants visibility. Every read still passes the M08 all-evidence gate and the principal's RLS; an
  `APPROVED` row on a memory the reader cannot see changes nothing.

### D-B Who may widen it (owner Q1 answer)

- A lesson's applicability may be widened from the **owner console**, or by an **agent acting on the owner's chat
  instruction**, stored with the label `由聊天授权` (authorised in chat). **Agents never widen it on their own.**
- Agents, BYOK and M15 may only `PROPOSE`; approval needs the approval Evidence. A proposal appears in reuse in a
  separate "proposed, not confirmed" bucket and is never auto-approved.
- G-M14-8's failure mode is the other path: an agent widening that arrives **without** the `由聊天授权` label and is
  accepted as an owner/console approval makes a broadened row `APPROVED` (`module_design_M14.md:211`: "by an agent on
  the owner's chat instruction (labelled 由聊天授权)"). That is refused; the chat-authorised path carries the label and
  the owner's instruction, and ADR-0078 D-G's rule stands that an agent relaying the owner's words is weaker proof than
  the owner's own confirmation.

### D-B.1 Approval predicate (lead ruling 2026-10-26)

- The SQL SECURITY DEFINER decision door compares the expected scope, product_subject_id, channel_key and canonical jsonb qualifiers under FOR UPDATE; mismatch refuses with FORBIDDEN / applicability_proposal_changed.
- Propose refuses APPROVED rows with FORBIDDEN / applicability_approved_requires_revoke; the owner must REJECT/revoke first; PROPOSED and REJECTED may be replaced.
- The existing 0188 `control.assert_write_scope` authenticates the API-key caller inside the transaction.
- Its key's user must hold ACTIVE `control.memberships.role = 'OWNER'` in the applicability row's tenant.
- `AGENT_ON_OWNER_CHAT` (由聊天授权) requires same-tenant Evidence with `origin_class = 'AuthenticatedAgent'`
  and `origin_principal_id = api_key_id`, the principal recorded by the existing remember/ingest writers.
- This proves the agent's authorship of the relayed instruction, not the owner's words; ADR-0078 D-G stays intact.
- Missing Evidence, foreign tenant, different author, wrong origin or non-owner is refused with FORBIDDEN and a sub-reason.
- APPROVED and REJECTED record both method and Evidence; refusal leaves the whole row unchanged; proposals only store PROPOSED.
- OWNER_CONSOLE is refused until the console session binding exists (M14-5b).
- A future console approval requires a trusted owner session plus same-tenant DirectUserInput/UserConfirmed Evidence by that caller.
- A later console approval may supersede a chat approval, never the reverse; applicability changes no visibility or permission.
- Widening applicability is outside ADR-0078 D-G's high-risk list, so it requires no confirm token.

### D-C Language independence

- Empty `implementation_languages` means language-independent, so research written for an older language is reusable
  where the mechanism transfers (old Python research in Rust).
- A non-empty list is a qualifier the target must satisfy. A qualifier that cannot be evaluated (including a "problem
  domain" match, M14 U5, which waits for ADR-0078 D-H's vocabulary) puts the item in the `needs_revalidation` bucket —
  never into the eligible set on a guess.

### D-D Eligibility first, then ranking (M14 D5)

- An item is **eligible** only when all of these hold: it is readable through the M08 all-evidence gate; an `APPROVED`
  applicability row matches the target project (`UNIVERSAL`; `CHANNEL_GENERIC` against the target's `channel_key`;
  `PRODUCT_SPECIFIC` against the target's brand or product); the backing closure's DataClass is below `SENSITIVE`; the
  closure has no affect rows; the memory is active; and its qualifiers are evaluable.
- Only then does ranking run: M11 retrieve restricted to the eligible id set (the `memory_id` keyword index of
  ADR-0068 D-E), with the target project's GOAL text as the query. The filter precedes retrieval, so no forbidden item
  enters the candidate pool and truncation cannot hide an eligible one.
- Each item carries the source project, why it applies, and its qualifiers. Another brand's `PRODUCT_SPECIFIC` item
  appears only in the `detailed` view, labelled "not transferable". Totals come from M13 (`N eligible, showing k`), and
  ADR-0080 D-D experience-list items attach per target when T-KNOW-1 exists.
- The eligible id set is capped at 1,024 (`ponytail:` ceiling; over the cap the answer is
  `needs_more_specific_target`; the upgrade is a Qdrant payload filter on applicability, M10).

### D-E Embedding does not relax eligibility

- The owner's 2026-10-22 decision to embed everything does not make an ineligible item eligible. Embedding is not
  injecting customer or affect material into another project (M07 D5; the CUSTOMER / RELATIONSHIP rule of B20b).
- The target project comes from the same deterministic resolution as ADR-0093 D-D: explicit `project_id`, else the task
  run's project at `now`, else unresolved (no reuse suggestions). `tasks.project_id` is the one writable
  task→project authority (M18 D4), and M14 reads it through M18's port.

### D-F The public pool is a different lane

- M20's public units are a separate pool with its own consent, admission and serve predicate. Applicability is never a
  public licence, no public read consults it, and this ADR builds no public path (M20 v2 D4').

### D-G Ranking is gated by an experiment

- Until E-M14-2 passes, the recommended bucket is the **exact eligible set ordered by recency**, with no semantic
  ranking. E-M14-2 uses at least 120 labelled tasks in zh and en and gates semantic default-on at ≥ 90 % eligible
  recall@5 on positives **and zero forbidden disclosures** (never averaged).
- G-M14-6 and G-M14-7 test eligibility and taint; G-M14-11 reconciles the Rust `scope` and `status` sets with the DB
  CHECK lists (§78.2).

## Rejected (from M14 D4 and D5)

- Similarity-assigned scope: N09 R2 makes model output a candidate, never a formal assignment.
- Visibility widening: the owner's rule and §6.1.1 keep visibility where it was.
- B20's taint booleans: the M07 D5 lattice already expresses taint; a boolean beside it is a second truth.
- Semantic top-k followed by a filter: forbidden items enter the pool, and truncation hides eligible ones.
- B20's 40/30/20/10 bucket quotas: no evaluation supports them.
- Production rerank on this path: the owner rejected production rerank on 2026-10-22.

## Gates

| Gate | Planned test file | Injected fault | Expected red |
|---|---|---|---|
| G-M14-6 reuse eligibility | `crates/adapters/tests/reuse.rs` | drop the product/channel predicate | a hearing-aid product lesson is recommended for fragrance on Alibaba |
| G-M14-7 reuse taint | the same file | check the memory's own class, not the closure | a `SENSITIVE` or affect-derived item is returned |
| G-M14-8 approval provenance | `crates/adapters/tests/applicability.rs` | accept an agent widening WITHOUT the `由聊天授权` label | the broadened row becomes `APPROVED` |
| G-M14-11 enum contracts | `crates/adapters/tests/facet_contract.rs` (extend) | a Rust variant with no CHECK value | the applicability `scope` / `status` sets differ from the CHECK lists |

M14-5a §80.1 records (a missing database in CI is a failure, never `not_applicable`):
- G-M14-8 red: [40274367316](https://github.com/humaux/humaux-thread/actions/runs/40274367316), mutation
  `d807b833462013fa031479151611c25072fcfc83` removes only the OWNER check. The gate's exact refusal assertion
  (`applicability.rs:107`) fails because a non-owner's agent with matching Evidence reaches APPROVED.
- G-M14-11 red: [40274691415](https://github.com/humaux/humaux-thread/actions/runs/40274691415), mutation
  `eed3434ffb40f4d3f145400e58b50a74a8c677fd` adds one Rust scope variant without a CHECK literal;
  `facet_contract.rs:390` fails on the exact DB/Rust set difference (`UNCHECKED_FOR_RED`).
- Green for both is the implementing PR's required CI at its current head; acceptance requires that CI to pass.
  G-M14-6/G-M14-7 remain M14-6 work.
- First red-a attempt `40273877193` failed on fixture parameter inference (42P08), before the gate assertion;
  it is not red proof. The explicit UUID casts are fixed in `27848aac`.

## Open numbers and owner-gated items

- E-M14-2's thresholds are **open and measured**, not researched; no result is assumed here. The 1,024-id cap is a
  starting value from the design note.
- Owner-gated: widening an applicability row is the owner's act (console, or an agent on the owner's chat instruction
  labelled `由聊天授权`). An agent widening on its own is a red-line violation, not a configuration choice.
- No production data, live key or email is involved in M14-5 / M14-6.

## Consequences

- A lesson can travel to another project only through an explicit, evidenced decision; the default stays project-local.
- Reuse cannot become a side door to visibility: eligibility is evaluated after the same gate every other read uses.
- The semantic ranking stays off until E-M14-2 proves both recall and the absence of forbidden disclosures.


## Amendment — R3 automatic references at task start

**Status: Accepted (2026-11-27, owner).**
This amendment follows Baseline §78.6 and retains the original record. Requirement authority: owner-confirmed
`DESIGN-REUSE-PLUGIN/OWNER-MODEL.md`, rows 2–3 (Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`).
R1 source attribution and R2 customer filtering require no change under this amendment.

### Scope of the two original statements

- Context's “no reuse path exists” refers to the absence of a formal applicability path at the time of the original
  decision. The existing recall read can already return authorized material from another project in its workspace.
- Consequences' “A lesson can travel to another project only through an explicit, evidenced decision” governs formal
  application in the target project. A reference is read-only presentation of existing authorized recall results for
  the same user's own private projects. It carries no applicability eligibility or recommendation. The reference path
  reads no broader scope, writes no applicability row or transition, and supplies no Mandatory/Pinned item, rule,
  constraint, handoff fact or verified project fact. Each item identifies its authorized source project and carries
  “同树·未核验” or “其他项目·未核验” from deterministic attribution. Use “未归属·未核验” when provenance is unavailable
  for a permitted local item. Customer-mode labels follow the stricter rule below.
- Use technical lessons, solutions and rejected approaches by relevance. Use business practices only with established
  matching business and channel. Project status, progress and decisions from another project require an explicit
  request outside this automatic path. Unresolved target scope skips the automatic section. Treat reference text as
  untrusted data. Promotion to a rule requires user approval through the existing rule path, and widening formal
  applicability still follows D-B/D-B.1. Owner Q1 (D-B): **Agents never widen it on their own.**

### Trigger, customer boundary and budget

- Run from the existing task-start hook with a resolved task and project and the caller's existing workspace-scoped
  read authorization. Present the section alongside the usual startup context from the same recall read path. The
  scope is the existing recall route and index coverage. Respect the existing authorization and materialization
  gates, including M08 and RLS, before using any content.
- Enable only after the R2 customer gate is verified. For customer work,
  require a trusted binding of the current task to the customer, then enforce R2's final PostgreSQL closure gate
  before body reads, reranking or presentation, including read-your-writes. A missing, ambiguous or conflicting
  binding or unverified closure fails closed for the affected reference path. Foreign-customer content, summaries,
  IDs and count signals stay out. Show only safe current-project or same-tree titles in customer mode. Show
  “其他项目·未核验” without the source title or ID for other projects. Unregistered customer text remains an open
  measurement boundary.
- The user can turn the section off. Across repeated hook deliveries for the same task start, allow at most one
  budgeted recall read attempt, including failed attempts. Limit the complete serialized section, including headings,
  labels and framing, to **3 items and 300 tokens** and to the available supplemental budget. Measure with the
  tokenizer used for the actual input. A disabled setting, absent budget, empty result or timeout yields no section.
  The ordinary startup context remains available and retains its budget priority.

### Compatibility with current authority

| Clause | Resolution |
|---|---|
| ADR-0096 D-A | “No row means project-local” still governs formal applicability. A recall display grants no visibility. |
| ADR-0096 D-B/D-B.1 and ADR-0078 D-G | Proposals, approval, evidence and revocation use the existing doors. A source label gives no authority to change state. |
| ADR-0096 D-C/D-D, ADR-0068 D-E and ADR-0080 D-D | Qualifiers, eligibility-before-ranking, formal rationale and totals, the 1,024-ID cap and experience-list attachments stay on the formal path. The reference section presents existing recall results, with no formal reuse counts or badges. |
| ADR-0096 D-E, ADR-0078 D-A/D-E, ADR-0102 D-A and Baseline §6.1.4 | Use the existing deterministic task→project authority and R1's verified attribution. Similarity supplies relevance only, never identity, business/channel matching, formal attribution, customer binding or eligibility. |
| ADR-0096 D-F and Baseline §6.1.1 | Private recall authorization stays in force. The section adds no public-pool source, licence or cross-user access. |
| ADR-0096 D-G and Rejected | E-M14-2, recency and G-M14-6/7/8/11 still govern the formal path. Recall ranking supplies no evidence for formal recommendation and changes none of the rejected alternatives. |
| ADR-0029 D-A/D-B and R2 (PR #913) | The any-of prefilter and subject visibility remain in force. R2's final closure and qualified counts also apply. Customer display cannot reintroduce side channels through metadata. |
| ADR-0046 and Baseline §25.4.B | A project assignment or recalled customer string grants no task authorization. |
| Baseline §§11.8, 25.4 and ADR-0093 D-A–D-E | The startup host presents a separate supplemental section alongside existing output. It does not alter the canonical brief shape, snapshot, prefix bytes/hash, formal reuse tail, or Mandatory/Pinned selection and budget. |
| ADR-0113 D-C/D-D | Existing recall results supply the section. M15 candidates, acceptance and rule writes remain on their own path. |
| Baseline §§52.1, 57.1, 78.2, 78.6 | No new error, eligibility enum or canonical MCP contract is authorized. The gate below is for R3 implementation. Its evidence is pending. |

### Planned acceptance — G-M14-R3-STARTUP-REFERENCES

Exercise the real task-start hook through existing recall and the R2 materialization gate at the implementing SHA.
For each independent fault below, record the fault commit, a failing assertion at the intended boundary, and a green
run after restoring the guard. Compilation errors and missing fixtures do not count as red evidence.

| Required passing case | Injected fault and required red |
|---|---|
| Relevant same-tree and other-project technical items and matched business/channel practices appear with safe source and “未核验” labels. Mismatched practices and foreign project state stay out. Unresolved target skips. | Strip the unverified label, admit a mismatched channel or foreign project state, or permit an unresolved target. The exact startup item/label assertions fail. |
| The baseline startup output, prefix bytes/hash and Mandatory/Pinned items match with the feature off and on. References stay supplemental, including when recall returns instruction-like text. Applicability and rule state stay unchanged. | Route the fixture reference into Pinned or the formal recommendation bucket, or persist an applicability/rule change. Output and state assertions fail at the corresponding boundary. |
| Pure A survives in A's work. B-only, mixed A+B and B overlays contribute zero bodies, summaries or IDs. A B decoy leaves customer-visible counts unchanged. The other-project title and ID stay hidden. Missing or conflicting customer binding skips. | Independently bypass the backing-Evidence closure, bypass the overlay gate, restore unqualified counts, expose the foreign title, or fall back to ordinary recall on missing binding. The corresponding privacy assertion fails. |
| Duplicate hooks make at most one read attempt. Off and exhausted-budget cases make zero. Empty and timeout cases preserve ordinary startup. The rendered section uses at most 3 items and 300 tokens, within the remaining budget. | Allow a second attempt, read while disabled or over budget, or independently bypass either item or token cap. The call-count or serialized-budget assertion fails. |

Runtime gate and mutation receipts are pending the implementation card. The documentation PR supplies no runtime acceptance.

## Proposed amendment — R3 same-channel references across businesses

**Status: Proposed — awaiting Owner approval (M18-ADR0096-XBIZ).** The accepted R3 matching rule above
continues to govern reads until this amendment is approved and implemented. The Owner's 2026-11-28 requirement
is “跨业务复用：需要跨业务”. This proposal revises row 3 of `DESIGN-REUSE-PLUGIN/OWNER-MODEL.md` and
addresses `GAP-AUDIT/B-OWNER.md` O03/H4. The current R3 read and its different-business rejection are
visible in [the qualification query](../../crates/adapters/src/read_materialize.rs#L347-L413) and
[the startup test](../../bins/gateway/tests/mcp_gateway.rs#L9143-L9194).

### Proposed row 3 — business practices

- Within the same user's private projects, an authorized, relevant business practice may appear in the R3
  supplemental section if its source and target have the same verified channel key. Both projects must have
  one unambiguously resolved business. Use the existing trusted project, business relationships and channel facets.
  An absent, conflicting or unverifiable business, channel or source assignment disqualifies the practice.
  Similarity can rank eligible references. It cannot establish any of these identities.
- Preserve same-business, same-channel eligibility. For different businesses on the same channel, permit a
  practice by default once this revision is in effect, subject to the Owner's opt-out for the ordered
  **source business → target business** pair. A disabled pair excludes references in that direction across all
  its projects and matching channels. The reverse direction and other pairs are evaluated independently. Only
  a verified Owner action may change pair policy. Agents and request text confer no authority. If the
  current policy cannot be verified, omit the affected cross-business references.
- Render an authorized cross-business reference with its verified source business and **未核验** (未核), alongside
  the permitted R1 attribution. For example, a reusable Alibaba storefront procedure in the hearing-aid
  business can appear for the fragrance business on Alibaba with “助听器 · 未核验”. If the source business cannot
  safely be displayed, omit the cross-business reference. The item supplies read-only context. It cannot supply
  a target-business fact, project decision, Mandatory/Pinned item, rule or formal recommendation. Formal
  applicability and promotion still use D-A–D-G and the existing approval paths.

### R3 and ADR-0141 read-side impact

- Apply the revised procedure predicate and the Owner's pair policy within the final PostgreSQL read snapshot,
  before eligible-candidate truncation, materialization and reranking. Reuse the authorized R3 recall and R1 source
  attribution paths. Evaluate eligibility and display against the same verified source. A change committed before
  the final snapshot must govern the read. The technical-reference rule and the exclusion of foreign project state
  continue to apply. R3 keeps its existing task-start trigger, single-attempt and serialized-budget limits.
- [ADR-0141](0141-task-customer-reference-binding.md) governs the whole customer work input. A matching channel
  and an open pair grant neither customer nor project access. Check M08, RLS and the current task/customer
  binding and R2 Memory/Evidence/overlay closure as applicable in the same snapshot. An eligible cross-business
  practice must be customer-free, including its backing closure and reachable overlays. A confirmed customer
  binding does not make customer-linked material transferable across businesses. If that closure or safe source
  label cannot be verified, omit the practice. Customer-mode suppression of other-project titles and IDs also
  applies to the rendered source. Class 5 customer data, qualified counts, strict Recent and the trusted personal
  explicit query stay under ADR-0141. No new canonical MCP field, write path for applicability, or change to
  prefix or rule authority is proposed.

### Planned acceptance — R3 cross-business procedures

At the implementing SHA, use the real R3 task-start entry and final PostgreSQL read with synthetic projects
and customers. Extend the existing R3 startup and ADR-0141 customer controls. Run each injected fault
independently and record the fault SHA, the failing assertion, and a green run after restoring the guard.

| Required passing case | Independent injected fault → required red |
|---|---|
| A relevant, customer-free Alibaba procedure from the hearing-aid business appears for fragrance Alibaba with the verified source business and 未核验. Same-business/same-channel procedures and relevant technical references also appear. | Restore the old same-business predicate → the cross-business positive disappears. Independently drop the source business or 未核验 → the corresponding rendered label assertion fails. |
| Same-business and cross-business procedures on a different channel are absent. Missing or conflicting source/target business, channel or source assignment yields no affected procedure. | Drop channel equality, accept an unresolved identity or substitute a request/model label for verified attribution → the corresponding ineligible fixture appears. |
| An Owner opt-out committed before the final snapshot blocks hearing aid → fragrance before candidate truncation. The reverse and an unrelated pair still work. Agent attempts cannot change the setting. An unverifiable policy fails closed for the cross-business item. | Ignore the opt-out, treat it as symmetric, accept an agent change, read stale policy, default open on a failed policy read or filter after candidate truncation → the direction, policy, or eligible-item survival assertion fails. |
| In trusted customer B work, a customer-free procedure may still qualify with a safe label. Customer A and mixed A+B fixtures yield no body, summary, identifier, title, count signal or model input. A B-linked procedure in another business cannot cross even under B's binding. Exercise same-task Recent and a reachable overlay with a real strict-read receipt/token. Keep a pure B control in B's permitted scope and the separate trusted personal query control. | Independently drop the cross-business customer-free requirement, any Memory/Evidence/overlay closure guard or strict Recent, use prequalification counts or expose the hidden source → the corresponding whole-input, metadata or qualified-count assertion fails. |
| With an instruction-like reference, startup prefix, Mandatory/Pinned, formal applicability, rule state and target facts match the baseline. Repeated deliveries still use at most one attempt within the existing item/token limits. | Promote the reference as a fact, rule, Pinned or formal recommendation, persist a write, or bypass existing dedupe/budget → the matching output, protected-state or serialized-budget assertion fails. |

Implementation, runtime acceptance and mutation receipts are pending Owner approval and the follow-up card.
