# P2-TYPES historical CHECK audit (#370)

Baseline: `main` 90c17936e30f05e8b771155fff7ed5d1e5c7829d; §78.2 requires deployed DB closed sets and Rust enums to agree through a contract test. This is an audit of the **59** `EnumDdl::Review` findings from migrations 0345–0368 in the existing `p2_types_report`; it is not a waiver, a migration rewrite, or a `pass` verdict; #1, #8, #10–#11, #13–#15, #18, #25–#28, #32, #41, #44, #46, #55 and #56 now have live-catalog tests. The same report has **53 additional findings in 0369–0373**, outside this audit. The whole P2-TYPES report remains **not_applicable** pending classification and deployed-catalog evidence; no items below count as gate passes.

Each location is a line in `migrations/<number>_*.sql` at this baseline. `S` (41): the cited CHECK is a scalar, shape, temporal, boolean, or cross-row invariant, not itself a finite domain-value set. It is **safe to exclude from *enum-set comparison***, not automatically safe to ignore for DB correctness. `E` (18): the CHECK refers to a finite domain value or supplies a set/conditional subset, including JSON and array labels. It **needs follow-up**: identify the canonical Rust type/value mapping and compare the deployed `pg_catalog` predicate to it in a dedicated test. A conditional restriction is not the complete enum set; do not register its subset as the full set. All 18 E references now have targeted catalog fixtures, but that does not mechanically classify the 41 S findings or the 53 later findings, and does not certify production migration safety. The unmodified checker continues reporting both S and E rather than treating this manual inventory as machine-enforced coverage.

| # | Site (migration:line; table/constraint or column) | Evidence in CHECK | Class |
|---:|---|---|:---:|
| 1 | 0345:7 `private.subjects/document_subject_identity` | `kind <> 'DOCUMENT'` plus display/merge conditions; deployed catalog ↔ parent Rust closed set | E |
| 2 | 0345:16 `private.document_versions/version_id` | UUID version is 7 | S |
| 3 | 0345:37 `private.document_receipts/original_retained` | `NOT original_retained` | S |
| 4 | 0345:53 `private.document_extractions/config_sha256` | byte length = 32 | S |
| 5 | 0345:66 `private.document_nodes/ordinal` | nonnegative ordinal | S |
| 6 | 0345:67 `private.document_nodes/body` | byte length in 1..1500 | S |
| 7 | 0348:3 `private.subjects/merge_target_must_be_mergeable` | generated merge-target boolean | S |
| 8 | 0348:75 `private.document_receipts/document_receipts_original_verified_shape` | verified bytes imply payload kind `ORIGINAL_BYTES`; deployed catalog ↔ parent Rust closed set | E |
| 9 | 0348:83 `private.document_extractions/document_extractions_unit_outcomes_array` | JSON array shape | S |
| 10 | 0348:102 `private.document_nodes/document_nodes_cp_check` | null span requires derivation `LEGACY_UNVERIFIED`; deployed catalog ↔ parent Rust closed set | E |
| 11 | 0348:105 `private.document_nodes/document_nodes_anchor_check` | JSON `kind` in nine anchor labels; catalog ↔ `DocumentAnchorKind::ALL` fixture | E |
| 12 | 0348:128 `private.document_state/head_generation` | nonnegative generation | S |
| 13 | 0348:129 `private.document_state/head_erased` | erased implies authority state `UNKNOWN`; deployed catalog ↔ parent Rust closed set | E |
| 14 | 0348:131 `private.document_state/scope_project_id` | `GLOBAL` iff project id absent; deployed catalog ↔ parent Rust closed set | E |
| 15 | 0348:132 `private.document_state/head_version_id` | `RESOLVED` iff head id present; deployed catalog ↔ parent Rust closed set | E |
| 16 | 0348:153 `private.document_adoptions/decided_by` | rule/principal identifier regex | S |
| 17 | 0348:155 `private.document_adoptions/expected_generation` | nonnegative generation | S |
| 18 | 0348:159 `private.document_adoptions/scope_project_id` | `GLOBAL` iff project id absent; deployed catalog ↔ parent Rust closed set | E |
| 19 | 0348:178 `private.memory_source_spans/ordinal` | nonnegative ordinal | S |
| 20 | 0348:179 `private.memory_source_spans/start_cp` | nonnegative start | S |
| 21 | 0348:180 `private.memory_source_spans/end_cp` | end after start | S |
| 22 | 0348:181 `private.memory_source_spans/exact_sha256` | byte length = 32 | S |
| 23 | 0349:11 `private.upload_sessions/content_sha256` | byte length = 32 | S |
| 24 | 0349:21 `private.upload_sessions/upload_session_deadline` | finite bounded times; review window selects 72h/24h | S |
| 25 | 0349:26 `private.upload_sessions/upload_session_workspace_shape` | `WORKSPACE_SHARED` iff workspace id present; catalog ↔ upload visibility closed set | E |
| 26 | 0349:29 `private.upload_sessions/upload_session_classified` | unclassified media only in subset of session states; catalog ↔ upload session state closed set | E |
| 27 | 0349:32 `private.upload_sessions/upload_session_image_private` | `IMAGE` requires `USER_PRIVATE`; catalog ↔ upload media and visibility closed sets | E |
| 28 | 0349:33 `private.upload_sessions/upload_session_hash_nonce` | absent nonce requires state in terminal subset; catalog ↔ upload session state closed set | E |
| 29 | 0349:105 `private.artifact_poison/sha256` | byte length = 32 | S |
| 30 | 0349:106 `private.artifact_poison/parser_version` | nonempty trimmed string | S |
| 31 | 0349:107 `private.artifact_poison/limit_hit` | nonempty trimmed string | S |
| 32 | 0349:134 `control.user_reasoning_profiles/user_reasoning_profiles_capabilities_known` | capability array subset of nine labels; deployed catalog ↔ seven reasoning plus two upload input labels | E |
| 33 | 0349:165 `control.reasoning_capability_probes/profile_version` | positive version | S |
| 34 | 0349:166 `control.reasoning_capability_probes/adapter_version` | nonempty trimmed string | S |
| 35 | 0349:170 `control.reasoning_capability_probes/limits` | JSON object shape | S |
| 36 | 0349:203 `control.egress_policies/raw_egress_consent_receipt` | raw consent requires receipt metadata | S |
| 37 | 0349:213 `private.artifact_parts/artifact_parts_retired` | `false NOT VALID` disables new writes, not an enum | S |
| 38 | 0350:9 `control.quota_leases/fence_generation` | positive generation | S |
| 39 | 0350:10 `control.quota_leases/granted_slots` | positive count | S |
| 40 | 0350:14 `control.quota_leases/expires_at` | expiry after start | S |
| 41 | 0350:15 `control.quota_leases/settled_count` | `SETTLED` iff count present; catalog ↔ `QuotaLeaseState::ALL` fixture | E |
| 42 | 0350:16 `control.quota_leases/settled_count` | count bounded by grant | S |
| 43 | 0350:35 `ops.usage_journal/slot` | nonnegative slot | S |
| 44 | 0350:38 `ops.usage_journal/charge_class` | singleton label `ORDINARY`; deployed catalog ↔ `ChargeClass::ALL` fixture | E |
| 45 | 0350:40 `ops.usage_journal/authorization_epoch` | nonnegative epoch | S |
| 46 | 0351:4 `control.entitlement_grants/@CHECK` | plan version requires `source = 'PLAN'` and BMO feature key; catalog and rejection fixture ↔ Rust parent values | E |
| 47 | 0355:8 `control.operation_receipts/operation_receipt_charge_source` | one of reservation or journal coordinates | S |
| 48 | 0355:16 `ops.usage_journal/usage_journal_fingerprint_state` | fingerprint and retirement id mutually exclusive | S |
| 49 | 0355:24 `control.erasure_retirement_proofs/erasure_retirement_charge_source` | exactly one nonnull charge source | S |
| 50 | 0355:28 `control.recovered_usage_keys/recovered_usage_charge_source` | exactly one nonnull charge source | S |
| 51 | 0357:5 `control.memory_get_lease_slots/authorization_epoch` | nonnegative epoch | S |
| 52 | 0357:6 `control.memory_get_lease_slots/request_fingerprint` | 64-digit lowercase hex regex, not enumerated values | S |
| 53 | 0357:9 `control.memory_get_lease_slots/fence_generation` | positive generation | S |
| 54 | 0357:11 `control.memory_get_lease_slots/slot` | nonnegative slot | S |
| 55 | 0357:20 `control.memory_get_lease_slots/journal_event_id` | `CONSUMED` iff journal id present; catalog ↔ `MemoryGetLeaseState::ALL` fixture | E |
| 56 | 0357:21 `control.memory_get_lease_slots/terminal_audit_id` | non-`HELD` requires audit id; catalog ↔ `MemoryGetLeaseState::ALL` fixture | E |
| 57 | 0358:9 `control.bmo_forward_approvals/window_start` | finite, ordered window and consumption times | S |
| 58 | 0358:28 `control.entitlement_grants/@CHECK` | approval id absent or equal grant id | S |
| 59 | 0368:4 `coord.tasks/tasks_parent_not_self` | parent differs from task id | S |

Follow-up for E: #1, #8, #10–#11, #13–#15 and #18 have deployed-catalog fixtures in `document_storage.rs`; these bind each conditional label to the existing complete parent-set fixture for the same table. #25–#28 have deployed-catalog fixtures in `artifact_intake.rs`; they compare all four validated conditional CHECKs to the Rust upload state, media and visibility labels, while the existing parent-set fixture checks the complete three columns. #32, #41, #44, #55 and #56 have deployed-catalog fixtures in `operation_receipts.rs`; #32 compares the seven `ReasoningCapability` and two `UploadInputCapability` labels against the complete validated array CHECK, #41 binds the validated settlement condition to the full `QuotaLeaseState::ALL` parent set and its `Settled` label; #44 compares `ChargeClass::ALL` against the validated singleton CHECK. #55 and #56 bind the validated `state` CHECK and both terminal-column conditions to `MemoryGetLeaseState::ALL`, `Consumed`, and `Held`, including the parent three-label closed set. The `entitlement_projector.rs` fixture binds #46 to `GrantSource::Plan` (whose complete parent set is catalog-tested) and `EntitlementKey::PerPeriod` (a plan-template key, not a claim that all grant features form a closed set), and verifies both invalid alternatives against a constraint-preserving throwaway table. The checker still treats all 18 E findings as review, not pass. #11 compares the full validated nested-JSON predicate to `DocumentAnchorKind::ALL`, rather than relying on the checker's simple `IN`/`ANY` extractor. Do not pass any conditional subset as a complete enum. Where a deployed check actually differs from the canonical Rust type, propose a **new** forward-only migration with an explicit fixture and policy review. S rows can only be cleared from the *enum-set* queue after a separate, sound mechanical classifier exists; the present report remains not_applicable.
