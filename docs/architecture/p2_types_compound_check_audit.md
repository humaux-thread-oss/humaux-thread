# P2-TYPES historical CHECK audit (#370)

Baseline: `main` 90c17936e30f05e8b771155fff7ed5d1e5c7829d; §78.2 requires deployed DB closed sets and Rust enums to agree through a contract test. This is an audit of the **59** `EnumDdl::Review` findings from migrations 0345–0368 in the existing `p2_types_report`; it is not a waiver, a migration rewrite, or a `pass` verdict; #1, #8, #10–#11, #13–#15, #18, #25–#28, #32, #41, #44, #46, #55 and #56 now have live-catalog tests. The same report has **53 additional findings in 0369–0373**, inventoried separately below without deployed-catalog proof. The P2-TYPES report remains **not_applicable**: the stacked incremental classifier recognizes 14 of these 112 sites as shape-only, leaving 98 for review; no conditional subset counts as a full enum.

Each location is a line in `migrations/<number>_*.sql` at this baseline. `S` (41): the cited CHECK is a scalar, shape, temporal, boolean, or cross-row invariant, not itself a finite domain-value set. It is **safe to exclude from *enum-set comparison***, not automatically safe to ignore for DB correctness. `E` (18): the CHECK refers to a finite domain value or supplies a set/conditional subset, including JSON and array labels. It **needs follow-up**: identify the canonical Rust type/value mapping and compare the deployed `pg_catalog` predicate to it in a dedicated test. A conditional restriction is not the complete enum set; do not register its subset as the full set. All 18 E references now have targeted catalog fixtures, but that does not mechanically classify the 41 S findings or the 53 later findings, and does not certify production migration safety. The checker recognizes only the 14 narrowly parsed S sites described below and continues reporting all 25 E sites and 73 unrecognized S sites; this manual inventory does not count as machine-enforced coverage.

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


## Later migration inventory (0369–0373)

The same `p2_types_report` emits 53 additional `Review` findings: 46 shape/quantity/presence checks (S) and 7 conditional finite-label references (E). These are **manual classifications**, not exemptions or checker passes. The predicates below are the checker's truncated excerpts, not asserted full SQL definitions. The seven E references below have validated deployed-catalog predicate fixtures bound to canonical Rust parent sets in `subject_graph_ddl.rs`, `relation_bitemporal_ddl.rs`, and `graph_snapshot_ddl.rs`; no conditional subset is treated as a full set.

| # | Site | Extractor excerpt | Reason | Class |
|---:|---|---|---|:---:|
| 1 | 0369:31 `coord.handoffs/handoffs_fencing_token_positive` | `fencing_token > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 2 | 0369:32 `coord.handoffs/handoffs_idempotency_key_shape` | `idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 3 | 0369:34 `coord.handoffs/handoffs_intent_sha256_shape` | `intent_sha256 ~ '^[0-9a-f]{64}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 4 | 0369:35 `coord.handoffs/handoffs_task_project_version_nonnegative` | `task_project_version > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 5 | 0369:36 `coord.handoffs/handoffs_customer_binding_version_nonnegative` | `customer_binding_version > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 6 | 0369:37 `coord.handoffs/handoffs_authorization_epoch_nonnegative` | `authorization_epoch > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 7 | 0369:38 `coord.handoffs/handoffs_remaining_items_array` | `jsonb_typeof ( remaining_items ) = 'array'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 8 | 0369:39 `coord.handoffs/handoffs_original_receipts_array` | `jsonb_typeof ( original_receipts ) = 'array'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 9 | 0369:40 `coord.handoffs/handoffs_artifact_pointers_array` | `jsonb_typeof ( artifact_pointers ) = 'array'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 10 | 0369:41 `coord.handoffs/handoffs_summary_length` | `summary IS NULL OR char_length ( summary ) BETWEEN 1 AND 8192` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 11 | 0370:16 `coord.task_plan_revisions/task_plan_revisions_revision_positive` | `revision > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 12 | 0370:17 `coord.task_plan_revisions/task_plan_revisions_gate_policy_object` | `jsonb_typeof ( gate_policy ) = 'object'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 13 | 0370:34 `coord.candidates/candidates_head_shape` | `( head_sha IS NOT NULL AND manifest_digest IS NULL AND head_sha ~` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 14 | 0370:38 `coord.candidates/candidates_seal_shape` | `( sealed_at IS NULL AND members_digest IS NULL ) OR ( sealed_at` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 15 | 0370:69 `coord.candidate_members/candidate_members_lineage_digest_shape` | `lineage_digest IS NULL OR lineage_digest ~ '^[0-9a-f]{64}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 16 | 0370:85 `coord.outputs/outputs_head_sha_shape` | `head_sha ~ '^[0-9a-f]{40}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 17 | 0370:100 `coord.run_inputs/run_inputs_ref_present` | `char_length ( input_ref ) BETWEEN 1 AND 512` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 18 | 0370:140 `private.run_acceptances/run_acceptances_receipt_head_sha_shape` | `receipt_head_sha ~ '^[0-9a-f]{40}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 19 | 0370:141 `private.run_acceptances/run_acceptances_receipt_environment_present` | `char_length ( receipt_environment ) BETWEEN 1 AND 128` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 20 | 0370:143 `private.run_acceptances/run_acceptances_receipt_attempt_positive` | `receipt_attempt > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 21 | 0370:144 `private.run_acceptances/run_acceptances_criterion_present` | `char_length ( criterion_id ) BETWEEN 1 AND 256 AND char_length ( criterion_version` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 22 | 0370:148 `private.run_acceptances/run_acceptances_job_key_present` | `char_length ( job_idempotency_key ) BETWEEN 1 AND 256` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 23 | 0370:149 `private.run_acceptances/run_acceptances_revocation_shape` | `( revoked_at IS NULL AND revocation_provenance IS NULL ) OR ( revoked_at` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 24 | 0371:31 `private.subject_keys/subject_keys_normalized_check` | `key_value = private . normalize_subject_key ( key_kind , key_value ) AND char_length` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 25 | 0371:49 `private.subject_aliases/subject_aliases_alias_text_present` | `char_length ( btrim ( alias_text ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 26 | 0371:50 `private.subject_aliases/subject_aliases_normalized_alias_check` | `normalized_alias = lower ( btrim ( alias_text ) )` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 27 | 0371:52 `private.subject_aliases/subject_aliases_language_tag_present` | `char_length ( btrim ( language_tag ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 28 | 0371:53 `private.subject_aliases/subject_aliases_author_present` | `char_length ( btrim ( author_or_rule_version ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 29 | 0371:79 `private.subject_resolution_events/subject_resolution_events_idempotency_present` | `char_length ( btrim ( idempotency_key ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 30 | 0371:81 `private.subject_resolution_events/subject_resolution_events_manifest_sha256_len` | `octet_length ( manifest_sha256 ) = 32` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 31 | 0371:83 `private.subject_resolution_events/subject_resolution_events_merge_target` | `event_kind NOT IN ( 'MERGE' , 'UNMERGE' ) OR target_subject_id IS NOT` | MERGE/UNMERGE require target; subset of event-kind set | E |
| 32 | 0371:109 `private.evidence_mentions/evidence_mentions_payload_sha256_len` | `octet_length ( payload_sha256 ) = 32` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 33 | 0371:110 `private.evidence_mentions/evidence_mentions_byte_span` | `byte_start > = 0 AND byte_end > byte_start` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 34 | 0371:111 `private.evidence_mentions/evidence_mentions_surface_present` | `char_length ( btrim ( normalized_surface ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 35 | 0371:112 `private.evidence_mentions/evidence_mentions_rule_version_present` | `char_length ( btrim ( rule_version ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 36 | 0371:113 `private.evidence_mentions/evidence_mentions_resolved_subject` | `( resolution_status = 'RESOLVED' ) = ( subject_id IS NOT NULL )` | RESOLVED iff subject id present; status subset | E |
| 37 | 0372:14 `private.relation_predicates/relation_predicates_single_valued_temporal` | `NOT single_valued OR time_mode = 'TEMPORAL'` | single-valued implies TEMPORAL; time-mode subset | E |
| 38 | 0372:36 `private.assertion_contexts/assertion_contexts_scope_shape` | `( context_kind = 'TENANT_GLOBAL' ) = ( scope_id IS NULL )` | TENANT_GLOBAL iff scope id absent; context-kind subset | E |
| 39 | 0372:649 `private.assertion_conflict_events/assertion_conflict_events_revision_positive` | `revision > = 1` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 40 | 0372:654 `private.assertion_conflict_events/assertion_conflict_events_detail_present` | `char_length ( btrim ( detail_code ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 41 | 0373:29 `private.graph_snapshots/graph_snapshots_input_watermark_check` | `input_watermark > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 42 | 0373:30 `private.graph_snapshots/graph_snapshots_algorithm_present` | `char_length ( btrim ( algorithm ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 43 | 0373:32 `private.graph_snapshots/graph_snapshots_algorithm_version_present` | `char_length ( btrim ( algorithm_version ) ) > 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 44 | 0373:34 `private.graph_snapshots/graph_snapshots_node_count_check` | `node_count > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 45 | 0373:35 `private.graph_snapshots/graph_snapshots_edge_count_check` | `edge_count > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 46 | 0373:36 `private.graph_snapshots/graph_snapshots_community_count_check` | `community_count > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 47 | 0373:41 `private.graph_snapshots/graph_snapshots_manifest_sha256_check` | `manifest_sha256 ~ '^[0-9a-f]{64}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 48 | 0373:43 `private.graph_snapshots/graph_snapshots_invalidated_reason_shape` | `( state = 'STALE' AND invalidated_reason IS NOT NULL AND char_length (` | STALE requires reason; state subset | E |
| 49 | 0373:50 `private.graph_snapshots/graph_snapshots_ready_at_shape` | `( state = 'BUILDING' AND ready_at IS NULL ) OR ( state` | BUILDING/READY/STALE govern ready_at; state subset | E |
| 50 | 0373:56 `private.graph_snapshots/graph_snapshots_incomplete_never_ready` | `NOT ( state = 'READY' AND completeness = 'INCOMPLETE' )` | READY excludes INCOMPLETE; state and completeness subsets | E |
| 51 | 0373:72 `private.graph_communities/graph_communities_ordinal_check` | `community_ordinal > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 52 | 0373:73 `private.graph_communities/graph_communities_member_count_check` | `member_count > = 0` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |
| 53 | 0373:74 `private.graph_communities/graph_communities_summary_digest_check` | `summary_digest ~ '^[0-9a-f]{64}$'` | Scalar, string, JSON shape, temporal, or nullability invariant; no finite label predicate | S |

The seven E references are #31, #36–#38 and #48–#50. Keep `not_applicable` until a sound mechanical classifier covers all review sites; do not treat manual S classification or catalog fixtures alone as a gate pass.

## Incremental mechanical classification (stacked follow-up)

The report recognizes 14 of the 87 manual S classifications, and only a *whole* `CHECK` expression of `identifier > unsigned_integer`, `identifier >= unsigned_integer`, or `octet_length(identifier) = unsigned_integer` on a table with no registered or previously seen closed set, followed only by the end of the statement or a table-item delimiter. These predicates cannot enumerate text labels, so they are outside the §78.2 enum-set comparison; this is not a validation of their numeric or digest semantics. A table with a registered or previously seen closed set cannot use this exclusion: unnamed PostgreSQL constraint names need not match registry keys, so shape checks on that table remain for review, including possible replacements. Unknown syntax, conditional subsets, functions other than `octet_length`, and every unmatched CHECK stay `not_applicable`; the static registry still only checks that a named fixture exists, not that it executed against a deployed PostgreSQL database. The 25 E fixtures above are real PostgreSQL tests but are not converted into mechanical evidence by this change.
