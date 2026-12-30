//! `testkit::dod` — DoD verifier registry (G80-33, §69 DoD Verifier Contract).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: []
//! Invariants: []
//! Spec: Baseline §69
//!
//! Keep one registry field per line because G80-33 parses these literals from source text (§69).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DodVerifier {
    /// Canonical `DOD-xxx` identifier from §69 (G80-33 rule 2).
    pub id: &'static str,
    /// Owner phase from the canonical `[phase=N]` tag (§69).
    pub phase: u32,
    /// Existing fault-injection test proving red-to-green for this verifier (G80-33 rule 6, §69).
    pub fault: &'static str,
    pub kind: &'static str,
    /// Registry key resolved by `xtask dod-check` to an executable verifier (§69, G80-33 rule 5).
    pub verifier_ref: &'static str,
}

pub const PHASE_0: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-001",
        phase: 0,
        fault: "g52_1_fails_on_second_enum_found_in_bins_dir",
        kind: "gate",
        verifier_ref: "architecture-check::§52.4 G52-1 (ErrorCode sole at error_code position)",
    },
    DodVerifier {
        id: "DOD-002",
        phase: 0,
        // Exercise the ID constructors directly to verify the typed-ID contract (§69) and UUIDv7 strategy (§49).
        fault: "parse_rejects_garbage",
        kind: "test",
        verifier_ref: "test-lib::humaux-domain::ids",
    },
    DodVerifier {
        id: "DOD-003",
        phase: 0,
        fault: "g59_3_fails_on_second_hit_in_real_evals_dir",
        kind: "gate",
        verifier_ref: "architecture-check::§59.1 G59-3 (Authority::new sole construction point)",
    },
    DodVerifier {
        id: "DOD-004",
        phase: 0,
        fault: "dependency_rule_fails_when_domain_depends_on_sqlx",
        kind: "gate",
        verifier_ref: "architecture-check::§78.3 Workspace Dependency Rule",
    },
    DodVerifier {
        id: "DOD-005",
        phase: 0,
        fault: "rule3_fault_renamed_sentinels_dir_is_red",
        kind: "gate",
        verifier_ref: "architecture-check::§53.3 规则3 (sentinels positive control)",
    },
];

pub const PHASE_3: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-037",
        phase: 3,
        fault: "g_m02_3_consumed_code_fails_on_the_second_verify",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::login_challenge::g_m02_3_",
    },
    DodVerifier {
        id: "DOD-039",
        phase: 3,
        fault: "g_m02_3_existing_cooling_down_and_unknown_mailbox_answer_identically",
        kind: "test",
        verifier_ref: "test-bin::humaux-gateway::auth_pages::g_m02_3_",
    },
    DodVerifier {
        id: "DOD-040",
        phase: 3,
        fault: "g_m02_4_revoked_expired_and_idle_sessions_are_refused",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::console_session::g_m02_4_",
    },
    DodVerifier {
        id: "DOD-041",
        phase: 3,
        fault: "dod_041_fault_epoch_bump_failure_rolls_back_membership_state",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::membership_lifecycle::dod_041_",
    },
    DodVerifier {
        id: "DOD-043",
        phase: 3,
        fault: "g_m02_7_wrong_verifier_spends_the_code",
        kind: "test",
        verifier_ref: "test-bin::humaux-gateway::oauth_flow::m02_11_cimd_resolves_and_commits_with_consent",
    },
    DodVerifier {
        id: "DOD-044",
        phase: 3,
        fault: "missing_unknown_scopes_and_workspace_expansion_fail_closed",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-gateway::service_credentials",
    },
    DodVerifier {
        id: "DOD-045",
        phase: 3,
        fault: "dod_045_subscription_entitlement_quota_cost_four_way_separation",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::billing_doors::dod_045_",
    },
    DodVerifier {
        id: "DOD-046",
        phase: 3,
        fault: "a_published_version_is_pinned_against_the_owner_and_the_door",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::plan_catalog::_",
    },
    DodVerifier {
        id: "DOD-047",
        phase: 3,
        fault: "replay_and_reordered_delivery",
        kind: "test",
        verifier_ref: "test-bin::humaux-billing-worker::process::replay_and_reordered_delivery",
    },
    DodVerifier {
        id: "DOD-048",
        phase: 3,
        fault: "mismatched_replay_and_invalid_inputs_fail_closed",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-adapters::quota_and_rate::concurrent_capacity_one_creates_one_and_same_request_is_idempotent",
    },
    DodVerifier {
        id: "DOD-090",
        phase: 3,
        // The G32-1 scheduler verifier (§32.1, §57.1 / §80.1 G80-38) needs a real DB with `HUMAUX_REQUIRE_DB=1` so a fixture skip fails CI (ADR-0005).
        fault: "g32_1_fault_injection_unique_constraint_is_the_final_arbiter",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::scheduler_exactly_once::g32_1_exactly_once_enqueue_survives_concurrent_replicas_and_leader_failover",
    },
];

pub const PHASE_4: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-086",
        phase: 4,
        fault: "g16_4_injection_record_context_snapshot_seq_removed_from_encoding_is_insensitive",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::processing_runs_fingerprint_rerun::fingerprint",
    },
    DodVerifier {
        id: "DOD-092",
        phase: 4,
        fault: "g80_43_red_on_hand_settable_stale_flag",
        kind: "test",
        verifier_ref: "test-lib::humaux-domain::grounding::tests",
    },
];

pub const PHASE_6: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-006",
        phase: 6,
        // §15.4 requires independent checkpoint and stream_log reads in the adapter.
        fault: "advance_prefix_inconsistent_when_max_seq_disagrees_with_expected",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::stream_repo::advance_prefix",
    },
    DodVerifier {
        id: "DOD-007",
        phase: 6,
        // An unbalanced ledger must yield `cannot_establish` before any census can claim EXACT (§22.4, §22.5, §69).
        fault: "broken_ledger_yields_cannot_establish_ledger_not_closed_ahead_of_everything_else",
        kind: "test",
        verifier_ref: "test-lib::humaux-retrieval::broken_ledger_yields_cannot_establish_ledger_not_closed_ahead_of_everything_else",
    },
    DodVerifier {
        id: "DOD-008",
        phase: 6,
        // Each completeness layer must stay measurable on its own wire fields (§1.8, §23.3, §69).
        fault: "dod_008_fault_single_layer_collapse_breaks_orthogonality",
        kind: "test",
        verifier_ref: "test-bin::humaux-retrieval::m13_dod::dod_008_four_layer_completeness_independently_measurable",
    },
    DodVerifier {
        id: "DOD-009",
        phase: 6,
        // Freshness and completeness stay orthogonal: stale items keep EXACT, and cannot_establish keeps fresh (§21.5, §69).
        fault: "dod_009_fault_freshness_coupled_to_completeness_rejected",
        kind: "test",
        verifier_ref: "test-bin::humaux-retrieval::freshness::g_m13_6_exact_envelope_with_a_stale_item_stays_exact",
    },
    DodVerifier {
        id: "DOD-012",
        phase: 6,
        // The cross-transaction OFFSET negative control proves why consolidation needs a single snapshot (§11.7, §20.4).
        fault: "banned_cross_txn_offset_pagination_exhibits_both_duplicates_and_misses",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::consolidate_snapshot::snapshot_survives_concurrent_higher_ranked_inserts",
    },
    DodVerifier {
        id: "DOD-010",
        phase: 6,
        // §22.1 and §69 require a SQL census denominator, so a missing DB must fail this fixture (`HUMAUX_REQUIRE_DB=1`, ADR-0005).
        fault: "fault_recall_count_cannot_overrun_the_denominator",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::exact_completeness_eval::all_cases_match_expected_readouts",
    },
    DodVerifier {
        id: "DOD-011",
        phase: 6,
        fault: "dod_011_fault_tombstoned_memory_refuses_supersede_and_correction",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::forget_confirm::dod_011_",
    },
    DodVerifier {
        id: "DOD-013",
        phase: 6,
        // Use the write's returned consistency token so the read-your-write verifier follows the write it just observed (§15.5).
        fault: "g23_4_remember_token_recall_returns_the_exact_memory_id",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::recall_envelope_g23::g23_4_remember_token_recall_returns_the_exact_memory_id",
    },
    DodVerifier {
        id: "DOD-014",
        phase: 6,
        // Processing gap, WAITING_KEY and projection lag must not emit a false-green EXACT (§22.4, §69, ADR-0057).
        fault: "dod_014_fault_hiding_gap_waiting_key_or_lag_is_caught",
        kind: "test",
        verifier_ref: "test-bin::humaux-retrieval::m13_dod::dod_014_gap_waiting_key_and_projection_lag_never_false_green",
    },
    DodVerifier {
        id: "DOD-091",
        phase: 6,
        fault: "g20_2_fault_complete_structured_call_before_recall_is_red",
        kind: "gate",
        verifier_ref: "architecture-check::§20#G20-2 / G80-39 (online recall 无隐藏生成调用)",
    },
];

pub const PHASE_8: &[DodVerifier] = &[DodVerifier {
    id: "DOD-093",
    phase: 8,
    // The §25 Context product must surface unresolved mandatory grounding as `needs_verification[]` (§11.10, §69).
    fault: "recheck_required_rows_are_diverted_and_named_not_minted",
    kind: "test",
    verifier_ref: "test-bin::humaux-adapters::mandatory_context_lane::a_live_unversioned_constraint_is_diverted_and_named_not_consumed",
}];

pub const PHASE_7: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-019",
        phase: 7,
        // Degraded lane, excluded secret and truncation must remain caller-visible on the envelope JSON (§22.1, §23.3, §69).
        fault: "dod_019_fault_dropping_wire_fields_fails_the_check",
        kind: "test",
        verifier_ref: "test-bin::humaux-retrieval::m13_dod::dod_019_degraded_lane_excluded_secret_and_truncation_wire_visible",
    },
    DodVerifier {
        id: "DOD-020",
        phase: 7,
        // G25-1 requires mandatory rows to survive semantic ranking (§25.4) and mandates `cannot_establish` on overflow (§25.5).
        fault: "g25_1_fault_a_compile_that_drops_mandatory_is_visible_in_the_observable",
        kind: "test",
        verifier_ref: "test-lib::humaux-retrieval::one_mandatory_survives_two_hundred_higher_scoring_supplementals",
    },
    DodVerifier {
        id: "DOD-016",
        phase: 7,
        fault: "decompose_recall_loss_rejects_final_id_outside_pool_and_empty_relevant",
        kind: "test",
        verifier_ref: "test-lib::humaux-retrieval::rerank::tests",
    },
    DodVerifier {
        id: "DOD-021",
        phase: 7,
        fault: "a_label_bound_to_another_fingerprint_is_refused",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::rebuild::a_label_bound_to_another_fingerprint_is_refused",
    },
    DodVerifier {
        id: "DOD-017",
        phase: 7,
        fault: "g80_2_fails_with_second_construction_site_in_real_evals_dir",
        kind: "gate",
        verifier_ref: "architecture-check::§55.1 G80-2 (build_request sole construction point)",
    },
    DodVerifier {
        id: "DOD-056",
        phase: 7,
        fault: "purpose_outside_the_closed_set_is_rejected_by_the_database",
        kind: "test",
        verifier_ref: "test-bin::humaux-adapters::model_call_ledger::cost",
    },
    DodVerifier {
        id: "DOD-057",
        phase: 7,
        fault: "every_bound_of_the_request_is_invalid_request",
        kind: "test",
        verifier_ref: "test-bin::humaux-retrieval-worker::rerank_route::every_bound_of_the_request_is_invalid_request",
    },
    DodVerifier {
        id: "DOD-058",
        phase: 7,
        fault: "burst_cap_is_floored_at_head_cost_so_an_expensive_item_still_clears",
        kind: "test",
        verifier_ref: "test-lib::humaux-retrieval-provider::admission::tests",
    },
    DodVerifier {
        id: "DOD-059",
        phase: 7,
        fault: "every_field_change_is_a_distinct_key_and_a_miss",
        kind: "test",
        verifier_ref: "test::humaux-cache::_",
    },
    DodVerifier {
        id: "DOD-087",
        phase: 7,
        fault: "g80_35_rejects_two_changed_axes_when_top_k_also_changes",
        kind: "test",
        verifier_ref: "test-lib::humaux-retrieval::counterfactual::tests",
    },
];

pub const PHASE_9: &[DodVerifier] = &[
    DodVerifier {
        id: "DOD-050",
        phase: 9,
        fault: "release_rejects_empty_sources",
        kind: "test",
        verifier_ref: "test-lib::humaux-domain::release_rejects_empty_sources",
    },
    DodVerifier {
        id: "DOD-051",
        phase: 9,
        fault: "scan_failure_or_changed_payload_creates_no_candidate_or_release",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-adapters::contribution_pipeline",
    },
    DodVerifier {
        id: "DOD-052",
        phase: 9,
        // §12.6 treats missing source identities as incomplete because known-link groups alone cannot establish independence.
        fault: "copied_content_does_not_gain_support_from_distinct_publisher_ids",
        kind: "test",
        verifier_ref: "test-lib::humaux-public-pool::public_evolve::tests",
    },
    DodVerifier {
        id: "DOD-053",
        phase: 9,
        fault: "quarantine_is_durable_but_not_retrievable_and_revoked_or_disabled_moderator_cannot_mutate",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-public-pool::public_trust",
    },
    DodVerifier {
        id: "DOD-054",
        phase: 9,
        fault: "assessed_anonymous_lifecycle_tracks_supported_revision_and_revocation_fails_closed",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-public-pool::public_runtime::assessed_anonymous_lifecycle_tracks_supported_revision_and_revocation_fails_closed",
    },
    DodVerifier {
        id: "DOD-055",
        phase: 9,
        // Phase 10 activation requires live denominator evidence because bootstrap values cannot establish readiness (§1.14.1).
        fault: "real_observation_freshness_and_denominator_never_use_bootstrap",
        kind: "test",
        verifier_ref: "test-ignored-bin::humaux-public-pool::mechanism_observation::real_observation_freshness_and_denominator_never_use_bootstrap",
    },
];
