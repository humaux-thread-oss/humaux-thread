//! `domain::error` — `ErrorCode`: the sole closed set of terminal error codes for the whole system (§52.1).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::brief_read, application::brief, adapters::meter, adapters::affect_repo, adapters::applicability_repo, adapters::audited_read_quota, adapters::billing_processor_repo, adapters::billing_repo, adapters::byok, adapters::candidate_repo, adapters::confirm_token_repo, adapters::consolidate_repo, adapters::consolidation_reasoner, adapters::context_repo, adapters::continuity_authorization, adapters::continuity_read, adapters::continuity_repo, adapters::contribution_eligibility, adapters::contribution_entry_repo, adapters::contribution_execution_ingress, adapters::contribution_reasoner, adapters::contribution_repo, adapters::contribution_scan, adapters::coord_acceptance_repo, adapters::coord_repo, adapters::coord_task_repo, adapters::coord_tree_repo, adapters::cost_repo, adapters::credential_repo, adapters::dedup_repo, adapters::disclosure, adapters::distill_reasoner, adapters::distill_repo, adapters::document_repo, adapters::egress_policy, adapters::entitlement_repo, adapters::evidence_mention_repo, adapters::exact_census, adapters::forget_repo, adapters::graph_expansion_repo, adapters::graph_snapshot_repo, adapters::grep_repo, adapters::independent_audit, adapters::ingest_ticket_repo, adapters::login_repo, adapters::maintenance_repo, adapters::mechanism_observation, adapters::membership_repo, adapters::memory_governance_repo, adapters::note_repo, adapters::oauth_repo, adapters::operation_receipt, adapters::placement_repo, adapters::plan_repo, adapters::postgres, adapters::postgres::governance_meter, adapters::processing_status, adapters::project_rollup, adapters::projection_worker, adapters::provider_budget, adapters::quota_repo, adapters::quota_reservation_port, adapters::read_gate, adapters::read_materialize, adapters::rebuild, adapters::relation_repo, adapters::remember, adapters::request_guard_repo, adapters::retrieve, adapters::selection_repo, adapters::serving_repo, adapters::session_repo, adapters::stream_repo, adapters::structured_reasoning, adapters::subject_repo, application::affect, application::api_key, application::archive, application::auth, application::bearer, application::billing, application::billing_process, application::confirm, application::consolidation_execution, application::continuity, application::contribute, application::contribution_execution, application::coordination, application::curation, application::distill, application::distill_execution, application::document_read, application::document_upload, application::forget, application::graph_expansion_port, application::graph_snapshot_job, application::health, application::independent_audit, application::lifecycle_execution, application::login, application::mechanism_observation, application::oauth, application::oauth_exchange, application::pin, application::processing_status, application::projection_execution, application::projection_maintenance, application::provider_budget, application::public_dispatch, application::query_embedding_execution, application::read_quota, application::recall_read, application::referral, application::remember, application::retrieval_embedding_port, application::scheduler, application::supersede, billing-worker::creem, billing-worker::creem_egress, billing-worker::normalize, billing-worker::process, billing-worker::signature, consolidation-worker::bootstrap, consolidation-worker::graph_job, consolidation-worker::inference_client, domain::acceptance, domain::affect, domain::audit, domain::audit_types, domain::authority, domain::confirm, domain::context, domain::continuity, domain::continuity_types, domain::egress, domain::identity, domain::ids, domain::lifecycle, domain::lifecycle_types, domain::note, domain::relation, domain::source, domain::subject, gateway::acceptance, gateway::admission, gateway::auth, gateway::auth_pages, gateway::billing_webhook, gateway::bootstrap, gateway::cached_embedding, gateway::context, gateway::continuity, gateway::coordinate, gateway::guard, gateway::limiter, gateway::mcp_application, gateway::memory, gateway::oauth_http, gateway::recall, gateway::remember, gateway::retrieval_embedding_client, gateway::status, gateway::artifact, humaux-local-secret-scan, humaux-private-worker, infra-egress::http, maintenance::health_serve, maintenance::serve, private-worker::bootstrap, private-worker::distill, private-worker::inference_rpc, protocol::error_map, protocol::mcp, protocol::mcp_catalog, protocol::mcp_profile, protocol::page, public-pool::bootstrap, public-pool::notice, public-pool::public_evolve, public-pool::public_projection, public-pool::public_provenance, public-pool::public_repo, public-pool::vocab, retrieval-provider::adapters, retrieval-provider::admission, retrieval-provider::contract, retrieval-provider::failover, retrieval-worker::local_embed, retrieval-worker::main, retrieval-worker::rpc, retrieval::envelope, retrieval::graph, telemetry::degrade, telemetry::metrics, tests]
//! Invariants: []
//! Spec: Baseline §53.2; §52.1
//! §52.1–2: `ErrorCode` terminates the request without a result; protocol owns the HTTP/MCP mapping.

use std::fmt;

// §52.4 G52-2 derives the enum and registry together so a new wire code cannot escape exhaustiveness checks.
macro_rules! error_code {
    (
        $(
            $(#[$doc:meta])*
            $variant:ident => $wire:literal,
        )+
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $(
                $(#[$doc])*
                $variant,
            )+
        }

        impl ErrorCode {
            pub const ALL: [ErrorCode; { [$(stringify!($variant)),+].len() }] = [
                $(ErrorCode::$variant,)+
            ];

            /// §52.2 freezes error codes to a single SCREAMING_SNAKE wire form.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $wire,)+
                }
            }
        }
    };
}

error_code! {
    InvalidInput => "INVALID_INPUT",
    /// Referenced object does not exist, or is not visible to the caller.
    NotFound => "NOT_FOUND",
    Unauthorized => "UNAUTHORIZED",
    Forbidden => "FORBIDDEN",
    TenantBoundary => "TENANT_BOUNDARY",
    /// Missing or invalid BYOK remains pending (§11.3, §2852).
    WaitingKey => "WAITING_KEY",
    /// Short-window rate limits are tracked independently of quota (§72, §72.3).
    RateLimited => "RATE_LIMITED",
    /// Cycle quota is tracked independently of rate limits and provider budget (§35, §72).
    QuotaExhausted => "QUOTA_EXHAUSTED",
    EntitlementRequired => "ENTITLEMENT_REQUIRED",
    /// Provider-cost budget is tracked independently of quota (§72.4).
    CostBudgetExceeded => "COST_BUDGET_EXCEEDED",
    ProviderRateLimited => "PROVIDER_RATE_LIMITED",
    /// Upstream provider failure expected to clear on retry (5xx/timeout, §11.3).
    ProviderTransient => "PROVIDER_TRANSIENT",
    /// Upstream provider failure that retrying will not fix (403 policy denial, §11.3).
    ProviderPermanent => "PROVIDER_PERMANENT",
    DependencyUnavailable => "DEPENDENCY_UNAVAILABLE",
    /// Required read-your-write turns projection lag into a terminal error (§52.2).
    ProjectionLag => "PROJECTION_LAG",
    /// A required but unverifiable completeness class terminates the request (§52.2).
    CannotEstablishCompleteness => "CANNOT_ESTABLISH_COMPLETENESS",
    Conflict => "CONFLICT",
    Internal => "INTERNAL",
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// §52.2 pairs terminal and degraded forms by name to keep domain independent of telemetry (§78.3).
pub struct ConceptPair {
    pub error_code: &'static str,
    pub degrade_variant: &'static str,
    /// §52.2 literal-name equivalence, checked against both live enums by G52-3.
    pub literally_same: bool,
    pub spec_ref: &'static str,
}

/// §52.2 cross-layer concept-pair registry. G52-3 rejects any unregistered folded-name match.
pub const CONCEPT_PAIRS: [ConceptPair; 2] = [
    ConceptPair {
        error_code: ErrorCode::ProjectionLag.as_str(),
        degrade_variant: "ProjectionLag",
        literally_same: true,
        spec_ref: "§52.2",
    },
    ConceptPair {
        error_code: ErrorCode::CannotEstablishCompleteness.as_str(),
        degrade_variant: "CompletenessUnknown",
        literally_same: false,
        spec_ref: "§52.2",
    },
];

/// ADR-0020 D-B freezes `ErrorCode` at 18 and carries the business sub-reason in `structuredContent.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConflictReason(pub u16);

impl ConflictReason {
    // 拒绝因配置 undo 窗口已过，非常量业务字面值（§78.1）
    pub const UNDO_WINDOW_EXPIRED: ConflictReason = ConflictReason(1001);
    pub const TARGET_NOT_CURRENT: ConflictReason = ConflictReason(1002);
    /// An ERASE is permanent (§37).
    pub const ERASE_TERMINAL: ConflictReason = ConflictReason(1003);
    pub const TARGET_ADVANCED: ConflictReason = ConflictReason(1004);
    pub const CANDIDATE_ALREADY_CONFIRMED: ConflictReason = ConflictReason(1101);
    pub const CANDIDATE_EXPIRED: ConflictReason = ConflictReason(1102);
    /// Reusing an idempotency key with a different fingerprint is a conflict (§34.0.1).
    pub const ALREADY_IN_STATE: ConflictReason = ConflictReason(1201);
    pub const NOT_REVERSIBLE: ConflictReason = ConflictReason(1202);
    /// Membership transitions outside the closed state machine share this numeric reason (§6.3).
    pub const TRANSITION_NOT_ALLOWED: ConflictReason = ConflictReason(1203);
    /// §6.3 forbids leaving a tenant without an active owner.
    pub const LAST_OWNER: ConflictReason = ConflictReason(1204);
    /// ADR-0098 D1 preserves the existing Evidence bytes on a source-identity collision.
    pub const SOURCE_VERSION_CONFLICT: ConflictReason = ConflictReason(1301);
    /// ADR-0094 D-B returns the current scalar slot version so the caller can re-read before retrying.
    pub const FACET_SLOT_VERSION_CONFLICT: ConflictReason = ConflictReason(1401);
    /// ADR-0094 D-D applies no list additions or removals when merge retries are exhausted.
    pub const FACET_MERGE_RETRY_EXHAUSTED: ConflictReason = ConflictReason(1402);

    pub const ALL: [ConflictReason; 13] = [
        Self::UNDO_WINDOW_EXPIRED,
        Self::TARGET_NOT_CURRENT,
        Self::ERASE_TERMINAL,
        Self::TARGET_ADVANCED,
        Self::CANDIDATE_ALREADY_CONFIRMED,
        Self::CANDIDATE_EXPIRED,
        Self::ALREADY_IN_STATE,
        Self::NOT_REVERSIBLE,
        Self::TRANSITION_NOT_ALLOWED,
        Self::LAST_OWNER,
        Self::SOURCE_VERSION_CONFLICT,
        Self::FACET_SLOT_VERSION_CONFLICT,
        Self::FACET_MERGE_RETRY_EXHAUSTED,
    ];

    pub const fn code(self) -> u16 {
        self.0
    }

    pub const fn label(self) -> Option<&'static str> {
        Some(match self.0 {
            1001 => "UNDO_WINDOW_EXPIRED",
            1002 => "TARGET_NOT_CURRENT",
            1003 => "ERASE_TERMINAL",
            1004 => "TARGET_ADVANCED",
            1101 => "CANDIDATE_ALREADY_CONFIRMED",
            1102 => "CANDIDATE_EXPIRED",
            1201 => "ALREADY_IN_STATE",
            1202 => "NOT_REVERSIBLE",
            1203 => "TRANSITION_NOT_ALLOWED",
            1204 => "LAST_OWNER",
            1301 => "SOURCE_VERSION_CONFLICT",
            1401 => "FACET_SLOT_VERSION_CONFLICT",
            1402 => "FACET_MERGE_RETRY_EXHAUSTED",
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_has_18_entries() {
        assert_eq!(ErrorCode::ALL.len(), 18);
    }

    #[test]
    fn as_str_is_screaming_snake_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for code in ErrorCode::ALL {
            let s = code.as_str();
            assert!(
                s.chars().all(|c| c.is_ascii_uppercase() || c == '_'),
                "{s} is not SCREAMING_SNAKE"
            );
            assert!(seen.insert(s), "duplicate wire form {s}");
        }
        assert_eq!(seen.len(), 18);
    }

    #[test]
    fn concept_pairs_match_spec_table() {
        assert_eq!(CONCEPT_PAIRS.len(), 2);
        assert_eq!(CONCEPT_PAIRS[0].error_code, "PROJECTION_LAG");
        assert_eq!(CONCEPT_PAIRS[0].degrade_variant, "ProjectionLag");
        assert!(CONCEPT_PAIRS[0].literally_same);
        assert_eq!(CONCEPT_PAIRS[1].error_code, "CANNOT_ESTABLISH_COMPLETENESS");
        assert_eq!(CONCEPT_PAIRS[1].degrade_variant, "CompletenessUnknown");
        assert!(!CONCEPT_PAIRS[1].literally_same);
    }

    #[test]
    fn conflict_reason_codes_and_labels_are_frozen_and_unique() {
        assert_eq!(ConflictReason::UNDO_WINDOW_EXPIRED.code(), 1001);
        assert_eq!(ConflictReason::TARGET_NOT_CURRENT.code(), 1002);
        assert_eq!(ConflictReason::ERASE_TERMINAL.code(), 1003);
        assert_eq!(ConflictReason::TARGET_ADVANCED.code(), 1004);
        assert_eq!(ConflictReason::CANDIDATE_ALREADY_CONFIRMED.code(), 1101);
        assert_eq!(ConflictReason::CANDIDATE_EXPIRED.code(), 1102);
        assert_eq!(ConflictReason::ALREADY_IN_STATE.code(), 1201);
        assert_eq!(ConflictReason::NOT_REVERSIBLE.code(), 1202);
        assert_eq!(ConflictReason::SOURCE_VERSION_CONFLICT.code(), 1301);
        assert_eq!(ConflictReason::FACET_SLOT_VERSION_CONFLICT.code(), 1401);
        assert_eq!(ConflictReason::FACET_MERGE_RETRY_EXHAUSTED.code(), 1402);
        assert_eq!(
            ConflictReason::SOURCE_VERSION_CONFLICT.label(),
            Some("SOURCE_VERSION_CONFLICT")
        );
        assert_eq!(
            ConflictReason::FACET_SLOT_VERSION_CONFLICT.label(),
            Some("FACET_SLOT_VERSION_CONFLICT")
        );
        assert_eq!(
            ConflictReason::FACET_MERGE_RETRY_EXHAUSTED.label(),
            Some("FACET_MERGE_RETRY_EXHAUSTED")
        );
        assert_eq!(ConflictReason::ALL.len(), 13);
        let mut labels = std::collections::HashSet::new();
        let mut codes = std::collections::HashSet::new();
        for reason in ConflictReason::ALL {
            let label = reason.label().expect("defined reason has a label");
            assert!(
                label.chars().all(|c| c.is_ascii_uppercase() || c == '_'),
                "{label} is not SCREAMING_SNAKE"
            );
            assert!(labels.insert(label), "duplicate reason label {label}");
            assert!(codes.insert(reason.code()), "duplicate reason code");
        }
        assert_eq!(ConflictReason(9999).label(), None);
    }

    #[test]
    fn concept_pairs_error_code_matches_a_real_variant() {
        for pair in CONCEPT_PAIRS {
            assert!(
                ErrorCode::ALL.iter().any(|c| c.as_str() == pair.error_code),
                "CONCEPT_PAIRS entry {} has no matching ErrorCode variant",
                pair.error_code
            );
        }
    }
}
