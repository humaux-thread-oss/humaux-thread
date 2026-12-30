//! `domain::ids` — shared UUIDv7 newtype ids and `Scope` (§25.3.1; §59 core Rust types; id policy §49).
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [adapters::brief_read, application::brief, adapters::affect_repo, adapters::applicability_repo, adapters::attribution_repo, adapters::billing_processor_repo, adapters::byok, adapters::confirm_token_repo, adapters::consolidate_repo, adapters::context_repo, adapters::continuity_authorization, adapters::continuity_read, adapters::continuity_repo, adapters::contribution_eligibility, adapters::contribution_entry_repo, adapters::contribution_reasoner, adapters::contribution_repo, adapters::coord_acceptance_repo, adapters::coord_repo, adapters::coord_task_repo, adapters::credential_repo, adapters::distill_repo, adapters::egress_policy, adapters::entitlement_repo, adapters::evidence_repo, adapters::exact_census, adapters::graph_expansion_repo, adapters::grep_repo, adapters::login_repo, adapters::membership_repo, adapters::memory_governance_repo, adapters::oauth_repo, adapters::operation_receipt, adapters::placement_repo, adapters::private_projection_registry, adapters::processing_status, adapters::project_rollup, adapters::projection_worker, adapters::provider_budget, adapters::provisioning, adapters::qdrant, adapters::quota_repo, adapters::read_gate, adapters::read_materialize, adapters::rebuild, adapters::remember, adapters::request_guard_repo, adapters::retrieval_provisioning, adapters::retrieval_query_reservation, adapters::retrieve, adapters::session_repo, adapters::structured_reasoning, application::api_key, application::auth, application::billing_process, application::confirm, application::continuity, application::coordination, application::correct, application::distill, application::entitlement, application::independent_audit, application::lifecycle_execution, application::login, application::membership_admin, application::notify, application::oauth, application::oauth_exchange, application::pin, application::processing_status, application::projection_execution, application::projection_maintenance, application::provider_budget, application::public_dispatch, application::read_quota, application::recall_read, application::referral, application::remember, application::retrieval_embedding_port, application::session, billing-worker::creem_egress, billing-worker::normalize, cache::bounded, cache::key, domain::acceptance, domain::audit, domain::audit::write_view, domain::audit_types, domain::authority, domain::context, domain::egress, domain::identity, domain::policy, domain::vocab, gateway::acceptance, gateway::auth, gateway::bootstrap, gateway::context, gateway::continuity, gateway::coordinate, gateway::guard, gateway::mcp_application, gateway::memory, gateway::oauth_http, gateway::recall, gateway::remember, maintenance::main, maintenance::member, maintenance::projection_serve, maintenance::serve, projection::card, projection::dense, projection::serving, projection::stream, public-pool::notice, public-pool::public_projection, public-pool::public_provenance, public-pool::public_repo, public-pool::public_repo::moderator_authorization, public-worker::main, retrieval-provider::adapters, retrieval-provider::admission, retrieval-provider::contract, retrieval-provider::router, retrieval-worker::rpc, retrieval::graph, tests, xtask::e2e_seed, xtask::soak, gateway::artifact]
//! Invariants: []
//! Spec: Baseline §49; §52; §52.1
//! §49 keeps legacy ids as ingestion provenance and excludes them from typed ids and joins.

use crate::error::ErrorCode;
use uuid::Uuid;

macro_rules! uuid_newtype {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub Uuid);

        // §49 requires explicit minting; `Default` would silently allocate a fresh id.
        #[allow(clippy::new_without_default)]
        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            pub fn parse(s: &str) -> Result<Self, ErrorCode> {
                Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|_| ErrorCode::InvalidInput)
            }
        }
    };
}

uuid_newtype!(
    TenantId,
    "Tenant id (§59 `Scope` top-level required field)."
);
uuid_newtype!(UserId, "User id (§59 `Scope`).");
uuid_newtype!(WorkspaceId, "Workspace id (§59 `Scope`).");
uuid_newtype!(RepositoryId, "Repository id (§59 `Scope`).");
uuid_newtype!(TaskId, "Task id (§59 `Scope`).");
uuid_newtype!(RunId, "Run id (§59 `Scope`).");
uuid_newtype!(AgentId, "Agent id (§59 `Scope`).");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProjectId(pub Uuid);

#[allow(clippy::new_without_default)]
impl ProjectId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// # Errors
    /// Returns `InvalidInput` for malformed UUIDs and versions other than v7 (§49, §52.1).
    pub fn parse(value: &str) -> Result<Self, ErrorCode> {
        let id = Uuid::parse_str(value).map_err(|_| ErrorCode::InvalidInput)?;
        if id.get_version_num() != 7 {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self(id))
    }
}

#[derive(Debug, Clone)]
pub struct Scope {
    /// §59.1 I6 confines adjudication and retrieval to this tenant.
    pub tenant_id: TenantId,
    pub user_id: Option<UserId>,
    pub workspace_id: Option<WorkspaceId>,
    pub repository_id: Option<RepositoryId>,
    pub task_id: Option<TaskId>,
    pub run_id: Option<RunId>,
    pub agent_id: Option<AgentId>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ids_round_trip_through_parse() {
        let id = TenantId::new();
        let parsed = TenantId::parse(&id.0.to_string()).expect("valid uuid string parses");
        assert_eq!(id, parsed);
    }

    #[test]
    fn new_ids_are_v7() {
        assert_eq!(RunId::new().0.get_version_num(), 7);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(AgentId::parse("not-a-uuid").is_err());
    }

    #[test]
    fn parse_error_is_invalid_input() {
        assert_eq!(
            AgentId::parse("not-a-uuid").unwrap_err(),
            crate::error::ErrorCode::InvalidInput
        );
    }
}
