//! `application::confirm` — §33.10 mint port and §36/§10.1 confirmation authority policy.
//! Depends-on: crates=[async-trait, humaux-domain, time, uuid]; services=[];
//!   env=[]; modules=[domain::audit::write_view, domain::authority, domain::confirm, domain::error, domain::evidence, domain::identity, domain::ids, domain::memory, domain::policy]
//! Called-by: [adapters::confirm_token_repo, adapters::distill_repo, adapters::memory_governance_repo, gateway::bootstrap, gateway::mcp_application, maintenance::bootstrap, maintenance::serve, tests]
//! Invariants: []
//! Spec: §36; §10.1; ADR-0026
//!
//! `memory.confirm` promotes a `private.distill_candidates` row (a distill output the §10.1
//! origin-bound ceiling rejected for its source origin) into a `UserConfirmed` Evidence + a new
//! active Memory version. The IO order (lock candidate -> reserve BMO -> consume token -> insert
//! E2(UserConfirmed) -> materialize M -> mark candidate CONFIRMED -> issue MEMORY_LIFECYCLE
//! ticket -> COMMIT) lives in `adapters::distill_repo::confirm_candidate_atomically`.
//!
//! What is pure and unit-tested here: the one authority decision the CANDIDATES ruling calls out
//! — the confirmed memory's authority is re-derived by `AuthorityPolicy` for a **UserConfirmed**
//! basis (the candidate's originally-requested class, now justified by the user's confirmation),
//! never inherited from the rejected candidate and never the source origin's lower ceiling.

use std::time::Duration;

use async_trait::async_trait;
use humaux_domain::{
    audit::write_view::AuditWriteSource,
    authority::{AuthorityClass, AuthorityPolicy, CandidateRejection, NonEmptyVec},
    confirm::DestructiveOp,
    error::ErrorCode,
    evidence::EvidenceOriginClass,
    identity::AuthorizationScope,
    ids::Scope,
    memory::MemoryType,
    policy::OriginBoundAuthorityPolicy,
};
use time::OffsetDateTime;
use uuid::Uuid;

/// ADR-0018 / ADR-0067: bind the nonce digest to the routed scope, target, and optional intent.
pub struct ConfirmationMint<'a> {
    pub authorization: &'a AuthorizationScope,
    pub op: DestructiveOp,
    pub target_id: Uuid,
    pub successor_id: Option<Uuid>,
    pub ttl: Duration,
    pub nonce_sha256: [u8; 32],
    pub request_sha256: Option<[u8; 32]>,
    pub finished_audit: &'a (dyn AuditWriteSource + Sync),
}

#[async_trait]
pub trait ConfirmationMintPort: Send + Sync {
    /// §33.10: persist the confirmation token and finished audit in one commit.
    async fn mint_confirmation(
        &self,
        mint: ConfirmationMint<'_>,
    ) -> Result<OffsetDateTime, ErrorCode>;
}

pub trait ConfirmationSweepPort: Sync {
    fn sweep_expired(
        &self,
        tenant_id: Uuid,
        retention: Duration,
        limit: i32,
    ) -> impl Future<Output = Result<i64, ErrorCode>> + Send;
}

#[async_trait]
pub trait ConfirmationNotePort: Send + Sync {
    /// ADR-0067 D-J (G26): refuse visible notes before issuing a governance challenge.
    async fn refuse_note_targets(
        &self,
        authorization: &AuthorizationScope,
        targets: &[Uuid],
    ) -> Result<(), ErrorCode>;
}

/// Runs the §10.1 policy for the confirmed memory on a single `UserConfirmed` basis, returning
/// the authorized class for the candidate's originally-requested class. Routed through the real
/// policy (not hard-coded) so a future change to the ceiling table flows here without a second
/// copy of the rule.
///
/// `Err(CandidateRejection)` is returned when even a `UserConfirmed` basis cannot justify
/// `requested` (e.g. a candidate that requested `ProjectConstraint`/`ExplicitTaskContext` for a
/// non-Constraint memory — above the UserConfirmed ceiling of `UserCorrection`). The caller
/// surfaces this as an internal invariant / refusal, never a silent downgrade (§10.1 rule 3).
pub fn authorize_confirmed(
    requested: AuthorityClass,
    memory_type: MemoryType,
    scope: &Scope,
) -> Result<AuthorityClass, CandidateRejection> {
    let basis = NonEmptyVec::new(vec![EvidenceOriginClass::UserConfirmed])
        .expect("one-element basis is non-empty");
    OriginBoundAuthorityPolicy
        .authorize(requested, memory_type, basis, scope)
        .map(|authorized| authorized.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::ids::{Scope, TenantId};
    use uuid::Uuid;

    fn scope() -> Scope {
        Scope {
            tenant_id: TenantId(Uuid::from_u128(1)),
            user_id: None,
            workspace_id: None,
            repository_id: None,
            task_id: None,
            run_id: None,
            agent_id: None,
        }
    }

    #[test]
    fn user_confirmed_admits_up_to_its_ceiling() {
        // A candidate an AuthenticatedAgent origin could not reach (PrivateKnowledge ceiling) but
        // the user confirmed: ProjectDecision(3) <= UserConfirmed ceiling UserCorrection(4).
        assert_eq!(
            authorize_confirmed(
                AuthorityClass::ProjectDecision,
                MemoryType::Decision,
                &scope()
            )
            .expect("ProjectDecision is under the UserConfirmed ceiling"),
            AuthorityClass::ProjectDecision
        );
        // Never downgraded: the authorized class is exactly what was requested.
        assert_eq!(
            authorize_confirmed(
                AuthorityClass::UserPreference,
                MemoryType::Preference,
                &scope()
            )
            .expect("UserPreference is under the ceiling"),
            AuthorityClass::UserPreference
        );
    }

    #[test]
    fn constraint_memory_reaches_project_constraint() {
        // §10.1 row-1 exception: a Constraint memory confirmed by the user reaches ProjectConstraint.
        assert_eq!(
            authorize_confirmed(
                AuthorityClass::ProjectConstraint,
                MemoryType::Constraint,
                &scope()
            )
            .expect("Constraint memory reaches ProjectConstraint under UserConfirmed"),
            AuthorityClass::ProjectConstraint
        );
    }

    #[test]
    fn above_ceiling_is_rejected_not_downgraded() {
        // ExplicitTaskContext(6) is above the UserConfirmed ceiling for a non-Constraint memory.
        assert_eq!(
            authorize_confirmed(
                AuthorityClass::ExplicitTaskContext,
                MemoryType::Fact,
                &scope()
            )
            .unwrap_err(),
            CandidateRejection::OriginAuthorityCeiling
        );
    }
}
