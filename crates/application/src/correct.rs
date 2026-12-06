//! `application::correct` — §Q4 `memory.correct` use case, pure half (ADR-0025).
//! Depends-on: crates=[humaux-domain, uuid]; services=[];
//!   env=[]; modules=[domain::authority, domain::evidence, domain::ids, domain::memory, domain::policy]
//! Called-by: [adapters::memory_governance_repo]
//! Invariants: []
//! Spec: ADR-0025
//! A correction writes a new Evidence record and Memory version to preserve the original history (ADR-0025).

use humaux_domain::{
    authority::{AuthorityClass, AuthorityPolicy, CandidateRejection, NonEmptyVec},
    evidence::EvidenceOriginClass,
    ids::Scope,
    memory::MemoryType,
    policy::OriginBoundAuthorityPolicy,
};

/// Use the DirectUserInput authority ceiling independently of the original Memory's authority (§10.1; ADR-0025).
#[must_use]
pub fn correction_requested_class(memory_type: MemoryType) -> AuthorityClass {
    EvidenceOriginClass::DirectUserInput.authority_ceiling(memory_type)
}

/// Route the requested ceiling through the same authority policy used for ordinary writes (§10.1).
pub fn authorize_correction(
    memory_type: MemoryType,
    scope: &Scope,
) -> Result<AuthorityClass, CandidateRejection> {
    let requested = correction_requested_class(memory_type);
    let basis = NonEmptyVec::new(vec![EvidenceOriginClass::DirectUserInput])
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
            tenant_id: TenantId(Uuid::now_v7()),
            user_id: None,
            workspace_id: None,
            repository_id: None,
            task_id: None,
            run_id: None,
            agent_id: None,
        }
    }

    #[test]
    fn direct_user_correction_authorizes_at_the_origin_ceiling_not_inherited() {
        assert_eq!(
            correction_requested_class(MemoryType::Fact),
            AuthorityClass::UserCorrection
        );
        assert_eq!(
            correction_requested_class(MemoryType::Constraint),
            AuthorityClass::ProjectConstraint
        );
        for memory_type in [
            MemoryType::Fact,
            MemoryType::Constraint,
            MemoryType::Decision,
        ] {
            assert_eq!(
                authorize_correction(memory_type, &scope()).unwrap(),
                correction_requested_class(memory_type),
                "policy grants exactly the requested (=ceiling) class"
            );
        }
    }
}
