//! `domain::policy` — `AuthorityPolicy`'s concrete origin-bound ceiling implementation (§10.1 Origin-bound Authority
//!   Ceiling; the frozen G59-6 注错矩阵 in §59.1).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[domain::authority, domain::evidence, domain::ids, domain::memory]
//! Called-by: [adapters::context_repo, adapters::distill_repo, application::confirm, application::correct, domain::note, tests]
//! Invariants: []
//! Spec: Baseline §7.5; §8.7; §10.1; ADR-0046

// G45-2 case E 的 BEHAVIOR_ELIGIBLE 须由 AuthorityPolicy 授权，Action 正控待 DOD-036（§45 / §7.5）
use crate::authority::{
    AuthorityClass, AuthorityPolicy, AuthorizedAuthority, CandidateRejection, NonEmptyVec,
};
use crate::evidence::{EvidenceOriginClass, InstructionDisposition};
use crate::ids::Scope;
use crate::memory::MemoryType;

impl EvidenceOriginClass {
    const fn base_ceiling(self) -> AuthorityClass {
        use EvidenceOriginClass::*;
        match self {
            DirectUserInput | UserConfirmed => AuthorityClass::UserCorrection,
            TenantAdmin => AuthorityClass::ProjectConstraint,
            AuthenticatedAgent => AuthorityClass::PrivateKnowledge,
            TrustedConnector | ToolResult => AuthorityClass::PrivateKnowledge,
            UploadedArtifact | ExternalContent => AuthorityClass::PrivateKnowledge,
            // §8.7 treats migration without recovered provenance as lower privilege.
            SystemMigration => AuthorityClass::PrivateKnowledge,
        }
    }

    /// §10.1 reserves the direct/confirmed-user ceiling increase for constraint memory.
    pub fn authority_ceiling(self, memory_type: MemoryType) -> AuthorityClass {
        use EvidenceOriginClass::*;
        if matches!(self, DirectUserInput | UserConfirmed) && memory_type == MemoryType::Constraint
        {
            AuthorityClass::ProjectConstraint
        } else {
            self.base_ceiling()
        }
    }

    /// §10.1 requires the context compiler to keep data-only text outside instruction regions.
    pub fn max_disposition(self) -> InstructionDisposition {
        use EvidenceOriginClass::*;
        match self {
            TrustedConnector | ToolResult | UploadedArtifact | ExternalContent
            | SystemMigration => InstructionDisposition::DataOnly,
            DirectUserInput | UserConfirmed | TenantAdmin | AuthenticatedAgent => {
                InstructionDisposition::BehaviorEligible
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OriginBoundAuthorityPolicy;

impl AuthorityPolicy for OriginBoundAuthorityPolicy {
    fn authorize(
        &self,
        requested: AuthorityClass,
        memory_type: MemoryType,
        basis: NonEmptyVec<EvidenceOriginClass>,
        _scope: &Scope,
    ) -> Result<AuthorizedAuthority, CandidateRejection> {
        StoredAuthority::authorize(requested, memory_type, basis)
    }
}

/// ADR-0046 I-STORE centralizes the storage authorization check.
pub struct StoredAuthority;

impl StoredAuthority {
    /// §10.1 and §25.5 allow any one eligible Evidence origin to justify the requested authority.
    ///
    /// # Errors
    /// Rejects task-context authority and requests exceeding all basis ceilings (§10.1, ADR-0046 I-STORE).
    pub fn authorize(
        requested: AuthorityClass,
        memory_type: MemoryType,
        basis: NonEmptyVec<EvidenceOriginClass>,
    ) -> Result<AuthorizedAuthority, CandidateRejection> {
        // ADR-0046 I-STORE rejects task-bound authority independently of the origin ceiling.
        if matches!(requested, AuthorityClass::ExplicitTaskContext) {
            return Err(CandidateRejection::OriginAuthorityCeiling);
        }
        // §59.1 I6 checks tenancy at the Evidence boundary, where tenant identity is available.
        let ceiling = basis
            .as_slice()
            .iter()
            .map(|&origin| origin.authority_ceiling(memory_type))
            .max()
            .expect("NonEmptyVec guarantees at least one basis origin");

        if requested <= ceiling {
            return Ok(AuthorizedAuthority(requested));
        }

        // §10.1 row 4 controls this rejection reason independently of basis order; row 5 uses the generic ceiling error.
        let has_untrusted_instruction_origin = basis.as_slice().iter().any(|origin| {
            matches!(
                origin,
                EvidenceOriginClass::TrustedConnector | EvidenceOriginClass::ToolResult
            )
        });
        let reason = if has_untrusted_instruction_origin {
            CandidateRejection::UntrustedInstruction
        } else {
            CandidateRejection::OriginAuthorityCeiling
        };
        Err(reason)
    }
}

#[cfg(test)]
mod ceiling_table_tests {
    use super::*;

    #[test]
    fn base_ceiling_matches_table() {
        use AuthorityClass::*;
        use EvidenceOriginClass::*;
        let cases = [
            (DirectUserInput, UserCorrection),
            (UserConfirmed, UserCorrection),
            (TenantAdmin, ProjectConstraint),
            (AuthenticatedAgent, PrivateKnowledge),
            (TrustedConnector, PrivateKnowledge),
            (ToolResult, PrivateKnowledge),
            (UploadedArtifact, PrivateKnowledge),
            (ExternalContent, PrivateKnowledge),
            (SystemMigration, PrivateKnowledge),
        ];
        for (origin, expected) in cases {
            assert_eq!(
                origin.authority_ceiling(MemoryType::Fact),
                expected,
                "{origin:?} base ceiling mismatch"
            );
        }
    }

    #[test]
    fn stored_authority_refuses_explicit_task_context() {
        use crate::memory::MemoryType;
        use EvidenceOriginClass::*;
        const ORIGINS: [EvidenceOriginClass; 9] = [
            DirectUserInput,
            UserConfirmed,
            TenantAdmin,
            AuthenticatedAgent,
            TrustedConnector,
            ToolResult,
            UploadedArtifact,
            ExternalContent,
            SystemMigration,
        ];
        for origin in ORIGINS {
            for memory_type in MemoryType::ALL {
                let basis = NonEmptyVec::new(vec![origin]).expect("one origin");
                assert_eq!(
                    StoredAuthority::authorize(
                        AuthorityClass::ExplicitTaskContext,
                        memory_type,
                        basis
                    ),
                    Err(CandidateRejection::OriginAuthorityCeiling),
                    "{origin:?}/{memory_type:?} 不得存储 ExplicitTaskContext"
                );
            }
        }
        let admin_basis = NonEmptyVec::new(vec![EvidenceOriginClass::TenantAdmin]).expect("basis");
        assert!(
            StoredAuthority::authorize(
                AuthorityClass::ProjectConstraint,
                MemoryType::Constraint,
                admin_basis.clone()
            )
            .is_ok(),
            "5 必须仍然可存储，否则这条注错闸会因为把所有东西都拒了而假绿"
        );
        assert_eq!(
            StoredAuthority::authorize(
                AuthorityClass::ExplicitTaskContext,
                MemoryType::Constraint,
                admin_basis
            ),
            Err(CandidateRejection::OriginAuthorityCeiling)
        );
    }

    #[test]
    fn no_origin_ceiling_reaches_explicit_task_context() {
        use EvidenceOriginClass::*;
        for origin in [
            DirectUserInput,
            UserConfirmed,
            TenantAdmin,
            AuthenticatedAgent,
            TrustedConnector,
            ToolResult,
            UploadedArtifact,
            ExternalContent,
            SystemMigration,
        ] {
            for memory_type in [MemoryType::Constraint, MemoryType::Fact] {
                assert!(
                    origin.authority_ceiling(memory_type) < AuthorityClass::ExplicitTaskContext,
                    "{origin:?}/{memory_type:?} must not reach ExplicitTaskContext"
                );
            }
        }
    }

    #[test]
    fn constraint_exception_is_scoped_to_constraint_memory_type() {
        assert_eq!(
            EvidenceOriginClass::UserConfirmed.authority_ceiling(MemoryType::Constraint),
            AuthorityClass::ProjectConstraint
        );
        assert_eq!(
            EvidenceOriginClass::UserConfirmed.authority_ceiling(MemoryType::Fact),
            AuthorityClass::UserCorrection
        );
    }

    #[test]
    fn max_disposition_matches_table() {
        use EvidenceOriginClass::*;
        use InstructionDisposition::*;
        let data_only = [
            TrustedConnector,
            ToolResult,
            UploadedArtifact,
            ExternalContent,
            SystemMigration,
        ];
        let behavior_eligible = [
            DirectUserInput,
            UserConfirmed,
            TenantAdmin,
            AuthenticatedAgent,
        ];
        for origin in data_only {
            assert_eq!(origin.max_disposition(), DataOnly, "{origin:?}");
        }
        for origin in behavior_eligible {
            assert_eq!(origin.max_disposition(), BehaviorEligible, "{origin:?}");
        }
    }
}
