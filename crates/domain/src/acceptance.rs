//! `domain::acceptance` — ADR-0106 gate vector, server-derived verifier, and acceptance receipts.
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[domain::error, domain::evidence, domain::ids]
//! Called-by: [adapters::coord_acceptance_repo, application::coordination, gateway::acceptance, tests]
//! Invariants: [verifier_for_origin is the sole origin-to-verifier map; WAIVED is not an AcceptanceResult and never
//!   renders as PASS; only AGENT_CHECK may take result and criterion from the caller; AUTOMATED_TEST stays PENDING
//!   without a trusted CI read-back unless USER confirms a manifest; task_complete and handoff are not acceptance]
//! Spec: ADR-0106 D-A; ADR-0106 D-C; ADR-0106 D-D; ADR-0106 D-E; ADR-0080 D-C; ADR-0143 §3

use uuid::Uuid;

use crate::error::ErrorCode;
use crate::evidence::EvidenceOriginClass;
use crate::ids::TaskId;

/// ADR-0080 D-C / ADR-0106 D-C: the Evidence origin closed set, reused rather than copied.
pub type EvidenceOrigin = EvidenceOriginClass;

/// ADR-0106 U2: no trusted CI read-back connector exists yet.
pub const CI_READBACK_AVAILABLE: bool = false;

/// ADR-0106 D-A gate vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKind {
    /// Structure gate, about E1.
    Structure,
    /// Usability gate, about E2.
    Usability,
    /// Automated test gate, about E3.
    AutomatedTest,
    /// Independent review gate, about E4.
    IndependentReview,
    /// Final acceptance gate.
    Acceptance,
}

impl GateKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Structure,
        Self::Usability,
        Self::AutomatedTest,
        Self::IndependentReview,
        Self::Acceptance,
    ];

    /// Stable DB CHECK label (§78.2).
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Structure => "STRUCTURE",
            Self::Usability => "USABILITY",
            Self::AutomatedTest => "AUTOMATED_TEST",
            Self::IndependentReview => "INDEPENDENT_REVIEW",
            Self::Acceptance => "ACCEPTANCE",
        }
    }

    /// A DB value outside the closed set is never a default.
    pub fn from_db_str(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.as_db_str() == value)
    }
}

/// ADR-0080 D-C verifier closed set. Derived from Evidence origin; never caller-supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierKind {
    /// Trusted CI read-back.
    Ci,
    /// Direct user input or user confirmation.
    User,
    /// Agent self-check.
    AgentCheck,
    /// External metric connector.
    ExternalMetric,
}

impl VerifierKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Ci, Self::User, Self::AgentCheck, Self::ExternalMetric];

    /// Stable DB CHECK label (§78.2).
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Ci => "CI",
            Self::User => "USER",
            Self::AgentCheck => "AGENT_CHECK",
            Self::ExternalMetric => "EXTERNAL_METRIC",
        }
    }

    /// A DB value outside the closed set is never a default.
    pub fn from_db_str(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.as_db_str() == value)
    }
}

/// ADR-0080 D-C / 0370 result closed set. WAIVED is absent and never maps to PASS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceResult {
    /// Gate passed.
    Pass,
    /// Gate failed.
    Fail,
    /// Outcome not yet known.
    Pending,
    /// Outcome cannot be established.
    Unknown,
}

impl AcceptanceResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Pass, Self::Fail, Self::Pending, Self::Unknown];

    /// Stable DB CHECK label (§78.2).
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Pending => "PENDING",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// A DB value outside the closed set is never a default. WAIVED is not a result.
    pub fn from_db_str(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.as_db_str() == value)
    }
}

/// 0370 candidate member roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberRole {
    /// Input member.
    Input,
    /// Contributor member.
    Contributor,
    /// Output member.
    Output,
    /// Child member.
    Child,
}

impl MemberRole {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Input, Self::Contributor, Self::Output, Self::Child];

    /// Stable DB CHECK label (§78.2).
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Input => "INPUT",
            Self::Contributor => "CONTRIBUTOR",
            Self::Output => "OUTPUT",
            Self::Child => "CHILD",
        }
    }

    /// A DB value outside the closed set is never a default.
    pub fn from_db_str(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.as_db_str() == value)
    }
}

/// ADR-0080 D-C: one closed map from Evidence origin to verifier.
pub const fn verifier_for_origin(origin: EvidenceOrigin) -> VerifierKind {
    match origin {
        EvidenceOriginClass::DirectUserInput | EvidenceOriginClass::UserConfirmed => {
            VerifierKind::User
        }
        EvidenceOriginClass::TrustedConnector => VerifierKind::Ci,
        EvidenceOriginClass::TenantAdmin
        | EvidenceOriginClass::AuthenticatedAgent
        | EvidenceOriginClass::ToolResult
        | EvidenceOriginClass::UploadedArtifact
        | EvidenceOriginClass::ExternalContent
        | EvidenceOriginClass::SystemMigration => VerifierKind::AgentCheck,
    }
}

/// Parse a stored origin label into the sole Evidence origin closed set.
pub fn evidence_origin_from_db(value: &str) -> Option<EvidenceOrigin> {
    match value {
        "DirectUserInput" => Some(EvidenceOriginClass::DirectUserInput),
        "UserConfirmed" => Some(EvidenceOriginClass::UserConfirmed),
        "TenantAdmin" => Some(EvidenceOriginClass::TenantAdmin),
        "AuthenticatedAgent" => Some(EvidenceOriginClass::AuthenticatedAgent),
        "TrustedConnector" => Some(EvidenceOriginClass::TrustedConnector),
        "ToolResult" => Some(EvidenceOriginClass::ToolResult),
        "UploadedArtifact" => Some(EvidenceOriginClass::UploadedArtifact),
        "ExternalContent" => Some(EvidenceOriginClass::ExternalContent),
        "SystemMigration" => Some(EvidenceOriginClass::SystemMigration),
        _ => None,
    }
}

/// Stable DB label for an Evidence origin.
pub const fn evidence_origin_as_db(origin: EvidenceOrigin) -> &'static str {
    match origin {
        EvidenceOriginClass::DirectUserInput => "DirectUserInput",
        EvidenceOriginClass::UserConfirmed => "UserConfirmed",
        EvidenceOriginClass::TenantAdmin => "TenantAdmin",
        EvidenceOriginClass::AuthenticatedAgent => "AuthenticatedAgent",
        EvidenceOriginClass::TrustedConnector => "TrustedConnector",
        EvidenceOriginClass::ToolResult => "ToolResult",
        EvidenceOriginClass::UploadedArtifact => "UploadedArtifact",
        EvidenceOriginClass::ExternalContent => "ExternalContent",
        EvidenceOriginClass::SystemMigration => "SystemMigration",
    }
}

/// One sealed candidate member used for the INDEPENDENT_REVIEW lineage check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateMember {
    /// INPUT / CONTRIBUTOR / OUTPUT / CHILD.
    pub role: MemberRole,
    /// Instance that played the role.
    pub instance_id: Uuid,
    /// Spawn parent, if any.
    pub parent_instance_id: Option<Uuid>,
}

/// Caller command for `coordinate.record_acceptance`. `client_verifier` is never trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAcceptanceCommand {
    /// Task that owns the sealed candidate.
    pub task_id: TaskId,
    /// Sealed candidate.
    pub candidate_id: Uuid,
    /// Run that produced the candidate.
    pub task_run_id: Uuid,
    /// Gate being recorded.
    pub gate_kind: GateKind,
    /// Evidence whose origin derives the verifier.
    pub evidence_id: Uuid,
    /// Receipt commit, bound to the candidate head SHA.
    pub receipt_head_sha: String,
    /// Receipt environment.
    pub receipt_environment: String,
    /// Receipt attempt, starting at 1.
    pub receipt_attempt: i32,
    /// Criterion id. AGENT_CHECK may supply it; other verifiers still persist the bound criterion.
    pub criterion_id: String,
    /// Criterion version.
    pub criterion_version: String,
    /// Caller result. Honoured only for AGENT_CHECK, or USER manifest confirmation.
    pub client_result: Option<AcceptanceResult>,
    /// Caller verifier. Any value that differs from the derived verifier is rejected.
    pub client_verifier: Option<VerifierKind>,
    /// Reviewer instance for INDEPENDENT_REVIEW.
    pub reviewer_instance_id: Option<Uuid>,
}

/// Server-resolved acceptance fields written to `private.run_acceptances`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAcceptance {
    /// Derived verifier.
    pub verifier: VerifierKind,
    /// Derived or AGENT_CHECK result.
    pub result: AcceptanceResult,
    /// Bound criterion id.
    pub criterion_id: String,
    /// Bound criterion version.
    pub criterion_version: String,
}

/// Receipt returned after the atomic write, including idempotent replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceReceipt {
    /// Stored acceptance id.
    pub acceptance_id: Uuid,
    /// Task.
    pub task_id: TaskId,
    /// Candidate.
    pub candidate_id: Uuid,
    /// Gate.
    pub gate_kind: GateKind,
    /// Derived verifier.
    pub verifier_kind: VerifierKind,
    /// Evidence origin used to derive the verifier.
    pub evidence_origin: EvidenceOrigin,
    /// Stored result.
    pub result: AcceptanceResult,
    /// Bound head SHA.
    pub receipt_head_sha: String,
    /// Bound environment.
    pub receipt_environment: String,
    /// Bound attempt.
    pub receipt_attempt: i32,
    /// M15 job idempotency key written in the same transaction.
    pub job_idempotency_key: String,
}

/// Resolve verifier and result. A client-supplied verifier is never authoritative.
pub fn resolve_acceptance(
    command: &RecordAcceptanceCommand,
    origin: EvidenceOrigin,
) -> Result<ResolvedAcceptance, ErrorCode> {
    if command.criterion_id.is_empty()
        || command.criterion_id.len() > 256
        || command.criterion_version.is_empty()
        || command.criterion_version.len() > 64
        || command.receipt_attempt <= 0
        || command.receipt_environment.is_empty()
        || command.receipt_environment.len() > 128
        || !is_head_sha(&command.receipt_head_sha)
    {
        return Err(ErrorCode::InvalidInput);
    }
    let verifier = verifier_for_origin(origin);
    if command
        .client_verifier
        .is_some_and(|supplied| supplied != verifier)
    {
        return Err(ErrorCode::InvalidInput);
    }
    let result = resolve_result(command.gate_kind, verifier, command.client_result)?;
    Ok(ResolvedAcceptance {
        verifier,
        result,
        criterion_id: command.criterion_id.clone(),
        criterion_version: command.criterion_version.clone(),
    })
}

fn resolve_result(
    gate: GateKind,
    verifier: VerifierKind,
    client_result: Option<AcceptanceResult>,
) -> Result<AcceptanceResult, ErrorCode> {
    match verifier {
        VerifierKind::AgentCheck => {
            let claimed = client_result.ok_or(ErrorCode::InvalidInput)?;
            if gate == GateKind::AutomatedTest && claimed == AcceptanceResult::Pass {
                return Ok(AcceptanceResult::Pending);
            }
            Ok(claimed)
        }
        VerifierKind::User => client_result.ok_or(ErrorCode::InvalidInput),
        VerifierKind::Ci => {
            if gate == GateKind::AutomatedTest && !CI_READBACK_AVAILABLE {
                if client_result == Some(AcceptanceResult::Pass) {
                    return Err(ErrorCode::InvalidInput);
                }
                return Ok(AcceptanceResult::Pending);
            }
            client_result.ok_or(ErrorCode::InvalidInput)
        }
        VerifierKind::ExternalMetric => Ok(AcceptanceResult::Pending),
    }
}

/// True when `value` is a 40-character lowercase hex SHA.
pub fn is_head_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// ADR-0106 D-E: a reviewer is independent only when it is not a contributor, not a descendant of
/// any contributor, and not a self-review of a contributor instance.
pub fn reviewer_is_independent(reviewer: Uuid, members: &[CandidateMember]) -> bool {
    let mut blocked: Vec<Uuid> = members
        .iter()
        .filter(|member| member.role == MemberRole::Contributor)
        .map(|member| member.instance_id)
        .collect();
    if blocked.contains(&reviewer) {
        return false;
    }
    let mut grew = true;
    while grew {
        grew = false;
        for member in members {
            if member
                .parent_instance_id
                .is_some_and(|parent| blocked.contains(&parent))
                && !blocked.contains(&member.instance_id)
            {
                blocked.push(member.instance_id);
                grew = true;
            }
        }
    }
    !blocked.contains(&reviewer)
}

/// A later FAIL or a revoked row means a PASS no longer satisfies the candidate.
pub fn candidate_blocks_pass(results: &[(AcceptanceResult, bool)]) -> bool {
    results
        .iter()
        .any(|(result, revoked)| *revoked || *result == AcceptanceResult::Fail)
}

/// `task_complete` / `handoff` labels are not acceptance results.
pub fn complete_or_handoff_is_not_acceptance(label: &str) -> bool {
    AcceptanceResult::from_db_str(label).is_none()
        && GateKind::from_db_str(label).is_none()
        && matches!(label, "COMPLETED" | "HANDOFF" | "task_complete" | "handoff")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin_agent() -> EvidenceOrigin {
        EvidenceOriginClass::AuthenticatedAgent
    }

    fn command(gate: GateKind, result: Option<AcceptanceResult>) -> RecordAcceptanceCommand {
        RecordAcceptanceCommand {
            task_id: TaskId(Uuid::nil()),
            candidate_id: Uuid::nil(),
            task_run_id: Uuid::nil(),
            gate_kind: gate,
            evidence_id: Uuid::nil(),
            receipt_head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            receipt_environment: "ci".into(),
            receipt_attempt: 1,
            criterion_id: "structure".into(),
            criterion_version: "1".into(),
            client_result: result,
            client_verifier: None,
            reviewer_instance_id: None,
        }
    }

    #[test]
    fn waived_is_not_a_result_and_never_parses_as_pass() {
        assert!(AcceptanceResult::from_db_str("WAIVED").is_none());
        assert_ne!(
            AcceptanceResult::from_db_str("PASS"),
            AcceptanceResult::from_db_str("WAIVED")
        );
    }

    #[test]
    fn verifier_map_is_closed_over_every_origin() {
        assert_eq!(
            verifier_for_origin(EvidenceOriginClass::DirectUserInput),
            VerifierKind::User
        );
        assert_eq!(
            verifier_for_origin(EvidenceOriginClass::UserConfirmed),
            VerifierKind::User
        );
        assert_eq!(
            verifier_for_origin(EvidenceOriginClass::TrustedConnector),
            VerifierKind::Ci
        );
        for origin in [
            EvidenceOriginClass::TenantAdmin,
            EvidenceOriginClass::AuthenticatedAgent,
            EvidenceOriginClass::ToolResult,
            EvidenceOriginClass::UploadedArtifact,
            EvidenceOriginClass::ExternalContent,
            EvidenceOriginClass::SystemMigration,
        ] {
            assert_eq!(verifier_for_origin(origin), VerifierKind::AgentCheck);
        }
    }

    #[test]
    fn client_supplied_verifier_is_rejected() {
        let mut cmd = command(GateKind::Structure, Some(AcceptanceResult::Pass));
        cmd.client_verifier = Some(VerifierKind::Ci);
        assert_eq!(
            resolve_acceptance(&cmd, origin_agent()),
            Err(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn agent_automated_test_pass_downgrades_to_pending() {
        let cmd = command(GateKind::AutomatedTest, Some(AcceptanceResult::Pass));
        let resolved = resolve_acceptance(&cmd, origin_agent()).expect("agent check");
        assert_eq!(resolved.verifier, VerifierKind::AgentCheck);
        assert_eq!(resolved.result, AcceptanceResult::Pending);
    }

    #[test]
    fn user_manifest_confirmation_may_pass_automated_test() {
        let cmd = command(GateKind::AutomatedTest, Some(AcceptanceResult::Pass));
        let resolved =
            resolve_acceptance(&cmd, EvidenceOriginClass::DirectUserInput).expect("user");
        assert_eq!(resolved.verifier, VerifierKind::User);
        assert_eq!(resolved.result, AcceptanceResult::Pass);
    }

    #[test]
    fn ci_without_readback_cannot_pass() {
        let cmd = command(GateKind::AutomatedTest, Some(AcceptanceResult::Pass));
        assert_eq!(
            resolve_acceptance(&cmd, EvidenceOriginClass::TrustedConnector),
            Err(ErrorCode::InvalidInput)
        );
        let pending = command(GateKind::AutomatedTest, None);
        let resolved =
            resolve_acceptance(&pending, EvidenceOriginClass::TrustedConnector).expect("pending");
        assert_eq!(resolved.result, AcceptanceResult::Pending);
    }

    #[test]
    fn contributor_and_descendant_are_not_independent() {
        let contributor = Uuid::from_u128(1);
        let child = Uuid::from_u128(2);
        let grandchild = Uuid::from_u128(3);
        let independent = Uuid::from_u128(4);
        let members = [
            CandidateMember {
                role: MemberRole::Contributor,
                instance_id: contributor,
                parent_instance_id: None,
            },
            CandidateMember {
                role: MemberRole::Child,
                instance_id: child,
                parent_instance_id: Some(contributor),
            },
            CandidateMember {
                role: MemberRole::Child,
                instance_id: grandchild,
                parent_instance_id: Some(child),
            },
        ];
        assert!(!reviewer_is_independent(contributor, &members));
        assert!(!reviewer_is_independent(child, &members));
        assert!(!reviewer_is_independent(grandchild, &members));
        assert!(reviewer_is_independent(independent, &members));
    }

    #[test]
    fn late_fail_blocks_pass() {
        assert!(candidate_blocks_pass(&[(AcceptanceResult::Fail, false)]));
        assert!(candidate_blocks_pass(&[(AcceptanceResult::Pass, true)]));
        assert!(!candidate_blocks_pass(&[(AcceptanceResult::Pass, false)]));
    }

    #[test]
    fn task_complete_and_handoff_are_not_acceptance() {
        assert!(complete_or_handoff_is_not_acceptance("COMPLETED"));
        assert!(complete_or_handoff_is_not_acceptance("handoff"));
        assert!(!complete_or_handoff_is_not_acceptance("PASS"));
    }
}
