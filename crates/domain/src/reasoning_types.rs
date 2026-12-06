//! `domain::reasoning_types` — shared private-reasoning identifiers, SHA-256 digests, version counters, and closed purpose/call-kind enums (§11.2.1, §11.5, §11.8, §12.1, ADR-0130 D2).
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::structured_reasoning, application::private_reasoning]
//! Invariants: [§78.2 closed-set enums, no stringly-typed domain escape hatch]
//! Spec: §11.2.1; §11.5; §11.8; §12.1; §78.2; ADR-0130

use uuid::Uuid;

/// §11.2.1 scopes which user's key can process a request independently of who can see its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrivateReasoningDomainId(pub uuid::Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReasoningRouteBindingId(pub uuid::Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReasoningRouteBindingVersion(pub i64);

/// Only the resolver supplies the profile version for audit; the sealed request binds the route version (§11.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserReasoningProfileVersion(pub i64);

/// Retries retain this identity so a logical contribution call is counted once (§11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LogicalReasoningCallId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContributionReasoningCallKind {
    CoverageProbe,
    TypedAssessment,
}

impl ContributionReasoningCallKind {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::CoverageProbe => "COVERAGE_PROBE",
            Self::TypedAssessment => "TYPED_ASSESSMENT",
        }
    }
}

/// Stable call intent excludes route health, admission time, and provider wire serialization (§11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReasoningIntentSha256(pub [u8; 32]);

/// The manifest digest binds inference input without exposing the payload outside the sealed RPC (§11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentSha256(pub [u8; 32]);

/// §11.5 quota and audit accounting rely on the closed RPC purpose vocabulary (§59).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateReasoningPurpose {
    Distill,
    Consolidate,
    Vision,
    /// §12.1 runs de-identification before the exact-byte contribution gate.
    ContributionDeidentify,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderTraceRef(pub String);
