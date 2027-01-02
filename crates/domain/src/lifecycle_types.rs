//! `domain::lifecycle_types` — shared lifecycle identifiers (§49) and subject kinds (§6.1.3, ADR-0078).
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [adapters::graph_snapshot_repo, adapters::relation_repo, application::graph_snapshot_job, consolidation-worker::graph_job, domain::context::budget_views, domain::relation, tests]
//! Invariants: [§49 UUIDv7 mint and parse, §78.2 closed-set subject kinds, 0349/0350 labels, 0371 resolution/mention labels, and 0372 bi-temporal labels]
//! Spec: Baseline §6.1.3; §49; §59; §78.2; ADR-0130
//! §59 freezes the seven scope ids in `domain::ids`; lifecycle and subject ids live on separate axes.

use crate::error::ErrorCode;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemoryId(pub Uuid);

impl MemoryId {
    // §49 requires explicit minting; `Default` would silently allocate a fresh id.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn parse(s: &str) -> Result<Self, ErrorCode> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput)
    }
}

/// §59.1 I1 orders `MemoryId` for adjudication; Evidence ids have no such ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidenceId(pub Uuid);

impl EvidenceId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn parse(s: &str) -> Result<Self, ErrorCode> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubjectId(pub Uuid);

#[allow(clippy::new_without_default)]
impl SubjectId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn parse(s: &str) -> Result<Self, ErrorCode> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|_| ErrorCode::InvalidInput)
    }
}

/// ADR-0078 D-B keeps provisional subject kinds outside the expand-only database vocabulary until accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectKind {
    Person,
    Organisation,
    Business,
    Brand,
    /// A product line is a product related to its members by `PART_OF` (ADR-0078 D-B).
    Product,
    /// A website's domain is a locator; its identity is independent (ADR-0078 D-B).
    Website,
    Document,
}

impl SubjectKind {
    pub const ALL: [Self; 7] = [
        Self::Person,
        Self::Organisation,
        Self::Business,
        Self::Brand,
        Self::Product,
        Self::Website,
        Self::Document,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Person => "PERSON",
            Self::Organisation => "ORGANISATION",
            Self::Business => "BUSINESS",
            Self::Brand => "BRAND",
            Self::Product => "PRODUCT",
            Self::Website => "WEBSITE",
            Self::Document => "DOCUMENT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// `private.upload_sessions.state` (migration 0349).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadSessionState {
    Pending,
    Accepted,
    Processing,
    Published,
    PartialAccepted,
    Waiting,
    Rejected,
    Expired,
}

impl UploadSessionState {
    pub const ALL: [Self; 8] = [
        Self::Pending,
        Self::Accepted,
        Self::Processing,
        Self::Published,
        Self::PartialAccepted,
        Self::Waiting,
        Self::Rejected,
        Self::Expired,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Accepted => "ACCEPTED",
            Self::Processing => "PROCESSING",
            Self::Published => "PUBLISHED",
            Self::PartialAccepted => "PARTIAL_ACCEPTED",
            Self::Waiting => "WAITING",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED",
        }
    }
}

/// `private.upload_sessions.media_kind` (migration 0349). Labels match [`crate::source::UploadMediaKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadSessionMediaKind {
    Image,
    Pdf,
    Docx,
    Pptx,
    Xlsx,
    Email,
    Audio,
    Zip,
    Markdown,
    Text,
}

impl UploadSessionMediaKind {
    pub const ALL: [Self; 10] = [
        Self::Image,
        Self::Pdf,
        Self::Docx,
        Self::Pptx,
        Self::Xlsx,
        Self::Email,
        Self::Audio,
        Self::Zip,
        Self::Markdown,
        Self::Text,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "IMAGE",
            Self::Pdf => "PDF",
            Self::Docx => "DOCX",
            Self::Pptx => "PPTX",
            Self::Xlsx => "XLSX",
            Self::Email => "EMAIL",
            Self::Audio => "AUDIO",
            Self::Zip => "ZIP",
            Self::Markdown => "MARKDOWN",
            Self::Text => "TEXT",
        }
    }
}

/// `private.upload_sessions.visibility_class` (migration 0349). Labels match [`crate::vocab::VisibilityClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadSessionVisibilityClass {
    UserPrivate,
    WorkspaceShared,
    TenantShared,
}

impl UploadSessionVisibilityClass {
    pub const ALL: [Self; 3] = [Self::UserPrivate, Self::WorkspaceShared, Self::TenantShared];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserPrivate => "USER_PRIVATE",
            Self::WorkspaceShared => "WORKSPACE_SHARED",
            Self::TenantShared => "TENANT_SHARED",
        }
    }
}

/// `control.reasoning_capability_probes.modality` (migration 0349).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningProbeModality {
    Image,
    Pdf,
    Audio,
}

impl ReasoningProbeModality {
    pub const ALL: [Self; 3] = [Self::Image, Self::Pdf, Self::Audio];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "IMAGE",
            Self::Pdf => "PDF",
            Self::Audio => "AUDIO",
        }
    }
}

/// `control.reasoning_capability_probes.level` (migration 0349).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningProbeLevel {
    Documented,
    Probed,
    LimitChecked,
}

impl ReasoningProbeLevel {
    pub const ALL: [Self; 3] = [Self::Documented, Self::Probed, Self::LimitChecked];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Documented => "DOCUMENTED",
            Self::Probed => "PROBED",
            Self::LimitChecked => "LIMIT_CHECKED",
        }
    }
}

/// `control.reasoning_capability_probes.result` (migration 0349).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningProbeResult {
    Ok,
    Unsupported,
    Unknown,
}

impl ReasoningProbeResult {
    pub const ALL: [Self; 3] = [Self::Ok, Self::Unsupported, Self::Unknown];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Unsupported => "UNSUPPORTED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// `control.quota_leases.kind` (migration 0350).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLeaseKind {
    Period,
    Batch,
}

impl QuotaLeaseKind {
    pub const ALL: [Self; 2] = [Self::Period, Self::Batch];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Period => "PERIOD",
            Self::Batch => "BATCH",
        }
    }
}

/// `control.quota_leases.state` (migration 0350).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLeaseState {
    Active,
    Sealed,
    Settled,
}

impl QuotaLeaseState {
    pub const ALL: [Self; 3] = [Self::Active, Self::Sealed, Self::Settled];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Sealed => "SEALED",
            Self::Settled => "SETTLED",
        }
    }
}

/// `control.partition_registry.table_key` after migration 0350 added `USAGE_JOURNAL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionRegistryKey {
    ModelCallLedger,
    StageRuns,
    Messages,
    MaintenanceReceipts,
    Events,
    AuditEvents,
    RetrievalQueryLog,
    UsageJournal,
}

impl PartitionRegistryKey {
    pub const ALL: [Self; 8] = [
        Self::ModelCallLedger,
        Self::StageRuns,
        Self::Messages,
        Self::MaintenanceReceipts,
        Self::Events,
        Self::AuditEvents,
        Self::RetrievalQueryLog,
        Self::UsageJournal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModelCallLedger => "MODEL_CALL_LEDGER",
            Self::StageRuns => "STAGE_RUNS",
            Self::Messages => "MESSAGES",
            Self::MaintenanceReceipts => "MAINTENANCE_RECEIPTS",
            Self::Events => "EVENTS",
            Self::AuditEvents => "AUDIT_EVENTS",
            Self::RetrievalQueryLog => "RETRIEVAL_QUERY_LOG",
            Self::UsageJournal => "USAGE_JOURNAL",
        }
    }
}

/// `private.subject_resolution_events.event_kind` (migration 0371, ADR-0145 D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectResolutionEventKind {
    Merge,
    Unmerge,
    KeyLink,
    AliasAdd,
}

impl SubjectResolutionEventKind {
    pub const ALL: [Self; 4] = [Self::Merge, Self::Unmerge, Self::KeyLink, Self::AliasAdd];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "MERGE",
            Self::Unmerge => "UNMERGE",
            Self::KeyLink => "KEY_LINK",
            Self::AliasAdd => "ALIAS_ADD",
        }
    }
}

/// `private.evidence_mentions.resolution_status` (migration 0371, ADR-0145 D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceMentionStatus {
    Resolved,
    Unresolved,
    NoEntity,
    Failed,
}

impl EvidenceMentionStatus {
    pub const ALL: [Self; 4] = [
        Self::Resolved,
        Self::Unresolved,
        Self::NoEntity,
        Self::Failed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "RESOLVED",
            Self::Unresolved => "UNRESOLVED",
            Self::NoEntity => "NO_ENTITY",
            Self::Failed => "FAILED",
        }
    }
}

/// `private.relation_predicates.time_mode` (migration 0372, ADR-0145 D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationTimeMode {
    Temporal,
    UnknownAllowed,
    Atemporal,
}

impl RelationTimeMode {
    pub const ALL: [Self; 3] = [Self::Temporal, Self::UnknownAllowed, Self::Atemporal];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Temporal => "TEMPORAL",
            Self::UnknownAllowed => "UNKNOWN_ALLOWED",
            Self::Atemporal => "ATEMPORAL",
        }
    }
}

/// `private.assertion_contexts.context_kind` (migration 0372, ADR-0145 D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionContextKind {
    TenantGlobal,
    Workspace,
    Project,
}

impl AssertionContextKind {
    pub const ALL: [Self; 3] = [Self::TenantGlobal, Self::Workspace, Self::Project];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TenantGlobal => "TENANT_GLOBAL",
            Self::Workspace => "WORKSPACE",
            Self::Project => "PROJECT",
        }
    }
}

/// `private.assertion_conflict_events.relation_pair` (migration 0372, ADR-0145 D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationPairWire {
    ProjectTask,
    ProjectSubject,
    SubjectSubject,
}

impl RelationPairWire {
    pub const ALL: [Self; 3] = [
        Self::ProjectTask,
        Self::ProjectSubject,
        Self::SubjectSubject,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProjectTask => "PROJECT_TASK",
            Self::ProjectSubject => "PROJECT_SUBJECT",
            Self::SubjectSubject => "SUBJECT_SUBJECT",
        }
    }
}

/// `private.assertion_conflict_events.conflict_kind` (migration 0372, ADR-0145 D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionConflictKind {
    StructuralBlocked,
    SemanticOpen,
}

impl AssertionConflictKind {
    pub const ALL: [Self; 2] = [Self::StructuralBlocked, Self::SemanticOpen];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StructuralBlocked => "STRUCTURAL_BLOCKED",
            Self::SemanticOpen => "SEMANTIC_OPEN",
        }
    }
}

/// `private.assertion_conflict_events.resolution_status` (migration 0372, ADR-0145 D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionConflictStatus {
    Open,
    ResolvedByRule,
    ResolvedByUser,
    Dismissed,
}

impl AssertionConflictStatus {
    pub const ALL: [Self; 4] = [
        Self::Open,
        Self::ResolvedByRule,
        Self::ResolvedByUser,
        Self::Dismissed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::ResolvedByRule => "RESOLVED_BY_RULE",
            Self::ResolvedByUser => "RESOLVED_BY_USER",
            Self::Dismissed => "DISMISSED",
        }
    }
}

/// `private.graph_snapshots.scope_kind` (migration 0373, ADR-0147).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphSnapshotScopeKind {
    User,
    Workspace,
}

impl GraphSnapshotScopeKind {
    pub const ALL: [Self; 2] = [Self::User, Self::Workspace];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "USER",
            Self::Workspace => "WORKSPACE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// `private.graph_snapshots.completeness` (migration 0373, ADR-0147).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphSnapshotCompleteness {
    Complete,
    Capped,
    Incomplete,
}

impl GraphSnapshotCompleteness {
    pub const ALL: [Self; 3] = [Self::Complete, Self::Capped, Self::Incomplete];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Capped => "CAPPED",
            Self::Incomplete => "INCOMPLETE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// `private.graph_snapshots.state` (migration 0373, ADR-0147).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphSnapshotState {
    Building,
    Ready,
    Stale,
}

impl GraphSnapshotState {
    pub const ALL: [Self; 3] = [Self::Building, Self::Ready, Self::Stale];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Building => "BUILDING",
            Self::Ready => "READY",
            Self::Stale => "STALE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// `private.graph_community_members.member_kind` (migration 0373, ADR-0147).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphCommunityMemberKind {
    Memory,
    Subject,
    Project,
    Task,
}

impl GraphCommunityMemberKind {
    pub const ALL: [Self; 4] = [Self::Memory, Self::Subject, Self::Project, Self::Task];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "MEMORY",
            Self::Subject => "SUBJECT",
            Self::Project => "PROJECT",
            Self::Task => "TASK",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_kind_self_mapping_keeps_the_seven_database_labels() {
        let labels: Vec<_> = SubjectKind::ALL.iter().map(|kind| kind.as_str()).collect();
        assert_eq!(
            labels,
            [
                "PERSON",
                "ORGANISATION",
                "BUSINESS",
                "BRAND",
                "PRODUCT",
                "WEBSITE",
                "DOCUMENT"
            ]
        );
        for kind in SubjectKind::ALL {
            assert_eq!(SubjectKind::parse(kind.as_str()), Some(kind));
        }
    }

    fn assert_labels<T: Copy>(all: &[T], label: impl Fn(T) -> &'static str, expected: &[&str]) {
        let got: Vec<_> = all.iter().copied().map(label).collect();
        assert_eq!(got, expected);
        let unique: std::collections::BTreeSet<_> = got.iter().copied().collect();
        assert_eq!(unique.len(), expected.len());
    }

    #[test]
    fn migration_0349_and_0350_closed_sets_keep_distinct_database_labels() {
        assert_labels(
            &UploadSessionState::ALL,
            UploadSessionState::as_str,
            &[
                "PENDING",
                "ACCEPTED",
                "PROCESSING",
                "PUBLISHED",
                "PARTIAL_ACCEPTED",
                "WAITING",
                "REJECTED",
                "EXPIRED",
            ],
        );
        assert_labels(
            &UploadSessionMediaKind::ALL,
            UploadSessionMediaKind::as_str,
            &[
                "IMAGE", "PDF", "DOCX", "PPTX", "XLSX", "EMAIL", "AUDIO", "ZIP", "MARKDOWN", "TEXT",
            ],
        );
        assert_labels(
            &UploadSessionVisibilityClass::ALL,
            UploadSessionVisibilityClass::as_str,
            &["USER_PRIVATE", "WORKSPACE_SHARED", "TENANT_SHARED"],
        );
        assert_labels(
            &ReasoningProbeModality::ALL,
            ReasoningProbeModality::as_str,
            &["IMAGE", "PDF", "AUDIO"],
        );
        assert_labels(
            &ReasoningProbeLevel::ALL,
            ReasoningProbeLevel::as_str,
            &["DOCUMENTED", "PROBED", "LIMIT_CHECKED"],
        );
        assert_labels(
            &ReasoningProbeResult::ALL,
            ReasoningProbeResult::as_str,
            &["OK", "UNSUPPORTED", "UNKNOWN"],
        );
        assert_labels(
            &QuotaLeaseKind::ALL,
            QuotaLeaseKind::as_str,
            &["PERIOD", "BATCH"],
        );
        assert_labels(
            &QuotaLeaseState::ALL,
            QuotaLeaseState::as_str,
            &["ACTIVE", "SEALED", "SETTLED"],
        );
        assert_labels(
            &PartitionRegistryKey::ALL,
            PartitionRegistryKey::as_str,
            &[
                "MODEL_CALL_LEDGER",
                "STAGE_RUNS",
                "MESSAGES",
                "MAINTENANCE_RECEIPTS",
                "EVENTS",
                "AUDIT_EVENTS",
                "RETRIEVAL_QUERY_LOG",
                "USAGE_JOURNAL",
            ],
        );
    }

    #[test]
    fn migration_0371_and_0372_closed_sets_keep_distinct_database_labels() {
        assert_labels(
            &SubjectResolutionEventKind::ALL,
            SubjectResolutionEventKind::as_str,
            &["MERGE", "UNMERGE", "KEY_LINK", "ALIAS_ADD"],
        );
        assert_labels(
            &EvidenceMentionStatus::ALL,
            EvidenceMentionStatus::as_str,
            &["RESOLVED", "UNRESOLVED", "NO_ENTITY", "FAILED"],
        );
        assert_labels(
            &RelationTimeMode::ALL,
            RelationTimeMode::as_str,
            &["TEMPORAL", "UNKNOWN_ALLOWED", "ATEMPORAL"],
        );
        assert_labels(
            &AssertionContextKind::ALL,
            AssertionContextKind::as_str,
            &["TENANT_GLOBAL", "WORKSPACE", "PROJECT"],
        );
        assert_labels(
            &RelationPairWire::ALL,
            RelationPairWire::as_str,
            &["PROJECT_TASK", "PROJECT_SUBJECT", "SUBJECT_SUBJECT"],
        );
        assert_labels(
            &AssertionConflictKind::ALL,
            AssertionConflictKind::as_str,
            &["STRUCTURAL_BLOCKED", "SEMANTIC_OPEN"],
        );
        assert_labels(
            &AssertionConflictStatus::ALL,
            AssertionConflictStatus::as_str,
            &["OPEN", "RESOLVED_BY_RULE", "RESOLVED_BY_USER", "DISMISSED"],
        );
    }

    #[test]
    fn migration_0373_closed_sets_keep_distinct_database_labels() {
        assert_labels(
            &GraphSnapshotScopeKind::ALL,
            GraphSnapshotScopeKind::as_str,
            &["USER", "WORKSPACE"],
        );
        assert_labels(
            &GraphSnapshotCompleteness::ALL,
            GraphSnapshotCompleteness::as_str,
            &["COMPLETE", "CAPPED", "INCOMPLETE"],
        );
        assert_labels(
            &GraphSnapshotState::ALL,
            GraphSnapshotState::as_str,
            &["BUILDING", "READY", "STALE"],
        );
        assert_labels(
            &GraphCommunityMemberKind::ALL,
            GraphCommunityMemberKind::as_str,
            &["MEMORY", "SUBJECT", "PROJECT", "TASK"],
        );
        for kind in GraphSnapshotScopeKind::ALL {
            assert_eq!(GraphSnapshotScopeKind::parse(kind.as_str()), Some(kind));
        }
        for kind in GraphSnapshotCompleteness::ALL {
            assert_eq!(GraphSnapshotCompleteness::parse(kind.as_str()), Some(kind));
        }
        for kind in GraphSnapshotState::ALL {
            assert_eq!(GraphSnapshotState::parse(kind.as_str()), Some(kind));
        }
        for kind in GraphCommunityMemberKind::ALL {
            assert_eq!(GraphCommunityMemberKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(GraphSnapshotScopeKind::parse("TENANT"), None);
        assert_eq!(GraphSnapshotState::parse("FAILED"), None);
    }
}
