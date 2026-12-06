//! `domain::vocab` — shared cache, retrieval, visibility and moderation vocabulary (ADR-0131).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[domain::ids]
//! Called-by: [cache::bounded, gateway::cached_embedding, retrieval::request, telemetry::metrics]
//! Invariants: [closed variant sets and stable wire and database labels]
//! Spec: Baseline §6.1.1; §12; §41.2; §51; §78.2

use crate::ids::{UserId, WorkspaceId};

/// Cache instance names are a closed set for the `cache` metrics label (§41.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheName {
    EmbedQuery,
}

impl CacheName {
    pub const ALL: [Self; 1] = [Self::EmbedQuery];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmbedQuery => "embed_query",
        }
    }
}

/// Cache outcomes map to the `result` metrics label (§41.2, §51.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheResult {
    /// Joining an in-flight compute counts as a hit when its result is admitted (§51.3).
    Hit,
    Miss,
    /// A successful uncached compute counts as a bypass (§51.3).
    Bypass,
    Error,
}

impl CacheResult {
    pub const ALL: [Self; 4] = [Self::Hit, Self::Miss, Self::Bypass, Self::Error];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Bypass => "bypass",
            Self::Error => "error",
        }
    }
}

/// The `cause` labels mirror moka's removal causes (§41.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionCause {
    Expired,
    Explicit,
    Replaced,
    Size,
}

impl EvictionCause {
    pub const ALL: [Self; 4] = [Self::Expired, Self::Explicit, Self::Replaced, Self::Size];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Explicit => "explicit",
            Self::Replaced => "replaced",
            Self::Size => "size",
        }
    }
}

/// The `humaux_retrieval_requests_total` intent labels are closed to bound cardinality (§41.2, ADR-0061 D-A, ADR-0061 D-C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentKind {
    Text,
    Context,
    DirectGet,
    MemoryEnumerate,
}

impl IntentKind {
    pub const ALL: [Self; 4] = [
        Self::Text,
        Self::Context,
        Self::DirectGet,
        Self::MemoryEnumerate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Context => "context",
            Self::DirectGet => "direct_get",
            Self::MemoryEnumerate => "memory_enumerate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityClass {
    UserPrivate,
    WorkspaceShared,
    TenantShared,
}

/// The database CHECK validates class and ID shape (§48.0), and [`can_read`](crate::identity::can_read) requires the corresponding ID for user or workspace visibility (§6.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisibilityDescriptor {
    pub class: VisibilityClass,
    pub user_id: Option<UserId>,
    pub workspace_id: Option<WorkspaceId>,
}

/// Persisted moderation states represent quarantine and release withdrawal (§12, §13, DOD-053).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModerationState {
    PublicStaging,
    UnderReview,
    Supported,
    Quarantined,
    Revoked,
}

impl ModerationState {
    pub const ALL: [ModerationState; 5] = [
        ModerationState::PublicStaging,
        ModerationState::UnderReview,
        ModerationState::Supported,
        ModerationState::Quarantined,
        ModerationState::Revoked,
    ];

    /// Wire values match the `public.claims.moderation_state` CHECK (migration 0103, §78.2).
    pub const fn as_db_str(self) -> &'static str {
        match self {
            ModerationState::PublicStaging => "PUBLIC_STAGING",
            ModerationState::UnderReview => "UNDER_REVIEW",
            ModerationState::Supported => "SUPPORTED",
            ModerationState::Quarantined => "QUARANTINED",
            ModerationState::Revoked => "REVOKED",
        }
    }
}
