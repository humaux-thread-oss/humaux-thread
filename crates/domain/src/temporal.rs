//! `domain::temporal` — the sole entry point for reading a Memory row's seven timestamp fields (§9).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [tests]
//! Invariants: []
//! Spec: Baseline §9; §9.1
//!
//! A decorative-column failure requires a keep-or-drop ruling in `docs/decisions/columns.md` (§9.1).

use std::time::SystemTime;

/// §9 makes the time fields crate-private so retrieval uses [`rank_time`] and [`visible_at`].
///
/// ```rust,compile_fail
/// // §9: reading a `MemoryTimes` field from outside `humaux-domain` must not compile.
/// let times = humaux_domain::temporal::MemoryTimes::new(
///     std::time::SystemTime::now(),
///     std::time::SystemTime::now(),
///     None,
///     None,
///     std::time::SystemTime::now(),
///     std::time::SystemTime::now(),
///     None,
/// );
/// let _ = times.occurred_at; // error[E0616]: field `occurred_at` of struct `MemoryTimes` is private
/// ```
// §9 keeps `observed_at`, `created_at`, and `updated_at` out of retrieval ranking and filtering.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct MemoryTimes {
    pub(crate) occurred_at: SystemTime,
    pub(crate) observed_at: SystemTime,
    pub(crate) effective_from: Option<SystemTime>,
    pub(crate) effective_to: Option<SystemTime>,
    pub(crate) created_at: SystemTime,
    pub(crate) updated_at: SystemTime,
    pub(crate) superseded_at: Option<SystemTime>,
}

impl MemoryTimes {
    #[allow(clippy::too_many_arguments)] // §9 freezes exactly these seven fields, no fewer.
    pub fn new(
        occurred_at: SystemTime,
        observed_at: SystemTime,
        effective_from: Option<SystemTime>,
        effective_to: Option<SystemTime>,
        created_at: SystemTime,
        updated_at: SystemTime,
        superseded_at: Option<SystemTime>,
    ) -> Self {
        Self {
            occurred_at,
            observed_at,
            effective_from,
            effective_to,
            created_at,
            updated_at,
            superseded_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RankInstant(SystemTime);

/// `occurred_at` is the sole ranking and `since`/`until` input (§9).
pub fn rank_time(row: &MemoryTimes) -> RankInstant {
    RankInstant(row.occurred_at)
}

/// §9 limits effective bounds to state, fact, and decision rows via the database CHECK.
pub fn visible_at(row: &MemoryTimes, as_of: SystemTime) -> bool {
    if let Some(superseded_at) = row.superseded_at
        && superseded_at <= as_of
    {
        return false;
    }
    if let Some(effective_from) = row.effective_from
        && as_of < effective_from
    {
        return false;
    }
    if let Some(effective_to) = row.effective_to
        && as_of >= effective_to
    {
        return false;
    }
    true
}
