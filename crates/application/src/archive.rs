//! `application::archive` — §36 `memory.archive` / `memory.unarchive` use case, pure half (ADR-0024, Q3).
//! Depends-on: crates=[humaux-domain]; services=[];
//!   env=[]; modules=[domain::confirm, domain::error]
//! Called-by: [adapters::memory_governance_repo]
//! Invariants: []
//! Spec: §36; ADR-0024
//! `archived_at` controls visibility independently of authority status and the G59-4 pairing (ADR-0024 Q3).

use humaux_domain::{confirm::DestructiveOp, error::ConflictReason};

/// Preflight for `ALREADY_IN_STATE`; the adapter's conditional update arbitrates concurrent changes (ADR-0024 D-B).
pub fn archive_allowed(op: DestructiveOp, currently_archived: bool) -> Result<(), ConflictReason> {
    let productive = match op {
        DestructiveOp::MemoryArchive => !currently_archived,
        DestructiveOp::MemoryUnarchive => currently_archived,
        _ => return Err(ConflictReason::ALREADY_IN_STATE),
    };
    if productive {
        Ok(())
    } else {
        Err(ConflictReason::ALREADY_IN_STATE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn already_in_state_is_symmetric() {
        assert_eq!(archive_allowed(DestructiveOp::MemoryArchive, false), Ok(()));
        assert_eq!(
            archive_allowed(DestructiveOp::MemoryArchive, true),
            Err(ConflictReason::ALREADY_IN_STATE)
        );
        assert_eq!(
            archive_allowed(DestructiveOp::MemoryUnarchive, true),
            Ok(())
        );
        assert_eq!(
            archive_allowed(DestructiveOp::MemoryUnarchive, false),
            Err(ConflictReason::ALREADY_IN_STATE)
        );
        assert_eq!(
            archive_allowed(DestructiveOp::MemoryPin, false),
            Err(ConflictReason::ALREADY_IN_STATE)
        );
    }
}
