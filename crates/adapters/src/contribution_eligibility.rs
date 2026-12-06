//! `adapters::contribution_eligibility` — sole eligibility reader; applicability never a licence (ADR-0090 D-A, ADR-0096): the
//!   migration 0286 owns the predicate.
//! Depends-on: crates=[humaux-domain, sqlx]; services=[PostgreSQL(any) x=[private.contribution_eligibility]]; env=[];
//!   modules=[domain::authority, domain::error, domain::ids]
//! Called-by: [tests]
//! Invariants: [lives here, not in public-pool, because that crate may not name `private.` (G-M20-23b); only `role_private_worker`
//!   may execute the SQL predicate (the owner arm ignores session visibility, rv-394 P1); the Rust side holds
//!   no copy of the predicate or of the note-kind to unit-type map: both are SQL (`private.contribution_eligibility`,
//!   `private.contribution_unit_type`), and the verdict wire is the SQL text; the verdict set equals the literals the
//!   function returns (§78.2); a verdict string outside the set is `Internal` (the terminal `ErrorCode`, no new error enum)
//!   and never becomes `Eligible`; the tenant is the caller's session tenant, a mismatch is `Forbidden`, and a memory of
//!   another tenant reads `NotFound` like an absent id (no existence oracle); the call runs in the caller's transaction and
//!   writes nothing]
//! Spec: Baseline §12.1.1; §52; §78.2; ADR-0088 D-A; ADR-0090 D-A; ADR-0096 D-F

use humaux_domain::{authority::MemoryId, error::ErrorCode, ids::TenantId};
use sqlx::PgConnection;

/// ADR-0090 D-A: variants follow the SQL predicate's first-failure order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EligibilityVerdict {
    /// ADR-0090 D-A: absent and cross-tenant memories share one verdict to hide existence.
    NotFound,
    NotActive,
    KindNotMapped,
    NoNotice,
    CategoryNotInNotice,
    /// ADR-0090 D-A: an empty Evidence closure fails closed.
    NoEvidence,
    EvidenceDeleted,
    /// ADR-0090 D-A: class above INTERNAL or unknown in the caller's session.
    DataClass,
    Affect,
    /// ADR-0090 D-A: includes current transitive `OWNED_BY` and `PART_OF` links to a person or customer.
    PersonOrCustomerLink,
    /// Every check passed; F1 authorisation and the admission rules still apply (M20-6, ADR-0090 D-C).
    Eligible,
}

impl EligibilityVerdict {
    pub const ALL: [Self; 11] = [
        Self::NotFound,
        Self::NotActive,
        Self::KindNotMapped,
        Self::NoNotice,
        Self::CategoryNotInNotice,
        Self::NoEvidence,
        Self::EvidenceDeleted,
        Self::DataClass,
        Self::Affect,
        Self::PersonOrCustomerLink,
        Self::Eligible,
    ];

    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::NotFound => "NOT_FOUND",
            Self::NotActive => "NOT_ACTIVE",
            Self::KindNotMapped => "KIND_NOT_MAPPED",
            Self::NoNotice => "NO_NOTICE",
            Self::CategoryNotInNotice => "CATEGORY_NOT_IN_NOTICE",
            Self::NoEvidence => "NO_EVIDENCE",
            Self::EvidenceDeleted => "EVIDENCE_DELETED",
            Self::DataClass => "DATA_CLASS",
            Self::Affect => "AFFECT",
            Self::PersonOrCustomerLink => "PERSON_OR_CUSTOMER_LINK",
            Self::Eligible => "ELIGIBLE",
        }
    }

    #[must_use]
    pub fn parse_wire(wire: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.wire() == wire)
    }
}

/// Migration 0286 grants EXECUTE only to `role_private_worker` because the owner arm bypasses session memory visibility.
/// ADR-0090 D-A: run under the author's session because unreadable closure Evidence has unknown class.
pub async fn contribution_eligibility(
    conn: &mut PgConnection,
    tenant: TenantId,
    memory: MemoryId,
) -> Result<EligibilityVerdict, ErrorCode> {
    let wire = sqlx::query_scalar::<_, String>("SELECT private.contribution_eligibility($1, $2)")
        .bind(tenant.0)
        .bind(memory.0)
        .fetch_one(conn)
        .await
        .map_err(|e| error_code(&e))?;
    decode(&wire)
}

fn error_code(error: &sqlx::Error) -> ErrorCode {
    let Some(db) = error.as_database_error() else {
        return ErrorCode::DependencyUnavailable;
    };
    match db.code().as_deref() {
        Some("42501") => ErrorCode::Forbidden,
        _ => ErrorCode::Internal,
    }
}

fn decode(wire: &str) -> Result<EligibilityVerdict, ErrorCode> {
    EligibilityVerdict::parse_wire(wire).ok_or(ErrorCode::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_verdict_string_is_internal_never_eligible() {
        for verdict in EligibilityVerdict::ALL {
            assert_eq!(decode(verdict.wire()), Ok(verdict));
        }
        for wire in [
            "",
            "eligible",
            "ELIGIBLE ",
            "ELIGIBLE\n",
            "NOT_FOUND2",
            "PUBLIC",
        ] {
            assert_eq!(
                decode(wire),
                Err(ErrorCode::Internal),
                "{wire:?} must not decode"
            );
        }
    }
}
