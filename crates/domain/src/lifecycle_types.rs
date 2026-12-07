//! `domain::lifecycle_types` — shared lifecycle identifiers (§49) and subject kinds (§6.1.3, ADR-0078).
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [domain::context::budget_views]
//! Invariants: [§49 UUIDv7 mint and parse, §78.2 closed-set subject kinds]
//! Spec: Baseline §6.1.3; §49; §59; ADR-0130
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
    pub const ALL: [SubjectKind; 7] = [
        SubjectKind::Person,
        SubjectKind::Organisation,
        SubjectKind::Business,
        SubjectKind::Brand,
        SubjectKind::Product,
        SubjectKind::Website,
        SubjectKind::Document,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKind::Person => "PERSON",
            SubjectKind::Organisation => "ORGANISATION",
            SubjectKind::Business => "BUSINESS",
            SubjectKind::Brand => "BRAND",
            SubjectKind::Product => "PRODUCT",
            SubjectKind::Website => "WEBSITE",
            SubjectKind::Document => "DOCUMENT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}
