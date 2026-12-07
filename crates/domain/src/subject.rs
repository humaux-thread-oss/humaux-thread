//! `domain::subject` — the §6.1.3 Subject / Aboutness axis domain types (ADR-0027, card 7).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [adapters::affect_repo, adapters::distill_repo, adapters::memory_governance_repo, adapters::project_rollup, adapters::projection_worker, adapters::qdrant, adapters::read_materialize, adapters::retrieve, adapters::subject_repo, application::distill, application::lifecycle_execution, application::recall_read, application::remember, domain::affect, domain::relation, gateway::guard, gateway::mcp_application, gateway::memory, gateway::recall, gateway::remember, projection::dense, tests, xtask::architecture_check]
//! Invariants: []
//! Spec: Baseline §6.1.1; §6.1.3; §49; ADR-0027; ADR-0028
//!
//! Visibility governs access independently of who a memory is about (ADR-0027, §6.1.1, §6.1.3).
//! Mention byte offsets are computed in SQL against revision bytes (ADR-0028 D-B).

use crate::error::ErrorCode;
pub use crate::lifecycle_types::{SubjectId, SubjectKind};

/// Subject roles are independent of memory scope (§6.1.3) and match the `private.subject_roles.role` CHECK (§78.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectRole {
    Customer,
}

impl SubjectRole {
    pub const ALL: [SubjectRole; 1] = [SubjectRole::Customer];

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectRole::Customer => "CUSTOMER",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// The wire values match the `private.subject_keys.key_kind` CHECK (§78.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectKeyKind {
    Crm,
}

impl SubjectKeyKind {
    pub const ALL: [SubjectKeyKind; 1] = [SubjectKeyKind::Crm];

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKeyKind::Crm => "CRM",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// External keys are unique per tenant by `(tenant_id, key_kind, key_value)` (ADR-0027, §6.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubjectKey {
    pub kind: SubjectKeyKind,
    pub value: String,
}

impl SubjectKey {
    /// An empty external id is invalid MCP input (§52.1).
    pub fn new(kind: SubjectKeyKind, value: impl Into<String>) -> Result<Self, ErrorCode> {
        let value = value.into();
        if value.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self { kind, value })
    }
}

/// The wire values match the `private.memory_subjects.relation` CHECK (§78.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectLinkRelation {
    About,
    Mentions,
}

impl SubjectLinkRelation {
    pub const ALL: [SubjectLinkRelation; 2] =
        [SubjectLinkRelation::About, SubjectLinkRelation::Mentions];

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectLinkRelation::About => "ABOUT",
            SubjectLinkRelation::Mentions => "MENTIONS",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// Deterministic resolution provenance excludes model output (ADR-0028 D-B, §6.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectLinkSource {
    Declared,
    /// Only exact matches to trusted registry keys qualify (ADR-0028 D-B).
    ExternalKey,
    Inherited,
}

impl SubjectLinkSource {
    pub const ALL: [SubjectLinkSource; 3] = [
        SubjectLinkSource::Declared,
        SubjectLinkSource::ExternalKey,
        SubjectLinkSource::Inherited,
    ];

    /// The wire values match the `private.memory_subjects.source_kind` CHECK (§78.2).
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectLinkSource::Declared => "DECLARED",
            SubjectLinkSource::ExternalKey => "EXTERNAL_KEY",
            SubjectLinkSource::Inherited => "INHERITED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// Registry writes are nondestructive and require no confirmation (ADR-0028 D-F, §6.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectWriteOp {
    Register,
    LinkKey,
}

impl SubjectWriteOp {
    pub const ALL: [SubjectWriteOp; 2] = [SubjectWriteOp::Register, SubjectWriteOp::LinkKey];

    /// Dispatch keys match the MCP catalog's `x-humaux-operation` values (§78.2).
    pub const fn operation_key(self) -> &'static str {
        match self {
            SubjectWriteOp::Register => "memory.subject_register",
            SubjectWriteOp::LinkKey => "memory.subject_link_key",
        }
    }

    pub fn parse_operation_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.operation_key() == key)
    }
}

/// Tenant-scoped resolution returns `INVALID_INPUT` for unknown ids or keys (ADR-0028 D-C, §6.1.3 rules 1–2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectDeclaration {
    pub ids: Vec<SubjectId>,
    pub keys: Vec<SubjectKey>,
}

impl SubjectDeclaration {
    /// This limit bounds the request shape (§52.1).
    pub const MAX_ENTRIES: usize = 16;

    /// Duplicate or oversized declarations are invalid MCP input (§52.1).
    pub fn new(ids: Vec<SubjectId>, keys: Vec<SubjectKey>) -> Result<Self, ErrorCode> {
        if ids.len() + keys.len() > Self::MAX_ENTRIES {
            return Err(ErrorCode::InvalidInput);
        }
        for (i, id) in ids.iter().enumerate() {
            if ids[..i].contains(id) {
                return Err(ErrorCode::InvalidInput);
            }
        }
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].contains(key) {
                return Err(ErrorCode::InvalidInput);
            }
        }
        Ok(Self { ids, keys })
    }

    /// An empty declaration still permits inherited links (§6.1.3 rule 3).
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_relation_and_source_wire_round_trip() {
        for r in SubjectLinkRelation::ALL {
            assert_eq!(SubjectLinkRelation::parse(r.as_str()), Some(r));
        }
        for s in SubjectLinkSource::ALL {
            assert_eq!(SubjectLinkSource::parse(s.as_str()), Some(s));
        }
        assert_eq!(SubjectLinkSource::ExternalKey.as_str(), "EXTERNAL_KEY");
        assert_eq!(SubjectLinkSource::parse("declared"), None);
        assert_eq!(SubjectLinkRelation::parse("MENTIONED"), None);
    }

    #[test]
    fn subject_write_op_keys_round_trip_and_stay_in_the_memory_tool() {
        for op in SubjectWriteOp::ALL {
            assert_eq!(
                SubjectWriteOp::parse_operation_key(op.operation_key()),
                Some(op)
            );
            assert!(op.operation_key().starts_with("memory.subject_"));
        }
        assert_eq!(SubjectWriteOp::parse_operation_key("memory.get"), None);
    }

    #[test]
    fn declaration_rejects_duplicates_and_overflow() {
        let id = SubjectId::new();
        assert!(SubjectDeclaration::new(vec![id, id], vec![]).is_err());
        let key = SubjectKey::new(SubjectKeyKind::Crm, "CRM-1").unwrap();
        assert!(SubjectDeclaration::new(vec![], vec![key.clone(), key.clone()]).is_err());
        let too_many: Vec<SubjectId> = (0..=SubjectDeclaration::MAX_ENTRIES)
            .map(|_| SubjectId::new())
            .collect();
        assert!(SubjectDeclaration::new(too_many, vec![]).is_err());
        let ok = SubjectDeclaration::new(vec![id], vec![key]).unwrap();
        assert!(!ok.is_empty());
        assert!(SubjectDeclaration::default().is_empty());
    }

    #[test]
    fn kind_wire_round_trips_and_is_exhaustive() {
        assert_eq!(SubjectKind::ALL.len(), 7);
        for k in SubjectKind::ALL {
            assert_eq!(SubjectKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(SubjectKind::Person.as_str(), "PERSON");
        assert_eq!(SubjectKind::Organisation.as_str(), "ORGANISATION");
        assert_eq!(SubjectKind::Business.as_str(), "BUSINESS");
        assert_eq!(SubjectKind::Brand.as_str(), "BRAND");
        assert_eq!(SubjectKind::Product.as_str(), "PRODUCT");
        assert_eq!(SubjectKind::Website.as_str(), "WEBSITE");
        assert_eq!(SubjectKind::Document.as_str(), "DOCUMENT");
        assert_eq!(SubjectKind::parse("person"), None); // case-sensitive, fails closed
        assert_eq!(SubjectKind::parse("COMPANY"), None);
        // ADR-0078 D-B: provisional kinds and the repository are not in the closed set.
        for absent in ["CHANNEL_ACCOUNT", "PRODUCT_LINE", "REPOSITORY"] {
            assert_eq!(SubjectKind::parse(absent), None, "{absent}");
        }
    }

    #[test]
    fn role_wire_round_trips() {
        for r in SubjectRole::ALL {
            assert_eq!(SubjectRole::parse(r.as_str()), Some(r));
        }
        assert_eq!(SubjectRole::Customer.as_str(), "CUSTOMER");
        assert_eq!(SubjectRole::parse("customer"), None);
    }

    #[test]
    fn key_kind_wire_round_trips() {
        for k in SubjectKeyKind::ALL {
            assert_eq!(SubjectKeyKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(SubjectKeyKind::Crm.as_str(), "CRM");
        assert_eq!(SubjectKeyKind::parse("crm"), None);
    }

    #[test]
    fn subject_key_rejects_empty_value() {
        assert!(SubjectKey::new(SubjectKeyKind::Crm, "").is_err());
        let k = SubjectKey::new(SubjectKeyKind::Crm, "ACME-42").unwrap();
        assert_eq!(k.value, "ACME-42");
        assert_eq!(k.kind, SubjectKeyKind::Crm);
    }

    #[test]
    fn subject_id_parse_rejects_garbage() {
        assert!(SubjectId::parse("not-a-uuid").is_err());
        let id = SubjectId::new();
        assert_eq!(SubjectId::parse(&id.0.to_string()).unwrap(), id);
    }
}
