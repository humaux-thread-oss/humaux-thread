//! `domain::subject` — the §6.1.3 Subject / Aboutness axis domain types (ADR-0027, card 7).
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [adapters::affect_repo, adapters::distill_repo, adapters::evidence_mention_repo, adapters::graph_expansion_repo, adapters::memory_governance_repo, adapters::project_rollup, adapters::projection_worker, adapters::qdrant, adapters::read_materialize, adapters::retrieve, adapters::subject_repo, application::distill, application::lifecycle_execution, application::recall_read, application::remember, domain::affect, domain::relation, gateway::guard, gateway::mcp_application, gateway::memory, gateway::recall, gateway::remember, projection::dense, retrieval::graph, tests, xtask::architecture_check]
//! Invariants: []
//! Spec: Baseline §6.1.1; §6.1.3; §49; ADR-0027; ADR-0028; ADR-0145
//!
//! Visibility governs access independently of who a memory is about (ADR-0027, §6.1.1, §6.1.3).
//! Mention byte offsets are computed in SQL against revision bytes (ADR-0028 D-B).

use crate::error::ErrorCode;
pub use crate::lifecycle_types::{
    EvidenceId, EvidenceMentionStatus, SubjectId, SubjectKind, SubjectResolutionEventKind,
};

/// ADR-0145 D3 hard blocking cap for `pg_trgm` alias candidate search.
pub const MAX_ALIAS_CANDIDATES: usize = 20;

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

fn require_present(value: &str) -> Result<(), ErrorCode> {
    if value.trim().is_empty() {
        Err(ErrorCode::InvalidInput)
    } else {
        Ok(())
    }
}

/// Evidence-backed alias write (ADR-0145 D3). Homonyms across subjects stay allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectAliasInput {
    pub subject_id: SubjectId,
    pub alias_text: String,
    pub normalized_alias: String,
    pub language_tag: String,
    pub author_or_rule_version: String,
    pub evidence_id: EvidenceId,
}

impl SubjectAliasInput {
    pub fn new(
        subject_id: SubjectId,
        alias_text: impl Into<String>,
        language_tag: impl Into<String>,
        author_or_rule_version: impl Into<String>,
        evidence_id: EvidenceId,
    ) -> Result<Self, ErrorCode> {
        let alias_text = alias_text.into();
        let language_tag = language_tag.into();
        let author_or_rule_version = author_or_rule_version.into();
        require_present(&alias_text)?;
        require_present(&language_tag)?;
        require_present(&author_or_rule_version)?;
        let normalized_alias = alias_text.trim().to_lowercase();
        Ok(Self {
            subject_id,
            alias_text,
            normalized_alias,
            language_tag,
            author_or_rule_version,
            evidence_id,
        })
    }
}

/// One bounded alias-blocking hit. A match never merges subjects or writes a relation fact.
#[derive(Debug, Clone, PartialEq)]
pub struct SubjectAliasCandidate {
    pub alias_id: uuid::Uuid,
    pub subject_id: SubjectId,
    pub alias_text: String,
    pub normalized_alias: String,
    pub language_tag: String,
    pub similarity: f32,
}

/// Append-only resolution ledger input (ADR-0145 D3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectResolutionEventInput {
    pub event_kind: SubjectResolutionEventKind,
    pub source_subject_id: SubjectId,
    pub target_subject_id: Option<SubjectId>,
    pub idempotency_key: String,
    pub manifest_sha256: [u8; 32],
    pub evidence_id: EvidenceId,
}

impl SubjectResolutionEventInput {
    pub fn new(
        event_kind: SubjectResolutionEventKind,
        source_subject_id: SubjectId,
        target_subject_id: Option<SubjectId>,
        idempotency_key: impl Into<String>,
        manifest_sha256: [u8; 32],
        evidence_id: EvidenceId,
    ) -> Result<Self, ErrorCode> {
        let idempotency_key = idempotency_key.into();
        require_present(&idempotency_key)?;
        if matches!(
            event_kind,
            SubjectResolutionEventKind::Merge | SubjectResolutionEventKind::Unmerge
        ) && target_subject_id.is_none()
        {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            event_kind,
            source_subject_id,
            target_subject_id,
            idempotency_key,
            manifest_sha256,
            evidence_id,
        })
    }
}

/// Half-open evidence mention bound to an immutable payload digest (ADR-0145 D4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceMentionInput {
    pub evidence_id: EvidenceId,
    pub payload_sha256: [u8; 32],
    pub byte_start: i32,
    pub byte_end: i32,
    pub normalized_surface: String,
    pub subject_id: Option<SubjectId>,
    pub rule_version: String,
    pub resolution_status: EvidenceMentionStatus,
}

impl EvidenceMentionInput {
    pub fn new(
        evidence_id: EvidenceId,
        payload_sha256: [u8; 32],
        byte_span: (i32, i32),
        normalized_surface: impl Into<String>,
        subject_id: Option<SubjectId>,
        rule_version: impl Into<String>,
        resolution_status: EvidenceMentionStatus,
    ) -> Result<Self, ErrorCode> {
        let (byte_start, byte_end) = byte_span;
        let normalized_surface = normalized_surface.into();
        let rule_version = rule_version.into();
        if byte_start < 0 || byte_end <= byte_start {
            return Err(ErrorCode::InvalidInput);
        }
        require_present(&normalized_surface)?;
        require_present(&rule_version)?;
        if (resolution_status == EvidenceMentionStatus::Resolved) != subject_id.is_some() {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(Self {
            evidence_id,
            payload_sha256,
            byte_start,
            byte_end,
            normalized_surface,
            subject_id,
            rule_version,
            resolution_status,
        })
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

    #[test]
    fn alias_input_normalizes_and_rejects_blank_fields() {
        let subject_id = SubjectId::new();
        let evidence_id = EvidenceId::new();
        let ok =
            SubjectAliasInput::new(subject_id, "  Ada Lovelace  ", "en", "rule-1", evidence_id)
                .unwrap();
        assert_eq!(ok.normalized_alias, "ada lovelace");
        assert_eq!(ok.alias_text, "  Ada Lovelace  ");
        assert_eq!(MAX_ALIAS_CANDIDATES, 20);
        for (alias, lang, author) in [
            ("", "en", "rule-1"),
            ("   ", "en", "rule-1"),
            ("Ada", "", "rule-1"),
            ("Ada", "  ", "rule-1"),
            ("Ada", "en", ""),
            ("Ada", "en", "   "),
        ] {
            assert_eq!(
                SubjectAliasInput::new(subject_id, alias, lang, author, evidence_id).unwrap_err(),
                ErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn resolution_event_requires_merge_target_and_idempotency_key() {
        let source = SubjectId::new();
        let target = SubjectId::new();
        let evidence_id = EvidenceId::new();
        let digest = [0x11; 32];
        let merge = SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::Merge,
            source,
            Some(target),
            "merge-1",
            digest,
            evidence_id,
        )
        .unwrap();
        assert_eq!(merge.target_subject_id, Some(target));
        SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::Unmerge,
            source,
            Some(target),
            "unmerge-1",
            digest,
            evidence_id,
        )
        .unwrap();
        SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::KeyLink,
            source,
            None,
            "key-1",
            digest,
            evidence_id,
        )
        .unwrap();
        SubjectResolutionEventInput::new(
            SubjectResolutionEventKind::AliasAdd,
            source,
            None,
            "alias-1",
            digest,
            evidence_id,
        )
        .unwrap();
        assert_eq!(
            SubjectResolutionEventInput::new(
                SubjectResolutionEventKind::Merge,
                source,
                None,
                "merge-missing",
                digest,
                evidence_id,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            SubjectResolutionEventInput::new(
                SubjectResolutionEventKind::Unmerge,
                source,
                None,
                "unmerge-missing",
                digest,
                evidence_id,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            SubjectResolutionEventInput::new(
                SubjectResolutionEventKind::KeyLink,
                source,
                None,
                "   ",
                digest,
                evidence_id,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn evidence_mention_enforces_span_status_and_non_blank_fields() {
        let evidence_id = EvidenceId::new();
        let subject_id = SubjectId::new();
        let digest = [0x22; 32];
        let resolved = EvidenceMentionInput::new(
            evidence_id,
            digest,
            (0, 3),
            "ada",
            Some(subject_id),
            "rule-1",
            EvidenceMentionStatus::Resolved,
        )
        .unwrap();
        assert_eq!(resolved.subject_id, Some(subject_id));
        EvidenceMentionInput::new(
            evidence_id,
            digest,
            (0, 3),
            "ada",
            None,
            "rule-1",
            EvidenceMentionStatus::Unresolved,
        )
        .unwrap();
        EvidenceMentionInput::new(
            evidence_id,
            digest,
            (0, 3),
            "ada",
            None,
            "rule-1",
            EvidenceMentionStatus::NoEntity,
        )
        .unwrap();
        EvidenceMentionInput::new(
            evidence_id,
            digest,
            (0, 3),
            "ada",
            None,
            "rule-1",
            EvidenceMentionStatus::Failed,
        )
        .unwrap();
    }

    #[test]
    fn evidence_mention_rejects_invalid_span_status_and_blank_fields() {
        let evidence_id = EvidenceId::new();
        let subject_id = SubjectId::new();
        let digest = [0x22; 32];
        for span in [(-1, 3), (3, 3), (4, 3)] {
            assert_eq!(
                EvidenceMentionInput::new(
                    evidence_id,
                    digest,
                    span,
                    "ada",
                    None,
                    "rule-1",
                    EvidenceMentionStatus::Unresolved,
                )
                .unwrap_err(),
                ErrorCode::InvalidInput
            );
        }
        assert_eq!(
            EvidenceMentionInput::new(
                evidence_id,
                digest,
                (0, 3),
                "   ",
                None,
                "rule-1",
                EvidenceMentionStatus::Failed,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            EvidenceMentionInput::new(
                evidence_id,
                digest,
                (0, 3),
                "ada",
                None,
                "",
                EvidenceMentionStatus::Failed,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            EvidenceMentionInput::new(
                evidence_id,
                digest,
                (0, 3),
                "ada",
                None,
                "rule-1",
                EvidenceMentionStatus::Resolved,
            )
            .unwrap_err(),
            ErrorCode::InvalidInput
        );
        for non_resolved in [
            EvidenceMentionStatus::Unresolved,
            EvidenceMentionStatus::NoEntity,
            EvidenceMentionStatus::Failed,
        ] {
            assert_eq!(
                EvidenceMentionInput::new(
                    evidence_id,
                    digest,
                    (0, 3),
                    "ada",
                    Some(subject_id),
                    "rule-1",
                    non_resolved,
                )
                .unwrap_err(),
                ErrorCode::InvalidInput
            );
        }
    }
}
