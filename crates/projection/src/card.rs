//! `projection::card` — T5.7/T5.8 RetrievalCard deterministic assembly (§18).
//! Depends-on: crates=[humaux-domain, sha2, uuid]; services=[]; env=[]; modules=[domain::authority,
//!   domain::dataclass, domain::ids, domain::memory]
//! Called-by: [adapters::private_projection_registry, adapters::projection_worker, adapters::qdrant, humaux-local-secret-scan,
//!   projection::note_chunks, tests, xtask::card_version]
//! Invariants: [build_card is a pure, non-async function with no client/key/network handle (§18.1), so identical
//!   source_hash inputs always produce identical card bytes]
//! Spec: Baseline §18.1; §16; §3; §78.3; §18.4; §18.2; §22; §22.1

use std::time::SystemTime;

use humaux_domain::authority::MemoryId;
use humaux_domain::dataclass::DataClass;
use humaux_domain::ids::WorkspaceId;
use humaux_domain::memory::MemoryType;

/// §18.4 requires a new builder version when the assembled template changes.
pub const CARD_BUILDER_VERSION: &str = "v1";

/// §18.4 requires one template digest per builder version; `xtask card-version` checks this against [`template_fingerprint`].
pub const CARD_TEMPLATE_HASH: &str =
    "v1-ea55e89d6b9673b7113957816c36d347c4c071766189854609e8731f24dac52b";

// See `card_template_hash_matches_computed_fingerprint_of_assemble`: changing the golden input also changes the pinned digest.
const TEMPLATE_FINGERPRINT_TITLE: &str = "GOLDEN_TITLE";
const TEMPLATE_FINGERPRINT_KEY_CLAIM: &str = "GOLDEN_KEY_CLAIM";
const TEMPLATE_FINGERPRINT_ENTITIES: [&str; 2] = ["golden_entity_a", "golden_entity_b"];
const TEMPLATE_FINGERPRINT_EVIDENCE_EXCERPT: &str = "GOLDEN_EVIDENCE_EXCERPT";

pub fn template_fingerprint() -> String {
    use sha2::{Digest, Sha256};
    let golden = assemble(
        TEMPLATE_FINGERPRINT_TITLE,
        TEMPLATE_FINGERPRINT_KEY_CLAIM,
        &TEMPLATE_FINGERPRINT_ENTITIES.map(str::to_string),
        TEMPLATE_FINGERPRINT_EVIDENCE_EXCERPT,
    );
    let digest = Sha256::digest(golden.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{CARD_BUILDER_VERSION}-{hex}")
}

const MISSING_KEY_CLAIM_PLACEHOLDER: &str = "(no key claim recorded)";
const MISSING_EVIDENCE_EXCERPT_PLACEHOLDER: &str = "(no evidence excerpt recorded)";

/// §7.3 requires a permit for the actual outbound call even when §18.2 permits the card to be routed externally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDisposition {
    /// §18.4 still requires a policy-allowed route when the card itself allows egress.
    Allowed,
    /// §7.2 requires tenant/workspace policy approval before egress.
    PolicyGated,
    /// §18.4 restricts these cards to local BM25, EXACT and LITERAL lanes.
    Forbidden,
}

impl EgressDisposition {
    /// §18.2 freezes these wire literals to match the database constraint.
    pub const fn as_str(self) -> &'static str {
        match self {
            EgressDisposition::Allowed => "ALLOWED",
            EgressDisposition::PolicyGated => "POLICY_GATED",
            EgressDisposition::Forbidden => "FORBIDDEN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardStatus {
    Complete,
    /// §18.4 ties this status to a missing source field, independent of budget truncation.
    Partial,
}

impl CardStatus {
    /// §18.4 uses the lowercase wire literals stored under the database constraint.
    pub const fn as_str(self) -> &'static str {
        match self {
            CardStatus::Complete => "complete",
            CardStatus::Partial => "partial",
        }
    }
}

// §8.5 freezes a closed wire set so an unhandled memory type cannot be persisted under a default label.
const fn memory_type_wire(t: MemoryType) -> &'static str {
    match t {
        MemoryType::Fact => "FACT",
        MemoryType::Preference => "PREFERENCE",
        MemoryType::Decision => "DECISION",
        MemoryType::Rejection => "REJECTION",
        MemoryType::State => "STATE",
        MemoryType::Issue => "ISSUE",
        MemoryType::Lesson => "LESSON",
        MemoryType::Constraint => "CONSTRAINT",
        MemoryType::Procedure => "PROCEDURE",
        MemoryType::Outcome => "OUTCOME",
        MemoryType::Reference => "REFERENCE",
        MemoryType::Note => "NOTE",
    }
}

/// §18.2 treats absent or empty body text as missing; an empty entity list is valid.
#[derive(Debug, Clone)]
pub struct CardInput {
    pub memory_id: MemoryId,
    pub memory_type: MemoryType,
    pub data_class: DataClass,
    pub egress_disposition: EgressDisposition,
    pub workspace_id: Option<WorkspaceId>,
    pub topic: Option<String>,
    pub effective_from: SystemTime,
    pub title: String,
    pub key_claim: Option<String>,
    pub entities: Vec<String>,
    pub evidence_excerpt: Option<String>,
}

/// §78.1 keeps the indexed text budget configurable because §18.4 sets it from §55 benchmark evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardBudget {
    pub max_chars: usize,
}

impl Default for CardBudget {
    // §18’s upper experimental bound of 150 tokens is estimated at four characters per token.
    fn default() -> Self {
        Self { max_chars: 600 }
    }
}

/// §7.5 B seals the builder’s memory identity, classification and indexed text against mutation outside projection.
/// ADR-0068 D-G allows note chunks to carry the bounded title prefix and requires their plan to exclude secret material.
///
/// ```compile_fail,E0616
/// use humaux_projection::card::RetrievalCard;
/// fn reassign_memory(card: &mut RetrievalCard) {
///     card.memory_id.0 = Default::default();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use humaux_projection::card::RetrievalCard;
/// fn reclassify(card: &mut RetrievalCard) {
///     card.data_class = humaux_domain::dataclass::DataClass::Internal;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use humaux_projection::card::RetrievalCard;
/// fn replace_text(card: &mut RetrievalCard) {
///     card.card_text = String::new();
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetrievalCard {
    pub(super) schema_version: u32,
    pub(super) card_builder_version: &'static str,
    pub(super) card_template_hash: &'static str,
    pub(super) memory_id: MemoryId,
    pub(super) memory_type: MemoryType,
    pub(super) data_class: DataClass,
    pub(super) egress_disposition: EgressDisposition,
    pub(super) workspace_id: Option<WorkspaceId>,
    pub(super) topic: Option<String>,
    pub(super) effective_from: SystemTime,
    /// §18.3 preserves the source title byte for byte even when it exceeds the budget.
    pub(super) title: String,
    pub(super) key_claim: String,
    pub(super) entities: Vec<String>,
    pub(super) evidence_excerpt: String,
    pub(super) card_status: CardStatus,
    pub(super) card_text: String,
}

impl RetrievalCard {
    /// §18.2 field-list changes advance the schema version independently of the template version.
    pub const SCHEMA_VERSION: u32 = 1;

    pub const fn memory_id(&self) -> MemoryId {
        self.memory_id
    }

    pub const fn data_class(&self) -> DataClass {
        self.data_class
    }

    pub fn card_text(&self) -> &str {
        &self.card_text
    }

    pub fn into_card_text(self) -> String {
        self.card_text
    }

    /// Migration 0074 requires the exact memory-type wire literals on write.
    pub const fn memory_type_wire(&self) -> &'static str {
        memory_type_wire(self.memory_type)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardBuildOutcome {
    Card(Box<RetrievalCard>),
    /// §18.2 counts policy exclusions in `excluded_secret` coverage without registering a processing gap.
    ExcludedSecret,
    /// §18.4 requires a §15 processing gap so the caller marks the sequence failed for the §15.2 view.
    Unbuildable,
}

pub fn build_card(input: CardInput, budget: CardBudget) -> CardBuildOutcome {
    if input.data_class == DataClass::SecretMaterial {
        return CardBuildOutcome::ExcludedSecret;
    }

    let key_claim_missing = input
        .key_claim
        .as_deref()
        .map(str::is_empty)
        .unwrap_or(true);
    let evidence_missing = input
        .evidence_excerpt
        .as_deref()
        .map(str::is_empty)
        .unwrap_or(true);

    if key_claim_missing && evidence_missing {
        return CardBuildOutcome::Unbuildable;
    }

    let card_status = if key_claim_missing || evidence_missing {
        CardStatus::Partial
    } else {
        CardStatus::Complete
    };

    let key_claim = input
        .key_claim
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| MISSING_KEY_CLAIM_PLACEHOLDER.to_string());
    let evidence_excerpt = input
        .evidence_excerpt
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| MISSING_EVIDENCE_EXCERPT_PLACEHOLDER.to_string());

    // §18.1 requires identical card bytes even when source entities arrive in a different iteration order.
    let mut entities = input.entities;
    entities.sort_unstable();
    entities.dedup();

    let (key_claim, entities, evidence_excerpt) = fit_budget(
        &input.title,
        key_claim,
        entities,
        evidence_excerpt,
        budget.max_chars,
        key_claim_missing,
        evidence_missing,
    );

    let card_text = assemble(&input.title, &key_claim, &entities, &evidence_excerpt);
    // §18.3 requires the indexed text to contain the whole source title.
    debug_assert!(
        card_text.contains(&input.title),
        "§18.3: card_text must contain title"
    );

    CardBuildOutcome::Card(Box::new(RetrievalCard {
        schema_version: RetrievalCard::SCHEMA_VERSION,
        card_builder_version: CARD_BUILDER_VERSION,
        card_template_hash: CARD_TEMPLATE_HASH,
        memory_id: input.memory_id,
        memory_type: input.memory_type,
        data_class: input.data_class,
        egress_disposition: input.egress_disposition,
        workspace_id: input.workspace_id,
        topic: input.topic,
        effective_from: input.effective_from,
        title: input.title,
        key_claim,
        entities,
        evidence_excerpt,
        card_status,
        card_text,
    }))
}

fn assemble(title: &str, key_claim: &str, entities: &[String], evidence_excerpt: &str) -> String {
    format!(
        "{title}\n{key_claim}\n{}\n{evidence_excerpt}",
        entities.join(", ")
    )
}

/// §18.4 placeholders are fixed literals, so they must be dropped whole when they do not fit.
fn fit_budget(
    title: &str,
    mut key_claim: String,
    mut entities: Vec<String>,
    mut evidence_excerpt: String,
    max_chars: usize,
    key_claim_is_placeholder: bool,
    evidence_excerpt_is_placeholder: bool,
) -> (String, Vec<String>, String) {
    let over_budget = |kc: &str, es: &[String], ee: &str| -> bool {
        assemble(title, kc, es, ee).chars().count() > max_chars
    };
    // ADR-0067 caps obviously oversized fields up front to avoid repeated full reassembly of long note bodies.
    let cap = |field: &mut String| {
        if let Some((cut, _)) = field.char_indices().nth(max_chars) {
            field.truncate(cut);
        }
    };
    if !key_claim_is_placeholder {
        cap(&mut key_claim);
    }
    if !evidence_excerpt_is_placeholder {
        cap(&mut evidence_excerpt);
    }

    if evidence_excerpt_is_placeholder {
        if over_budget(&key_claim, &entities, &evidence_excerpt) {
            evidence_excerpt.clear();
        }
    } else {
        while over_budget(&key_claim, &entities, &evidence_excerpt) && !evidence_excerpt.is_empty()
        {
            evidence_excerpt.pop();
        }
    }
    while over_budget(&key_claim, &entities, &evidence_excerpt) && !entities.is_empty() {
        entities.pop();
    }
    if key_claim_is_placeholder {
        if over_budget(&key_claim, &entities, &evidence_excerpt) {
            key_claim.clear();
        }
    } else {
        while over_budget(&key_claim, &entities, &evidence_excerpt) && !key_claim.is_empty() {
            key_claim.pop();
        }
    }

    (key_claim, entities, evidence_excerpt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn base_input() -> CardInput {
        CardInput {
            memory_id: MemoryId(Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef)),
            memory_type: MemoryType::Fact,
            data_class: DataClass::Private,
            egress_disposition: EgressDisposition::Allowed,
            workspace_id: Some(WorkspaceId(Uuid::from_u128(
                0xfedc_ba98_7654_3210_fedc_ba98_7654_3210,
            ))),
            topic: Some("onboarding".to_string()),
            effective_from: SystemTime::UNIX_EPOCH,
            title: "Users must verify email before first login".to_string(),
            key_claim: Some("Email verification blocks first login".to_string()),
            entities: vec!["email_verification".to_string(), "login_flow".to_string()],
            evidence_excerpt: Some("2026-08-01: added a hard gate in AuthService".to_string()),
        }
    }

    #[test]
    fn a_long_body_is_capped_without_changing_the_card() {
        let budget = CardBudget::default();
        let long = "长".repeat(70_000);
        let short: String = long.chars().take(2 * budget.max_chars).collect();
        let mut huge = base_input();
        huge.key_claim = Some(long.clone());
        huge.evidence_excerpt = Some(long);
        let mut cut = base_input();
        cut.key_claim = Some(short.clone());
        cut.evidence_excerpt = Some(short);
        let (CardBuildOutcome::Card(a), CardBuildOutcome::Card(b)) =
            (build_card(huge, budget), build_card(cut, budget))
        else {
            panic!("both inputs build a card");
        };
        assert_eq!(a, b);
        assert!(a.card_text.chars().count() <= budget.max_chars);
    }

    #[test]
    fn secret_material_never_builds_a_card() {
        let mut input = base_input();
        input.data_class = DataClass::SecretMaterial;
        let outcome = build_card(input, CardBudget::default());
        assert_eq!(outcome, CardBuildOutcome::ExcludedSecret);
    }

    #[test]
    fn secret_material_exclusion_holds_even_with_every_other_field_present() {
        let mut input = base_input();
        input.data_class = DataClass::SecretMaterial;
        input.entities = vec!["a".into(), "b".into(), "c".into()];
        assert_eq!(
            build_card(input, CardBudget::default()),
            CardBuildOutcome::ExcludedSecret
        );
    }

    #[test]
    fn empty_body_is_unbuildable_not_a_silent_default_card() {
        let mut input = base_input();
        input.key_claim = None;
        input.evidence_excerpt = None;
        assert_eq!(
            build_card(input, CardBudget::default()),
            CardBuildOutcome::Unbuildable
        );
    }

    #[test]
    fn empty_string_fields_count_as_missing_same_as_none() {
        let mut input = base_input();
        input.key_claim = Some(String::new());
        input.evidence_excerpt = Some(String::new());
        assert_eq!(
            build_card(input, CardBudget::default()),
            CardBuildOutcome::Unbuildable
        );
    }

    #[test]
    fn one_present_field_is_enough_to_avoid_unbuildable() {
        let mut input = base_input();
        input.evidence_excerpt = None;
        let outcome = build_card(input, CardBudget::default());
        assert!(matches!(outcome, CardBuildOutcome::Card(_)));
    }

    #[test]
    fn complete_when_every_field_present() {
        let outcome = build_card(base_input(), CardBudget::default());
        let CardBuildOutcome::Card(card) = outcome else {
            panic!("expected a card")
        };
        assert_eq!(card.card_status, CardStatus::Complete);
        assert_eq!(card.key_claim, "Email verification blocks first login");
    }

    #[test]
    fn partial_when_key_claim_missing_uses_placeholder() {
        let mut input = base_input();
        input.key_claim = None;
        let CardBuildOutcome::Card(card) = build_card(input, CardBudget::default()) else {
            panic!("expected a card")
        };
        assert_eq!(card.card_status, CardStatus::Partial);
        assert_eq!(card.key_claim, MISSING_KEY_CLAIM_PLACEHOLDER);
    }

    #[test]
    fn partial_when_evidence_excerpt_missing_uses_placeholder() {
        let mut input = base_input();
        input.evidence_excerpt = None;
        let CardBuildOutcome::Card(card) = build_card(input, CardBudget::default()) else {
            panic!("expected a card")
        };
        assert_eq!(card.card_status, CardStatus::Partial);
        assert_eq!(card.evidence_excerpt, MISSING_EVIDENCE_EXCERPT_PLACEHOLDER);
    }

    #[test]
    fn empty_entities_is_not_a_partial_trigger() {
        let mut input = base_input();
        input.entities = vec![];
        let CardBuildOutcome::Card(card) = build_card(input, CardBudget::default()) else {
            panic!("expected a card")
        };
        assert_eq!(card.card_status, CardStatus::Complete);
        assert!(card.entities.is_empty());
    }

    #[test]
    fn title_is_never_truncated_even_when_it_alone_exceeds_budget() {
        let mut input = base_input();
        input.title = "x".repeat(1000);
        let budget = CardBudget { max_chars: 50 };
        let CardBuildOutcome::Card(card) = build_card(input.clone(), budget) else {
            panic!("expected a card")
        };
        assert_eq!(card.title, input.title, "title must survive untouched");
        assert!(card.card_text.contains(&card.title));
    }

    #[test]
    fn evidence_excerpt_is_shortened_before_entities_or_key_claim() {
        let mut input = base_input();
        input.title = "T".to_string();
        input.key_claim = Some("KEEP-KEY-CLAIM".to_string());
        input.entities = vec!["KEEP-ENTITY".to_string()];
        input.evidence_excerpt = Some("X".repeat(200));
        let budget = CardBudget { max_chars: 40 };
        let CardBuildOutcome::Card(card) = build_card(input, budget) else {
            panic!("expected a card")
        };
        assert_eq!(
            card.key_claim, "KEEP-KEY-CLAIM",
            "key_claim must survive intact"
        );
        assert_eq!(
            card.entities,
            vec!["KEEP-ENTITY".to_string()],
            "entities must survive intact"
        );
        assert!(
            card.evidence_excerpt.len() < 200,
            "evidence_excerpt must have been shortened: {:?}",
            card.evidence_excerpt
        );
    }

    #[test]
    fn entities_are_dropped_before_key_claim_once_evidence_excerpt_is_empty() {
        let mut input = base_input();
        input.title = "T".to_string();
        input.key_claim = Some("KEEP-KEY-CLAIM".to_string());
        input.entities = vec!["a".repeat(50), "b".repeat(50), "c".repeat(50)];
        input.evidence_excerpt = Some("also long enough to need trimming ".repeat(5));
        let budget = CardBudget { max_chars: 30 };
        let CardBuildOutcome::Card(card) = build_card(input, budget) else {
            panic!("expected a card")
        };
        assert_eq!(
            card.key_claim, "KEEP-KEY-CLAIM",
            "key_claim is the last resort, must survive"
        );
        assert!(
            card.evidence_excerpt.is_empty(),
            "evidence_excerpt must be emptied first"
        );
        assert!(card.entities.len() < 3, "entities must have been dropped");
    }

    #[test]
    fn key_claim_is_truncated_only_as_last_resort() {
        let mut input = base_input();
        input.title = "T".to_string();
        input.key_claim = Some("K".repeat(200));
        input.entities = vec!["e".repeat(50)];
        input.evidence_excerpt = Some("v".repeat(200));
        let budget = CardBudget { max_chars: 20 };
        let CardBuildOutcome::Card(card) = build_card(input, budget) else {
            panic!("expected a card")
        };
        assert!(card.evidence_excerpt.is_empty());
        assert!(card.entities.is_empty());
        assert!(
            card.key_claim.len() < 200,
            "key_claim must also have been shortened"
        );
    }

    #[test]
    fn missing_evidence_excerpt_placeholder_is_dropped_whole_not_chopped() {
        let mut input = base_input();
        input.title = "T".to_string();
        input.key_claim = Some("K".to_string());
        input.entities = vec![];
        input.evidence_excerpt = None; // -> MISSING_EVIDENCE_EXCERPT_PLACEHOLDER (30 chars)
        let budget = CardBudget { max_chars: 20 };
        let CardBuildOutcome::Card(card) = build_card(input, budget) else {
            panic!("expected a card")
        };
        assert_eq!(
            card.evidence_excerpt, "",
            "placeholder must be dropped whole, not chopped into a fragment"
        );
    }

    #[test]
    fn missing_key_claim_placeholder_is_dropped_whole_not_chopped() {
        let mut input = base_input();
        input.title = "T".to_string();
        input.key_claim = None; // -> MISSING_KEY_CLAIM_PLACEHOLDER (24 chars)
        input.entities = vec![];
        input.evidence_excerpt = Some("EEEEE".to_string()); // real, short, gets popped first
        let budget = CardBudget { max_chars: 10 };
        let CardBuildOutcome::Card(card) = build_card(input, budget) else {
            panic!("expected a card")
        };
        assert_eq!(
            card.key_claim, "",
            "placeholder must be dropped whole, not chopped into a fragment"
        );
    }

    #[test]
    fn entities_are_sorted_and_deduped_regardless_of_input_order() {
        let mut input_a = base_input();
        input_a.entities = vec![
            "zebra".to_string(),
            "apple".to_string(),
            "apple".to_string(),
        ];
        let mut input_b = base_input();
        input_b.entities = vec!["apple".to_string(), "zebra".to_string()];

        let CardBuildOutcome::Card(card_a) = build_card(input_a, CardBudget::default()) else {
            panic!("expected a card")
        };
        let CardBuildOutcome::Card(card_b) = build_card(input_b, CardBudget::default()) else {
            panic!("expected a card")
        };
        assert_eq!(
            card_a.entities,
            vec!["apple".to_string(), "zebra".to_string()]
        );
        assert_eq!(
            card_a.card_text, card_b.card_text,
            "differently-ordered-with-duplicates input must still assemble byte-identically"
        );
    }

    #[test]
    fn card_text_always_contains_title_verbatim() {
        let outcome = build_card(base_input(), CardBudget::default());
        let CardBuildOutcome::Card(card) = outcome else {
            panic!("expected a card")
        };
        assert!(card.card_text.contains(&card.title));
        assert!(card.card_text.starts_with(&card.title));
    }

    #[test]
    fn assembly_is_deterministic_byte_for_byte() {
        let input_a = base_input();
        let input_b = base_input();
        let CardBuildOutcome::Card(card_a) = build_card(input_a, CardBudget::default()) else {
            panic!("expected a card")
        };
        let CardBuildOutcome::Card(card_b) = build_card(input_b, CardBudget::default()) else {
            panic!("expected a card")
        };
        assert_eq!(card_a.card_text.as_bytes(), card_b.card_text.as_bytes());
        assert_eq!(card_a, card_b);
    }

    #[test]
    fn assembly_is_deterministic_across_many_repeated_calls() {
        let first = {
            let CardBuildOutcome::Card(c) = build_card(base_input(), CardBudget::default()) else {
                panic!("expected a card")
            };
            c.card_text
        };
        for _ in 0..25 {
            let CardBuildOutcome::Card(c) = build_card(base_input(), CardBudget::default()) else {
                panic!("expected a card")
            };
            assert_eq!(c.card_text, first);
        }
    }

    #[test]
    fn egress_disposition_wire_forms_are_the_three_frozen_literals() {
        assert_eq!(EgressDisposition::Allowed.as_str(), "ALLOWED");
        assert_eq!(EgressDisposition::PolicyGated.as_str(), "POLICY_GATED");
        assert_eq!(EgressDisposition::Forbidden.as_str(), "FORBIDDEN");
    }

    #[test]
    fn card_status_wire_forms_are_the_two_persistable_literals() {
        assert_eq!(CardStatus::Complete.as_str(), "complete");
        assert_eq!(CardStatus::Partial.as_str(), "partial");
    }

    #[test]
    fn memory_type_wire_covers_all_twelve_variants_distinctly() {
        let all = [
            MemoryType::Fact,
            MemoryType::Preference,
            MemoryType::Decision,
            MemoryType::Rejection,
            MemoryType::State,
            MemoryType::Issue,
            MemoryType::Lesson,
            MemoryType::Constraint,
            MemoryType::Procedure,
            MemoryType::Outcome,
            MemoryType::Reference,
            MemoryType::Note,
        ];
        let wires: Vec<&str> = all.iter().copied().map(memory_type_wire).collect();
        let mut sorted = wires.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            12,
            "all 12 wire forms must be distinct: {wires:?}"
        );
    }

    #[test]
    fn card_builder_version_and_template_hash_are_stable_literals() {
        assert_eq!(CARD_BUILDER_VERSION, "v1");
        assert!(!CARD_TEMPLATE_HASH.is_empty());
    }

    #[test]
    fn card_template_hash_matches_computed_fingerprint_of_assemble() {
        assert_eq!(CARD_TEMPLATE_HASH, template_fingerprint());
    }
}
