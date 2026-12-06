//! `domain::grounding` — §8.8 Grounding Validity：把「证据变了」与「事实错了」分开。
//! Depends-on: crates=[async-trait]; services=[]; env=[]; modules=[domain::evidence, domain::grounding_read]
//! Called-by: [adapters::context_repo, adapters::continuity_read, adapters::memory_repo, application::continuity, domain::context, tests]
//! Invariants: []
//! Spec: Baseline §3; §8.1; §8.8; ADR-0006
//! §21.5 keeps grounding validity independent of temporal freshness.
//! §8.8 withdraws current-truth eligibility on `RECHECK_REQUIRED`; §11.10 revalidation decides the statement.

use crate::evidence::EvidencePayloadSha256;
use crate::grounding_read::{GroundingRead, GroundingReadKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroundingMode {
    Live,
    Snapshot,
    /// Corrections and supersession update immutable Evidence (§8.8).
    Immutable,
}

impl GroundingMode {
    #[must_use]
    pub const fn participates_in_revalidation(self) -> bool {
        matches!(self, Self::Live)
    }
}

/// §8.8 permits equality only: resolver-owned tokens have no common format or ordering.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroundingVersionToken(String);

impl GroundingVersionToken {
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// §8.8 leaves resource kinds and locator syntax to the selected resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundingResource {
    pub kind: String,
    pub locator: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceObjectDraft {
    pub payload_sha256: EvidencePayloadSha256,
    pub evidence_kind: String,
}

/// §8.8 distinguishes confirmed absence (`UNRESOLVED`) from resolver failure (`CANNOT_ESTABLISH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedGroundingEvidence {
    Current {
        evidence: EvidenceObjectDraft,
        version: GroundingVersionToken,
    },
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundingResolveError {
    Transient(String),
    Permanent(String),
}

/// §8.8 resolvers use `async_trait` for injection as `dyn EvidenceResolver`.
#[async_trait::async_trait]
pub trait EvidenceResolver: Send + Sync {
    /// §8.8 lets adapters use the recorded token for conditional requests and requires the currently observed token back.
    async fn resolve(
        &self,
        resource: &GroundingResource,
        previous_version: Option<&GroundingVersionToken>,
    ) -> Result<ResolvedGroundingEvidence, GroundingResolveError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeOutcome {
    Resolved(GroundingVersionToken),
    Missing,
    ResolveFailed(GroundingResolveError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundingEdge {
    pub mode: GroundingMode,
    /// Legacy LIVE edges can lack a recorded version (§8.8).
    pub recorded_version: Option<GroundingVersionToken>,
    pub outcome: EdgeOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundingInputs<'a> {
    Edges(&'a [GroundingEdge]),
    DenominatorUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroundingStateKind {
    /// Zero LIVE edges count as current (§8.8).
    Current,
    RecheckRequired,
    Unresolved,
    CannotEstablish,
}

impl GroundingStateKind {
    pub const fn handoff_name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::RecheckRequired => "recheck_required",
            Self::Unresolved => "unresolved",
            Self::CannotEstablish => "cannot_establish",
        }
    }

    const fn severity(self) -> u8 {
        match self {
            Self::Current => 0,
            Self::RecheckRequired => 1,
            Self::Unresolved => 2,
            Self::CannotEstablish => 3,
        }
    }

    #[must_use]
    pub const fn revokes_current_truth_assumption(self) -> bool {
        !matches!(self, Self::Current)
    }
}

/// §8.8 derives validity from Evidence and forbids a writable stale flag (DOD-092).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GroundingState(GroundingStateKind);

impl GroundingState {
    pub const fn read_view(self) -> GroundingRead {
        let kind = match self.kind() {
            GroundingStateKind::Current => GroundingReadKind::Current,
            GroundingStateKind::RecheckRequired => GroundingReadKind::RecheckRequired,
            GroundingStateKind::Unresolved => GroundingReadKind::Unresolved,
            GroundingStateKind::CannotEstablish => GroundingReadKind::CannotEstablish,
        };
        GroundingRead::new(kind, self.revokes_current_truth_assumption())
    }

    #[must_use]
    pub const fn kind(self) -> GroundingStateKind {
        self.0
    }

    #[must_use]
    pub const fn revokes_current_truth_assumption(self) -> bool {
        self.0.revokes_current_truth_assumption()
    }
}

/// §8.8 requires rechecking a LIVE edge with no recorded version because equality cannot be established.
#[must_use]
pub fn derive_grounding_state(inputs: GroundingInputs<'_>) -> GroundingState {
    let edges = match inputs {
        GroundingInputs::DenominatorUnavailable => {
            return GroundingState(GroundingStateKind::CannotEstablish);
        }
        GroundingInputs::Edges(edges) => edges,
    };

    let worst = edges
        .iter()
        .filter(|e| e.mode.participates_in_revalidation())
        .map(|e| match &e.outcome {
            EdgeOutcome::ResolveFailed(_) => GroundingStateKind::CannotEstablish,
            EdgeOutcome::Missing => GroundingStateKind::Unresolved,
            EdgeOutcome::Resolved(current) => match &e.recorded_version {
                Some(recorded) if recorded == current => GroundingStateKind::Current,
                _ => GroundingStateKind::RecheckRequired,
            },
        })
        .max_by_key(|k| k.severity())
        .unwrap_or(GroundingStateKind::Current);

    GroundingState(worst)
}

/// The snapshot read excludes resolver I/O to preserve deterministic context assembly (§57.1 Phase 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEdge {
    pub mode: GroundingMode,
    pub recorded_version_present: bool,
}

/// §8.8 leaves versioned LIVE rows undecided in a snapshot because only the resolver can establish equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowGrounding {
    Judged(GroundingState),
    NotJudged,
}

impl RowGrounding {
    pub const fn read_view(self) -> Option<GroundingRead> {
        match self {
            Self::Judged(state) => Some(state.read_view()),
            Self::NotJudged => None,
        }
    }
}

/// §8.8's snapshot rules mirror migration `0100`; the two derivations must agree where both can decide.
#[must_use]
pub fn classify_in_snapshot(edges: &[SnapshotEdge]) -> RowGrounding {
    let mut live_all_versioned = true;
    let mut has_live = false;
    for e in edges {
        if !e.mode.participates_in_revalidation() {
            continue;
        }
        has_live = true;
        if !e.recorded_version_present {
            return RowGrounding::Judged(GroundingState(GroundingStateKind::RecheckRequired));
        }
        live_all_versioned &= e.recorded_version_present;
    }
    if !has_live {
        return RowGrounding::Judged(GroundingState(GroundingStateKind::Current));
    }
    debug_assert!(live_all_versioned);
    RowGrounding::NotJudged
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevalidationOutcome {
    Confirm,
    Revise,
    /// Retraction leaves source Evidence in place (§11.10).
    Retract,
    Defer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevalidationInputSet {
    pub input_memory_version: u64,
    pub input_evidence_ids: Vec<String>,
    pub input_version_set_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizationVerdict {
    Commit,
    StaleInput,
}

/// §11.10 compares the version-set hash at commit; it already binds the Evidence ids.
#[must_use]
pub fn finalize_revalidation(
    frozen: &RevalidationInputSet,
    current_version_set_hash: &str,
) -> FinalizationVerdict {
    if frozen.input_version_set_hash == current_version_set_hash {
        FinalizationVerdict::Commit
    } else {
        FinalizationVerdict::StaleInput
    }
}

#[cfg(test)]
mod tests {
    //! §11.10#G11-2 / G80-43 的八条固定夹具 A–H。

    use super::*;
    use crate::evidence::payload_sha256;

    fn token(s: &str) -> GroundingVersionToken {
        GroundingVersionToken::new(s)
    }

    fn live(recorded: Option<&str>, outcome: EdgeOutcome) -> GroundingEdge {
        GroundingEdge {
            mode: GroundingMode::Live,
            recorded_version: recorded.map(token),
            outcome,
        }
    }

    fn kind_of(edges: &[GroundingEdge]) -> GroundingStateKind {
        derive_grounding_state(GroundingInputs::Edges(edges)).kind()
    }

    #[test]
    fn fixture_a_same_version_is_current() {
        let edges = [live(Some("v1"), EdgeOutcome::Resolved(token("v1")))];
        assert_eq!(kind_of(&edges), GroundingStateKind::Current);
    }

    #[test]
    fn fixture_b_changed_version_is_recheck_required() {
        let edges = [live(Some("v1"), EdgeOutcome::Resolved(token("v2")))];
        assert_eq!(kind_of(&edges), GroundingStateKind::RecheckRequired);
    }

    #[test]
    fn fixture_c_missing_resource_is_unresolved() {
        let edges = [live(Some("v1"), EdgeOutcome::Missing)];
        assert_eq!(kind_of(&edges), GroundingStateKind::Unresolved);
    }

    #[test]
    fn fixture_d_resolver_error_is_cannot_establish_not_missing() {
        let edges = [live(
            Some("v1"),
            EdgeOutcome::ResolveFailed(GroundingResolveError::Transient("timeout".into())),
        )];
        assert_eq!(kind_of(&edges), GroundingStateKind::CannotEstablish);
        assert_ne!(
            kind_of(&edges),
            GroundingStateKind::Unresolved,
            "resolver error 被当成 Missing 了——§8.8 要求两者分开"
        );
    }

    #[test]
    fn fixture_e_relocation_with_same_token_stays_current() {
        let moved = GroundingEdge {
            mode: GroundingMode::Live,
            recorded_version: Some(token("blob-sha-abc")),
            outcome: EdgeOutcome::Resolved(token("blob-sha-abc")),
        };
        assert_eq!(kind_of(&[moved]), GroundingStateKind::Current);
    }

    #[test]
    fn fixture_f_source_changed_mid_revalidation_is_stale_input() {
        let frozen = RevalidationInputSet {
            input_memory_version: 7,
            input_evidence_ids: vec!["ev-1".into()],
            input_version_set_hash: "hash-at-freeze".into(),
        };
        assert_eq!(
            finalize_revalidation(&frozen, "hash-changed-underneath"),
            FinalizationVerdict::StaleInput
        );
        assert_eq!(
            finalize_revalidation(&frozen, "hash-at-freeze"),
            FinalizationVerdict::Commit
        );
    }

    #[test]
    fn fixture_h_after_confirm_rebinding_returns_to_current() {
        let before = [live(Some("v1"), EdgeOutcome::Resolved(token("v2")))];
        assert_eq!(kind_of(&before), GroundingStateKind::RecheckRequired);

        let outcome = RevalidationOutcome::Confirm;
        assert_eq!(outcome, RevalidationOutcome::Confirm);
        let after = [live(Some("v2"), EdgeOutcome::Resolved(token("v2")))];
        assert_eq!(kind_of(&after), GroundingStateKind::Current);
    }

    #[test]
    fn fixture_g_recheck_required_must_not_enter_mandatory_context() {
        let constraint = [live(Some("v1"), EdgeOutcome::Resolved(token("v2")))];
        let state = derive_grounding_state(GroundingInputs::Edges(&constraint));
        assert!(state.revokes_current_truth_assumption());

        let snap = classify_in_snapshot(&[SnapshotEdge {
            mode: GroundingMode::Live,
            recorded_version_present: false,
        }]);
        match snap {
            RowGrounding::Judged(s) => assert!(
                s.revokes_current_truth_assumption(),
                "快照内派生的 RECHECK_REQUIRED 同样撤销当前真值假设"
            ),
            RowGrounding::NotJudged => panic!("LIVE + 无版本在快照内是可裁的"),
        }
    }

    #[test]
    fn snapshot_and_full_derivation_agree_on_their_overlap() {
        let full = derive_grounding_state(GroundingInputs::Edges(&[GroundingEdge {
            mode: GroundingMode::Snapshot,
            recorded_version: Some(token("old")),
            outcome: EdgeOutcome::Resolved(token("new")),
        }]));
        assert_eq!(full.kind(), GroundingStateKind::Current);
        assert_eq!(
            classify_in_snapshot(&[SnapshotEdge {
                mode: GroundingMode::Snapshot,
                recorded_version_present: true,
            }]),
            RowGrounding::Judged(full),
            "无 LIVE 的情形两入口必须同判 CURRENT"
        );

        let full2 = derive_grounding_state(GroundingInputs::Edges(&[live(
            None,
            EdgeOutcome::Resolved(token("whatever")),
        )]));
        assert_eq!(full2.kind(), GroundingStateKind::RecheckRequired);
        assert_eq!(
            classify_in_snapshot(&[SnapshotEdge {
                mode: GroundingMode::Live,
                recorded_version_present: false,
            }]),
            RowGrounding::Judged(full2),
            "LIVE+无版本的情形两入口必须同判 RECHECK_REQUIRED"
        );

        assert_eq!(
            classify_in_snapshot(&[SnapshotEdge {
                mode: GroundingMode::Live,
                recorded_version_present: true,
            }]),
            RowGrounding::NotJudged,
            "快照里比不了版本——「没判」不许伪装成「判过且通过」"
        );
    }


    #[test]
    fn non_live_modes_never_make_a_memory_stale() {
        for mode in [GroundingMode::Snapshot, GroundingMode::Immutable] {
            let edges = [GroundingEdge {
                mode,
                recorded_version: Some(token("old")),
                outcome: EdgeOutcome::Resolved(token("brand-new")),
            }];
            assert_eq!(
                kind_of(&edges),
                GroundingStateKind::Current,
                "{mode:?} 的来源变化不应影响 grounding"
            );
        }
    }

    #[test]
    fn no_live_edges_is_vacuously_current() {
        assert_eq!(kind_of(&[]), GroundingStateKind::Current);
    }

    #[test]
    fn live_edge_without_recorded_version_is_recheck_required() {
        let edges = [live(None, EdgeOutcome::Resolved(token("whatever")))];
        assert_eq!(kind_of(&edges), GroundingStateKind::RecheckRequired);
    }

    #[test]
    fn denominator_unavailable_is_cannot_establish() {
        assert_eq!(
            derive_grounding_state(GroundingInputs::DenominatorUnavailable).kind(),
            GroundingStateKind::CannotEstablish
        );
    }

    #[test]
    fn severity_priority_holds_regardless_of_edge_order() {
        let mut edges = vec![
            live(Some("v1"), EdgeOutcome::Resolved(token("v1"))), // CURRENT
            live(Some("v1"), EdgeOutcome::Resolved(token("v2"))), // RECHECK_REQUIRED
            live(Some("v1"), EdgeOutcome::Missing),               // UNRESOLVED
            live(
                Some("v1"),
                EdgeOutcome::ResolveFailed(GroundingResolveError::Permanent("policy".into())),
            ), // CANNOT_ESTABLISH
        ];
        for _ in 0..edges.len() {
            assert_eq!(kind_of(&edges), GroundingStateKind::CannotEstablish);
            edges.rotate_left(1);
        }

        let without_failure = &edges[..3];
        assert_eq!(kind_of(without_failure), GroundingStateKind::Unresolved);
    }

    #[test]
    fn only_current_keeps_the_truth_assumption() {
        assert!(!GroundingStateKind::Current.revokes_current_truth_assumption());
        for k in [
            GroundingStateKind::RecheckRequired,
            GroundingStateKind::Unresolved,
            GroundingStateKind::CannotEstablish,
        ] {
            assert!(k.revokes_current_truth_assumption(), "{k:?} 必须撤销资格");
        }
    }

    #[test]
    fn draft_identity_uses_the_canonical_payload_hash() {
        let draft = EvidenceObjectDraft {
            payload_sha256: payload_sha256(b"resolved bytes"),
            evidence_kind: "ARTIFACT".into(),
        };
        assert_eq!(draft.payload_sha256, payload_sha256(b"resolved bytes"));
        assert_ne!(draft.payload_sha256, payload_sha256(b"other bytes"));
    }
}
