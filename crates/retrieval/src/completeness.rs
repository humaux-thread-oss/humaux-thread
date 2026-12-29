//! `retrieval::completeness` — `LedgerCounts` / `CompletenessClass` / `FreshnessClass` / the `ledger::close` and
//!   `classify()` sole constructors (§22.4 / §22.5 / §59).
//! Depends-on: crates=[humaux-domain, humaux-telemetry, serde]; services=[]; env=[]; modules=[domain::context::budget_views, domain::ledger, retrieval::envelope, retrieval::planner]
//! Called-by: [adapters::context_repo, adapters::exact_census, adapters::read_materialize, adapters::retrieve, adapters::serving_repo, adapters::stream_repo, application::recall_read, gateway::context, gateway::memory, retrieval::envelope, retrieval::signals, tests]
//! Invariants: [ledger::close is the sole LedgerClosure constructor; A1 counts tickets, A2's PostgreSQL side
//!   (ProjectionReads) counts memory points (ADR-0057 D-A); classify has six inputs and LedgerClosure::lagging
//!   is the only projection-lag comparison (ADR-0057 D-D/D-E); wire_labels supplies the final observer's closed labels]
//! Spec: §22.4; §22.5; §59; §41.2; §25.3; §78.2; ADR-0057; ADR-0061 D-A; ADR-0061 D-C
//!
//! §22.5 reserves final completeness metric increments for validated envelope outcome assembly.

use std::fmt;
use std::time::Duration;

/// §22.5 requires independent ledger inputs and construction only through `ledger::close`.
#[derive(Debug, Clone)]
pub struct LedgerCounts {
    expected: u64,
    done: u64,
    deleted: u64,
    skipped: u64,
    open_gaps: u64,
    pending: u64,
}

/// The §22.5 completeness contract reserves construction for [`classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompletenessClass {
    /// Every fact in scope was verified present (§59).
    Exact,
    /// Coverage extends across each requested facet (§59).
    // The classifier has no facet counts to establish the coverage required by §22.2.
    #[allow(dead_code)]
    FacetComplete,
    /// Bounds follow the semantic retrieval scope (§59).
    SemanticBounded,
    /// A failed completeness claim carries its reason alongside the known lower bound (§22.4).
    CannotEstablish { reason: CannotEstablishReason },
}

impl CompletenessClass {
    /// §23.3 shares these wire labels with the completeness counter.
    pub(crate) fn wire_labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Exact => ("exact", "none"),
            Self::FacetComplete => ("facet_complete", "none"),
            Self::SemanticBounded => ("semantic_bounded", "none"),
            Self::CannotEstablish { reason } => ("cannot_establish", reason.label()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CannotEstablishReason {
    LedgerNotClosed,
    /// A non-enumerable planner verdict stays `CannotEstablish` (§20.2 / §22.5).
    PredicateNotEnumerable,
    CensusFailed,
    LaneFailed,
    // §23.1② A2 observes Qdrant visibility at envelope assembly.
    #[allow(dead_code)]
    IndexCountUnavailable,
    // ADR-0057 D-A keeps the existing wire label for A2 overcount at envelope assembly.
    #[allow(dead_code)]
    A2OvershootBeyondPending,
    /// §25.5 mandates `cannot_establish` when mandatory context alone exceeds the cap.
    MandatoryContextOverflow,
    CountUnknown,
    CountScopeMismatch,
    PipelineCountMismatch,
    /// §22.4 / §25.3: an unmet Mandatory obligation prevents a completeness claim.
    MandatoryNotSatisfied,
    /// Recall/context lacks a serving projection during provisioning or before legacy activation (ADR-0053 D-E).
    NoServingProjection,
    ProjectionLag,
}

/// §25.5 maps mandatory overflow to `cannot_establish` with its reason and no partial context.
#[must_use]
pub(crate) const fn overflow_class(
    _overflow: &humaux_domain::context::budget_views::MandatoryOverflow,
) -> CompletenessClass {
    CompletenessClass::CannotEstablish {
        reason: CannotEstablishReason::MandatoryContextOverflow,
    }
}

impl CannotEstablishReason {
    fn label(self) -> &'static str {
        match self {
            Self::LedgerNotClosed => "ledger_not_closed",
            Self::PredicateNotEnumerable => "predicate_not_enumerable",
            Self::CensusFailed => "census_failed",
            Self::LaneFailed => "lane_failed",
            Self::IndexCountUnavailable => "index_count_unavailable",
            Self::A2OvershootBeyondPending => "a2_overshoot_beyond_pending",
            Self::MandatoryContextOverflow => "mandatory_context_overflow",
            Self::CountUnknown => "count_unknown",
            Self::CountScopeMismatch => "count_scope_mismatch",
            Self::PipelineCountMismatch => "pipeline_count_mismatch",
            Self::MandatoryNotSatisfied => "mandatory_not_satisfied",
            Self::NoServingProjection => "no_serving_projection",
            Self::ProjectionLag => "projection_lag",
        }
    }
}

/// §22.1 uses the authority count as the denominator and §22.0 requires predicate identity for EXACT.
#[derive(Debug, Clone, PartialEq)]
pub struct ExactEnumeration {
    predicate_id: String,
    total: u64,
    returned: u64,
    excluded_secret: u64,
}

/// A construction-time fault (§50), outside the runtime `ErrorCode` set (§52).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactEnumerationError(pub String);

impl fmt::Display for ExactEnumerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ExactEnumerationError {}

impl ExactEnumeration {
    pub fn new(
        predicate_id: impl Into<String>,
        total: u64,
        returned: u64,
        excluded_secret: u64,
    ) -> Result<Self, ExactEnumerationError> {
        let predicate_id = predicate_id.into();
        if predicate_id.trim().is_empty() {
            return Err(ExactEnumerationError(
                "predicate_id must not be blank — §22.0: class=exact with predicate_id=null \
                 is an invariant violation, so the enumeration cannot even be minted"
                    .to_string(),
            ));
        }
        if returned + excluded_secret > total {
            return Err(ExactEnumerationError(format!(
                "returned ({returned}) + excluded_secret ({excluded_secret}) > total ({total}) \
                 — §22.1: total comes from count(*) in the same transaction snapshot; a readout \
                 that claims more rows than its own denominator is the 分母内生 shape §22.1 \
                 forbids"
            )));
        }
        Ok(Self {
            predicate_id,
            total,
            returned,
            excluded_secret,
        })
    }

    pub fn predicate_id(&self) -> &str {
        &self.predicate_id
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn returned(&self) -> u64 {
        self.returned
    }
    pub fn excluded_secret(&self) -> u64 {
        self.excluded_secret
    }

    /// §22.1 keeps secret rows in the denominator and treats an empty universe as complete.
    pub fn coverage(&self) -> f64 {
        if self.total == 0 {
            1.0
        } else {
            // §22.1 uses a floating ratio, with exact integer conversion through 2^53.
            #[allow(clippy::cast_precision_loss)]
            {
                self.returned as f64 / self.total as f64
            }
        }
    }

    /// Only rows unaccounted for after explicit secret exclusions make this truncated (§22.1).
    pub fn truncated(&self) -> bool {
        self.returned + self.excluded_secret < self.total
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CensusResult {
    ok: bool,
    enumeration: Option<ExactEnumeration>,
}

impl CensusResult {
    pub fn enumerated(enumeration: ExactEnumeration) -> Self {
        Self {
            ok: true,
            enumeration: Some(enumeration),
        }
    }

    /// Semantic results carry no §22.1 enumeration block.
    pub fn ok_without_enumeration() -> Self {
        Self {
            ok: true,
            enumeration: None,
        }
    }

    pub fn failed() -> Self {
        Self {
            ok: false,
            enumeration: None,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.ok
    }

    pub fn enumeration(&self) -> Option<&ExactEnumeration> {
        self.enumeration.as_ref()
    }
}

// `FreshnessClass` 无 §21.5 隐私隐藏规则，故保持 pub（§21.5）
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessClass {
    Fresh,
    Aging,
    Stale,
    Unknown,
}

/// Keep counts from the shared A1/A2 snapshot even when A1 breaks (§22.4, ADR-0057 D-A).
#[derive(Debug, Clone)]
pub enum LedgerClosure {
    Closed(LedgerCounts, ledger::ProjectionReads),
    Broken(LedgerCounts, ledger::ProjectionReads),
}

impl LedgerClosure {
    pub fn is_closed(&self) -> bool {
        matches!(self, Self::Closed(..))
    }

    /// §22.4 requires the observed lower bound even when closure fails.
    pub fn counts(&self) -> &LedgerCounts {
        match self {
            Self::Closed(c, _) | Self::Broken(c, _) => c,
        }
    }

    pub fn points(&self) -> &ledger::ProjectionReads {
        match self {
            Self::Closed(_, p) | Self::Broken(_, p) => p,
        }
    }

    /// ADR-0057 D-D treats an age equal to the threshold as within bounds.
    pub fn lagging(&self, threshold: Duration) -> bool {
        self.points()
            .oldest_pending_age_secs
            .is_some_and(|age| Duration::from_secs(age) > threshold)
    }
}

impl LedgerCounts {
    pub fn expected(&self) -> u64 {
        self.expected
    }
    pub fn done(&self) -> u64 {
        self.done
    }
    pub fn deleted(&self) -> u64 {
        self.deleted
    }
    pub fn skipped(&self) -> u64 {
        self.skipped
    }
    pub fn open_gaps(&self) -> u64 {
        self.open_gaps
    }
    pub fn pending(&self) -> u64 {
        self.pending
    }
}

/// §22.5 confines closure construction to this module while adapters perform the database reads.
pub mod ledger {
    use super::{LedgerClosure, LedgerCounts};

    /// §22.5 requires independent tenant-scoped PostgreSQL reads from one transaction.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct LedgerReads {
        /// `projection.stream_checkpoints.issued_highwater` is projection expected (§23.1②).
        pub expected: u64,
        /// Count the complete `SETTLED_OK` union (§15.2, migration 0167).
        pub done: u64,
        /// Tombstones already count as done and are reported separately for A2 (§23.1②).
        pub deleted: u64,
        // A2 单列不可见的已审计退休项；它不属于 §37 删除，仍计入分母（§37）
        /// Policy skips and audited retirements count as done and on A2's left, with the denominator unchanged (§23.1②, migration 0167).
        pub skipped: u64,
        /// Count `FAILED` and `LOST` via `projection.processing_gaps` (§15.1).
        pub open_gaps: u64,
        /// Count `ISSUED`, `PROCESSING`, `WAITING_KEY` and `RETRY_WAIT` (§15.1).
        pub pending: u64,
    }

    /// A2 uses memory points from `projection.stream_point_ledger` under the same visibility predicate as Qdrant (ADR-0057 D-A/D-L, §6.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ProjectionReads {
        /// Live indexable points form the completeness ratio denominator (ADR-0057 D-A).
        pub points_expected: u64,
        /// Points with no pending ticket and latest `DONE` form A2's visible lower bound (ADR-0057 D-A).
        pub points_settled: u64,
        /// A pending ticket permits zero or one point to be visible (ADR-0057 D-A).
        pub points_in_flight: u64,
        /// Latest `FAILED`, `LOST` or `RETIRED_FAILED` with no pending ticket permits zero or one visible point (ADR-0057 D-L).
        pub points_unsettled: u64,
        /// Live legacy bindings and retired bindings before `DONE` widen the A2 band without changing the ratio (ADR-0068 D-I).
        pub points_retiring: u64,
        /// Whole seconds from the database clock for the oldest `ISSUED`, `PROCESSING` or `RETRY_WAIT` ticket in the snapshot (ADR-0057 D-D).
        pub oldest_pending_age_secs: Option<u64>,
    }

    /// A2 belongs to the envelope because it needs the index visibility count (§22.5 / §23.1②).
    pub fn close(reads: LedgerReads, projection: ProjectionReads) -> LedgerClosure {
        let counts = LedgerCounts {
            expected: reads.expected,
            done: reads.done,
            deleted: reads.deleted,
            skipped: reads.skipped,
            open_gaps: reads.open_gaps,
            pending: reads.pending,
        };
        // 独立取数由适配器完成，fail-closed 分流留在 retrieval 层（§78.3）
        if humaux_domain::ledger::a1_holds(
            reads.expected,
            reads.done,
            reads.open_gaps,
            reads.pending,
        ) {
            LedgerClosure::Closed(counts, projection)
        } else {
            LedgerClosure::Broken(counts, projection)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn close_reports_closed_when_a1_identity_holds() {
            let closure = close(
                LedgerReads {
                    expected: 100,
                    done: 100,
                    deleted: 10,
                    skipped: 0,
                    open_gaps: 0,
                    pending: 0,
                },
                ProjectionReads::default(),
            );
            assert!(closure.is_closed());
            assert_eq!(closure.counts().expected(), 100);
            assert_eq!(closure.counts().deleted(), 10);
        }

        #[test]
        fn close_reports_broken_when_a1_identity_breaks() {
            let closure = close(
                LedgerReads {
                    expected: 100,
                    done: 90,
                    deleted: 0,
                    skipped: 0,
                    open_gaps: 0,
                    pending: 0, // 90+0+0 = 90 != 100
                },
                ProjectionReads::default(),
            );
            assert!(!closure.is_closed());
            assert_eq!(closure.counts().done(), 90);
        }

        /// §23.3's worked example uses the complete `done` union.
        #[test]
        fn close_matches_23_3_worked_example() {
            let closure = close(
                LedgerReads {
                    expected: 98,
                    done: 95,
                    deleted: 3,
                    skipped: 2,
                    open_gaps: 1,
                    pending: 2,
                },
                ProjectionReads::default(),
            );
            assert!(closure.is_closed());
            let c = closure.counts();
            assert_eq!(
                (c.expected(), c.done(), c.deleted(), c.skipped()),
                (98, 95, 3, 2)
            );
        }
    }
}

#[cfg(test)]
thread_local! {
    static FINAL_RECORD_TRACE: std::cell::RefCell<Vec<(&'static str, &'static str)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static REQUESTS_TRACE: std::cell::RefCell<Vec<(&'static str, &'static str)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(crate) fn trace_final_classification(
    intent: crate::request::IntentKind,
    class_label: &'static str,
    reason_label: &'static str,
) {
    FINAL_RECORD_TRACE.with(|trace| trace.borrow_mut().push((class_label, reason_label)));
    REQUESTS_TRACE.with(|trace| trace.borrow_mut().push((intent.as_str(), class_label)));
}

#[cfg(test)]
pub(crate) fn take_final_record_trace() -> Vec<(&'static str, &'static str)> {
    FINAL_RECORD_TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
}

/// `(intent, completeness_class)` of every `humaux_retrieval_requests_total` increment on this
/// thread since the last call.
#[cfg(test)]
pub(crate) fn take_requests_trace() -> Vec<(&'static str, &'static str)> {
    REQUESTS_TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
}

/// §22.5 checks ledger closure before the planner, so even an EXACT predicate cannot establish completeness over a broken ledger.
pub(crate) fn classify(
    planner_output: &crate::planner::PlannerDecision,
    lane_status: crate::envelope::LaneStatus,
    census_result: &CensusResult,
    ledger: &LedgerClosure,
    mandatory_missing: u64,
    lag_threshold: Duration,
) -> CompletenessClass {
    use crate::envelope::LaneStatus;
    use crate::planner::PlannerDecision;

    if !ledger.is_closed() {
        CompletenessClass::CannotEstablish {
            reason: CannotEstablishReason::LedgerNotClosed,
        }
    } else if ledger.lagging(lag_threshold) {
        CompletenessClass::CannotEstablish {
            reason: CannotEstablishReason::ProjectionLag,
        }
    } else if !census_result.is_ok() {
        CompletenessClass::CannotEstablish {
            reason: CannotEstablishReason::CensusFailed,
        }
    } else if lane_status == LaneStatus::Failed {
        CompletenessClass::CannotEstablish {
            reason: CannotEstablishReason::LaneFailed,
        }
    } else if mandatory_missing > 0 {
        CompletenessClass::CannotEstablish {
            reason: CannotEstablishReason::MandatoryNotSatisfied,
        }
    } else {
        match planner_output {
            PlannerDecision::CannotEstablish => CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::PredicateNotEnumerable,
            },
            PlannerDecision::DirectGet(_) | PlannerDecision::Enumerate { .. } => {
                // DOD-014: a processing gap is a known incomplete universe, so an EXACT claim
                // would be a false green even when A1 still holds.
                if ledger.counts().open_gaps() > 0 {
                    CompletenessClass::CannotEstablish {
                        reason: CannotEstablishReason::PipelineCountMismatch,
                    }
                } else {
                    CompletenessClass::Exact
                }
            }
            PlannerDecision::Class(_) => CompletenessClass::SemanticBounded,
        }
    }
}

/// §80.1 G80-6 exposes component labels without recording the final metric reserved for validated envelope assembly.
pub fn classify_for_witness(
    planner_output: &crate::planner::PlannerDecision,
    lane_status: crate::envelope::LaneStatus,
    census_result: &CensusResult,
    ledger: &LedgerClosure,
    mandatory_missing: u64,
    lag_threshold: Duration,
) -> (&'static str, &'static str) {
    let class = classify(
        planner_output,
        lane_status,
        census_result,
        ledger,
        mandatory_missing,
        lag_threshold,
    );
    class.wire_labels()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::IntentKind;
    use humaux_telemetry::metrics::{render_retrieval, retrieval_completeness_total_count};

    #[test]
    fn every_class_reason_pair_has_a_metric_cell() {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = String::new();
        render_retrieval(&mut out);
        let mut check_cell = |class: CompletenessClass| {
            let (label, reason) = class.wire_labels();
            let _ = retrieval_completeness_total_count(label, reason);
            assert!(out.contains(&format!(
                "retrieval_completeness_total{{class=\"{label}\",reason=\"{reason}\"}} "
            )));
            assert!(seen.insert((label, reason)));
        };
        for class in [
            CompletenessClass::Exact,
            CompletenessClass::FacetComplete,
            CompletenessClass::SemanticBounded,
        ] {
            check_cell(class);
        }
        for reason in [
            CannotEstablishReason::LedgerNotClosed,
            CannotEstablishReason::PredicateNotEnumerable,
            CannotEstablishReason::CensusFailed,
            CannotEstablishReason::LaneFailed,
            CannotEstablishReason::IndexCountUnavailable,
            CannotEstablishReason::A2OvershootBeyondPending,
            CannotEstablishReason::MandatoryContextOverflow,
            CannotEstablishReason::CountUnknown,
            CannotEstablishReason::CountScopeMismatch,
            CannotEstablishReason::PipelineCountMismatch,
            CannotEstablishReason::MandatoryNotSatisfied,
            CannotEstablishReason::NoServingProjection,
            CannotEstablishReason::ProjectionLag,
        ] {
            check_cell(CompletenessClass::CannotEstablish { reason });
        }
        assert_eq!(
            seen.len(),
            16,
            "十六个 (class, reason) 组合应当落在十六个不同的格子里"
        );
    }

    use crate::envelope::LaneStatus;
    use crate::planner::{DirectGetLocator, PlannerDecision, QueryClass};

    #[test]
    fn completeness_class_and_freshness_class_have_four_variants_each() {
        fn assert_completeness_exhaustive(c: CompletenessClass) {
            match c {
                CompletenessClass::Exact
                | CompletenessClass::FacetComplete
                | CompletenessClass::SemanticBounded
                | CompletenessClass::CannotEstablish { reason: _ } => {}
            }
        }
        fn assert_freshness_exhaustive(f: FreshnessClass) {
            match f {
                FreshnessClass::Fresh
                | FreshnessClass::Aging
                | FreshnessClass::Stale
                | FreshnessClass::Unknown => {}
            }
        }
        assert_completeness_exhaustive(CompletenessClass::Exact);
        assert_completeness_exhaustive(CompletenessClass::FacetComplete);
        assert_freshness_exhaustive(FreshnessClass::Fresh);
    }

    fn closed_ledger() -> LedgerClosure {
        ledger::close(
            ledger::LedgerReads {
                expected: 10,
                done: 10,
                deleted: 0,
                skipped: 0,
                open_gaps: 0,
                pending: 0,
            },
            ledger::ProjectionReads::default(),
        )
    }

    const LAG: Duration = Duration::from_secs(30);

    fn lagging_ledger(age_secs: u64, a1_holds: bool) -> LedgerClosure {
        ledger::close(
            ledger::LedgerReads {
                expected: 10,
                done: if a1_holds { 9 } else { 5 },
                deleted: 0,
                skipped: 0,
                open_gaps: 0,
                pending: 1,
            },
            ledger::ProjectionReads {
                oldest_pending_age_secs: Some(age_secs),
                ..ledger::ProjectionReads::default()
            },
        )
    }

    /// ADR-0057 D-E fault: deleting the lag arm lets `Enumerate` claim `Exact`.
    #[test]
    fn classify_lag_beyond_threshold_is_cannot_establish_projection_lag() {
        for decision in [
            PlannerDecision::Enumerate {
                predicate_id: "rejected_decisions_v1".to_string(),
            },
            PlannerDecision::Class(QueryClass::Semantic),
        ] {
            let class = classify(
                &decision,
                LaneStatus::Ok,
                &CensusResult::ok_without_enumeration(),
                &lagging_ledger(31, true),
                0,
                LAG,
            );
            assert_eq!(
                class,
                CompletenessClass::CannotEstablish {
                    reason: CannotEstablishReason::ProjectionLag
                },
                "{decision:?} over a lagging projection"
            );
            assert_eq!(class.wire_labels(), ("cannot_establish", "projection_lag"));
        }
        assert_eq!(
            classify(
                &PlannerDecision::Class(QueryClass::Semantic),
                LaneStatus::Failed,
                &CensusResult::failed(),
                &lagging_ledger(31, true),
                1,
                LAG,
            ),
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::ProjectionLag
            }
        );
    }

    /// ADR-0057 D-E fault: moving the lag arm ahead of A1 masks a broken ledger.
    #[test]
    fn classify_ledger_not_closed_outranks_lag() {
        let class = classify(
            &PlannerDecision::Class(QueryClass::Semantic),
            LaneStatus::Ok,
            &CensusResult::ok_without_enumeration(),
            &lagging_ledger(3_600, false),
            0,
            LAG,
        );
        assert_eq!(
            class,
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::LedgerNotClosed
            }
        );
    }

    /// ADR-0057 D-D fault: `>=` rejects a ledger at the allowed threshold.
    #[test]
    fn classify_lag_at_or_below_threshold_is_unchanged() {
        for ledger in [
            lagging_ledger(30, true),
            lagging_ledger(0, true),
            closed_ledger(),
        ] {
            assert!(!ledger.lagging(LAG));
            assert_eq!(
                classify(
                    &PlannerDecision::Class(QueryClass::Semantic),
                    LaneStatus::Ok,
                    &CensusResult::ok_without_enumeration(),
                    &ledger,
                    0,
                    LAG,
                ),
                CompletenessClass::SemanticBounded
            );
        }
        assert!(lagging_ledger(31, true).lagging(LAG));
    }

    fn broken_ledger() -> LedgerClosure {
        ledger::close(
            ledger::LedgerReads {
                expected: 10,
                done: 5,
                deleted: 0,
                skipped: 0,
                open_gaps: 0,
                pending: 0, // 5 != 10
            },
            ledger::ProjectionReads::default(),
        )
    }

    /// DOD-007 (§69) requires refusal for overcounts as well as undercounts.
    fn over_counted_ledger() -> LedgerClosure {
        ledger::close(
            ledger::LedgerReads {
                expected: 10,
                done: 12,
                deleted: 0,
                skipped: 0,
                open_gaps: 0,
                pending: 0, // 12 != 10
            },
            ledger::ProjectionReads::default(),
        )
    }

    #[test]
    fn broken_ledger_yields_cannot_establish_ledger_not_closed_ahead_of_everything_else() {
        for (label, closure) in [("short", broken_ledger()), ("over", over_counted_ledger())] {
            let class = classify(
                &PlannerDecision::Enumerate {
                    predicate_id: "rejected_decisions_v1".to_string(),
                },
                LaneStatus::Ok,
                &CensusResult::ok_without_enumeration(),
                &closure,
                0,
                LAG,
            );
            assert_eq!(
                class,
                CompletenessClass::CannotEstablish {
                    reason: CannotEstablishReason::LedgerNotClosed
                },
                "{label}"
            );
        }
    }

    #[test]
    fn census_failure_yields_cannot_establish_census_failed() {
        let class = classify(
            &PlannerDecision::Class(QueryClass::Semantic),
            LaneStatus::Ok,
            &CensusResult::failed(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(
            class,
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::CensusFailed
            }
        );
    }

    #[test]
    fn failed_lane_yields_cannot_establish_lane_failed() {
        let class = classify(
            &PlannerDecision::Class(QueryClass::Semantic),
            LaneStatus::Failed,
            &CensusResult::ok_without_enumeration(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(
            class,
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::LaneFailed
            }
        );
    }

    /// §25.3 fault: deleting the shortfall check lets both exact and semantic planner results pass.
    #[test]
    fn unmet_mandatory_obligation_yields_cannot_establish_ahead_of_the_planner_leg() {
        for decision in [
            PlannerDecision::Enumerate {
                predicate_id: "rejected_decisions_v1".to_string(),
            },
            PlannerDecision::Class(QueryClass::Semantic),
        ] {
            let class = classify(
                &decision,
                LaneStatus::Ok,
                &CensusResult::ok_without_enumeration(),
                &closed_ledger(),
                1,
                LAG,
            );
            assert_eq!(
                class,
                CompletenessClass::CannotEstablish {
                    reason: CannotEstablishReason::MandatoryNotSatisfied
                },
                "{decision:?} with mandatory_missing=1 must not claim an establishable answer"
            );
            assert_eq!(
                class.wire_labels(),
                ("cannot_establish", "mandatory_not_satisfied")
            );
        }
        assert_eq!(
            classify(
                &PlannerDecision::Class(QueryClass::Semantic),
                LaneStatus::Failed,
                &CensusResult::ok_without_enumeration(),
                &closed_ledger(),
                1,
                LAG,
            ),
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::LaneFailed
            }
        );
    }

    #[test]
    fn planner_cannot_establish_stays_cannot_establish_not_downgraded_to_semantic() {
        let class = classify(
            &PlannerDecision::CannotEstablish,
            LaneStatus::Ok,
            &CensusResult::ok_without_enumeration(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(
            class,
            CompletenessClass::CannotEstablish {
                reason: CannotEstablishReason::PredicateNotEnumerable
            }
        );
    }

    #[test]
    fn enumerate_decision_yields_exact() {
        let class = classify(
            &PlannerDecision::Enumerate {
                predicate_id: "rejected_decisions_v1".to_string(),
            },
            LaneStatus::Ok,
            &CensusResult::ok_without_enumeration(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(class, CompletenessClass::Exact);
    }

    #[test]
    fn direct_get_decision_yields_exact() {
        let class = classify(
            &PlannerDecision::DirectGet(DirectGetLocator::MemoryId(
                "0000-0000-0000-0000-000000000000".to_string(),
            )),
            LaneStatus::Ok,
            &CensusResult::ok_without_enumeration(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(class, CompletenessClass::Exact);
    }

    #[test]
    fn class_decision_falls_back_to_semantic_bounded_never_facet_complete() {
        let class = classify(
            &PlannerDecision::Class(QueryClass::State),
            LaneStatus::Ok,
            &CensusResult::ok_without_enumeration(),
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!(class, CompletenessClass::SemanticBounded);
    }

    #[test]
    fn classify_for_witness_is_label_only() {
        assert!(take_final_record_trace().is_empty());
        let census = CensusResult::enumerated(
            ExactEnumeration::new("rejected_decisions_v1", 1, 1, 0).unwrap(),
        );
        let (class_label, reason_label) = classify_for_witness(
            &PlannerDecision::Enumerate {
                predicate_id: "rejected_decisions_v1".to_string(),
            },
            LaneStatus::Ok,
            &census,
            &closed_ledger(),
            0,
            LAG,
        );
        assert_eq!((class_label, reason_label), ("exact", "none"));
        assert!(take_final_record_trace().is_empty());
    }

    #[test]
    fn exact_enumeration_derives_coverage_and_truncated() {
        let full = ExactEnumeration::new("rejected_decisions_v1", 17, 17, 0).unwrap();
        assert!((full.coverage() - 1.0).abs() < f64::EPSILON);
        assert!(!full.truncated());

        let secret = ExactEnumeration::new("rejected_decisions_v1", 17, 15, 2).unwrap();
        assert!((secret.coverage() - 15.0 / 17.0).abs() < f64::EPSILON);
        assert!(!secret.truncated());
        assert_eq!(secret.excluded_secret(), 2);

        let capped = ExactEnumeration::new("rejected_decisions_v1", 17, 10, 0).unwrap();
        assert!(capped.truncated());
    }

    #[test]
    fn fault_recall_count_cannot_overrun_the_denominator() {
        let err = ExactEnumeration::new("rejected_decisions_v1", 10, 11, 0).unwrap_err();
        assert!(
            err.0.contains("分母内生"),
            "error must name the forbidden shape: {err}"
        );
        assert!(ExactEnumeration::new("rejected_decisions_v1", 10, 9, 2).is_err());
    }

    #[test]
    fn fault_blank_predicate_id_is_unmintable() {
        assert!(ExactEnumeration::new("", 3, 3, 0).is_err());
        assert!(ExactEnumeration::new("   ", 3, 3, 0).is_err());
    }

    #[test]
    fn empty_universe_is_vacuously_complete() {
        let e = ExactEnumeration::new("rejected_decisions_v1", 0, 0, 0).unwrap();
        assert!((e.coverage() - 1.0).abs() < f64::EPSILON);
        assert!(!e.truncated());
    }

    #[test]
    fn census_result_constructors_pin_ok_to_content() {
        let e = ExactEnumeration::new("rejected_decisions_v1", 2, 2, 0).unwrap();
        let enumerated = CensusResult::enumerated(e);
        assert!(enumerated.is_ok());
        assert_eq!(enumerated.enumeration().unwrap().total(), 2);
        assert!(CensusResult::ok_without_enumeration().is_ok());
        assert!(
            CensusResult::ok_without_enumeration()
                .enumeration()
                .is_none()
        );
        assert!(!CensusResult::failed().is_ok());
        assert!(CensusResult::failed().enumeration().is_none());
    }

    #[test]
    fn render_metrics_parses_with_the_registry_label_keys_and_seeds_every_cell() {
        let mut out = String::new();
        render_retrieval(&mut out);
        let rows: [(&str, [&str; 2], usize); 2] = [
            (
                "humaux_retrieval_requests_total",
                ["intent", "completeness_class"],
                16,
            ),
            ("retrieval_completeness_total", ["class", "reason"], 16),
        ];
        for (family, keys, cells) in rows {
            assert!(
                out.contains(&format!("# HELP {family} ")),
                "{family} HELP\n{out}"
            );
            assert!(
                out.contains(&format!("# TYPE {family} counter\n")),
                "{family} TYPE\n{out}"
            );
            let mut series = std::collections::BTreeSet::new();
            for line in out
                .lines()
                .filter(|l| l.starts_with(&format!("{family}{{")))
            {
                let (labels, value) = line
                    .strip_prefix(&format!("{family}{{"))
                    .and_then(|rest| rest.split_once("} "))
                    .unwrap_or_else(|| panic!("unparseable sample: {line}"));
                value
                    .parse::<f64>()
                    .unwrap_or_else(|e| panic!("{line}: {e}"));
                let pairs: Vec<(&str, &str)> = labels
                    .split(',')
                    .map(|kv| {
                        let (k, v) = kv.split_once('=').expect("k=v");
                        (k, v.trim_matches('"'))
                    })
                    .collect();
                let got_keys: Vec<&str> = pairs.iter().map(|(k, _)| *k).collect();
                assert_eq!(got_keys, keys, "{line}");
                series.insert(pairs.iter().map(|(_, v)| v.to_string()).collect::<Vec<_>>());
            }
            assert_eq!(series.len(), cells, "{family}\n{out}");
        }
        for intent in IntentKind::ALL {
            for class in [
                "exact",
                "facet_complete",
                "semantic_bounded",
                "cannot_establish",
            ] {
                assert!(out.contains(&format!(
                    "humaux_retrieval_requests_total{{intent=\"{}\",completeness_class=\"{class}\"}} ",
                    intent.as_str()
                )));
            }
        }
        assert!(out.contains(
            "retrieval_completeness_total{class=\"cannot_establish\",reason=\"projection_lag\"} "
        ));
        assert!(!out.contains("class=\"exact\",reason=\"projection_lag\""));
    }
}
