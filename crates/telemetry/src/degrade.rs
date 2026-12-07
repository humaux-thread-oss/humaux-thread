//! `telemetry::degrade` — `DegradeCode`, `Outcome<T>`, and `abstain()`: the single fail-open topology for the whole
//!   workspace (§53).
//! Depends-on: crates=[humaux-domain, smallvec, tracing]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [admin::ops_status, gateway::status, maintenance::resident, retrieval::envelope, retrieval::rerank, telemetry::metrics, tests]
//! Invariants: [abstain() is the only writer of a non-empty degradations; Outcome::also joins codes through it;
//!   abstain() holds the one `degrade_total` increment and the last-fired store]
//! Spec: Baseline §53.3; §41.2; ADR-0057; ADR-0061 D-A

use humaux_domain::error::ErrorCode;
use smallvec::{SmallVec, smallvec};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

macro_rules! degrade_code {
    ($($(#[$doc:meta])* $variant:ident,)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum DegradeCode {
            $($(#[$doc])* $variant,)+
        }

        impl DegradeCode {
            pub const ALL: [DegradeCode; { [$(stringify!($variant)),+].len() }] = [
                $(DegradeCode::$variant,)+
            ];

            /// §53.2 freezes the `degrade_total{code}` label to the PascalCase variant spelling.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(DegradeCode::$variant => stringify!($variant),)+
                }
            }
        }
    };
}

degrade_code! {
    /// ADR-0084 D-D discards scores from a mismatched model and keeps fused order.
    RerankModelMismatch,
    /// ADR-0084 D-D keeps fused order when any rerank executor failure leaves no usable scores (§53.4).
    RerankProviderTimeout,
    EmbedProviderTimeout,
    EgressDenied,
    StatePinMissing,
    StatePinAmbiguous,
    /// Nonterminal counterpart to `ErrorCode::CannotEstablishCompleteness` (§52.2).
    CompletenessUnknown,
    /// Nonterminal counterpart to `ErrorCode::ProjectionLag` (§52.2).
    ProjectionLag,
    GraphExpandCapped,
    /// §23.1② A2 detects invisible closed records from an index undercount without ledger movement.
    ProjectionInvisibleLoss,
    /// An undelivered planner lane falls back to dense only when the caller omitted `mode` (ADR-0055 D-C).
    LaneSubstituted,
    /// ADR-0083 D-C keeps the dense answer and marks the sparse lane `failed`.
    SparseLaneUnavailable,
    DenseLaneUnavailable,
}

impl DegradeCode {
    /// §53.2 uses SCREAMING_SNAKE in `completeness.degradations[]` and PascalCase in metric labels for INV-2.
    pub fn line_format(self) -> String {
        fold(self.as_str())
    }
}

/// §53.2 guarantees reversibility for variant names with neither digits nor consecutive capitals.
pub fn fold(variant_name: &str) -> String {
    let mut out = String::with_capacity(variant_name.len() + 4);
    for (i, ch) in variant_name.chars().enumerate() {
        if ch.is_ascii_uppercase() && i != 0 {
            out.push('_');
        }
        out.push(ch.to_ascii_uppercase());
    }
    out
}

#[cfg(test)]
fn unfold(folded: &str) -> String {
    folded
        .split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect()
}

/// §53.3 requires fail-open paths to return an outcome with degradation via `abstain` (G80-1).
pub struct Outcome<T> {
    pub value: T,
    pub degradations: SmallVec<[DegradeCode; 4]>,
}

impl<T> Outcome<T> {
    pub fn clean(value: T) -> Self {
        Self {
            value,
            degradations: SmallVec::new(),
        }
    }

    /// ADR-0057 D-E reports independent degradations in call order.
    pub fn also(mut self, code: DegradeCode) -> Self {
        self.degradations.extend(abstain(code, ()).degradations);
        self
    }
}

pub type Response<T> = Result<Outcome<T>, ErrorCode>;

struct DegradeTotal([AtomicU64; DegradeCode::ALL.len()]);

impl DegradeTotal {
    fn inc(&self, code: DegradeCode) {
        self.0[slot(code)].fetch_add(1, Ordering::Relaxed);
    }
}

static DEGRADE_TOTAL: DegradeTotal =
    DegradeTotal([const { AtomicU64::new(0) }; DegradeCode::ALL.len()]);

static DEGRADE_LAST_FIRED_UNIX: [AtomicU64; DegradeCode::ALL.len()] =
    [const { AtomicU64::new(0) }; DegradeCode::ALL.len()];

fn slot(code: DegradeCode) -> usize {
    DegradeCode::ALL
        .iter()
        .position(|c| *c == code)
        .expect("DegradeCode::ALL is exhaustive")
}

/// The §53.4 fault contract can assert a single counter increment for the selected code.
pub fn degrade_total_count(code: DegradeCode) -> u64 {
    DEGRADE_TOTAL.0[slot(code)].load(Ordering::Relaxed)
}

/// §4.4 reports Unix seconds of the last firing, with `None` until the first (ADR-0061 D-A).
pub fn degrade_last_fired_unix(code: DegradeCode) -> Option<u64> {
    match DEGRADE_LAST_FIRED_UNIX[slot(code)].load(Ordering::Relaxed) {
        0 => None,
        t => Some(t),
    }
}

/// §53.1 reserves all fail-open exits here so the counter and response envelope carry the same reason.
pub fn abstain<T>(code: DegradeCode, fallback: T) -> Outcome<T> {
    tracing::warn!(target: "degrade", code = code.as_str(), "abstain");
    DEGRADE_TOTAL.inc(code);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DEGRADE_LAST_FIRED_UNIX[slot(code)].store(now, Ordering::Relaxed);
    Outcome {
        value: fallback,
        degradations: smallvec![code],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::error::CONCEPT_PAIRS;

    #[test]
    fn all_has_13_entries() {
        assert_eq!(DegradeCode::ALL.len(), 13);
    }

    #[test]
    fn fold_is_injective_over_all_variants() {
        let mut seen = std::collections::HashSet::new();
        for code in DegradeCode::ALL {
            let name = code.as_str();
            assert!(
                !name.chars().any(|c| c.is_ascii_digit()),
                "{name} contains a digit"
            );
            assert!(
                !name
                    .as_bytes()
                    .windows(2)
                    .any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase()),
                "{name} has consecutive uppercase letters — fold() would not be reversible"
            );
            assert!(
                name.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
                "{name} is not PascalCase (must start uppercase)"
            );
            assert!(
                name.chars().all(|c| c.is_ascii_alphanumeric()),
                "{name} is not PascalCase (non-alphanumeric char)"
            );
            let folded = fold(name);
            assert!(seen.insert(folded.clone()), "fold collision on {folded}");
            assert_eq!(unfold(&folded), name, "fold({name}) does not round-trip");
        }
        assert_eq!(seen.len(), 13);
    }

    #[test]
    fn fold_matches_spec_example() {
        assert_eq!(fold("ProjectionInvisibleLoss"), "PROJECTION_INVISIBLE_LOSS");
        assert_eq!(DegradeCode::ProjectionLag.line_format(), "PROJECTION_LAG");
    }

    #[test]
    fn g52_3_literal_intersection_is_exactly_projection_lag() {
        let degrade_folded: std::collections::HashSet<String> =
            DegradeCode::ALL.iter().map(|c| c.line_format()).collect();
        let error_codes: std::collections::HashSet<&'static str> =
            ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        let intersection: std::collections::HashSet<&str> = degrade_folded
            .iter()
            .map(String::as_str)
            .filter(|s| error_codes.contains(s))
            .collect();

        let expected: std::collections::HashSet<&'static str> = CONCEPT_PAIRS
            .iter()
            .filter(|p| p.literally_same)
            .map(|p| p.error_code)
            .collect();
        assert_eq!(
            intersection, expected,
            "live fold-intersection must equal the §52.2 registry's literally_same rows"
        );
        assert_eq!(
            intersection,
            std::collections::HashSet::from(["PROJECTION_LAG"])
        );
    }

    #[test]
    fn concept_pairs_degrade_variant_matches_a_real_variant() {
        for pair in CONCEPT_PAIRS {
            assert!(
                DegradeCode::ALL
                    .iter()
                    .any(|c| c.as_str() == pair.degrade_variant),
                "CONCEPT_PAIRS entry {} has no matching DegradeCode variant",
                pair.degrade_variant
            );
        }
    }

    #[test]
    fn abstain_increments_exactly_its_own_code() {
        let before_a = degrade_total_count(DegradeCode::EgressDenied);
        let before_b = degrade_total_count(DegradeCode::StatePinMissing);
        let outcome = abstain(DegradeCode::EgressDenied, 0u8);
        assert_eq!(outcome.value, 0);
        assert_eq!(
            outcome.degradations.as_slice(),
            &[DegradeCode::EgressDenied]
        );
        assert_eq!(degrade_total_count(DegradeCode::EgressDenied), before_a + 1);
        assert_eq!(degrade_total_count(DegradeCode::StatePinMissing), before_b);
    }

    #[test]
    fn abstain_sets_last_fired_for_its_own_code_only() {
        // No lib test abstains RerankModelMismatch (slot 0), so it stays unfired.
        let t0 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        abstain(DegradeCode::GraphExpandCapped, ());
        let fired = degrade_last_fired_unix(DegradeCode::GraphExpandCapped);
        assert!(fired.is_some_and(|t| t >= t0), "{fired:?} < {t0}");
        assert_eq!(
            degrade_last_fired_unix(DegradeCode::RerankModelMismatch),
            None
        );
    }

    #[test]
    fn render_seeds_all_thirteen_codes() {
        let mut out = String::new();
        crate::metrics::render_degrade(&mut out);
        assert!(out.starts_with("# HELP degrade_total "), "{out}");
        assert!(out.contains("\n# TYPE degrade_total counter\n"));
        let series: Vec<&str> = out.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(series.len(), 13, "{out}");
        for code in DegradeCode::ALL {
            let prefix = format!("degrade_total{{code=\"{}\"}} ", code.as_str());
            assert!(
                series.iter().any(|l| l.starts_with(&prefix)),
                "missing {prefix}"
            );
        }
    }

    #[test]
    fn also_counts_every_code_through_abstain() {
        let before_a = degrade_total_count(DegradeCode::ProjectionInvisibleLoss);
        let before_b = degrade_total_count(DegradeCode::ProjectionLag);
        let outcome =
            abstain(DegradeCode::ProjectionInvisibleLoss, 7u8).also(DegradeCode::ProjectionLag);
        assert_eq!(outcome.value, 7);
        assert_eq!(
            outcome.degradations.as_slice(),
            &[
                DegradeCode::ProjectionInvisibleLoss,
                DegradeCode::ProjectionLag
            ]
        );
        assert_eq!(
            degrade_total_count(DegradeCode::ProjectionInvisibleLoss),
            before_a + 1
        );
        assert_eq!(
            degrade_total_count(DegradeCode::ProjectionLag),
            before_b + 1
        );
        let clean = Outcome::clean(()).also(DegradeCode::ProjectionLag);
        assert_eq!(clean.degradations.as_slice(), &[DegradeCode::ProjectionLag]);
    }
}
