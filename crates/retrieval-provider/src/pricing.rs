//! `retrieval-provider::pricing` — §19 Pricing Registry — pure snapshot resolution over
//!   `control.provider_pricing_versions` rows.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [retrieval-provider::cost, tests]
//! Invariants: []
//! Spec: §19; §78.1; §3; §78.3

/// Prices loaded from `control.provider_pricing_versions` (§19, migration 0095).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PricingVersion {
    /// Currency units per million input tokens (§19).
    pub input_token_price: f64,
    pub output_token_price: Option<f64>,
    pub request_price: Option<f64>,
    /// Fraction off input-token pricing only (§19).
    pub batch_discount: Option<f64>,
    /// Unix seconds, inclusive (§19 effective window).
    pub effective_from: i64,
    /// Exclusive Unix seconds, with `None` for an open window (§19).
    pub effective_to: Option<i64>,
}

impl PricingVersion {
    fn covers(&self, at: i64) -> bool {
        self.effective_from <= at && self.effective_to.is_none_or(|end| at < end)
    }
}

/// §19 prices historical calls at their original timestamp over rows prefiltered to one `(provider_id, model_id, region)`.
pub fn resolve(versions: &[PricingVersion], at: i64) -> Option<&PricingVersion> {
    versions
        .iter()
        .filter(|v| v.covers(at))
        .max_by_key(|v| v.effective_from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(from: i64, to: Option<i64>, price: f64) -> PricingVersion {
        PricingVersion {
            input_token_price: price,
            output_token_price: None,
            request_price: None,
            batch_discount: None,
            effective_from: from,
            effective_to: to,
        }
    }

    #[test]
    fn resolves_the_window_containing_at() {
        let versions = [version(0, Some(100), 0.5), version(100, None, 0.75)];
        assert_eq!(resolve(&versions, 50).unwrap().input_token_price, 0.5);
        assert_eq!(resolve(&versions, 100).unwrap().input_token_price, 0.75);
        assert_eq!(resolve(&versions, 99).unwrap().input_token_price, 0.5);
    }

    #[test]
    fn effective_to_is_exclusive() {
        let versions = [version(0, Some(100), 0.5)];
        assert!(resolve(&versions, 100).is_none());
    }

    #[test]
    fn open_ended_window_covers_everything_from_effective_from() {
        let versions = [version(100, None, 0.75)];
        assert_eq!(
            resolve(&versions, i64::MAX).unwrap().input_token_price,
            0.75
        );
        assert!(resolve(&versions, 99).is_none());
    }

    #[test]
    fn no_covering_window_returns_none() {
        let versions = [version(0, Some(10), 0.5)];
        assert!(resolve(&versions, 20).is_none());
    }

    #[test]
    fn on_an_overlap_the_newest_effective_from_wins_regardless_of_slice_order() {
        let older = version(0, None, 0.5);
        let newer = version(50, None, 0.9);

        let desc = [newer, older];
        let asc = [older, newer];
        assert_eq!(resolve(&desc, 75).unwrap().input_token_price, 0.9);
        assert_eq!(resolve(&asc, 75).unwrap().input_token_price, 0.9);
    }

    #[test]
    fn a_historical_timestamp_still_resolves_to_the_old_row_after_a_newer_one_is_added() {
        let historical_at = 50;
        let before_update = [version(0, None, 0.5)];
        assert_eq!(
            resolve(&before_update, historical_at)
                .unwrap()
                .input_token_price,
            0.5
        );

        let after_update = [version(0, Some(100), 0.5), version(100, None, 0.9)];
        assert_eq!(
            resolve(&after_update, historical_at)
                .unwrap()
                .input_token_price,
            0.5,
            "the historical call's own timestamp must still land in the pre-update window"
        );
    }
}
