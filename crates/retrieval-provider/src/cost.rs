//! `retrieval-provider::cost` — §19 `费用计算：ModelCallLedger + PricingVersion` — pure cost arithmetic, no SQLx/DB access
//!   (§3/§78.3).
//! Depends-on: crates=[]; services=[];
//!   env=[]; modules=[retrieval-provider::pricing]
//! Called-by: [tests]
//! Invariants: []
//! Spec: §19; §3; §78.3; §19.1

use crate::pricing::PricingVersion;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageSnapshot {
    /// §19.1 separates billable tokens from metered input because rerank bills the query once per document.
    pub billable_tokens: u64,
    /// Generated output tokens are zero for embedding and rerank (§19.1).
    pub output_tokens: u64,
    pub batch: bool,
}

// 费率只从 PricingVersion 取，确保账本可按历史价格快照复算（§19 / §78.1）
/// §19 uses rates per million tokens and applies batch discounts only to input tokens.
pub fn compute_cost(usage: &UsageSnapshot, price: &PricingVersion) -> f64 {
    let discount = if usage.batch {
        price.batch_discount.unwrap_or(0.0)
    } else {
        0.0
    };
    debug_assert!(
        (0.0..=1.0).contains(&discount),
        "batch_discount must be a 0.0..=1.0 fraction (DB CHECK enforces this on write; a \
         Rust-constructed PricingVersion must too, or the formula below goes negative)"
    );
    let input_per_token = price.input_token_price * (1.0 - discount);
    let output_per_token = price.output_token_price.unwrap_or(0.0);
    (usage.billable_tokens as f64 / 1_000_000.0) * input_per_token
        + (usage.output_tokens as f64 / 1_000_000.0) * output_per_token
        + price.request_price.unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn price(input_token_price: f64) -> PricingVersion {
        PricingVersion {
            input_token_price,
            output_token_price: None,
            request_price: None,
            batch_discount: None,
            effective_from: 0,
            effective_to: None,
        }
    }

    #[test]
    fn per_million_token_pricing_scales_linearly() {
        let p = price(0.5); // §19 bootstrap: ¥0.5 / 1M input tokens
        let usage = UsageSnapshot {
            billable_tokens: 1_000_000,
            output_tokens: 0,
            batch: false,
        };
        assert_eq!(compute_cost(&usage, &p), 0.5);

        let half = UsageSnapshot {
            billable_tokens: 500_000,
            output_tokens: 0,
            batch: false,
        };
        assert_eq!(compute_cost(&half, &p), 0.25);
    }

    #[test]
    fn batch_discount_only_applies_when_the_call_is_batched() {
        let p = PricingVersion {
            batch_discount: Some(0.5), // §19 bootstrap: batch ¥0.25 == 0.5 off ¥0.5
            ..price(0.5)
        };
        let non_batch = UsageSnapshot {
            billable_tokens: 1_000_000,
            output_tokens: 0,
            batch: false,
        };
        let batch = UsageSnapshot {
            billable_tokens: 1_000_000,
            output_tokens: 0,
            batch: true,
        };
        assert_eq!(compute_cost(&non_batch, &p), 0.5);
        assert_eq!(compute_cost(&batch, &p), 0.25);
    }

    #[test]
    fn output_token_price_bills_the_generated_tokens() {
        let p = PricingVersion {
            output_token_price: Some(2.0),
            batch_discount: Some(0.5),
            ..price(0.5)
        };
        let usage = UsageSnapshot {
            billable_tokens: 1_000_000, // input: 0.5 * (1-0.5) = 0.25 (batched)
            output_tokens: 1_000_000,   // output: 2.0 (never discounted)
            batch: true,
        };
        assert_eq!(compute_cost(&usage, &p), 2.25);

        let no_output_price = price(0.5);
        let same_usage = UsageSnapshot {
            billable_tokens: 0,
            output_tokens: 1_000_000,
            batch: false,
        };
        assert_eq!(compute_cost(&same_usage, &no_output_price), 0.0);
    }

    #[test]
    fn request_price_is_a_flat_addition() {
        let p = PricingVersion {
            request_price: Some(0.01),
            ..price(0.5)
        };
        let usage = UsageSnapshot {
            billable_tokens: 0,
            output_tokens: 0,
            batch: false,
        };
        assert_eq!(compute_cost(&usage, &p), 0.01);
    }

    #[test]
    fn estimated_and_actual_usage_produce_independently_correct_costs() {
        let p = price(0.5);
        let estimated = UsageSnapshot {
            billable_tokens: 400_000,
            output_tokens: 0,
            batch: false,
        };
        let actual = UsageSnapshot {
            billable_tokens: 550_000,
            output_tokens: 0,
            batch: false,
        };
        assert_eq!(compute_cost(&estimated, &p), 0.2);
        assert_eq!(compute_cost(&actual, &p), 0.275);
        assert_ne!(compute_cost(&estimated, &p), compute_cost(&actual, &p));
    }

    #[test]
    fn same_usage_and_pricing_snapshot_always_yields_the_same_cost() {
        let p = price(0.5);
        let usage = UsageSnapshot {
            billable_tokens: 123_456,
            output_tokens: 0,
            batch: false,
        };
        let first = compute_cost(&usage, &p);
        let second = compute_cost(&usage, &p);
        assert_eq!(first, second);
    }
}
