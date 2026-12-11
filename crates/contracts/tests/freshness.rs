//! `contracts::tests::freshness` — G-M13-5, §21.5 / §50 values-file loading and §78.1 literal guard.
//! Depends-on: crates=[syn]; services=[]; env=[]; modules=[contracts::freshness]
//! Called-by: [cargo-test]
//! Invariants: [missing config inputs fail; exact row set and count; no business durations in signals production]
//! Spec: Baseline §8.5; §21.5; §50; §78.1; §80.1; ADR-0111

use humaux_contracts::freshness::{VALUES, parse_values, values};
use std::collections::BTreeSet;

// §8.5's existing wire set, independently pinned here and against MemoryType::ALL in retrieval's test.
const TYPES: [&str; 12] = [
    "FACT",
    "PREFERENCE",
    "DECISION",
    "REJECTION",
    "STATE",
    "ISSUE",
    "LESSON",
    "CONSTRAINT",
    "PROCEDURE",
    "OUTCOME",
    "REFERENCE",
    "NOTE",
];

#[test]
fn g_m13_5_every_memory_type_has_exactly_one_row() {
    let table = values(&TYPES).expect("G-M13-5 fail: all MemoryType rows must load");
    assert_eq!(table.rows.len(), 12);
    assert_eq!(
        table
            .rows
            .iter()
            .map(|row| row.name.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(TYPES)
    );
    assert_eq!((&*table.policy_id, table.version), ("evidence-per-type", 1));
    println!("G-M13-5 pass: exactly twelve MemoryType rows");
}

#[test]
fn g_m13_5_missing_duplicate_unknown_and_invalid_values_fail_loading() {
    let state = "[[memory_type]]\nname = \"STATE\"\naging_after_days = 7\nstale_after_days = 30\n";
    let missing = parse_values(&VALUES.replace(state, ""), &TYPES).unwrap_err();
    assert_eq!(
        missing.reason,
        "MemoryType rows differ: missing=[\"STATE\"], unknown=[]"
    );
    let duplicate = format!("{VALUES}\n{state}");
    assert_eq!(
        parse_values(&duplicate, &TYPES).unwrap_err().reason,
        "duplicate MemoryType row"
    );
    let unknown = VALUES.replace("\"STATE\"", "\"PLAN\"");
    assert_eq!(
        parse_values(&unknown, &TYPES).unwrap_err().reason,
        "MemoryType rows differ: missing=[\"STATE\"], unknown=[\"PLAN\"]"
    );
    for bad in [
        VALUES.replace("version = 1", "version = 0"),
        VALUES.replace("aging_after_days = 7", "aging_after_days = 31"),
        VALUES.replace("aging_after_days = 7", "aging_after_days = -1"),
        VALUES.replace(
            "aging_after_days = 7",
            "aging_after_days = 18446744073709551615",
        ),
        VALUES.replace("policy_id = \"evidence-per-type\"", "policy_id = \"\""),
    ] {
        assert!(parse_values(&bad, &TYPES).is_err());
    }

    let state_only = "policy_id = \"test\"\nversion = 1\n[[memory_type]]\nname = \"STATE\"";
    for (threshold, reason) in [
        // First day count whose conversion to seconds exceeds u64::MAX.
        (
            "aging_after_days = 213_503_982_334_602",
            "threshold overflows seconds",
        ),
        ("stale_after_days = 30", "invalid thresholds for STATE"),
    ] {
        let raw = format!("{state_only}\n{threshold}");
        assert_eq!(
            parse_values(&raw, &["STATE"]).expect_err(threshold).reason,
            reason
        );
    }
}

// Inspect literal expressions in production Rust. Comments, documentation and wire
// strings can describe a threshold without applying it.
fn numeric(expr: &syn::Expr) -> bool {
    use syn::{Expr, Lit};
    match expr {
        Expr::Lit(value) => matches!(value.lit, Lit::Int(_) | Lit::Float(_)),
        Expr::Binary(value) => numeric(&value.left) && numeric(&value.right),
        Expr::Paren(value) => numeric(&value.expr),
        Expr::Cast(value) => numeric(&value.expr),
        _ => false,
    }
}

fn duration_count(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::MethodCall(call) if matches!(call.method.to_string().as_str(),
        "as_secs" | "as_secs_f64" | "as_secs_f32" | "as_millis" | "as_micros" | "as_nanos"))
}

#[derive(Default)]
struct DurationViolations(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for DurationViolations {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let test_only = module.attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|cfg| cfg == "test")
        });
        if !test_only {
            syn::visit::visit_item_mod(self, module);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            let mut path = path.path.segments.iter().rev();
            if let (Some(method), Some(owner)) = (path.next(), path.next()) {
                let name = method.ident.to_string();
                if owner.ident == "Duration"
                    && (name == "new" || name.starts_with("from_"))
                    && !call.args.is_empty()
                    && call.args.iter().all(numeric)
                {
                    self.0.push(format!("Duration::{name}"));
                }
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_binary(&mut self, expr: &'ast syn::ExprBinary) {
        use syn::BinOp;
        if matches!(
            expr.op,
            BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Eq(_) | BinOp::Ne(_)
        ) && ((duration_count(&expr.left) && numeric(&expr.right))
            || (duration_count(&expr.right) && numeric(&expr.left)))
        {
            self.0.push("duration count compared with literal".into());
        }
        syn::visit::visit_expr_binary(self, expr);
    }
}

fn duration_violations(source: &str) -> Vec<String> {
    use syn::visit::Visit;
    let mut scan = DurationViolations::default();
    scan.visit_file(&syn::parse_file(source).expect("valid signals source"));
    scan.0
}

#[test]
fn g_m13_5_signals_has_no_hardcoded_duration() {
    let violations = duration_violations(include_str!("../../retrieval/src/signals.rs"));
    assert!(
        violations.is_empty(),
        "G-M13-5 fail: literal duration threshold in signals: {violations:?}"
    );
    println!("G-M13-5 pass: no literal duration thresholds in signals production");
}

#[test]
fn g_m13_5_literal_scan_examples() {
    for threshold in [
        "age > Duration::from_secs(7 * 86_400)",
        "age > Duration::from_days(7)",
        "age > Duration::from_millis(604_800_000)",
        "age > Duration::new(604_800, 0)",
        "age > Duration::from_secs_f64(604800.0)",
        "age.as_secs() > 604_800",
        "604800u64 < age.as_secs()",
    ] {
        let source = format!("fn expired(age: Duration) -> bool {{ {threshold} }}");
        assert!(
            !duration_violations(&source).is_empty(),
            "missed {threshold}"
        );
    }
    let allowed = r#"
        fn configured(seconds: u64) -> Duration { Duration::from_secs(seconds) }
        fn age_seconds(age: Duration) -> u64 { age.as_secs() }
        const SAMPLE_COUNT: usize = 604_800;
        // Duration::from_millis(604_800_000)
        const EXAMPLE: &str = "Duration::new(604_800, 0)";
        #[cfg(test)]
        mod tests { const WEEK: Duration = Duration::from_secs(604_800); }
    "#;
    assert!(duration_violations(allowed).is_empty());
}
