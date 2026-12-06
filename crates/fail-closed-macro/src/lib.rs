//! `humaux-fail-closed-macro` — `#[fail_closed(threat = "...")]` marks a function as fail-closed for a named threat
//!   model (§53.6: "每个 fail-closed 必须有明确 threat model").
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [crate(humaux-telemetry)]
//! Invariants: []
//! Spec: Baseline §53.6
//!
//! §53.6 (G80-9): the direction-table gate reads the annotated source before macro expansion.

use proc_macro::TokenStream;

/// §53.6 requires a named threat model on every fail-closed function.
#[proc_macro_attribute]
pub fn fail_closed(attr: TokenStream, item: TokenStream) -> TokenStream {
    if has_threat_string(&attr.to_string()) {
        item
    } else {
        let msg = "#[fail_closed] requires threat = \"...\" \
                    (§53.6: 每个 fail-closed 必须有明确 threat model)";
        format!("compile_error!({msg:?});")
            .parse()
            .expect("compile_error! literal is always valid Rust")
    }
}

fn has_threat_string(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find("threat") {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_idx = idx + "threat".len();
        let after_ok = after_idx >= bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            let after = text[after_idx..].trim_start();
            if let Some(after_eq) = after.strip_prefix('=')
                && after_eq.trim_start().starts_with('"')
            {
                return true;
            }
        }
        start = idx + "threat".len();
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_threat_with_string_literal() {
        assert!(has_threat_string("threat = \"example\""));
        assert!(has_threat_string("threat=\"tight\""));
    }

    #[test]
    fn rejects_missing_threat() {
        assert!(!has_threat_string(""));
        assert!(!has_threat_string("other = \"x\""));
    }

    #[test]
    fn rejects_threat_without_string_literal() {
        assert!(!has_threat_string("threat = 5"));
        assert!(!has_threat_string("threat ="));
        assert!(!has_threat_string("threat"));
    }

    #[test]
    fn word_boundary_does_not_match_substring() {
        assert!(!has_threat_string("other_threat = \"x\""));
    }
}
