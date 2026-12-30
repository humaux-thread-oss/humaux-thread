//! `retrieval::counterfactual` — §55.7 / G80-35 single-axis CounterfactualExperimentManifest checks.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[retrieval::request]
//! Called-by: []
//! Invariants: [a mechanism.* attribution is admitted only when control and treatment differ on exactly one
//!   profile axis and that axis equals manifest.changed_axis]
//! Spec: Baseline §55.7; G55-7; G80-35; DOD-087

use crate::request::{RegisteredRetrievalProfile, RetrievalProfileAxes, profile_fingerprint};

/// Baseline §55.7 ten-field counterfactual experiment record.
#[derive(Debug, Clone, PartialEq)]
pub struct CounterfactualExperimentManifest {
    pub experiment_id: String,
    pub fixture_set_id: String,
    pub treatment_profile_fingerprint: String,
    pub control_profile_fingerprint: String,
    pub changed_axis: String,
    pub fixed_randomness_policy: String,
    pub repeated_runs: u32,
    pub measured_delta: f64,
    pub measured_at: String,
    pub artifact_hash: String,
}

/// Fail-closed errors for [`validate_counterfactual_attribution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterfactualAttributionError {
    InvalidMechanismName,
    MissingManifest,
    EmptyManifestField,
    InvalidArtifactHash,
    InvalidRepeatedRuns,
    NonFiniteDelta,
    FingerprintMismatch,
    ChangedAxisCount,
    ChangedAxisMismatch,
}

/// Admit a `mechanism.*` attribution only when the manifest is complete and exactly one axis changed.
pub fn validate_counterfactual_attribution(
    mechanism_name: &str,
    manifest: Option<&CounterfactualExperimentManifest>,
    control_profile: &RegisteredRetrievalProfile,
    treatment_profile: &RegisteredRetrievalProfile,
) -> Result<(), CounterfactualAttributionError> {
    let suffix = mechanism_name
        .strip_prefix("mechanism.")
        .ok_or(CounterfactualAttributionError::InvalidMechanismName)?;
    if suffix.trim().is_empty() {
        return Err(CounterfactualAttributionError::InvalidMechanismName);
    }
    let manifest = manifest.ok_or(CounterfactualAttributionError::MissingManifest)?;
    validate_manifest_fields(manifest)?;
    let control_fp = profile_fingerprint(control_profile);
    let treatment_fp = profile_fingerprint(treatment_profile);
    if manifest.control_profile_fingerprint != control_fp.as_str()
        || manifest.treatment_profile_fingerprint != treatment_fp.as_str()
    {
        return Err(CounterfactualAttributionError::FingerprintMismatch);
    }
    let changed = changed_axes(control_profile, treatment_profile);
    if changed.len() != 1 {
        return Err(CounterfactualAttributionError::ChangedAxisCount);
    }
    if changed[0] != manifest.changed_axis {
        return Err(CounterfactualAttributionError::ChangedAxisMismatch);
    }
    Ok(())
}

fn validate_manifest_fields(
    manifest: &CounterfactualExperimentManifest,
) -> Result<(), CounterfactualAttributionError> {
    let strings = [
        manifest.experiment_id.as_str(),
        manifest.fixture_set_id.as_str(),
        manifest.treatment_profile_fingerprint.as_str(),
        manifest.control_profile_fingerprint.as_str(),
        manifest.changed_axis.as_str(),
        manifest.fixed_randomness_policy.as_str(),
        manifest.measured_at.as_str(),
        manifest.artifact_hash.as_str(),
    ];
    if strings.iter().any(|value| value.trim().is_empty()) {
        return Err(CounterfactualAttributionError::EmptyManifestField);
    }
    if !is_sha256_hex(&manifest.artifact_hash) {
        return Err(CounterfactualAttributionError::InvalidArtifactHash);
    }
    if manifest.repeated_runs < 1 {
        return Err(CounterfactualAttributionError::InvalidRepeatedRuns);
    }
    if !manifest.measured_delta.is_finite() {
        return Err(CounterfactualAttributionError::NonFiniteDelta);
    }
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn changed_axes(
    control: &RegisteredRetrievalProfile,
    treatment: &RegisteredRetrievalProfile,
) -> Vec<&'static str> {
    let RetrievalProfileAxes {
        profile_id: control_profile_id,
        query_transform: control_query_transform,
        top_k: control_top_k,
        cand_multiplier: control_cand_multiplier,
        leg_depth: control_leg_depth,
        rrf_k: control_rrf_k,
        sparse_leg_enabled: control_sparse_leg_enabled,
        sparse_timeout_ms: control_sparse_timeout_ms,
        rerank_enabled: control_rerank_enabled,
        rerank_depth: control_rerank_depth,
        rerank_max_len: control_rerank_max_len,
        rerank_timeout_ms: control_rerank_timeout_ms,
        rerank_threads: control_rerank_threads,
        effective_config_fingerprint: control_effective_config_fingerprint,
    } = control.axes();
    let RetrievalProfileAxes {
        profile_id: treatment_profile_id,
        query_transform: treatment_query_transform,
        top_k: treatment_top_k,
        cand_multiplier: treatment_cand_multiplier,
        leg_depth: treatment_leg_depth,
        rrf_k: treatment_rrf_k,
        sparse_leg_enabled: treatment_sparse_leg_enabled,
        sparse_timeout_ms: treatment_sparse_timeout_ms,
        rerank_enabled: treatment_rerank_enabled,
        rerank_depth: treatment_rerank_depth,
        rerank_max_len: treatment_rerank_max_len,
        rerank_timeout_ms: treatment_rerank_timeout_ms,
        rerank_threads: treatment_rerank_threads,
        effective_config_fingerprint: treatment_effective_config_fingerprint,
    } = treatment.axes();
    let mut changed = Vec::new();
    if control_profile_id != treatment_profile_id {
        changed.push("profile_id");
    }
    if control_query_transform != treatment_query_transform {
        changed.push("query_transform");
    }
    if control_top_k != treatment_top_k {
        changed.push("top_k");
    }
    if control_cand_multiplier != treatment_cand_multiplier {
        changed.push("cand_multiplier");
    }
    if control_leg_depth != treatment_leg_depth {
        changed.push("leg_depth");
    }
    if control_rrf_k != treatment_rrf_k {
        changed.push("rrf_k");
    }
    if control_sparse_leg_enabled != treatment_sparse_leg_enabled {
        changed.push("sparse_leg_enabled");
    }
    if control_sparse_timeout_ms != treatment_sparse_timeout_ms {
        changed.push("sparse_timeout_ms");
    }
    if control_rerank_enabled != treatment_rerank_enabled {
        changed.push("rerank_enabled");
    }
    if control_rerank_depth != treatment_rerank_depth {
        changed.push("rerank_depth");
    }
    if control_rerank_max_len != treatment_rerank_max_len {
        changed.push("rerank_max_len");
    }
    if control_rerank_timeout_ms != treatment_rerank_timeout_ms {
        changed.push("rerank_timeout_ms");
    }
    if control_rerank_threads != treatment_rerank_threads {
        changed.push("rerank_threads");
    }
    let fingerprint_differs =
        control_effective_config_fingerprint != treatment_effective_config_fingerprint;
    let fingerprint_tampered = !control.fingerprint_matches_derived_knobs()
        || !treatment.fingerprint_matches_derived_knobs();
    if (fingerprint_differs && (changed.is_empty() || fingerprint_tampered))
        || (!fingerprint_differs && !changed.is_empty())
    {
        changed.push("effective_config_fingerprint");
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::resolve_registered_retrieval_profile;
    use std::collections::BTreeMap;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn profile(pairs: &[(&str, &str)]) -> RegisteredRetrievalProfile {
        let raw = pairs
            .iter()
            .map(|(key, value)| (format!("retrieval.profile.{key}"), (*value).to_string()))
            .collect::<BTreeMap<_, _>>();
        resolve_registered_retrieval_profile(&raw).expect("registered profile")
    }

    fn manifest_for(
        control: &RegisteredRetrievalProfile,
        treatment: &RegisteredRetrievalProfile,
        changed_axis: &str,
    ) -> CounterfactualExperimentManifest {
        CounterfactualExperimentManifest {
            experiment_id: "exp-1".to_string(),
            fixture_set_id: "fixture-1".to_string(),
            treatment_profile_fingerprint: profile_fingerprint(treatment).as_str().to_string(),
            control_profile_fingerprint: profile_fingerprint(control).as_str().to_string(),
            changed_axis: changed_axis.to_string(),
            fixed_randomness_policy: "fixed-seed".to_string(),
            repeated_runs: 3,
            measured_delta: 0.12,
            measured_at: "2026-12-30T00:00:00Z".to_string(),
            artifact_hash: HASH.to_string(),
        }
    }

    #[test]
    fn valid_single_axis_rerank_or_cand_multiplier_passes() {
        let control = profile(&[]);
        let rerank = profile(&[("rerank_enabled", "true")]);
        let manifest = manifest_for(&control, &rerank, "rerank_enabled");
        validate_counterfactual_attribution(
            "mechanism.rerank_gain",
            Some(&manifest),
            &control,
            &rerank,
        )
        .expect("single rerank axis");

        let wider = profile(&[("cand_multiplier", "6")]);
        let manifest = manifest_for(&control, &wider, "cand_multiplier");
        validate_counterfactual_attribution(
            "mechanism.pool_gain",
            Some(&manifest),
            &control,
            &wider,
        )
        .expect("single cand_multiplier axis");
    }

    /// Baseline §55.7 fault: changing `top_k` alongside `changed_axis` makes two fields differ.
    #[test]
    fn g80_35_rejects_two_changed_axes_when_top_k_also_changes() {
        let control = profile(&[]);
        let treatment = profile(&[("rerank_enabled", "true"), ("top_k", "10")]);
        let manifest = manifest_for(&control, &treatment, "rerank_enabled");
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::ChangedAxisCount)
        );
    }

    #[test]
    fn identical_profiles_are_zero_changed_axes() {
        let control = profile(&[]);
        let manifest = manifest_for(&control, &control, "rerank_enabled");
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &control,
            ),
            Err(CounterfactualAttributionError::ChangedAxisCount)
        );
    }

    #[test]
    fn mismatched_changed_axis_or_tampered_fingerprint_is_rejected() {
        let control = profile(&[]);
        let treatment = profile(&[("rerank_enabled", "true")]);
        let mut manifest = manifest_for(&control, &treatment, "cand_multiplier");
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::ChangedAxisMismatch)
        );

        manifest = manifest_for(&control, &treatment, "rerank_enabled");
        manifest.treatment_profile_fingerprint =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::FingerprintMismatch)
        );

        manifest = manifest_for(&control, &treatment, "rerank_enabled");
        manifest.control_profile_fingerprint =
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::FingerprintMismatch)
        );
    }

    #[test]
    fn changing_effective_config_fingerprint_alongside_another_axis_is_two_axes() {
        let control = profile(&[]);
        let treatment = profile(&[("rerank_enabled", "true")])
            .replace_effective_config_fingerprint("0".repeat(64));
        let manifest = manifest_for(&control, &treatment, "rerank_enabled");
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::ChangedAxisCount)
        );
        assert_eq!(control.changed_axes_against(&treatment).len(), 2);
    }

    #[test]
    fn whitespace_only_required_strings_are_rejected() {
        let control = profile(&[]);
        let treatment = profile(&[("rerank_enabled", "true")]);
        let mut manifest = manifest_for(&control, &treatment, "rerank_enabled");
        manifest.experiment_id = "   ".to_string();
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::EmptyManifestField)
        );
        let manifest = manifest_for(&control, &treatment, "rerank_enabled");
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.   ",
                Some(&manifest),
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::InvalidMechanismName)
        );
    }

    #[test]
    fn missing_manifest_for_mechanism_slice_is_rejected() {
        let control = profile(&[]);
        let treatment = profile(&[("rerank_enabled", "true")]);
        assert_eq!(
            validate_counterfactual_attribution(
                "mechanism.rerank_gain",
                None,
                &control,
                &treatment,
            ),
            Err(CounterfactualAttributionError::MissingManifest)
        );
    }
}
