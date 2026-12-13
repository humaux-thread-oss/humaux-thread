//! `projection::serving` — §16.2 换代期读路由 identity + §16.3 无裁量切换判据 (T5.2/T5.3).
//! Depends-on: crates=[humaux-domain, uuid]; services=[]; env=[]; modules=[domain::ids, projection::stream]
//! Called-by: [application::brief, adapters::context_repo, adapters::private_projection_registry, adapters::projection_worker, adapters::read_materialize, adapters::rebuild, adapters::retrieval_provisioning, adapters::retrieve, adapters::serving_repo, application::projection_maintenance, application::recall_read, gateway::context, gateway::memory, maintenance::projection_serve, maintenance::switch_visible, tests, xtask::soak]
//! Invariants: [pure half of the serving switch: the three-criteria evaluator never reuses one query result for two
//!   independent checks; the SQL and the role_maintenance-only UPDATE live in adapters::serving_repo]
//! Spec: Baseline §6.2.2

use humaux_domain::ids::TenantId;
use uuid::Uuid;

use crate::stream::StreamKey;

/// §16.2: the family deliberately excludes the version because one serving row and its replacement share a family.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamFamily {
    pub tenant_id: TenantId,
    pub scope_kind: String,
    pub scope_id: Uuid,
    pub domain: String,
    pub projection_kind: String,
}

impl StreamFamily {
    pub fn new(
        tenant_id: TenantId,
        scope_kind: impl Into<String>,
        scope_id: Uuid,
        domain: impl Into<String>,
        projection_kind: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id,
            scope_kind: scope_kind.into(),
            scope_id,
            domain: domain.into(),
            projection_kind: projection_kind.into(),
        }
    }

    pub fn with_version(&self, projection_version: impl Into<String>) -> StreamKey {
        StreamKey::new(
            self.tenant_id,
            self.scope_kind.clone(),
            self.scope_id,
            self.domain.clone(),
            self.projection_kind.clone(),
            projection_version,
        )
    }
}

/// §69 distinguishes proven degradation from inconclusive or unavailable comparisons for the §16.3 switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationVerdict {
    /// §69: `new_min >= baseline_min + Δ` and the gate self-check passes.
    Pass,
    /// §69: `baseline_min - new_min >= Δ`.
    Fail,
    /// §69: neither PASS nor FAIL threshold is reached.
    Inconclusive,
    /// §55.3/§55.4 and §69 require a declared and sufficiently resolved benchmark before a comparison can pass.
    CannotEstablish,
}

/// ADR-0053 ties an empty-index count to the physical collection generation so it cannot authorize a different generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationId(pub String);

/// ADR-0053 D-D permits initial activation without a read-back only with independently verified empty input and index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEmpty {
    /// §15.1 requires the expected high-water mark to be read under the checkpoint row lock.
    pub initialized_head: u64,
    /// ADR-0053 requires a generation recheck before committing the activation.
    pub target_generation: GenerationId,
    pub probe_id: Uuid,
    /// §80.1 requires the probe’s own count so an empty ledger alone cannot pass the empty-index check.
    pub probe_visible: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationEvidence {
    /// §23.1② requires a live count tagged with the counted version and leaves unavailable counts absent.
    VisibleThrough(Option<(String, u64)>),
    VerifiedEmpty(VerifiedEmpty),
}

#[derive(Debug, Clone)]
pub struct SwitchCriteria {
    pub shadow: ActivationEvidence,
    /// §16.3 requires an independent count with the same filters and instant as the shadow count, except for the version.
    pub visible_serving: Option<(String, u64)>,
    /// ADR-0017 derives first activation from checkpoint rows because there is no serving baseline to compare against.
    pub first_activation: bool,
    pub shadow_open_gaps: u64,
    pub continuation: ContinuationVerdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchRejection {
    VisibleUnavailable,
    VisibleMismatch,
    VisibleSameVersionDeclared,
    /// ADR-0040 requires the switch transaction to verify measurement tags against actual checkpoint versions.
    VisibleVersionMismatch,
    OpenGaps,
    EmptyEvidenceOffFirstActivation,
    EmptyEvidenceNotEmpty,
    BenchmarkNotPass,
}

/// §16.3 requires every applicable criterion to pass without a manual override.
pub fn evaluate_switch(criteria: &SwitchCriteria) -> Result<(), Vec<SwitchRejection>> {
    let mut rejections = Vec::new();

    match &criteria.shadow {
        ActivationEvidence::VerifiedEmpty(empty) => {
            // ADR-0053: only a family’s initial activation can use emptiness as evidence.
            if !criteria.first_activation || criteria.visible_serving.is_some() {
                rejections.push(SwitchRejection::EmptyEvidenceOffFirstActivation);
            }
            if empty.initialized_head != 0 || empty.probe_visible != 0 {
                rejections.push(SwitchRejection::EmptyEvidenceNotEmpty);
            }
        }
        ActivationEvidence::VisibleThrough(visible_shadow) => {
            match (visible_shadow, &criteria.visible_serving) {
                (Some(_), None) if criteria.first_activation => {}
                (Some((shadow_version, _)), Some((serving_version, _)))
                    if shadow_version == serving_version =>
                {
                    // §16.3 and G80-28 require distinct versions so a count cannot be compared to itself.
                    rejections.push(SwitchRejection::VisibleSameVersionDeclared);
                }
                (Some((_, shadow_count)), Some((_, serving_count)))
                    if shadow_count == serving_count => {}
                (Some(_), Some(_)) => rejections.push(SwitchRejection::VisibleMismatch),
                _ => rejections.push(SwitchRejection::VisibleUnavailable),
            }
        }
    }

    if criteria.shadow_open_gaps != 0 {
        rejections.push(SwitchRejection::OpenGaps);
    }

    // ADR-0017: first activation has no serving benchmark baseline, but proven degradation still blocks it.
    let benchmark_refused = if criteria.first_activation {
        criteria.continuation == ContinuationVerdict::Fail
    } else {
        criteria.continuation != ContinuationVerdict::Pass
    };
    if benchmark_refused {
        rejections.push(SwitchRejection::BenchmarkNotPass);
    }

    if rejections.is_empty() {
        Ok(())
    } else {
        Err(rejections)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family() -> StreamFamily {
        StreamFamily::new(
            TenantId::new(),
            "workspace",
            Uuid::now_v7(),
            "code",
            "retrieval_card",
        )
    }

    fn all_true() -> SwitchCriteria {
        SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(Some(("v2".to_string(), 10))),
            visible_serving: Some(("v1".to_string(), 10)),
            first_activation: false,
            shadow_open_gaps: 0,
            continuation: ContinuationVerdict::Pass,
        }
    }

    fn verified_empty() -> SwitchCriteria {
        SwitchCriteria {
            shadow: ActivationEvidence::VerifiedEmpty(VerifiedEmpty {
                initialized_head: 0,
                target_generation: GenerationId("c@0f".to_string()),
                probe_id: Uuid::now_v7(),
                probe_visible: 0,
            }),
            visible_serving: None,
            first_activation: true,
            shadow_open_gaps: 0,
            continuation: ContinuationVerdict::CannotEstablish,
        }
    }

    fn with_empty(mut c: SwitchCriteria, f: impl FnOnce(&mut VerifiedEmpty)) -> SwitchCriteria {
        if let ActivationEvidence::VerifiedEmpty(empty) = &mut c.shadow {
            f(empty);
        }
        c
    }

    #[test]
    fn verified_empty_is_accepted_on_first_activation_with_zero_head_and_zero_probe() {
        assert_eq!(evaluate_switch(&verified_empty()), Ok(()));
    }

    #[test]
    fn verified_empty_off_first_activation_is_refused() {
        let c = SwitchCriteria {
            first_activation: false,
            ..verified_empty()
        };
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![
                SwitchRejection::EmptyEvidenceOffFirstActivation,
                SwitchRejection::BenchmarkNotPass
            ])
        );
    }

    #[test]
    fn verified_empty_with_nonzero_initialized_head_is_refused() {
        let c = with_empty(verified_empty(), |e| e.initialized_head = 1);
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::EmptyEvidenceNotEmpty])
        );
    }

    #[test]
    fn verified_empty_with_nonzero_probe_visible_is_refused() {
        let c = with_empty(verified_empty(), |e| e.probe_visible = 1);
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::EmptyEvidenceNotEmpty])
        );
    }

    #[test]
    fn verified_empty_still_refuses_open_gaps() {
        let c = SwitchCriteria {
            shadow_open_gaps: 1,
            ..verified_empty()
        };
        assert_eq!(evaluate_switch(&c), Err(vec![SwitchRejection::OpenGaps]));
    }

    #[test]
    fn verified_empty_with_a_serving_count_is_refused() {
        let c = SwitchCriteria {
            visible_serving: Some(("v1".to_string(), 0)),
            ..verified_empty()
        };
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::EmptyEvidenceOffFirstActivation])
        );
    }

    #[test]
    fn visible_through_first_activation_behaviour_is_unchanged() {
        let first = SwitchCriteria {
            visible_serving: None,
            first_activation: true,
            continuation: ContinuationVerdict::CannotEstablish,
            ..all_true()
        };
        assert_eq!(evaluate_switch(&first), Ok(()));
        let no_read_back = SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(None),
            ..first.clone()
        };
        assert_eq!(
            evaluate_switch(&no_read_back),
            Err(vec![SwitchRejection::VisibleUnavailable])
        );
        let gaps = SwitchCriteria {
            shadow_open_gaps: 2,
            ..first.clone()
        };
        assert_eq!(evaluate_switch(&gaps), Err(vec![SwitchRejection::OpenGaps]));
        let proven_worse = SwitchCriteria {
            continuation: ContinuationVerdict::Fail,
            ..first.clone()
        };
        assert_eq!(
            evaluate_switch(&proven_worse),
            Err(vec![SwitchRejection::BenchmarkNotPass])
        );
        let not_first = SwitchCriteria {
            first_activation: false,
            ..first
        };
        assert!(
            evaluate_switch(&not_first)
                .unwrap_err()
                .contains(&SwitchRejection::VisibleUnavailable)
        );
    }

    #[test]
    fn first_activation_accepts_a_shadow_read_back_without_a_serving_version() {
        let criteria = SwitchCriteria {
            visible_serving: None,
            first_activation: true,
            ..all_true()
        };
        assert_eq!(evaluate_switch(&criteria), Ok(()));
    }

    #[test]
    fn first_activation_still_needs_the_shadow_read_back_and_no_open_gaps() {
        let no_shadow = SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(None),
            visible_serving: None,
            first_activation: true,
            ..all_true()
        };
        assert_eq!(
            evaluate_switch(&no_shadow),
            Err(vec![SwitchRejection::VisibleUnavailable])
        );
        let gaps = SwitchCriteria {
            visible_serving: None,
            first_activation: true,
            shadow_open_gaps: 1,
            ..all_true()
        };
        assert_eq!(evaluate_switch(&gaps), Err(vec![SwitchRejection::OpenGaps]));
    }

    #[test]
    fn a_missing_serving_version_without_first_activation_is_still_unavailable() {
        let criteria = SwitchCriteria {
            visible_serving: None,
            ..all_true()
        };
        assert_eq!(
            evaluate_switch(&criteria),
            Err(vec![SwitchRejection::VisibleUnavailable])
        );
    }

    #[test]
    fn stream_family_with_version_composes_a_stream_key() {
        let f = family();
        let key = f.with_version("v2");
        assert_eq!(key.tenant_id, f.tenant_id);
        assert_eq!(key.scope_kind, f.scope_kind);
        assert_eq!(key.scope_id, f.scope_id);
        assert_eq!(key.domain, f.domain);
        assert_eq!(key.projection_kind, f.projection_kind);
        assert_eq!(key.projection_version, "v2");
    }

    #[test]
    fn evaluate_switch_ok_when_all_three_criteria_hold() {
        assert_eq!(evaluate_switch(&all_true()), Ok(()));
    }

    #[test]
    fn evaluate_switch_flips_red_when_shadow_is_missing_one_point() {
        let baseline = all_true();
        assert_eq!(
            evaluate_switch(&baseline),
            Ok(()),
            "baseline must be a genuine positive control before the injection is meaningful"
        );

        let mut injected = baseline.clone();
        let ActivationEvidence::VisibleThrough(Some((version, count))) = baseline.shadow.clone()
        else {
            unreachable!("all_true() carries a VisibleThrough count")
        };
        injected.shadow = ActivationEvidence::VisibleThrough(Some((version, count - 1)));

        let result = evaluate_switch(&injected);
        assert_ne!(
            result,
            Ok(()),
            "criterion ① must flip real ⇒ false under a one-point shadow shortfall, not stay Ok \
             (a still-Ok result here is the always-true gate §16.3 warns about)"
        );
        assert_eq!(result, Err(vec![SwitchRejection::VisibleMismatch]));
    }

    #[test]
    fn evaluate_switch_rejects_when_both_sides_declare_the_same_version() {
        let c = SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(Some(("v1".to_string(), 10))),
            visible_serving: Some(("v1".to_string(), 10)),
            first_activation: false,
            shadow_open_gaps: 0,
            continuation: ContinuationVerdict::Pass,
        };
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::VisibleSameVersionDeclared]),
            "identical declared versions must never be trusted as a real shadow/serving \
             comparison, even with equal counts"
        );
    }

    #[test]
    fn evaluate_switch_rejects_when_visible_unavailable_on_either_side() {
        let mut c = all_true();
        c.shadow = ActivationEvidence::VisibleThrough(None);
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::VisibleUnavailable])
        );

        let mut c2 = all_true();
        c2.visible_serving = None;
        assert_eq!(
            evaluate_switch(&c2),
            Err(vec![SwitchRejection::VisibleUnavailable])
        );
    }

    #[test]
    fn a_taken_visible_count_clears_visible_unavailable_and_a_missing_one_restores_it() {
        let taken = SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(Some(("v2".to_string(), 100))),
            visible_serving: Some(("v1".to_string(), 100)),
            first_activation: false,
            shadow_open_gaps: 0,
            continuation: ContinuationVerdict::CannotEstablish,
        };
        assert_eq!(
            evaluate_switch(&taken),
            Err(vec![SwitchRejection::BenchmarkNotPass]),
            "with both counts taken, the only surviving refusal is §69's undeclared baseline \
             (card 20) — criterion ① must not still report VisibleUnavailable"
        );

        let first = SwitchCriteria {
            visible_serving: None,
            first_activation: true,
            ..taken.clone()
        };
        assert_eq!(evaluate_switch(&first), Ok(()));

        for missing in [
            SwitchCriteria {
                shadow: ActivationEvidence::VisibleThrough(None),
                ..taken.clone()
            },
            SwitchCriteria {
                visible_serving: None,
                ..taken.clone()
            },
        ] {
            assert!(
                evaluate_switch(&missing)
                    .unwrap_err()
                    .contains(&SwitchRejection::VisibleUnavailable),
                "an untaken count must stay VisibleUnavailable, never be read as 0"
            );
        }
    }

    #[test]
    fn evaluate_switch_rejects_on_open_gaps() {
        let mut c = all_true();
        c.shadow_open_gaps = 1;
        assert_eq!(evaluate_switch(&c), Err(vec![SwitchRejection::OpenGaps]));
    }

    #[test]
    fn evaluate_switch_rejects_when_benchmark_cannot_establish() {
        let mut c = all_true();
        c.continuation = ContinuationVerdict::CannotEstablish;
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::BenchmarkNotPass])
        );
    }

    #[test]
    fn evaluate_switch_rejects_when_benchmark_inconclusive() {
        let mut c = all_true();
        c.continuation = ContinuationVerdict::Inconclusive;
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::BenchmarkNotPass])
        );
    }

    #[test]
    fn first_activation_needs_no_benchmark_because_there_is_no_baseline() {
        for verdict in [
            ContinuationVerdict::CannotEstablish,
            ContinuationVerdict::Inconclusive,
            ContinuationVerdict::Pass,
        ] {
            let c = SwitchCriteria {
                visible_serving: None,
                first_activation: true,
                continuation: verdict,
                ..all_true()
            };
            assert_eq!(evaluate_switch(&c), Ok(()), "first activation, {verdict:?}");
        }
    }

    #[test]
    fn first_activation_still_refuses_a_proven_degradation() {
        let c = SwitchCriteria {
            visible_serving: None,
            first_activation: true,
            continuation: ContinuationVerdict::Fail,
            ..all_true()
        };
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::BenchmarkNotPass])
        );
    }

    #[test]
    fn a_real_promotion_still_requires_the_benchmark_to_pass() {
        for verdict in [
            ContinuationVerdict::CannotEstablish,
            ContinuationVerdict::Inconclusive,
            ContinuationVerdict::Fail,
        ] {
            let c = SwitchCriteria {
                continuation: verdict,
                ..all_true()
            };
            assert_eq!(
                evaluate_switch(&c),
                Err(vec![SwitchRejection::BenchmarkNotPass]),
                "non-first activation, {verdict:?}"
            );
        }
    }

    #[test]
    fn evaluate_switch_rejects_when_benchmark_fails() {
        let mut c = all_true();
        c.continuation = ContinuationVerdict::Fail;
        assert_eq!(
            evaluate_switch(&c),
            Err(vec![SwitchRejection::BenchmarkNotPass])
        );
    }

    #[test]
    fn evaluate_switch_reports_every_failing_criterion_at_once() {
        let c = SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(Some(("v2".to_string(), 9))),
            visible_serving: Some(("v1".to_string(), 10)),
            first_activation: false,
            shadow_open_gaps: 3,
            continuation: ContinuationVerdict::Fail,
        };
        let err = evaluate_switch(&c).unwrap_err();
        assert_eq!(
            err,
            vec![
                SwitchRejection::VisibleMismatch,
                SwitchRejection::OpenGaps,
                SwitchRejection::BenchmarkNotPass,
            ]
        );
    }
}
