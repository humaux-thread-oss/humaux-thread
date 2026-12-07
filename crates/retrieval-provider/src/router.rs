//! `retrieval-provider::router` — §19 Provider Route resolution (T7.2).
//! Depends-on: crates=[humaux-domain, uuid]; services=[]; env=[]; modules=[domain::ids, retrieval-provider::contract,
//!   retrieval-provider::failover]
//! Called-by: [retrieval-provider::adapters, tests]
//! Invariants: []
//! Spec: §19; §3; §78.3

use std::time::SystemTime;

use humaux_domain::ids::TenantId;
use uuid::Uuid;

/// The migration 0088 CHECK limits route purposes to dense embedding and rerank (§19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoutePurpose {
    Embedding,
    Rerank,
}

impl RoutePurpose {
    /// Matches the shared SQL wire literals (migrations 0061 and 0088).
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Embedding => "RETRIEVAL_EMBEDDING",
            Self::Rerank => "RETRIEVAL_RERANK",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouteCandidate {
    pub route_id: Uuid,
    /// `NULL` in the DB = platform-wide default route (migrations/0088 header).
    pub tenant_id: Option<TenantId>,
    /// `NULL` in the DB = region-agnostic.
    pub region: Option<String>,
    pub purpose: RoutePurpose,
    pub embedding_provider_id: Option<String>,
    pub embedding_model_id: Option<String>,
    /// Migration 0089 requires an independent dimension for embedding routes.
    pub embedding_dimension: Option<u32>,
    pub rerank_provider_id: Option<String>,
    pub rerank_model_id: Option<String>,
    pub priority: i32,
    pub enabled: bool,
    pub effective_from: SystemTime,
    /// `None` = still in effect (no upper bound).
    pub effective_to: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct RouteQuery {
    pub tenant_id: TenantId,
    pub region: Option<String>,
    pub purpose: RoutePurpose,
    pub as_of: SystemTime,
}

/// Route selection checks only provider, model and dimension of the committed projection (§19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRef {
    pub provider_id: String,
    pub model_id: String,
    pub dimension: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteRejection {
    WrongPurpose,
    TenantMismatch,
    RegionMismatch,
    Disabled,
    NotYetEffective,
    Expired,
    /// §19 Embedding Provider Failover 硬规则.
    ProjectionIncompatible {
        candidate: ProjectionRef,
        required: ProjectionRef,
    },
    PolicyRejected(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub route_id: Uuid,
    pub provider_id: String,
    pub model_id: String,
    pub priority: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRoute {
    pub attempted: usize,
}

fn in_effective_window(
    candidate: &RouteCandidate,
    as_of: SystemTime,
) -> Result<(), RouteRejection> {
    if as_of < candidate.effective_from {
        return Err(RouteRejection::NotYetEffective);
    }
    if let Some(effective_to) = candidate.effective_to
        && as_of >= effective_to
    {
        return Err(RouteRejection::Expired);
    }
    Ok(())
}

const UNTRACKED_PROJECTION_AXES_PLACEHOLDER: &str = "";

fn to_failover_contract(reference: &ProjectionRef) -> crate::failover::ProjectionContract {
    crate::failover::ProjectionContract {
        provider_id: crate::contract::ProviderId(reference.provider_id.clone()),
        model_id: crate::contract::ModelId(reference.model_id.clone()),
        model_revision: UNTRACKED_PROJECTION_AXES_PLACEHOLDER.to_string(),
        dimension: reference.dimension,
        normalization: crate::failover::Normalization::None,
        projection_version: UNTRACKED_PROJECTION_AXES_PLACEHOLDER.to_string(),
    }
}

/// §19 shares the projection comparator here because the route must be selected before a permit can bind its processor.
fn projection_compatible(
    candidate: &RouteCandidate,
    current_projection: Option<&ProjectionRef>,
) -> Result<(), RouteRejection> {
    if candidate.purpose != RoutePurpose::Embedding {
        return Ok(());
    }
    let Some(required) = current_projection else {
        return Ok(());
    };
    // Migrations 0088/0089 require provider, model and dimension on every embedding row.
    let candidate_ref = ProjectionRef {
        provider_id: candidate.embedding_provider_id.clone().unwrap_or_default(),
        model_id: candidate.embedding_model_id.clone().unwrap_or_default(),
        dimension: candidate.embedding_dimension.unwrap_or_default(),
    };
    use crate::failover::EmbeddingFailoverDecision;
    match crate::failover::projection_contracts_compatible(
        &to_failover_contract(required),
        &to_failover_contract(&candidate_ref),
    ) {
        EmbeddingFailoverDecision::CompatibleFailover => Ok(()),
        EmbeddingFailoverDecision::RequiresProjectionMigration(_) => {
            Err(RouteRejection::ProjectionIncompatible {
                candidate: candidate_ref,
                required: required.clone(),
            })
        }
    }
}

/// §19 applies structural filters before the caller's admission checks, which may involve I/O.
pub fn reject_reason(
    candidate: &RouteCandidate,
    query: &RouteQuery,
    current_projection: Option<&ProjectionRef>,
    admit: &dyn Fn(&RouteCandidate) -> Result<(), String>,
) -> Option<RouteRejection> {
    if candidate.purpose != query.purpose {
        return Some(RouteRejection::WrongPurpose);
    }
    if let Some(tenant_id) = candidate.tenant_id
        && tenant_id != query.tenant_id
    {
        return Some(RouteRejection::TenantMismatch);
    }
    if let Some(region) = &candidate.region
        && Some(region.as_str()) != query.region.as_deref()
    {
        return Some(RouteRejection::RegionMismatch);
    }
    if !candidate.enabled {
        return Some(RouteRejection::Disabled);
    }
    if let Err(reason) = in_effective_window(candidate, query.as_of) {
        return Some(reason);
    }
    if let Err(reason) = projection_compatible(candidate, current_projection) {
        return Some(reason);
    }
    if let Err(msg) = admit(candidate) {
        return Some(RouteRejection::PolicyRejected(msg));
    }
    None
}

/// Migration 0088 leaves shared routes eligible while preferring tenant, region, then priority with a stable route-ID tie-break.
fn ordering_key(candidate: &RouteCandidate) -> (bool, bool, i32, Uuid) {
    (
        candidate.tenant_id.is_some(),
        candidate.region.is_some(),
        candidate.priority,
        candidate.route_id,
    )
}

/// The caller supplies health, quota, cost and data-class admission checks (§19).
pub fn resolve(
    candidates: &[RouteCandidate],
    query: &RouteQuery,
    current_projection: Option<&ProjectionRef>,
    admit: &dyn Fn(&RouteCandidate) -> Result<(), String>,
) -> Result<ResolvedRoute, NoRoute> {
    let winner = candidates
        .iter()
        .filter(|c| reject_reason(c, query, current_projection, admit).is_none())
        .max_by_key(|c| ordering_key(c));

    match winner {
        Some(c) => Ok(match query.purpose {
            RoutePurpose::Embedding => ResolvedRoute {
                route_id: c.route_id,
                provider_id: c.embedding_provider_id.clone().unwrap_or_default(),
                model_id: c.embedding_model_id.clone().unwrap_or_default(),
                priority: c.priority,
            },
            RoutePurpose::Rerank => ResolvedRoute {
                route_id: c.route_id,
                provider_id: c.rerank_provider_id.clone().unwrap_or_default(),
                model_id: c.rerank_model_id.clone().unwrap_or_default(),
                priority: c.priority,
            },
        }),
        None => Err(NoRoute {
            attempted: candidates.len(),
        }),
    }
}

pub(crate) fn resolve_configured_embedding(
    mut candidates: Vec<RouteCandidate>,
    query: &RouteQuery,
    provider: &str,
    model: &str,
    dimension: u32,
) -> Result<ResolvedRoute, NoRoute> {
    let configured = ProjectionRef {
        provider_id: provider.to_owned(),
        model_id: model.to_owned(),
        dimension,
    };
    // Existing deployments can have a configured route without a control-plane row.
    candidates.push(RouteCandidate {
        route_id: Uuid::nil(),
        tenant_id: None,
        region: None,
        purpose: RoutePurpose::Embedding,
        embedding_provider_id: Some(configured.provider_id.clone()),
        embedding_model_id: Some(configured.model_id.clone()),
        embedding_dimension: Some(configured.dimension),
        rerank_provider_id: None,
        rerank_model_id: None,
        priority: i32::MIN,
        enabled: true,
        effective_from: SystemTime::UNIX_EPOCH,
        effective_to: None,
    });
    resolve(&candidates, query, Some(&configured), &|_| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn tenant(n: u8) -> TenantId {
        TenantId(Uuid::from_u128(n as u128))
    }

    fn next_route_id() -> Uuid {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        Uuid::from_u128(COUNTER.fetch_add(1, Ordering::Relaxed) as u128)
    }

    fn route(purpose: RoutePurpose) -> RouteCandidate {
        RouteCandidate {
            route_id: next_route_id(),
            tenant_id: None,
            region: None,
            purpose,
            embedding_provider_id: (purpose == RoutePurpose::Embedding)
                .then(|| "dashscope".to_string()),
            embedding_model_id: (purpose == RoutePurpose::Embedding)
                .then(|| "text-embedding-v4".to_string()),
            embedding_dimension: (purpose == RoutePurpose::Embedding).then_some(1024),
            rerank_provider_id: (purpose == RoutePurpose::Rerank).then(|| "dashscope".to_string()),
            rerank_model_id: (purpose == RoutePurpose::Rerank).then(|| "qwen3-rerank".to_string()),
            priority: 0,
            enabled: true,
            effective_from: SystemTime::UNIX_EPOCH,
            effective_to: None,
        }
    }

    fn query(tenant_id: TenantId) -> RouteQuery {
        RouteQuery {
            tenant_id,
            region: None,
            purpose: RoutePurpose::Embedding,
            as_of: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
        }
    }

    fn admit_all(_c: &RouteCandidate) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn tenant_specific_route_beats_global_default_at_equal_priority() {
        let t = tenant(1);
        let mut global = route(RoutePurpose::Embedding);
        global.embedding_model_id = Some("global-model".into());
        let mut specific = route(RoutePurpose::Embedding);
        specific.tenant_id = Some(t);
        specific.embedding_model_id = Some("tenant-model".into());

        let candidates = [global, specific];
        let resolved = resolve(&candidates, &query(t), None, &admit_all).expect("must resolve");
        assert_eq!(resolved.model_id, "tenant-model");
    }

    #[test]
    fn region_specific_route_beats_region_agnostic_at_equal_priority() {
        let t = tenant(1);
        let mut agnostic = route(RoutePurpose::Embedding);
        agnostic.embedding_model_id = Some("agnostic-model".into());
        let mut specific = route(RoutePurpose::Embedding);
        specific.region = Some("cn-hangzhou".into());
        specific.embedding_model_id = Some("region-model".into());

        let candidates = [agnostic, specific];
        let mut q = query(t);
        q.region = Some("cn-hangzhou".into());
        let resolved = resolve(&candidates, &q, None, &admit_all).expect("must resolve");
        assert_eq!(resolved.model_id, "region-model");
    }

    #[test]
    fn region_specific_route_does_not_match_a_different_region_query() {
        let t = tenant(1);
        let mut wrong_region = route(RoutePurpose::Embedding);
        wrong_region.region = Some("us-east-1".into());
        let candidates = [wrong_region];
        let mut q = query(t);
        q.region = Some("cn-hangzhou".into());
        assert_eq!(
            resolve(&candidates, &q, None, &admit_all),
            Err(NoRoute { attempted: 1 })
        );
    }

    #[test]
    fn wrong_purpose_never_matches_regardless_of_priority() {
        let t = tenant(1);
        let mut rerank_route = route(RoutePurpose::Rerank);
        rerank_route.priority = 100;
        let candidates = [rerank_route];
        assert_eq!(
            resolve(&candidates, &query(t), None, &admit_all),
            Err(NoRoute { attempted: 1 })
        );
    }

    #[test]
    fn priority_breaks_ties_among_equally_specific_candidates() {
        let t = tenant(1);
        let mut low = route(RoutePurpose::Embedding);
        low.priority = 1;
        low.embedding_model_id = Some("low".into());
        let mut high = route(RoutePurpose::Embedding);
        high.priority = 5;
        high.embedding_model_id = Some("high".into());

        let candidates = [low, high];
        let resolved = resolve(&candidates, &query(t), None, &admit_all).expect("must resolve");
        assert_eq!(resolved.model_id, "high");
    }

    #[test]
    fn enabled_false_never_matches() {
        let t = tenant(1);
        let mut disabled = route(RoutePurpose::Embedding);
        disabled.enabled = false;
        disabled.priority = 100;
        let candidates = [disabled];
        assert_eq!(
            resolve(&candidates, &query(t), None, &admit_all),
            Err(NoRoute { attempted: 1 })
        );
        assert_eq!(
            reject_reason(&candidates[0], &query(t), None, &admit_all),
            Some(RouteRejection::Disabled)
        );
    }

    #[test]
    fn effective_from_boundary_is_inclusive() {
        let t = tenant(1);
        let mut r = route(RoutePurpose::Embedding);
        r.effective_from = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mut q = query(t);
        q.as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert!(resolve(&[r.clone()], &q, None, &admit_all).is_ok());

        q.as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(999);
        assert_eq!(
            reject_reason(&r, &q, None, &admit_all),
            Some(RouteRejection::NotYetEffective)
        );
    }

    #[test]
    fn effective_to_boundary_is_exclusive() {
        let t = tenant(1);
        let mut r = route(RoutePurpose::Embedding);
        r.effective_to = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(2_000));
        let mut q = query(t);

        q.as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(1_999);
        assert!(resolve(&[r.clone()], &q, None, &admit_all).is_ok());

        q.as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000);
        assert_eq!(
            reject_reason(&r, &q, None, &admit_all),
            Some(RouteRejection::Expired)
        );
    }

    #[test]
    fn incompatible_embedding_route_is_rejected_even_at_higher_priority() {
        let t = tenant(1);
        let required = ProjectionRef {
            provider_id: "dashscope".into(),
            model_id: "text-embedding-v4".into(),
            dimension: 1024,
        };

        let mut incompatible = route(RoutePurpose::Embedding);
        incompatible.priority = 100; // would win on priority alone
        incompatible.embedding_provider_id = Some("dashscope".into());
        incompatible.embedding_model_id = Some("text-embedding-v3-different-dim".into());
        incompatible.embedding_dimension = Some(1536);

        let mut compatible = route(RoutePurpose::Embedding);
        compatible.priority = 1;
        compatible.embedding_provider_id = Some(required.provider_id.clone());
        compatible.embedding_model_id = Some(required.model_id.clone());

        assert!(
            reject_reason(&incompatible, &query(t), None, &admit_all).is_none(),
            "fixture sanity: incompatible route must clear every non-projection filter"
        );

        let candidates = [incompatible, compatible];
        let resolved = resolve(&candidates, &query(t), Some(&required), &admit_all)
            .expect("compatible route must still resolve");
        assert_eq!(resolved.model_id, required.model_id);
        assert_eq!(resolved.provider_id, required.provider_id);

        assert_eq!(
            reject_reason(&candidates[0], &query(t), Some(&required), &admit_all),
            Some(RouteRejection::ProjectionIncompatible {
                candidate: ProjectionRef {
                    provider_id: "dashscope".into(),
                    model_id: "text-embedding-v3-different-dim".into(),
                    dimension: 1536,
                },
                required: required.clone(),
            })
        );
    }

    #[test]
    fn same_provider_and_model_but_different_dimension_is_rejected() {
        let t = tenant(1);
        let required = ProjectionRef {
            provider_id: "dashscope".into(),
            model_id: "text-embedding-v4".into(),
            dimension: 1024,
        };
        let mut same_pair_different_dim = route(RoutePurpose::Embedding);
        same_pair_different_dim.embedding_provider_id = Some(required.provider_id.clone());
        same_pair_different_dim.embedding_model_id = Some(required.model_id.clone());
        same_pair_different_dim.embedding_dimension = Some(2048); // Matryoshka: different dim

        assert_eq!(
            reject_reason(
                &same_pair_different_dim,
                &query(t),
                Some(&required),
                &admit_all
            ),
            Some(RouteRejection::ProjectionIncompatible {
                candidate: ProjectionRef {
                    provider_id: required.provider_id.clone(),
                    model_id: required.model_id.clone(),
                    dimension: 2048,
                },
                required: required.clone(),
            }),
            "same (provider_id, model_id) but a different dimension must still be an \
             Incompatible Model Change — dimension is an independent compatibility axis, \
             not implied by provider/model alone"
        );
    }

    /// §19 allows rerank fallback because it has no persistent vector space.
    #[test]
    fn projection_compatibility_does_not_apply_to_rerank_purpose() {
        let t = tenant(1);
        let required = ProjectionRef {
            provider_id: "dashscope".into(),
            model_id: "text-embedding-v4".into(),
            dimension: 1024,
        };
        let rerank_route = route(RoutePurpose::Rerank);
        let mut q = query(t);
        q.purpose = RoutePurpose::Rerank;
        assert_eq!(
            reject_reason(&rerank_route, &q, Some(&required), &admit_all),
            None
        );
    }

    #[test]
    fn admit_closure_rejection_surfaces_as_policy_rejected() {
        let t = tenant(1);
        let r = route(RoutePurpose::Embedding);
        let deny = |_: &RouteCandidate| Err("quota exhausted".to_string());
        assert_eq!(
            reject_reason(&r, &query(t), None, &deny),
            Some(RouteRejection::PolicyRejected(
                "quota exhausted".to_string()
            ))
        );
    }

    #[test]
    fn no_candidates_reports_zero_attempted() {
        let t = tenant(1);
        assert_eq!(
            resolve(&[], &query(t), None, &admit_all),
            Err(NoRoute { attempted: 0 })
        );
    }
}
