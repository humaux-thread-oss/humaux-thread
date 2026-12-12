//! `application::brief` — Read a project or user brief from one closed snapshot.
//! Depends-on: crates=[async-trait, humaux-domain, humaux-projection, humaux-retrieval, serde_json]; services=[]; env=[]; modules=[retrieval::envelope, application::continuity, domain::context, domain::continuity, domain::coordination, domain::error, domain::ids, projection::serving, projection::stream, retrieval::brief]
//! Called-by: [adapters::brief_read, tests]
//! Invariants: [prefix carries no clock, score or map; order is fixed by retrieval::brief]
//! Spec: §25.3; §25.4; ADR-0093

use crate::continuity::{
    ContinuityStatus, SourceFacetInput, SourceFacetState, facet_completeness,
    fallback_required_facets,
};
use humaux_domain::{
    context::BriefBudget,
    continuity::{ContinuityFacetKind, ProjectId},
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    ids::WorkspaceId,
};
use humaux_projection::{serving::StreamFamily, stream::StreamKey};
use humaux_retrieval::brief::{
    Brief, BriefFailure, BriefInput, BriefItem, SectionAvailability, SectionKind, assemble,
};
use humaux_retrieval::envelope::FreshnessBlock;
use serde_json::json;

/// The gateway supplies route-narrowed authority, stream identity and a registered budget.
pub struct BriefRequest<'a, Authorization> {
    pub authorization: &'a Authorization,
    pub workspace: WorkspaceId,
    pub project: Option<ProjectId>,
    pub run: Option<(TaskRunId, FencingToken)>,
    pub family: &'a StreamFamily,
    pub key: &'a StreamKey,
}

pub struct BriefSnapshot {
    pub project: Option<ProjectId>,
    pub input: BriefInput,
}

/// `None` is the user-level project_unresolved result. An assembly failure retains its manifest.
pub struct BriefResult {
    pub project: Option<ProjectId>,
    pub brief: Result<Brief, BriefFailure>,
}

#[async_trait::async_trait]
pub trait BriefReadPort<Authorization: Sync>: Send + Sync {
    async fn read_snapshot(
        &self,
        request: BriefRequest<'_, Authorization>,
    ) -> Result<BriefSnapshot, ErrorCode>;
}

pub async fn read_brief<Authorization: Sync>(
    port: &dyn BriefReadPort<Authorization>,
    request: BriefRequest<'_, Authorization>,
    budget: BriefBudget,
) -> Result<BriefResult, ErrorCode> {
    let snapshot = port.read_snapshot(request).await?;
    Ok(BriefResult {
        project: snapshot.project,
        brief: assemble(snapshot.input, budget),
    })
}

/// Charge the entire rendered item plus its separator, using the same conservative UTF-8
/// byte bound as the pure builder's framing. The maximum-width estimate includes its own digits.
pub fn brief_item(
    id: String,
    version: Option<String>,
    body: String,
    authority: Option<String>,
) -> Result<BriefItem, ErrorCode> {
    let mut item = BriefItem {
        memory_id: id,
        facet_version_id: version,
        body,
        authority,
        est_tokens: u32::MAX,
    };
    let bytes = serde_json::to_vec(&item).map_err(|_| ErrorCode::Internal)?;
    item.est_tokens =
        u32::try_from(bytes.len() + 1).map_err(|_| ErrorCode::CannotEstablishCompleteness)?;
    Ok(item)
}

/// Facet status is data. A non-current slot contributes its explicit status and no body.
pub fn project_sections(
    input: &mut BriefInput,
    facets: &[SourceFacetInput; 15],
    freshness: &FreshnessBlock,
) -> Result<(), ErrorCode> {
    use ContinuityFacetKind as Facet;
    let mut statuses = Vec::with_capacity(facets.len());
    for facet in facets {
        let status = match &facet.state {
            SourceFacetState::Current(_) => ContinuityStatus::Current,
            SourceFacetState::Missing => ContinuityStatus::Missing,
            SourceFacetState::Stale(_) => ContinuityStatus::Stale,
            SourceFacetState::Conflicted => ContinuityStatus::Conflicted,
        };
        statuses.push((facet.kind, status));
        let section = match facet.kind {
            Facet::Goal => SectionKind::Goal,
            Facet::Constraints => SectionKind::Constraints,
            Facet::Rejections => SectionKind::Rejections,
            Facet::CurrentState => SectionKind::CurrentState,
            Facet::NextActions => SectionKind::NextActions,
            _ => continue,
        };
        let (version, body) = match &facet.state {
            SourceFacetState::Current(current) => {
                let (id, body) = current.version_and_body();
                (Some(id.to_string()), body.to_string())
            }
            _ => (None, json!({"status":status}).to_string()),
        };
        input.availability[section as usize] = SectionAvailability::Available;
        input.sections[section as usize].push(brief_item(
            facet.kind.as_str().to_owned(),
            version,
            body,
            None,
        )?);
    }
    let coverage = facet_completeness(&statuses, &fallback_required_facets());
    let body = json!({"class":coverage.class,"covered":coverage.covered,"required":coverage.required,
        "missing":coverage.missing.iter().map(|kind|kind.as_str()).collect::<Vec<_>>(),"freshness":freshness});
    input.availability[SectionKind::Coverage as usize] = SectionAvailability::Available;
    input.sections[SectionKind::Coverage as usize].push(brief_item(
        "coverage".into(),
        None,
        body.to_string(),
        None,
    )?);
    Ok(())
}
