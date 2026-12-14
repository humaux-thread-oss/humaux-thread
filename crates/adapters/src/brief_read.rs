//! `adapters::brief_read` — Resolve the brief target and read rules and facets in one snapshot.
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, humaux-retrieval, sqlx, uuid]; services=[PostgreSQL(role_gateway) r=[coord.task_runs, coord.tasks, private.project_task_relations]]; env=[]; modules=[adapters::attribution_repo, adapters::context_repo, adapters::continuity_read, adapters::postgres, adapters::read_materialize, application::brief, application::continuity, application::recall_read, domain::attribution, domain::context, domain::continuity, domain::error, domain::ids, retrieval::brief]
//! Called-by: [tests]
//! Invariants: [no write, external call or cache; a project has one current visible identity]
//! Spec: §25.3; §25.4; ADR-0078; ADR-0093

use crate::{
    attribution_repo::{read_memory_attribution, resolve_declared_project_in_txn},
    context_repo::fetch_frozen_in_txn,
    continuity_read::{ContinuityReadAuthorization, begin_read, project_inputs_in_txn},
    postgres::RuntimeDbPool,
    read_materialize::{
        CustomerContext, context_customer_in_txn, materialize_context_bodies_in_txn,
    },
};
use humaux_application::{
    brief::{BriefReadPort, BriefRequest, BriefSnapshot, brief_item, project_sections},
    continuity::{SourceFacetInput, SourceFacetState},
    recall_read::MaterializedItem,
};
use humaux_domain::{
    attribution::MemoryAttribution, context::FrozenReads, continuity::ProjectId, error::ErrorCode,
    ids::Scope,
};
use humaux_retrieval::brief::{BriefInput, SectionAvailability, SectionKind};
use sqlx::{Postgres, Transaction};
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

pub struct PostgresBriefReader(pub Arc<RuntimeDbPool>);

async fn resolve_project(
    tx: &mut Transaction<'_, Postgres>,
    req: &BriefRequest<'_, impl ContinuityReadAuthorization>,
) -> Result<Option<ProjectId>, ErrorCode> {
    let auth = req.authorization.read_gate_scope();
    if let Some(project) = req.project {
        return resolve_declared_project_in_txn(tx, auth, project)
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?
            .map(|_| Some(project))
            .ok_or(ErrorCode::InvalidInput);
    }
    let Some((run, fence)) = req.run else {
        return Ok(None);
    };
    // Take the latest revision before checking kind and validity. A closed CONTAINS edge
    // cannot resurrect its earlier open revision. The run is verified at this snapshot's now.
    let projects: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT edge.src_id FROM coord.task_runs r
         JOIN coord.tasks t USING (tenant_id,task_id)
         CROSS JOIN LATERAL (
           SELECT DISTINCT ON (rel.relation_id) rel.src_id, rel.valid, rel.relation_kind
           FROM private.project_task_relations rel
           WHERE rel.tenant_id=r.tenant_id AND rel.dst_id=r.task_id
           ORDER BY rel.relation_id,rel.revision DESC
         ) edge
         WHERE r.tenant_id=$1 AND r.task_run_id=$2 AND r.lease_owner=$3
           AND r.finished_at IS NULL AND r.lease_expires_at > CURRENT_TIMESTAMP
           AND r.fencing_token=$4 AND t.fencing_seq=$4
           AND edge.relation_kind='CONTAINS' AND edge.valid @> CURRENT_TIMESTAMP
         LIMIT 2",
    )
    .bind(auth.tenant_id().0)
    .bind(run.0)
    .bind(auth.principal().0)
    .bind(fence.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ErrorCode::DependencyUnavailable)?;
    match projects.as_slice() {
        [] => Ok(None),
        [id] => {
            let project = ProjectId(*id);
            Ok(resolve_declared_project_in_txn(tx, auth, project)
                .await
                .map_err(|_| ErrorCode::DependencyUnavailable)?
                .map(|_| project))
        }
        _ => Err(ErrorCode::CannotEstablishCompleteness),
    }
}

#[async_trait::async_trait]
impl<Authorization: ContinuityReadAuthorization> BriefReadPort<Authorization>
    for PostgresBriefReader
{
    async fn read_snapshot(
        &self,
        req: BriefRequest<'_, Authorization>,
    ) -> Result<BriefSnapshot, ErrorCode> {
        let narrowed = req.authorization.narrow(req.workspace)?;
        let req = BriefRequest {
            authorization: &narrowed,
            ..req
        };
        let mut tx = begin_read(&self.0, &narrowed).await?;
        let project = resolve_project(&mut tx, &req).await?;
        let (mut tx, facets, frozen) = if let Some(project) = project {
            let (tx, facets, frozen) =
                project_inputs_in_txn(tx, &narrowed, project, Some(req.workspace)).await?;
            (tx, Some(facets), frozen)
        } else {
            let scope = Scope {
                tenant_id: narrowed.tenant_id(),
                user_id: narrowed.user_id(),
                workspace_id: None,
                repository_id: None,
                task_id: None,
                run_id: None,
                agent_id: None,
            };
            let frozen = fetch_frozen_in_txn(&mut tx, &narrowed, &scope).await?;
            (tx, None, frozen)
        };
        let mut input = BriefInput {
            sections: std::array::from_fn(|_| Vec::new()),
            availability: [SectionAvailability::NotDelivered; 13],
        };
        let customer = context_customer_in_txn(&mut tx, narrowed.read_gate_scope(), None).await?;
        let FrozenReads {
            mandatory, pinned, ..
        } = frozen;
        if mandatory.missing() != 0 || !mandatory.unavailable().is_empty() {
            return Err(ErrorCode::CannotEstablishCompleteness);
        }
        let pinned = pinned.excluding_mandatory(&mandatory);
        let mut lanes = HashMap::new();
        for (kind, rows) in [
            (SectionKind::Mandatory, mandatory.rows()),
            (SectionKind::UserPinned, pinned.rows()),
        ] {
            input.availability[kind as usize] = SectionAvailability::Available;
            for row in rows {
                let id = row.memory_id();
                // Issue #322: Live links require a selected match. Unresolved preserves user eligibility without granting reuse.
                if let MemoryAttribution::Resolved(links) =
                    read_memory_attribution(&mut tx, narrowed.tenant_id().0, id.0)
                        .await
                        .map_err(|_| ErrorCode::DependencyUnavailable)?
                    && !links.iter().any(|link| Some(link.project_id) == project)
                {
                    continue;
                }
                lanes.insert(id.0, (kind, row.authority()));
            }
        }
        let ids = lanes.keys().copied().collect::<Vec<_>>();
        let qualified = customer
            .eligible_context_lane(&mut tx, narrowed.tenant_id().0, &ids)
            .await?;
        lanes.retain(|id, _| qualified.contains(id));
        let ids = lanes.keys().copied().collect::<Vec<_>>();
        let bodies = materialize_context_bodies_in_txn(
            &mut tx,
            narrowed.read_gate_scope(),
            req.family,
            req.key,
            &ids,
            &[],
            (None, &customer),
        )
        .await?;
        let freshness = bodies.freshness_summary();
        for item in bodies.items {
            let MaterializedItem::Memory { memory_id, content } = item else {
                return Err(ErrorCode::Internal);
            };
            let (kind, authority) = lanes.remove(&memory_id).ok_or(ErrorCode::Internal)?;
            input.sections[kind as usize].push(brief_item(
                memory_id.to_string(),
                None,
                content.to_string(),
                Some(format!("{authority:?}")),
            )?);
        }
        if !lanes.is_empty() {
            return Err(ErrorCode::CannotEstablishCompleteness);
        }
        if let Some(facets) = facets {
            validate_facet_sources(&mut tx, &customer, narrowed.tenant_id().0, &facets).await?;
            project_sections(&mut input, &facets, &freshness)?;
        }
        tx.commit()
            .await
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        Ok(BriefSnapshot { project, input })
    }
}

/// Recheck backing sources against the same customer and disclosure closure as the rule bodies.
async fn validate_facet_sources(
    tx: &mut Transaction<'_, Postgres>,
    customer: &CustomerContext,
    tenant: Uuid,
    facets: &[SourceFacetInput],
) -> Result<(), ErrorCode> {
    for facet in facets {
        let SourceFacetState::Current(current) = &facet.state else {
            continue;
        };
        let (memories, evidence) = current.source_ids();
        for (ids, memory) in [(memories, true), (evidence, false)] {
            if customer.eligible(tx, tenant, ids, memory).await?.len() != ids.len() {
                return Err(ErrorCode::CannotEstablishCompleteness);
            }
        }
    }
    Ok(())
}
