//! `application::graph_expansion_port` — Consumer-owned online graph expansion port (ADR-0146 C-M28-1).
//! Depends-on: crates=[async-trait, humaux-domain, humaux-retrieval, time, uuid]; services=[]; env=[];
//!   modules=[domain::error, domain::identity, retrieval::graph]
//! Called-by: [adapters::graph_expansion_repo, gateway::recall, tests]
//! Invariants: [the port returns a bounded GraphLeg; association results cannot prove strict recall coverage]
//! Spec: ADR-0146; ADR-0130; ADR-0134

use async_trait::async_trait;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::AuthorizationScope;
use humaux_retrieval::graph::{GraphExpansionBudget, GraphLeg};
use time::OffsetDateTime;
use uuid::Uuid;

/// One authorized expansion request. Business time and known time are fixed for the read snapshot.
#[derive(Debug, Clone)]
pub struct GraphExpansionRequest {
    pub authorization: AuthorizationScope,
    pub seed_memory_ids: Vec<Uuid>,
    pub valid_at: OffsetDateTime,
    pub known_at: OffsetDateTime,
    pub context_id: Option<Uuid>,
    pub budget: GraphExpansionBudget,
}

/// M11 / `retrieval_read_model` consumer port. The PostgreSQL adapter lives in `knowledge_association`.
#[async_trait]
pub trait GraphExpansionPort: Send + Sync {
    async fn expand(&self, req: &GraphExpansionRequest) -> Result<GraphLeg, ErrorCode>;
}
