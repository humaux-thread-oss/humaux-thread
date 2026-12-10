//! `adapters::memory_governance_repo::governance_meter` — commercial lease adapter for direct lifecycle writes.
//! Depends-on: crates=[async-trait, humaux-domain, time]; services=[]; env=[]; modules=[adapters::memory_governance_repo, adapters::meter, adapters::quota_reservation_port, domain::error, domain::identity]
//! Called-by: [adapters::memory_governance_repo, gateway::bootstrap, tests]
//! Invariants: [spend and cold claim join the supplied transaction; the lifecycle caller publishes committed capacity]
//! Spec: ADR-0130 D5; Baseline §72.2.1

use std::time::Duration;

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};

use super::{LifecycleLease, LifecycleMeter, LifecycleOperation};
use crate::{
    meter::{self, CandidateLeaseSpend, OperationIdentity},
    quota_reservation_port::QuotaTransaction,
};

pub const GOVERNANCE_LIFECYCLE_METER: &dyn LifecycleMeter = &CommercialLifecycleMeter;

struct CommercialLifecycleMeter;

#[async_trait::async_trait]
impl LifecycleMeter for CommercialLifecycleMeter {
    async fn spend(
        &self,
        txn: &mut QuotaTransaction<'_>,
        auth: &AuthorizationScope,
        operation: LifecycleOperation<'_>,
        ttl: Duration,
    ) -> Result<Option<Box<dyn LifecycleLease>>, ErrorCode> {
        if operation.authorization_epoch < 0 {
            return Err(ErrorCode::InvalidInput);
        }
        let identity = OperationIdentity {
            id: operation.request_id,
            name: operation.name,
            fingerprint: operation.fingerprint,
            authorization_epoch: operation.authorization_epoch,
        };
        Ok(meter::spend_candidate_in_txn(txn, auth, identity, ttl)
            .await?
            .map(|charge| Box::new(charge) as Box<dyn LifecycleLease>))
    }
}

impl LifecycleLease for CandidateLeaseSpend {
    fn expires_at(&self) -> time::OffsetDateTime {
        self.expires_at
    }

    fn publish_after_commit(self: Box<Self>, auth: &AuthorizationScope) {
        self.cache_after_commit(auth);
    }
}
