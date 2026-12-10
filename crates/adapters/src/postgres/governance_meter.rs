//! `adapters::postgres::governance_meter` — commercial lease adapter for direct lifecycle writes.
//! Depends-on: crates=[async-trait, humaux-domain, time]; services=[]; env=[]; modules=[adapters::memory_governance_repo, adapters::meter, adapters::quota_reservation_port, domain::error, domain::identity]
//! Called-by: [adapters::memory_governance_repo, gateway::bootstrap, tests]
//! Invariants: [spend and cold claim join the supplied transaction; the lifecycle caller publishes committed capacity]
//! Spec: ADR-0130 D5; Baseline §72.2.1

use std::time::Duration;

use crate::postgres::RuntimeDbPool;

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};

use super::{LifecycleLease, LifecycleMeter, LifecycleOperation};
use crate::{
    meter::{self, CandidateLeaseSpend, OperationIdentity},
    quota_reservation_port::QuotaTransaction,
};

pub const GOVERNANCE_LIFECYCLE_METER: &dyn LifecycleMeter = &CommercialLifecycleMeter(None);

pub fn detached_governance_meter_for_mutation(pool: &RuntimeDbPool) -> impl LifecycleMeter + '_ {
    CommercialLifecycleMeter(Some(pool))
}

struct CommercialLifecycleMeter<'a>(Option<&'a RuntimeDbPool>);

#[async_trait::async_trait]
impl LifecycleMeter for CommercialLifecycleMeter<'_> {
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
        let charge = if let Some(pool) = self.0 {
            let mut detached = pool.pool().begin().await.map_err(crate::quota_repo::db_error)?;
            crate::confirm_token_repo::set_authorization_local(&mut detached, auth).await?;
            let charge = meter::spend_candidate_in_txn(&mut detached, auth, identity, ttl).await?;
            detached.commit().await.map_err(crate::quota_repo::db_error)?;
            charge
        } else {
            meter::spend_candidate_in_txn(txn, auth, identity, ttl).await?
        };
        Ok(charge.map(|charge| Box::new(charge) as Box<dyn LifecycleLease>))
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
