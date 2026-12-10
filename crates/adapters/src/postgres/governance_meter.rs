//! `adapters::postgres::governance_meter` — commercial lease adapter for direct lifecycle writes.
//! Depends-on: crates=[async-trait, humaux-domain, time, uuid]; services=[]; env=[]; modules=[adapters::memory_governance_repo, adapters::meter, adapters::quota_reservation_port, domain::error, domain::identity]
//! Called-by: [adapters::memory_governance_repo, gateway::bootstrap, tests]
//! Invariants: [spend and cold claim join the supplied transaction; the lifecycle caller publishes committed capacity]
//! Spec: ADR-0130 D5; Baseline §72.2.1

use std::{sync::OnceLock, time::Duration};

use humaux_domain::{error::ErrorCode, identity::AuthorizationScope};
use uuid::Uuid;

use super::{LifecycleMeter, LifecycleQuota};
use crate::postgres::RuntimeDbPool;
use crate::{
    meter::{self, CandidateLeaseSpend, OperationIdentity},
    quota_reservation_port::{QuotaReservationPort, QuotaTransaction, ReservedQuota},
};

pub const GOVERNANCE_LIFECYCLE_METER: &dyn LifecycleMeter = &CommercialLifecycleMeter;

struct CommercialLifecycleMeter;

impl LifecycleMeter for CommercialLifecycleMeter {
    fn for_confirmed_write<'a>(
        &self,
        legacy: &'a dyn QuotaReservationPort,
        authorization_epoch: i64,
    ) -> Box<dyn LifecycleQuota + 'a> {
        Box::new(ConfirmedLifecycleQuota {
            legacy,
            authorization_epoch,
            spend: OnceLock::new(),
            detached_pool: None,
        })
    }
}

pub fn detached_receipt_quota_for_mutation<'a>(
    pool: &'a RuntimeDbPool,
    legacy: &'a dyn QuotaReservationPort,
    authorization_epoch: i64,
) -> Box<dyn LifecycleQuota + 'a> {
    Box::new(ConfirmedLifecycleQuota {
        legacy,
        authorization_epoch,
        spend: OnceLock::new(),
        detached_pool: Some(pool),
    })
}

struct ConfirmedLifecycleQuota<'a> {
    legacy: &'a dyn QuotaReservationPort,
    authorization_epoch: i64,
    spend: OnceLock<CandidateLeaseSpend>,
    detached_pool: Option<&'a RuntimeDbPool>,
}

impl LifecycleQuota for ConfirmedLifecycleQuota<'_> {
    fn publish_after_commit(self: Box<Self>, auth: &AuthorizationScope) {
        if let Some(spend) = self.spend.into_inner() {
            spend.cache_after_commit(auth);
        }
    }
}

#[async_trait::async_trait]
impl QuotaReservationPort for ConfirmedLifecycleQuota<'_> {
    async fn reserve(
        &self,
        txn: &mut QuotaTransaction<'_>,
        auth: &AuthorizationScope,
        request_id: Uuid,
        operation: &str,
        fingerprint: &str,
        ttl: Duration,
    ) -> Result<Option<Box<dyn ReservedQuota>>, ErrorCode> {
        if self.authorization_epoch < 0 {
            return Err(ErrorCode::InvalidInput);
        }
        let identity = OperationIdentity {
            id: request_id,
            name: operation,
            fingerprint,
            authorization_epoch: self.authorization_epoch,
        };
        let charge = if let Some(pool) = self.detached_pool {
            let mut detached = pool.pool().begin().await.map_err(crate::quota_repo::db_error)?;
            crate::confirm_token_repo::set_authorization_local(&mut detached, auth).await?;
            let charge = meter::spend_candidate_in_txn(&mut detached, auth, identity, ttl).await?;
            detached.commit().await.map_err(crate::quota_repo::db_error)?;
            charge
        } else {
            meter::spend_candidate_in_txn(txn, auth, identity, ttl).await?
        };
        if let Some(charge) = charge {
            let charged = JournaledLifecycle {
                operation_id: request_id,
                journal_event_id: charge.event_id,
                expires_at: charge.expires_at,
            };
            self.spend.set(charge).map_err(|_| ErrorCode::Internal)?;
            return Ok(Some(Box::new(charged)));
        }
        self.legacy
            .reserve(txn, auth, request_id, operation, fingerprint, ttl)
            .await
    }
}

struct JournaledLifecycle {
    operation_id: Uuid,
    journal_event_id: Uuid,
    expires_at: time::OffsetDateTime,
}

#[async_trait::async_trait]
impl ReservedQuota for JournaledLifecycle {
    fn id(&self) -> Uuid {
        // Direct lifecycle writes have no operation receipt. Use the journal's request key.
        self.operation_id
    }

    fn journal_event_id(&self) -> Option<Uuid> {
        Some(self.journal_event_id)
    }

    fn expires_at(&self) -> time::OffsetDateTime {
        self.expires_at
    }

    async fn consume(
        &self,
        _txn: &mut QuotaTransaction<'_>,
        _auth: &AuthorizationScope,
    ) -> Result<bool, ErrorCode> {
        // The immutable spend is already in the supplied transaction.
        Ok(true)
    }
}
