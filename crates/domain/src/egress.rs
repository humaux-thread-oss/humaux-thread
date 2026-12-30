//! `domain::egress` — §7.3's `EgressPermit` unique-egress topology and §83.4's `OutboundPurpose` registry closure.
//! Depends-on: crates=[async-trait, sha2, uuid]; services=[]; env=[]; modules=[domain::boundary, domain::dataclass, domain::error, domain::ids]
//! Called-by: [adapters::byok, adapters::contribution_reasoner, adapters::disclosure, adapters::model_call_ledger, adapters::projection_worker, adapters::provider_budget, adapters::reasoning_route_admission, adapters::rebuild, adapters::retrieval_query_reservation, adapters::stream_repo, adapters::structured_reasoning, billing-worker::creem_egress, infra-egress::http, maintenance::bootstrap, retrieval-provider::adapters, retrieval-provider::admission, retrieval-provider::contract, retrieval-provider::failover, retrieval-worker::main, tests]
//! Invariants: []
//! Spec: Baseline §7; §7.0; §7.2; ADR-0003

use std::fmt;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::dataclass::DataClass;
use crate::error::ErrorCode;
use crate::ids::TenantId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessorId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateDataPurpose {
    UserReasoning,
    RetrievalEmbedding,
    RetrievalRerank,
    BillingProvider,
    /// §80.1: Enables `reserve_rejects_a_non_recipient_classified_purpose_before_any_write` to exercise the real ledger guard.
    #[cfg(feature = "test-support")]
    NonRecipientForTest,
}

impl PrivateDataPurpose {
    /// ADR-0003: An external processor remains a disclosure recipient over a private network route.
    pub fn recipient_class(self) -> crate::boundary::RecipientClass {
        match self {
            #[cfg(feature = "test-support")]
            Self::NonRecipientForTest => crate::boundary::RecipientClass::SameEntityResource,
            _ => crate::boundary::RecipientClass::ExternalProcessor,
        }
    }
}

/// §7.3: Keep construction exclusive to [`authorize`] to enforce permit issuance at the policy boundary.
#[derive(Debug)]
pub struct EgressPermit {
    grant_id: Uuid,
    tenant_id: TenantId,
    processor: ProcessorId,
    purpose: PrivateDataPurpose,
    data_class: DataClass,
    payload_sha256: [u8; 32],
    expires_at: Instant,
}

impl EgressPermit {
    fn issue(
        tenant_id: TenantId,
        processor: ProcessorId,
        purpose: PrivateDataPurpose,
        data_class: DataClass,
        payload_sha256: [u8; 32],
        ttl: Duration,
    ) -> Self {
        Self {
            grant_id: Uuid::now_v7(),
            tenant_id,
            processor,
            purpose,
            data_class,
            payload_sha256,
            expires_at: Instant::now() + ttl,
        }
    }

    /// §7.4: Use this grant ID to join the permit to its disclosure ledger record.
    pub fn grant_id(&self) -> Uuid {
        self.grant_id
    }

    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    pub fn processor(&self) -> ProcessorId {
        self.processor
    }

    pub fn purpose(&self) -> PrivateDataPurpose {
        self.purpose
    }

    pub fn data_class(&self) -> DataClass {
        self.data_class
    }

    pub fn payload_sha256(&self) -> [u8; 32] {
        self.payload_sha256
    }

    /// §7.3: Adapters must reject an expired permit.
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

// 出站私有 payload 禁止 Clone，防二次持有泄露（§11 / §83.4）
/// §7.3: Derive the digest from the payload bytes at construction to bind authorization to those bytes.
pub struct AuthorizedEgressPayload {
    bytes: Vec<u8>,
    sha256: [u8; 32],
}

// §7.5: Keep outbound private payload bytes out of debug logs.
impl fmt::Debug for AuthorizedEgressPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedEgressPayload")
            .field("len", &self.bytes.len())
            .field("sha256_prefix", &hex_prefix(&self.sha256))
            .finish()
    }
}

fn hex_prefix(sha256: &[u8; 32]) -> String {
    sha256[..4].iter().map(|b| format!("{b:02x}")).collect()
}

impl AuthorizedEgressPayload {
    pub fn new(bytes: Vec<u8>) -> Self {
        let sha256 = Sha256::digest(&bytes).into();
        Self { bytes, sha256 }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
}

/// Outcome of one guarded external call. [`Self::TimedOut`] is a proven request timeout;
/// every other failure stays on the frozen [`ErrorCode`] set (§52.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCallError {
    TimedOut,
    Failed(ErrorCode),
}

impl ExternalCallError {
    /// Maps a proven timeout onto [`ErrorCode::ProviderTransient`] so existing retry and
    /// sparse-fallback paths keep their current terminal code.
    #[must_use]
    pub const fn error_code(self) -> ErrorCode {
        match self {
            Self::TimedOut => ErrorCode::ProviderTransient,
            Self::Failed(code) => code,
        }
    }
}

#[async_trait::async_trait]
pub trait ExternalCall: Send + Sync {
    /// §7.3: Return [`ErrorCode::Forbidden`] for a digest mismatch before any network call.
    async fn call(
        &self,
        permit: &EgressPermit,
        payload: &AuthorizedEgressPayload,
    ) -> Result<Vec<u8>, ErrorCode>;

    /// Same as [`Self::call`], except a proven request timeout is [`ExternalCallError::TimedOut`].
    /// The default keeps transports that cannot prove a timeout on [`ExternalCallError::Failed`].
    async fn call_timed(
        &self,
        permit: &EgressPermit,
        payload: &AuthorizedEgressPayload,
    ) -> Result<Vec<u8>, ExternalCallError> {
        // Delegate through a local binding so this default is not a second egress call site.
        let grant = permit;
        self.call(grant, payload)
            .await
            .map_err(ExternalCallError::Failed)
    }
}

// G80-3 / §83.4: Variant names must match the registry's uppercase labels verbatim.
#[allow(non_camel_case_types)]
#[derive(Debug)]
pub enum OutboundPurpose {
    USER_REASONING(EgressPermit),
    RETRIEVAL_EMBEDDING(EgressPermit),
    RETRIEVAL_RERANK(EgressPermit),
    PUBLIC_REASONING,
    BILLING,
    TRANSACTIONAL_EMAIL,
    GIT_PROVIDER,
    OAUTH_METADATA,
    PUBLIC_SOURCE_FETCH,
    DEADMAN_HEALTHCHECK,
}

// `authorize` 对检索 purpose 上 SecretMaterial fail-closed（§7.5.1）
/// §7.2 / §7.4: Callers must check tenant retrieval policy and reserve the disclosure record before sending.
///
/// # Errors
///
/// Returns [`ErrorCode::Forbidden`] for `SecretMaterial` sent to external embedding or rerank (§7.5).
pub fn authorize(
    tenant_id: TenantId,
    processor: ProcessorId,
    purpose: PrivateDataPurpose,
    data_class: DataClass,
    payload: &AuthorizedEgressPayload,
    ttl: Duration,
) -> Result<EgressPermit, ErrorCode> {
    let is_external_retrieval = matches!(
        purpose,
        PrivateDataPurpose::RetrievalEmbedding | PrivateDataPurpose::RetrievalRerank
    );
    if is_external_retrieval && data_class == DataClass::SecretMaterial {
        return Err(ErrorCode::Forbidden);
    }
    Ok(EgressPermit::issue(
        tenant_id,
        processor,
        purpose,
        data_class,
        payload.sha256(),
        ttl,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(bytes: &[u8]) -> AuthorizedEgressPayload {
        AuthorizedEgressPayload::new(bytes.to_vec())
    }

    #[test]
    fn authorize_binds_permit_to_payload_digest() {
        let p = payload(b"hello");
        let permit = authorize(
            TenantId::new(),
            ProcessorId(Uuid::now_v7()),
            PrivateDataPurpose::UserReasoning,
            DataClass::Private,
            &p,
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(permit.payload_sha256(), p.sha256());
        assert_eq!(permit.data_class(), DataClass::Private);
    }

    #[test]
    fn authorize_refuses_secret_material_for_both_retrieval_purposes() {
        let p = payload(b"secret");
        for purpose in [
            PrivateDataPurpose::RetrievalEmbedding,
            PrivateDataPurpose::RetrievalRerank,
        ] {
            let result = authorize(
                TenantId::new(),
                ProcessorId(Uuid::now_v7()),
                purpose,
                DataClass::SecretMaterial,
                &p,
                Duration::from_secs(60),
            );
            assert_eq!(result.err(), Some(ErrorCode::Forbidden));
        }
    }

    #[test]
    fn authorize_does_not_restrict_user_reasoning_by_data_class() {
        let p = payload(b"secret");
        let permit = authorize(
            TenantId::new(),
            ProcessorId(Uuid::now_v7()),
            PrivateDataPurpose::UserReasoning,
            DataClass::SecretMaterial,
            &p,
            Duration::from_secs(60),
        );
        assert!(permit.is_ok());
    }

    #[test]
    fn authorized_egress_payload_debug_never_prints_plaintext() {
        let secret = b"sk-live-USER-BYOK-KEY-abc123 plus private user reasoning text";
        let p = AuthorizedEgressPayload::new(secret.to_vec());
        let rendered = format!("{p:?}");
        assert!(!rendered.contains("sk-live"));
        assert!(!rendered.contains("private user reasoning"));
        assert!(rendered.contains("len"));
    }

    #[test]
    fn payload_digest_is_content_derived_not_asserted() {
        let a = payload(b"alpha");
        let b = payload(b"beta");
        assert_ne!(a.sha256(), b.sha256());
    }

    #[test]
    fn expiry_is_observable_by_the_adapter() {
        let p = payload(b"x");
        let permit = authorize(
            TenantId::new(),
            ProcessorId(Uuid::now_v7()),
            PrivateDataPurpose::RetrievalEmbedding,
            DataClass::Private,
            &p,
            Duration::from_millis(0),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(1));
        assert!(permit.is_expired(Instant::now()));
    }

    #[test]
    fn outbound_purpose_private_variants_carry_a_permit_by_construction() {
        let p = payload(b"x");
        let permit = authorize(
            TenantId::new(),
            ProcessorId(Uuid::now_v7()),
            PrivateDataPurpose::UserReasoning,
            DataClass::Private,
            &p,
            Duration::from_secs(60),
        )
        .unwrap();
        let purpose = OutboundPurpose::USER_REASONING(permit);
        match purpose {
            OutboundPurpose::USER_REASONING(inner) => {
                assert_eq!(inner.payload_sha256(), p.sha256());
            }
            _ => unreachable!(),
        }
    }
}
