//! `domain::evidence` — `EvidenceOriginClass` / `InstructionDisposition` (§8.7 / §59).
//! Depends-on: crates=[sha2]; services=[]; env=[]; modules=[domain::evidence::fingerprint]
//! Called-by: [adapters::byok, adapters::context_repo, adapters::contribution_entry_repo, adapters::contribution_execution_repo, adapters::contribution_reasoner, adapters::coord_task_repo, adapters::dedup_repo, adapters::distill_reasoner, adapters::distill_repo, adapters::document_repo, adapters::evidence_repo, adapters::memory_governance_repo, adapters::memory_repo, adapters::note_repo, adapters::operation_receipt, adapters::remember, application::confirm, application::contribute, application::contribution_execution, application::correct, application::document_read, application::lifecycle_execution, application::remember, domain::acceptance, domain::authority, domain::context, domain::grounding, domain::note, domain::policy, domain::source, gateway::mcp_application, gateway::memory, gateway::remember, humaux-local-secret-scan, tests, xtask::contract_impact, xtask::threshold_shape]
//! Invariants: []
//! Spec: Baseline §8.1; §8.7; §16.1; ADR-0016
//! §8.7 stamps origin at trusted ingress; migration inherits verified provenance or defaults to lower privilege.
//! §59.1 I7 forbids upgrading an Evidence origin through summarization.

pub mod fingerprint;

use self::fingerprint::{EvidenceFingerprintDigest, sealed};

/// §8.7 freezes nine ingress origins; an authenticated upload does not attest to its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceOriginClass {
    DirectUserInput,
    UserConfirmed,
    TenantAdmin,
    AuthenticatedAgent,
    TrustedConnector,
    ToolResult,
    UploadedArtifact,
    ExternalContent,
    SystemMigration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionDisposition {
    DataOnly,
    /// Eligibility remains subject to the origin ceiling (§59.1 I7).
    BehaviorEligible,
}

/// §48.0① G80-22 confines raw-payload hashing and persisted-digest read-back to this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidencePayloadSha256([u8; 32]);

impl EvidencePayloadSha256 {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    // 改写 source_hash 会破坏指纹审计不变式（§16.1.1）
    /// Reuses the stored digest so the §16.1 fingerprint can be reproduced after the raw bytes are gone (ADR-0016).
    pub fn from_stored_digest(stored: &[u8]) -> Option<Self> {
        let digest: [u8; 32] = <[u8; 32]>::try_from(stored).ok()?;
        Some(EvidencePayloadSha256(digest))
    }
}

impl sealed::Sealed for EvidencePayloadSha256 {}

impl EvidenceFingerprintDigest for EvidencePayloadSha256 {
    fn fingerprint_hex(&self) -> String {
        self.to_hex()
    }
}

// ingest/replay/对账/repair 必须走同一受控入口（§68）
/// §8.1 hashes the exact payload bytes so reconciliation can compare identities byte for byte (§68.3).
pub fn payload_sha256(bytes: &[u8]) -> EvidencePayloadSha256 {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    EvidencePayloadSha256(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_origin_class_has_exactly_nine_variants() {
        let all = [
            EvidenceOriginClass::DirectUserInput,
            EvidenceOriginClass::UserConfirmed,
            EvidenceOriginClass::TenantAdmin,
            EvidenceOriginClass::AuthenticatedAgent,
            EvidenceOriginClass::TrustedConnector,
            EvidenceOriginClass::ToolResult,
            EvidenceOriginClass::UploadedArtifact,
            EvidenceOriginClass::ExternalContent,
            EvidenceOriginClass::SystemMigration,
        ];
        assert_eq!(all.len(), 9);

        fn assert_exhaustive(c: EvidenceOriginClass) {
            match c {
                EvidenceOriginClass::DirectUserInput
                | EvidenceOriginClass::UserConfirmed
                | EvidenceOriginClass::TenantAdmin
                | EvidenceOriginClass::AuthenticatedAgent
                | EvidenceOriginClass::TrustedConnector
                | EvidenceOriginClass::ToolResult
                | EvidenceOriginClass::UploadedArtifact
                | EvidenceOriginClass::ExternalContent
                | EvidenceOriginClass::SystemMigration => {}
            }
        }
        for c in all {
            assert_exhaustive(c);
        }
    }

    #[test]
    fn instruction_disposition_has_exactly_two_variants() {
        fn assert_exhaustive(d: InstructionDisposition) {
            match d {
                InstructionDisposition::DataOnly | InstructionDisposition::BehaviorEligible => {}
            }
        }
        assert_exhaustive(InstructionDisposition::DataOnly);
        assert_exhaustive(InstructionDisposition::BehaviorEligible);
    }

    #[test]
    fn from_stored_digest_adopts_the_persisted_bytes_without_rehashing() {
        let hashed = payload_sha256(b"{\"a\":1}");
        let persisted: Vec<u8> = hashed.as_bytes().to_vec();
        let read_back = EvidencePayloadSha256::from_stored_digest(&persisted)
            .expect("32-byte digest reads back");
        assert_eq!(read_back, hashed);
        assert_eq!(read_back.to_hex(), hashed.to_hex());
        assert_ne!(payload_sha256(&persisted), hashed);
    }

    #[test]
    fn from_stored_digest_refuses_any_width_but_32() {
        assert!(EvidencePayloadSha256::from_stored_digest(&[]).is_none());
        assert!(EvidencePayloadSha256::from_stored_digest(&[0u8; 31]).is_none());
        assert!(EvidencePayloadSha256::from_stored_digest(&[0u8; 33]).is_none());
        assert!(EvidencePayloadSha256::from_stored_digest(&[0u8; 32]).is_some());
    }

    #[test]
    fn payload_sha256_is_stable_for_identical_bytes() {
        let a = payload_sha256(b"hello world");
        let b = payload_sha256(b"hello world");
        assert_eq!(a, b);
        assert_eq!(a.to_hex(), b.to_hex());
    }

    #[test]
    fn payload_sha256_changes_on_one_byte_difference() {
        let a = payload_sha256(b"hello world");
        let b = payload_sha256(b"hello worlD");
        assert_ne!(a, b);
    }

    #[test]
    fn payload_sha256_does_not_normalize_bom_crlf_or_unicode_form() {
        let with_bom = payload_sha256("\u{FEFF}hello".as_bytes());
        let without_bom = payload_sha256("hello".as_bytes());
        assert_ne!(with_bom, without_bom, "BOM must not be stripped");

        let crlf = payload_sha256(b"line1\r\nline2");
        let lf = payload_sha256(b"line1\nline2");
        assert_ne!(crlf, lf, "CRLF must not be rewritten to LF");

        let nfc = payload_sha256("caf\u{00E9}".as_bytes());
        let nfd = payload_sha256("cafe\u{0301}".as_bytes());
        assert_ne!(
            nfc, nfd,
            "NFC and NFD forms must not be normalized to one hash"
        );
    }

    // §8.1's raw-byte SHA-256 contract is anchored to published test vectors.
    #[test]
    fn payload_sha256_matches_known_sha256_vectors() {
        assert_eq!(
            payload_sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            payload_sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
