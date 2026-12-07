//! `domain::audit` — §77 双轨审计: `AuditEvent` minimal field set, the `AuditMetadata` allowlist type,
//!   `SensitiveAdminAction`, and the `AuditBatch` hash chain.
//! Depends-on: crates=[sha2, uuid]; services=[]; env=[]; modules=[domain::audit::write_view, domain::error, domain::ids]
//! Called-by: [adapters::audited_read_quota, gateway::bootstrap, adapters::independent_audit, application::independent_audit, adapters::audit_sink, adapters::confirm_token_repo, adapters::context_repo, adapters::distill_repo, adapters::memory_governance_repo, adapters::operation_receipt, adapters::provisioning, adapters::request_guard_repo, application::remember, gateway::guard, gateway::mcp_application, gateway::memory, tests]
//! Invariants: []
//! Spec: Baseline §77
//!
//! §77: The immutable sink provides tamper evidence because privileged administrators can alter the operational audit table.

pub mod write_view;

use std::borrow::Cow;

use crate::error::ErrorCode;
use crate::ids::TenantId;
#[cfg(test)]
use uuid::Uuid;
use write_view::{AuditMetadataView, AuditWriteEvent, AuditWriteSource};

pub use crate::audit_types::{AuditEventId, McpAuditAction, SYSTEM_TENANT_ID};

// §77: Review new allowlist keys against the prohibited metadata before admitting them.
const ALLOWED_METADATA_KEYS: &[&str] = &["plan", "previous_role", "role"];

/// §77: Callers must keep secrets out of values because the allowlist validates only keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditMetadata {
    entries: Vec<(String, String)>,
}

impl AuditMetadata {
    pub fn new() -> Self {
        Self::default()
    }

    /// §50: Reject duplicate keys before persistence because `jsonb` would silently keep the last value.
    pub fn insert(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), ErrorCode> {
        let key = key.into();
        if !ALLOWED_METADATA_KEYS.contains(&key.as_str()) {
            return Err(ErrorCode::InvalidInput);
        }
        if Self::is_forbidden_key(&key) {
            return Err(ErrorCode::InvalidInput);
        }
        if self.entries.iter().any(|(k, _)| k == &key) {
            return Err(ErrorCode::InvalidInput);
        }
        self.entries.push((key, value.into()));
        Ok(())
    }

    fn is_forbidden_key(key: &str) -> bool {
        let lower = key.to_ascii_lowercase();
        ["password", "token", "key", "secret", "otp", "byok", "pkce"]
            .iter()
            .any(|forbidden| lower.contains(forbidden))
    }

    /// Read-only view over the accepted entries, insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub event_id: AuditEventId,
    pub ts: std::time::SystemTime,
    pub tenant_id: TenantId,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub result: String,
    pub request_id: String,
    pub trace_id: String,
    pub client_ip: String,
    pub user_agent_hash: String,
    pub risk_tags: Vec<String>,
    pub before_fingerprint: Option<String>,
    pub after_fingerprint: Option<String>,
    pub metadata: AuditMetadata,
}

impl From<AuditEvent> for AuditWriteEvent {
    fn from(event: AuditEvent) -> Self {
        Self {
            event_id: event.event_id,
            ts: event.ts,
            tenant_id: event.tenant_id,
            actor_type: event.actor_type,
            actor_id: event.actor_id,
            action: event.action,
            resource_type: event.resource_type,
            resource_id: event.resource_id,
            result: event.result,
            request_id: event.request_id,
            trace_id: event.trace_id,
            client_ip: event.client_ip,
            user_agent_hash: event.user_agent_hash,
            risk_tags: event.risk_tags,
            before_fingerprint: event.before_fingerprint,
            after_fingerprint: event.after_fingerprint,
            metadata: AuditMetadataView {
                entries: event.metadata.entries,
            },
        }
    }
}

impl AuditWriteSource for AuditEvent {
    fn audit_write_event(&self) -> Cow<'_, AuditWriteEvent> {
        Cow::Owned(self.clone().into())
    }
}

impl AuditMetadataView {
    pub fn try_from_entries<K, V>(
        entries: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self, ErrorCode>
    where
        K: Into<String>,
        V: Into<String>,
    {
        let mut metadata = AuditMetadata::new();
        for (key, value) in entries {
            metadata.insert(key, value)?;
        }
        Ok(Self {
            entries: metadata.entries,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveAdminAction {
    pub actor: String,
    pub subject_tenant: TenantId,
    /// User the action targets, if any (impersonation/support-access target; §73).
    pub subject_user: Option<String>,
    pub reason: String,
    pub ticket: String,
    // 管理动作 metadata 刻意用 map，spec 未授权闭集 enum（§78.2）
    pub before_metadata: AuditMetadata,
    pub after_metadata: AuditMetadata,
    pub trace_id: String,
    /// §73: Sensitive actions require evidence of step-up authentication.
    pub step_up_auth_context: String,
}

/// §77: The first batch in a lineage uses this sentinel as its previous hash.
pub const GENESIS_BATCH_HASH: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBatch {
    /// First covered Operational Audit sequence number (inclusive).
    pub seq_start: i64,
    /// Last covered sequence number (inclusive).
    pub seq_end: i64,
    pub previous_batch_hash: [u8; 32],
    /// §77: The digest covers the raw exported bytes so it identifies the exact immutable object.
    pub payload_hash: [u8; 32],
    /// §77: The batch must be exported to immutable storage.
    pub exported_object: String,
    pub created_at: std::time::SystemTime,
}

// 审计导出摘要沿用 Evidence 原始字节哈希口径，以保留确切导出身份（§8.1 / §77）
pub fn payload_hash(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// §77: Exclude export location and time so re-exporting the same content preserves its chain link.
pub fn batch_hash(batch: &AuditBatch) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(batch.seq_start.to_be_bytes());
    hasher.update(batch.seq_end.to_be_bytes());
    hasher.update(batch.previous_batch_hash);
    hasher.update(batch.payload_hash);
    hasher.finalize().into()
}

/// §77: Verify sequence continuity because hash links alone can miss an omitted range of audit rows.
pub fn verify_chain(batches: &[AuditBatch]) -> Result<(), ErrorCode> {
    if batches.is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    match first_broken_link(batches) {
        Some(_) => Err(ErrorCode::Conflict),
        None => Ok(()),
    }
}

/// §52: Report the broken link's position separately to keep the terminal `ErrorCode` set closed.
pub fn first_broken_link(batches: &[AuditBatch]) -> Option<usize> {
    let first = batches.first()?;
    if first.previous_batch_hash != GENESIS_BATCH_HASH || first.seq_start != 1 {
        return Some(0);
    }
    (1..batches.len()).find(|&i| {
        batches[i].previous_batch_hash != batch_hash(&batches[i - 1])
            || batches[i].seq_start != batches[i - 1].seq_end + 1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn sample_event(action: &str) -> AuditEvent {
        AuditEvent {
            event_id: AuditEventId::new(),
            ts: SystemTime::UNIX_EPOCH,
            tenant_id: TenantId::new(),
            actor_type: "user".to_string(),
            actor_id: "actor-1".to_string(),
            action: action.to_string(),
            resource_type: "mcp_grant".to_string(),
            resource_id: "grant-1".to_string(),
            result: "SUCCESS".to_string(),
            request_id: "req-1".to_string(),
            trace_id: "trace-1".to_string(),
            client_ip: "203.0.113.7".to_string(),
            user_agent_hash: "deadbeef".to_string(),
            risk_tags: vec![],
            before_fingerprint: None,
            after_fingerprint: None,
            metadata: AuditMetadata::new(),
        }
    }

    #[test]
    fn system_tenant_id_is_the_nil_uuid() {
        assert_eq!(SYSTEM_TENANT_ID.0, Uuid::nil());
    }

    #[test]
    fn audit_event_id_round_trips_and_is_v7() {
        let id = AuditEventId::new();
        assert_eq!(id.0.get_version_num(), 7);
        let parsed = AuditEventId::parse(&id.0.to_string()).expect("valid uuid string parses");
        assert_eq!(id, parsed);
    }

    #[test]
    fn audit_event_id_parse_rejects_garbage() {
        assert_eq!(
            AuditEventId::parse("not-a-uuid").unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn metadata_rejects_forbidden_key_substrings() {
        for key in [
            "password",
            "user_password",
            "session_token",
            "reset_token",
            "api_key",
            "totp_secret",
            "otp_code",
            "byok_credential",
            "pkce_verifier",
        ] {
            let mut metadata = AuditMetadata::new();
            assert_eq!(
                metadata.insert(key, "x").unwrap_err(),
                ErrorCode::InvalidInput,
                "key {key} should have been rejected"
            );
            assert!(
                metadata.is_empty(),
                "a rejected insert must not mutate the map"
            );
        }
    }

    #[test]
    fn metadata_accepts_benign_keys() {
        let mut metadata = AuditMetadata::new();
        metadata.insert("plan", "PRO").unwrap();
        metadata.insert("previous_role", "member").unwrap();
        assert_eq!(metadata.len(), 2);
        let collected: Vec<_> = metadata.iter().collect();
        assert_eq!(
            collected,
            vec![("plan", "PRO"), ("previous_role", "member")]
        );
    }

    #[test]
    fn metadata_check_is_case_insensitive() {
        let mut metadata = AuditMetadata::new();
        assert!(metadata.insert("PASSWORD_HASH", "x").is_err());
        assert!(metadata.insert("Api-Key".replace('-', "_"), "x").is_err());
    }

    #[test]
    fn metadata_rejects_keys_outside_the_allowlist() {
        for key in [
            "authorization_code",
            "refresh",
            "bearer",
            "credential",
            "passwd",
            "private_memory_body",
            "note",
        ] {
            let mut metadata = AuditMetadata::new();
            assert_eq!(
                metadata.insert(key, "x").unwrap_err(),
                ErrorCode::InvalidInput,
                "key {key} should have been rejected (not allowlisted)"
            );
        }
    }

    #[test]
    fn metadata_rejects_disallowed_key_even_with_innocuous_looking_value() {
        let mut metadata = AuditMetadata::new();
        assert!(
            metadata
                .insert("note", "user pasted their api_key sk-live-1234")
                .is_err()
        );
    }

    #[test]
    fn metadata_rejects_duplicate_key() {
        let mut metadata = AuditMetadata::new();
        metadata.insert("role", "member").unwrap();
        assert_eq!(
            metadata.insert("role", "admin").unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(metadata.len(), 1);
    }

    #[test]
    fn mcp_audit_action_has_the_complete_closed_set() {
        assert_eq!(McpAuditAction::ALL.len(), 13);

        fn assert_exhaustive(a: McpAuditAction) {
            match a {
                McpAuditAction::McpGrantCreated
                | McpAuditAction::McpGrantRefreshed
                | McpAuditAction::McpGrantRevoked
                | McpAuditAction::McpScopeDenied
                | McpAuditAction::McpTenantBoundaryDenied
                | McpAuditAction::McpQuotaReserved
                | McpAuditAction::McpQuotaConsumed
                | McpAuditAction::McpQuotaReleased
                | McpAuditAction::McpClientRegistered
                | McpAuditAction::McpAuthLogin
                | McpAuditAction::McpRequestDenied
                | McpAuditAction::McpRequestFinished
                | McpAuditAction::McpRequestOutcomeUnknown => {}
            }
        }
        for a in McpAuditAction::ALL {
            assert_exhaustive(a);
        }
    }

    #[test]
    fn mcp_audit_action_wire_forms_are_screaming_snake_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for a in McpAuditAction::ALL {
            let s = a.as_str();
            assert!(
                s.chars().all(|c| c.is_ascii_uppercase() || c == '_'),
                "{s} is not SCREAMING_SNAKE"
            );
            assert!(seen.insert(s), "duplicate wire form {s}");
        }
        assert_eq!(seen.len(), McpAuditAction::ALL.len());
    }

    #[test]
    fn every_mcp_audit_action_round_trips_through_an_audit_event() {
        for action in McpAuditAction::ALL {
            let event = sample_event(action.as_str());
            assert_eq!(event.action, action.as_str());
        }
    }

    fn sample_batch(
        seq_start: i64,
        seq_end: i64,
        previous_batch_hash: [u8; 32],
        payload: &[u8],
    ) -> AuditBatch {
        AuditBatch {
            seq_start,
            seq_end,
            previous_batch_hash,
            payload_hash: payload_hash(payload),
            exported_object: format!("s3://audit/batch-{seq_start}-{seq_end}"),
            created_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn genesis_batch_chains_from_genesis_hash() {
        let genesis = sample_batch(1, 100, GENESIS_BATCH_HASH, b"batch-1-payload");
        assert!(verify_chain(&[genesis]).is_ok());
    }

    #[test]
    fn three_batch_chain_verifies() {
        let b1 = sample_batch(1, 100, GENESIS_BATCH_HASH, b"payload-1");
        let b2 = sample_batch(101, 200, batch_hash(&b1), b"payload-2");
        let b3 = sample_batch(201, 300, batch_hash(&b2), b"payload-3");
        assert!(verify_chain(&[b1, b2, b3]).is_ok());
    }

    #[test]
    fn tampering_a_single_batch_breaks_the_chain() {
        let b1 = sample_batch(1, 100, GENESIS_BATCH_HASH, b"payload-1");
        let b2 = sample_batch(101, 200, batch_hash(&b1), b"payload-2");
        let b3 = sample_batch(201, 300, batch_hash(&b2), b"payload-3");
        assert!(verify_chain(&[b1.clone(), b2.clone(), b3.clone()]).is_ok());

        let mut tampered_b2 = b2.clone();
        tampered_b2.seq_end = 9_999;
        assert_eq!(
            verify_chain(&[b1, tampered_b2, b3]),
            Err(ErrorCode::Conflict)
        );
    }

    #[test]
    fn first_broken_link_reports_the_tampered_index() {
        let b1 = sample_batch(1, 100, GENESIS_BATCH_HASH, b"payload-1");
        let b2 = sample_batch(101, 200, batch_hash(&b1), b"payload-2");
        let b3 = sample_batch(201, 300, batch_hash(&b2), b"payload-3");
        assert_eq!(
            first_broken_link(&[b1.clone(), b2.clone(), b3.clone()]),
            None
        );

        let mut tampered_b2 = b2.clone();
        tampered_b2.seq_end = 9_999;
        assert_eq!(first_broken_link(&[b1, tampered_b2, b3]), Some(2));
    }

    #[test]
    fn a_gap_between_batches_breaks_the_chain_even_with_valid_hash_links() {
        let b1 = sample_batch(1, 100, GENESIS_BATCH_HASH, b"payload-1");
        let b2 = sample_batch(500, 600, batch_hash(&b1), b"payload-2");
        assert_eq!(verify_chain(&[b1, b2]), Err(ErrorCode::Conflict));
    }

    #[test]
    fn a_head_batch_not_starting_at_seq_1_is_rejected() {
        let b1 = sample_batch(5_000, 5_100, GENESIS_BATCH_HASH, b"payload-1");
        assert_eq!(verify_chain(&[b1]), Err(ErrorCode::Conflict));
    }

    #[test]
    fn empty_chain_is_rejected() {
        assert_eq!(verify_chain(&[]), Err(ErrorCode::InvalidInput));
        assert_eq!(first_broken_link(&[]), None);
    }

    #[test]
    fn chain_not_starting_from_genesis_is_rejected() {
        let not_genesis = [1u8; 32];
        let b1 = sample_batch(1, 100, not_genesis, b"payload-1");
        assert_eq!(verify_chain(&[b1]), Err(ErrorCode::Conflict));
    }

    #[test]
    fn sensitive_admin_action_carries_all_seven_required_fields() {
        let mut before = AuditMetadata::new();
        before.insert("role", "member").unwrap();
        let mut after = AuditMetadata::new();
        after.insert("role", "admin").unwrap();

        let action = SensitiveAdminAction {
            actor: "support-employee-1".to_string(),
            subject_tenant: TenantId::new(),
            subject_user: Some("user-1".to_string()),
            reason: "customer-requested role escalation".to_string(),
            ticket: "TICKET-42".to_string(),
            before_metadata: before,
            after_metadata: after,
            trace_id: "trace-9".to_string(),
            step_up_auth_context: "webauthn:2026-08-26T00:00:00Z".to_string(),
        };
        assert_eq!(action.ticket, "TICKET-42");
        assert_eq!(action.before_metadata.len(), 1);
        assert_eq!(action.after_metadata.len(), 1);
    }
}
