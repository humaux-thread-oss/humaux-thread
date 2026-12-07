//! `domain::confirm` — §33.10 rule 9: destructive MCP actions must not assume the client supports MRTR; the two-step
//!   fallback issues a confirmation token before execution (ADR-0018).
//! Depends-on: crates=[sha2]; services=[]; env=[]; modules=[domain::error]
//! Called-by: [adapters::confirm_token_repo, adapters::context_repo, adapters::distill_repo, adapters::forget_repo, adapters::memory_governance_repo, adapters::operation_receipt, application::archive, application::confirm, application::distill, application::forget, application::lifecycle_execution, application::pin, application::supersede, domain::context, gateway::guard, gateway::mcp_application, gateway::memory, protocol::mcp_catalog, tests, xtask::architecture_check]
//! Invariants: [DestructiveOp::wire is exhaustive with no wildcard arm: every gated op chooses Mcp | McpPending | Rest]
//! Spec: Baseline §78.2; §52.1; §33.10
//!
//! ADR-0018 / §52.1: Return `confirmation_required` as a successful response to preserve the closed error vocabulary.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::error::ErrorCode;

closed_set! { operation_key, parse_operation_key, array;
    #[derive(Hash)]
    DestructiveOp {
        MemorySupersede => "memory.supersede",
        MemoryPin => "memory.pin",
        /// ADR-0019: Unpin revokes only the binding and leaves its Evidence and Memory intact.
        MemoryUnpin => "memory.unpin",
        /// ADR-0020: Restore requires confirmation even though it reverses a supersede.
        MemoryRestore => "memory.restore",
        MemoryArchive => "memory.archive",
        /// ADR-0024: Archive is reversed through `memory.unarchive`.
        MemoryUnarchive => "memory.unarchive",
        /// ADR-0025: The confirmed write creates the successor, so the token carries no successor ID.
        MemoryCorrect => "memory.correct",
        /// ADR-0026: Bind this token to the candidate ID.
        MemoryConfirm => "memory.confirm",
        /// ADR-0026: Rejection binds to the candidate ID and creates no Evidence or Memory.
        MemoryReject => "memory.reject",
        /// ADR-0045: Re-read authority, type, and Evidence in the same transaction that authorizes the mandatory binding.
        MemoryBind => "memory.bind",
        /// ADR-0045: Replace mandatory bindings atomically through `memory.bind` with `replaces_binding_id`.
        MemoryUnbind => "memory.unbind",
        /// ADR-0067 D-J: Bind the replaced version and intent digest to the token for a note replacement.
        MemoryNoteReplace => "memory.note_put",
        MemoryForget => "memory.forget",
        /// ADR-0092 D-E: reserved for the separately re-authenticated tenant deletion entry.
        AccountDelete => "account.delete",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfirmWire {
    /// A live MCP operation: it is in the MCP registry with effect `destructive` (G-M26-1).
    Mcp,
    /// G-M26-1: Pending operations stay out of the MCP registry until activation.
    McpPending,
    /// REST entry only, never an MCP operation: it must NOT be in the registry.
    Rest,
}

impl DestructiveOp {
    pub const fn wire(self) -> ConfirmWire {
        match self {
            Self::MemorySupersede
            | Self::MemoryPin
            | Self::MemoryUnpin
            | Self::MemoryRestore
            | Self::MemoryArchive
            | Self::MemoryUnarchive
            | Self::MemoryCorrect
            | Self::MemoryConfirm
            | Self::MemoryReject
            | Self::MemoryBind
            | Self::MemoryUnbind
            | Self::MemoryNoteReplace
            | Self::MemoryForget => ConfirmWire::Mcp,
            Self::AccountDelete => ConfirmWire::Rest,
        }
    }
}

pub const CONFIRM_TOKEN_BYTES: usize = 32;

/// §77 / ADR-0018: Tag token minting so auditors can distinguish it from an executed write with the same audit fields.
pub const RISK_TAG_CONFIRMATION_MINTED: &str = "CONFIRMATION_MINTED";
const WIRE_LEN: usize = 43;

/// ADR-0018 D-A: Persist only the nonce digest and redact the raw nonce in debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmToken([u8; CONFIRM_TOKEN_BYTES]);

impl fmt::Debug for ConfirmToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfirmToken(<redacted>)")
    }
}

impl ConfirmToken {
    /// ADR-0018 D-A: The caller must supply bytes from a secure RNG.
    pub const fn from_bytes(bytes: [u8; CONFIRM_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn encode(&self) -> String {
        base64url_encode(&self.0)
    }

    /// ADR-0018: Accept only the canonical unpadded base64url wire form.
    pub fn decode(wire: &str) -> Result<Self, ErrorCode> {
        base64url_decode_32(wire).map(Self)
    }

    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[((n >> 18) & 63) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[((n >> 6) & 63) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[(n & 63) as usize]));
        }
    }
    out
}

fn sextet(c: u8) -> Option<u32> {
    let value = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

fn base64url_decode_32(wire: &str) -> Result<[u8; CONFIRM_TOKEN_BYTES], ErrorCode> {
    if wire.len() != WIRE_LEN {
        return Err(ErrorCode::InvalidInput);
    }
    let mut out = [0u8; CONFIRM_TOKEN_BYTES];
    let mut filled = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in wire.bytes() {
        let value = sextet(c).ok_or(ErrorCode::InvalidInput)?;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if filled == CONFIRM_TOKEN_BYTES {
                return Err(ErrorCode::InvalidInput);
            }
            out[filled] = ((acc >> bits) & 0xff) as u8;
            filled += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // ADR-0018: Canonical base64url requires both unused trailing bits to be zero.
    if filled != CONFIRM_TOKEN_BYTES || acc != 0 {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn destructive_op_keys_round_trip_and_reject_unknown() {
        for op in DestructiveOp::ALL {
            assert_eq!(
                DestructiveOp::parse_operation_key(op.operation_key()),
                Some(op)
            );
        }
        assert_eq!(DestructiveOp::parse_operation_key("memory.get"), None);
        assert_eq!(DestructiveOp::parse_operation_key(""), None);
    }

    #[test]
    fn non_mcp_wire_ops_are_pinned_exactly() {
        let pinned: HashSet<(DestructiveOp, ConfirmWire)> =
            HashSet::from([(DestructiveOp::AccountDelete, ConfirmWire::Rest)]);
        let actual: HashSet<(DestructiveOp, ConfirmWire)> = DestructiveOp::ALL
            .iter()
            .map(|op| (*op, op.wire()))
            .filter(|(_, wire)| *wire != ConfirmWire::Mcp)
            .collect();
        assert_eq!(actual, pinned);
    }

    #[test]
    fn token_wire_form_round_trips_and_is_canonical() {
        let mut bytes = [0u8; CONFIRM_TOKEN_BYTES];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let token = ConfirmToken::from_bytes(bytes);
        let wire = token.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert!(
            wire.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_eq!(ConfirmToken::decode(&wire).unwrap(), token);
        assert_eq!(
            token.sha256(),
            ConfirmToken::decode(&wire).unwrap().sha256()
        );
        assert_eq!(format!("{token:?}"), "ConfirmToken(<redacted>)");
        let high = ConfirmToken::from_bytes([0xff; CONFIRM_TOKEN_BYTES]);
        assert_eq!(ConfirmToken::decode(&high.encode()).unwrap(), high);
    }

    #[test]
    fn token_decode_rejects_length_alphabet_and_noncanonical_tail() {
        let good = ConfirmToken::from_bytes([7u8; CONFIRM_TOKEN_BYTES]).encode();
        assert_eq!(
            ConfirmToken::decode(&good[..42]),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            ConfirmToken::decode(&format!("{good}A")),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            ConfirmToken::decode(&format!("{}=", &good[..42])),
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(
            ConfirmToken::decode(&format!("{}+", &good[..42])),
            Err(ErrorCode::InvalidInput)
        );
        let mut noncanonical = good.clone();
        noncanonical.pop();
        noncanonical.push('B');
        assert_eq!(
            ConfirmToken::decode(&noncanonical),
            Err(ErrorCode::InvalidInput)
        );
    }
}
