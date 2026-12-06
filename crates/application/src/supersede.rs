//! `application::supersede` — §36 `memory.supersede` use case, pure half (ADR-0018).
//! Depends-on: crates=[humaux-domain, rand]; services=[];
//!   env=[]; modules=[domain::authority, domain::confirm, domain::error]
//! Called-by: [adapters::memory_governance_repo, gateway::guard]
//! Invariants: []
//! Spec: §36; ADR-0018
//!
//! Visibility is checked by the adapter using the shared `can_read` rule (ADR-0018 D-C).

use humaux_domain::{
    authority::{AuthorityStatus, MemoryId},
    confirm::{CONFIRM_TOKEN_BYTES, ConfirmToken},
    error::ErrorCode,
};

/// The 32-byte CSPRNG nonce is persisted only as a hash (ADR-0018 D-A).
pub fn mint_confirm_token() -> ConfirmToken {
    ConfirmToken::from_bytes(rand::random::<[u8; CONFIRM_TOKEN_BYTES]>())
}

/// Only the adapter's row-locked `UPDATE ... WHERE status = 'active'` arbitrates target state (ADR-0018 D-C).
/// A successor that is no longer active uses the existing `CONFLICT` code from the §52.1 closed set (ADR-0018 D-C).
pub fn check_pair(
    target: MemoryId,
    successor: MemoryId,
    successor_status: AuthorityStatus,
) -> Result<(), ErrorCode> {
    if target == successor {
        return Err(ErrorCode::InvalidInput);
    }
    if successor_status != AuthorityStatus::Active {
        return Err(ErrorCode::Conflict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_tokens_are_distinct_and_wire_round_trip() {
        let a = mint_confirm_token();
        let b = mint_confirm_token();
        assert_ne!(a, b);
        assert_eq!(ConfirmToken::decode(&a.encode()).unwrap(), a);
    }

    #[test]
    fn pair_rule_rejects_self_and_non_active_successor() {
        let target = MemoryId::new();
        let successor = MemoryId::new();
        assert_eq!(
            check_pair(target, successor, AuthorityStatus::Active),
            Ok(())
        );
        assert_eq!(
            check_pair(target, target, AuthorityStatus::Active),
            Err(ErrorCode::InvalidInput)
        );
        for status in [
            AuthorityStatus::Superseded,
            AuthorityStatus::Revoked,
            AuthorityStatus::Expired,
        ] {
            assert_eq!(
                check_pair(target, successor, status),
                Err(ErrorCode::Conflict)
            );
        }
    }
}
