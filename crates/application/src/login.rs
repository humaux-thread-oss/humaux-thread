//! `application::login` — passwordless login challenge (§74.2, §74.3).
//! Depends-on: crates=[async-trait, humaux-domain]; services=[]; env=[]; modules=[application::session, domain::error, domain::ids]
//! Called-by: [gateway::auth_pages, gateway::bootstrap, gateway::oauth_http, adapters::login_repo, adapters::session_repo, tests]
//! Invariants: [every start, whatever became of the mailbox, is answered with LoginStartResponse::UNIFORM; a verify is
//!   Accepted only for the one row the settle door consumed, and every other fate is the same Rejected]
//! Spec: §74.2; §74.3; §52; §78.1; §78.2

use humaux_domain::ids::UserId;

/// Keep the purpose values aligned with migration 0266's CHECK constraint (§78.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    Signup,
    Login,
}

impl ChallengePurpose {
    pub const ALL: [ChallengePurpose; 2] = [Self::Signup, Self::Login];

    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Signup => "SIGNUP",
            Self::Login => "LOGIN",
        }
    }
}

/// Return the same status and body for every mailbox to prevent account enumeration (§74.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginStartResponse {
    pub http_status: u16,
    pub body: &'static str,
}

impl LoginStartResponse {
    pub const UNIFORM: LoginStartResponse = LoginStartResponse {
        http_status: 202,
        body: r#"{"status":"code_requested"}"#,
    };
}

/// Keep disposition in logs and metrics so the public response cannot reveal account existence (§74.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartDisposition {
    Issued,
    Throttled,
    UnknownAccount,
    /// A stored code may lack an outbox entry when delivery is suppressed, filtered or replayed (§74.6).
    MailNotQueued,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginStartReceipt {
    pub response: LoginStartResponse,
    pub disposition: StartDisposition,
}

/// Collapse wrong codes, unknown mailboxes and unusable challenges into one rejection (§74.2, §74.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginVerifyOutcome {
    Accepted(UserId),
    Rejected,
}

#[derive(Debug)]
pub struct LoginSession {
    /// Deliver the secret once via the session cookie; the verifier stays in the adapter (§73.6).
    pub secret: crate::session::SessionSecret,
}

#[async_trait::async_trait]
pub trait PasswordlessLoginPort: Send + Sync {
    /// Commit the new challenge and its outbox entry together (ADR-0130 D5/D7a).
    async fn start(
        &self,
        canonical_email: &str,
    ) -> Result<LoginStartReceipt, humaux_domain::error::ErrorCode>;
    /// Consume the challenge before issuing a session through the separate session write (ADR-0130 D5/D7a).
    async fn verify_session(
        &self,
        canonical_email: &str,
        candidate: &str,
    ) -> Result<Option<LoginSession>, humaux_domain::error::ErrorCode>;
    /// Use the database clock for session activity (§73.6).
    async fn authenticate(
        &self,
        secret: &crate::session::SessionSecret,
    ) -> Result<Option<crate::session::VerifiedSession>, humaux_domain::error::ErrorCode>;
    /// After the CSRF check, revoke only the session selected by the authenticated transport (§73.6).
    async fn revoke(
        &self,
        session_id: crate::session::SessionId,
    ) -> Result<bool, humaux_domain::error::ErrorCode>;
}

pub async fn start(
    port: &dyn PasswordlessLoginPort,
    canonical_email: &str,
) -> Result<LoginStartReceipt, humaux_domain::error::ErrorCode> {
    port.start(canonical_email).await
}

pub async fn verify_session(
    port: &dyn PasswordlessLoginPort,
    canonical_email: &str,
    candidate: &str,
) -> Result<Option<LoginSession>, humaux_domain::error::ErrorCode> {
    port.verify_session(canonical_email, candidate).await
}

pub async fn authenticate_session(
    port: &dyn PasswordlessLoginPort,
    secret: &crate::session::SessionSecret,
) -> Result<Option<crate::session::VerifiedSession>, humaux_domain::error::ErrorCode> {
    port.authenticate(secret).await
}

pub async fn revoke_session(
    port: &dyn PasswordlessLoginPort,
    session_id: crate::session::SessionId,
) -> Result<bool, humaux_domain::error::ErrorCode> {
    port.revoke(session_id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_are_the_two_check_values_in_order() {
        let wire: Vec<&str> = ChallengePurpose::ALL
            .iter()
            .map(|p| p.as_db_str())
            .collect();
        assert_eq!(wire, vec!["SIGNUP", "LOGIN"]);
    }

    #[test]
    fn uniform_response_is_a_202_with_one_fixed_body() {
        assert_eq!(LoginStartResponse::UNIFORM.http_status, 202);
        assert_eq!(
            LoginStartResponse::UNIFORM.body,
            r#"{"status":"code_requested"}"#
        );
    }
}
