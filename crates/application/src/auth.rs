//! `application::auth` — §74 注册/登录/重置/变更状态机（Argon2id + security epoch）。
//! Depends-on: crates=[argon2, async-trait, hex, hmac, humaux-domain, rand, sha2, time, uuid]; services=[]; env=[]; modules=[application::api_key, application::bearer, application::oauth_exchange, domain::audit::write_view,
//!   domain::error, domain::identity, domain::ids]
//! Called-by: [adapters::credential_repo, adapters::login_repo, adapters::oauth_repo, adapters::provisioning, adapters::session_repo, application::session, gateway::auth, gateway::auth_pages, gateway::bootstrap, tests]
//! Invariants: []
//! Spec: §74; §3; §78.3; §74.6

use humaux_domain::audit::write_view::AuditMetadataView;
use humaux_domain::error::ErrorCode;
use humaux_domain::identity::PrincipalId;
use humaux_domain::ids::UserId;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, KeyInit, Mac};
use rand::rngs::OsRng;
use rand::{RngCore, TryRngCore};
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api_key::{CredentialStore, VerifiedCredential};
use crate::bearer::VerifiedAccess;
use crate::oauth_exchange::GrantRecord;

type HmacSha256 = Hmac<Sha256>;

/// Records activity for already authenticated service credentials (ADR-0133).
#[async_trait::async_trait]
pub trait CredentialBatchTouch: Send + Sync {
    /// Return committed timestamps for the principals actually updated.
    async fn mark_used_batch(
        &self,
        principals: &[PrincipalId],
        interval_seconds: i32,
    ) -> Result<HashMap<PrincipalId, OffsetDateTime>, ErrorCode>;
}

/// Per-request OAuth authorization facts for a verified access token.
#[async_trait::async_trait]
pub trait OAuthGrantStore: Sync {
    /// Deny a missing grant or inactive subject and commit the grant read before returning its facts.
    async fn access_grant_facts(&self, grant_id: Uuid) -> Result<GrantRecord, ErrorCode>;
}

/// Bind verified OAuth bearer claims to the current grant and workspace ceiling.
pub async fn authenticate_oauth_access(
    grants: &impl OAuthGrantStore,
    credentials: &impl CredentialStore,
    access: VerifiedAccess,
    now: OffsetDateTime,
) -> Result<VerifiedCredential, ErrorCode> {
    let grant = grants.access_grant_facts(access.grant_id()).await?;
    let workspaces = credentials
        .live_workspaces(grant.tenant_id, grant.user_id)
        .await?;
    VerifiedCredential::from_oauth(access, grant, workspaces, now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Config {
    /// Memory cost in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Config {
    fn default() -> Self {
        // Keep the Argon2id floor pinned by `password_hash_pins_the_owasp_argon2id_baseline_in_its_phc_prefix`.
        Self {
            m_cost: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

impl Argon2Config {
    fn params(self) -> Params {
        Params::new(self.m_cost, self.t_cost, self.p_cost, None)
            .expect("Argon2Config values are caller-controlled and validated at construction")
    }

    fn engine(self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params())
    }
}

/// Each challenge kind has its own policy (§74.2, §74.4, §74.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengePolicy {
    pub ttl: Duration,
    pub max_attempts: i32,
    pub send_cooldown: Duration,
}

impl Default for ChallengePolicy {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(15 * 60),
            max_attempts: 5,
            send_cooldown: Duration::from_secs(60),
        }
    }
}
// Argon2id 成本、验证码限制和会话期限统一经 AuthConfig 调整，处理器沿用这组配置（§78.1 / §74.3）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthConfig {
    pub argon2: Argon2Config,
    pub signup_challenge: ChallengePolicy,
    pub reset_challenge: ChallengePolicy,
    pub email_change_challenge: ChallengePolicy,
    pub login_challenge: ChallengePolicy,
    pub session_ttl: Duration,
    /// Idle expiration can precede absolute expiration (M02 D6).
    pub session_idle_ttl: Duration,
}

impl Default for AuthConfig {
    fn default() -> Self {
        // Derived `Default` would issue already-expired sessions; see `auth_config_default_session_ttl_is_not_zero`.
        Self {
            argon2: Argon2Config::default(),
            signup_challenge: ChallengePolicy::default(),
            reset_challenge: ChallengePolicy::default(),
            email_change_challenge: ChallengePolicy::default(),
            login_challenge: ChallengePolicy::default(),
            session_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            session_idle_ttl: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

/// Lowercase only the domain, preserving the local part byte-for-byte (§74.1).
pub fn canonicalize_email(original: &str) -> Result<(String, String), ErrorCode> {
    let (local, domain) = original.rsplit_once('@').ok_or(ErrorCode::InvalidInput)?;
    if local.is_empty() || domain.is_empty() || local.contains('@') {
        return Err(ErrorCode::InvalidInput);
    }
    let canonical = format!("{local}@{}", domain.to_lowercase());
    Ok((original.to_string(), canonical))
}

/// Count per thread so parallel tests can compare login KDF work independently (§74.3).
mod argon2_invocation_counter {
    use std::cell::Cell;

    std::thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn record() {
        COUNT.with(|c| c.set(c.get() + 1));
    }

    #[cfg(test)]
    pub(super) fn get() -> u64 {
        COUNT.with(|c| c.get())
    }
}

/// PHC-encoded credential with redacted debug output (§74.3).
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedPasswordHash(String);

impl EncodedPasswordHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for EncodedPasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedPasswordHash(REDACTED)")
    }
}

pub fn hash_password(
    config: AuthConfig,
    plaintext: &str,
) -> Result<EncodedPasswordHash, ErrorCode> {
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|_| ErrorCode::Internal)?;
    let hash = config
        .argon2
        .engine()
        .hash_password(plaintext.as_bytes(), &salt)
        .map_err(|_| ErrorCode::Internal)?;
    argon2_invocation_counter::record();
    Ok(EncodedPasswordHash(hash.to_string()))
}

/// Rehash is permitted only after a successful password check (§74.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerifyOutcome {
    Valid { needs_rehash: bool },
    Invalid,
}

/// Verify using the stored PHC parameters so changes to the configured cost do not invalidate existing passwords (§74.3).
pub fn verify_password(
    config: AuthConfig,
    plaintext: &str,
    stored: &EncodedPasswordHash,
) -> PasswordVerifyOutcome {
    let Ok(parsed) = PasswordHash::new(&stored.0) else {
        return PasswordVerifyOutcome::Invalid;
    };
    let verify_result = config
        .argon2
        .engine()
        .verify_password(plaintext.as_bytes(), &parsed);
    argon2_invocation_counter::record();
    if verify_result.is_err() {
        return PasswordVerifyOutcome::Invalid;
    }
    let needs_rehash = match Params::try_from(&parsed) {
        Ok(p) => {
            p.m_cost() != config.argon2.m_cost
                || p.t_cost() != config.argon2.t_cost
                || p.p_cost() != config.argon2.p_cost
        }
        Err(_) => true, // can't read embedded params -> treat as stale, rehash on next login
    };
    PasswordVerifyOutcome::Valid { needs_rehash }
}

/// Verification code exposed only for delivery and redacted in debug output (§74.2).
#[derive(Clone, PartialEq, Eq)]
pub struct PlaintextCode(String);

impl PlaintextCode {
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PlaintextCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlaintextCode(REDACTED)")
    }
}

/// Stored verification digest with redacted debug output (§74.2).
#[derive(Clone, PartialEq, Eq)]
pub struct CodeHash(String);

impl CodeHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn from_stored(digest: String) -> Self {
        Self(digest)
    }

    /// Compare in constant time to avoid revealing matching digest prefixes (§74.2).
    pub fn verify(&self, pepper: &[u8], candidate: &str) -> bool {
        let candidate_hash = hmac_sha256_hex(pepper, candidate);
        constant_time_eq(self.0.as_bytes(), candidate_hash.as_bytes())
    }
}

impl std::fmt::Debug for CodeHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodeHash(REDACTED)")
    }
}
// gateway 和 maintenance 角色仍可读验证码摘要，须用带 pepper 的 HMAC（§74.2 / §6.2.1 / §6.2.2）
/// Key the digest so a DB reader cannot recover a low-entropy code without the pepper (§74.2).
fn hmac_sha256_hex(pepper: &[u8], input: &str) -> String {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(input.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const VERIFICATION_CODE_DIGITS: usize = 6;

/// Return the plaintext for delivery and the keyed digest for storage (§74.2).
pub fn generate_verification_code(pepper: &[u8]) -> (PlaintextCode, CodeHash) {
    let mut code = String::with_capacity(VERIFICATION_CODE_DIGITS);
    while code.len() < VERIFICATION_CODE_DIGITS {
        let mut block = [0u8; 16];
        // Fail closed if the OS cannot supply cryptographically secure randomness (§74.2).
        OsRng
            .try_fill_bytes(&mut block)
            .expect("OS CSPRNG unavailable");
        for byte in block {
            // Reject the incomplete final bucket to keep each digit equally likely (§74.2).
            if byte < 250 && code.len() < VERIFICATION_CODE_DIGITS {
                code.push(char::from(b'0' + byte % 10));
            }
        }
    }
    let hash = CodeHash(hmac_sha256_hex(pepper, &code));
    (PlaintextCode(code), hash)
}

#[derive(Debug, Clone, Copy)]
pub struct ChallengeSnapshot {
    pub attempts: i32,
    pub max_attempts: i32,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

pub fn challenge_is_usable(snapshot: ChallengeSnapshot, now: SystemTime) -> bool {
    snapshot.consumed_at.is_none()
        && snapshot.expires_at > now
        && snapshot.attempts < snapshot.max_attempts
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeAttemptOutcome {
    pub accepted: bool,
    pub next_attempts: i32,
    /// The caller applies consumption atomically to enforce single use (§74.2).
    pub should_consume: bool,
}

/// Reject attempts against an unusable challenge even if the supplied code matches (§74.2).
pub fn record_challenge_attempt(
    snapshot: ChallengeSnapshot,
    now: SystemTime,
    code_matched: bool,
) -> ChallengeAttemptOutcome {
    if !challenge_is_usable(snapshot, now) {
        return ChallengeAttemptOutcome {
            accepted: false,
            next_attempts: snapshot.attempts,
            should_consume: false,
        };
    }
    if code_matched {
        ChallengeAttemptOutcome {
            accepted: true,
            next_attempts: snapshot.attempts + 1,
            should_consume: true,
        }
    } else {
        ChallengeAttemptOutcome {
            accepted: false,
            next_attempts: snapshot.attempts + 1,
            should_consume: false,
        }
    }
}

/// A clock that precedes the last send keeps the cooldown in force (§74.2).
pub fn send_allowed(
    last_sent_at: Option<SystemTime>,
    now: SystemTime,
    policy: ChallengePolicy,
) -> bool {
    match last_sent_at {
        None => true,
        Some(last) => now
            .duration_since(last)
            .map(|elapsed| elapsed >= policy.send_cooldown)
            .unwrap_or(false),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupState {
    SignupPending,
    EmailChallengeSent,
    EmailVerified,
    AccountActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserLifecycleState {
    PendingVerification,
    Active,
    Other,
}

impl UserLifecycleState {
    /// Panics on CHECK drift; see `user_lifecycle_state_covers_every_migration_check_value` (§78.2).
    pub fn from_db_str(s: &str) -> Self {
        match s {
            "PENDING_VERIFICATION" => Self::PendingVerification,
            "ACTIVE" => Self::Active,
            "SUSPENDED" | "DEACTIVATED" | "PENDING_DELETE" | "DELETED" => Self::Other,
            // dep-map: allow table-undeclared — names the table only in a panic message; no DB access here
            other => panic!("unrecognized control.users.state value: {other}"),
        }
    }
}

/// Even an `ACTIVE` row needs verified email before it can use entitlements (§74.2).
pub fn signup_state(
    user_exists: bool,
    lifecycle_state: UserLifecycleState,
    challenge_ever_sent: bool,
    email_verified: bool,
) -> Option<SignupState> {
    if !user_exists {
        return None;
    }
    if matches!(lifecycle_state, UserLifecycleState::Active) && email_verified {
        return Some(SignupState::AccountActive);
    }
    if email_verified {
        return Some(SignupState::EmailVerified);
    }
    if challenge_ever_sent {
        return Some(SignupState::EmailChallengeSent);
    }
    Some(SignupState::SignupPending)
}

pub fn is_entitled_to_saas(state: Option<SignupState>) -> bool {
    matches!(state, Some(SignupState::AccountActive))
}

/// Cache the dummy hash so unknown emails and wrong passwords do equal KDF work once warm (§74.3).
fn dummy_hash(config: AuthConfig) -> EncodedPasswordHash {
    static DUMMY: OnceLock<EncodedPasswordHash> = OnceLock::new();
    DUMMY
        .get_or_init(|| {
            hash_password(config, "humaux-enumeration-resistance-dummy")
                .expect("hashing a fixed literal cannot fail")
        })
        .clone()
}

pub struct LoginLookup {
    pub user_id: UserId,
    pub password_hash: EncodedPasswordHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    Success {
        user_id: UserId,
        needs_rehash: bool,
    },
    /// Return the same public rejection for a missing account and an incorrect password (§74.3).
    InvalidCredentials,
}

pub fn login(
    config: AuthConfig,
    lookup: Option<LoginLookup>,
    candidate_password: &str,
) -> LoginOutcome {
    match lookup {
        Some(found) => match verify_password(config, candidate_password, &found.password_hash) {
            PasswordVerifyOutcome::Valid { needs_rehash } => LoginOutcome::Success {
                user_id: found.user_id,
                needs_rehash,
            },
            PasswordVerifyOutcome::Invalid => LoginOutcome::InvalidCredentials,
        },
        None => {
            let _ = verify_password(config, candidate_password, &dummy_hash(config));
            LoginOutcome::InvalidCredentials
        }
    }
}

/// Bump the epoch to invalidate earlier sessions without updating each session row (§74.4).
pub fn bump_security_epoch(current_epoch: i64) -> i64 {
    current_epoch + 1
}

#[derive(Debug, Clone, Copy)]
pub struct SessionSnapshot {
    pub session_epoch: i64,
    pub expires_at: SystemTime,
    pub revoked_at: Option<SystemTime>,
}

pub fn session_still_valid(
    session: SessionSnapshot,
    user_current_epoch: i64,
    now: SystemTime,
) -> bool {
    session.revoked_at.is_none()
        && session.expires_at > now
        && session.session_epoch == user_current_epoch
}

/// The reset request response is independent of account existence to prevent enumeration (§74.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordResetRequested;

pub fn reset_request_response() -> PasswordResetRequested {
    PasswordResetRequested
}

pub trait EmailNotifier {
    /// Notify the old address even if the new address has not verified (§74.5).
    fn notify_email_change(&self, old_email: &str, new_email: &str) -> Result<(), ErrorCode>;
    fn send_verification_code(&self, email: &str, code: &PlaintextCode) -> Result<(), ErrorCode>;
    fn notify_password_reset_completed(&self, email: &str) -> Result<(), ErrorCode>;
}

/// Email changes require fresh reauthentication even when the caller already has a live session (§74.5).
pub fn begin_email_change(
    reauthenticated: bool,
    new_email_canonical: &str,
    current_email_canonical: &str,
) -> Result<(), ErrorCode> {
    if !reauthenticated {
        return Err(ErrorCode::Forbidden);
    }
    if new_email_canonical == current_email_canonical {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

pub fn notify_old_email(
    notifier: &dyn EmailNotifier,
    old_email: &str,
    new_email: &str,
) -> Result<(), ErrorCode> {
    notifier.notify_email_change(old_email, new_email)
}

pub fn notify_password_reset(notifier: &dyn EmailNotifier, email: &str) -> Result<(), ErrorCode> {
    notifier.notify_password_reset_completed(email)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEventType {
    SignupStarted,
    EmailChallengeSent,
    EmailVerified,
    AccountActivated,
    LoginSuccess,
    LoginFailure,
    PasswordResetRequested,
    PasswordResetCompleted,
    EmailChangeRequested,
    EmailChangeCompleted,
    /// Record issuance without recording the code (§74.2).
    LoginCodeSent,
}

impl AuthEventType {
    /// Keep this order aligned with the database CHECK; see `auth_event_type_db_strings_match_migration_check_constraint` (§78.2).
    pub const ALL: [AuthEventType; 11] = [
        Self::SignupStarted,
        Self::EmailChallengeSent,
        Self::EmailVerified,
        Self::AccountActivated,
        Self::LoginSuccess,
        Self::LoginFailure,
        Self::PasswordResetRequested,
        Self::PasswordResetCompleted,
        Self::EmailChangeRequested,
        Self::EmailChangeCompleted,
        Self::LoginCodeSent,
    ];

    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::SignupStarted => "SIGNUP_STARTED",
            Self::EmailChallengeSent => "EMAIL_CHALLENGE_SENT",
            Self::EmailVerified => "EMAIL_VERIFIED",
            Self::AccountActivated => "ACCOUNT_ACTIVATED",
            Self::LoginSuccess => "LOGIN_SUCCESS",
            Self::LoginFailure => "LOGIN_FAILURE",
            Self::PasswordResetRequested => "PASSWORD_RESET_REQUESTED",
            Self::PasswordResetCompleted => "PASSWORD_RESET_COMPLETED",
            Self::EmailChangeRequested => "EMAIL_CHANGE_REQUESTED",
            Self::EmailChangeCompleted => "EMAIL_CHANGE_COMPLETED",
            Self::LoginCodeSent => "LOGIN_CODE_SENT",
        }
    }
}

/// Accept only allowlisted metadata to keep credentials out of authentication audit events (§77).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEventRecord {
    pub event_type: AuthEventType,
    pub metadata: AuditMetadataView,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn cfg() -> AuthConfig {
        AuthConfig::default()
    }

    const TEST_PEPPER: &[u8] = b"test-only-pepper-not-a-secret";

    #[test]
    fn password_hash_pins_the_owasp_argon2id_baseline_in_its_phc_prefix() {
        let hash = hash_password(cfg(), "correct horse battery staple")
            .expect("hashing a well-formed password never fails");
        let phc = hash.as_str();

        assert!(
            phc.starts_with("$argon2id$"),
            "口令哈希算法必须是 Argon2id（OWASP §74.3）——Argon2i 抗 GPU 弱、Argon2d 有\
             侧信道风险，两者都能通过除本条之外的每一个测试。实得: {}",
            &phc[..phc.len().min(40)]
        );
        assert!(
            phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "OWASP 基线（v=19 / 19 MiB / 2 iterations / 1 lane）被改动。参数调整是合法的\
             运维决定，但必须是**显式**的：连同本断言一起改，而不是悄悄改掉 Default。\
             实得: {}",
            &phc[..phc.len().min(40)]
        );
    }

    #[test]
    fn a_non_baseline_config_produces_a_different_phc_prefix() {
        let tuned = AuthConfig {
            argon2: Argon2Config {
                m_cost: 32 * 1024,
                t_cost: 3,
                p_cost: 2,
            },
            ..cfg()
        };
        let phc = hash_password(tuned, "correct horse battery staple")
            .expect("hashing a well-formed password never fails");
        let phc = phc.as_str();
        assert!(phc.starts_with("$argon2id$"), "算法不该随参数变: {phc}");
        assert!(
            !phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "非基线参数产出了基线前缀——说明上面那条断言其实没在看参数: {phc}"
        );
    }

    #[test]
    fn unverified_account_is_not_entitled() {
        let state = signup_state(true, UserLifecycleState::PendingVerification, true, false);
        assert_eq!(state, Some(SignupState::EmailChallengeSent));
        assert!(!is_entitled_to_saas(state));
    }

    #[test]
    fn email_verified_but_not_yet_activated_is_still_not_entitled() {
        let state = signup_state(true, UserLifecycleState::PendingVerification, true, true);
        assert_eq!(state, Some(SignupState::EmailVerified));
        assert!(!is_entitled_to_saas(state));
    }

    #[test]
    fn account_active_is_entitled() {
        let state = signup_state(true, UserLifecycleState::Active, true, true);
        assert_eq!(state, Some(SignupState::AccountActive));
        assert!(is_entitled_to_saas(state));
    }

    #[test]
    fn account_active_lifecycle_without_email_verified_is_not_entitled() {
        let state = signup_state(true, UserLifecycleState::Active, true, false);
        assert_ne!(state, Some(SignupState::AccountActive));
        assert!(!is_entitled_to_saas(state));
    }

    #[test]
    fn nonexistent_user_has_no_state_and_no_entitlement() {
        let state = signup_state(false, UserLifecycleState::Other, false, false);
        assert_eq!(state, None);
        assert!(!is_entitled_to_saas(state));
    }

    #[test]
    fn signup_state_progression_is_server_derived_not_client_settable() {
        assert_eq!(
            signup_state(true, UserLifecycleState::PendingVerification, false, false),
            Some(SignupState::SignupPending)
        );
        assert_eq!(
            signup_state(true, UserLifecycleState::PendingVerification, true, false),
            Some(SignupState::EmailChallengeSent)
        );
        assert_eq!(
            signup_state(true, UserLifecycleState::PendingVerification, true, true),
            Some(SignupState::EmailVerified)
        );
        assert_eq!(
            signup_state(true, UserLifecycleState::Active, true, true),
            Some(SignupState::AccountActive)
        );
    }

    #[test]
    fn user_lifecycle_state_covers_every_migration_check_value() {
        let sql = include_str!("../../../migrations/0003_control_core.sql");
        let ddl = extract_table_ddl(sql, "control.users");
        let db_values = extract_check_in_values(ddl, "state");
        assert_eq!(
            db_values,
            vec![
                "PENDING_VERIFICATION",
                "ACTIVE",
                "SUSPENDED",
                "DEACTIVATED",
                "PENDING_DELETE",
                "DELETED",
            ],
            "control.users.state CHECK drifted from the set UserLifecycleState::from_db_str \
             is written against"
        );
        for v in &db_values {
            let _ = UserLifecycleState::from_db_str(v);
        }
    }

    #[test]
    fn challenge_becomes_unusable_after_max_attempts() {
        let now = SystemTime::now();
        let policy = ChallengePolicy::default();
        let mut snapshot = ChallengeSnapshot {
            attempts: 0,
            max_attempts: policy.max_attempts,
            expires_at: now + policy.ttl,
            consumed_at: None,
        };
        assert!(challenge_is_usable(snapshot, now));

        for _ in 0..policy.max_attempts {
            let outcome = record_challenge_attempt(snapshot, now, false);
            assert!(!outcome.accepted);
            snapshot.attempts = outcome.next_attempts;
        }
        assert_eq!(snapshot.attempts, policy.max_attempts);
        assert!(!challenge_is_usable(snapshot, now));

        let final_try = record_challenge_attempt(snapshot, now, true);
        assert!(!final_try.accepted);
        assert!(!final_try.should_consume);
        assert_eq!(final_try.next_attempts, snapshot.attempts); // not incremented past the cap
    }

    #[test]
    fn correct_code_consumes_challenge_single_use() {
        let now = SystemTime::now();
        let snapshot = ChallengeSnapshot {
            attempts: 0,
            max_attempts: 5,
            expires_at: now + Duration::from_secs(600),
            consumed_at: None,
        };
        let outcome = record_challenge_attempt(snapshot, now, true);
        assert!(outcome.accepted);
        assert!(outcome.should_consume);

        let consumed = ChallengeSnapshot {
            consumed_at: Some(now),
            ..snapshot
        };
        assert!(!challenge_is_usable(consumed, now));
        let replay = record_challenge_attempt(consumed, now, true);
        assert!(!replay.accepted);
    }

    #[test]
    fn expired_challenge_is_unusable_even_with_zero_attempts() {
        let now = SystemTime::now();
        let expired = ChallengeSnapshot {
            attempts: 0,
            max_attempts: 5,
            expires_at: now - Duration::from_secs(1),
            consumed_at: None,
        };
        assert!(!challenge_is_usable(expired, now));
    }

    #[test]
    fn send_cooldown_blocks_before_window_elapses_and_allows_after() {
        let policy = ChallengePolicy::default();
        let now = SystemTime::now();
        assert!(send_allowed(None, now, policy), "no prior send -> allowed");
        assert!(
            !send_allowed(Some(now), now, policy),
            "zero elapsed < cooldown -> blocked"
        );
        assert!(
            !send_allowed(
                Some(now),
                now + policy.send_cooldown - Duration::from_secs(1),
                policy
            ),
            "one second short of the cooldown -> still blocked"
        );
        assert!(
            send_allowed(Some(now), now + policy.send_cooldown, policy),
            "exactly the cooldown elapsed -> allowed"
        );
    }

    #[test]
    fn send_cooldown_fails_closed_on_clock_skew() {
        let policy = ChallengePolicy::default();
        let now = SystemTime::now();
        let last_sent_in_the_future = now + Duration::from_secs(3600);
        assert!(!send_allowed(Some(last_sent_in_the_future), now, policy));
    }

    #[test]
    fn login_missing_and_wrong_password_run_equal_kdf_operations() {
        let config = cfg();
        let real_hash = hash_password(config, "correct horse battery staple").unwrap();

        // Exclude one-time cache setup from the steady-state KDF comparison (§74.3).
        let _ = login(config, None, "warmup");

        let before_wrong = argon2_invocation_counter::get();
        let lookup = LoginLookup {
            user_id: UserId::new(),
            password_hash: real_hash,
        };
        let wrong_password_outcome = login(config, Some(lookup), "not the password");
        let wrong_password_kdf_ops = argon2_invocation_counter::get() - before_wrong;

        let before_missing = argon2_invocation_counter::get();
        let no_such_account_outcome = login(config, None, "not the password");
        let missing_account_kdf_ops = argon2_invocation_counter::get() - before_missing;

        assert_eq!(wrong_password_outcome, LoginOutcome::InvalidCredentials);
        assert_eq!(no_such_account_outcome, LoginOutcome::InvalidCredentials);
        assert_eq!(
            wrong_password_kdf_ops, 1,
            "found-but-wrong-password must run exactly one Argon2id verify"
        );
        assert_eq!(
            missing_account_kdf_ops, 1,
            "no-such-account must run exactly one Argon2id verify once dummy_hash is warm \
             (a regression back to calling hash_password per-call would make this 2)"
        );
    }

    #[test]
    fn login_missing_and_wrong_password_have_comparable_wall_clock_cost() {
        let config = AuthConfig {
            argon2: Argon2Config {
                m_cost: 8 * 1024,
                t_cost: 2,
                p_cost: 1,
            },
            ..AuthConfig::default()
        };
        let real_hash = hash_password(config, "correct horse battery staple").unwrap();

        // Exclude one-time cache setup from the steady-state timing comparison (§74.3).
        let _ = login(config, None, "warmup");

        const ITERS: u32 = 15;
        let t_wrong = {
            let start = Instant::now();
            for _ in 0..ITERS {
                let lookup = LoginLookup {
                    user_id: UserId::new(),
                    password_hash: real_hash.clone(),
                };
                std::hint::black_box(login(config, Some(lookup), "not the password"));
            }
            start.elapsed()
        };
        let t_missing = {
            let start = Instant::now();
            for _ in 0..ITERS {
                std::hint::black_box(login(config, None, "not the password"));
            }
            start.elapsed()
        };

        let ratio = t_missing.as_secs_f64() / t_wrong.as_secs_f64();
        assert!(
            (0.5..=1.8).contains(&ratio),
            "enumeration-resistance timing ratio out of band: missing/wrong = {ratio:.3} \
             (t_wrong={t_wrong:?}, t_missing={t_missing:?}, n={ITERS}); the bug this test \
             replaces measured 2.01x"
        );
    }

    #[test]
    fn login_succeeds_with_correct_password() {
        let config = cfg();
        let hash = hash_password(config, "correct horse battery staple").unwrap();
        let user_id = UserId::new();
        let lookup = LoginLookup {
            user_id,
            password_hash: hash,
        };
        let outcome = login(config, Some(lookup), "correct horse battery staple");
        assert_eq!(
            outcome,
            LoginOutcome::Success {
                user_id,
                needs_rehash: false
            }
        );
    }

    #[test]
    fn rehash_on_login_flags_stale_params() {
        let old_config = AuthConfig {
            argon2: Argon2Config {
                m_cost: 8 * 1024,
                t_cost: 1,
                p_cost: 1,
            },
            ..AuthConfig::default()
        };
        let new_config = AuthConfig::default(); // stronger params than old_config
        let hash = hash_password(old_config, "hunter2").unwrap();

        let outcome = verify_password(new_config, "hunter2", &hash);
        assert_eq!(outcome, PasswordVerifyOutcome::Valid { needs_rehash: true });

        let outcome_same = verify_password(old_config, "hunter2", &hash);
        assert_eq!(
            outcome_same,
            PasswordVerifyOutcome::Valid {
                needs_rehash: false
            }
        );
    }

    #[test]
    fn auth_config_default_session_ttl_is_not_zero() {
        assert!(AuthConfig::default().session_ttl > Duration::ZERO);
    }

    #[test]
    fn session_rejected_after_password_reset_bumps_epoch() {
        let epoch_before_reset = 3i64;
        let now = SystemTime::now();
        let session = SessionSnapshot {
            session_epoch: epoch_before_reset, // issued while epoch was 3
            expires_at: now + Duration::from_secs(3600),
            revoked_at: None,
        };
        assert!(session_still_valid(session, epoch_before_reset, now));

        let epoch_after_reset = bump_security_epoch(epoch_before_reset);
        assert_eq!(epoch_after_reset, 4);
        assert!(!session_still_valid(session, epoch_after_reset, now));

        let new_session = SessionSnapshot {
            session_epoch: epoch_after_reset,
            ..session
        };
        assert!(session_still_valid(new_session, epoch_after_reset, now));
    }

    #[test]
    fn revoked_session_is_rejected_even_with_matching_epoch_and_future_expiry() {
        let now = SystemTime::now();
        let session = SessionSnapshot {
            session_epoch: 1,
            expires_at: now + Duration::from_secs(3600),
            revoked_at: Some(now),
        };
        assert!(!session_still_valid(session, 1, now));
    }

    #[test]
    fn expired_session_is_rejected_even_with_matching_epoch_and_no_revocation() {
        let now = SystemTime::now();
        let session = SessionSnapshot {
            session_epoch: 1,
            expires_at: now - Duration::from_secs(1),
            revoked_at: None,
        };
        assert!(!session_still_valid(session, 1, now));
    }

    #[test]
    fn reset_request_response_has_no_lookup_result_input() {
        assert_eq!(reset_request_response(), PasswordResetRequested);
    }

    #[test]
    fn plaintext_code_is_redacted_in_debug_output() {
        let (plaintext, hash) = generate_verification_code(TEST_PEPPER);
        let debug_repr = format!("{plaintext:?}");
        assert_eq!(debug_repr, "PlaintextCode(REDACTED)");
        assert!(!debug_repr.contains(plaintext.reveal()));
        assert_ne!(hash.as_str(), plaintext.reveal());
        assert_eq!(hash.as_str().len(), 64); // HMAC-SHA256 hex digest length
    }

    #[test]
    fn code_hash_debug_output_is_redacted() {
        let (_plaintext, hash) = generate_verification_code(TEST_PEPPER);
        let debug_repr = format!("{hash:?}");
        assert_eq!(debug_repr, "CodeHash(REDACTED)");
        assert!(!debug_repr.contains(hash.as_str()));
    }

    #[test]
    fn encoded_password_hash_debug_output_is_redacted() {
        let hash = hash_password(cfg(), "hunter2").unwrap();
        let debug_repr = format!("{hash:?}");
        assert_eq!(debug_repr, "EncodedPasswordHash(REDACTED)");
        assert!(!debug_repr.contains(hash.as_str()));
    }

    #[test]
    fn code_hash_verifies_only_the_matching_plaintext_under_the_same_pepper() {
        let (plaintext, hash) = generate_verification_code(TEST_PEPPER);
        assert!(hash.verify(TEST_PEPPER, plaintext.reveal()));
        assert!(!hash.verify(TEST_PEPPER, "000000"));
    }

    #[test]
    fn code_hash_does_not_verify_under_a_different_pepper() {
        let (plaintext, hash) = generate_verification_code(TEST_PEPPER);
        assert!(!hash.verify(b"a-different-pepper", plaintext.reveal()));
    }

    #[test]
    fn canonicalize_lowercases_domain_only() {
        let (original, canonical) = canonicalize_email("First.Last+tag@EXAMPLE.COM").unwrap();
        assert_eq!(original, "First.Last+tag@EXAMPLE.COM");
        assert_eq!(canonical, "First.Last+tag@example.com");
    }

    #[test]
    fn canonicalize_rejects_missing_at() {
        assert_eq!(
            canonicalize_email("not-an-email").unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn canonicalize_rejects_multiple_at() {
        assert_eq!(
            canonicalize_email("a@b@c").unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn email_change_rejected_without_reauth() {
        let err = begin_email_change(false, "new@example.com", "old@example.com").unwrap_err();
        assert_eq!(err, ErrorCode::Forbidden);
    }

    #[test]
    fn email_change_rejects_no_op() {
        let err = begin_email_change(true, "same@example.com", "same@example.com").unwrap_err();
        assert_eq!(err, ErrorCode::InvalidInput);
    }

    #[test]
    fn email_change_accepted_with_reauth_and_new_address() {
        assert!(begin_email_change(true, "new@example.com", "old@example.com").is_ok());
    }

    struct RecordingNotifier {
        change_calls: std::cell::RefCell<Vec<(String, String)>>,
        reset_calls: std::cell::RefCell<Vec<String>>,
    }

    impl EmailNotifier for RecordingNotifier {
        fn notify_email_change(&self, old_email: &str, new_email: &str) -> Result<(), ErrorCode> {
            self.change_calls
                .borrow_mut()
                .push((old_email.to_string(), new_email.to_string()));
            Ok(())
        }
        fn send_verification_code(
            &self,
            _email: &str,
            _code: &PlaintextCode,
        ) -> Result<(), ErrorCode> {
            Ok(())
        }
        fn notify_password_reset_completed(&self, email: &str) -> Result<(), ErrorCode> {
            self.reset_calls.borrow_mut().push(email.to_string());
            Ok(())
        }
    }

    #[test]
    fn old_email_is_notified_through_injected_port() {
        let notifier = RecordingNotifier {
            change_calls: std::cell::RefCell::new(Vec::new()),
            reset_calls: std::cell::RefCell::new(Vec::new()),
        };
        notify_old_email(&notifier, "old@example.com", "new@example.com").unwrap();
        assert_eq!(
            notifier.change_calls.borrow().as_slice(),
            &[("old@example.com".to_string(), "new@example.com".to_string())]
        );
    }

    #[test]
    fn password_reset_completion_is_notified_through_injected_port() {
        let notifier = RecordingNotifier {
            change_calls: std::cell::RefCell::new(Vec::new()),
            reset_calls: std::cell::RefCell::new(Vec::new()),
        };
        notify_password_reset(&notifier, "user@example.com").unwrap();
        assert_eq!(
            notifier.reset_calls.borrow().as_slice(),
            &["user@example.com".to_string()]
        );
    }

    #[test]
    fn auth_event_record_metadata_is_typed_through_the_allowlist() {
        let metadata = AuditMetadataView::try_from_entries([("role", "member")]).unwrap();
        let record = AuthEventRecord {
            event_type: AuthEventType::LoginSuccess,
            metadata,
        };
        assert_eq!(record.metadata.iter().len(), 1);
        assert!(AuditMetadataView::try_from_entries([("password", "x")]).is_err());
    }

    fn extract_check_in_values(sql: &str, column: &str) -> Vec<String> {
        let marker = format!("CHECK ({column} IN (");
        let start = sql
            .find(&marker)
            .unwrap_or_else(|| panic!("`{marker}` not found in migration text"));
        let after_marker = &sql[start + marker.len()..];
        let end = after_marker
            .find("))")
            .expect("closing `))` of the CHECK (...) clause not found");
        after_marker[..end]
            .split(',')
            .map(|s| s.trim().trim_matches('\'').to_string())
            .collect()
    }

    fn extract_table_ddl<'a>(sql: &'a str, table: &str) -> &'a str {
        let marker = format!("CREATE TABLE {table} (");
        let start = sql
            .find(&marker)
            .unwrap_or_else(|| panic!("`{marker}` not found in migration text"));
        let rest = &sql[start..];
        let end = rest
            .find(");\n")
            .unwrap_or_else(|| panic!("end of `{table}`'s CREATE TABLE block not found"))
            + 2;
        &rest[..end]
    }

    #[test]
    fn auth_event_type_db_strings_match_migration_check_constraint() {
        let migration_sql = include_str!("../../../migrations/0035_email_auth_identity.sql");
        let db_values = extract_check_in_values(migration_sql, "event_type");
        // `LOGIN_CODE_SENT` is added by 0266 and checked against the live schema in `auth_contract.rs` (§78.2).
        let baseline = &AuthEventType::ALL[..AuthEventType::ALL.len() - 1];
        let rust_values: Vec<String> = baseline.iter().map(|v| v.as_db_str().to_string()).collect();
        assert_eq!(
            db_values.len(),
            baseline.len(),
            "count drift between AuthEventType::ALL and the migration's event_type CHECK list"
        );
        assert_eq!(
            db_values, rust_values,
            "AuthEventType variants (declaration order) must match migrations/\
             0035_email_auth_identity.sql's event_type CHECK list verbatim, order included"
        );
    }
}
