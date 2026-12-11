//! `application::membership_admin` — one operator membership request and its audited outcome.
//! Depends-on: crates=[async-trait, humaux-domain, uuid]; services=[]; env=[]; modules=[domain::identity, domain::ids]
//! Called-by: [adapters::membership_repo, application::operator_provisioning, application::reasoning_route_admin, maintenance::bootstrap, maintenance::main,
//!   maintenance::member, tests]
//! Invariants: [membership changes, epoch bumps and audit are delegated as one operation]
//! Spec: §6.3; §77; ADR-0033

use humaux_domain::identity::{MembershipMutation, MembershipRole, MembershipState};
use humaux_domain::ids::{TenantId, UserId};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipRequest {
    /// §74 owns user creation, so an invite requires an existing user.
    Invite(MembershipRole),
    Mutate(MembershipMutation),
}

/// With no caller principal, §77 audit evidence must be explicit and nonempty, without §78.1 defaults (ADR-0033 D-B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminAction<'a> {
    pub actor: &'a str,
    pub reason: &'a str,
    /// Ticket recorded as the audit `request_id` (ADR-0033 D-B).
    pub ticket: &'a str,
    pub trace_id: &'a str,
    /// Opaque step-up evidence for the audit (§73, §77).
    pub step_up_auth_context: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipOutcome {
    pub membership_id: Uuid,
    pub state: MembershipState,
    pub role: MembershipRole,
    /// Present only when the transition bumps the user security epoch (§6.3).
    pub user_security_epoch: Option<i64>,
    /// The §77 audit row appended in the same transaction.
    pub audit_event_id: Uuid,
}

#[async_trait::async_trait(?Send)]
pub trait MembershipAdminPort {
    type Error;

    async fn apply_member(
        &self,
        tenant: TenantId,
        user: UserId,
        request: MembershipRequest,
        admin: AdminAction<'_>,
    ) -> Result<MembershipOutcome, Self::Error>;
}

pub async fn apply<P: MembershipAdminPort>(
    port: &P,
    tenant: TenantId,
    user: UserId,
    request: MembershipRequest,
    admin: AdminAction<'_>,
) -> Result<MembershipOutcome, P::Error> {
    port.apply_member(tenant, user, request, admin).await
}
