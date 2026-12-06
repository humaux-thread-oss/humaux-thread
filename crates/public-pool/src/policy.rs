//! `public-pool::policy` — the cloud edition's contribution policy writes: the onboarding default and the user toggle
//!   (ADR-0088 D-A, D-C).
//! Depends-on: crates=[sqlx, uuid]; services=[PostgreSQL(any) r=[]
//!   x=[control.apply_cloud_contribution_default, control.toggle_contribution, control.toggle_member_contribution]]; env=[]; modules=[public-pool::notice]
//! Called-by: [tests]
//! Invariants: [this module is the only caller of `control.apply_cloud_contribution_default`, so the AUTO onboarding default
//!   exists only in the cloud edition (G-M20-1); the default writes version 1 only for a tenant with no policy row and the
//!   sweep still selects nothing until a SHOWN exists on the current notice (`notice::contribution_authorized`); a toggle ON
//!   without a SHOWN on the current version writes nothing and is refused as CONFLICT / TRANSITION_NOT_ALLOWED]
//! Spec: Baseline §12.1.1; ADR-0088 D-A; D-C

use sqlx::PgConnection;
use uuid::Uuid;

use crate::notice::{NoticeChannel, Refusal, refusal_of};

/// Call inside the onboarding transaction as `role_maintenance` with the tenant context set (ADR-0088 D-A).
pub async fn apply_cloud_default(conn: &mut PgConnection) -> Result<bool, Refusal> {
    sqlx::query_scalar::<_, bool>("SELECT control.apply_cloud_contribution_default()")
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}

/// ADR-0088 D-C requires an ACTIVE OWNER for either toggle and a current SHOWN for ON. The event and policy successor commit together.
pub async fn toggle(
    conn: &mut PgConnection,
    on: bool,
    channel: NoticeChannel,
) -> Result<i64, Refusal> {
    sqlx::query_scalar::<_, i64>("SELECT control.toggle_contribution($1, $2)")
        .bind(on)
        .bind(channel.as_str())
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}

/// ADR-0088 D-C limits ACTIVE members to their own toggle and requires a published notice and tenant AUTO for ON.
pub async fn toggle_member(
    conn: &mut PgConnection,
    on: bool,
    channel: NoticeChannel,
) -> Result<Uuid, Refusal> {
    sqlx::query_scalar::<_, Uuid>("SELECT control.toggle_member_contribution($1, $2)")
        .bind(on)
        .bind(channel.as_str())
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}
