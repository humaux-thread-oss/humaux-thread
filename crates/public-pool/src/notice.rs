//! `public-pool::notice` — the contribution notice's choice events and the one authorization predicate, as thin wrappers over
//!   the migration 0274 doors (ADR-0088 D-A..D-C).
//! Depends-on: crates=[humaux-domain, sqlx, uuid]; services=[PostgreSQL(any) r=[]
//!   x=[control.ack_notice, control.contribution_authorized, control.current_contribution_notice,
//!   control.record_notice_shown]]; env=[]; modules=[domain::error, domain::ids]
//! Called-by: [public-pool::policy, tests]
//! Invariants: [the Rust side never recomputes "current notice" or the predicate: both are the SQL functions
//!   `control.current_contribution_notice` and `control.contribution_authorized`; tenant and user come from the caller's
//!   session context (`humaux.tenant_id` / `humaux.user_id`), never from a parameter; a refusal is an `ErrorCode` plus an
//!   existing `ConflictReason`, no new error enum; the kind, channel and scope sets equal the 0274 CHECK literals exactly (§78.2)]
//! Spec: Baseline §12.1.1; §78.2; ADR-0088 D-A; D-B

use humaux_domain::{
    error::{ConflictReason, ErrorCode},
    ids::{TenantId, UserId},
};
use sqlx::PgConnection;
use uuid::Uuid;

macro_rules! closed_set {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $wire:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            pub const ALL: &[$name] = &[$($name::$variant,)+];

            /// The migration 0274 CHECK literal.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $wire,)+
                }
            }
        }
    };
}

closed_set! {
    /// `kind` of `control.contribution_notice_events` (ADR-0088 D-B).
    NoticeEventKind {
        Shown => "SHOWN",
        Acked => "ACKED",
        ToggledOn => "TOGGLED_ON",
        ToggledOff => "TOGGLED_OFF",
        WithdrawAll => "WITHDRAW_ALL",
    }
}

closed_set! {
    /// Scope of `control.contribution_notice_events` (migration 0274).
    NoticeEventScope {
        /// `SHOWN`, `ACKED` and the owner toggle use tenant scope (ADR-0088 D-B/D-C).
        Tenant => "TENANT",
        /// Member toggles leave the tenant policy head untouched (ADR-0088 D-C).
        Member => "MEMBER",
    }
}

closed_set! {
    /// Channel of `control.contribution_notice_events` (migration 0274).
    NoticeChannel {
        Popup => "POPUP",
        Console => "CONSOLE",
        Mcp => "MCP",
    }
}

// 门户拒绝用 struct 携带 terminal `ErrorCode` 与 CONFLICT 子原因（ADR-0020）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    // 终止码沿用全局闭集，避免另开门户专用错误枚举（§52）
    pub code: ErrorCode,
    /// The `CONFLICT` sub-reason; `None` for every other code.
    pub reason: Option<ConflictReason>,
}

// Migration 0274 distinguishes version and SHOWN refusals by message within SQLSTATE 55000.
const NOTICE_NOT_CURRENT: &str = "notice_version_not_current";
const NOTICE_NOT_SHOWN: &str = "notice_not_shown";
/// SQLSTATE `object_not_in_prerequisite_state`, the 0186 refusal convention the 0274 doors follow.
const PREREQUISITE_STATE: &str = "55000";

fn conflict(reason: Option<ConflictReason>) -> Refusal {
    Refusal {
        code: ErrorCode::Conflict,
        reason,
    }
}

pub(crate) fn refusal_of(error: &sqlx::Error) -> Refusal {
    let Some(db) = error.as_database_error() else {
        return Refusal {
            code: ErrorCode::DependencyUnavailable,
            reason: None,
        };
    };
    match db.code().as_deref() {
        Some(PREREQUISITE_STATE) if db.message() == NOTICE_NOT_CURRENT => {
            conflict(Some(ConflictReason::TARGET_NOT_CURRENT))
        }
        Some(PREREQUISITE_STATE) if db.message() == NOTICE_NOT_SHOWN => {
            conflict(Some(ConflictReason::TRANSITION_NOT_ALLOWED))
        }
        Some(PREREQUISITE_STATE) => conflict(None),
        Some("42501") => Refusal {
            code: ErrorCode::Forbidden,
            reason: None,
        },
        Some(code) if code.starts_with("22") || code == "23514" || code == "23503" => Refusal {
            code: ErrorCode::InvalidInput,
            reason: None,
        },
        _ => Refusal {
            code: ErrorCode::DependencyUnavailable,
            reason: None,
        },
    }
}

/// Install tenant and user context inside the transaction that will call the migration 0274 doors.
pub async fn install_session(
    conn: &mut PgConnection,
    tenant: TenantId,
    user: UserId,
) -> Result<(), Refusal> {
    sqlx::query(
        "SELECT set_config('humaux.tenant_id', $1, true), set_config('humaux.user_id', $2, true)",
    )
    .bind(tenant.0.to_string())
    .bind(user.0.to_string())
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(|e| refusal_of(&e))
}

/// An unpublished notice has no current version (ADR-0088 D-B).
pub async fn current_notice(conn: &mut PgConnection) -> Result<Option<i32>, Refusal> {
    sqlx::query_scalar::<_, Option<i32>>("SELECT control.current_contribution_notice()")
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}

/// Migration 0274 requires the current notice version and the caller's tenant/user session.
pub async fn record_shown(
    conn: &mut PgConnection,
    notice_version: i32,
    channel: NoticeChannel,
) -> Result<Uuid, Refusal> {
    sqlx::query_scalar::<_, Uuid>("SELECT control.record_notice_shown($1, $2)")
        .bind(notice_version)
        .bind(channel.as_str())
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}

/// The current-version and session rules of [`record_shown`] apply (migration 0274).
pub async fn acknowledge(
    conn: &mut PgConnection,
    notice_version: i32,
    channel: NoticeChannel,
) -> Result<Uuid, Refusal> {
    sqlx::query_scalar::<_, Uuid>("SELECT control.ack_notice($1, $2)")
        .bind(notice_version)
        .bind(channel.as_str())
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}

/// ADR-0088 D-A requires a matching session tenant, tenant AUTO, a current SHOWN for the author, and no later member opt-out.
pub async fn contribution_authorized(
    conn: &mut PgConnection,
    tenant: TenantId,
    user: UserId,
) -> Result<bool, Refusal> {
    sqlx::query_scalar::<_, bool>("SELECT control.contribution_authorized($1, $2)")
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(conn)
        .await
        .map_err(|e| refusal_of(&e))
}
