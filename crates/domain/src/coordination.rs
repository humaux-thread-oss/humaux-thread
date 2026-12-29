//! `domain::coordination` — M18 task-run vocabulary: the §30.1 task state closed set and the §30.2 fencing token.
//! Depends-on: crates=[uuid]; services=[]; env=[]; modules=[]
//! Called-by: [application::brief, adapters::coord_repo, adapters::coord_task_repo, adapters::operation_receipt, adapters::remember, application::coordination, application::remember, gateway::coordinate, gateway::mcp_application, gateway::recall, tests]
//! Invariants: [TaskState is the §30.1 seven-value closed set and its DB spelling equals the coord.tasks.state CHECK
//!   (§78.2, adapters/tests/coord_task_run.rs); a FencingToken is only meaningful against the same task's current
//!   coord.tasks.fencing_seq]
//! Spec: Baseline §30; §30.1; §30.2; §78.2
//!
//! §30.2: Compare lease ownership, expiry, and fencing against the database clock in the transaction that reads the task.

use uuid::Uuid;

const COMPLETED: &str = "COMPLETED";
const FAILED: &str = "FAILED";

/// Provenance of a confirmed task customer binding (ADR-0141).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskCustomerBindingMethod {
    OwnerConsole,
}

impl TaskCustomerBindingMethod {
    pub const ALL: [Self; 1] = [Self::OwnerConsole];

    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::OwnerConsole => "OWNER_CONSOLE",
        }
    }
}

/// ADR-0103 D-A: only work items count toward delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskKind {
    Work,
    Group,
    Milestone,
}

impl TaskKind {
    pub const ALL: [Self; 3] = [Self::Work, Self::Group, Self::Milestone];

    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Work => "WORK",
            Self::Group => "GROUP",
            Self::Milestone => "MILESTONE",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_db_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskState {
    Submitted,
    /// Claimed: a live lease exists, no heartbeat yet.
    Claimed,
    /// Working: the lease owner has heartbeated at least once.
    Working,
    Blocked,
    Completed,
    Failed,
    Cancelled,
}

impl TaskState {
    pub const ALL: [Self; 7] = [
        Self::Submitted,
        Self::Claimed,
        Self::Working,
        Self::Blocked,
        Self::Completed,
        Self::Failed,
        Self::Cancelled,
    ];

    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Submitted => "SUBMITTED",
            Self::Claimed => "CLAIMED",
            Self::Working => "WORKING",
            Self::Blocked => "BLOCKED",
            Self::Completed => COMPLETED,
            Self::Failed => FAILED,
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_db_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskRunOutcome {
    Completed,
    Failed,
}

impl TaskRunOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => COMPLETED,
            Self::Failed => FAILED,
        }
    }
}

/// `coord.task_runs.task_run_id`: one lease tenure on a task (§30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskRunId(pub Uuid);

/// §30.2: Each claim advances the task's fencing sequence to reject stale writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FencingToken(pub i64);
