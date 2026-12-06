//! `domain::memory_vocab` — shared memory, authority, and note classifications and note byte limits.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: []
//! Invariants: [§78.2 closed sets preserve their database and wire labels]
//! Spec: Baseline §8.5; §10; §59; §78.2; ADR-0067; ADR-0124; ADR-0130

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    Fact,
    Preference,
    Decision,
    Rejection,
    State,
    Issue,
    Lesson,
    Constraint,
    /// §8.5 describes a retrievable process and grants no authority to execute it.
    Procedure,
    /// §8.5 records Action → Result → Validation.
    Outcome,
    Reference,
    Note,
}

impl MemoryType {
    pub const ALL: [Self; 12] = [
        Self::Fact,
        Self::Preference,
        Self::Decision,
        Self::Rejection,
        Self::State,
        Self::Issue,
        Self::Lesson,
        Self::Constraint,
        Self::Procedure,
        Self::Outcome,
        Self::Reference,
        Self::Note,
    ];

    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Fact => "FACT",
            Self::Preference => "PREFERENCE",
            Self::Decision => "DECISION",
            Self::Rejection => "REJECTION",
            Self::State => "STATE",
            Self::Issue => "ISSUE",
            Self::Lesson => "LESSON",
            Self::Constraint => "CONSTRAINT",
            Self::Procedure => "PROCEDURE",
            Self::Outcome => "OUTCOME",
            Self::Reference => "REFERENCE",
            Self::Note => "NOTE",
        }
    }

    #[must_use]
    pub fn parse_wire(wire: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.wire() == wire)
    }
}

/// §59.1 I1 uses the §10 priority discriminants as the first tier of authority adjudication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorityClass {
    PublicKnowledge = 0,
    PrivateKnowledge = 1,
    UserPreference = 2,
    ProjectDecision = 3,
    UserCorrection = 4,
    ProjectConstraint = 5,
    ExplicitTaskContext = 6,
}

/// §59.1 I3 excludes inactive rows from adjudication; §23 still uses them for completeness counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityStatus {
    Active,
    Superseded,
    Revoked,
    Expired,
}

/// ADR-0067 D-E enforces decoded UTF-8 byte length even though the wire schema counts code points.
pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_TITLE_BYTES: usize = 1024;

/// ADR-0067 D-D and ADR-0124 treat note kind as author classification independent of truth and authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    Rejected,
    Decision,
    Fix,
    Problem,
    Lesson,
    Research,
    Preference,
    State,
    Note,
    Event,
    Plan,
    Episode,
}

impl NoteKind {
    pub const ALL: [Self; 12] = [
        Self::Rejected,
        Self::Decision,
        Self::Fix,
        Self::Problem,
        Self::Lesson,
        Self::Research,
        Self::Preference,
        Self::State,
        Self::Note,
        Self::Event,
        Self::Plan,
        Self::Episode,
    ];

    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Decision => "decision",
            Self::Fix => "fix",
            Self::Problem => "problem",
            Self::Lesson => "lesson",
            Self::Research => "research",
            Self::Preference => "preference",
            Self::State => "state",
            Self::Note => "note",
            Self::Event => "event",
            Self::Plan => "plan",
            Self::Episode => "episode",
        }
    }

    #[must_use]
    pub fn parse_wire(wire: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.wire() == wire)
    }

    /// The DB CHECK enforces the same kind/type pairs (ADR-0067 D-D, ADR-0124 D-A).
    #[must_use]
    pub const fn memory_type(self) -> MemoryType {
        match self {
            Self::Rejected => MemoryType::Rejection,
            Self::Decision => MemoryType::Decision,
            Self::Fix => MemoryType::Outcome,
            Self::Problem => MemoryType::Issue,
            Self::Lesson => MemoryType::Lesson,
            Self::Research | Self::Note | Self::Event | Self::Plan | Self::Episode => {
                MemoryType::Note
            }
            Self::Preference => MemoryType::Preference,
            Self::State => MemoryType::State,
        }
    }
}
