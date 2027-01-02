//! `domain::document` — Closed sets for document receipts, nodes and state.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [tests]
//! Invariants: [values agree with the deployed document CHECK constraints]
//! Spec: Baseline §8.3.1, §78.2; ADR-0079; ADR-0115

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestChannel {
    UploadApi,
    McpText,
    HostHook,
    Migration,
}

impl IngestChannel {
    pub const ALL: [Self; 4] = [
        Self::UploadApi,
        Self::McpText,
        Self::HostHook,
        Self::Migration,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadApi => "UPLOAD_API",
            Self::McpText => "MCP_TEXT",
            Self::HostHook => "HOST_HOOK",
            Self::Migration => "MIGRATION",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivedPayloadKind {
    OriginalBytes,
    FullText,
    Excerpt,
    Summary,
}

impl ReceivedPayloadKind {
    pub const ALL: [Self; 4] = [
        Self::OriginalBytes,
        Self::FullText,
        Self::Excerpt,
        Self::Summary,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginalBytes => "ORIGINAL_BYTES",
            Self::FullText => "FULL_TEXT",
            Self::Excerpt => "EXCERPT",
            Self::Summary => "SUMMARY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Full,
    Partial,
    Unknown,
}

impl Coverage {
    pub const ALL: [Self; 3] = [Self::Full, Self::Partial, Self::Unknown];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Partial => "PARTIAL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionMode {
    Whole,
    Span,
}

impl AttributionMode {
    pub const ALL: [Self; 2] = [Self::Whole, Self::Span];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whole => "WHOLE",
            Self::Span => "SPAN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAnchorKind {
    Pdf,
    Docx,
    Pptx,
    Xlsx,
    Email,
    Archive,
    Audio,
    Image,
    TextPosition,
}

impl DocumentAnchorKind {
    pub const ALL: [Self; 9] = [
        Self::Pdf,
        Self::Docx,
        Self::Pptx,
        Self::Xlsx,
        Self::Email,
        Self::Archive,
        Self::Audio,
        Self::Image,
        Self::TextPosition,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "PDF",
            Self::Docx => "DOCX",
            Self::Pptx => "PPTX",
            Self::Xlsx => "XLSX",
            Self::Email => "EMAIL",
            Self::Archive => "ARCHIVE",
            Self::Audio => "AUDIO",
            Self::Image => "IMAGE",
            Self::TextPosition => "TEXT_POSITION",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Section,
    Heading,
    Paragraph,
    ListItem,
    Table,
    TableCell,
    Figure,
    Caption,
    Footnote,
    CodeBlock,
    BlockQuote,
    Formula,
    UiElement,
    TranscriptSegment,
    AudioMissing,
    UnitGap,
}

impl NodeKind {
    pub const ALL: [Self; 16] = [
        Self::Section,
        Self::Heading,
        Self::Paragraph,
        Self::ListItem,
        Self::Table,
        Self::TableCell,
        Self::Figure,
        Self::Caption,
        Self::Footnote,
        Self::CodeBlock,
        Self::BlockQuote,
        Self::Formula,
        Self::UiElement,
        Self::TranscriptSegment,
        Self::AudioMissing,
        Self::UnitGap,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Section => "SECTION",
            Self::Heading => "HEADING",
            Self::Paragraph => "PARAGRAPH",
            Self::ListItem => "LIST_ITEM",
            Self::Table => "TABLE",
            Self::TableCell => "TABLE_CELL",
            Self::Figure => "FIGURE",
            Self::Caption => "CAPTION",
            Self::Footnote => "FOOTNOTE",
            Self::CodeBlock => "CODE_BLOCK",
            Self::BlockQuote => "BLOCK_QUOTE",
            Self::Formula => "FORMULA",
            Self::UiElement => "UI_ELEMENT",
            Self::TranscriptSegment => "TRANSCRIPT_SEGMENT",
            Self::AudioMissing => "AUDIO_MISSING",
            Self::UnitGap => "UNIT_GAP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    LocalText,
    ModelVisibleText,
    ModelDescription,
    ModelInference,
    LegacyUnverified,
}

impl Derivation {
    pub const ALL: [Self; 5] = [
        Self::LocalText,
        Self::ModelVisibleText,
        Self::ModelDescription,
        Self::ModelInference,
        Self::LegacyUnverified,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalText => "LOCAL_TEXT",
            Self::ModelVisibleText => "MODEL_VISIBLE_TEXT",
            Self::ModelDescription => "MODEL_DESCRIPTION",
            Self::ModelInference => "MODEL_INFERENCE",
            Self::LegacyUnverified => "LEGACY_UNVERIFIED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Global,
    Project,
}

impl ScopeKind {
    pub const ALL: [Self; 2] = [Self::Global, Self::Project];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "GLOBAL",
            Self::Project => "PROJECT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityState {
    Unknown,
    Resolved,
    Conflict,
}

impl AuthorityState {
    pub const ALL: [Self; 3] = [Self::Unknown, Self::Resolved, Self::Conflict];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Resolved => "RESOLVED",
            Self::Conflict => "CONFLICT",
        }
    }
}
