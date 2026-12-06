//! `domain::affect_read` — retrieval views of the owner's §8.5.1 affect data.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::affect_repo, adapters::projection_worker, adapters::qdrant, adapters::read_materialize, adapters::retrieve, application::recall_read, domain::affect, projection::dense]
//! Invariants: [AffectReadFilter is issued by the owner; index fields are prefilter inputs only]
//! Spec: Baseline §8.5.1; ADR-0030; ADR-0130; ADR-0131

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectReadFilter(Option<AffectPrefilter>);

impl AffectReadFilter {
    pub(crate) fn new(bounds: Option<AffectPrefilter>) -> Self {
        Self(bounds)
    }

    /// The candidate predicate bounds, or `None` for an unscoped filter.
    pub fn prefilter(&self) -> Option<&AffectPrefilter> {
        self.0.as_ref()
    }
}

/// ADR-0130 / ADR-0131: Only the exact reader can decide whether a prefiltered annotation matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectPrefilter {
    pub kinds: Vec<&'static str>,
    pub labels_any: Vec<&'static str>,
    /// Inclusive raw valence bounds.
    pub valence: Option<(i16, i16)>,
    /// Inclusive raw arousal bounds.
    pub arousal: Option<(i16, i16)>,
    /// Inclusive raw dominance bounds.
    pub dominance: Option<(i16, i16)>,
    /// Inclusive raw intensity bounds, a superset of the effective-intensity test.
    pub intensity: Option<(i16, i16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffectIndexRow(AffectIndexColumns);

impl AffectIndexRow {
    pub(crate) fn new(columns: AffectIndexColumns) -> Self {
        Self(columns)
    }

    pub fn columns(&self) -> &AffectIndexColumns {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffectIndexColumns {
    pub kind: &'static str,
    pub label: Option<&'static str>,
    pub valence: Option<i16>,
    pub arousal: Option<i16>,
    pub dominance: Option<i16>,
    /// Raw intensity before read-time decay.
    pub intensity: i16,
}
