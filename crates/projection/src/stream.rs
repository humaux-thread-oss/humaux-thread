//! `projection::stream` — §15 stream identity + the pure (no-IO) half of T3.3's `advance_prefix` three-way ledger
//!   consistency check.
//! Depends-on: crates=[humaux-domain, uuid]; services=[]; env=[]; modules=[domain::ids, domain::ledger, domain::ticket_family]
//! Called-by: [application::brief, adapters::affect_repo, adapters::consolidate_repo, adapters::context_repo, adapters::distill_repo, adapters::exact_census, adapters::forget_repo, adapters::memory_governance_repo, adapters::processing_status, adapters::projection_worker, adapters::read_materialize, adapters::rebuild, adapters::remember, adapters::retrieve, adapters::serving_repo, adapters::stream_repo, application::projection_maintenance, application::recall_read, gateway::context, gateway::memory, gateway::recall, gateway::remember, maintenance::bootstrap, maintenance::switch_visible, projection::serving, tests]
//! Invariants: []
//! Spec: Baseline §15.4; §6.2.3; §15

use std::time::Duration;

use humaux_domain::ids::TenantId;
use humaux_domain::ticket_family::TicketFamily;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetrievalFamily {
    PrivateMemoryV1,
    PublicKnowledgeV1,
    CodeV1,
}

impl RetrievalFamily {
    /// §17 centralizes collection names so placement callers use the same vocabulary.
    pub fn collection_name(self) -> &'static str {
        match self {
            Self::PrivateMemoryV1 => "private_memory_v1",
            Self::PublicKnowledgeV1 => "public_knowledge_v1",
            Self::CodeV1 => "code_v1",
        }
    }

    pub const ALL: [RetrievalFamily; 3] =
        [Self::PrivateMemoryV1, Self::PublicKnowledgeV1, Self::CodeV1];

    /// The DB family value survives dedicated collection promotion (§17.3, migration 0068).
    pub fn as_db_str(self) -> &'static str {
        self.collection_name()
    }

    /// Shares the §15.1 ticket identity across placement callers to prevent hardcoded mappings (§17, §78.1).
    pub fn ticket_family(self) -> Option<TicketFamily> {
        match self {
            Self::PrivateMemoryV1 => Some(TicketFamily::PrivateMemory),
            Self::PublicKnowledgeV1 | Self::CodeV1 => None,
        }
    }
}

/// ADR-0052 D-E backoff: the n-th transient failure waits `min(base * 2^(n-1), max)` seconds.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub base_secs: f64,
    pub max_secs: f64,
}

pub trait TicketPlacement {
    fn ticket_family(&self) -> Option<TicketFamily>;
}

impl TicketPlacement for RetrievalFamily {
    fn ticket_family(&self) -> Option<TicketFamily> {
        RetrievalFamily::ticket_family(*self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFamily<P> {
    pub domain: String,
    pub projection_kind: String,
    pub projection_version: String,
    pub placement: P,
}

impl<P: TicketPlacement> ClaimFamily<P> {
    pub fn of(placement: P) -> Option<Self> {
        let ticket = placement.ticket_family()?;
        Some(Self {
            domain: ticket.domain().to_owned(),
            projection_kind: ticket.projection_kind().to_owned(),
            projection_version: ticket.projection_version().to_owned(),
            placement,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSlaConfig {
    /// The §15.2 orphan cutoff lives in config so patrol SQL uses the configured value (§78.1).
    pub stream_sla: Duration,
}

impl Default for StreamSlaConfig {
    fn default() -> Self {
        // §15.2 allows a 20× margin over the measured 40-second distillation latency.
        Self {
            stream_sla: Duration::from_secs(15 * 60),
        }
    }
}

/// The §15.1 `stream_log` key identifies the sequence ledger shared by all tickets in a stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamKey {
    pub tenant_id: TenantId,
    pub scope_kind: String,
    pub scope_id: Uuid,
    pub domain: String,
    pub projection_kind: String,
    pub projection_version: String,
}

impl StreamKey {
    pub fn new(
        tenant_id: TenantId,
        scope_kind: impl Into<String>,
        scope_id: Uuid,
        domain: impl Into<String>,
        projection_kind: impl Into<String>,
        projection_version: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id,
            scope_kind: scope_kind.into(),
            scope_id,
            domain: domain.into(),
            projection_kind: projection_kind.into(),
            projection_version: projection_version.into(),
        }
    }

    /// Job writers and the orphan patrol must agree on `ops.jobs.stream_key` (§15.2, §31).
    pub fn stream_key_text(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            self.tenant_id.0,
            self.scope_kind,
            self.scope_id,
            self.domain,
            self.projection_kind,
            self.projection_version
        )
    }
}

/// §15.4 requires independent reads via the caller's typed DB pool (§6.2.3) so closure can expose drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLedgerSnapshot {
    /// `stream_checkpoints.issued_highwater` (§15.4: `expected = issued_highwater`).
    pub expected: u64,
    /// Counts §15.2 `SETTLED_OK`, including audited retirements from migration 0167.
    pub done: u64,
    /// `count(state IN PENDING)` — `ISSUED | PROCESSING | WAITING_KEY | RETRY_WAIT` (§15.2).
    pub pending: u64,
    /// `count(*)` from the `processing_gaps` view (`FAILED | LOST`, §15.1 comment).
    pub open_gaps: u64,
    /// `MAX(stream_seq)` read directly off `stream_log`, independent of `expected` above.
    pub max_stream_seq: u64,
    /// Last sequence before the first unsettled ticket, or the maximum if all are settled (§15.4).
    pub contiguous_done_prefix: u64,
}

/// Callers handle failed closure (§15.4, §23.1②) through §53 completeness and the §52 error split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inconsistent;

/// §15.7 forbids advancing the watermark across an unresolved gap.
pub fn advance_prefix(snapshot: StreamLedgerSnapshot) -> Result<u64, Inconsistent> {
    let StreamLedgerSnapshot {
        expected,
        done,
        pending,
        open_gaps,
        max_stream_seq,
        contiguous_done_prefix,
    } = snapshot;

    // §22.5 requires a single A1 implementation to prevent the ledger checks from drifting.
    if !humaux_domain::ledger::a1_holds(expected, done, open_gaps, pending) {
        return Err(Inconsistent);
    }
    if expected != max_stream_seq {
        return Err(Inconsistent);
    }
    if contiguous_done_prefix > expected {
        return Err(Inconsistent);
    }

    Ok(contiguous_done_prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> StreamKey {
        StreamKey::new(
            TenantId::new(),
            "workspace",
            Uuid::now_v7(),
            "code",
            "retrieval_card",
            "v1",
        )
    }

    #[test]
    fn stream_sla_default_is_fifteen_minutes() {
        assert_eq!(
            StreamSlaConfig::default().stream_sla,
            Duration::from_secs(900)
        );
    }

    #[test]
    fn stream_key_text_joins_all_six_components() {
        let k = key();
        let text = k.stream_key_text();
        assert_eq!(
            text.matches(':').count(),
            5,
            "six components joined by five colons"
        );
        assert!(text.starts_with(&k.tenant_id.0.to_string()));
        assert!(text.ends_with("v1"));
    }

    #[test]
    fn stream_key_text_is_stable_for_equal_keys() {
        let k1 = key();
        let k2 = k1.clone();
        assert_eq!(k1.stream_key_text(), k2.stream_key_text());
    }

    #[test]
    fn advance_prefix_ok_when_identity_holds() {
        let snap = StreamLedgerSnapshot {
            expected: 10,
            done: 7,
            pending: 2,
            open_gaps: 1,
            max_stream_seq: 10,
            contiguous_done_prefix: 6,
        };
        assert_eq!(advance_prefix(snap), Ok(6));
    }

    #[test]
    fn advance_prefix_stops_at_the_gap_not_past_it() {
        let snap = StreamLedgerSnapshot {
            expected: 101,
            done: 99, // 99 DONE below the gap + this stream's other SETTLED_OK rows
            pending: 0,
            open_gaps: 2, // seq 100 (FAILED) is a gap; seq 101 (DONE) is not counted as done
            // here because the caller passes the already-computed prefix, not
            // this module recomputing `done` from raw rows.
            max_stream_seq: 101,
            contiguous_done_prefix: 99,
        };
        assert_eq!(advance_prefix(snap), Ok(99));
    }

    #[test]
    fn advance_prefix_inconsistent_when_sum_identity_breaks() {
        let snap = StreamLedgerSnapshot {
            expected: 10,
            done: 7,
            pending: 2,
            open_gaps: 2, // 7+2+2=11 != 10
            max_stream_seq: 10,
            contiguous_done_prefix: 6,
        };
        assert_eq!(advance_prefix(snap), Err(Inconsistent));
    }

    #[test]
    fn advance_prefix_inconsistent_when_expected_disagrees_with_max_seq() {
        let snap = StreamLedgerSnapshot {
            expected: 10,
            done: 8,
            pending: 1,
            open_gaps: 1,
            max_stream_seq: 9, // stream_log only actually goes up to 9
            contiguous_done_prefix: 6,
        };
        assert_eq!(advance_prefix(snap), Err(Inconsistent));
    }

    #[test]
    fn advance_prefix_inconsistent_when_prefix_exceeds_expected() {
        let snap = StreamLedgerSnapshot {
            expected: 5,
            done: 5,
            pending: 0,
            open_gaps: 0,
            max_stream_seq: 5,
            contiguous_done_prefix: 6,
        };
        assert_eq!(advance_prefix(snap), Err(Inconsistent));
    }
}
