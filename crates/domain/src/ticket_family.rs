//! `domain::ticket_family` — the §15.1 stream-ticket family triple, in one place.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [adapters::consolidate_repo, adapters::health, adapters::projection_worker, adapters::provisioning, adapters::rebuild, adapters::retrieval_provisioning, application::health, application::operator_provisioning, application::projection_execution, maintenance::main, projection::stream, retrieval-worker::main, telemetry::health, tests, xtask::e2e_onboard, xtask::e2e_seed]
//! Invariants: []
//! Spec: Baseline §3; §15.1; §16.2
//!
//! A single source for the stream family triple keeps issuers and consumers on the same stream (§15.1, §78.1).
//! Domain keeps ticket identity independent of deployment configuration and I/O (§3, §78.3).

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketFamily {
    PrivateMemory,
}

impl TicketFamily {
    pub const ALL: [TicketFamily; 1] = [Self::PrivateMemory];

    pub fn domain(self) -> &'static str {
        match self {
            Self::PrivateMemory => "private_memory",
        }
    }

    pub fn projection_kind(self) -> &'static str {
        match self {
            Self::PrivateMemory => "PRIVATE_MEMORY",
        }
    }

    /// Tickets carry the build-time version, while blue/green reads follow `projection.stream_checkpoints` (§16.2).
    pub fn projection_version(self) -> &'static str {
        match self {
            Self::PrivateMemory => "v1",
        }
    }

    /// The family must address the same collection as §17's retrieval family (`retrieval_family_matches_ticket_family`).
    pub fn collection_name(self) -> String {
        format!("{}_{}", self.domain(), self.projection_version())
    }

    /// Stream lookup fails closed for unknown triples (§78.2).
    pub fn from_triple(
        domain: &str,
        projection_kind: &str,
        projection_version: &str,
    ) -> Option<Self> {
        Self::ALL.into_iter().find(|f| {
            f.domain() == domain
                && f.projection_kind() == projection_kind
                && f.projection_version() == projection_version
        })
    }
}

#[cfg(test)]
mod tests {
    use super::TicketFamily;

    #[test]
    fn collection_name_is_derived_from_the_ticket_triple() {
        let f = TicketFamily::PrivateMemory;
        assert_eq!(
            f.collection_name(),
            format!("{}_{}", f.domain(), f.projection_version())
        );
        assert_eq!(f.collection_name(), "private_memory_v1");
    }

    #[test]
    fn from_triple_round_trips_and_is_fail_closed() {
        for f in TicketFamily::ALL {
            assert_eq!(
                TicketFamily::from_triple(f.domain(), f.projection_kind(), f.projection_version()),
                Some(f)
            );
        }
        assert_eq!(
            TicketFamily::from_triple("private_memory", "PRIVATE_MEMORY", "v2"),
            None
        );
        assert_eq!(TicketFamily::from_triple("knowledge", "ingest", "v1"), None);
    }

    #[test]
    fn every_family_answers_all_three_columns() {
        assert_eq!(TicketFamily::ALL.len(), 1);
        for f in TicketFamily::ALL {
            assert!(!f.domain().is_empty());
            assert!(!f.projection_kind().is_empty());
            assert!(!f.projection_version().is_empty());
        }
    }
}
