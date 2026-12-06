//! `infra-cell::resource` — ADR-0003 / §83.4 `intra-cell-resource-registry`: the closed set of same-Cell resources a
//!   caller may ever name, and the deploy-supplied table that resolves one to an actual endpoint.
//! Depends-on: crates=[humaux-domain, uuid]; services=[]; env=[]; modules=[domain::boundary, infra-cell::permit]
//! Called-by: [adapters::mechanism_observation, adapters::rebuild, adapters::retrieval_provisioning, adapters::retrieve, admin::cell_resources, gateway::bootstrap, gateway::recall, gateway::rerank_client, gateway::retrieval_embedding_client, gateway::status, infra-cell::permit, infra-cell::transport, public-worker::main, retrieval-worker::main, tests]
//! Invariants: [a caller can name only an IntraCellResource variant (no raw URL escape hatch); the
//!   host/port/CIDR/caller allowlist comes from the registry populated at bootstrap, never a literal here]
//! Spec: Baseline §83.4; §78.1
//!
//! G80-3 enforces the closed resource registry so callers cannot turn a raw URL into a Cell resource.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::permit::{CallerId, CellId};

/// §83.4 registry IDs use SCREAMING_SNAKE verbatim so the registry gate can match them without case conversion.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntraCellResource {
    /// ADR-0003 and §7.0/§7.2 classify the self-hosted Qdrant REST endpoint (§17) as same-Cell infrastructure.
    QDRANT_REST,

    /// ADR-0012 and ADR-0084: retrieval RPC uses peer-credential-authenticated UDS under the same Cell permit.
    RETRIEVAL_EMBEDDING_RPC,

    /// §11.8: consolidation inference uses peer-credential-authenticated UDS under the Cell permit.
    PRIVATE_INFERENCE_RPC,
}

impl IntraCellResource {
    pub const ALL: [IntraCellResource; 3] = [
        Self::QDRANT_REST,
        Self::RETRIEVAL_EMBEDDING_RPC,
        Self::PRIVATE_INFERENCE_RPC,
    ];

    /// ADR-0003: registry membership establishes same-entity classification and exempts these calls from disclosure logging.
    pub fn recipient_class(self) -> humaux_domain::boundary::RecipientClass {
        humaux_domain::boundary::RecipientClass::SameEntityResource
    }

    /// §4.4 requires registry coverage reports to name the resources they cover or miss.
    pub fn name(self) -> &'static str {
        match self {
            Self::QDRANT_REST => "QDRANT_REST",
            Self::RETRIEVAL_EMBEDDING_RPC => "RETRIEVAL_EMBEDDING_RPC",
            Self::PRIVATE_INFERENCE_RPC => "PRIVATE_INFERENCE_RPC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellCidr {
    network: IpAddr,
    prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellCidrParseError(pub String);

impl FromStr for CellCidr {
    type Err = CellCidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_s, len_s) = s
            .split_once('/')
            .ok_or_else(|| CellCidrParseError(s.to_string()))?;
        let network: IpAddr = addr_s
            .parse::<IpAddr>()
            .map_err(|_| CellCidrParseError(s.to_string()))?
            .to_canonical();
        let max_len: u8 = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len: u8 = len_s
            .parse()
            .map_err(|_| CellCidrParseError(s.to_string()))?;
        if prefix_len > max_len {
            return Err(CellCidrParseError(s.to_string()));
        }
        Ok(CellCidr {
            network,
            prefix_len,
        })
    }
}

impl CellCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask_u32(self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask_u128(self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }

    fn is_subset_of(&self, other: &CellCidr) -> bool {
        self.prefix_len >= other.prefix_len && other.contains(self.network)
    }
}

const fn mask_u32(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn mask_u128(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// §83.4 requires non-public CIDRs; loopback also supports the real Qdrant fixture in `tests/qdrant_live.rs`.
const PRIVATE_REFERENCE_CIDRS: [CellCidr; 6] = [
    CellCidr {
        network: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 8,
    },
    CellCidr {
        network: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
        prefix_len: 12,
    },
    CellCidr {
        network: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
        prefix_len: 16,
    },
    CellCidr {
        network: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
        prefix_len: 10,
    },
    CellCidr {
        network: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        prefix_len: 8,
    },
    CellCidr {
        network: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
        prefix_len: 7,
    },
];

fn is_private_or_reserved(cidr: &CellCidr) -> bool {
    PRIVATE_REFERENCE_CIDRS
        .iter()
        .any(|reference| cidr.is_subset_of(reference))
}

/// §4.4 compares live DNS results with the declared registry CIDRs as independent evidence.
pub fn is_private_or_reserved_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let prefix_len = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    is_private_or_reserved(&CellCidr {
        network: ip,
        prefix_len,
    })
}

/// ADR-0014 requires the Gateway Qdrant transport to enforce its read-only operation allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CellAccessMode {
    #[default]
    ReadWrite,
    QdrantReadOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntryError(pub String);

impl std::fmt::Display for ResourceEntryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ResourceEntryError {}

#[derive(Debug, Clone)]
pub struct ResourceEntry {
    host: String,
    port: u16,
    cell_id: CellId,
    allowed_cidrs: Vec<CellCidr>,
    allowed_callers: BTreeSet<CallerId>,
    tls: bool,
    access_mode: CellAccessMode,
}

impl ResourceEntry {
    /// §83.4 requires public CIDRs to be rejected at registry construction.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        cell_id: CellId,
        allowed_cidrs: Vec<CellCidr>,
        allowed_callers: BTreeSet<CallerId>,
        tls: bool,
    ) -> Result<Self, ResourceEntryError> {
        if let Some(bad) = allowed_cidrs.iter().find(|c| !is_private_or_reserved(c)) {
            return Err(ResourceEntryError(format!(
                "§83.4 判据3: CIDR {bad:?} is not entirely inside a private/reserved range \
                 (RFC1918 / RFC4193 / CGNAT / loopback) — public or overly-broad ranges must be \
                 rejected at registry construction, not discovered later"
            )));
        }
        Ok(Self {
            host: host.into(),
            port,
            cell_id,
            allowed_cidrs,
            allowed_callers,
            tls,
            access_mode: CellAccessMode::ReadWrite,
        })
    }

    #[must_use]
    pub fn with_access_mode(mut self, access_mode: CellAccessMode) -> Self {
        self.access_mode = access_mode;
        self
    }

    pub fn access_mode(&self) -> CellAccessMode {
        self.access_mode
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// §83.4 requires caller identity from deployment; exposing this value would let a caller echo the resource identity.
    pub(crate) fn cell_id(&self) -> CellId {
        self.cell_id
    }

    pub fn tls(&self) -> bool {
        self.tls
    }

    pub fn address_in_cell(&self, ip: IpAddr) -> bool {
        self.allowed_cidrs.iter().any(|c| c.contains(ip))
    }

    pub fn caller_allowed(&self, caller: &CallerId) -> bool {
        self.allowed_callers.contains(caller)
    }
}

/// §78.1 requires same-Cell endpoint topology to come from deployment configuration.
#[derive(Debug, Clone)]
pub struct IntraCellResourceRegistry {
    entries: BTreeMap<IntraCellResource, ResourceEntry>,
    local_cell_id: CellId,
    local_caller_id: CallerId,
}

impl IntraCellResourceRegistry {
    /// §83.4 uses identity loaded at bootstrap to prevent call sites from self-attesting their Cell or caller.
    pub fn new(
        entries: BTreeMap<IntraCellResource, ResourceEntry>,
        local_cell_id: CellId,
        local_caller_id: CallerId,
    ) -> Self {
        Self {
            entries,
            local_cell_id,
            local_caller_id,
        }
    }

    pub fn resolve(&self, resource: IntraCellResource) -> Option<&ResourceEntry> {
        self.entries.get(&resource)
    }

    /// ADR-0003 uses the host index so the connector dials the same address the Cell policy validated.
    pub(crate) fn entries(&self) -> impl Iterator<Item = &ResourceEntry> {
        self.entries.values()
    }

    pub fn local_cell_id(&self) -> CellId {
        self.local_cell_id
    }

    pub(crate) fn local_caller_id(&self) -> &CallerId {
        &self.local_caller_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_intra_cell_resource_skips_the_disclosure_ledger() {
        for resource in IntraCellResource::ALL {
            assert!(!humaux_domain::boundary::requires_disclosure_record(
                resource.recipient_class()
            ));
        }
    }

    #[test]
    fn cidr_contains_matches_v4_block() {
        let c: CellCidr = "10.0.0.0/8".parse().unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn cidr_rejects_metadata_style_address_outside_block() {
        let c: CellCidr = "10.0.0.0/8".parse().unwrap();
        assert!(!c.contains("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn registry_resolves_only_registered_resource() {
        let mut entries = BTreeMap::new();
        entries.insert(
            IntraCellResource::QDRANT_REST,
            ResourceEntry::new(
                "qdrant.cell-a.internal",
                6333,
                CellId(uuid::Uuid::now_v7()),
                vec!["10.0.0.0/8".parse().unwrap()],
                BTreeSet::new(),
                true,
            )
            .unwrap(),
        );
        let registry = IntraCellResourceRegistry::new(
            entries,
            CellId(uuid::Uuid::now_v7()),
            CallerId("retrieval-worker".to_string()),
        );
        assert!(registry.resolve(IntraCellResource::QDRANT_REST).is_some());
    }

    #[test]
    fn public_cidr_is_rejected_at_construction() {
        let result = ResourceEntry::new(
            "qdrant.internal",
            6333,
            CellId(uuid::Uuid::now_v7()),
            vec!["0.0.0.0/0".parse().unwrap()],
            BTreeSet::new(),
            true,
        );
        assert!(result.is_err());
    }

    #[test]
    fn overly_broad_cidr_sharing_a_private_network_address_is_rejected() {
        let result = ResourceEntry::new(
            "qdrant.internal",
            6333,
            CellId(uuid::Uuid::now_v7()),
            vec!["10.0.0.0/1".parse().unwrap()],
            BTreeSet::new(),
            true,
        );
        assert!(result.is_err());
    }

    #[test]
    fn ordinary_private_cidr_is_accepted() {
        let result = ResourceEntry::new(
            "qdrant.internal",
            6333,
            CellId(uuid::Uuid::now_v7()),
            vec![
                "10.0.0.0/8".parse().unwrap(),
                "127.0.0.1/32".parse().unwrap(),
            ],
            BTreeSet::new(),
            true,
        );
        assert!(result.is_ok());
    }
}
