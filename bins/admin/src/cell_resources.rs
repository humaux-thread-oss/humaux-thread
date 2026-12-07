//! `admin::cell_resources` — §4.4 live probe: cross-checks §83.4's `intra-cell-resource-registry` DECLARATION against
//!   live network observations.
//! Depends-on: crates=[humaux-infra-cell, humaux-telemetry, serde_json, tokio, uuid]; services=[Qdrant(*), UDS(private-worker), UDS(retrieval-worker)];
//!   env=[HUMAUX_ADMIN_PRIVATE_INFERENCE_RPC_SOCKET_PATH, HUMAUX_ADMIN_RETRIEVAL_RPC_SOCKET_PATH,
//!   HUMAUX_CELL_CALLER_ID, HUMAUX_CELL_ID, HUMAUX_QDRANT_CIDR, HUMAUX_QDRANT_HOST, HUMAUX_QDRANT_PORT,
//!   HUMAUX_QDRANT_TLS]; modules=[admin::probe, infra-cell::permit, infra-cell::resource, infra-cell::transport,
//!   telemetry::metrics]
//! Called-by: [admin::probe]
//! Invariants: [every Qdrant call here goes through the same CellAccessPermit as production code, so the probe cannot
//!   mask a permit regression; scanned_n is the set actually probed, all of IntraCellResource::ALL]
//! Spec: Baseline §4.4; §57.1; §78.1; §83.4; ADR-0003; ADR-0061 D-J (B1)
//!
//! §4.4 requires independent DNS and live dials because registry declarations cannot establish reachability.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use humaux_infra_cell::{
    CallerId, CellCidr, CellId, DEFAULT_MAX_RESPONSE_BYTES, DnsResolve, HttpIntraCellTransport,
    IntraCellHttpTransport, IntraCellMethod, IntraCellRequest, IntraCellResource,
    IntraCellResourceRegistry, ResourceEntry, SystemDnsResolve, authorize_cell_access,
    is_metadata_or_link_local, is_private_or_reserved_address,
};
use humaux_telemetry::metrics::IO_TIMEOUT;

// ADR-0061 D-J (B1): the expanded resource set changes the probe's result version.
const PROBE_VERSION: &str = "cell.resources@2";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const UDS_KEYS: [(IntraCellResource, &str); 2] = [
    (
        IntraCellResource::RETRIEVAL_EMBEDDING_RPC,
        "HUMAUX_ADMIN_RETRIEVAL_RPC_SOCKET_PATH",
    ),
    // dep: UDS(private-worker) — dialed by `uds_reachable` at this key's path
    (
        IntraCellResource::PRIVATE_INFERENCE_RPC,
        "HUMAUX_ADMIN_PRIVATE_INFERENCE_RPC_SOCKET_PATH",
    ),
];

struct MissingEnv(&'static str);

fn required_env(name: &'static str) -> Result<String, MissingEnv> {
    std::env::var(name).map_err(|_| MissingEnv(name))
}

fn registry_from_env() -> Result<(IntraCellResourceRegistry, CellId), MissingEnv> {
    let cell_id = CellId(
        uuid::Uuid::parse_str(&required_env("HUMAUX_CELL_ID")?)
            .map_err(|_| MissingEnv("HUMAUX_CELL_ID (not a UUID)"))?,
    );
    let caller_id = CallerId(required_env("HUMAUX_CELL_CALLER_ID")?);
    let host = required_env("HUMAUX_QDRANT_HOST")?;
    let port: u16 = required_env("HUMAUX_QDRANT_PORT")?
        .parse()
        .map_err(|_| MissingEnv("HUMAUX_QDRANT_PORT (not a u16)"))?;
    let cidrs: Vec<CellCidr> = required_env("HUMAUX_QDRANT_CIDR")?
        .split(',')
        .map(|s| s.trim().parse::<CellCidr>())
        .collect::<Result<_, _>>()
        .map_err(|_| MissingEnv("HUMAUX_QDRANT_CIDR (not a comma-separated CIDR list)"))?;
    let tls = match required_env("HUMAUX_QDRANT_TLS")?.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(MissingEnv("HUMAUX_QDRANT_TLS (must be \"true\"/\"false\")")),
    };

    let entry = ResourceEntry::new(
        host,
        port,
        cell_id,
        cidrs,
        BTreeSet::from([caller_id.clone()]),
        tls,
    )
    .map_err(|_| MissingEnv("HUMAUX_QDRANT_CIDR (rejected: not private/reserved, §83.4 判据3)"))?;

    let mut entries = BTreeMap::new();
    entries.insert(IntraCellResource::QDRANT_REST, entry);
    Ok((
        IntraCellResourceRegistry::new(entries, cell_id, caller_id),
        cell_id,
    ))
}

/// §57.1 and §83.4 criterion 5 require a distinct verdict when there is no TLS identity to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityVerified {
    /// §83.4 criterion 5: successful TLS transport implies hostname and certificate validation.
    Pass,
    Fail,
    NotApplicable(&'static str),
    NotApplicableDialSkipped,
}

impl IdentityVerified {
    fn to_json(self) -> serde_json::Value {
        match self {
            Self::Pass => serde_json::json!("pass"),
            Self::Fail => serde_json::json!("fail"),
            Self::NotApplicable(missing) => serde_json::json!({
                "status": "not_applicable",
                "missing_object": missing,
            }),
            Self::NotApplicableDialSkipped => serde_json::json!({
                "status": "not_applicable",
                "missing_object": "no connection attempted — resolved address failed same_cell/private_route",
            }),
        }
    }
}

struct ResourceReport {
    resource: &'static str,
    configured_host: String,
    configured_port: u16,
    resolved_ips: Vec<IpAddr>,
    same_cell: bool,
    private_route: bool,
    identity_verified: IdentityVerified,
    reachable: bool,
    /// §4.4: distinguishes a policy refusal from a dial failure in the probe output.
    dial_skipped_reason: Option<&'static str>,
}

impl ResourceReport {
    fn healthy(&self) -> bool {
        self.same_cell && self.private_route && self.reachable
    }

    /// §4.4: OS DNS can synthesize a public answer for NXDOMAIN, so the probe only warns about this shape.
    fn resolution_may_be_synthetic(&self) -> bool {
        !self.resolved_ips.is_empty() && !self.same_cell && !self.private_route
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "resource": self.resource,
            "configured_host": self.configured_host,
            "configured_port": self.configured_port,
            "resolved_ips": self.resolved_ips.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
            "same_cell": self.same_cell,
            "private_route": self.private_route,
            "identity_verified": self.identity_verified.to_json(),
            "reachable": self.reachable,
            "dial_skipped_reason": self.dial_skipped_reason,
            "resolution_may_be_synthetic": self.resolution_may_be_synthetic(),
        })
    }
}

/// §4.4: empty DNS resolution is a probe error because there is no observation to report.
fn evaluate_resolved_ips(
    entry: &ResourceEntry,
    resolved_ips: &[IpAddr],
) -> Result<(bool, bool), String> {
    if resolved_ips.is_empty() {
        return Err(format!("{} resolved to zero addresses", entry.host()));
    }
    let same_cell = resolved_ips.iter().all(|ip| entry.address_in_cell(*ip));
    let private_route = resolved_ips
        .iter()
        .all(|ip| is_private_or_reserved_address(*ip) && !is_metadata_or_link_local(*ip));
    Ok((same_cell, private_route))
}

/// §83.4: gate the dial on the independently resolved routes so the probe cannot cross the Cell boundary.
async fn probe_qdrant(
    registry: IntraCellResourceRegistry,
    entry: &ResourceEntry,
) -> Result<ResourceReport, String> {
    let resolved_ips = SystemDnsResolve
        .resolve(entry.host(), entry.port())
        .map_err(|e| format!("DNS resolution failed for {}: {e}", entry.host()))?;
    let (same_cell, private_route) = evaluate_resolved_ips(entry, &resolved_ips)?;

    if !same_cell || !private_route {
        return Ok(ResourceReport {
            resource: IntraCellResource::QDRANT_REST.name(),
            configured_host: entry.host().to_string(),
            configured_port: entry.port(),
            resolved_ips,
            same_cell,
            private_route,
            identity_verified: IdentityVerified::NotApplicableDialSkipped,
            reachable: false,
            dial_skipped_reason: Some(
                "resolved address is outside the registered Cell CIDR/service-IP set — refusing \
                 to dial an out-of-Cell address even to answer 'is it reachable'",
            ),
        });
    }

    let permit = authorize_cell_access(&registry, IntraCellResource::QDRANT_REST, REQUEST_TIMEOUT)
        .map_err(|e| format!("minting this probe's own CellAccessPermit failed: {e:?}"))?;
    let transport =
        HttpIntraCellTransport::new(registry, REQUEST_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES)
            .map_err(|e| format!("building the intra-Cell HTTP client failed: {e}"))?;
    let reachable = transport
        .execute(
            &permit,
            // dep: Qdrant(*) — Qdrant REST request for the admin diagnostic probe
            IntraCellRequest {
                method: IntraCellMethod::Get,
                path: "/".to_string(),
                json_body: None,
                headers: Vec::new(),
            },
        )
        .await
        .map(|r| r.status < 500)
        .unwrap_or(false);

    let identity_verified = match (entry.tls(), reachable) {
        (true, true) => IdentityVerified::Pass,
        (true, false) => IdentityVerified::Fail,
        (false, _) => {
            IdentityVerified::NotApplicable("resource is plain HTTP — §83.4 判据5 is deploy-gate")
        }
    };

    Ok(ResourceReport {
        resource: IntraCellResource::QDRANT_REST.name(),
        configured_host: entry.host().to_string(),
        configured_port: entry.port(),
        resolved_ips,
        same_cell,
        private_route,
        identity_verified,
        reachable,
        dial_skipped_reason: None,
    })
}

async fn uds_reachable(path: &str) -> bool {
    // dep: UDS(retrieval-worker) — connect only, dropped before any request; the same site dials the private worker
    // socket (UDS(private-worker)), one path per `UDS_KEYS` entry
    let connect = tokio::net::UnixStream::connect(path);
    matches!(tokio::time::timeout(IO_TIMEOUT, connect).await, Ok(Ok(_)))
}

/// §4.4: only results with the same scope hash are comparable.
fn scope_hash(cell_id: CellId, resources: &[&str]) -> String {
    let mut sorted = resources.to_vec();
    sorted.sort_unstable();
    crate::probe::scope_hash(&format!(
        "cell.resources|cell_id={}|resources={}",
        cell_id.0,
        sorted.join(",")
    ))
}

pub fn run() -> i32 {
    let (registry, cell_id) = match registry_from_env() {
        Ok(v) => v,
        Err(MissingEnv(name)) => {
            eprintln!("q cell.resources: fail — missing object: {name}");
            return 2;
        }
    };
    let mut uds = Vec::with_capacity(UDS_KEYS.len());
    for (resource, key) in UDS_KEYS {
        match required_env(key) {
            Ok(path) => uds.push((resource, path)),
            Err(MissingEnv(name)) => {
                eprintln!("q cell.resources: fail — missing object: {name}");
                return 2;
            }
        }
    }
    let Some(entry) = registry.resolve(IntraCellResource::QDRANT_REST).cloned() else {
        eprintln!("q cell.resources: fail — missing object: QDRANT_REST not in registry");
        return 2;
    };

    let Ok(rt) = tokio::runtime::Runtime::new() else {
        eprintln!("q cell.resources: fail — could not start async runtime");
        return 1;
    };

    let report = match rt.block_on(probe_qdrant(registry, &entry)) {
        Ok(r) => r,
        Err(reason) => {
            eprintln!("q cell.resources: fail — missing object: {reason}");
            return 2;
        }
    };

    let mut rows = vec![(report.resource, report.healthy(), report.to_json())];
    for (resource, path) in &uds {
        let reachable = rt.block_on(uds_reachable(path));
        rows.push((
            resource.name(),
            reachable,
            serde_json::json!({
                "resource": resource.name(),
                "socket_path": path,
                "reachable": reachable,
            }),
        ));
    }

    // §4.4: fail closed on incomplete resource coverage so `scanned_n` describes an actual scan.
    let probed_resources: Vec<&str> = rows.iter().map(|(name, _, _)| *name).collect();
    if probed_resources.len() != IntraCellResource::ALL.len() {
        let unwired: Vec<&str> = IntraCellResource::ALL
            .iter()
            .map(|r| r.name())
            .filter(|name| !probed_resources.contains(name))
            .collect();
        eprintln!(
            "q cell.resources: fail — missing object: not wired into this probe: {}",
            unwired.join(", ")
        );
        return 2;
    }

    let unhealthy: Vec<&str> = rows
        .iter()
        .filter(|(_, healthy, _)| !healthy)
        .map(|(name, _, _)| *name)
        .collect();
    let value = probed_resources.len() - unhealthy.len();
    let envelope = serde_json::json!({
        "value": value,
        "scanned_n": probed_resources.len(),
        "scope_hash": scope_hash(cell_id, &probed_resources),
        "checked_at": crate::probe::now_rfc3339(),
        "probe_version": PROBE_VERSION,
        "detail": { "unhealthy": unhealthy },
        "resources": rows.into_iter().map(|(_, _, row)| row).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_with_cidr(cidr: &str) -> ResourceEntry {
        ResourceEntry::new(
            "qdrant.internal",
            6333,
            CellId(uuid::Uuid::now_v7()),
            vec![cidr.parse().unwrap()],
            BTreeSet::new(),
            false,
        )
        .unwrap()
    }

    #[test]
    fn empty_resolution_is_a_hard_error_not_a_health_reading() {
        let result = evaluate_resolved_ips(&entry_with_cidr("10.0.0.0/8"), &[]);
        assert!(result.is_err());
    }

    #[test]
    fn resolution_inside_the_registered_cidr_reads_healthy() {
        let (same_cell, private_route) = evaluate_resolved_ips(
            &entry_with_cidr("10.0.0.0/8"),
            &["10.1.2.3".parse().unwrap()],
        )
        .unwrap();
        assert!(same_cell);
        assert!(private_route);
    }

    #[test]
    fn resolution_outside_the_registered_cidr_is_data_not_an_error() {
        let (same_cell, _private_route) = evaluate_resolved_ips(
            &entry_with_cidr("10.0.0.0/8"),
            &["93.184.216.34".parse().unwrap()],
        )
        .unwrap();
        assert!(!same_cell);
    }
}
