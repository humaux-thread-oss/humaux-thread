# ADR-0147 — Offline graph analysis on authorized snapshots

- Status: Accepted (2026-12-29, Owner decision Humaux 7a27fb1c-6b5b-421e-8bf1-3be081a4878a; originally proposed 2026-12-11 in M28-1).
- Authority: `module_design_M28.md` D9–D10, C-M28-6 and §8–11, SHA-256
  `81873a3b98c0dd6f8ab045026aed794cf16f7bce6c0dad9e4d5ce28a03de901f`.

## Context

At `14ca8e9953f1588a3b2bda32bbcb4ee5c5fcbc70`, the [consolidation worker](../../bins/consolidation-worker/Cargo.toml)
still declares Cargo edition `core`. The [existing adapter](../../crates/adapters/src/consolidate_repo.rs)
has `ops.jobs` leases, pinned inputs, manifest checks and STALE_INPUT handling. The accepted M15
[edition split](0112-m15-edition-split-core-curation-cloud-reports.md) assigns the cloud transition to M15-8.
D9's cloud-host assumption depends on that transition. Retain the current release/edition contract until
the owning card changes it and the package-direction gates pass.

## Decision

After that prerequisite, host one graph analysis job kind in the cloud consolidation worker through existing
job execution/lease machinery. M28 / `knowledge_association` owns snapshot export, bounded analysis and
rebuildable result storage. The worker composes their adapters. `job_execution` owns scheduling and leases,
and `knowledge_curation` (M15) owns rollup text. Maintain the authorized inputs through existing read
boundaries. A separate process or moving analysis to maintenance, private-worker, retrieval-worker or gateway
would add a host or cross an existing responsibility boundary.

Allow one concurrent graph job, one thread and a 512 MiB working-set target. Estimate capacity before loading
and refuse oversized work visibly. Yield when configured graph-slot or PostgreSQL active-backend pressure is
reached. Export an authorized, consistent snapshot with tenant and USER/WORKSPACE scope, input watermark
(M09 frontier), valid and known time, algorithm/version, fixed seed, counts, completeness and
BUILDING/READY/STALE state. ACL epoch availability is UNKNOWN in the design. Until M08 provides an
authoritative epoch, keep the proposed pin nullable and recheck every member at serve time regardless.

Proposed M28 storage is `graph_snapshots`, `graph_communities` and `graph_community_members`, with tenant
composite keys and FORCE RLS. Input changes, ACL/tombstone changes and restore watermark mismatch invalidate
derived results. Serve a result or summary only if every member passes the current M08 gate. Hidden members
supply no names or other released fields. C-M28-6 gives M15 a snapshot pin in the rollup manifest.
Store summary text through the existing M15 rollup home. Rebuild from authorized facts and versions.

The initial algorithm proposal is `petgraph` 0.8.3 for weakly connected components, cycles and paths.
Personalized PageRank stays in the offline comparison harness. Start from deterministic project/time/topic
groups through M15 rollups. Community detection is contingent on E-M28-3 against those groups. Leiden
implementation remains UNKNOWN: first verify an eligible crates.io package, then consider a bounded,
fixed-seed implementation on petgraph, with vendoring only under a separate exception. The existing
[cargo-deny policy](../../deny.toml) and ARM64 gate stay in force.

## Graph job port boundary (ADR-0139)

The consolidation-worker runtime calls the application-owned `GraphSnapshotJobPort` for the bounded
job and C-M28-6 rollup pin. The PostgreSQL adapter implements this port on `ConsolidationDbPool`;
it retains the existing transaction, advisory lock, pressure check, snapshot persistence and
READY/watermark validation. Budget defaults and outcomes are application values. This boundary
changes no scheduling, database role, transaction scope, refusal, or completeness semantics.

## Gates and enablement

M28-18 retains G-M28-14/17/18/20: stale input and ACL suppression, contention with two jobs and memory cap,
restore with an obsolete watermark, and licence/source and ARM64 checks. M28-19 retains E-M28-3 and
G-M28-4/14/20, including a hidden-member naming negative. Scope isolation and bypass/permissive-role
controls remain applicable as specified in M28 §9. A restore or a capacity refusal supplies no completeness
claim. This card schedules no work, changes no edition or dependency and authorizes no production feature
or live model spend.
