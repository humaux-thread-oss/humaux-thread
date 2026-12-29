# ADR-0144 — PostgreSQL authority for the knowledge graph

- Status: Accepted (2026-12-29, Owner decision Humaux 7a27fb1c-6b5b-421e-8bf1-3be081a4878a; originally proposed 2026-12-11 in M28-1).
- Authority: `module_design_M28.md` D1 and §5, card row at line 174 (SHA-256
  `81873a3b98c0dd6f8ab045026aed794cf16f7bce6c0dad9e4d5ce28a03de901f`).
  Owner request and delegation: Humaux human `0cb0bd9b-e8db-4d9e-8646-5a8416aa92bd`
  and `03b9aca9-2d1a-41e6-901d-1444cd7e3161`.
- Baseline inspected: `14ca8e9953f1588a3b2bda32bbcb4ee5c5fcbc70`.

## Context

[Baseline §26](../architecture/Baseline_2.9.md#26-memory-graph) describes a rebuildable association
projection and a proposed generic node registry. Migration [0006](../../migrations/0006_private_skeleton.sql)
has the `private.entities` and `private.relations` skeletons. The [projection module](../../crates/projection/src/graph.rs)
is a placeholder. PostgreSQL already has tenant-scoped Subjects, memory-to-Subject links and a typed relation kernel
with real endpoint FKs under [ADR-0078](0078-work-attribution-axis.md). Those are the substrate for associative
recall, duplicate and contradiction detection, multi-hop navigation and reuse across projects.

## Decision

The proposed §26 amendment uses PostgreSQL as the single graph authority. Memory and Evidence remain the provenance
roots. Subject identity, typed relations, version history and permissions remain in their existing PostgreSQL domains.
Use tenant-qualified keys and FORCE RLS. Reuse typed endpoint FKs and existing attribution reads. M28 owns association
traversal and evaluation and proposes only the immutable-Evidence mention index and rebuildable snapshot/community
storage described in the companion ADRs. Each downstream read uses current authorization at the owning boundary.

[ADR-0130](0130-bounded-context-modules-ddd-hexagonal.md) and the [module registry](../architecture/modules.toml)
put M28 in `knowledge_association`, Subjects in `knowledge_lifecycle` and the relation kernel and project attribution
in `work_attribution`. M14 retains applicability and reuse ranking. Project hierarchy comes from the authorized M18
tree under [ADR-0101](0101-project-ownership-tree-facets-and-guarded-moves.md), and code snapshots and code bridges
remain M16's under [ADR-0114](0114-code-graph-push-protocol-identity-overlays-bridges.md).
The private graph does not use public knowledge as a bridge. The public boundary stays with
[ADR-0089](0089-public-pool-data-map.md).

This proposal replaces the generic registry design only on acceptance. The `private.graph_nodes` registry, parallel
`kg_*` tables, Neo4j sidecar and Apache AGE are rejected for this design. Reusing the tenant-scoped substrate avoids
a second identity or authorization path. M28-7 owns eventual retirement of 0006's skeletons and the placeholder,
subject to its RLS and migration postchecks. Physical placement follows ADR-0130's existing layered crates.
The `core` context kind describes responsibility. Cargo edition and dependency direction still follow
[ADR-0073](0073-open-core-and-licence-timing.md) and [ADR-0074](0074-edition-metadata-and-open-core-gates.md).
Graph and cross-project graph reuse remain cloud features.

## Dedicated projection boundary

A separate graph engine is eligible for a proof of concept only after all four conditions in M28 §5 have measured evidence.

1. A preregistered multi-hop holdout improves support Recall@25 by at least 3 percentage points, with a 95% confidence
   interval excluding zero and no slice regression. The comparison follows the accepted hybrid baseline with local
   top-25 rerank in [ADR-0084](0084-local-rerank-lane.md), with its policy and activation rules respected.
2. Plans and traces show graph execution is the bottleneck after ruling out N+1, indexes and entity resolution.
3. PostgreSQL plus in-process snapshots cannot meet the fixed protocol and budgets in
   [ADR-0146](0146-online-graph-expansion.md).
4. A same-machine comparison improves the overall SLO including sync lag, memory, recovery, ARM64 and authorization.

A future Neo4j Community candidate is a read-only, rebuildable projection from M09 tickets with idempotent application
keyed by tenant, relation ID and revision. PostgreSQL remains the source for rebuilds and authorizes every returned ID
through the M08 gate. A stale projection watermark sets `complete=false`. Licence fit and any production switch remain
owner-gated.

## Gates

M28-1 has the original docs-only gate. Downstream G-M28-1/2/3 retain the tenant-isolation, bypass-role and permissive
policy controls. M28-7 retains the existing RLS and migration postchecks. The complementary proposals are
[ADR-0145](0145-graph-identity-and-temporal-relations.md) for identity and relations,
[ADR-0146](0146-online-graph-expansion.md) for online traversal and
[ADR-0147](0147-offline-graph-analysis.md) for offline analysis.
