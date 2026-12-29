# ADR-0146 — Bounded online graph expansion

- Status: Accepted (2026-12-29, Owner decision Humaux 7a27fb1c-6b5b-421e-8bf1-3be081a4878a; originally proposed 2026-12-11 in M28-1).
- Authority: `module_design_M28.md` D8, C-M28-1 and §8–10, SHA-256
  `81873a3b98c0dd6f8ab045026aed794cf16f7bce6c0dad9e4d5ce28a03de901f`.

## Context

The existing recall path uses [hybrid candidate retrieval](0083-hybrid-private-recall.md) and the local rerank
contract in [ADR-0084](0084-local-rerank-lane.md). At `14ca8e9953f1588a3b2bda32bbcb4ee5c5fcbc70`,
`GraphExpandCapped` is recorded in the [dormant ledger](../../crates/testkit/tests/fault/dormant.toml).
The typed PG substrate exists, with no M28 online graph leg. The historic hybrid-only comparison in the October
design summary was superseded. The quality comparator uses hybrid dense/BM25, RRF and local top-25 rerank under
ADR-0084, whose policy and runtime activation are independently gated.

## Decision

C-M28-1 is an M11 / `retrieval_read_model` consumer-owned `GraphExpansionPort` with a typed result.
M28 / `knowledge_association` owns the cloud-side traversal and evaluation. Gateway is the composition root.
Under [ADR-0130](0130-bounded-context-modules-ddd-hexagonal.md) use the existing layered package and port
boundaries. The original name `crates/graph` was a design placeholder for the adapter home. It provides no
authorization to add a workspace member or a core-to-cloud dependency.

Run bounded breadth-first search over PostgreSQL in one REPEATABLE READ READ ONLY transaction, fixing business
time and the transaction's view of versions. Each layer uses one batched LATERAL query and a statement timeout
set to the remaining wall budget. Use transaction-scoped PostgreSQL advisory slots so the concurrency bound
covers all processes. No slot means the leg is skipped. Separate unique output nodes from traversal states.

| Budget | Starting maximum in the config registry |
|---|---:|
| Seeds, round-robin | 12 |
| Physical edge depth | 4 |
| Neighbours per expansion | 16 |
| Output nodes | 256 |
| Traversal states | 512 |
| Candidate edges | 768 |
| Wall time | 75 ms |
| Active graph queries across processes | 4 |

Traverse authorized memory-to-Subject links, `memory_projects_live` and the three typed kernel pairs.
Check every node, edge, context and all required evidence at every hop, following
[ADR-0145](0145-graph-identity-and-temporal-relations.md). Hidden intermediates cannot surface or boost the
destination. Mentions and code edges carry no fact-traversal authority. Recheck items and paths via the M08
final PG gate in hydration. [ADR-0134](0134-strict-recall-read-your-writes.md) still governs strict recall
coverage and terminal outcomes. An association result cannot fulfill strict receipt coverage.

Return `GraphLeg { items, paths, complete, truncation_reason, layers_scanned }` with at most two paths per
item. Mark bounded truncation `complete=false`, with the real cap reason and `GraphExpandCapped` on the
implemented path. A capped result carries no full-impact or shortest-path guarantee. Keep skipped/empty/timeout
semantics distinguishable. Fusion, if admitted, gives at most one RRF contribution per item. Empty, skipped
and timed-out legs have no graph weight. Positive weights are experiment parameters.

## Gates and enablement

- M28-12/13/14 retain G-M28-4/6/7/8 as assigned: hidden bridge, self-loop and hub fan-out/state caps,
  real statement cancellation, and a six-process probe in which a fifth active traversal cannot run. Move
  the dormant ledger entry only with real path evidence. Start sampled shadow at zero with metrics only.
- E-M28-1 is required before setting shadow sampling above zero: graph p95 ≤ 50 ms, p99 ≤ 75 ms, baseline
  p99 regression ≤ 10% and zero security errors on the original degree/history/visibility and cache matrix.
  Production shadow sampling remains owner-gated.
- M28-15/20 retain G-M28-19 and E-M28-2 on a preregistered zh/en multi-hop holdout: no-graph, BFS and
  same-graph offline PPR arms, fixed token budget and RRF sweep. Require the original support Recall@25
  uplift and slice guard in [ADR-0144](0144-knowledge-graph-storage.md). Serving needs separate owner approval
  and a config change. This card publishes neither a runtime leg nor a product interface.
