# ADR-0148 — Evidence write attribution

- Status: Proposed (2026-12-12, M07-4, docs only).
- Authority: [Baseline 2.9](../architecture/Baseline_2.9.md) §§8.1, 8.7, 10.1, 34.0.1 and 78.6.
  `module_design_M07.md` D3 (ADR-M07-c), §7 and G-M07-5, SHA-256
  `10517a0f4788d1ebc6672a169dd12ada327b0b323d9dc4aac198e9b7e4882c6f`.

## Context

Two agents can act for one user. Which credential submitted a piece of evidence, where the
content came from and who confirmed it are separate questions. A client calling itself
`user` answers none of them.

At `c185d53c5a008da9f2fb67a67eceb37cc73e55cb`, [remember](../../bins/gateway/src/remember.rs)
stamps the acting principal and `AuthenticatedAgent`. The [receipt path](../../crates/adapters/src/operation_receipt.rs)
checks the principal, acting user and route. A [sourced put](../../crates/adapters/src/remember.rs)
can reclassify the content while retaining its writer. The [origin ceiling](../../crates/domain/src/policy.rs)
for `AuthenticatedAgent` is `PrivateKnowledge`.

| Write context | What `origin_principal_id` can tell us |
| --- | --- |
| [API key](../../crates/adapters/src/credential_repo.rs), including a personal key | The key row ID. The owner is separate. A machine key alone lacks the user required by the receipt path. |
| [OAuth](../../crates/application/src/api_key.rs) | The grant ID, shared across access tokens for that grant. It identifies neither a token nor a human author. |
| [Task authorization](../../crates/adapters/src/context_repo.rs) and [customer confirmation](../../crates/adapters/src/coord_task_repo.rs) | These `UserConfirmed` inserts stamp a user ID. No credential identity follows from it. |

The [scope](../../crates/domain/src/identity.rs) carries no principal kind. A UUID alone cannot
distinguish these namespaces. [Grant verification](../../crates/application/src/bearer.rs)
checks the OAuth client ID, but the [authorized request](../../bins/gateway/src/guard.rs)
carries neither a display name nor a host session binding.

## Recommendation

Keep immutable `Attribution { credential_id, client, session }` on each new Evidence through
the [existing insert](../../crates/adapters/src/evidence_repo.rs). One Memory may depend on
several Evidence rows. A separate one-to-one table would add a key, an index and another write.

- Reuse `origin_principal_id` for the logical credential reference only when the verified
  write path establishes its meaning. Carry the key or grant kind from authentication
  through admission and persist that distinction alongside the principal. Retain the existing
  principal and connector semantics everywhere else. Leave missing facts unknown, including
  on legacy rows. Never infer kind by matching IDs against current accounts.
- Use an optional display label from server-controlled metadata bound to the verified
  credential at write time. A registration ID identifies a client, not its display name.
  Treat MCP `clientInfo`, event roles and model text as untrusted. Shared credentials
  can leave individual agents indistinguishable.
- Accept an optional opaque, non-secret session reference only from a trusted binding to
  this write, tenant and principal. The [MCP transport](../../crates/protocol/src/mcp.rs)
  uses `NeverSessionManager`. Neither [startup delivery](0142-cross-host-startup-hook-and-mcp.md)
  nor [task continuity](0143-mcp-launch-tools-and-task-canvas.md) proves that binding.
  Leave it absent today. Never copy login credentials, tokens, their hashes or request IDs.

Use these facts only for authorized display, audit and curation metrics within the existing
private boundary. Preserve visibility, tenant and owner checks, retention and erasure.
No public projection, new read grant, authority input or substitute for the audit chain.
Keep the verified [task run](../../migrations/0251_evidence_task_runs.sql) and
[M29 project links](0078-work-attribution-axis.md) separate. Neither determines authorship.

Keep receipt replay and [source deduplication](0098-ingest-source-identity-and-classification.md)
unchanged. A matching request replay returns the original result. For a fresh operation
in the same scope with the same tenant, owner, source kind, object key digest and version,
identical bytes reuse the original Evidence. The new receipt and audit identify the later
actor. Different bytes conflict. Distinct sources can support the same fact without losing
either provenance chain. Never add writer, client or session to the source key.

## Open decisions and acceptance

D3's proposed physical layout includes a separate credential UUID and two text fields
of up to 64 characters each. Reusing the principal with a kind requires explicit approval,
including whether a grant suffices as the credential unit. Character limits alone cannot
meet a 40 B allocation by construction. Resolve representation and trusted metadata
contracts before migration. This proposal authorizes no schema, wire or product change.

- Preserve G-M07-5 in the planned `crates/adapters/tests/evidence_attribution.rs`.
  Mutate by granting UPDATE on the columns and, separately, by reading the ceiling from
  `origin_client`. Require each mutation to fail its assertion. After restoration, UPDATE
  by `role_gateway` must return `42501` and client `"user"` with `AuthenticatedAgent`
  must retain its `PrivateKnowledge` ceiling.
- On real PostgreSQL with synthetic fixtures, compare two credentials for one owner,
  missing metadata, legacy reads, independent sources, replay, cross-agent reuse,
  version conflict and isolation across owners and tenants. Check original rows and
  per-operation audit together. Verify spoofed labels cannot change access or confirmation.
- Bind values already available to the existing INSERT. Compare statement traces before
  and after for zero added statements, including metadata resolution. Measure row and index
  deltas at 50k memories against §7 (attribution ≤40 B, M07 ≤1,600 B per memory), including
  populated and multibyte cases. Budget compliance and G-M07-5 remain unverified.
