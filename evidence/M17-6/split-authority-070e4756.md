# M17-6 write-set split proposal @ `070e4756`

Mechanical target per group: **≤2** charged (`entry`, `application`, `outbound`, `test`, `catalog`), **≤10** net charged per PR. Exempt rows: `continuity_get` count, `deploy/env/values/gateway.env` env default-off.

## PR-A — `M17-6-port` (stack on `main`)

**Purpose:** application port + adapter repo + header metadata touched by dep-map regen.

| Path | Group |
|------|-------|
| `crates/application/src/document_upload.rs` | application |
| `crates/adapters/src/document_repo.rs` | outbound |
| `crates/domain/src/error.rs` | other |
| `crates/domain/src/identity.rs` | other |
| `crates/domain/src/ids.rs` | other |
| `crates/protocol/src/error_map.rs` | other |
| `crates/protocol/src/mcp.rs` | other |

**Charged:** 7 (groups within limits). No gateway H2 install yet.

## PR-B — `M17-6-gateway-entry` (stack on PR-A)

| Path | Group |
|------|-------|
| `bins/gateway/src/artifact.rs` | entry |
| `bins/gateway/src/bootstrap.rs` | entry |
| `bins/gateway/src/guard.rs` | other |
| `bins/gateway/src/lib.rs` | other |
| `bins/gateway/tests/recall_provenance.rs` | test |
| `deploy/env/example/gateway.env` | other |
| `tests/clients/reference/matrix.py` | other |

**Charged:** 7 (entry 2). Holds env example + matrix witness; defers `mcp_application` tool surface.

## PR-C — `M17-6-gateway-mcp` (stack on PR-B)

| Path | Group |
|------|-------|
| `bins/gateway/src/mcp_application.rs` | entry |
| `bins/gateway/tests/continuity_get.rs` | test (exempt count row) |

**Charged:** 1 entry (+ exempt test). Completes `artifact.create_upload` wiring.

## PR-D — `M17-6-catalog` (stack on PR-C or parallel after PR-A)

| Path | Group |
|------|-------|
| `docs/architecture/Baseline_2.9.md` | catalog |
| `docs/architecture/modules.toml` | catalog |
| `docs/architecture/env_vars.md` | other |

**Charged:** 3 (catalog 2). Generated `db_objects.md` + `dependency_map.md` ride PR that runs `cargo xtask dep-map --write` with `generated_patch_sha256` in evidence (digest `2828aad7…` @ 070e4756).

## PR-E — `M17-6-gates` (stack before gateway H2 green)

| Path | Group |
|------|-------|
| `xtask/tests/gate_h2/shadow.py` | other |
| `xtask/src/architecture_check.rs` | other |

**Charged:** 2. Pin moves only when gateway composition lands.

---

**H2 / authority note:** Gateway PR-B or PR-C will reintroduce `document_upload_port` `deny_added=1` until coordinator supplies an ADR-0139 greenfield admission (or serde ALLOW family is ruled separately). Do not fake `migrations.d` without base receipts.