# CI readback — `070e4756` / natural run 48317105846

**Merge-base / PR base:** `16a5c0c1f2ff5e56bc2374219b5e313f4b20ac47`  
**Head:** `070e4756f9abfb742d97a603aff53d4148cfd515`  
**Natural CI:** [48317105846](https://github.com/humaux-thread-oss/humaux-thread/actions/runs/48317105846) (overall **success**; H2 job **failure**)  
**PR card:** [48317105859](https://github.com/humaux-thread-oss/humaux-thread/actions/runs/48317105859) (outer success; write-set inner **fail** — started before H2 compare finished)

## fmt / dep-map / gates

| Job | Result |
|-----|--------|
| `fmt + check + clippy + xtask gates` | **pass** (`cargo xtask dep-map --check` green; no drift upload) |
| `fmt + check + clippy + test + gates` | **pass** |

## H3C 007 + factory edge (native artifact)

H2 compare base artifact: `8de12987` (resolved from pin `16a5c0c1`, skipped 3 main commits) — see `h2-receipts-070e4756/main-artifact.json`.

| Phase | 007 `resource_sink` | Notes |
|-------|---------------------|-------|
| cold | **true** | `warm-h3c-checks.json` / `cold-h3c-checks.json` agree |
| warm | **true** | cold/warm H3C checks identical |

**Upload wiring (vs H2 main `8de12987`):** one new **DENY** edge (not a rename):

- Owner: `bootstrap::DocumentUploadFactory::create` @ `bins/gateway/src/bootstrap.rs`
- Target: `humaux_adapters::document_upload_port`
- Roles: inbound → outbound, reason `facade-layer-direction`
- Counts: `deny_added=1`, `deny_removed=0`, `added_cross_file_allow=6`, `changed_verdict_positions=0`

`registration_audit`: **fail** — `H2 new cross-file ALLOW` (6× serde expansion paths; same shape as prior #217-family readback, not upload-specific).

Receipt: `evidence/M17-6/h2-receipts-070e4756/cold-main-delta.json`.

## Gateway tests (4× upload)

From `nextest-junit-test-b` / `junit-gateway.xml` on run 48317105846 — all **pass**:

- `m17_upload_create_keeps_bytes_in_quarantine`
- `m17_upload_refuses_cross_tenant_revoked_and_expired_transfers`
- `m17_upload_rejects_hash_type_pixels_and_shared_images_before_processing`
- `m17_upload_resumes_chunks_and_commits_server_digest`

## Historical HEX red-set (20)

From `nextest-junit-test-a` / `junit-a-parallel.xml` (xtask `architecture_check::tests::*_red_green`) on same run — **pass** for:

`hex_boundary_disk_red_green`, `hex_boundary_layer_red_green`, `hex_boundary_slice7c_entry_red_green`, `hex_boundary_slice8c_entry_red_green`, `hex_boundary_slice8d_entry_red_green`, `hex_boundary_slice8e_entry_red_green`, `hex_boundary_slice8f_8g_entry_red_green`, `hex_boundary_slice9a_entry_red_green`, `hex_boundary_slice9c_entry_red_green`, `hex_boundary_slice10a_entry_red_green`, `hex_boundary_slice11a_entry_red_green`, `hex_boundary_slice12a_entry_red_green`, `hex_boundary_slice12b_entry_red_green`, `hex_boundary_slice13a_entry_red_green`, `hex_boundary_slice14a_entry_red_green`, `hex_boundary_slice15a_backup_red_green`, `hex_boundary_slice15b_drill_red_green`, `hex_distill_entry_disk_red_green`, `hex_worker_layer_disk_red_green`, `m01_5_domain_import_fails_hex_layer`.

## Native write-set classifier (PR card job 148349353170)

| Field | Value |
|-------|--------|
| `status` | **fail** |
| Net non-exempt | **22** (limit 10) |
| `groups` | entry **3**, other **12**, test **1**, outbound **1**, application **1**, catalog **4** |
| `generated_patch_sha256` | `2828aad7e7879226d670a89e977fbc8760e03b716e13694820c1e5e6e4695134` |
| `h2_registration_audit` | **not_applicable** (PR body lacked `ci_run` binding; job ran ~14 min before H2 compare completed) |

Violations (abridged): 22-file cap; entry 3/2; catalog 4/2; header-only paths need H2 receipt once `write-set-evidence.ci_run` binds 48317105846; generated docs need `generated_patch_sha256` in evidence (digest now known from classifier).

## Direction violation assessment

`DocumentUploadFactory` removed the `McpWiring` closure DENY but the **selected production endpoint** is still `humaux_adapters::document_upload_port` from gateway bootstrap — a **new** inbound→outbound edge vs H2 main artifact (main has no upload install). Standard `migrations.d` receipts require a base `direct-layer-direction` DENY at `old.site`; no such site exists on `8de12987`, so a registry-only migration cannot satisfy `compare.py` without a coordinator-approved ADR-0139 greenfield path.