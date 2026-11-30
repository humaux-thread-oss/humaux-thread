# S-M6 MCP reference client

The ordinary `CI` workflow runs **MCP SDK reference matrix** against a disposable Gateway, PostgreSQL and Qdrant. The `mcp-reference-<head>` artifact contains the protocol receipts. This test uses [TypeScript client 2.4.0](https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/%40modelcontextprotocol%2Fclient%402.4.0) and [Python SDK 2.2.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.2.0). TypeScript transitive dependencies and integrity digests are in `package-lock.json`.

The job uses `npm ci` and `npm audit --audit-level=high`. For Python, `requirements.lock` lists the full CPython 3.13 Linux ARM64 closure and the SHA-256 of each selected wheel. CI downloads only those versions, installs from the wheel directory with `--no-index --no-deps --require-hashes`, and checks the installed dependency graph. To refresh the lock, resolve the two SDK pins on the CI target, download wheels for those exact versions, and record the SHA-256 of each selected wheel.

The dependency gate reads `deny.toml` and checks licenses from the installed npm and wheel metadata. The R76 exception permits `PSF-2.0` only for the exact `typing-extensions 4.16.0` wheel pinned in the gate. The official Python SDK requires that dependency unconditionally, and the reference client is test-only and excluded from distribution. A version or wheel hash change needs fresh review. The exception expires if the dependency enters a production dependency tree.

The Python advisory check queries the same exact-release PyPI JSON feed as [pip-audit's PyPI service](https://github.com/pypa/pip-audit/blob/main/pip_audit/_service/pypi.py). It records the complete per-release advisory lists and fails on any active advisory. Use the locked Python environment to run `dependency_gate.py deny.toml mcp-reference-pypi.json --replay` against the archived receipt for an offline verdict.

The fixture discovers metadata, registers a loopback public client by DCR, runs the production login and workspace consent forms with synthetic data, exchanges a PKCE authorization code, and rotates the refresh token. Both SDKs use the same resulting bearer and Context arguments for each HTTP route. The matrix checks the S-M1 manifest and advertised tools hashes, the negotiated protocol, every structured Context field except the validated PostgreSQL snapshot sequence and hash, and the distinct task IDs from two successful `coordinate.task_submit` calls. It also requires the server and SDKs to agree on the out-of-workspace `FORBIDDEN`, declared-only `coordinate.canvas_get` → `DEPENDENCY_UNAVAILABLE`, and expired bearer `401 invalid_token` receipts. A disposable grant with a short remaining lifetime bounds the expiry test.

| Phase 15 profile | Gateway transport used | Host auth in HOST-MATRIX | Protocol receipt on pass |
| --- | --- | --- | --- |
| Generic reference client | Streamable HTTP native + legacy | DCR/PKCE | Both SDKs on `/mcp` and `/mcp/legacy` |
| Codex | Legacy Streamable HTTP | CIMD/DCR or bearer | Both SDKs on `/mcp/legacy` |
| Claude Platform / Claude Code | Legacy Streamable HTTP | Caller bearer / OAuth CIMD/DCR | Both SDKs on `/mcp/legacy` |
| Qwen Code | Legacy Streamable HTTP | OAuth DCR/PKCE | Both SDKs on `/mcp/legacy` |
| Cursor | Legacy Streamable HTTP | DCR or static client | Both SDKs on `/mcp/legacy` |
| VS Code/Copilot | Legacy Streamable HTTP | CIMD/DCR or static client | Both SDKs on `/mcp/legacy` |
| Gemini CLI | Legacy Streamable HTTP | OAuth discovery/PKCE | Both SDKs on `/mcp/legacy` |

The rows share receipts when their reference clients use the same wire route. The tested subset is DCR/PKCE, workspace bearer, `tools/list` and `tools/call`. The Gateway ships no stdio server or standalone HTTP+SSE endpoint. The runner prints each affected profile as `not_applicable` with the missing transport. Actual host UI, CIMD/static registration, resources and prompts remain outside this protocol run.

To verify that catalog drift fails the matrix, rename the `context` tool in one SDK receipt after `listTools` and rerun the matrix. The first failure must name the changed SDK, route, and advertised digest mismatch. Restore the client and rerun the same fixture for the green receipt.
