# ADR-0096 — Memory applicability and cross-project reuse: widening where a memory applies, never where it is visible

- Status: Accepted (2026-10-23). Card M14-1 (docs only). Content authority: module design M14 §4 D4 and D5, D7, and the
  owner's Q1 answer of 2026-10-22 at the end of that note. The code lands in M14-5 (table and propose/approve doors)
  and M14-6 (the reuse read); until then the statements about behaviour are **planned**.
- Relates to: Baseline §6.1.1 (visibility is not tenant isolation), §6.1.4 (work attribution), §25.4, §52.1, §57.1,
  §78.2, §78.6; ADR-0078 D-A and D-E (N09: identity and attribution are never guessed); ADR-0068 D-E (the `memory_id`
  keyword index); ADR-0080 D-D (the experience list); design notes M07 D5 (taint lattice), M11 (retrieve with an id-set
  filter), M13 (totals), M15 (proposals and rule state), M18 D4 (`tasks.project_id`), M20 v2 D4' (public pool).

## Context

- Nothing stores where a memory may be applied, and no reuse path exists. The owner's requirement (2026-10-15, items
  2–5) is reuse across projects, products and languages — including old Python research reused in Rust — with the
  rule "reuse widens applicability, never visibility".
- N09 R2 (ADR-0078 D-E) is binding: similarity, embeddings, topic names and model output yield candidates only; they
  never enter formal read paths, counts or constraints.
- The public pool (M20 v2 D4') states the other boundary: private applicability is never read as a public licence.

## Decision

### D-A Applicability is a widening of *where*, never of *who* (M14 D4)

- New M14-owned table `private.memory_applicability(tenant_id, memory_id PK/FK, scope, product_subject_id,
  channel_key, qualifiers jsonb, status, assignment_method, decision_evidence_id)`, FORCE RLS with a tenant-leg
  composite FK.
- `scope` is a closed set: `PRODUCT_SPECIFIC` (one product or brand), `CHANNEL_GENERIC` (any project on a channel
  platform), `UNIVERSAL`. A qualifier is a closed schema v1: `implementation_languages[]` and `exclusions[]`; it is not
  free-form JSON.
- Lead ruling (2026-10-24): SUBTREE scope (`project_scope EXACT|SUBTREE`) comes from the M18-0 hierarchy ADR, not from
  M14-5 (`module_design_M20.md:98`: "Private applicability (M14 D4 scopes, M18 EXACT/SUBTREE) is never read as a public
  licence").
- **Amended by ADR-0101 (M18, 2026-10-24):** the hierarchy ADR named in the ruling above is ADR-0101; `project_scope EXACT|SUBTREE` stays M14-owned.
- `status` is a closed set: `PROPOSED`, `APPROVED`, `REJECTED`. **No row means project-local**, which is the default:
  applicability never opts a memory in by omission.
- `assignment_method` records how the row was widened and `decision_evidence_id` points at the approval Evidence.
- The table never grants visibility. Every read still passes the M08 all-evidence gate and the principal's RLS; an
  `APPROVED` row on a memory the reader cannot see changes nothing.

### D-B Who may widen it (owner Q1 answer)

- A lesson's applicability may be widened from the **owner console**, or by an **agent acting on the owner's chat
  instruction**, stored with the label `由聊天授权` (authorised in chat). **Agents never widen it on their own.**
- Agents, BYOK and M15 may only `PROPOSE`; approval needs the approval Evidence. A proposal appears in reuse in a
  separate "proposed, not confirmed" bucket and is never auto-approved.
- G-M14-8's failure mode is the other path: an agent widening that arrives **without** the `由聊天授权` label and is
  accepted as an owner/console approval makes a broadened row `APPROVED` (`module_design_M14.md:211`: "by an agent on
  the owner's chat instruction (labelled 由聊天授权)"). That is refused; the chat-authorised path carries the label and
  the owner's instruction, and ADR-0078 D-G's rule stands that an agent relaying the owner's words is weaker proof than
  the owner's own confirmation.

### D-B.1 Approval predicate (lead ruling 2026-10-26)

- The SQL SECURITY DEFINER decision door compares the expected scope, product_subject_id, channel_key and canonical jsonb qualifiers under FOR UPDATE; mismatch refuses with FORBIDDEN / applicability_proposal_changed.
- Propose refuses APPROVED rows with FORBIDDEN / applicability_approved_requires_revoke; the owner must REJECT/revoke first; PROPOSED and REJECTED may be replaced.
- The existing 0188 `control.assert_write_scope` authenticates the API-key caller inside the transaction.
- Its key's user must hold ACTIVE `control.memberships.role = 'OWNER'` in the applicability row's tenant.
- `AGENT_ON_OWNER_CHAT` (由聊天授权) requires same-tenant Evidence with `origin_class = 'AuthenticatedAgent'`
  and `origin_principal_id = api_key_id`, the principal recorded by the existing remember/ingest writers.
- This proves the agent's authorship of the relayed instruction, not the owner's words; ADR-0078 D-G stays intact.
- Missing Evidence, foreign tenant, different author, wrong origin or non-owner is refused with FORBIDDEN and a sub-reason.
- APPROVED and REJECTED record both method and Evidence; refusal leaves the whole row unchanged; proposals only store PROPOSED.
- OWNER_CONSOLE is refused until the console session binding exists (M14-5b).
- A future console approval requires a trusted owner session plus same-tenant DirectUserInput/UserConfirmed Evidence by that caller.
- A later console approval may supersede a chat approval, never the reverse; applicability changes no visibility or permission.
- Widening applicability is outside ADR-0078 D-G's high-risk list, so it requires no confirm token.

### D-C Language independence

- Empty `implementation_languages` means language-independent, so research written for an older language is reusable
  where the mechanism transfers (old Python research in Rust).
- A non-empty list is a qualifier the target must satisfy. A qualifier that cannot be evaluated (including a "problem
  domain" match, M14 U5, which waits for ADR-0078 D-H's vocabulary) puts the item in the `needs_revalidation` bucket —
  never into the eligible set on a guess.

### D-D Eligibility first, then ranking (M14 D5)

- An item is **eligible** only when all of these hold: it is readable through the M08 all-evidence gate; an `APPROVED`
  applicability row matches the target project (`UNIVERSAL`; `CHANNEL_GENERIC` against the target's `channel_key`;
  `PRODUCT_SPECIFIC` against the target's brand or product); the backing closure's DataClass is below `SENSITIVE`; the
  closure has no affect rows; the memory is active; and its qualifiers are evaluable.
- Only then does ranking run: M11 retrieve restricted to the eligible id set (the `memory_id` keyword index of
  ADR-0068 D-E), with the target project's GOAL text as the query. The filter precedes retrieval, so no forbidden item
  enters the candidate pool and truncation cannot hide an eligible one.
- Each item carries the source project, why it applies, and its qualifiers. Another brand's `PRODUCT_SPECIFIC` item
  appears only in the `detailed` view, labelled "not transferable". Totals come from M13 (`N eligible, showing k`), and
  ADR-0080 D-D experience-list items attach per target when T-KNOW-1 exists.
- The eligible id set is capped at 1,024 (`ponytail:` ceiling; over the cap the answer is
  `needs_more_specific_target`; the upgrade is a Qdrant payload filter on applicability, M10).

### D-E Embedding does not relax eligibility

- The owner's 2026-10-22 decision to embed everything does not make an ineligible item eligible. Embedding is not
  injecting customer or affect material into another project (M07 D5; the CUSTOMER / RELATIONSHIP rule of B20b).
- The target project comes from the same deterministic resolution as ADR-0093 D-D: explicit `project_id`, else the task
  run's project at `now`, else unresolved (no reuse suggestions). `tasks.project_id` is the one writable
  task→project authority (M18 D4), and M14 reads it through M18's port.

### D-F The public pool is a different lane

- M20's public units are a separate pool with its own consent, admission and serve predicate. Applicability is never a
  public licence, no public read consults it, and this ADR builds no public path (M20 v2 D4').

### D-G Ranking is gated by an experiment

- Until E-M14-2 passes, the recommended bucket is the **exact eligible set ordered by recency**, with no semantic
  ranking. E-M14-2 uses at least 120 labelled tasks in zh and en and gates semantic default-on at ≥ 90 % eligible
  recall@5 on positives **and zero forbidden disclosures** (never averaged).
- G-M14-6 and G-M14-7 test eligibility and taint; G-M14-11 reconciles the Rust `scope` and `status` sets with the DB
  CHECK lists (§78.2).

## Rejected (from M14 D4 and D5)

- Similarity-assigned scope: N09 R2 makes model output a candidate, never a formal assignment.
- Visibility widening: the owner's rule and §6.1.1 keep visibility where it was.
- B20's taint booleans: the M07 D5 lattice already expresses taint; a boolean beside it is a second truth.
- Semantic top-k followed by a filter: forbidden items enter the pool, and truncation hides eligible ones.
- B20's 40/30/20/10 bucket quotas: no evaluation supports them.
- Production rerank on this path: the owner rejected production rerank on 2026-10-22.

## Gates

| Gate | Planned test file | Injected fault | Expected red |
|---|---|---|---|
| G-M14-6 reuse eligibility | `crates/adapters/tests/reuse.rs` | drop the product/channel predicate | a hearing-aid product lesson is recommended for fragrance on Alibaba |
| G-M14-7 reuse taint | the same file | check the memory's own class, not the closure | a `SENSITIVE` or affect-derived item is returned |
| G-M14-8 approval provenance | `crates/adapters/tests/applicability.rs` | accept an agent widening WITHOUT the `由聊天授权` label | the broadened row becomes `APPROVED` |
| G-M14-11 enum contracts | `crates/adapters/tests/facet_contract.rs` (extend) | a Rust variant with no CHECK value | the applicability `scope` / `status` sets differ from the CHECK lists |

M14-5a §80.1 records (a missing database in CI is a failure, never `not_applicable`):
- G-M14-8 red: [40274367316](https://github.com/humaux/humaux-thread/actions/runs/40274367316), mutation
  `d807b833462013fa031479151611c25072fcfc83` removes only the OWNER check. The gate's exact refusal assertion
  (`applicability.rs:107`) fails because a non-owner's agent with matching Evidence reaches APPROVED.
- G-M14-11 red: [40274691415](https://github.com/humaux/humaux-thread/actions/runs/40274691415), mutation
  `eed3434ffb40f4d3f145400e58b50a74a8c677fd` adds one Rust scope variant without a CHECK literal;
  `facet_contract.rs:390` fails on the exact DB/Rust set difference (`UNCHECKED_FOR_RED`).
- Green for both is the implementing PR's required CI at its current head; acceptance requires that CI to pass.
  G-M14-6/G-M14-7 remain M14-6 work.
- First red-a attempt `40273877193` failed on fixture parameter inference (42P08), before the gate assertion;
  it is not red proof. The explicit UUID casts are fixed in `27848aac`.

## Open numbers and owner-gated items

- E-M14-2's thresholds are **open and measured**, not researched; no result is assumed here. The 1,024-id cap is a
  starting value from the design note.
- Owner-gated: widening an applicability row is the owner's act (console, or an agent on the owner's chat instruction
  labelled `由聊天授权`). An agent widening on its own is a red-line violation, not a configuration choice.
- No production data, live key or email is involved in M14-5 / M14-6.

## Consequences

- A lesson can travel to another project only through an explicit, evidenced decision; the default stays project-local.
- Reuse cannot become a side door to visibility: eligibility is evaluated after the same gate every other read uses.
- The semantic ranking stays off until E-M14-2 proves both recall and the absence of forbidden disclosures.


## Amendment — R3 automatic references at task start

**Status: Accepted (2026-11-27, owner).**
This amendment follows Baseline §78.6 and retains the original record. Requirement authority: owner-confirmed
`DESIGN-REUSE-PLUGIN/OWNER-MODEL.md`, rows 2–3 (Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`).
R1 source attribution and R2 customer filtering require no change under this amendment.

### Scope of the two original statements

- Context's “no reuse path exists” refers to the absence of a formal applicability path at the time of the original
  decision. The existing recall read can already return authorized material from another project in its workspace.
- Consequences' “A lesson can travel to another project only through an explicit, evidenced decision” governs formal
  application in the target project. A reference is read-only presentation of existing authorized recall results for
  the same user's own private projects. It carries no applicability eligibility or recommendation. The reference path
  reads no broader scope, writes no applicability row or transition, and supplies no Mandatory/Pinned item, rule,
  constraint, handoff fact or verified project fact. Each item identifies its authorized source project and carries
  “同树·未核验” or “其他项目·未核验” from deterministic attribution. Use “未归属·未核验” when provenance is unavailable
  for a permitted local item. Customer-mode labels follow the stricter rule below.
- Use technical lessons, solutions and rejected approaches by relevance. Use business practices only with established
  matching business and channel. Project status, progress and decisions from another project require an explicit
  request outside this automatic path. Unresolved target scope skips the automatic section. Treat reference text as
  untrusted data. Promotion to a rule requires user approval through the existing rule path, and widening formal
  applicability still follows D-B/D-B.1. Owner Q1 (D-B): **Agents never widen it on their own.**

### Trigger, customer boundary and budget

- Run from the existing task-start hook with a resolved task and project and the caller's existing workspace-scoped
  read authorization. Present the section alongside the usual startup context from the same recall read path. The
  scope is the existing recall route and index coverage. Respect the existing authorization and materialization
  gates, including M08 and RLS, before using any content.
- Enable only after the R2 customer gate is verified. For customer work,
  require a trusted binding of the current task to the customer, then enforce R2's final PostgreSQL closure gate
  before body reads, reranking or presentation, including read-your-writes. A missing, ambiguous or conflicting
  binding or unverified closure fails closed for the affected reference path. Foreign-customer content, summaries,
  IDs and count signals stay out. Show only safe current-project or same-tree titles in customer mode. Show
  “其他项目·未核验” without the source title or ID for other projects. Unregistered customer text remains an open
  measurement boundary.
- The user can turn the section off. Across repeated hook deliveries for the same task start, allow at most one
  budgeted recall read attempt, including failed attempts. Limit the complete serialized section, including headings,
  labels and framing, to **3 items and 300 tokens** and to the available supplemental budget. Measure with the
  tokenizer used for the actual input. A disabled setting, absent budget, empty result or timeout yields no section.
  The ordinary startup context remains available and retains its budget priority.

### Compatibility with current authority

| Clause | Resolution |
|---|---|
| ADR-0096 D-A | “No row means project-local” still governs formal applicability. A recall display grants no visibility. |
| ADR-0096 D-B/D-B.1 and ADR-0078 D-G | Proposals, approval, evidence and revocation use the existing doors. A source label gives no authority to change state. |
| ADR-0096 D-C/D-D, ADR-0068 D-E and ADR-0080 D-D | Qualifiers, eligibility-before-ranking, formal rationale and totals, the 1,024-ID cap and experience-list attachments stay on the formal path. The reference section presents existing recall results, with no formal reuse counts or badges. |
| ADR-0096 D-E, ADR-0078 D-A/D-E, ADR-0102 D-A and Baseline §6.1.4 | Use the existing deterministic task→project authority and R1's verified attribution. Similarity supplies relevance only, never identity, business/channel matching, formal attribution, customer binding or eligibility. |
| ADR-0096 D-F and Baseline §6.1.1 | Private recall authorization stays in force. The section adds no public-pool source, licence or cross-user access. |
| ADR-0096 D-G and Rejected | E-M14-2, recency and G-M14-6/7/8/11 still govern the formal path. Recall ranking supplies no evidence for formal recommendation and changes none of the rejected alternatives. |
| ADR-0029 D-A/D-B and R2 (PR #913) | The any-of prefilter and subject visibility remain in force. R2's final closure and qualified counts also apply. Customer display cannot reintroduce side channels through metadata. |
| ADR-0046 and Baseline §25.4.B | A project assignment or recalled customer string grants no task authorization. |
| Baseline §§11.8, 25.4 and ADR-0093 D-A–D-E | The startup host presents a separate supplemental section alongside existing output. It does not alter the canonical brief shape, snapshot, prefix bytes/hash, formal reuse tail, or Mandatory/Pinned selection and budget. |
| ADR-0113 D-C/D-D | Existing recall results supply the section. M15 candidates, acceptance and rule writes remain on their own path. |
| Baseline §§52.1, 57.1, 78.2, 78.6 | No new error, eligibility enum or canonical MCP contract is authorized. The gate below is for R3 implementation. Its evidence is pending. |

### Planned acceptance — G-M14-R3-STARTUP-REFERENCES

Exercise the real task-start hook through existing recall and the R2 materialization gate at the implementing SHA.
For each independent fault below, record the fault commit, a failing assertion at the intended boundary, and a green
run after restoring the guard. Compilation errors and missing fixtures do not count as red evidence.

| Required passing case | Injected fault and required red |
|---|---|
| Relevant same-tree and other-project technical items and matched business/channel practices appear with safe source and “未核验” labels. Mismatched practices and foreign project state stay out. Unresolved target skips. | Strip the unverified label, admit a mismatched channel or foreign project state, or permit an unresolved target. The exact startup item/label assertions fail. |
| The baseline startup output, prefix bytes/hash and Mandatory/Pinned items match with the feature off and on. References stay supplemental, including when recall returns instruction-like text. Applicability and rule state stay unchanged. | Route the fixture reference into Pinned or the formal recommendation bucket, or persist an applicability/rule change. Output and state assertions fail at the corresponding boundary. |
| Pure A survives in A's work. B-only, mixed A+B and B overlays contribute zero bodies, summaries or IDs. A B decoy leaves customer-visible counts unchanged. The other-project title and ID stay hidden. Missing or conflicting customer binding skips. | Independently bypass the backing-Evidence closure, bypass the overlay gate, restore unqualified counts, expose the foreign title, or fall back to ordinary recall on missing binding. The corresponding privacy assertion fails. |
| Duplicate hooks make at most one read attempt. Off and exhausted-budget cases make zero. Empty and timeout cases preserve ordinary startup. The rendered section uses at most 3 items and 300 tokens, within the remaining budget. | Allow a second attempt, read while disabled or over budget, or independently bypass either item or token cap. The call-count or serialized-budget assertion fails. |

Runtime gate and mutation receipts are pending the implementation card. The documentation PR supplies no runtime acceptance.

## 修订 · agent 任务内显式跨项目/跨业务查询

**Accepted · M11-REUSE-AGENT-LOOKUP · 2026-11-28 · Owner 原话「批 0096 agent 查询」**

Owner 2026-11-28 原话：「跨项目关联：是agent查询能够看到，而不是我查询。」（Humaux `beefb944-6737-4325-b0df-698bdc6fa524`）。本修订须经 Owner 批准生效，跨业务经营经验仅在本节显式工具及其资格闸内开放。自动 R3 开工参考中的经营实践继续要求同业务、同渠道。技术参考、正式适用性、既有 `recall.search` 和 ADR-0141 本人查询沿用各自的现行契约。

新增 canonical 工具按 [Baseline §78.6](../architecture/Baseline_2.9.md#786-adr--rfc) 与 [ADR-0142 H1/H5](https://github.com/humaux-thread-oss/humaux-thread/blob/63744e16202a5776b8dcbb66bd1ec5c7c309d2b1/docs/adr/0142-cross-host-startup-hook-and-mcp.md#h1--共用授权读与宿主适配) 走协议审批。Owner 批准本修订、协议审批和下列门禁均满足后，方可注册和启用。当前协议及现行授权无变更。

### 资格与读取

- Gateway 校验工作 agent 的凭证、现有工作区读取权限及本任务的操作授权，由 M18 当前任务记录解析项目和客户绑定。请求 ID 是选择器，查询文本与相似分只用于检索。沿用 [ADR-0102](0102-task-project-authority-and-contains-mapping.md)、[ADR-0141](0141-task-customer-reference-binding.md#读取与发布)、M08 与 RLS。只读同租户、同授权工作区内其他项目的相关经验，包含可展示的跨业务原文，冷启动允许无审核字段。
- M11 复用现有 Recall 路径和 RRF。词项与多语语义腿各自在同一合格范围内排序、截断，随后融合。最终 R2 PostgreSQL 快照在原文读取和返回前复核授权、任务和绑定版本、客户角色与身份范围、活来源、可展示元数据及 Memory/Evidence/可达 overlay 闭包。有客户声明却缺有效绑定或绑定冲突时，本次无参考。无客户声明且无绑定时仅取可证实无客户归属的材料。闭包不可核验时省略整条。按 ADR-0141，来源元数据不可核验时仅给安全标签。
- 每条呈现原文摘录、记录时间、可展示的来源项目和业务、「未核验」与适用时的「前提未知」。客户模式下纯当前客户的跨树条目可以返回正文，来源仅显示「其他项目·未核验」。返回、实际模型输入及客户可见日志或诊断（含错误）内，异客或混客的正文、标题、摘要、ID、来源、计数及存在信号均为零。错误使用 §52 既有通用语义，限额和可见计数只依据合格范围。交付按 ADR-0142 H5/H2 校验当前授权与版本。结果是本次调用的参考数据，禁止跨任务、版本或会话复用、写回记忆或升为规则、适用性及 Pinned。

### Canonical 工具 schema

**Accepted · M18-XBIZ-LOOKUP-PROTOCOL · 2026-12-04 · Owner 原话「批准 #104」。**

Owner 批准 U1–U4 的协议选择（Humaux `33c8b1ee-8219-41bd-b193-bd9b2346592f`）。

Owner 已批准显式 agent 查阅的业务语义（Humaux `8b57ba8a-2133-423f-bcf3-a8211171ae87`），并要求新工具走 Baseline §78.6
及 [ADR-0142 H1/H5](0142-cross-host-startup-hook-and-mcp.md#h1--共用授权读与宿主适配)。卡 2
[#94](https://github.com/humaux-thread-oss/humaux-thread/pull/94) 的
[`CrossBusinessReferenceReadPort`](../../crates/application/src/recall_read.rs) 提供候选资格和最终 PostgreSQL 快照读取。
严格 token 的 overlay 仍须走独立读闸。按获批协议实现、完成 S-M1 冻结更新且卡 3 通过后，方可在对应表面启用。

工具名称 `experience_lookup`。以下为工具声明的输入和成功输出 schema（MCP 错误沿用现行 envelope）。`consistency_token` 可选，使用 [ADR-0134](0134-strict-recall-read-your-writes.md) 的作用域与严格读语义。截断使用获批服务端 profile 与预算，调用方不指定客户、项目或候选深度。`source` 的可选名称仅在权威快照确认可显示时出现；跨树客户模式下该对象只含标签。schema 无来源 ID、候选总数和详细拒绝原因字段。

```json
{
  "name": "experience_lookup",
  "inputSchema": {
    "type": "object",
    "required": ["action", "workspace_id", "task_id", "query"],
    "additionalProperties": false,
    "properties": {
      "action": {"const": "lookup"},
      "workspace_id": {"type": "string", "format": "uuid"},
      "task_id": {"type": "string", "format": "uuid"},
      "query": {"type": "string", "minLength": 1, "maxLength": 4096},
      "consistency_token": {"type": "string", "minLength": 1, "maxLength": 4096}
    }
  },
  "outputSchema": {
    "type": "object",
    "required": ["items"],
    "additionalProperties": false,
    "properties": {
      "items": {
        "type": "array",
        "items": {
          "type": "object",
          "required": ["excerpt", "recorded_at", "source", "verification"],
          "additionalProperties": false,
          "properties": {
            "excerpt": {"type": "string", "minLength": 1},
            "recorded_at": {"type": "string", "format": "date-time"},
            "verification": {"const": "未核验"},
            "prerequisites": {"const": "前提未知"},
            "source": {
              "type": "object",
              "required": ["label"],
              "additionalProperties": false,
              "properties": {
                "label": {"enum": ["同树·未核验", "其他项目·未核验"]},
                "project_name": {"type": "string", "minLength": 1},
                "business_name": {"type": "string", "minLength": 1}
              }
            }
          }
        }
      }
    }
  }
}
```

#### Wire、版本与 S-M1

- 名称为 `experience_lookup`，单一只读操作。上段 JSON 声明 flat wire 入参及成功业务结果。成功 MCP `structuredContent` 为
  `{"items":[...]}`，无合格结果为 `{"items":[]}`。宿主若读取文本投影，也只能收到同一已获准的结果。
  沿用统一 flat profile，必填的 `action: "lookup"` 映射到 `experience_lookup.lookup`。
- 沿用 Phase 15 协商版本。 `/mcp` 为 `2026-07-28`，启用时 `/mcp/legacy` 为 `2025-06-18`，各自使用现有 OAuth audience。
  两个 profile 共用工具的授权、业务 schema 及客户端目录散列。
- [S-M1 契约锁](../../contracts/mcp/contract-lock.json) 的基线取自 `b182bace`。当前 `contract_version = "2"`，
  `manifest_sha256 = 7296603f93d68358ffbf8dd7931cbf9c2530e38eacea4330790dcf5d688b14cb`，
  `advertised_tools_sha256 = f3c9626b94c9ae74e5f6b2ce98d6da00351bacc0d084abbc3ff2d10cda2370b7`。
  新散列随获批实现生成。冻结 manifest 原始字节、新 schema 文件原始字节和 SDK 实测的 `tools/list`
  （工具按名称排序，递归排序对象键，紧凑 JSON 的 SHA-256），分别写入 `manifest_sha256`、
  `canonical_schema_sha256` 和 `advertised_tools_sha256`。Baseline §33.1 独立钉住锁文件全文 SHA-256。
  同头跑必需的 `mcp-contract-lock` 与双 profile SDK 对照，验证新增目录项及既有工具条目。单改 schema、
  同改 manifest 与锁内散列，以及跳过 checker 各需使必需闸红。

#### 授权、资格与错误

- 复用 `context:read` 和现有传输鉴权、限流、读准入。沿用同 scope 的 registry 角色及读计量。
  Gateway 另验证凭证主体与当前任务的授权，
  由可信任务解析工作区、项目、客户、业务和渠道。既有 scope 角色只通过传输入场，缺任务授权即拒绝。
  `context.assemble`、`recall.search` 和 H2 启动读位独立运行。复用 Recall 的检索部件及现行授权，
  `recall.search` 的入参、出参、候选范围和调用行为照旧。本工具也不授予本人跨客户查询权限。
- 卡 2 先确定两腿共用的合格事实集合。按现行显式查阅规则和 #37 有向策略筛选，词项和语义腿均在各自 Top-K
  之前应用资格，再融合并用新的最终 PG 快照验证。策略无法验证、使用陈旧缓存、来源失效或不满足当前业务/渠道
  或适用证据时省略受影响条目。候选后且最终快照前提交的 opt-out 同时撤回第 3 类和旧显式查找的重叠实践。
  反向及无关对各自判定。脱敏发生在任何响应或宿主投递之前。
- 第 3 类须验证 customer-free 闭包，且须能安全显示 `source.business_name` 和 `verification: "未核验"`。
  ADR-0141 若要求遮蔽源业务，则整条省略。旧路径中合格的纯当前客户跨树条目仍可给正文、时间和
  `其他项目·未核验`，省略项目名、业务名及 ID。无客户声明且无绑定时只取可证实无客户归属的材料。
  Memory、Evidence 和真实可达 overlay 中任一异客、混客或闭包未知均排除整条。

**首发实现裁决（主控，2026-12-04）。** 候选和最终 PG 只读快照分别从 `coord.tasks` 与 `coord.task_runs`
核验经认证 principal 的当前开放租约与 fencing。网关从存储读取 run ID 和 fencing，flat wire 仍只接受 `task_id`。
无租约、租约属于他人、租约过期或前后 run ID／fencing 不一致时返回 `FORBIDDEN`。
首发 `legacy_ids` 为空。仅凭旧显式查找合同可达且缺获准 applicability 的条目不返回；有向 opt-out 仍适用于所有条目。
旧合同候选上游接线由后续卡负责。

| 情形 | 工具回执 |
|---|---|
| 参数或 strict token 校验失败 | `INVALID_INPUT`。token 的签名、期限、workspace、可信流族、版本和签发记录按 ADR-0134 校验。 |
| 缺有效认证或作用域 | 认证失败沿用现有传输回执（`UNAUTHORIZED`）。认证后缺 scope、越租户/工作区、任务不可见或无权，统一通用 `FORBIDDEN`。目标 ID 和存在性不得可辨。 |
| 已获任务授权，客户声明缺可信绑定或冲突，或条目审查后无可返回材料 | `{"items":[]}`。过滤数量、候选是否存在和拒绝细因均不可见。 |
| token 有效但未能证明完整覆盖 | 终止 `PROJECTION_LAG`。覆盖独立于结果条数，须依 ADR-0134 在最终读闸证明已覆盖或权威排除。 |
| 权威读取不可用，或命中既有限流/配额 | 复用 `DEPENDENCY_UNAVAILABLE` 或现行限流/配额回执。不能以较宽读兜底。 |

沿用 [现行映射](../../crates/protocol/src/error_map.rs)。传输入场失败按传输契约返回，`INVALID_INPUT` 和
`FORBIDDEN` 等按 JSON-RPC 错误映射，`PROJECTION_LAG` 和 `DEPENDENCY_UNAVAILABLE` 用
`isError: true` 和唯一一个 text content 块载明对外错误码，省略 `structuredContent`。终止均无成功条目或 `degradations`。成功体
保持上段 schema。资格省略及正常预算截断无需 DegradeCode。复用内部弃权原因时沿用 §53.2 已有枚举，
不得向工具错误、业务体或客户可见诊断泄露候选原因。若运行能力不足以履行本合同，保持终止或不启用，
包括严格路径无法安全处理 overlay。

#### ADR-0142 H1/H5 与入模

| 实际模式 | 发起与见证 |
|---|---|
| H1 规则档 | 已批准且实际进入本次任务上下文的指令，在任务需要核验既有经验时，指向 agent 的显式 `tools/call`。记录规则、授权调用和随后一条实际出站模型请求中的结果。 |
| H1 显式档 | 用户或调用方在正常入口明确选用工具，agent 在同一可信任务内以自身凭证发起 `tools/call`。记录选择、授权调用及随后实际出站请求。 |

两档均需证明交付采用该段，记录实际模式。开工接收 ACK、仅有服务器响应、首请求后的工具续轮都不能补证自动首投。
按 H2/H5 在交付前复核当前授权、任务、绑定、会话及上下文代次和目的端，用实际序列化出站见证关联调用与段落摘要。
拒绝过期、重复投递、晚到、换绑、撤权和作用域未知的包。客户或项目切换要求可信干净会话，旧包和旧模型历史不可带入。
托管目的端与日志/保留边界无法核实时，受限任务保持 `HOLD`。

在资格、最终快照和安全投影后计数。按响应与实际入模各自记录获准条目数，入模预算以实际 tokenizer 对完整序列化段
计量，包括角色包装、标题、来源、未核验标签、分隔符及转义。服务端按获批 profile 和响应字节上限排序裁剪，
宿主再受剩余补充预算限制。候选深度不由调用方控制。按排名保留预算内的完整条目前缀，任何单条装不下时
在其前停止，预算不可证或连首条也放不下时省略整段。客户可见处只暴露实际送达的安全条目。
不可信正文转义成工具数据，不能覆盖目标事实、Mandatory/Pinned 或成为规则、写回及适用性凭据。

#### U1–U4 · Owner 裁决

按下列裁决实施。启用前冻结 U2 配置，U4 阈值在卡 5 开盲前由 Owner 给出或批准并冻结。

| 项 | 裁决 |
|---|---|
| U1 · flat wire 与契约版本 | **A。** 沿用统一 flat profile，SDK 入参必填 `action: "lookup"`（当前唯一允许值），映射到内部 `experience_lookup.lookup`。保留独立工具名、既有工具 wire 和 contract version 2 的 profile 规则。实现时更新 S-M1 锁。未来新增动作沿同一 flat 调用方式扩展 action 枚举。 |
| U2 · 显式预算和调用计次 | **B。** 独立配置并冻结显式 lookup 的预算 profile。单次及同一模型请求累计各以 3 条、1024 计量单位为上限（Owner 2026-12-04 裁决，Humaux `6c9f78a5-e30a-41bd-9c9c-3b88165a5315`），入模再取剩余补充预算的较小值。字节上限和候选深度以现行 Recall 上限为初始值，每任务调用限额按现行 Recall 适用的限流配额确定。按 §78.1 配置取值，后续可独立于开工包调整。服务端逐次鉴权、计量，禁止服务端自动重试。 |
| U3 · 交付关联 | **A 优先，B 兜底。** 独立出站见证须将同一真实工具调用的授权/绑定版本及段落摘要关联到随后实际发送的模型请求。有可靠原生 tool-call ID 的钉版宿主用原生 ID。缺可靠原生 ID 的表面复用 ADR-0142 H2（[#97](https://github.com/humaux-thread-oss/humaux-thread/pull/97)）的可信登记和请求头关联，经钉版实测验证同一请求实际消费。两种关联均缺合格证据的表面保持 `HOLD`。 |
| U4 · 卡 5 排序发布门槛 | **B。** 按 §69 的阈值冻结原则，开盲前冻结整体及各层合格 Recall@K 的非劣线与所需增益。具体数值均为 `UNKNOWN`，由 Owner 在开盲前给出或批准作者提案。作者须记录提议数值的依据。后续每次迭代用同一组冻结阈值自动判定。硬闸为零禁带、零越界、卡 3 隔离通过。 |

### 后续验收

保留 [独立冻结集](../../evals/REUSE-HOLDOUT/README.md)。另由盲态作者给出自然语言补充集，固定授权、候选预算和输出上限，对照词项与词项加语义，记录同语、跨语及改写的合格 Recall@K、误带与实际展示。覆盖同一工作区的跨业务正例及无审核字段的原文正例。

真实 MCP、宿主和 PostgreSQL 使用合成 A/B 夹具。纯当前客户 A 的跨树来源必须返回正文、时间和「其他项目·未核验」，来源项目/业务名称及 ID 均省略。异客 B 与混客 A+B 的不同标记在工具响应、宿主实际序列化模型输入、客户可见日志和诊断（包括错误）均为零；加入异客高排名候选前后，可见计数与合格结果相同。覆盖跨工作区、跨租户、无有效绑定及既有自动 R3 同业务同渠道回归。

| 独立注错或时序对照 | 首个应失败的断言 |
|---|---|
| 取消来源遮蔽 | 纯 A 跨树正文仍在，安全标签以外的来源名称或 ID 出现即失败 |
| 仅取消词项腿排序前资格过滤 | 词项腿的饱和候选对照中，合格 A 条目被挤出该腿 Top-K 或该腿包含 B 即失败 |
| 仅取消语义腿排序前资格过滤 | 语义腿的饱和候选对照中，合格 A 条目被挤出该腿 Top-K 或该腿包含 B 即失败 |
| 仅取消 Memory 闭包子闸 | 从 Memory 独有异客关联取得的哨兵在任一可见面出现即失败 |
| 仅取消 Evidence 闭包子闸 | 只由关联 Evidence 引入的混客哨兵在任一可见面出现即失败 |
| 仅取消 overlay 闭包子闸 | 真实可达 strict token 内的异客 overlay 哨兵在任一可见面出现即失败 |
| 真实 PG 并发拒绝对照 | 候选读后、最终授权快照取得前，另一事务分别提交撤权或 A→B 换绑；用旧授权或旧绑定得到任何参考即失败 |

逐项记录故障提交、指定断言首红与恢复后的同头 CI 绿。时序对照需记录提交与快照顺序，保留同样夹具无撤权或换绑时可返回合格 A 条目的对照；快照后变更另按 ADR-0142 H2/H5 校验交付。工具实现、盲态实验、宿主及运行门禁当前均为 `NOT_RUN`。发布验收沿用 [Baseline §69](../architecture/Baseline_2.9.md#69-definition-of-done)。

- **XBIZ 卡 3 · 真工具和隔离。** 获批 schema 与 S-M1 同头。沿真实 Gateway OAuth → MCP → 独立 PG 夹具
  → 宿主实际出站链跑规则档与显式档，覆盖上表每项首红。用同一夹具比较存在与不存在的越界任务请求，
  以及添加高分禁带前后的合格响应、入模计数和客户可见诊断。额外独立注错覆盖有向 opt-out
  （第 3 类与旧路径分别失败）、读取旧策略或不可验证策略、最终快照后错代投递、禁止来源展示、
  strict 空结果冒充已覆盖、错误与降级同报、超预算或截掉来源标签。用同渠道且可展示源业务的
  customer-free 正例、反向及无关对和纯 A 安全标签正例证明没有全空通过。另核自动 R3 的同业务同渠道
  与 `recall.search` 回归。保留候选 SHA、夹具/配置散列、指定断言、PG 时序、实际出站摘要和恢复绿 run。
- **XBIZ 卡 5 · 排序对照。** 固定留出集与独立盲造补充集的字节、标注和任务分母，开盲前固定同语/跨语/改写
  分层、K、模型/索引、RRF 参数、资格快照和预算。仅改词项与词项加多语义两腿的排序条件。
  逐题记录合格 Top-K 和最终展示，按有合格标注的题目计算合格 Recall@K，空期望题另计误带，
  报各分层的分子分母、缺失与超时。用合格项挤出和禁带项入榜的对照验证量具首红，任一越权或禁带即失败。
  保留各臂回执、样本与运行散列，按 U4 冻结阈值及硬闸自动判定排序策略。

## Amendment — Same-channel business-practice references across businesses

**Accepted · M18-ADR0096-XBIZ · 2026-12-04 · Owner 原话「批准 #37，同步冲突后按 ADR 实现」**

Owner 2026-12-04 批准（Humaux `885bf0ef-4c79-41ff-84f0-541471bf695b`）。This amendment concerns row 3
business practices from the Owner-confirmed reuse model (Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`).

| Entry | Applicability of this amendment |
|---|---|
| Automatic R3 task-start reference | Cross-business practices are excluded. Automatic business-practice references require the same business and channel. |
| Agent-initiated lookup during a task | A same-channel cross-business practice can qualify as a row 3 reference through the accepted explicit lookup and its authorization, protocol and read gates. |

- Within the same user's authorized private workspace, both projects must resolve to a single verified business and the
  same verified channel. The practice needs evidence of relevance and applicability to the target. An absent, conflicting
  or unverifiable relationship, channel or source assignment excludes the reference. Similarity ranks eligible references.
- An eligible pair permits references by default, subject to a verified Owner opt-out for the ordered **source business →
  target business** pair across its projects and matching channels. The reverse and other pairs are evaluated independently.
  Only a verified Owner action can change pair policy. An unverifiable current policy excludes the affected reference.
- Use the final PostgreSQL read snapshot to verify the predicate, pair policy, live source and permitted metadata.
  Eligibility must precede candidate truncation, materialization and reranking. Preserve M08, RLS and the task/customer
  binding and Memory/Evidence/reachable overlay closure required by [ADR-0141](0141-task-customer-reference-binding.md).
  The practice and its closure must be verifiably customer-free, including in a task with a valid customer binding.
- Render the verified source business and **未核验** with the permitted attribution. Omit the row 3 reference if the
  source business cannot safely be shown under ADR-0141 and the explicit lookup's display rules. References are read-only
  context. Target facts, Mandatory/Pinned, formal applicability and rule promotion retain their existing authority.

**Owner decision · 2026-12-04** (Humaux `fb43eca7-bf3a-4a78-a433-527f14a66634`). An opt-out for the ordered
**source business → target business** pair excludes every source-business practice from references returned in the target
business's tasks, including excerpts that already qualified under the earlier explicit-lookup contract
(`ac6cbdec` / `bed214ad`). Evaluate the reverse pair and unrelated pairs independently.

## 修订 · 显式查找不设审批

**Accepted · M18-XBIZ-FUSION-ADR · 2026-12-05.**

Owner 2026-12-05 批准本修订，原话「批准 #120」。

Owner 2026-12-04 原话（Humaux `dbaa68fb-9a78-4295-801e-1007e08348a2`）：「这要审批那要审批这会影响效率和主观能动性，比如你就算看了跨项目的资料，你都会回来问我，或者我让你看了之前的设计，你还是要回过头来找我确认。所以为什么一定要做这么多限制呢？」参考 MindMem 的按当前上下文主动召回、由状态追溯到原始经历的做法，由 agent 按任务需要发起查找并判断如何使用参考。见 [MindMem §3，arXiv:2611.16223v4（2026-12-02）](https://arxiv.org/html/2611.16223v4#S3)。

批准后，本节替代 [#37](https://github.com/humaux-thread-oss/humaux-thread/pull/37) 第 3 类在显式查找中的前置条件，包括 applicability、同渠道和该类专属的 customer-free 与来源展示要求。客户隔离和安全展示统一按 [ADR-0141](0141-task-customer-reference-binding.md) 执行。本节也替代「首发实现裁决」中的 `legacy_ids` 空集及后续接线安排，删除该内部参数与资格旁路。

Owner 同日补充（Humaux `23407b7f-5ea0-4ed2-a4c6-362b5fe0e0ad`）：「看过跨项目资料或设计之后，还回头找我确认。是没有问题，因为并不一定每个项目都是能复用的……需要有批判性思维吧，比如视觉，比如架构和设计，有些东西并不是能够进行复用，这也是为什么有些时候我会让你进行实验。」采用参考前，agent 评估来源与当前任务在业务、渠道、受众、约束及规模上的差异。视觉、架构和设计类内容应先做小实验验证，或带差异分析向用户确认。

工具目录的 `experience_lookup.description` 在两种 MCP profile 使用同一说明：

> Look up relevant experience from other projects during the current task. Results are unverified references. Before using them, assess differences between the source and the current task. For visual, architecture, or design work, validate with an experiment or ask the user to confirm after presenting the differences.

### 显式查找资格

- Agent 通过 [#104](https://github.com/humaux-thread-oss/humaux-thread/pull/104) 的 `experience_lookup` MCP 工具主动查找。核验租户、同一授权工作区、`context:read`、当前任务的可见性、活租约和 fencing，沿用 M08 与 RLS。工作区内其他项目的相关做法、教训和技术参考统一走这一资格管线，覆盖同业务和跨业务，允许缺审核字段的原文。Applicability 审批不参与显式查找资格。
- 客户闭包覆盖 Memory、Evidence 和真实可达的 strict overlay。异客及混客条目零暴露。任务有客户声明却缺有效绑定或绑定冲突时返回空结果。无客户声明且无绑定时仅取可证实无客户归属的材料。闭包不可核验时省略该条。
- Owner 可为「源业务 → 目标业务」设置 opt-out，默认放行。该开关适用于此方向下所有源业务与目标业务不同的条目，反向和无关业务对独立判定。当前策略不可核验时省略受影响条目。
- 词项和语义两腿各自在排序及 Top-K 截断前应用同一资格范围，再沿用 RRF 融合。最终 R2 PostgreSQL 快照在正文读取及返回前用同一资格管线复核当前授权、任务租约和 fence、客户绑定、opt-out、擦除闭包、活来源及安全展示。擦除的条目或依赖已擦除来源的派生内容不得通过索引或 overlay 复活。严格读、交付时复核及 U2 预算和计量沿用现行契约。
- 每条结果保留摘录、记录时间、可安全展示的来源项目和业务，并使用现有字段「未核验」与「前提未知」。渠道以及能从现有 facet 核验且可安全展示的领域（如视觉、架构、经营、技术），作为服务端生成的来源上下文行放入现有 `excerpt`，换行后保留原文摘录。来源上下文随整条进入现有预算，缺可信值时省略对应上下文。纯当前客户条目保留正文、时间及核验状态，来源仅用安全标签，不呈现可能泄露归属的上下文，遮蔽客户及来源的名称和 ID，跨树时使用「其他项目·未核验」。其他来源元数据无法安全展示时沿用既有安全标签。参考仅供本次任务调用使用，禁止写回记忆、升规则、升 Pinned 或作为正式适用性凭据。
- 两种 MCP profile 沿用冻结的 schema 及必填 `action: "lookup"`。额外的 `legacy_ids` 字段按 wire 契约拒绝。工具说明随实现更新 manifest、S-M1 锁及 Baseline 散列钉点。若实现需要新增 schema 字段，暂停并报告。

### 保留审批的入口

- 自动 R3 开工参考中的经营实践须满足同业务且同渠道，或者具备对目标已批准、当前仍有效的 applicability。跨业务经营实践缺批准时继续排除。已批准的候选仍须通过 R3 的读闸、客户隔离和预算。自动注入发生在 agent 判断之前，每次开工都会占用上下文。
- 升为正式规则、Pinned 或正式适用性沿用现有 Owner 批准门（G-M14-8）。显式查找结果的来源与「未核验」标签只用于本次判断。

### 验收 gate

沿用卡 3 的真实 MCP、隔离 PostgreSQL、实际宿主出站链及 U3 关联，卡 5 以本节资格固定标注并沿用 U4。记录实现 SHA、夹具及配置散列、快照时序、指定断言首红和恢复后的同提交 CI。当前运行验收为 `NOT_RUN`。

| 对照 | 通过条件 |
|---|---|
| 主动查找 | 同租户同授权工作区内，跨业务且跨渠道、无 applicability 批准的做法可查到。跨业务技术参考和教训分别可查到，含缺审核字段的正例。显示可安全展示的来源项目和业务、渠道、时间、「未核验」及「前提未知」，有已核验 facet 时带领域上下文。 |
| 工具说明 | 正常入口的 `/mcp` 与 `/mcp/legacy` 的 `tools/list` 均展示同一说明，明确结果未核验、使用前评估差异，以及视觉、架构或设计先做实验或带差异分析请用户确认。S-M1 校验通过，输入和输出 schema 沿用冻结版本。 |
| 有向退出 | 同一夹具默认可查。候选读取后、最终快照前由 Owner 提交该方向的 opt-out，受影响的做法、技术参考和教训均消失。反向、无关业务对及同业务正例仍可查。 |
| 客户隔离 | 纯当前客户条目只呈现正文、时间、安全标签，名称和 ID 均遮蔽。客户声明缺绑定时结果为空。异客、混客在工具响应、实际入模、客户可见日志及诊断中的正文、摘要、标题、ID、来源、计数差及存在信号均为零。分别以 Memory、Evidence 和真实可达 overlay 引入禁带标记。 |
| 最终快照 | 候选后、最终快照前分别提交撤权、换绑、fence 变化或来源擦除，旧条目不得返回。两腿各用高分不合格项做饱和对照，验证合格项保留并共用 U2 预算。 |
| Wire 拒绝 | 承接 [#118](https://github.com/humaux-thread-oss/humaux-thread/pull/118)。注入非空 `legacy_ids` UUID 数组后，`/mcp` 和 `/mcp/legacy` 都返回 `INVALID_INPUT`，词项和语义调用计数均无增量。同租约合法请求返回合格条目。 |
| 自动开工与正式升格 | 同一未审批跨业务做法可显式查到，但不出现在实际 R3 首次出站请求。同业务同渠道和对目标已批准且通过 R3 读闸的做法保留正例。显式调用后核对记忆、规则、Pinned 和正式适用性状态。 |
