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

### Proposed canonical 工具 schema

提议名称 `experience_lookup`。以下为工具声明的输入和成功输出 schema（MCP 错误沿用现行 envelope）。`consistency_token` 可选，使用 [ADR-0134](0134-strict-recall-read-your-writes.md) 的作用域与严格读语义。截断使用获批服务端 profile 与预算，调用方不指定客户、项目或候选深度。`source` 的可选名称仅在权威快照确认可显示时出现；跨树客户模式下该对象只含标签。schema 无来源 ID、候选总数和详细拒绝原因字段。

```json
{
  "name": "experience_lookup",
  "inputSchema": {
    "type": "object",
    "required": ["workspace_id", "task_id", "query"],
    "additionalProperties": false,
    "properties": {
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

**UNKNOWN.** The authority that distinguishes an overlapping row 3 practice from an ordinary explicit-lookup experience,
including how pair policy applies to an excerpt already eligible under the earlier lookup contract, is unspecified. The
earlier accepted lookup contract governs that case. The implementation card must resolve the overlap before enabling the
new row 3 reference behavior. Implementation, runtime acceptance and mutation receipts are `NOT_RUN`.
