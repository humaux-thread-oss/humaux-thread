# ADR-0141 — M18 任务客户绑定与开工参考

- 状态为 **Accepted**。Owner 于 2026-11-28 批准按 `APPROVE-WITH-CHANGES` 修订的设计。实施与运行验收留给后续卡。
- 评审原文为 `.orchestrator/cards/ADR0141-DESIGN-REVIEW/REVIEW.md`，SHA-256 为 `e3943a8a5912ffee160caa7ffd46353e1498676e4c57f1f852d4c06d983a0ef0`，评审基线为 `c609c2a0a1484b9b003832441a149792a121880d`。
- 依据为 Owner 第 5 类（Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`）、[ADR-0096 R3](0096-memory-applicability-and-cross-project-reuse.md#trigger-customer-boundary-and-budget) 与 [Baseline §78.6](../architecture/Baseline_2.9.md#786-adr--rfc)。现状详见 [DESIGN.md](../architecture/reuse-r3-binding/DESIGN.md)。

## 权威与写入

M18 为每个任务保存至多一条当前客户绑定。绑定包含 tenant、任务、确认时的项目、登记的客户主体及经确认的身份范围、授权证据和版本，使用带 tenant 的键校验端点。项目仍由 [ADR-0102 D-A](0102-task-project-authority-and-contains-mapping.md#d-a-one-writable-authority-one-mapping-transaction-note-d4) 的 `coord.tasks.project_id` 决定。客户登记仍由 Baseline §6.1.3 的 `private.subjects` 和 `private.subject_roles` 决定。现有任务保持无绑定，无正文或项目关系回填。[ADR-0046 D-B](0046-task-authorization-is-not-a-content-property.md) 继续约束指定 Memory 版本和用途。

目前没有可用的任务客户 Owner 确认入口。现行适用性函数拒绝 `OWNER_CONSOLE`，其 agent 路径依赖 API key 和 `AuthenticatedAgent` Evidence，均不能确认任务客户绑定。[0273 迁移第 102–115、132–136 行](../../migrations/0273_memory_applicability.sql#L102-L136)

M18 需新建唯一的 Owner 会话确认写门。OAuth consent 提供可复用组件，包括验证可信会话、同源与 CSRF 校验、签发和验证绑定会话的签名回执。M18 写门沿用 Baseline §73.6 的可信会话与 ADR-0096 D-B.1 的活跃 OWNER 和同租户授权证据约束，复用现有凭证机制。Agent 请求、Owner 名下 API key 与转述的聊天文字均不具备该确认权限。[会话与同源/CSRF 校验](../../bins/gateway/src/oauth_http.rs#L706-L732) · [回执签发](../../bins/gateway/src/oauth_http.rs#L613-L626) · [回执验证](../../bins/gateway/src/oauth_http.rs#L695-L704)

Owner 可按客户一次确认已展开的确切任务清单。逐项展示任务、项目、期望旧绑定、预期任务版本与绑定版本，并把这些字段、操作、tenant、目标客户及身份范围绑定到当前会话的签名回执。提交时逐项校验，向 Owner 显示冲突。校验失败或证据写入失败时整批拒绝，Owner 可核对更新后的清单再确认。可信的单客户子项目可预填，仍须确认确切任务。自动继承留待另行批准排他约束和移项授权。未确认的任务默认只取无客户材料，无法验证时略过参考段。

写入事务复核 Owner 的当前写权限、任务的当前项目、项目与工作区可见性、客户登记与角色，并校验完整回执、预期版本和旧绑定。绑定、换绑、撤销和移项共用 M18 任务行锁。写门在同一事务写入绑定、版本和授权证据并消费回执一次。任务与绑定版本单调递增，撤销后重绑同客户、移出再移回都不得复用旧版本。移项同事务撤销绑定，移回原项目须重新确认。

## 读取与发布

最终 R2 PostgreSQL 快照是读生效点。R3 在该快照复核任务与项目可见性、任务和绑定版本、客户角色、已确认身份范围、Memory 与 Evidence 闭包、可达 overlay 及可展示来源。来源若无法在同一快照验证，则仅显示不含项目名称或 ID 的标签。M08、RLS、R2 合格计数和 R3 预算继续生效。请求主体最多用于一致性校验。项目、查询正文、模型输出和召回投影均不能确认客户绑定。

别名按 R2 的登记链解析。即使合并根 ID 不变，异客并入、有效 CUSTOMER 角色变化或其他身份范围变化也须停用旧客户绑定，等待 Owner 重新确认。遇链失效、成环、冲突或闭包无法核验时略过参考段。有客户声明却无绑定时略过参考段。无绑定且无客户声明时使用 R2 无客户材料模式。

换绑、撤销、移项或身份范围变更先于最终快照提交时，结果中旧客户范围的参考必须为空。快照之后的变更约束后续读取。若后续另行承诺撤销后停止在途注入，发布端还须在注入边界复核版本。首版每次生成参考都新鲜校验，禁止跨任务、版本或会话复用已渲染参考。

## 自动输入与本人查询

验收覆盖整份自动工作输入及实际注入，包括普通 Context、Recent、参考段和持有真实 token 时可达的 overlay。异客正文、摘要、ID、标题、来源和注入均为零，客户可见计数以合格集合为准，并核对普通 Context 的索引可见量。高排名异客不得挤掉合格项，必要时在候选截断前限定合格集合。参考仅作为数据，保持规则、前缀、Mandatory/Pinned 与受保护状态等值。若验收需要改变普通 Context，须先就 ADR-0096 的前缀兼容要求另行裁决。未登记或未关联的客户文字仍为 UNKNOWN。

本人显式查询必须由可信人机入口验证当前用户会话及明确查询意图，在现有 ACL 内支持跨客户分页与汇总。保留的 `recall.search` 仅提供既有查询能力。可信本人入口及结果均不得被工作 agent 的自动链转用。

## Recent 严格读

当前的 Context 任务闸排除仅关联其他任务的 Evidence。同一任务已经接收的异客或混客 Evidence 仍可能出现在 MCP 的 `recent_evidence`。客户端是否在自动开工时携带严格读回执并将该字段注入模型，当前为 UNKNOWN。[任务范围与空客户语境](../../crates/adapters/src/read_materialize.rs#L1008-L1029) · [MCP 结果字段](../../bins/gateway/src/context.rs#L440-L445)

自动客户工作读取 Recent 时，须在同一 PostgreSQL 快照内验证严格读回执、可信任务与当前客户绑定。保留现行任务、作用域与可见性闸，复用 R2 闭包过滤 Evidence 及关联 Memory，先判定合格集合，再物化正文、计算计数和分配补充预算。绑定未证实时省略客户补充材料。

用合成双客户及真实严格读回执验收。指定当前客户任务时，分别确认仅关联异任务的 Evidence、同任务异客 Evidence 和混客 Evidence 整条省略，同时保留纯当前客户条目。断言 MCP 响应及真实自动入口交给模型的最终输入，覆盖预算分配、合格计数和实际注入。复核来源为 `.orchestrator/cards/ADR0141-DESIGN-REVIEW/RECENT-PATH.md`，SHA-256 为 `141617ed9f6b53d38f75b3a805c95dce0142b51c2fd57828a329317ef245ffd2`。

## 验收闸

实施卡用真实 Context、可信本人入口及 PostgreSQL 取得证据。覆盖跨租户、过期或重放回执、批量清单或版本不符、撤销重绑同客户、移出移回以及并发角色变化。以下注错逐项独立运行。

| 独立注错 | 必红断言 |
|---|---|
| 分别省略 Owner、同源/CSRF、会话或完整意图校验 | 非 Owner、无有效同源/CSRF 证明、跨会话或错配确认不得写绑定或证据 |
| 以请求决定客户、略过版本或合并校验 | 异客声明、陈旧确认、提交在最终快照前的移项/撤销及异客合并均不得产生旧范围结果 |
| 分别略过 Memory / Evidence / overlay 闭包、用未筛计数或显示异项目标题 | 正文、摘要、ID、标题和注入的异客标记为零。固定候选与高排名饱和对照均检查可见计数和合格条目 |
| 已渲染参考跨版本复用、送入 Pinned、允许工作链改走显式读 | 换绑后旧参考为零，规则、前缀与受保护状态等值，只有可信本人显式查询可读两客户 |

每项单独变红并在恢复后以同头 CI 复绿。保留纯当前客户和本人显式查询正例，overlay 闸须有真实 token 的可达路径。沿用 ADR-0096 的同次开工去重与实际 tokenizer 闸。
