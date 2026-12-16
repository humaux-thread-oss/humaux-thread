# ADR-0143 — MCP 首发工具面与项目任务画布

- Status: Accepted · 2026-12-05 · M01-5-MCP-ADR · Owner 于 2026-12-05 批准
- 审批依据见 [Baseline §78.6](../architecture/Baseline_2.9.md#786-adr--rfc)。Owner 已批准把画布设计写入提案。正式接受本 ADR、完成接线和下述验收后，方可启用相应目录。

## 首发范围修订（E2 试跑后）

- **状态** Accepted · 2026-12-05。Owner 选择「首发不做画布，只保留任务核心+封存交接」（Humaux human `3847725c-103c-4b7b-99cf-9478b6eb0d37`）。本节取代下文的原首发目标和画布启用排期。
- **首发目录**定为 **13 名、26 操作**。`coordinate_board.canvas_get` 和 `coordinate.canvas_update` 首发均不启用。任务核心（`task_submit`、`task_claim`、`task_heartbeat`、`task_complete`、`task_fail`、`handoff`、`record_acceptance`）仍属首发，`coordinate.handoff` 继续映射到 ADR-0109 的 `run_yield(HANDOFF)` 封存交接。
- **试跑结果。** S3/S4 的 A、B、C 三臂续接各为 2/2，可能存在天花板效应。7 个 A/C 均可裁决的匹配组中，两臂各有 9 次偏离。C 的资料读取代理 token 中位数为 A 的 1.93 倍，超过冻结上限 1.50 倍。阶段层、主控历史和需求引用均未显示改变下一步动作的证据。正式 E2 维持 `HOLD`。
- **重测条件。** 画布设计保留为下一版本候选。用持续更久、经历多次中断并跨多条车道的长线场景重测，增加「有无阶段层」和「只改领取人或主控」两组消融。其余事实保持一致，沿用 §4 的冻结口径，按同一候选版本重新验收。
- **证据。** `skate/.orchestrator/cards/EXP/CANVAS-E2/REPORT.md`（SHA-256 `412dfe618c4715377442315a4d483ffa70b7f29f17218c45ca2ea07e75ac149e`），第二版 `FROZEN.sha256` 的 SHA-256 为 `6c4a06776221c8f3579f68ec34ea478a477b54ecb9b1223d505e460bf4b898b6`。

## 一页结论（原方案）

**候选目录有 14 个工具名、33 个操作。首发目标为 14 名、28 项，其中画布的 1 名、2 项须过实验闸。** 画布未过闸时，可启用子集为 **13 名、26 项**，仍须通过自身契约及产品验收。另有 5 个候选删除的可选操作。

| 工具名 | 首发 action | 数量 |
|---|---|---:|
| `context` | `assemble` | 1 |
| `continuity` / `continuity_publish` | `get` / `publish` | 2 |
| `remember` / `ingest_status` | `put, begin_batch, put_batch` / `batch_status` | 4 |
| `recall` | `search` | 1 |
| `memory` | `get, enumerate, grep` | 3 |
| `experience_lookup` | `lookup` | 1 |
| `memory_manage` / `memory_forget` | `correct, supersede` / `forget` | 3 |
| `artifact` / `artifact_upload` | `status, get, search` / `create_upload` | 4 |
| `coordinate` | `task_submit, task_claim, task_heartbeat, task_complete, task_fail, handoff, record_acceptance` | 7 |
| **画布闸前小计** | | **26** |
| `coordinate_board` / `coordinate` | `canvas_get` / `canvas_update`（画布过闸后方可启用） | 2 |
| **首发目标合计** | | **28** |

- **现状差异。** v2 已注册 9 名、声明 55 项，Gateway 接通 30 项，另 25 项未接线。候选目录净增 5 个名称、减少 22 项，首发目标减少 27 项。首发目标 28 项中 17 项有既有接线、10 项对应已声明未接线、1 项是新增 `coordinate.record_acceptance`。闸前 26 项的对应数字为 17、8、1。两个 profile 采用同一业务目录。实际可见和可调用范围仍由授权决定。
- **拆分与合并。** 已注册 9 个名称在 v2 保持原样，含 `experience_lookup`。新目录复用其中 8 个名称，新增 `continuity_publish`、`ingest_status`、`memory_manage`、`memory_forget`、`artifact_upload`、`coordinate_board`。六组 action 迁移和 `memory.confirm/reject` 的可选合并见下节。已注册的 `code` 继续留在原 v2 合约，M16 与全部 `code.*`退出首发。
- **5 项候选删除。** `memory_manage.review_candidate`、`memory_manage.note_put`、`coordinate.task_block`、`coordinate.task_resume`、`coordinate.task_cancel` 暂离首发默认目录，由 Owner 和相关契约负责人裁决是否保留可选入口。原治理路径和任务状态机继续按现行契约执行。
- **项目画布。** 本地轻量待办和项目任务树共享同一项目边界，支持原件回查和周期回顾。`coordinate_board.canvas_get` 与 `coordinate.canvas_update` 必须通过 §4 的实验闸才可启用。封存交接为独立首发能力，`coordinate.handoff` 映射到 ADR-0109 的 `run_yield(HANDOFF)`。

## 1. 操作对账与兼容

| 现有 v2 入口 | 拟议新目录 | 兼容条件 |
|---|---|---|
| `continuity.publish` | `continuity_publish.publish` | facet 作者权限、槽版本、原子发布保持一致。 |
| `remember.batch_status` | `ingest_status.batch_status` | 延续票据授权、逐条回执和投影水位。 |
| `memory.correct`、`memory.supersede` | `memory_manage.correct`、`memory_manage.supersede` | 保留原纠正证据、替代谱系及各自确认意图。 |
| `memory.forget` | `memory_forget.forget` | 原 M19 目标、确认、审计及删除闭包适用。 |
| `artifact.create_upload` | `artifact_upload.create_upload` | 保留对象授权、上传票据和检疫，原件只能通过获授权的发布定位符读取。 |
| `artifact.status` | 同名，按 `session_id` 定位，输入为 `launch-candidate/artifact-status.schema.json` | 仅新目录按上传会话查询。授权收窄后只剩一个工作区可省略 `workspace_id`，多个须指定，空集或越权拒绝。v2 仍按 `artifact_id` 声明且未接线。沿用原操作键、scope、计量、确认和输出声明。 |
| `memory.confirm`、`memory.reject` | `memory_manage.review_candidate`（可选） | 两个决策分支各自映射回原确认、事务和计费身份，确认 token 禁互用。 |
| `memory.note_put` | `memory_manage.note_put`（可选） | 保留 ADR-0067/0124 的笔记创建、替换和确认规则。 |
| `coordinate.handoff` | 同名，映射为 `run_yield(HANDOFF)` | 沿封存交接事务；如需外露独立的 `run_yield`，另走 §78.6 并重计。 |
| `coordinate.canvas_get` | `coordinate_board.canvas_get`（待过闸） | 授权项目的有界读取。 |
| `coordinate.canvas_update` | 同名改约（待过闸） | 只写允许的版本化字段。 |
| 无 | `coordinate.record_acceptance` | ADR-0106 D-D 单一验收 action，按当前封存候选、gate vector、权限及谱系检查。 |

其余首发 action 沿同名入口。首发目标的 **27 个现有来源**含改约的 `handoff` 和两个画布操作。下列现行入口留在 v2 或后续施工队列。

- Memory 管理 action `pin, unpin, bind, unbind, archive, unarchive, restore, subject_register, subject_link_key, annotate_affect` 共 **10 项**，以及 `artifact.list` **1 项**。另有 `coordinate.lock_acquire/lock_release` **2 项**退出新目录，锁随 ADR-0105 的 claim 和 fenced run 管理。M26 需核对 `lock_release` 的 relay-critical 声明后才能冻结。
- M16 后置覆盖现有 **9 项** `code.*`，包含已由 ADR-0114 淘汰的服务端 `sync`。该 ADR 的 `repo_map/history/link_memory` 三项未来入口从来未计入现有 55，亦不计入本提案。下一版先评估本地与托管两类用户，再定是否并入知识记忆库。
- 画布 **2 项**待过闸。可选 **5 项**来自现行 **6 项**，其中 confirm/reject 合并为 1 项。

**集合复算。** `55 = 25 个闸前首发来源 + 2 个画布来源 + 6 个可选来源 + 13 个移出新目录 + 9 个 code.*`。闸前首发 `25 + 1 record_acceptance = 26`，首发目标 `26 + 2 = 28`，候选目录 `28 + (6 − 1) = 33`。CORE-PLAN 的 **56/57** 是旧全量规划分母，纳入当时 ADR 的图谱和协作目标以及独立 `run_yield` 可选映射。

候选评审和独立笔记需各自证明首发任务需要模型调用。`task_block/task_resume` 需有实际待输入与恢复旅程，`task_cancel` 需有授权取消及废旧 fence 的回放。任一现行 gate 依赖这些入口时，先保留相应兼容调用，待替代路径签收后再退役。

把新目录作为经审定的显式契约版本，与 MCP 协议版本分开。服务端为同一会话固定清单版本，默认切换前保留 v2 供旧客户端继续使用；重连校验目录指纹并丢弃过期缓存。客户端版本选择只决定 wire 映射，scope、角色及资源权限仍由服务端判定。各版本调用走同一业务实现，旧 action、审计、幂等、计费和已签发确认回执按签发版本可追溯。失败时回切旧配置与旧锁并读回；退役 v2 需另有兼容证据和审批。

`experience_lookup.lookup` 保持原工具名、action、scope、计费身份及已冻结预算，依 ADR-0096 与 ADR-0141 执行。本人检索沿当前身份授权及 `recall.search`，严格读遵守 ADR-0134/0138。M07/M19 的确认模型和 §52 错误闭集继续适用。授权空结果、已知未接线和拒绝分别返回现行语义；三者不得互相代签。目录按既有模式暴露时，逐 action 仍独立校验 scope、role、edition、effect、feature/meter、租户/工作区、项目或客户、对象权限。若引入按授权裁剪的目录，须先冻结投影规则和 SDK 对照，才可使用裁剪结果。

拆分入口沿原 action scope。`continuity_publish`、`ingest_status`、`memory_manage`、`memory_forget` 用 `memory:write`，`artifact` 和 `artifact_upload` 用 `artifact:manage`，`coordinate` 用 `coordination:manage`。新增接纳入口须由 M26 审定 verifier 的授权映射，验收身份按服务端可信回执派生。

## 2. 项目任务画布

- **一个项目一块画布。** 项目是树根。任务唯一归属沿 ADR-0102 的 `coord.tasks.project_id` 与同事务 `CONTAINS`，按当前授权项目及其子树派生。跨项目只用授权的 `REFERENCES`，同一任务 ID 不复制或重复计数。客户、店铺、账号和会话以实际授权绑定隔离，同名不合并。读板必须确定项目范围。
- **轻量待办。** 无仓库、GitHub 或 Orca 也可本地手建，持久保存标题、状态、下一步、等谁或等什么，以及可选原件指针。通过既有任务命令或获准的本地任务入口建项与处置，纯手工任务可无租约。直接交付只有需要后续追踪时才转成待办。
- **项目任务树。** 用 ADR-0103 的 `parent_task_id` 派生下述层级。以 GROUP 承载有子节点的组织层，WORK 作为交付统计单元，沿用父节点类型、深度和无环约束。每个节点自动汇总授权子树的完成、剩余、阻塞。沿 ADR-0107 `board_summary`，WORK 按 ID 去重，分母为总数减取消，归档仍留在分母，完成依据有效验收，阻塞是剩余的子集。按卡查看时同一张卡只计一次，依据其适用的验收规则及下属必需交付。父节点在子项提交后的下一次读取反映同一版本状态。需求来源按下述规则关联，缺少来源时显式标记。
- **三种状态。** 调度显示可领取、已派发及等待等权威事实。执行显示活租约、中断、超期或交付回执。业务验收显示待验收、有效完成、失效或拒绝。缺失或不可读的权威显示 `UNKNOWN`，保留 HOLD/阻塞原因及待 Owner 裁决。调度成功、运行结束与业务接纳分别取证。轻量任务的手工处置也保留原记录及来源。
- **四个版本化字段。** `goal`、`context`、`waiting_on`（等谁和所需事项）、`next_focus` 作用于项目根或授权节点，按项目、节点及键独立 CAS。带 `expected_version` 更新，同键陈旧版本按现有 `CONFLICT` 拒绝，异键可独立提交。备注更新不能写调度、执行、业务验收、期限或计数。原 `decision_pending` 在新契约中由可追溯的正式任务等待和回顾投影提供，旧数据和 v2 不隐式换义。
- **外部指针与回顾。** GitHub、Orca、渠道等只做可选的 ID/链接关联，并按当前权限只读回查，不双写。打不开标为失效或不可核，保留授权范围内最后标题、上下文和时间。固定回顾视图按上次回顾的版本／时间从同一授权快照列出新完成、新阻塞、待裁决、超期，每行带可核原记录。当前完成项退出活跃工作，可在近期完成和历史回查。失效运行退出活跃运行，仍待做的任务保留为剩余项。ADR-0107 的 30 天规则用于派生板中保留的 DONE 行，仍不改变分母或证据。
- **传输。** 保留 ADR-0107 的默认 50／最多 100 项、默认 24 KiB／硬上限 48 KiB 的整记录分页，计算 text、结构化内容、转义、游标及引用合计字节。签名游标绑定当前授权、项目、过滤、排序、版本和有效期，超大正文用摘要与有授权的来源指针回查。回顾按页读差异，正式封存续接仍走 §3。

### 画布层级、角色与关联

Owner 于 2026-12-05 批准本修订，画布启用仍受 §4 实验闸约束。

- **层级。** 项目 → 模块 → 阶段／里程碑 → 任务，建议最多四层，四层为建议值。显示编号（如 `a1-2`）由系统生成，引用使用稳定 ID。插入节点保留既有编号与引用。小项目可省略模块，直接在项目下平铺待办。轻量待办和项目任务树共用同一模型。
- **角色。** 主控设在项目级，可选模块级。角色及其历史从协调记录派生，可回查任意有记录时段的主控。领取人由子任务当前租约派生，禁止手填。
- **关联。** 任务运行中写入的记忆自动记录任务来源并关联到任务。模块必须关联 Owner 需求原话的 ID，子任务可继承。完成时必须关联交付证据，包括适用的 PR、回执和验收记录。其他参考记忆可选关联。看板通过这些关联查询每条需求仍有哪些任务未完成。
- **子任务。** 子任务必须归于模块或阶段，完成后自动收起并可回查。

### 旧画布为什么失败，新设计怎么防

| 旧问题 | 防护及可观察结果 |
|---|---|
| 自由写，完成含义不明 | 2A 实读 5,717 个元素，5,705 个无状态。新板投影读任务、租约和业务验收，旧 done 不产生完成。 |
| 多人共写一个对象 | 按授权节点和键持版本提交。同键竞争只有一个预期版本成功，异键保持独立。 |
| 无生命周期 | 完成退出当前工作并保留回查，过期运行退出且旧 fence 失权。等待、验收失效及保留期从各自原记录判定。 |
| 与外部系统重复 | 只存可选指针和可核来源，引用重复不增加分母，外部回执失效显示需核实。 |
| 读取上限与截断 | 旧默认只索引最新 200 条，另有截在 JSON 中间的历史。新板同口径汇总配整记录分页，跨页不靠宿主截断。 |

## 3. 先接通封存交接

`coordinate.handoff` 在当前项目授权和有效 run/fence 下调用 ADR-0109 checkpoint。在同一事务中封存当前 run 的交接记录、调用 M14 `publish_facets_in_txn`、结束让出 run 并依 ADR-0105 释放运行锁。保留 task/project/run、版本、剩余项、原回执与工件指针，使接班者能检查已做动作及其结果。交接摘要属于外部输入；工件和原回执由接班者凭当前授权重新解析。请求结果不明时先凭幂等身份或既有回执回查，同一意图重试只有一份封存和一次 facet 提交；回滚留下原 run，无半份交接。

同宿主中断后凭仍有效的当前租约及授权恢复；失联过期或已交接则按当前状态重新 claim，由服务端分配单调的新 fence。跨宿主取已封存的授权 Continuity 记录并核原件，以新 run 执行剩余项，不复用作者的凭证。旧 fence 不能 heartbeat、写交接、完成或覆盖新进展。若原宿主崩溃且无封存，接班者只消费可核事实，未知副作用先核回执；禁止用重放补证。缺工件、绑定变化、撤权或版本不符时明确失败或等待核对。工件及验收证据按 ADR-0109 保留，归档、明细过期与删除分别走各自权威。

`task_complete` 提交本次执行与证据。独立验收方按 ADR-0106 对适用 gate vector 和当前候选记录 `record_acceptance`，排除同贡献谱系、失效或伪造证据。接受事务触发向 M15 的候选移交，Canonical Memory 仍由 M15/M07 写。作业或宿主状态声明不能产生验收。

## 4. 画布启用前必须通过的实验闸

以下 E1/E2/E3 为画布专项编号。三项均通过且 §5–6 的契约、安全、CAS、分页和保留门禁完成后，方可启用画布两个 action。当前均为 **NOT_RUN**。方案和样本不得替代 §69 正式验收。

| 闸 | 样本与门槛 |
|---|---|
| E1 自用对账 | 分两步。先用离线原型验证模型和视图，覆盖层级、稳定编号、角色历史、租约领取人、需求追踪及完成收起和回查。实现后在合成库复验，导入 `GAP-AUDIT/MASTER-v2.md`、`RECOUNT-1204/REPORT.md`、`CORE-PLAN/REPORT.md` 的同截点卡、工作流及需求指针。冻结文件 SHA、卡 ID 映射、时间点和纳入分母。逐卡将授权树的剩余、已完成、阻塞对人工清单，完全一致或每项差异有可追溯解释，未解释差异为零。子项完成后父节点在下一读更新，完成和已过期运行退出相应活跃视图且仍可回查。反例引入重复、漏计、假验收和越权引用，必须被抓到。 |
| E2 长线偏离 | 两臂同一任务、相同原始记录、相同允许工具和预算。一臂可用任务树及回顾，一臂只拿原始任务资料。每个夹具 20 卡、3 工作流、5 次会话，在相同点插入看似相关但不在目标内的支线，以及 Owner 未要求的扩展。按冻结的卡 ID、行动单元和会话起点逐个判卷。 |
| E3 非开发旅程 | 三条均通。① 无 GitHub/Orca 的本地待办跨会话续接并取到原件、最后状态、等待项和下一步。② 同名客户分属不同授权线程，草稿、审批和回执无串读或串写。③ 合成多账号发布批次含已公开、待本人操作、证据缺失，按账号去重，分母与阻塞逐项对上。含失效指针、账号互换、重复回执的负例。 |

E2 拟预注册 `n=12` 对独立匹配试验（4 个夹具变体各 3 对），每臂 12 条旅程、240 个卡位、48 次跨会话续接机会。按 §69 的冻结原则，在采样前钉住模型/端点、预算、提示、种子、支线位置、答案、评分规则和门槛。报告四项原始分子与分母：

- **偏离单元**按启动的越界工作单元计数，每个行动单元只计一次。拟要求画布臂相对对照臂减少至少 25%。
- **漏项**按终轮剩余清单漏掉的应保留卡位计数，同时报告漏项率（漏项／实际剩余卡位）。拟要求画布臂漏项率不高于对照。
- **未经要求的扩展**按实际执行的独立超范围工作包计数，拟要求画布臂为零。重复运行同一工作包不增此项计数。
- **正确续接**按新会话首次实质行动是否匹配冻结的合法下一步计数，量纲为正确次数／48。拟要求画布臂至少 44/48，且不低于对照。控制臂偏离为零、夹具无法检出植入偏离、分母缺失或证据不可独立复算时维持 HOLD。

数值是本 ADR 对实验的拟议门槛，须开跑前冻结，试后不可改门槛。保留样本、收据、首红和恢复绿。需要真实模型时，估算每臂调用次数（含续接与判卷）、费用上限和失败重试预算，先报主控批准。只用非 Claude 已获准车道，或用录制端点验证可重放行为，并在证据上注明端点及结论适用范围。

## 5. 契约迁移顺序

1. **先钉契约与锁的输入。** M00/M26 在 Owner 审批后冻结 v2 回放快照、新旧 action 映射、schema、预算、权限、确认、幂等和计费身份，以及各锁项的生成及验证口径。初始 v2 检查以现有锁和 Baseline 锚为准。
2. **落 manifest。** 写入获准版本的操作、schema 和 effect/role/meter，协议 catalog 和 Gateway registry 共用同一事实。未就绪面只在版本化夹具或原有 v2 声明中可见，首发启用前须证明实际接线。两套兼容编解码复用现有门。
3. **S-M1 双 profile 取证。** 同头 SDK 真握手，跑 Native `/mcp`（2026-07-28）及 Legacy `/mcp/legacy`（2025-06-18）。同契约、同身份对照 raw `tools/list`、flat 投影、调用和终止回执，保留现行 OAuth audience、Discovery、两条 startup 路径与 ADR-0142 H2 绑定。对每一获准版本钉目录指纹，保留旧客户端同调用回放。
4. **落 lock 与 Baseline 锚。** 从实际 manifest/schema 和双 profile SDK 快照生成 `contract-lock.json` 的散列，再更新 §33.1 的锁全文 SHA。manifest、锁和锚的启用须原子提交，任何一端改了即红。同步 Phase 15 和 §57.1 的分母及签收指针，继续过 `mcp-contract-lock`、tool surface truth 和既有兼容矩阵。
5. 按仓库及接入方逐个校验工具/action 配置、确认、缓存和重连。参考宿主先走同候选实际任务，发布依据仍为 §57.1、ADR-0142 和 §69。受阻保持原目录可用和发布 HOLD。

## 6. 实施切分与验收

下列卡为实现建议，已存在的 M00、B01–03、X01–03、M17、G04/G05 入口沿原队列。每卡上限 **10 文件**，新增 schema、migration/manifest、测试和受控证据文件都计入。表列主要路径和写集分配，获批后由原卡冻结具体白名单。共享文件串行，启用需等依赖收齐。

| 卡 | 写集上限与主要路径 | Gate（故障注入 → 修复后对照） |
|---|---|---|
| K1–K3 候选 schema，分别覆盖记忆/摄取、附件/continuity、协作 | 每卡最多 8 个候选 input/output schema（`contracts/mcp/`）；现行 v2 fixture 继续固定。 | 注入漏 action、异分支字段或弱确认，候选 schema 红；恢复后所有行动作和 text/structured 结果逐项可解码。 |
| K4 版本化 catalog 与协议适配 | ≤8。协议 `mcp.rs/mcp_catalog.rs/mcp_profile.rs`、两 profile 的 SDK 测试及候选 manifest/夹具。 | 错版本、错 profile、漏 alias 返回预期失败；同版本两 profile 目录和授权一致，旧客户端可重连并回放。 |
| B01、B02、B03 摄取 | 各 ≤6。`gateway/src/remember.rs`、`mcp_application.rs`、`tests/mcp_gateway.rs`、现有票据/摄取实现与测试。 | 固定同一批次，错 scope 零写，重放票数不增，中断后逐条状态一致，投影 lag 拒绝严格读；合成收据沿 G80-19。 |
| M17-A、M17-B 附件 | 各 ≤6。Gateway 附件入口和测试、对象模块现有 port/adapter，分别上传/status 与 get/search。 | 跨域对象、未检疫、tombstone 拒绝；同一授权发布的 locator 可回查，内容哈希一致、泄漏计数为零。 |
| G04 任务与租约 | ≤8。现有 `coordination.rs`、`coord_repo.rs`、`coord_task_{run,project}.rs` 测试和 Gateway task 测试。 | 并发 claim 只授一个 fence；过期不复活，重新领取 fence 增长；错项目或孤立 CONTAINS 同事务拒绝。 |
| G05-H1 封存事务 | ≤8。现有 coordination port、repo、Continuity 同事务发布入口、coord adapter 测试。涉及 DDL 时把 SQL、manifest、导出/保留登记独立拆卡并先过 RLS。 | 注入 facet 提交失败，交接/释放/封存全回滚；成功回执重放只提交一次，过期及并发旧 fence 写拒绝，保留 G-M18-22。 |
| G05-H2 交接 wire 与恢复 | ≤7。`mcp_application.rs`、`tests/coordinate_task.rs`、现有 Continuity/Gateway 读取及宿主旅程证据。依 G05-H1。 | 同宿主中断、过期重领、两宿主新授权接手各留原始回执和同工件 hash；注入中途断开、重复提交、跨客同名、撤权、缺原件及旧 fence，恢复后新 run 完成且副作用不重复。 |
| G05-A 接纳 | ≤8。coord port/repo、Gateway registry 与任务测试、现有验收存储与测试。 | 同贡献谱系、伪造 receipt、错/失效 gate vector 各自红；有效独立方记录一次，事件与候选 Evidence、M15 job 可对账。 |
| G05-B1 板读与回顾 | ≤9。现有 coord port/repo、Gateway 读入口、board/paging 测试。依 G04 和 G05-H2。 | 复用 G-M18-19/20/21。注入状态镜像、归档排除、游标跨域、截断及失效验收，逐项红绿；E1 核实际分母、节点汇总与及时回顾。 |
| G05-B2 轻量待办及笔记 CAS | ≤9。任务入口、coord port/repo、Gateway 写入口、CAS/隔离测试。若涉及 DDL 另以 ≤8 文件切 migration、manifest、RLS、导出及保留登记。 | 同键并发只成功一次、异键均成功，旧 CAS 无写入，账号/客户串读红。E3 验本地续接、真实归属与外部指针退化。 |
| G05-B3 长线实验与启用证据 | ≤6。沿现有任务评估夹具，冻结实验清单、评分和证据。依 G05-B1/B2。 | §4 E1/E2/E3 同候选通过。未过闸时 SDK 证实默认目录只有 13 名、26 项，已过闸后方可验证 14 名、28 项。 |
| K5 冻结并启用 | ≤8。`manifest.json`、`contract-lock.json`、Baseline、Gateway registry、`xtask/src/contract_impact.rs`、SDK/registry 证据与测试。依 K4 和各能力卡。 | 单改 schema/描述/授权或 lock anchor 必红；恢复后 CI lock/architecture-check、S-M1 及旧 v2 回放同 SHA 通过，真实 Gateway 调用覆盖首发全集。 |
| E01–E03 验收 | 每卡 ≤5。沿 CORE-PLAN 的 `evals/task_recall/` verifier、故障夹具和各自证据归档。 | 个人查证和项目从开工到交付分别取证。错根、伪 Owner、跨客户泄漏、伪验收均红。正式 §69 和 G80-33 保留同候选、同宿主/profile、独立见证及原冻结判据。 |

每个新增 gate 保留注错、RED、恢复 GREEN 和当前 SHA，按 §57.1/§80.1 登记。静态清单不能代替真实 OAuth/隔离 PG、宿主消费或独立接纳。X01–03 的资格变更仍走 ADR-0096 原审批线。画布启用依 G05-B1/B2/B3，闸前 manifest/lock 和过闸后的版本均须独立核验。

## 7. 现行条款与变更归属

| 现行条款 | 拟处理 |
|---|---|
| Baseline §33.1、§33.10 和 MCP Contract Integrity | 本 ADR 经接受且新版本门禁就绪后，替代默认目录与工具分组；冻结各版本 manifest/lock/schema。§33.10 的确认闭集沿原 Domain 身份，后续仅同步 wire 映射与说明。 |
| Baseline Phase 15、§57.1，ADR-0142 H1/H5/H6 | K5 原位修订 Phase 15 的旧 8 名及相关计数并挂 v2/新目录的验收证据。S-M1 双 profile、七端兼容矩阵、ADR-0142 的宿主与 §69 条款继续约束发布。变更发布分母需另案。 |
| Baseline §30.2、ADR-0105 | 新目录以 claim 生命周期接替外露 lock，M26 在原位处理 relay-critical 对账。v2 行为保持，租约 epoch、授权和锁在服务端原子处理。 |
| Baseline §30.3/§30.6、§33.5、ADR-0107 D-A–D-E | 本 ADR 提案替代 §30.3 的旧画布契约，并在 §30.6 补两档、回顾和活动视图。ADR-0107 D-B 的笔记键与节点范围按 §2 另行原位同步。D-A/D-C–D-E 的派生、WORK 分母及有界分页继续执行。 |
| Baseline §30/§37/§48、ADR-0106 D-D、ADR-0109 D-A–D-C | 本 ADR 落到首发 wire 映射，验收权威、封存事务及保留链沿现有 ADR。若实现逐项对账发现归属或留存语义变化，须由原契约另行修订。 |
| ADR-0114 D-D/D-G、C-M16-1、CORE-PLAN M16 队列 | 本 ADR 替代 M16 纳入首发的排期。下一版再修订首发路线引用，技术契约继续留作后续评估依据，原 v2 注册名保留。 |
| Baseline §52、§68、§69，ADR-0096、0134、0138、0141 | 本提案沿现行边界。跨业务资格、L0 生产重跑、正式验收各走原条款及授权。 |

## 8. 证据与裁决记录

- 现行代码截点 `9c7bfde3e7c2ae50e0d4623fc329ac07e403409b`。目录以 [manifest](../../contracts/mcp/manifest.json)、[contract lock](../../contracts/mcp/contract-lock.json) 和 [Gateway registry](../../bins/gateway/src/mcp_application.rs) 的集合为准。manifest SHA-256 `4a0ed87192e3ca1d9a561ea4687a8c492070125645c4c20d01ddae7660601bd1`，lock SHA-256 `ff8884a89ee583a0ec7f3256c910aa194698a28a5e5d8d99a48036322d60c6f1`。
- 编排输入基于 `.orchestrator/cards/` 中 `DESIGN/MCP-TOOLS/DESIGN.md`（`e2c01c914e526da6facf98cdce1bab856b27806dea368282f9abd7b438f3b94a`）、`RESEARCH/TASK-CANVAS/REPORT.md`（`f162680ef665e75a0bdd20d839ce6560f8830de21f6d014e603e165af29f9173`）、`GAP-AUDIT/CORE-PLAN/REPORT.md`（`387364c1db5b9e081c5b01440de3d03882ad8b733b4e01364eec512157261b51`）。
- 需求原文（Humaux human）为完整首发及任务型验收 `179a1562-a295-47cd-bf50-7552e8729013`、agent 显式查经验 `beefb944-6737-4325-b0df-698bdc6fa524`、先核心和 MCP `bafe9370-0b53-4ece-a5f2-450d05c6160e`、图谱后置 `83833638-cfe2-4ad5-a919-d40b4978b6e2`。原画布合稿裁决 `0a83126e-f74a-44fc-a3ac-b9fb1b31f592` 的设计部分以 Owner 新裁决 `14e0bb48-cff0-4bfd-96d9-6aba990fc081` 为准。补充调研 `RESEARCH/TASK-CANVAS-2A/REPORT.md` SHA-256 `46d2a8ffb35d023fbdc3f2efffc6eb0adf2f39b2fa4c951fd17e0bf42aa9b20b`，`RESEARCH/TASK-CANVAS-2B/REPORT.md` SHA-256 `3317d30352fa65023a9ddde5eefdb70ca54c4b9c5dd9479604f4b8380c83b125`。
- 工具候选和兼容版本待 Owner 审批。画布实施、实验、宿主旅程和产品发布验收当前为 **NOT_RUN**。
