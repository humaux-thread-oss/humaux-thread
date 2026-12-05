# ADR-0143 — MCP 首发工具面与任务画布占位

- Status: Proposed · 2026-12-05 · M01-5-MCP-ADR
- 审批依据见 [Baseline §78.6](../architecture/Baseline_2.9.md#786-adr--rfc)。Owner 审批和下述接线、验收是发布前置。任务画布由 TASK-CANVAS-2 调研后另行定稿。

## 一页结论

**拟议首发默认目录为 13 个工具名、26 个操作。** 加上 5 个候选删除的可选操作，当前待审目录有 **13 名、31 项**。最初设计的 **14 名、33 项，首发 14 名、28 项**包含两个画布操作及读板工具 `coordinate_board`。本稿将这些画布项目留在待定占位，故均从当前分母扣除。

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
| **合计** | | **26** |

- **现状差异。** v2 已注册 9 名、声明 55 项，Gateway 接通 30 项，另 25 项未接线。候选目录净增 4 个名称、减少 24 项，首发默认目录减少 29 项。首发 26 项中 17 项有既有接线、8 项对应已声明未接线、1 项是新增 `coordinate.record_acceptance`。两个 profile 采用同一业务目录。实际可见和可调用范围仍由授权决定。
- **拆分与合并。** 已注册 9 个名称在 v2 保持原样，含 `experience_lookup`。新目录复用其中 8 个名称，新增 `continuity_publish`、`ingest_status`、`memory_manage`、`memory_forget`、`artifact_upload`。五组 action 迁移和 `memory.confirm/reject` 的可选合并见下节。已注册的 `code` 继续留在原 v2 合约，M16 与全部 `code.*`退出首发。
- **5 项候选删除。** `memory_manage.review_candidate`、`memory_manage.note_put`、`coordinate.task_block`、`coordinate.task_resume`、`coordinate.task_cancel` 暂离首发默认目录，由 Owner 和相关契约负责人裁决是否保留可选入口。原治理路径和任务状态机继续按现行契约执行。
- **画布待定。** `coordinate.canvas_get` 与 `coordinate.canvas_update` 暂缓，等 TASK-CANVAS-2 回来再定。封存交接为独立首发能力，`coordinate.handoff` 映射到 ADR-0109 的 `run_yield(HANDOFF)`。

## 1. 操作对账与兼容

| 现有 v2 入口 | 拟议新目录 | 兼容条件 |
|---|---|---|
| `continuity.publish` | `continuity_publish.publish` | facet 作者权限、槽版本、原子发布保持一致。 |
| `remember.batch_status` | `ingest_status.batch_status` | 延续票据授权、逐条回执和投影水位。 |
| `memory.correct`、`memory.supersede` | `memory_manage.correct`、`memory_manage.supersede` | 保留原纠正证据、替代谱系及各自确认意图。 |
| `memory.forget` | `memory_forget.forget` | 原 M19 目标、确认、审计及删除闭包适用。 |
| `artifact.create_upload` | `artifact_upload.create_upload` | 保留对象授权、上传票据和检疫，原件只能通过获授权的发布定位符读取。 |
| `memory.confirm`、`memory.reject` | `memory_manage.review_candidate`（可选） | 两个决策分支各自映射回原确认、事务和计费身份，确认 token 禁互用。 |
| `memory.note_put` | `memory_manage.note_put`（可选） | 保留 ADR-0067/0124 的笔记创建、替换和确认规则。 |
| `coordinate.handoff` | 同名，映射为 `run_yield(HANDOFF)` | 沿封存交接事务；如需外露独立的 `run_yield`，另走 §78.6 并重计。 |
| 无 | `coordinate.record_acceptance` | ADR-0106 D-D 单一验收 action，按当前封存候选、gate vector、权限及谱系检查。 |

其余首发 action 沿同名入口。首发的 **25 个现有来源**含改约的 `handoff`。下列现行入口留在 v2 或后续施工队列。

- Memory 管理 action `pin, unpin, bind, unbind, archive, unarchive, restore, subject_register, subject_link_key, annotate_affect` 共 **10 项**，以及 `artifact.list` **1 项**。另有 `coordinate.lock_acquire/lock_release` **2 项**退出新目录，锁随 ADR-0105 的 claim 和 fenced run 管理。M26 需核对 `lock_release` 的 relay-critical 声明后才能冻结。
- M16 后置覆盖现有 **9 项** `code.*`，包含已由 ADR-0114 淘汰的服务端 `sync`。该 ADR 的 `repo_map/history/link_memory` 三项未来入口从来未计入现有 55，亦不计入本提案。下一版先评估本地与托管两类用户，再定是否并入知识记忆库。
- 画布 **2 项**待定。可选 **5 项**来自现行 **6 项**，其中 confirm/reject 合并为 1 项。

**集合复算。** `55 = 25 个首发来源 + 6 个可选来源 + 13 个移出新目录 + 9 个 code.* + 2 个画布待定`。首发 `25 + 1 record_acceptance = 26`，待审目录 `26 + (6 − 1) = 31`。CORE-PLAN 的 **56/57** 是旧全量规划分母，纳入当时 ADR 的图谱和协作目标以及独立 `run_yield` 可选映射。

候选评审和独立笔记需各自证明首发任务需要模型调用。`task_block/task_resume` 需有实际待输入与恢复旅程，`task_cancel` 需有授权取消及废旧 fence 的回放。任一现行 gate 依赖这些入口时，先保留相应兼容调用，待替代路径签收后再退役。

把新目录作为经审定的显式契约版本，与 MCP 协议版本分开。服务端为同一会话固定清单版本，默认切换前保留 v2 供旧客户端继续使用；重连校验目录指纹并丢弃过期缓存。客户端版本选择只决定 wire 映射，scope、角色及资源权限仍由服务端判定。各版本调用走同一业务实现，旧 action、审计、幂等、计费和已签发确认回执按签发版本可追溯。失败时回切旧配置与旧锁并读回；退役 v2 需另有兼容证据和审批。

`experience_lookup.lookup` 保持原工具名、action、scope、计费身份及已冻结预算，依 ADR-0096 与 ADR-0141 执行。本人检索沿当前身份授权及 `recall.search`，严格读遵守 ADR-0134/0138。M07/M19 的确认模型和 §52 错误闭集继续适用。授权空结果、已知未接线和拒绝分别返回现行语义；三者不得互相代签。目录按既有模式暴露时，逐 action 仍独立校验 scope、role、edition、effect、feature/meter、租户/工作区、项目或客户、对象权限。若引入按授权裁剪的目录，须先冻结投影规则和 SDK 对照，才可使用裁剪结果。

拆分入口沿原 action scope。`continuity_publish`、`ingest_status`、`memory_manage`、`memory_forget` 用 `memory:write`，`artifact` 和 `artifact_upload` 用 `artifact:manage`，`coordinate` 用 `coordination:manage`。新增接纳入口须由 M26 审定 verifier 的授权映射，验收身份按服务端可信回执派生。

## 2. 任务画布与任务树（待定）

Owner 2026-12-05 要求先做多方面调研，指出「并不是所有的任务都是需要orca或者GitHub」（主控转达，Orca 消息 `msg_233c91f90b7d`）。TASK-CANVAS-2 要覆盖无 Orca、无 GitHub 的任务及两者可选关联。待 Owner 审查后在本节补立项目范围、任务树、口径与生命周期、需求追溯、笔记冲突、分页预算、自用验收及 wire 选项。ADR-0107 对现行合同继续有效，前一轮方案和项目树建议作为研究输入。两项画布 action 的首发资格、工具分组和输入输出均待定。本提案不引入旧自由画布写入路径。

## 3. 先接通封存交接

`coordinate.handoff` 在当前项目授权和有效 run/fence 下调用 ADR-0109 checkpoint。在同一事务中封存当前 run 的交接记录、调用 M14 `publish_facets_in_txn`、结束让出 run 并依 ADR-0105 释放运行锁。保留 task/project/run、版本、剩余项、原回执与工件指针，使接班者能检查已做动作及其结果。交接摘要属于外部输入；工件和原回执由接班者凭当前授权重新解析。请求结果不明时先凭幂等身份或既有回执回查，同一意图重试只有一份封存和一次 facet 提交；回滚留下原 run，无半份交接。

同宿主中断后凭仍有效的当前租约及授权恢复；失联过期或已交接则按当前状态重新 claim，由服务端分配单调的新 fence。跨宿主取已封存的授权 Continuity 记录并核原件，以新 run 执行剩余项，不复用作者的凭证。旧 fence 不能 heartbeat、写交接、完成或覆盖新进展。若原宿主崩溃且无封存，接班者只消费可核事实，未知副作用先核回执；禁止用重放补证。缺工件、绑定变化、撤权或版本不符时明确失败或等待核对。工件及验收证据按 ADR-0109 保留，归档、明细过期与删除分别走各自权威。

`task_complete` 提交本次执行与证据。独立验收方按 ADR-0106 对适用 gate vector 和当前候选记录 `record_acceptance`，排除同贡献谱系、失效或伪造证据。接受事务触发向 M15 的候选移交，Canonical Memory 仍由 M15/M07 写。作业或宿主状态声明不能产生验收。

## 4. 契约迁移顺序

1. **先钉契约与锁的输入。** M00/M26 在 Owner 审批后冻结 v2 回放快照、新旧 action 映射、schema、预算、权限、确认、幂等和计费身份，以及各锁项的生成及验证口径。初始 v2 检查以现有锁和 Baseline 锚为准。
2. **落 manifest。** 写入获准版本的操作、schema 和 effect/role/meter，协议 catalog 和 Gateway registry 共用同一事实。未就绪面只在版本化夹具或原有 v2 声明中可见，首发启用前须证明实际接线。两套兼容编解码复用现有门。
3. **S-M1 双 profile 取证。** 同头 SDK 真握手，跑 Native `/mcp`（2026-07-28）及 Legacy `/mcp/legacy`（2025-06-18）。同契约、同身份对照 raw `tools/list`、flat 投影、调用和终止回执，保留现行 OAuth audience、Discovery、两条 startup 路径与 ADR-0142 H2 绑定。对每一获准版本钉目录指纹，保留旧客户端同调用回放。
4. **落 lock 与 Baseline 锚。** 从实际 manifest/schema 和双 profile SDK 快照生成 `contract-lock.json` 的散列，再更新 §33.1 的锁全文 SHA。manifest、锁和锚的启用须原子提交，任何一端改了即红。同步 Phase 15 和 §57.1 的分母及签收指针，继续过 `mcp-contract-lock`、tool surface truth 和既有兼容矩阵。
5. 按仓库及接入方逐个校验工具/action 配置、确认、缓存和重连。参考宿主先走同候选实际任务，发布依据仍为 §57.1、ADR-0142 和 §69。受阻保持原目录可用和发布 HOLD。

## 5. 实施切分与验收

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
| K5 冻结并启用 | ≤8。`manifest.json`、`contract-lock.json`、Baseline、Gateway registry、`xtask/src/contract_impact.rs`、SDK/registry 证据与测试。依 K4 和各能力卡。 | 单改 schema/描述/授权或 lock anchor 必红；恢复后 CI lock/architecture-check、S-M1 及旧 v2 回放同 SHA 通过，真实 Gateway 调用覆盖首发全集。 |
| E01–E03 验收 | 每卡 ≤5。沿 CORE-PLAN 的 `evals/task_recall/` verifier、故障夹具和各自证据归档。 | 个人查证和项目从开工到交付分别取证。错根、伪 Owner、跨客户泄漏、伪验收均红。正式 §69 和 G80-33 保留同候选、同宿主/profile、独立见证及原冻结判据。 |

每个新增 gate 保留注错、RED、恢复 GREEN 和当前 SHA，按 §57.1/§80.1 登记。静态清单不能代替真实 OAuth/隔离 PG、宿主消费或独立接纳。X01–03 的资格变更仍走 ADR-0096 原审批线。画布、CAS 实现卡及配套 gate 留给 TASK-CANVAS-2 的后续裁决。

## 6. 现行条款与变更归属

| 现行条款 | 拟处理 |
|---|---|
| Baseline §33.1、§33.10 和 MCP Contract Integrity | 本 ADR 经接受且新版本门禁就绪后，替代默认目录与工具分组；冻结各版本 manifest/lock/schema。§33.10 的确认闭集沿原 Domain 身份，后续仅同步 wire 映射与说明。 |
| Baseline Phase 15、§57.1，ADR-0142 H1/H5/H6 | K5 原位修订 Phase 15 的旧 8 名及相关计数并挂 v2/新目录的验收证据。S-M1 双 profile、七端兼容矩阵、ADR-0142 的宿主与 §69 条款继续约束发布。变更发布分母需另案。 |
| Baseline §30.2、ADR-0105 | 新目录以 claim 生命周期接替外露 lock，M26 在原位处理 relay-critical 对账。v2 行为保持，租约 epoch、授权和锁在服务端原子处理。 |
| Baseline §30.3/§30.6、§33.5、ADR-0107 D-A–D-E | 画布暂停。本 ADR 暂无替代条款，待调研后再判断是否需要原位修订。 |
| Baseline §30/§37/§48、ADR-0106 D-D、ADR-0109 D-A–D-C | 本 ADR 落到首发 wire 映射，验收权威、封存事务及保留链沿现有 ADR。若实现逐项对账发现归属或留存语义变化，须由原契约另行修订。 |
| ADR-0114 D-D/D-G、C-M16-1、CORE-PLAN M16 队列 | 本 ADR 替代 M16 纳入首发的排期。下一版再修订首发路线引用，技术契约继续留作后续评估依据，原 v2 注册名保留。 |
| Baseline §52、§68、§69，ADR-0096、0134、0138、0141 | 本提案沿现行边界。跨业务资格、L0 生产重跑、正式验收各走原条款及授权。 |

## 7. 证据与裁决记录

- 现行代码截点 `9c7bfde3e7c2ae50e0d4623fc329ac07e403409b`。目录以 [manifest](../../contracts/mcp/manifest.json)、[contract lock](../../contracts/mcp/contract-lock.json) 和 [Gateway registry](../../bins/gateway/src/mcp_application.rs) 的集合为准。manifest SHA-256 `4a0ed87192e3ca1d9a561ea4687a8c492070125645c4c20d01ddae7660601bd1`，lock SHA-256 `ff8884a89ee583a0ec7f3256c910aa194698a28a5e5d8d99a48036322d60c6f1`。
- 编排输入基于 `.orchestrator/cards/` 中 `DESIGN/MCP-TOOLS/DESIGN.md`（`e2c01c914e526da6facf98cdce1bab856b27806dea368282f9abd7b438f3b94a`）、`RESEARCH/TASK-CANVAS/REPORT.md`（`f162680ef665e75a0bdd20d839ce6560f8830de21f6d014e603e165af29f9173`）、`GAP-AUDIT/CORE-PLAN/REPORT.md`（`387364c1db5b9e081c5b01440de3d03882ad8b733b4e01364eec512157261b51`）。
- 需求原文（Humaux human）为完整首发及任务型验收 `179a1562-a295-47cd-bf50-7552e8729013`、agent 显式查经验 `beefb944-6737-4325-b0df-698bdc6fa524`、先核心和 MCP `bafe9370-0b53-4ece-a5f2-450d05c6160e`、图谱后置 `83833638-cfe2-4ad5-a919-d40b4978b6e2`。原画布合稿裁决 `0a83126e-f74a-44fc-a3ac-b9fb1b31f592` 的设计部分以本稿 §2 的 12 月 5 日后续转达为准。
- 工具候选和兼容版本待 Owner 审批，画布待续研。实施、宿主旅程和产品发布验收当前为 **NOT_RUN**。
