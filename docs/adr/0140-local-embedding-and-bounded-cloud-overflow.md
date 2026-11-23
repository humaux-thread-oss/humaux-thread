# ADR-0140 — D-G 已接受（Accepted）：BM25 降级；D-A 至 D-F 提议中（Proposed）：本地向量与云端限量溢出

- 状态 — D-G Accepted（用户 2026-11-23 批准），D-A 至 D-F Proposed。本文待 PR 评审，实施验收尚未运行。
- 日期 — 2026-11-23
- 卡 — ADR-EMB-LOCAL（设计）
- 代码基准 — `aff533a6cd76e0c8509d0b109ba2f2f5404196b9`

## 依据与已知事实

EMB-WEBGPT 按用户补充要求评估质量、并发、资源、云端兜底与换代路线。报告已出，D-A 至 D-F 保留 Proposed，D-G 按用户批准标记 Accepted。研究原件为 `.orchestrator/cards/EMB-WEBGPT/REPORT.md`，SHA-256 `0999cb0969051cc3f406b113b34163e900d57a47b06d8c36c6e04b75ef402cf4`。下文称 WEBGPT 报告。见 `.orchestrator/cards/EMB-WEBGPT/TASK.md:5–13,20–24` 与 D-G 派发 `task_3902d0e03674`。

用户要求以本地向量为主、承载不足时考虑云端，并控制用量。2026-11-23 授权按研究推荐推进设计。原话见 `.orchestrator/cards/E-EMB-LOCAL/ADDENDUM.md:1–3,8–9`，SHA-256 `b7d742e9c8dcb685bd79f9ba13e36a7b1a4163354def9ce744703c85d3e4b38a`。D-A 至 D-F 源自 `.orchestrator/cards/ADR-EMB-LOCAL/TASK.md:8–14`，D-C 按主控 2026-11-23 裁决 `msg_f6c153f2c706` 收紧。

用户同时确认仍需要本地向量与重排模型，要求重新调研质量、并发、体积、速度和稳定性。重排选型及启用由 RERANK-WEBGPT 单独调研，超出本 ADR 范围。原话见 Humaux `cd2a7227-0dd1-4e83-a246-3138a9a7202a` 及 `.orchestrator/cards/RERANK-WEBGPT/TASK.md:1–3,10–17`。

下文的 REPORT 指 `.orchestrator/cards/E-EMB-LOCAL/REPORT.md`，SHA-256 `54c32c40b2248c3859812be39b13beb19512dd118b3f61b0476bb2357aaa29a9`。质量回执为 [run 45125972598](https://github.com/humaux-Thread/humaux-thread/actions/runs/45125972598)，run head `9b286e7bf97386138aa7be49e774adae37e43cf5`，artifact `14798064859`，聚合 JSON SHA-256 `5db3a8de2858f0037c1eb4ed93c6be1f4602beac4b5b7e4c67b4283d623d8e11`，由主控回读。E3 适用于开发集对照及所测合成容量网格。共有点为 49,993，题数 198。RRF 用 PB2 的 Python BM25 腿，实际服务的稀疏腿是 Qdrant multilingual BM25。见 `REPORT.md:24–28,78,88–114,208–209`。

| 候选 | 共有点 RRF hit@5（v4 为 99/198） | 合成单输入、单并发 p95 |
|---|---|---|
| multilingual-e5-small INT8 | 75/198，b/c = 30/6，p = 6.96e-05 | ARM 43.71 ms（78–131 token） |
| bge-m3 INT8 | 101/198，b/c = 13/15，p = 0.8506 | ARM 360.38 ms（75–128 token），按报告的 1.9 倍折算 N1 约 **685 ms > 500 ms** |
| Qwen3-Embedding-0.6B INT8 | 86/198，b/c = 22/9 | ARM 503.91 ms（110–130 token）。混长直接批语义验收失败，逐条八输入 p95 为 4,166 ms |

b/c 分别为 v4、本地模型独有的命中数。N1 值为推算，系数来自历史重排实验。非显著差异不能证明非劣。见 `REPORT.md:27,84,97–110,114,123–149`。仓库部署值将 hosted 检索和投影配在 v4 1024d 代。见 [retrieval-worker.env:16–22](../../deploy/env/values/retrieval-worker.env#L16-L22)、[maintenance.env:70–74](../../deploy/env/values/maintenance.env#L70-L74)。

## UNKNOWN 与 NOT_RUN

- **UNKNOWN** — 真实 hosted 租户的覆盖和水位、实际规格下的负载与短查询分布、账户余额和可分配额度、能钉到同权重的外端及其处理地区与合同。见 `REPORT.md:15,42–57,176–186`。
- **NOT_RUN** — 实际 Qdrant 稀疏腿上的封存集配对非劣、真实规格容量（含 20–60 token）、云端 parity、生产启用与真实数据换代。研究外端 embedding 调用为零。见 `REPORT.md:123–149,194–210`。

## D-A 至 D-F（Proposed）

### D-A 本地主用

方向 C。本地 embedding 主用，先查同代精确查询向量缓存，未命中进入有界并发与有界等待队列。按租户限制占用，以调用剩余 deadline 约束等待。达到容量上限时，允许降级的请求走现有 Qdrant BM25，同样执行租户、可见性和墓碑过滤及 PostgreSQL hydrate。稀疏腿必须符合现有开关和文本处理策略。OSS 依 [ADR-0122:37–49,83–95,110–112](0122-oss-local-deployment-standard-local-embedding.md#L37-L49) 使用 e5-small（384d、`ort`），保持离线。缓存沿 [ADR-0081:130–170](0081-retrieval-cache-and-cost.md#L130-L170) 的租户与最终输入约束，键含角色、预处理、指令及完整投影指纹，切代时隔离。复用 [cached_embedding.rs:7–24,73–122](../../bins/gateway/src/cached_embedding.rs#L7-L24) 的命中及绕过入口。

### D-B Hosted 保持现行 v4 读写

以表中配对和延迟证据作决策。候选换代前同时通过两道闸。第一道在封存集使用实际 Qdrant 稀疏腿、现行过滤及下游调用路径，事前冻结配对 RRF 池@25 的非劣界与 hit@5 保护界，按槽位或项目成簇出置信区间和有效样本数。第二道在真实规格测 20–60 token、较长输入、实际混合负载、并发及重排争用，记录排队和 RPC 在内的端到端时延、吞吐、RSS 和回退率。在测试前锁定计时边界与容量目标，500 ms 为本次研究对照线。通过两道闸后仍须走 §16.3 和 §19 的新代回填、对账、shadow、切换及退役流程，由 D-F 管上线授权。见 [Baseline:4305–4338,4928–4950](../architecture/Baseline_2.9.md#L4305-L4338) 与 `REPORT.md:194–198`。

### D-C 云端溢出只接受同一投影的查询端点

唯一可启用的溢出类型是方案 A，限 query。端点须可验证地使用同权重、同 revision、同维度、同归一化及同 ProjectionVersion，并通过 parity。核验图和权重 digest、tokenizer、角色前缀、截断、池化及归一化。用冻结阈值比较本地与云端对中英文短长、混批及边界输入的向量与排序，验证云查询配本地文档的候选重合。沿 [failover.rs:132–185](../../crates/retrieval-provider/src/failover.rs#L132-L185) 的五轴兼容判定，并单独验证端点实际 processor、region、出境许可及驻留策略。文档写入和回填均留在其所属代的原路线。

独立代查询 **HOLD**。同一 stream family 只读唯一 serving 代，另一代水位齐也不得承接请求。保持 §16.2、§19 和 `ux_serving_one`，禁止通过拆分或新增 family 绕开此约束。待用户批准修订 §16/§19 的契约后方可设计，当前无该路线的启用配置和代码路径。依据 [Baseline:4305–4314,4908–4950](../architecture/Baseline_2.9.md#L4305-L4314)、[0065 SQL:1–11](../../migrations/0065_serving_shadow_ux_serving_one.sql#L1-L11) 和 [serving_repo.rs:133–185](../../crates/adapters/src/serving_repo.rs#L133-L185)。

溢出默认关闭。当前没有已证的 A 端点，本地达限实际走缓存、有界等待或 BM25 降级。禁止跨空间混分。

### D-D 账户日/月硬上限

复用 `ops.reserve_retrieval_provider_budget` 及其 `ModelCallLedger` 调用 ID。在同一现有预留事务中锁定权威账户与对应 UTC 日/月及用途桶，原子校验账户两窗总量和用途子预算，现有 RPM/TPM 继续生效。共享账户须跨租户、地区和 route 汇总，拒绝由别名重复取得额度。使用配置阈值。**溢出 lane 未配置上限时关闭。现行 v4 主路在未配置时行为逐字不变。** 日/月的配置上限必须有最终发送输入的可证计费上界，缺上界时拒绝受限调用。达到任一上限即禁止 dispatch。

以持久 dispatch 事实对账。跨 UTC 窗口的待发请求须在实际发送窗口重做准入。可证明未发送才释放，发送后结果不明或结算丢失则保守保留，重试逐次预留并记账。记录调用 ID、账户、用途、窗口、预留／结算量与拒绝、回退计数，保留真实外端回执的对账能力。现行代码已提供分钟限流、dispatch 标记和保守结算，日/月硬闸在该入口扩展。见 [0117 SQL:238–357,361–417,424–523](../../migrations/0117_retrieval_provider_budget.sql#L238-L523)、[provider_budget.rs:118–169,196–262](../../crates/adapters/src/provider_budget.rs#L118-L262)、[adapters.rs:669–718,849–930](../../crates/retrieval-provider/src/adapters.rs#L669-L718)。

### D-E BM25 降级线格式

建议在现有枚举增加 `DegradeCode::EmbeddingBudgetExhausted`，适用于本地 embedding 容量达限或云端预算达限后实际由 BM25 作答。通过 `abstain()` 发出一次，结果的 `completeness.degradations[]` 用 `EMBEDDING_BUDGET_EXHAUSTED`，`degrade_total{code="EmbeddingBudgetExhausted"}` 保留 PascalCase。注明真实 serving projection 及 sparse-only 执行事实，稠密腿状态不得报成功。严格一致性请求在此分支返回终止错误，无结果或 degradations。云预算拒绝沿既有 `COST_BUDGET_EXCEEDED`，本地容量拒绝使用既有 `DEPENDENCY_UNAVAILABLE`，既有鉴权、无效 token 和投影响应错误继续优先。BM25 不可用或请求不允许降级时，同样返回对应错误。

实现卡对账 Rust 枚举、envelope 及 schema、指标标签、§53.2–53.4 的 direction／fault test 和 G52-3 交集 `{PROJECTION_LAG}`。预算拒绝和实际发送的凭据分别按预留结果、持久 dispatch 标记和结算状态核对。PG 合同保留账本原状态、SQLSTATE 与调用 ID 的映射，预算拒绝走 `P0002`。降级字符串属于响应合同，PG 无须承载第二份降级枚举。实现卡须检查数据库迁移和持久回执的读写形状，验证拒绝无派发、已发未结算仍占额度、旧 v4 调用可重读。见 [degrade.rs:51–112](../../crates/telemetry/src/degrade.rs#L51-L112)、[envelope.rs:848–875](../../crates/retrieval/src/envelope.rs#L848-L875)、[provider_budget.rs:118–124](../../crates/adapters/src/provider_budget.rs#L118-L124)、[Baseline:11181–11192,11206–11277](../architecture/Baseline_2.9.md#L11181-L11277) 和 [ADR-0134:13–32](0134-strict-recall-read-your-writes.md#L13-L32)。

### D-F 用户授权

付费调用、生产启用、真实数据换代须用户另行点头。

## D-G（Accepted）Dense 不可用时只用已索引稀疏腿回答

用户 2026-11-23 原话「BM25 降级可以，兼容上去」。批准范围是让符合准入条件的普通读用已索引 BM25 续答并明确降级，严格读、一致性 token、授权和扫描拒绝仍返回错误。原话见 Humaux `cd2a7227-0dd1-4e83-a246-3138a9a7202a` 及 `.orchestrator/cards/RERANK-WEBGPT/TASK.md:3`。

第一优先是让现行 hosted v4 和符合相同条件的 OSS 部署在 dense 故障时继续检索已索引历史。现行 recall 在嵌入不成功时终止，`search_sparse` 借用 `PreparedDenseQuery`，dense 查询报错时流程也会在消费稀疏结果前终止。D-G 补订 ADR-0083 D-C 末句留下的读侧决策。现有 sparse 失败时由 dense 续答的行为仍按该 ADR。见 [recall_read.rs:2255–2292](../../crates/application/src/recall_read.rs#L2255-L2292)、[recall_read.rs:2338–2385](../../crates/application/src/recall_read.rs#L2338-L2385)、[retrieve.rs:2551–2569](../../crates/adapters/src/retrieve.rs#L2551-L2569)、[ADR-0083:155–166](0083-hybrid-private-recall.md#L155-L166)。

- **独立稀疏请求。** 为 BM25 单独构造无需向量的请求，共用现有权威 serving 路由、collection/shard 与 Qdrant 读许可。保持租户、工作区、可见性、subject、affect、版本与墓碑过滤，IDF corpus 保留原授权口径。候选只来自该 serving 代已持久化的 `bm25` 索引，仍过同一个最终 PG hydrate 及可见性闸。禁止伪造向量、绕过授权或借 shadow 代作答。见 [recall_read.rs:1555–1632](../../crates/application/src/recall_read.rs#L1555-L1632)、[recall_read.rs:2393–2408](../../crates/application/src/recall_read.rs#L2393-L2408)、[qdrant.rs:1745–1797](../../crates/adapters/src/qdrant.rs#L1745-L1797)。
- **准入与拒绝。** 仅允许 best-effort 且符合请求模式契约的召回。要求严格完整性或携带一致性 token 的请求遇到此故障仍返回既有终止错误，不附结果或 degradations。已知投影滞后、无效 token、权限拒绝按原契约处理。稀疏须已启用、租户允许同 Cell 文本处理，且该 serving 代已有 ADR-0083 U6 的覆盖证据（缺 `bm25` 为零、`memory_id` strays 为零）。缺证、未回填、开关关闭、无剩余 deadline 均不得降级。见 [recall_read.rs:2081–2088](../../crates/application/src/recall_read.rs#L2081-L2088)、[ADR-0083:89–94](0083-hybrid-private-recall.md#L89-L94)、[ADR-0083:249–253](0083-hybrid-private-recall.md#L249-L253)、[ADR-0134:13–32](0134-strict-recall-read-your-writes.md#L13-L32)。
- **输入边界。** `SCAN_REJECTED`、`WriteDenied`、`Forbidden`、扫描不可用或缺当前查询通过扫描的可信证据一律 fail-closed。只接受正常绑定的嵌入响应已通过扫描之后的明确可降级失败，以及已获授权的 dense 查询 `Unavailable`。现行 worker 在扫描通过后才调用 embedder，因此可核实的 worker `PROVIDER_TRANSIENT` 或 `PROVIDER_RATE_LIMITED` 可归入前者。整个 worker 或 UDS 不通时，缺可信扫描通过凭据，仍返回 unavailable。该残余缺口未解决，若要支持此场景，须另批扫描凭据或入口设计。现有机制继续拒绝用不透明 transport 错误推定通过扫描。见 [rpc.rs:390–424](../../bins/retrieval-worker/src/rpc.rs#L390-L424)、[retrieval_embedding_client.rs:177–212](../../bins/gateway/src/retrieval_embedding_client.rs#L177-L212)、[ADR-0056:122–142](0056-retrieval-egress-seal-secrets-only.md#L122-L142)。
- **原因码与线格式。** 新增 `DegradeCode::DenseLaneUnavailable`，仅在已授权的稀疏结果实际返回时经 `abstain()` 发一次，线格式 `DENSE_LANE_UNAVAILABLE`，指标 label 为 `DenseLaneUnavailable`。`EmbedProviderTimeout` 的现义仅为 embedding provider 调用超时，目前为 dormant。现有 `PROVIDER_TRANSIENT` 同时含 5xx 与超时，`TRANSPORT_TIMEOUT` 是 UDS 等待超时，两者都不能证明 provider 超时。首期保持该变体 dormant。将来若调用边界能证明真实 provider 超时且查询通过扫描，可沿原义复用 `EMBED_PROVIDER_TIMEOUT`，同时补真实路径注错及移除 dormant 行。已明确达限的返回由 D-E 提议使用 `EMBEDDING_BUDGET_EXHAUSTED`，D-E 获批并接线前维持原来的预算拒绝路径。每次稀疏续答只记录一个 dense 失败原因，不增终止错误枚举，G52-3 交集维持 `{PROJECTION_LAG}`。见 [error.rs:75–83](../../crates/domain/src/error.rs#L75-L83)、[retrieval_embedding_client.rs:235–244](../../bins/gateway/src/retrieval_embedding_client.rs#L235-L244)、[degrade.rs:51–85](../../crates/telemetry/src/degrade.rs#L51-L85)、[dormant.toml:14–17](../../crates/testkit/tests/fault/dormant.toml#L14-L17)、[Baseline §52–53](../architecture/Baseline_2.9.md#L11142-L11277)。
- **响应完整性。** 稀疏查询成功并完成 PG hydrate 才生成结果。`completeness.lanes.dense = failed`，`sparse = ok`，把 dense 的实际失败状态传入现有 classifier，得到 `class = cannot_establish`，通常 `reason = lane_failed`，保留优先级更高的账本、投影滞后或 census 原因。不得报 `exact`、`semantic_bounded` 或伪造 dense 模型身份。对有真实空稀疏结果的响应，仍保留相同失败状态和原因码，零项只表示该词法查询无匹配。见 [recall_read.rs:2801–2858](../../crates/application/src/recall_read.rs#L2801-L2858)、[completeness.rs:689–734](../../crates/retrieval/src/completeness.rs#L689-L734)。
- **整库故障。** Qdrant 整体不可达或稀疏查询失败时，召回仍为 `DEPENDENCY_UNAVAILABLE`。PG 最终授权不可达时也只能报错。用户仍可走现有 `memory.get` 按 ID，及配置与授权允许时的 `memory.grep` 显式字面检索。这些是独立入口，故障环境的运行证据待 G8 回读。见 [mcp_application.rs:878–920](../../bins/gateway/src/mcp_application.rs#L878-L920)、[mcp_application.rs:1071–1116](../../bins/gateway/src/mcp_application.rs#L1071-L1116)、[grep_repo.rs:120–163](../../crates/adapters/src/grep_repo.rs#L120-L163)。

## 与 EMB-WEBGPT 报告的差异

WEBGPT 报告第 9 行建议先验证已索引的稀疏腿，第 153、165 行的实施排序仍以预算为先。本 ADR 将已接受的 D-G 排第一，提议的 UTC 日/月硬闸排第二。采用该报告第 128–141、159 行的独立词法读路径，并补齐可证明的扫描边界、失败原因分类和 `cannot_establish` 线格式。整套 worker 故障导致无法确认扫描已通过的情形留待另批。报告第 120、155、160–161 行的新写词法先可见、独立备用索引和跨空间映射仍属研究。D-A 至 D-F 及其验收设计继续处于 Proposed。

## 契约对账与被否方案

| 契约 | 约束 |
|---|---|
| [§7.4](../architecture/Baseline_2.9.md#L1630-L1645)、[§11.4](../architecture/Baseline_2.9.md#L3143-L3185) | 外部 processor 每次按获授权的真实目的地、输入及来源写 disclosure，账本保留发送结果。自定义端点继续经 registry、HTTPS、DNS/IP／拨号绑定、地域、重定向和响应边界校验。 |
| [§16](../architecture/Baseline_2.9.md#L4237-L4249)、[§19](../architecture/Baseline_2.9.md#L4892-L4950)、[ADR-0086](0086-collection-spec-per-embedding-generation.md#L33-L42) | 每代自己的 CollectionSpec，换代经唯一 serving 切换入口。水位是切换判据的一部分。D-C 已按此收紧。 |
| [ADR-0081](0081-retrieval-cache-and-cost.md#L130-L197)、[ADR-0083](0083-hybrid-private-recall.md#L98-L166)、[ADR-0084](0084-local-rerank-lane.md#L256-L303) | 复用精确缓存、memory 级 RRF、Qdrant 稀疏及 PG hydrate。D-G 补订 ADR-0083 D-C 的 dense 故障行为，D-E 规定达限的原因码，保留已有 sparse 失败路径。下游本地 rerank、策略和失败语义沿 ADR-0084。 |
| [ADR-0122](0122-oss-local-deployment-standard-local-embedding.md#L37-L55) | OSS 离线，无云端溢出，沿 e5-small 与双架构产物门禁。 |

- **方案 B 全量双写**。每篇多一次收费 embedding，加第二套 checkpoint、删除及恢复验证。仅首次约 49,995 篇按每篇 256–512 token 即约 1,279.9 万至 2,559.7 万 token，属估算。拒绝为溢出新增全量双写。见 `REPORT.md:168–174,176–184`。
- **限量查询已有独立 v4 代**。不采纳 `REPORT.md:7,181–183` 的候选做法。即使 v4 已完整回填，同 family 也只有一个合法 serving 代。D-C 的 HOLD 约束适用。
- **同名即同契约**。目录名称及维度不能证明权重、revision、preprocessing 或输出一致。同一名字下缺可钉身份和可复核 parity 的端点不得启用。见 `REPORT.md:42–57,208–209`。
- **v4 作为开放 0.6B 的溢出腿**。共同系列与 1024d 不足以推出同权重同空间。等权、revision、截断及归一化均 UNKNOWN。见 `REPORT.md:55–57`。

## 验收闸与注错

以下为实施验收。每个故障保留 patch、首红目标断言、恢复绿、run ID 与 SHA。DB 用隔离的真实 PostgreSQL，端点测试用合成 fixture。§16.3、G-RET-3/4/5/6、G52-3/4/5 与 G80-4 保持生效。

| 闸 | 通过条件 | 注错使目标断言变红 |
|---|---|---|
| G1 日/月硬闸 | 同一账户不同租户和用途并发抢最后一份额度，任一窗口或子预算不足的调用均零出网。覆盖 UTC 日/月切界和账户隔离。 | 从锁键去掉账户共享维度，允许两个请求均通过，或各自移除日、月、用途限制的一个。待发跨窗口复用旧准入，跨界断言变红。 |
| G2 结算与默认 | 已发送无回执仍占额度，未发才释放，重试有独立调用 ID。未配置的溢出禁用，未配置的旧 v4 请求逐字对照基准。 | 把已 dispatch 超时改为释放，让重试绕过新预留，或把缺配置当作溢出无限额。独立对照中给缺配置的旧 v4 强加日/月限制。 |
| G3 本地容量及缓存隔离 | 冷缓存压满时队列和运行并发不越界，取消或超时释放排队位，缓存命中省去 embedding。变更租户、代、角色或最终输入后各自失配。 | 放开队列容量或跳过 deadline。逐个删去上述缓存键要素，跨租户或跨代等各自的失配断言失败。 |
| G4 BM25 与严格终止 | 开关和策略允许时 BM25-only 经过 PG hydrate，已删除和越权条目为零，实际 lane、代、线格式、指标可对账。严格请求及稀疏不可用走终止错误。 | 跳过稀疏候选 hydrate，吞掉 `abstain()` 或交换 label 与线格式，分别使可见性、降级及合同断言失败。给严格调用返回稀疏成功，终止断言失败。 |
| G5 封存集质量 | 结论用冻结的非劣界、真实 Qdrant 稀疏腿和配对簇区间。数据、配置、运行和模型均有 pin。 | 固定配对样本注入候选独有的相关项漏召，令下置信界越线。以 Python BM25 代替 Qdrant 或漏传封存集 pin 时，来源校验变红。 |
| G6 真实规格容量 | 覆盖 20–60 token 与长短混合，按冻结的端到端 p95、回退率、资源及并发表验收。 | 移除 20–60 token 档令覆盖断言失败。控制夹具将排队延迟加到超界，若未计入队列时延则容量拒绝断言失败。 |
| G7 切代与溢出边界 | 常规查询只打唯一 serving 代。拟晋升须满足 §16.3。A 未排期，将来须同时有同权重同代 parity、出境回执、日/月预算和授权。 | 对齐水位的 shadow 强插入请求候选，路由断言失败。给晋升 fixture 少补一点使切换被拒。未来 A 用不匹配的 revision、坏 parity 或不许可 region 分别注错，有任一 mismatch 仍发送即红。 |
| G8a 独立请求与结果 | 在真实 Qdrant 和隔离 PG 上，注入已通过扫描的 embedding provider 故障，再独立注入 dense 查询不可用。两者均由唯一 serving 代的 BM25 取回授权项，真实空命中另测。相同 fixture 包含 shadow、另一租户、越权私有及墓碑项，断言过滤与 PG hydrate。 | 让稀疏构造重新依赖向量、错接 shadow、逐一漏掉作用域、墓碑或最终 PG hydrate，各自使候选、越权或请求断言先红。 |
| G8b 拒绝与整库故障 | 分别注入 `SCAN_REJECTED`、`WriteDenied`、`Forbidden`、未确认扫描的 UDS 超时、严格完整性、一致性 token、稀疏未回填/关闭、租户策略禁用、Qdrant 整体不通与 PG hydrate 不可用。断言终止错误、无稀疏成功 envelope、无降级计数。Qdrant 故障时另走已授权的 `memory.get` 和允许的 `memory.grep`。 | 分别将上述各拒绝送进稀疏分支，或把整库故障转换成成功零项，令对应响应、调用次数或计数目标断言先红。 |
| G8c 响应与分类对账 | 成功 sparse-only 的 wire、label、lane 和 class 同时与真实结果对账。断言 `PROVIDER_TRANSIENT` 或 UDS 超时不会变成 `EMBED_PROVIDER_TIMEOUT`，D-E 接线后硬额度达限仍独立出码。 | 忽略 `abstain()`、把 dense 强报 ok、用成功的 sparse 推出完整性，或把 transient/额度拒绝报成 provider timeout，各自使对应断言先红。 |

## 升级信号

本地实测 p95 或回退率持续越过冻结的服务目标时，先查短查询档、重排争用、队列等待、缓存命中与资源余量，再按实测扩本地。只有持平质量与真实容量两闸均通过，才进入 hosted 换代授权。取得可钉同权重端点与 parity 证据后可排 A，仍须验证合规与可用预算。同 family 独立代需另行修订契约，容量压力不构成解锁条件。

## 实施拆卡草案

以下路径按代码基准列出，标有「新」的路径待该卡认领，迁移号开卡时重核。每卡写集上限 10 文件，包含登记或生成物。依赖合同如需扩写，先重新拆卡。已接受的第 1 项在 ADR 合入后按 1a→1b→1c 开卡，完成 1c 才形成获准场景的用户侧续答。第 2 项预算硬闸及后续仍是提案。

| 顺序 | 卡及依赖 | 精确写集草案 | 闸 |
|---|---|---|---|
| 1a | D-G 独立稀疏请求及同代过滤。先替换 hybrid 的稀疏构造，验证无需向量即可独立发起，同一请求的召回结果与既有失败行为保持 | `crates/application/src/recall_read.rs`、`crates/adapters/src/retrieve.rs`、`crates/adapters/src/qdrant.rs`、`crates/adapters/tests/qdrant_live.rs`、`docs/architecture/dependency_map.md` | G8a 的请求构造与过滤 |
| 1b | D-G 降级线格式与真实生产路径的 envelope 构造，依赖 1a。先证实真实 emitter、分类与指标，入口接线由 1c 完成 | `crates/retrieval/src/envelope.rs`、`crates/telemetry/src/degrade.rs`、`crates/telemetry/src/direction.rs`、`crates/testkit/tests/fault_main.rs`、`crates/testkit/tests/fault/dense_lane_unavailable.rs`（新）、`crates/testkit/Cargo.toml`、`docs/architecture/Baseline_2.9.md`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md` | G8c 的 emitter、class 与契约 |
| 1c | D-G 入口续答、覆盖准入与拒绝分支，依赖 1a–1b。按 serving 代绑定 U6 覆盖证据，走真实用户请求完成回归 | `crates/application/src/recall_read.rs`、`crates/adapters/src/retrieve.rs`、`bins/gateway/tests/semantic_recall_wiring.rs`、`bins/gateway/tests/memory_get_frontier.rs`、`bins/gateway/tests/mcp_gateway.rs`、`docs/architecture/dependency_map.md` | G8a–G8c 端到端，额度出码留第 4 项 |
| 2 | 账户 UTC 日/月硬闸，依赖第 1 项。复用 PG 预留／结算，账户映射与用途上限走配置，真 PG 测实际入口 | `migrations/0315_embedding_account_budget_windows.sql`（新）、`migrations/0315_embedding_account_budget_windows.manifest.toml`（新）、`crates/adapters/src/provider_budget.rs`、`crates/adapters/tests/provider_budget.rs`、`crates/retrieval-provider/src/adapters.rs`、`crates/contracts/src/config_registry.rs`、`docs/architecture/db_objects.md`、`docs/architecture/dependency_map.md`、`docs/architecture/env_vars.md` | G1–G2 |
| 3 | 本地查询有界准入与同代缓存。依赖 2 和 [ADR-0122](0122-oss-local-deployment-standard-local-embedding.md#L83-L112) 的本地 embedder 交付，经现有 embedding 端口接线 | `crates/application/src/query_embedding_execution.rs`、`bins/retrieval-worker/src/rpc.rs`、`bins/retrieval-worker/tests/ops_listener.rs`、`bins/gateway/src/cached_embedding.rs`、`bins/gateway/tests/recall_embedding_cache.rs`、`crates/cache/src/key.rs`、`crates/cache/tests/embedding_key.rs`、`docs/architecture/dependency_map.md` | G3 |
| 4a | D-E 额度降级线格式与真实 emitter，依赖 2 和 3 | `crates/telemetry/src/degrade.rs`、`crates/telemetry/src/direction.rs`、`crates/retrieval/src/envelope.rs`、`crates/testkit/tests/fault_main.rs`、`crates/testkit/tests/fault/embedding_budget_exhausted.rs`（新）、`crates/testkit/Cargo.toml`、`docs/architecture/Baseline_2.9.md`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md` | G4 的 wire／label |
| 4b | D-E 额度降级接入第 1 项稀疏结果，依赖 4a | `crates/application/src/recall_read.rs`、`bins/gateway/tests/semantic_recall_wiring.rs`、`docs/architecture/dependency_map.md` | G4 与 G8c 的额度拒绝、严格读 |
| 5 | 封存集非劣闸。与 6 可并行，依赖 4b 和已冻结的样本／界值 | `xtask/src/embedding_sealed_noninferiority.rs`（新）、`xtask/src/main.rs`、`xtask/src/benchset_declaration.rs`、`crates/adapters/tests/qdrant_live.rs`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md` | G5 |
| 6 | 真实规格容量闸。依赖 4b 和已冻结的规格／工作负载／统计口径 | `xtask/src/load_open.rs`、`xtask/src/load.rs`、`bins/gateway/tests/recall_embedding_cache.rs`、`docs/ops/runbook.md`、`docs/architecture/dependency_map.md` | G6，沿用现行 G7 切换验证 |

方案 A 溢出卡未排期，仅在端点及 parity 证据到位后定义写集。独立代溢出维持 HOLD。

### D-G 主线读回与并行写集（2026-11-23）

在 `aff533a6` 对账，已包含 [#867](https://github.com/humaux-Thread/humaux-thread/pull/867)、[#869](https://github.com/humaux-Thread/humaux-thread/pull/869)、[#870](https://github.com/humaux-Thread/humaux-thread/pull/870)、[#874](https://github.com/humaux-Thread/humaux-thread/pull/874)、[#875](https://github.com/humaux-Thread/humaux-thread/pull/875)。从 `d4c037bb` 起，1a–1c 的交集只有 #869 更新的 gateway 语义召回夹具和共同生成文件 `docs/architecture/dependency_map.md`。#867 的恢复测试与 #870、#874、#875 的 maintenance 端口变更在 D-G 产品写集之外。各卡已按当前路径复核。

| 卡 | 主线入口和验收落点 | 写集文件数 |
|---|---|---:|
| 1a | [应用候选端口](../../crates/application/src/recall_read.rs#L1555-L1632)、[Qdrant 适配器](../../crates/adapters/src/retrieve.rs#L2551-L2569)、[分组查询](../../crates/adapters/src/qdrant.rs#L1745-L1797)、[真实 Qdrant IDF 夹具](../../crates/adapters/tests/qdrant_live.rs#L1049-L1087)。 | 5 |
| 1b | [同类 envelope emitter](../../crates/retrieval/src/envelope.rs#L865-L875)、[降级变体](../../crates/telemetry/src/degrade.rs#L51-L85)、[方向登记](../../crates/telemetry/src/direction.rs#L50-L103)、[fault 入口](../../crates/testkit/tests/fault_main.rs#L14-L36)、[测试依赖](../../crates/testkit/Cargo.toml#L34-L40)、[模块目录](../architecture/modules.toml#L915-L928)、[Baseline §53](../architecture/Baseline_2.9.md#L11221-L11277)。 | 9 |
| 1c | [失败与 hydrate 接线](../../crates/application/src/recall_read.rs#L2255-L2408)、[分类接线](../../crates/application/src/recall_read.rs#L2801-L2858)、[现行 hybrid 夹具](../../bins/gateway/tests/semantic_recall_wiring.rs#L2326-L2494)、[无 Qdrant 的 get 见证](../../bins/gateway/tests/memory_get_frontier.rs#L837-L843)、[原生 grep 夹具](../../bins/gateway/tests/mcp_gateway.rs#L16896-L16920)。 | 6 |

并行快照中，[#876 MAINT-SWEEP-TOKENS 2/2](https://github.com/humaux-Thread/humaux-thread/pull/876) 的 `f8216d4f` 与 1a–1c 共享 `docs/architecture/dependency_map.md`，并与 1b 共享 `docs/architecture/modules.toml`。其 `crates/adapters/src/provider_budget.rs` 也与 Proposed 第 2 项直接重合。若实现并行，先同步已合入的目录登记，再在当前主线上重生成依赖图；预算卡开卡前重核端口及写集。同 ADR 的 Proposed 4a／4b 与 1b／1c 分别重合于 envelope、降级登记和 recall 接线，保留依赖顺序。E-EMB-SHORT 与 RERANK-WEBGPT 的已登记范围分别为隔离实测与调研，无产品文件写集。见 `.orchestrator/cards/E-EMB-SHORT/TASK.md:1–7`、`.orchestrator/cards/RERANK-WEBGPT/TASK.md:1–4`。
