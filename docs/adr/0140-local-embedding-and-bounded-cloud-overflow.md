# ADR-0140 — 本地向量与有界云端溢出（2026-12-29 Accepted：本地优先；D-F 仍 Owner 闸）

- 状态 — 2026-12-29 Owner 接受（Humaux `7a27fb1c-6b5b-421e-8bf1-3be081a4878a`）：本地优先向量（D-A、D-C/D-D/D-E 框架、D-G）对本期上线为 Accepted；云端 DashScope 不再是必需默认运行时；云端溢出默认关闭；生产切流与付费调用仍由 D-F Owner 闸。D-G 原于 2026-11-23 接受。实施验收、生产切流与真实数据换代尚未运行。
- 日期 — 2026-11-23；接受修订 2026-12-29
- 卡 — ADR-EMB-LOCAL（设计）；接受卡 M28-0 / EMB-0
- 代码基准 — `3b384aa31994d6faa423bb6db41958eb857e3d2b`

## 2026-12-29 选型修订（Accepted）

Owner 2026-12-29 原话：「图谱和本地向量需要纳入到本次,因为我已经不想使用云端的了,我记得向量是有实验过向量模型的.所以进行选择就好了吧」。Humaux `7a27fb1c-6b5b-421e-8bf1-3be081a4878a`（`source_type=human`）。

本期上线接受本地优先向量：D-A、D-C/D-D/D-E 框架与既有 D-G 为 Accepted。云端 DashScope 不再是必需默认运行时。D-B 中「hosted 保持现行 v4 读写」不再作为本期默认运行时要求；现行 1024d serving 代在新 384d 代完成回填、对账与 Owner 闸切流之前仍是已部署代。D-C 溢出默认关闭。D-F 仍有效：付费调用、生产切流与真实数据换代须 Owner 另行点头，且均为 L3。本文只记录接受与选型，不交付运行时、DDL、回填或 serving 切换。下文历史实验表、UNKNOWN / NOT_RUN 与 G1–G8 全部保留。

默认本地模型选定 `hotchpotch/bekko-embedding-v1-a8m`（MIT；384d；上下文 8,192；词表 256,000；活跃参数 7,671,168，约 8M；mean pooling + L2 归一化；查询与文档均无 prefix；默认 ONNX 仅将静态词表压成 int8，主产物约 124 MiB）。一手源：Hugging Face 模型卡、`config.json`（`vocab_size` 256000，`max_position_embeddings` 8192）与 `1_Pooling/config.json`（mean pooling）（检索日期 2026-12-29，仓库 SHA `c721113d59a1d91b447450324f51c4b3332c924a`）。备用模型 `hindsight-ai/hs-embed-1`（MIT；384d；上下文 8,192）。

接线约束：复用 `bins/retrieval-worker` 已钉的 `ort = "=2.0.0-rc.15"` 与 `tokenizers = "=0.23.2"`。384d 必须作为新的 `ProjectionVersion` / `CollectionSpec` 落地（[ADR-0086](0086-collection-spec-per-embedding-generation.md) D-C/D-D），禁止原地改写现有 1024d collection。

实验事实：

- E-EMB-LOCAL [run 45125972598](https://github.com/humaux-Thread/humaux-thread/actions/runs/45125972598)：e5 / bge / Qwen 对 v4 的共有点对照，见下文表格。该轮未测 a8m。
- E-EMB-SHORT [run 45182628084](https://github.com/humaux-Thread/humaux-thread/actions/runs/45182628084) / REAL [run 45182772215](https://github.com/humaux-Thread/humaux-thread/actions/runs/45182772215)：a8m 与 hs-embed-1 共有点 hit@5/池@25 均为 111/145，对照 v4 共有点 95/139；全量池@25 下界 −5.05pp 未过 v4 非劣。REAL 上五款 L2/L3 保守 E2 p95/p99 在线内，延后写 1612/1612。报告 SHA-256 `fe5037b92181bc5a8b38c0b29f7efaf56c1c1bcdbc4c319f9c82528d637e460e`。
- E-EMB-SEALED 共载 [run 45198529172](https://github.com/humaux-Thread/humaux-thread/actions/runs/45198529172) / [run 45200120771](https://github.com/humaux-Thread/humaux-thread/actions/runs/45200120771)：a8m 延后写通过 L2/L3/L5；Hindsight 延后写收齐，但 L5 受害者嵌入 p95 仍为 L2 的 2.44×/2.14×。评分 [run 45205787794](https://github.com/humaux-Thread/humaux-thread/actions/runs/45205787794)：400 条新 L0 已知项封存 hit@5/池@25 为 BM25 48.25/60.75、a8m hybrid 37.25/60.50、Hindsight 37.00/59.75。真实提问封存集与 v4 非劣 NOT_RUN。N1 真机短校验：L2 90s 通过（p95 53.3 ms，736/736）；L3 未过（p95 834 ms / p99 1516 ms）。报告 SHA-256 `ac14aa45ef3c9860da62b61f23653d04d15ed591690ad46cad30637f8bdaf6cb`。

选型依据是 Owner 要求在已实验模型中选择，且 a8m 在封存已知项 hybrid 上不低于备用模型、共载延后写通过 L2/L3/L5。N1 L3 长尾未过、v4 全量非劣未过、真实提问集不存在，均不得写成已通过。生产切流与真实数据迁移保持 NOT_RUN，并由 D-F / L3 Owner 闸。

## 依据与已知事实

EMB-WEBGPT 按用户补充要求评估质量、并发、资源、云端兜底与换代路线。报告已出于 2026-11-23；当时 D-A 至 D-F 保留 Proposed，D-G 按用户批准标记 Accepted。该 2026-11-23 Proposed 状态已被 2026-12-29 Owner 接受取代，见上文「2026-12-29 选型修订（Accepted）」；D-F 生产切流与付费调用仍 Owner 闸，云端溢出仍默认关闭。研究原件为 `.orchestrator/cards/EMB-WEBGPT/REPORT.md`，SHA-256 `0999cb0969051cc3f406b113b34163e900d57a47b06d8c36c6e04b75ef402cf4`。下文称 WEBGPT 报告。见 `.orchestrator/cards/EMB-WEBGPT/TASK.md:5–13,20–24` 与 D-G 派发 `task_3902d0e03674`。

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

## D-A 至 D-F（2026-12-29：D-A 与 D-C/D-D/D-E 框架 Accepted；D-B 默认运行时要求已被本地优先取代；D-F 仍 Owner 闸）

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

2026-11-23 起草时建议在现有枚举增加 `DegradeCode::EmbeddingBudgetExhausted`，适用于本地 embedding 容量达限或云端预算达限后实际由 BM25 作答。该 D-E 框架已于 2026-12-29 接受，接线仍待实施卡；接线完成前维持原来的预算拒绝路径。通过 `abstain()` 发出一次，结果的 `completeness.degradations[]` 用 `EMBEDDING_BUDGET_EXHAUSTED`，`degrade_total{code="EmbeddingBudgetExhausted"}` 保留 PascalCase。注明真实 serving projection 及 sparse-only 执行事实，稠密腿状态不得报成功。严格一致性请求在此分支返回终止错误，无结果或 degradations。云预算拒绝沿既有 `COST_BUDGET_EXCEEDED`，本地容量拒绝使用既有 `DEPENDENCY_UNAVAILABLE`，既有鉴权、无效 token 和投影响应错误继续优先。BM25 不可用或请求不允许降级时，同样返回对应错误。

实现卡对账 Rust 枚举、envelope 及 schema、指标标签、§53.2–53.4 的 direction／fault test 和 G52-3 交集 `{PROJECTION_LAG}`。预算拒绝和实际发送的凭据分别按预留结果、持久 dispatch 标记和结算状态核对。PG 合同保留账本原状态、SQLSTATE 与调用 ID 的映射，预算拒绝走 `P0002`。降级字符串属于响应合同，PG 无须承载第二份降级枚举。实现卡须检查数据库迁移和持久回执的读写形状，验证拒绝无派发、已发未结算仍占额度、旧 v4 调用可重读。见 [degrade.rs:51–112](../../crates/telemetry/src/degrade.rs#L51-L112)、[envelope.rs:848–875](../../crates/retrieval/src/envelope.rs#L848-L875)、[provider_budget.rs:118–124](../../crates/adapters/src/provider_budget.rs#L118-L124)、[Baseline:11181–11192,11206–11277](../architecture/Baseline_2.9.md#L11181-L11277) 和 [ADR-0134:13–32](0134-strict-recall-read-your-writes.md#L13-L32)。

### D-F 用户授权

付费调用、生产启用、真实数据换代须用户另行点头。

## D-G（Accepted）Dense 不可用时只用已索引稀疏腿回答

用户 2026-11-23 原话「BM25 降级可以，兼容上去」。批准范围是让符合准入条件的普通读用已索引 BM25 续答并明确降级，严格读、一致性 token、授权和扫描拒绝仍返回错误。原话见 Humaux `cd2a7227-0dd1-4e83-a246-3138a9a7202a` 及 `.orchestrator/cards/RERANK-WEBGPT/TASK.md:3`。

第一优先是让现行 hosted v4 和符合相同条件的 OSS 部署在 dense 故障时继续检索已索引历史。现行 recall 在嵌入不成功时终止，`search_sparse` 借用 `PreparedDenseQuery`，dense 查询报错时流程也会在消费稀疏结果前终止。D-G 补订 ADR-0083 D-C 末句留下的读侧决策。现有 sparse 失败时由 dense 续答的行为仍按该 ADR。见 [recall_read.rs:2255–2292](../../crates/application/src/recall_read.rs#L2255-L2292)、[recall_read.rs:2338–2385](../../crates/application/src/recall_read.rs#L2338-L2385)、[retrieve.rs:2551–2569](../../crates/adapters/src/retrieve.rs#L2551-L2569)、[ADR-0083:155–166](0083-hybrid-private-recall.md#L155-L166)。

- **独立稀疏请求。** 为 BM25 单独构造无需向量的请求，共用现有权威 serving 路由、collection/shard 与 Qdrant 读许可。保持租户、工作区、可见性、subject、affect、版本与墓碑过滤，IDF corpus 保留原授权口径。候选只来自该 serving 代已持久化的 `bm25` 索引，仍过同一个最终 PG hydrate 及可见性闸。禁止伪造向量、绕过授权或借 shadow 代作答。见 [recall_read.rs:1555–1632](../../crates/application/src/recall_read.rs#L1555-L1632)、[recall_read.rs:2393–2408](../../crates/application/src/recall_read.rs#L2393-L2408)、[qdrant.rs:1745–1797](../../crates/adapters/src/qdrant.rs#L1745-L1797)。
- **准入与拒绝。** 仅允许 best-effort 且符合请求模式契约的召回。要求严格完整性或携带一致性 token 的请求遇到此故障仍返回既有终止错误，不附结果或 degradations。已知投影滞后、无效 token、权限拒绝按原契约处理。稀疏须已启用、租户允许同 Cell 文本处理，且该 serving 代已有 ADR-0083 U6 的覆盖证据（缺 `bm25` 为零、`memory_id` strays 为零）。缺证、未回填、开关关闭、无剩余 deadline 均不得降级。见 [recall_read.rs:2081–2088](../../crates/application/src/recall_read.rs#L2081-L2088)、[ADR-0083:89–94](0083-hybrid-private-recall.md#L89-L94)、[ADR-0083:249–253](0083-hybrid-private-recall.md#L249-L253)、[ADR-0134:13–32](0134-strict-recall-read-your-writes.md#L13-L32)。
- **输入边界。** `SCAN_REJECTED`、`WriteDenied`、`Forbidden`、扫描不可用或缺当前查询通过扫描的可信证据一律 fail-closed。Gateway embedding client 在受 peer UID 约束的 UDS 回包解析处验证 HTTP 成功、受支持的 response schema（当前 v1）、明确的 `UNAVAILABLE` outcome、该 outcome 的字段形状（无向量或模型字段，有合法 failure code），以及 `call_id` 与本次已注册调用逐字相同。调用注册绑定租户、工作区、请求身份和 query SHA，worker claim/replay 保持该绑定。worker 在 seal 成功后才调用已绑定的 embedder，因此只有通过上述检查的 `PROVIDER_TRANSIENT` 和 `PROVIDER_RATE_LIMITED` 才能映射成现有 embedding port outcome 中可区分的可信类型。应用仅消费该类型或已获授权的 dense 查询 `Unavailable`，任意 `reason` 字符串、catch-all outcome 和畸形回包均无资格。同代缓存透传失败，不存此类型。整个 worker 或 UDS 不通时缺可信扫描通过凭据，仍返回 unavailable。该残余缺口未解决，支持此场景须另批扫描凭据或入口设计。见 [client 注册及映射](../../bins/gateway/src/retrieval_embedding_client.rs#L155-L212)、[client peer 校验](../../bins/gateway/src/retrieval_embedding_client.rs#L258-L288)、[client HTTP 解析](../../bins/gateway/src/retrieval_embedding_client.rs#L382-L390)、[worker claim／replay](../../bins/retrieval-worker/src/rpc.rs#L284-L329)、[worker seal／embed](../../bins/retrieval-worker/src/rpc.rs#L390-L424)、[现有 port 合同](../../crates/application/src/retrieval_embedding_port.rs#L49-L96)、[ADR-0056:122–142](0056-retrieval-egress-seal-secrets-only.md#L122-L142)。
- **原因码与线格式。** 新增 `DegradeCode::DenseLaneUnavailable`，仅在已授权的稀疏结果实际返回时经 `abstain()` 发一次，线格式 `DENSE_LANE_UNAVAILABLE`，指标 label 为 `DenseLaneUnavailable`。`EmbedProviderTimeout` 的现义仅为 embedding provider 调用超时，目前为 dormant。现有 `PROVIDER_TRANSIENT` 同时含 5xx 与超时，`TRANSPORT_TIMEOUT` 是 UDS 等待超时，两者都不能证明 provider 超时。首期保持该变体 dormant。将来若调用边界能证明真实 provider 超时且查询通过扫描，可沿原义复用 `EMBED_PROVIDER_TIMEOUT`，同时补真实路径注错及移除 dormant 行。已明确达限的返回由 D-E 使用 `EMBEDDING_BUDGET_EXHAUSTED`（2026-11-23 起草时为提议；2026-12-29 框架已接受）。D-E 接线完成前维持原来的预算拒绝路径。每次稀疏续答只记录一个 dense 失败原因，不增终止错误枚举，G52-3 交集维持 `{PROJECTION_LAG}`。见 [error.rs:75–83](../../crates/domain/src/error.rs#L75-L83)、[retrieval_embedding_client.rs:235–244](../../bins/gateway/src/retrieval_embedding_client.rs#L235-L244)、[degrade.rs:51–85](../../crates/telemetry/src/degrade.rs#L51-L85)、[dormant.toml:14–17](../../crates/testkit/tests/fault/dormant.toml#L14-L17)、[Baseline §52–53](../architecture/Baseline_2.9.md#L11142-L11277)。
- **响应完整性。** 稀疏查询成功并完成 PG hydrate 才生成结果。`completeness.lanes.dense = failed`，`sparse = ok`，把 dense 的实际失败状态传入现有 classifier，得到 `class = cannot_establish`，通常 `reason = lane_failed`，保留优先级更高的账本、投影滞后或 census 原因。不得报 `exact`、`semantic_bounded` 或伪造 dense 模型身份。对有真实空稀疏结果的响应，仍保留相同失败状态和原因码，零项只表示该词法查询无匹配。见 [recall_read.rs:2801–2858](../../crates/application/src/recall_read.rs#L2801-L2858)、[completeness.rs:689–734](../../crates/retrieval/src/completeness.rs#L689-L734)。
- **整库故障。** Qdrant 整体不可达或稀疏查询失败时，召回仍为 `DEPENDENCY_UNAVAILABLE`。PG 最终授权不可达时也只能报错。用户仍可走现有 `memory.get` 按 ID，及配置与授权允许时的 `memory.grep` 显式字面检索。这些是独立入口，故障环境的运行证据待 G8 回读。见 [mcp_application.rs:878–920](../../bins/gateway/src/mcp_application.rs#L878-L920)、[mcp_application.rs:1071–1116](../../bins/gateway/src/mcp_application.rs#L1071-L1116)、[grep_repo.rs:120–163](../../crates/adapters/src/grep_repo.rs#L120-L163)。

### 默认部署与启用前提

用户 2026-11-28 批准「BM25是兜底记忆召回…那么默认开启才对」。注册 profile 的 `sparse_leg_enabled` 默认为 `true`，覆盖 ADR-0083 D-D 的旧注册默认。显式配置 `false` 关闭两种稀疏路径。生产配置变更、回填和正式上线按原授权执行。

同一 serving 路由须通过 U6（`bm25_missing_points = 0` 且 `strays = 0`）并允许同 Cell 文本处理，BM25 才参与正常融合。U6 在已有的 tombstone 只读快照内判定。缺证或 U6 读取失败时，正常召回保留相同的 dense 候选深度、结果内容、顺序和完整性字段，也不发稀疏请求。注册配置值变化会产生新的 profile fingerprint。dense 故障时继续要求原降级准入、当前 U6 和最终 PG 重验。缺证时返回原错误，稀疏请求与降级计数均为零。见 [注册默认值](../../crates/contracts/src/retrieval_config.rs#L286-L300)、[U6 SQL](../../migrations/0315_sparse_coverage_readiness.sql#L109-L166) 和 [ADR-0083 U6](0083-hybrid-private-recall.md#L249-L253)。

### U6 权威来源前置卡

1u 实施前没有可供召回读取、同时绑定两个零值的权威来源。`projection.rebuild_close` 持久化 `rebuild_runs.report`，其 E6 结果记录 `bm25_missing_points`；`strays` 则由 `backfill-memory-id` 的单流观测输出，现行 CLI 仅汇总报告。Gateway 也无读取原始 rebuild 报告的权限。1u 先交付受评审的读合同，1c 依赖它，缺证时保持原错误。见 [E6 及报告](../../crates/adapters/src/rebuild.rs#L1144-L1173)、[持久化入口](../../crates/adapters/src/rebuild.rs#L395-L414)、[strays 单流回执](../../crates/adapters/src/rebuild.rs#L1456-L1477)、[strays CLI](../../bins/maintenance/src/rebuild_cli.rs#L137-L162)、[rebuild 表权限](../../migrations/0233_rebuild_generations.sql#L119-L135)。

1u 复用 maintenance 自己生成的 E6 核验报告和 `strays` 观测算法。在已另获授权的回填后，用同一 serving 目标和稳定核验边界完成只读复核，将两个整型计数和核验身份合并进同一已封闭、`equivalent` 的 rebuild 回执。拒绝从不同运行拼接两个零、用无流/缺字段当零，或把禁用同 Cell 文本处理时跳过 E6 得到的零当作通过。复用现有 close 边界拒绝在途任务和核验期间移动的水位。首次投影没有对应已核验回执时保持未就绪。1u 的受限读入口由 serving repo 在授权路由的同一 PG 快照内查询已封闭回执，仅向 gateway 返回覆盖准入判定及通过时的不透明证据身份，保留当前租户和工作区约束，原始报表访问权限维持。见 [rebuild 身份](../../migrations/0233_rebuild_generations.sql#L60-L93)、[E6 政策判断](../../crates/adapters/src/rebuild.rs#L1021-L1035)、[维持边界](../../migrations/0233_rebuild_generations.sql#L376-L433)、[serving 读快照](../../crates/adapters/src/serving_repo.rs#L211-L263)。

判定键包含授权流族（租户、作用域种类及 ID、domain、projection kind）、当前 serving 版本及此次激活标记、实际 collection/placement，以及最新 rebuild 的 `run_id`、generation、fingerprint 与核验边界。1u 用迁移内与 serving 切换同事务的失效标记保留激活身份，避免切离再切回时复活旧证明。切换 serving、改变 placement 或指纹、同版本打开新 rebuild、证明失效或核验发现覆盖有缺口，都使旧证明不可用。任一身份不匹配、状态不明、无法读出有效证明或缺任一零值，都直接终止此次拟降级请求。初验通过的证据身份绑定到该批 BM25 候选，空批也须携带。1c-2 在最终 PG hydrate 的授权快照内、解析或返回候选前，复用 1u 的事务内判定重验原身份。即使 `projection_version` 相同，同版本原地 rebuild 或切离再切回仍会使原批失效。失效返回 `DEPENDENCY_UNAVAILABLE`，丢弃本批，不用新证据补签，无成功 envelope 或降级计数。见 [serving 切换](../../crates/adapters/src/serving_repo.rs#L401-L424)、[rebuild 身份及开启约束](../../migrations/0233_rebuild_generations.sql#L60-L93)、[现有 hydrate 版本重验](../../crates/adapters/src/retrieve.rs#L1094-L1119)。

### X1 现状与 G8 边界

X1 在隔离 PG19、Qdrant 1.19、实际 MCP HTTP 和 worker UDS 上运行，provider 为合成夹具。证据为 `.orchestrator/cards/E-EMB-SHORT/REPORT.md:35–51`、[run 45175948969](https://github.com/humaux-Thread/humaux-thread/actions/runs/45175948969)、head `c91eb45565d4c299a5dcec3ae2e8f00a174d3851`、artifact `14818941695`，聚合 SHA-256 `590acb949286612cc5a52cfb1c5837ff22dcc3e36de12d55c04a065133b3ad1f`。X1 是现状证据，G8 实施仍 NOT_RUN。

| X1 故障 / 现状 | D-G 对应与边界 |
|---|---|
| 正常／服务恢复，返回 1 项 | 保留正常路径。 |
| Worker transient、rate-limit 均显式 `DEPENDENCY_UNAVAILABLE` | G8a 分别走真实 worker 并验证同一调用的 post-seal 回包。稀疏续答仍需 flag、policy、U6、授权与 PG hydrate。 |
| Worker 等待超时 `TRANSPORT_TIMEOUT`、worker 不通 `TRANSPORT` | 前者是 gateway 等待 UDS 超时。两种情况均无有效扫描通过回包，保留失败。X1 未证明 provider timeout。 |
| 扫描拒绝 `SCAN_REJECTED` / `FORBIDDEN` | 保留终止，不发稀疏请求。 |
| Qdrant 整停，embedding 成功，recall unavailable，get 1 项／grep 2 行 | 整停保持 unavailable。只令 dense 请求失败而 BM25 仍可用的成功续答由 G8a 新测。 |
| PG 整停，未达 worker，三个入口均 unavailable | 保留终止。已取回候选后最终 PG hydrate 失败由 G8b 新测。 |

## 与 EMB-WEBGPT 报告的差异

WEBGPT 报告第 9 行建议先验证已索引的稀疏腿，第 153、165 行的实施排序仍以预算为先。本 ADR 将已接受的 D-G 排第一；2026-11-23 起草时仍为提议的 UTC 日/月硬闸排第二，该框架已于 2026-12-29 接受，实施卡仍待开。采用该报告第 128–141、159 行的独立词法读路径，并补齐可证明的扫描边界、失败原因分类和 `cannot_establish` 线格式。整套 worker 故障导致无法确认扫描已通过的情形留待另批。报告第 120、155、160–161 行的新写词法先可见、独立备用索引和跨空间映射仍属研究。2026-11-23 起草时 D-A 至 D-F 及其验收设计处于 Proposed；2026-12-29 接受范围见上文「2026-12-29 选型修订（Accepted）」。G1–G8 实施验收仍未运行。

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
| G8a 独立请求与结果 | 实际 MCP、worker UDS、隔离 PG 和真实 Qdrant，分别由真实 worker 在 seal 后产生合成 provider transient 与 rate-limit；第三例只让 dense Qdrant 请求失败。每例断言独立 BM25 查询与同代授权结果。另测真实空命中。测试最终 PG hydrate 时，让索引仍返回一个匹配 Qdrant 谓词、但已被 PG 最终可见性排除的陈旧候选，断言它实际进入待 hydrate 集且不在结果。 | 分别切断 transient、rate-limit 和仅 dense 故障的可信续答，各自先败于该例结果。让稀疏构造重新依赖向量、错接 shadow、漏作用域或墓碑，各自先败于候选或请求断言。仅绕过最终 PG 过滤时，陈旧候选的拒绝断言必须先红。 |
| G8p 1c-1 port 回包边界 | 在 `bins/gateway/tests/query_embedding_rpc.rs` 直接断言 `RetrievalEmbeddingPort` 的 outcome。真实 worker seal 后的 transient、rate-limit 各自得到对应可信类型。分别对带允许 reason 的错误 schema、outcome、shape、call ID 断言无法构造可信类型。scanner 不可用须返回其终止 outcome，provider 调用次数为零。1c-2 再跑 G8b 用户路径。 | 分别漏掉上述四项校验，或把任一已验证的真实故障降为普通 unavailable，各例先败于 port 类型断言。让 scanner 不可用时进入 provider，调用次数断言先红。 |
| G8b 默认、拒绝与整库故障 | profile 省略稀疏设置，实测默认开启。无当前 U6 时 dense 故障返回相同错误字节、零稀疏请求和零降级计数；有 U6 时显式 false 同样关闭。正常召回用真实 PG/Qdrant 比较同一流的默认和显式 false，部分缺向量、稀疏请求注错或 U6 SQL 权限错误时对比结果、完整性和稀疏请求数。另测 `SCAN_REJECTED`、scanner 不可用、`WriteDenied`、`Forbidden`、未确认扫描的 UDS 超时、严格完整性、一致性 token、稀疏未回填/关闭、租户策略禁用。全开且其他条件通过时，分别给错 call ID、错误 schema、未知 outcome 或不合规字段形状的回包填入允许的 reason，仍断言终止错误、零稀疏请求、零降级计数。Qdrant 整停及已取候选后最终 PG hydrate 失败均无成功 envelope；Qdrant 整停用现有授权 get 和允许的 grep 作回读。 | 仅翻默认值跳过正常路径 U6 门时，部分覆盖的 dense 结果等价断言先红；把 U6 SQL 错误传播给用户时，健康 dense 成功断言先红。去掉 scanner 不可用拒绝、call ID、schema、outcome 或 shape 的任一校验，分别令其自己的拒绝或零调用断言先红。把整库故障返回成功零项、把最终 PG 失败后候选返给用户，亦各自先红。 |
| G8u U6 证据拒绝 | flag 开启，固定其余准入输入，分别构造证据属别 serving／rebuild 代、证据失效、只具一个零值。各自返回原错误、零稀疏查询和零降级计数。另测缺证及跨租户读凭据。1u 真 PG 测试先取得有效身份，再开启并提交同版本原地 rebuild。事务内读接口在新的授权快照中须判原身份失效，`projection_version` 对照保持相等。1c-2 端到端夹具在 BM25 候选已取得、最终 hydrate 开始前提交同版本原地 rebuild 的开启记录，断言一次稀疏查询后终止，无候选输出或降级计数。 | 按例只跳过身份匹配、失效检查或第二个零值校验，各例必须在自己的拒绝断言先红；将别租户证据读作本次可用的注错单独变红。1u 单独让数据判定忽略新 rebuild，证据有效性断言先红。1c-2 保留 1u 正确判定，仅在最终 hydrate 里复用初验或只比版本，用户路径的终止断言先红。 |
| G8c 响应与分类对账 | 成功 sparse-only 的 wire、label、两腿状态、实际 serving 代、无伪造模型和 class 与真实结果对账。断言 `PROVIDER_TRANSIENT` 或 UDS 超时不会变成 `EMBED_PROVIDER_TIMEOUT`，D-E 接线后硬额度达限仍独立出码。1b-1 保留 telemetry 的 `last_fired_at` 基数和真实 maintenance HTTP `/status` 降级对象覆盖，均按 `DegradeCode::ALL` 对账字段和基数。1b-2 在同一提交把独立 §53 基数闸 12→13，同步实源码变体见证、方向表、fault 文件及指标测试。 | 分别让 telemetry 渲染漏一个 `last_fired_at` 或让 maintenance `/status` 缺一个降级键，各自先红。忽略 `abstain()`、漏新变体见证或仍断言 12、把 dense 强报 ok、用成功的 sparse 推出完整性，或把 transient／额度拒绝报成 provider timeout，各自使对应断言先红。 |

## 升级信号

本地实测 p95 或回退率持续越过冻结的服务目标时，先查短查询档、重排争用、队列等待、缓存命中与资源余量，再按实测扩本地。只有持平质量与真实容量两闸均通过，才进入 hosted 换代授权。取得可钉同权重端点与 parity 证据后可排 A，仍须验证合规与可用预算。同 family 独立代需另行修订契约，容量压力不构成解锁条件。

## 实施拆卡草案

以下路径按代码基准列出，标有「新」的路径待该卡认领，迁移号开卡时重核。每卡写集上限 10 文件，包含登记或生成物。依赖合同如需扩写，先重新拆卡。已接受的第 1 项在 ADR 合入后开卡，顺序为 1a→1b-1→1b-2，1u 完成后才开 1c-1→1c-2。六张 D-G 卡均跑同一 §53 基数闸及各自对应的 G8，完成 1c-2 才形成满足启用前提的用户侧续答。第 2 项预算硬闸及后续框架已于 2026-12-29 接受，实施卡仍待开，生产切流仍由 D-F 闸。

| 顺序 | 卡及依赖 | 精确写集草案 | 闸 |
|---|---|---|---|
| 1a | D-G 独立稀疏请求及同代过滤。先替换 hybrid 的稀疏构造，验证无需向量即可独立发起，同一请求的召回结果与既有失败行为保持 | `crates/application/src/recall_read.rs`、`crates/adapters/src/retrieve.rs`、`crates/adapters/src/qdrant.rs`、`crates/adapters/tests/qdrant_live.rs`、`docs/architecture/dependency_map.md` | G8a 的请求构造与过滤 |
| 1b-1 | 整理重复基数说明和两处 `/status` 消费端见证，依赖 1a。保留实际 HTTP 与字段覆盖，按枚举完整集合校验，§53 独立基数闸仍固定 12 | `crates/testkit/tests/fault/README.md`、`crates/testkit/tests/fault/dormant.toml`、`crates/telemetry/src/metrics.rs`、`bins/maintenance/tests/health_serve.rs`、`bins/maintenance/Cargo.toml`、`docs/architecture/dependency_map.md` | G8c 两处 `/status`，§53 基数仍为 12 |
| 1b-2 | D-G 降级线格式与生产 envelope emitter，依赖 1b-1。变体、方向、fault witness、指标与 xtask 基数及新变体见证原子提交 | `crates/retrieval/src/envelope.rs`、`crates/telemetry/src/degrade.rs`、`crates/telemetry/src/direction.rs`、`crates/testkit/tests/fault_main.rs`、`crates/testkit/tests/fault/dense_lane_unavailable.rs`（新）、`crates/testkit/Cargo.toml`、`docs/architecture/Baseline_2.9.md`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md`、`xtask/src/architecture_check.rs` | G8c emitter、class 与基数 13 |
| 1u | D-G U6 前置卡。交付同代 E6／strays 组合回执、激活失效和授权读合同，并提供最终 hydrate 可复用的事务内身份重验。有限只读 gateway 入口及角色收窄须单独评审 | `migrations/0315_sparse_coverage_readiness.sql`（新）、`migrations/0315_sparse_coverage_readiness.manifest.toml`（新）、`crates/adapters/src/rebuild.rs`、`crates/adapters/src/serving_repo.rs`、`crates/adapters/tests/rebuild.rs`、`crates/adapters/tests/serving_repo.rs`、`docs/architecture/modules.toml`、`docs/architecture/db_objects.md`、`docs/architecture/dependency_map.md` | G8u 真 PG 证据、权限和同版本失效判定 |
| 1c-1 | D-G worker 回包可信类型，依赖 1b-2、1u。生产 client 验证后才构造可信 port outcome，应用匹配新增类型但此卡仍返回既有错误，缓存只做透传 | `bins/gateway/src/retrieval_embedding_client.rs`、`crates/application/src/retrieval_embedding_port.rs`、`crates/application/src/recall_read.rs`、`bins/gateway/tests/query_embedding_rpc.rs`、`bins/gateway/tests/recall_embedding_cache.rs`、`docs/architecture/dependency_map.md` | G8p 独立 port 级 outcome 与 provider 调用断言 |
| 1c-2 | D-G 普通读续答，依赖 1c-1 可信类型与 1u 读合同，把 U6 身份绑定到候选批并在最终 hydrate 快照重验。走真实用户请求完成回归 | `crates/application/src/recall_read.rs`、`crates/adapters/src/retrieve.rs`、`bins/gateway/tests/semantic_recall_wiring.rs`、`bins/gateway/tests/memory_get_frontier.rs`、`bins/gateway/tests/mcp_gateway.rs`、`docs/architecture/dependency_map.md` | G8a–G8c 及 G8u 端到端，额度出码留第 4 项 |
| 2 | 账户 UTC 日/月硬闸，依赖第 1 项。复用 PG 预留／结算，账户映射与用途上限走配置，真 PG 测实际入口 | `migrations/0316_embedding_account_budget_windows.sql`（新）、`migrations/0316_embedding_account_budget_windows.manifest.toml`（新）、`crates/adapters/src/provider_budget.rs`、`crates/adapters/tests/provider_budget.rs`、`crates/retrieval-provider/src/adapters.rs`、`crates/contracts/src/config_registry.rs`、`docs/architecture/db_objects.md`、`docs/architecture/dependency_map.md`、`docs/architecture/env_vars.md` | G1–G2 |
| 3 | 本地查询有界准入与同代缓存。依赖 2 和 [ADR-0122](0122-oss-local-deployment-standard-local-embedding.md#L83-L112) 的本地 embedder 交付，经现有 embedding 端口接线 | `crates/application/src/query_embedding_execution.rs`、`bins/retrieval-worker/src/rpc.rs`、`bins/retrieval-worker/tests/ops_listener.rs`、`bins/gateway/src/cached_embedding.rs`、`bins/gateway/tests/recall_embedding_cache.rs`、`crates/cache/src/key.rs`、`crates/cache/tests/embedding_key.rs`、`docs/architecture/dependency_map.md` | G3 |
| 4a | D-E 额度降级线格式与真实 emitter，依赖 2 和 3 | `crates/telemetry/src/degrade.rs`、`crates/telemetry/src/direction.rs`、`crates/retrieval/src/envelope.rs`、`crates/testkit/tests/fault_main.rs`、`crates/testkit/tests/fault/embedding_budget_exhausted.rs`（新）、`crates/testkit/Cargo.toml`、`docs/architecture/Baseline_2.9.md`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md` | G4 的 wire／label |
| 4b | D-E 额度降级接入第 1 项稀疏结果，依赖 4a | `crates/application/src/recall_read.rs`、`bins/gateway/tests/semantic_recall_wiring.rs`、`docs/architecture/dependency_map.md` | G4 与 G8c 的额度拒绝、严格读 |
| 5 | 封存集非劣闸。与 6 可并行，依赖 4b 和已冻结的样本／界值 | `xtask/src/embedding_sealed_noninferiority.rs`（新）、`xtask/src/main.rs`、`xtask/src/benchset_declaration.rs`、`crates/adapters/tests/qdrant_live.rs`、`docs/architecture/modules.toml`、`docs/architecture/dependency_map.md` | G5 |
| 6 | 真实规格容量闸。依赖 4b 和已冻结的规格／工作负载／统计口径 | `xtask/src/load_open.rs`、`xtask/src/load.rs`、`bins/gateway/tests/recall_embedding_cache.rs`、`docs/ops/runbook.md`、`docs/architecture/dependency_map.md` | G6，沿用现行 G7 切换验证 |

方案 A 溢出卡未排期，仅在端点及 parity 证据到位后定义写集。独立代溢出维持 HOLD。

### D-G 主线读回与并行写集（2026-11-23）

在 `3b384aa3` 对账，已包含 [#867](https://github.com/humaux-Thread/humaux-thread/pull/867)、[#869](https://github.com/humaux-Thread/humaux-thread/pull/869)、[#870](https://github.com/humaux-Thread/humaux-thread/pull/870)、[#874](https://github.com/humaux-Thread/humaux-thread/pull/874)、[#875](https://github.com/humaux-Thread/humaux-thread/pull/875) 与 [#876](https://github.com/humaux-Thread/humaux-thread/pull/876)。#867 的 rebuild 变更已纳入 1u 基准，#869 更新的 gateway 语义召回夹具成为 1c-2 基准。其余已合入 maintenance 端口修复的交集在架构模块目录和生成物。

| 卡 | 主线入口和验收落点 | 写集文件数 |
|---|---|---:|
| 1a | [应用候选端口](../../crates/application/src/recall_read.rs#L1555-L1632)、[Qdrant 适配器](../../crates/adapters/src/retrieve.rs#L2551-L2569)、[分组查询](../../crates/adapters/src/qdrant.rs#L1745-L1797)、[真实 Qdrant IDF 夹具](../../crates/adapters/tests/qdrant_live.rs#L1049-L1087)。 | 5 |
| 1b-1 | [fault 基数说明](../../crates/testkit/tests/fault/README.md#L12-L16)、[dormant 基数说明](../../crates/testkit/tests/fault/dormant.toml#L5-L17)、[telemetry /status 基数](../../crates/telemetry/src/metrics.rs#L1403-L1423)、[maintenance HTTP /status 基数](../../bins/maintenance/tests/health_serve.rs#L146-L150)。 | 6 |
| 1b-2 | [同类 envelope emitter](../../crates/retrieval/src/envelope.rs#L865-L875)、[降级变体](../../crates/telemetry/src/degrade.rs#L51-L85)、[方向登记](../../crates/telemetry/src/direction.rs#L50-L103)、[fault 入口](../../crates/testkit/tests/fault_main.rs#L14-L36)、[测试依赖](../../crates/testkit/Cargo.toml#L34-L40)、[模块目录](../architecture/modules.toml#L916-L929)、[Baseline §53](../architecture/Baseline_2.9.md#L11221-L11277)、[xtask 实源码基数见证](../../xtask/src/architecture_check.rs#L20483-L20494)。 | 10 |
| 1u | [rebuild 完成回执](../../crates/adapters/src/rebuild.rs#L1535-L1573)、[读路由快照](../../crates/adapters/src/serving_repo.rs#L211-L263)、[角色边界](../../migrations/0233_rebuild_generations.sql#L119-L135)。 | 9 |
| 1c-1 | [可信类型构造入口](../../bins/gateway/src/retrieval_embedding_client.rs#L181-L212)、[port 断言入口](../../bins/gateway/tests/query_embedding_rpc.rs#L630-L633)、[现有故障夹具](../../bins/gateway/tests/query_embedding_rpc.rs#L660-L730)、[缓存 outcome 对账](../../bins/gateway/tests/recall_embedding_cache.rs#L258-L264)。 | 6 |
| 1c-2 | [失败与 hydrate 接线](../../crates/application/src/recall_read.rs#L2255-L2408)、[最终 PG 授权快照](../../crates/adapters/src/retrieve.rs#L1094-L1119)、[分类接线](../../crates/application/src/recall_read.rs#L2801-L2858)、[现行 hybrid 夹具](../../bins/gateway/tests/semantic_recall_wiring.rs#L2326-L2494)、[无 Qdrant 的 get 见证](../../bins/gateway/tests/memory_get_frontier.rs#L837-L843)、[原生 grep 夹具](../../bins/gateway/tests/mcp_gateway.rs#L16896-L16920)。 | 6 |

并行快照中，[#877 METRICS-MAINT](https://github.com/humaux-Thread/humaux-thread/pull/877) 的 `ed010566` 与 D-G 的实际交集是 `docs/architecture/dependency_map.md`，卡面还声明了 `docs/architecture/modules.toml`。实施先同步已合入的目录登记，再生成依赖图。已合入 #876 的 provider_budget 适配器也是第 2 项的写入点（2026-11-23 起草时该项为 Proposed；2026-12-29 框架已接受，实施卡仍待开），开卡前需重核。2026-11-23 起草时 Proposed、2026-12-29 框架已接受的 4a／4b 与 1b-2／1c-2 分别重合于 envelope、降级登记和 recall 接线，保留依赖顺序。E-EMB-SHORT 与 RERANK-WEBGPT 分别为隔离实测与调研。见 `.orchestrator/cards/E-EMB-SHORT/TASK.md:1–7`、`.orchestrator/cards/RERANK-WEBGPT/TASK.md:1–4`。
