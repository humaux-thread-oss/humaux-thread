# BM25-ENABLE 启用审批

**审批范围**　仅针对明确指定的 Gateway 实例与其承载的私有召回流。注册默认仍为 `false`。该配置在进程启动时读取，当前同 Cell 文本策略默认允许，故一个实例的开关会覆盖其所有符合条件的租户。实际目标实例、租户与 serving 流的回执均为 `UNKNOWN`。缺少其中任何一项时维持关闭。 [ADR-0140 D-G](../0140-local-embedding-and-bounded-cloud-overflow.md#默认部署与启用前提) · [Gateway 配置](../../../bins/gateway/src/bootstrap.rs#L1580-L1606) · [处理策略](../../../crates/application/src/projection_execution.rs#L70-L75)

**用户会看到什么**　正常召回融合向量与 BM25，能找到一些只靠字面匹配的记忆。符合准入的普通读遇到可信的 provider 暂态故障、限流或获授权的 dense 查询故障时，返回经过 PG 授权的已索引 BM25 结果，标记 `dense=failed`、`sparse=ok`、`cannot_establish` 和一次 `DENSE_LANE_UNAVAILABLE`。词法零命中也保留这些标记。

**何时拒绝续答**　严格完整性、一致性 token、扫描拒绝或缺少本次可信扫描证明、权限拒绝、同 Cell 处理策略禁止、开关关闭、请求时限耗尽，均沿用原错误。缺少同一 serving 代有效 U6 回执、稀疏查询失败、Qdrant 整体或最终 PG 授权不可用时，拒绝返回候选。返回前在同一个 PG 授权快照重验原回执身份，新回执不能为旧候选补签。 [拒绝及响应契约](../0140-local-embedding-and-bounded-cloud-overflow.md#d-gaccepted-dense-不可用时只用已索引稀疏腿回答)

**启用与回滚**　获授权后按 runbook 对批准范围核验覆盖。每条流须保留绑定当前 serving 激活及 placement、最新且已封闭的 `equivalent` rebuild 回执，确认 `bm25_missing_points=0`、`strays=0`。现行签发仅支持稳定共享 placement，专用 shard 保持拒绝续答。有缺口时先回填并复核。核验通过才应用 `HUMAUX_GATEWAY_RETRIEVAL_PROFILE_SPARSE_LEG_ENABLED=true`。回滚时将同一实例的值恢复为 `false`，以该配置重新创建实例并确认配置读回和默认关闭行为。已建立的索引可保留。 [Runbook §3.2](../../ops/runbook.md#32-customer-tenants) · [U6 签发](../../../crates/adapters/src/rebuild.rs#L1493-L1535) · [U6 判定](../../../migrations/0315_sparse_coverage_readiness.sql#L128-L166)

| 验收项 | 隔离 CI 证据 |
|---|---|
| #158 分组读及权限负控 | [问题与历史修复](https://github.com/humaux-Thread/humaux-thread/issues/158) · 移除同一白名单条目后的 [chunking dense 注错](https://github.com/humaux-Thread/humaux-thread/actions/runs/46053748902) 与 [sparse 注错](https://github.com/humaux-Thread/humaux-thread/actions/runs/46053440760) · [仅许可 grouped 读、拒绝写](https://github.com/humaux-Thread/humaux-thread/actions/runs/46053299095) |
| U6 回填、组合回执与授权读 | [rebuild / serving_repo 对照](https://github.com/humaux-Thread/humaux-thread/actions/runs/46053299076) 覆盖缺 BM25 的负控、原地补齐、两值同次封闭及缺值、错代、跨租户/工作区、同版本重建与切回的拒绝 |
| G8 最终快照重验 | [MCP G8 对照](https://github.com/humaux-Thread/humaux-thread/actions/runs/46053299032) 覆盖成功续答与空命中、旧批拒绝、撤权、PG hydrate 失败及默认关闭 |
| 提交验收 | [复核提交 `e655c00b9cae0a46a4f703a964b36ac27fff0b49` 的全量 CI](https://github.com/humaux-Thread/humaux-thread/actions/runs/46054084945) · [后续提交的同头回执见 PR #934](https://github.com/humaux-Thread/humaux-thread/pull/934#testing) |
