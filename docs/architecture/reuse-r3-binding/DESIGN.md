# R3 · 任务客户绑定

依据为 Owner 第 5 类（Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`）、[ADR-0096 R3](../../adr/0096-memory-applicability-and-cross-project-reuse.md#trigger-customer-boundary-and-budget) 和 [Baseline §78.6](../Baseline_2.9.md#786-adr--rfc)。现状以 `c609c2a0a1484b9b003832441a149792a121880d` 为基线。设计与验收契约以 [ADR-0141（Accepted）](../../adr/0141-task-customer-reference-binding.md) 为准。

## 现有来源

- M18 的 `coord.tasks.project_id` 由 `coord_task_repo::set_task_project_in_txn` 写入，`TaskCoordinationPort` 的 run 只证明 run 对应的任务。[ADR-0102 D-A](../../adr/0102-task-project-authority-and-contains-mapping.md#d-a-one-writable-authority-one-mapping-transaction-note-d4) 只给出任务到项目的权威。
- M29 的 `CONTAINS` 映射项目和任务，`TARGETS`、`SERVES` 连接项目与产品、网站、品牌或业务。同一项目可有多个客户。`subject_roles=CUSTOMER` 证明主体角色，`memory_subjects` 和 `evidence_subjects` 表达材料涉及谁。[ADR-0078 D-C/D-D](../../adr/0078-work-attribution-axis.md) 和 Baseline §6.1.3 的这些来源均无法证明当前任务对应哪个客户。[ADR-0046 D-B](../../adr/0046-task-authorization-is-not-a-content-property.md) 的授权仅覆盖任务、指定 Memory 版本和用途。
- PR #935 关闭了开工参考的请求主体信任路径。有主体声明时略过参考段，无声明时走 R2 的无客户材料模式。服务端任务客户绑定和可信本人显式查询入口仍待实施。[当前实现](../../../bins/gateway/src/recall.rs#L576-L644)
- 现行严格 Context 按任务收窄 overlay，物化时使用空客户语境。仅关联其他任务的 Evidence 会被排除，同任务的异客或混客 Evidence 仍可能进入 MCP Recent。自动开工客户端是否将其注入模型为 UNKNOWN。[当前物化调用](../../../crates/adapters/src/read_materialize.rs#L1008-L1029)

## 已批准的设计

- 保留 M18 的唯一任务绑定。可信 Owner 会话写门支持按客户确认已展开的任务清单，逐项核对版本并显示冲突。可信单客户子项目可预填，自动继承另批。[权威与写入](../../adr/0141-task-customer-reference-binding.md#权威与写入)
- 在最终 PG 快照核验身份范围、角色、版本、闭包及来源。同根合并也须核验身份范围，已渲染参考禁止跨任务、版本或会话复用。[读取与发布](../../adr/0141-task-customer-reference-binding.md#读取与发布)
- 验收覆盖完整工作输入和注入。可信本人入口可在现有 ACL 内显式跨客户查询，工作链不得转用。Recent 在同一 PG 快照先做 R2 闭包过滤，再物化正文、计数和分配预算。[自动输入与本人查询](../../adr/0141-task-customer-reference-binding.md#自动输入与本人查询) · [Recent 严格读](../../adr/0141-task-customer-reference-binding.md#recent-严格读)

## 验收与实施分界

Owner 于 2026-11-28 批准修订。实施卡须逐项注错，并在真实自动入口验证 Recent 合成双客户对照的最终模型输入。自动继承、普通 Context 前缀契约的更改以及撤销后阻断在途注入均须另行裁决。[ADR-0141 验收闸](../../adr/0141-task-customer-reference-binding.md#验收闸)
