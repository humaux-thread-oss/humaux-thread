# R3 · 任务客户绑定

依据为 Owner 第 5 类（Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`）、[ADR-0096 R3](../../adr/0096-memory-applicability-and-cross-project-reuse.md#trigger-customer-boundary-and-budget) 和 [Baseline §78.6](../Baseline_2.9.md#786-adr--rfc)。源码基线 `fe4cf957a8324cf36e6796f95a72214e888eef0b`。

## 现有来源

- M18 的 `coord.tasks.project_id` 由 `coord_task_repo::set_task_project_in_txn` 写入，`TaskCoordinationPort` 的 run 只证明 run 对应的任务。[ADR-0102 D-A](../../adr/0102-task-project-authority-and-contains-mapping.md#d-a-one-writable-authority-one-mapping-transaction-note-d4) 只给出任务到项目的权威。
- M29 的 `CONTAINS` 映射项目和任务，`TARGETS`、`SERVES` 连接项目与产品、网站、品牌或业务。同一项目可有多个客户。`subject_roles=CUSTOMER` 证明主体角色，`memory_subjects` 和 `evidence_subjects` 表达材料涉及谁。[ADR-0078 D-C/D-D](../../adr/0078-work-attribution-axis.md) 和 Baseline §6.1.3 的这些来源均无法证明当前任务对应哪个客户。[ADR-0046 D-B](../../adr/0046-task-authorization-is-not-a-content-property.md) 的授权仅覆盖任务、指定 Memory 版本和用途。
- 现行 `gateway::recall::startup_reference` 把请求的 `reference.subject_ids` 传给 `adapters::read_materialize::customer_context_in_txn`，登记为 CUSTOMER 即可成为当前客户。显式 `recall.search` 可以用这个查询条件。自动参考需要服务端验证的任务绑定。

## 建议权威与读取

- M18 在 PostgreSQL 持有每任务至多一条当前绑定，保留 tenant、任务、确认时的项目、客户 SubjectId 与授权证据。首次绑定、换绑和撤销只走验证过的 owner 确认入口。回执覆盖整个绑定及动作，服务端校验任务和项目可见、客户在同租户且为已登记的当前主体。换绑、撤销及任务移项与绑定状态在同一事务串行生效。现存任务保持无绑定。
- R3 从已鉴权且可见的任务读取绑定，在 R2 最终 PG 快照复核项目、绑定和客户身份，再对 Memory、证据闭包及可达的 overlay 应用同一客户过滤。请求 `subject_ids` 只可作为一致性条件，项目、正文、模型输出和投影载荷也不能授予客户语境。别名须按已登记的确定性合并链解析。失效、循环或改变已确认客户身份时停用客户模式，待 owner 重新确认。
- 无绑定且请求没有客户声明时，只用 R2 的无客户材料模式。声称客户却无绑定、归属冲突或闭包无法核验时，略过参考段。客户模式继续沿 R2 合格集合计数及 R3 来源隐藏规则，普通开工和本人显式查询保留现行语义。

## 验收与决策点

先以真实 Context、PG 和现有召回夹具钉红。乙任务覆盖无绑定、伪造甲、跨项目/租户冲突、已登记别名与异常合并、甲乙混合证据和独立甲 decoy。断言甲正文、摘要、ID 和注入均为零，客户可见计数差为零，并保留纯乙正例。独立注错让请求覆盖绑定或绕开闭包时，各自在对应断言变红。恢复后以 PR 当前 SHA 的全量 CI 验收。

主控裁决 `msg_2d6d59247871` 将本卡限于关闭不可信的客户声明。持久绑定与写入口移交 [ADR-0141（Proposed）](../../adr/0141-task-customer-reference-binding.md)，待 Owner 批准后另卡实现。
