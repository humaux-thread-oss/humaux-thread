# ADR-0141 — M18 任务客户绑定与开工参考

- 状态为 **Proposed**，等待 Owner 批准。本文仅定义下一张实施卡的契约。
- 依据为 Owner 第 5 类（Humaux `5ff1b480-9e43-4329-a593-5aed3d2b9aac`）、[ADR-0096 R3](0096-memory-applicability-and-cross-project-reuse.md#trigger-customer-boundary-and-budget) 与 [Baseline §78.6](../architecture/Baseline_2.9.md#786-adr--rfc)。现状以 `fe4cf957a8324cf36e6796f95a72214e888eef0b` 为基线，详见 [DESIGN.md](../architecture/reuse-r3-binding/DESIGN.md)。

## 权威与写入

M18 为每个任务保存至多一条当前客户绑定。绑定包含 tenant、任务、确认时的项目、登记的客户主体及授权证据，使用带 tenant 的键校验端点。项目仍由 [ADR-0102 D-A](0102-task-project-authority-and-contains-mapping.md#d-a-one-writable-authority-one-mapping-transaction-note-d4) 的 `coord.tasks.project_id` 决定。客户登记仍由 Baseline §6.1.3 的 `private.subjects` 和 `private.subject_roles` 决定。现有任务保持无绑定，无正文或项目关系回填。

目前没有可用的任务客户 owner 确认入口。现行适用性函数拒绝 `OWNER_CONSOLE`，其 agent 路径依赖 API key 和 `AuthenticatedAgent` Evidence，均不受本提案采信。[0273 迁移第 102–115、132–136 行](../../migrations/0273_memory_applicability.sql#L102-L136)

M18 需新建唯一的 owner 会话确认写门。OAuth consent 提供可复用组件，包括[验证可信会话（第 717–721 行）](../../bins/gateway/src/oauth_http.rs#L717-L721)、[同源校验（第 711–713 行）](../../bins/gateway/src/oauth_http.rs#L711-L713)与 [CSRF 校验（第 722–729 行）](../../bins/gateway/src/oauth_http.rs#L722-L729)，以及[签发绑定会话的回执（第 613–626 行）](../../bins/gateway/src/oauth_http.rs#L613-L626)和[验证签名、有效期及会话绑定（第 695–704 行）](../../bins/gateway/src/oauth_http.rs#L695-L704)。这些组件目前服务 OAuth consent。M18 写门沿用 Baseline §73.6 的可信会话与 ADR-0096 D-B.1 的活跃 OWNER 和同租户授权证据约束，向 owner 展示并在回执中绑定具体操作、tenant、任务、期望旧绑定、项目和新客户。复用现有凭证机制。Agent 请求、owner 名下 API key 与转述的聊天文字均不具备该确认权限。

写入事务复核该 owner 的当前写权限、项目与工作区可见性、任务的当前项目、客户登记和完整确认回执。绑定、换绑、撤销与移项共用 M18 任务行锁。换绑和撤销比较期望旧绑定；移项同事务撤销，移回原项目须重新确认。校验失败、并发版本不符或证据写入失败，事务整体拒绝。

## 读取与验收

R3 只读 M18 的当前绑定并在最终 R2 PostgreSQL 快照重验任务、项目与客户。请求主体最多核对一致性。缺绑定且无客户声明走无客户材料模式；有声明却缺绑定、冲突、不可见、失效、合并身份变化或闭包无法核验时，略过参考段。已确认的别名按现行 R2 确定性合并规则处理。绑定只收窄自动参考，沿用 M08、RLS、R2 闭包及合格计数、R3 来源隐藏和预算。显式 `recall.search` 与普通开工继续走原路径。

实施卡先钉真实 Context 与 PG 的红测，再验证有效绑定仍返回纯当前客户材料。覆盖普通成员、Agent 伪造、确认回执换任务/客户、跨租户、并发换绑/撤销/移项和合并冲突。对异客、混合闭包和 overlay 验证正文、摘要、ID 与注入为零，插入异客 decoy 前后合格计数一致。分别注错移除 owner 校验、让请求覆盖持久绑定或绕过最终闭包，记录预期断言首红与恢复后的同头 CI。未登记的客户文字仍按 ADR-0096 待度量。
