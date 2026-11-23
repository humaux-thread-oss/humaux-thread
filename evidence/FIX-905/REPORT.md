# FIX-905 PostgreSQL 19 锁顺序复现

基线 `e60974b21dc5d3b9ecf23fd2a23a9aaa5cc553f1`。采用 CI 同摘要的 PostgreSQL 19.0 Docker 镜像 `sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60`，在隔离实例应用全部 272 条迁移。两组会话采用 READ COMMITTED、维护角色与租户上下文，执行原 `projection.rebuild_open` 和 0315 触发器。权威记录见 [#905](https://github.com/humaux-Thread/humaux-thread/issues/905)、[#883](https://github.com/humaux-Thread/humaux-thread/pull/883) 和 [#898 首轮失败](https://github.com/humaux-Thread/humaux-thread/actions/runs/45270999393/job/138030450269)。

| 强制顺序 | 事务与锁回执 | 结果 |
| --- | --- | --- |
| 切换 → 未登记指纹 → 有效指纹 | 切换 PID 121 持 XID 1018。PID 124 获旧 tuple (0,1) 的 heavyweight 锁，等 XID 1018。切换提交后 PID 124 拿锁并尝试插入，SQL 失败并回滚。此后才送入有效指纹，PID 125 / XID 1020 打开并提交。 | 先来的未登记指纹命中 `23503 rebuild_runs_fingerprint_sha256_fkey`。原测试要求 55000，在该断言首红，退出 101。 |
| 切换 → 有效指纹 → 未登记指纹 | 切换 PID 126 持 XID 1029，PID 129 等 XID 1029。切换提交后，PID 129 / XID 1030 拿锁并插入，暂停提交。此时才送入异指纹 PID 130 / XID 1031。独立连接可见的 run 数为 0，PID 130 对新 tuple (0,12) 的锁等待 XID 1030。放行有效 open 提交。 | 早于提交启动的异指纹调用在拿锁后读到已提交 run，严格返回 `55000 rebuild refused: rebuild_open_with_other_fingerprint`。原断言绿，退出 0。 |

裁决 (a)。原用例接受异指纹会话等待切换或有效 open 的任一 PID，且同时放行两个候选 waiter。等待边只能解释当时的阻塞。PostgreSQL 的读提交行锁会追踪更新后的 tuple，`pg_blocking_pids` 也可反映锁队列中的等待者。基线 0233 的 VOLATILE 函数先锁 checkpoint，再以独立语句读取活动 run。第二组中先启动的异指纹 SQL 等到 XID 1030 提交后确实读到该 run，排除了本用例中的陈旧快照和互斥缺口。#898 历史日志没有实授锁/XID 轨迹，当时的具体内部锁交接仍为 UNKNOWN。 [PostgreSQL 19 阻塞查询](https://www.postgresql.org/docs/19/functions-info.html) · [读提交](https://www.postgresql.org/docs/19/transaction-iso.html) · [函数快照](https://www.postgresql.org/docs/19/xfunc-volatility.html)

改动覆盖 `serving_repo` 两条三会话用例。中间会话的 SQL 成功返回且事务仍持锁时才启动第三会话，确认第三会话确实等待中间会话，再放行提交。两个实际等待和原有 run、激活身份、后续拒证、55000 及消息断言均保留。反向顺序的 23503 只作为诊断证据。

同类审计覆盖 `serving_repo` 的 close → activation、activation → close、H2 → close。这三条只有一个 waiter，持锁 SQL 在启动 waiter 前已完成，无同类排序推断。另核了 `rebuild::u6_placement_aba_between_scans_does_not_seal`，它由显式 advisory lock 控制扫描与位移写入，轮询实际未授予的锁再更新，同样无两个 waiter 竞争。

## 回执与重放

- 基线应用 [forced-order.patch](forced-order.patch)，以隔离测试 DSN 环境运行 `HUMAUX_REQUIRE_DB=1 cargo test --locked -p humaux-adapters --test serving_repo u6_switch_commits_before_waiting_opens_and_refuses_other_fingerprint -- --exact --nocapture`。设置 `FIX905_REVERSE=1` 强制反向，移除该变量恢复顺序。[双向原始回执](forced-order.log)
- 撤回诊断 patch，使用本 PR 测试文件运行 `HUMAUX_REQUIRE_DB=1 cargo test --locked -p humaux-adapters --test serving_repo -- --nocapture`，25/25。 [serving_repo 测试](serving-green.log)
- 用同一编译后的测试二进制连续运行目标用例 30 次，每次只执行此用例。脚本逐次检查退出成功、两条等待记录和完整 55000 消息。源文件与二进制 SHA-256 见日志首部。[连续 30 次](repeat.log)
