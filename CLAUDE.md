# Humaux Thread

[Baseline 2.9](docs/architecture/Baseline_2.9.md) 是仓库规范唯一真源（§）。全局见 `~/.claude/CLAUDE.md`、Humaux [细则·开发流程]、[细则·编排]。

## 注释

- 默认不写，禁复述代码。临时补丁及天花板记 `review/p2`。
- 外部硬约束无法用类型表达时，写一行 Why，引用 §、ADR 或 Issue。
- 可机械验证的约束写成检查，报错给根因与入口。

## 检查与协作

- 分层、入口、错误由 `cargo xtask architecture-check` 等 CI 闸强制。P2-ARCH/P2-TYPES（检查只报告）。
- 写唯一入口检查用 `== 1`，禁用 `<= 1`：`Authority::new`、`retrieval::build_request`、`abstain()`、`ledger::close`、`classify()`。`evidence::payload_sha256` 哈希入口 `== 1`（§48.0），G80-22 的哈希与读回构造点合计 `== 2`。
- `ci.yml` 的 P2-REG/P2-TEST（检查只报告）。按 §57.1、§79、§80.1 审核适用性与证据。
- 注错见 `crates/testkit/` 下的 `tests/fault/`（§53.4）、`tests/pair/`（G52-5）、`sentinels/`（§53.3）、`tests/metrics/`（G80-6）。事务集成测试用真 PostgreSQL 与隔离 schema（§79）。
- 提交格式 `<area>: <what> (§ref / T-card)`。`pr-card.yml` 的提交主题检查和 `comment-check`（检查只报告）。
- 架构语义变更须有 [ADR](docs/adr/)（§78.6）。main 不红（§46），`.orchestrator/md_m015.sh` 核合并证据（检查只报告）。
- 共享工作树由主线提交。派单核分支与 HEAD，见 `.orchestrator/tools/card_dispatch.py`（检查只报告）。
- 收工核子代理原始回执，报数不符追根因。
