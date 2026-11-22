# Humaux Thread · 仓库导航

仓库规范唯一真源为 [Baseline_2.9.md](docs/architecture/Baseline_2.9.md)（以下 § 均指其章节）。全局规则见 `~/.claude/CLAUDE.md` 与 Humaux [细则·开发流程]、[细则·编排]。

## 硬边界

- Domain 禁止导入 HTTP、SQLx、Qdrant、Provider SDK 和 ENV（§3、§78.3 · `architecture-check / HEX-LAYER`）。
- 唯一构造点全 workspace 各计数 `== 1`：`Authority::new`、`evidence::payload_sha256`、`retrieval::build_request`、`abstain()`、`ledger::close`、`classify()`（§59.1、§48.0、§55.1、§53.1、§22.5、§11.8 · `architecture-check`，含 G59-3、G80-22、G80-2）。
- 错误只用互斥的 `ErrorCode`（终止）与 `DegradeCode`（降级）（§52 · G52-1、G52-4）。
- 禁止硬编码业务配置（§78.1 · `architecture-check` 的 §78 边界与 §78.1 字面量检查）。
- Domain 使用强类型，DB enum / CHECK 与 Rust enum 逐项对账（§78.2 · CI 的 Rust contract tests）。
- 闸输出 `pass/fail/not_applicable`，最后一态须打印当前阶段尚未交付的对象名（§57.1 · G80-24③ `gate-registry-coverage`）。
- 闸须有注错变红、撤回变绿的记录才可准入（§80.1 · G80-23 `gate-anchor-check`）。

## 注释

- 默认不写。禁复述代码及源码内 workaround 注释（含 `// ponytail:` 天花板注释），临时补丁或天花板登记到 `review/p2` issue。
- 仅为类型无法表达的外部硬约束写一行 Why，引用 spec §、ADR 或 Issue 编号。
- 能机械验证的约束写成检查，报错给出根因与正确入口。

## 测试（§79）

- 事务集成测试使用真 PostgreSQL 和隔离 schema。
- 注错入口见 `crates/testkit/` 下的 `tests/fault/`（§53.4）、`tests/pair/`（G52-5）、`sentinels/`（§53.3）、`tests/metrics/`（G80-6）。
- 禁止同义反复、零断言和空用例。

## Git 与协作

- main 不红（§46）。提交格式为 `<area>: <what> (§ref / T-card)`，架构语义变更须有 [ADR](docs/adr/)（§78.6）。
- 共享工作树的实现 agent 不运行 `git commit`，由主线统一提交。
- 派活前核对目标工作树的分支与 HEAD SHA 是否匹配本卡基线。
- 收工时用原始回执核对子代理报数，数字不符追到根因。
