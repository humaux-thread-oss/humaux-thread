# ADR-0139 — 层方向覆盖

- 状态 — Proposed，待产品负责人裁决
- 日期 — 2026-11-21
- 卡 — M01-5-GAP-2（原 G-M01-7 的剩余层方向义务）
- 测量基准 — `bf162dc9382b7c61053d68ad0fe1d23942032bb1`

## 问题与现状

[ADR-0130 D2/D3/D5/D7a](0130-bounded-context-modules-ddd-hexagonal.md) 和 [Baseline §78.3](../architecture/Baseline_2.9.md#783-workspace-dependency-rule) 是本提案的依据。目录归属由 `modules.toml` 和 HEX-COVERAGE 对账。HEX-CONTEXT 检查解析到的跨上下文边，跳过同上下文和共享端。dep-map 校对依赖声明和源码，G-M01-3 检查 manifest 围栏。HEX-LAYER 在现有领域、协议和入站进程扫描范围内检查 adapter DTO 等既有规则。这些检查之间留下了同上下文越层、共享文件越层和其他运行时库的方向覆盖缺口。

| 证据 | 实测结果 | 推论边界 |
|---|---|---|
| `HEX-LOCAL-USE/MEASURE.md`（卡片目录 `.orchestrator/cards/`，SHA-256 `c0b5ca572c281a8b85441de1c92785d0ec472bd9ea4acec4fcd8671fb06fd806`） | 在 `3fed43f104566cf099c7acf4fcdefe85d8f7bf05` 补齐局部导入，现行 LAYER / CONTEXT / WRITER 新增 **0 / 0 / 0**。 | 仅测收集修复与原规则。 |
| [#787](https://github.com/humaux-Thread/humaux-thread/pull/787) 合入上列基准，`xtask/src/architecture_check.rs` SHA-256 `22ec5ed265803aa6c03fe8da92a9fd8112deb00cbd7588ac29998eaa72c59bb3` | `HexRefs` 收集块级 `use`、规范化别名并恢复外层作用域。相同注错在旧收集器误通过，在新收集器报原始路径。基准上本机 `cargo xtask architecture-check`（运行 `91437`）退出 0，LAYER / CONTEXT / WRITER 精确匹配 **0 / 0 / 8**。 | 现行门禁回执，未运行提案判据。 |
| 基准的 `Cargo.toml` 与 `modules.toml` 只读预检（运行回执 `51def3`） | 27 个 workspace 包，26 个 `crates/` 和 `bins/` 包中有 91 条 normal/build 工作区依赖声明（含 optional 和 target 段）。下表的包级判据允许 90 条，1 条受测试 feature 限定，没有拒绝行。目录内 `crates/`、`bins/` 的 `src/` 有 386 个候选路径，其中 326 个单上下文、60 个共享。 | 包级结果没有证明符号级、模块级或所有 feature 配置的方向合规。源码新增行数为 **UNKNOWN**，见启用门槛。 |

预检以真实包名对齐声明（含 rename 的 `package`），从根和 target 段读取 normal/build，单独核对 optional feature。唯一需核对的声明是 `bins/maintenance/Cargo.toml:51` 的 `humaux-testkit`。默认 `cargo tree --locked -p humaux-maintenance -e normal --depth 1` 没有该边，增加 `--features test-support` 后出现，且 `bins/maintenance/src/lib.rs:20–21` 将 `throwaway` 限于该 feature 或测试。该行按 [ADR-0066 D-Q](0066-release-bundle-hardening-rehearsal.md#d-q--routine-ops-move-into-humaux-maintenance-s4) 的测试支撑处理。实施时须对实际发布 feature 复核隔离，发现进入生产构建时归 H，查明并修复后才可启用。源码证据与预检回执分别在 `.orchestrator/cards/M01-5-GAP/evidence/adr-0139-architecture-bf162dc9.log` 和 `adr-0139-manifest-preflight.log`。

## 判据

推荐在 `cargo xtask architecture-check` 增加独立的 `HEX-DIRECTION`。先复用 #787 收集器、`hex_index` 的模块与 re-export 索引、现有 Cargo manifest 解析。需要新增引用位置或种类时只补所需字段。保留现有 LAYER、CONTEXT、WRITER 和 COVERAGE 判据。包级方向检查覆盖 Cargo normal/build 声明及 alias、optional 和 target-specific 声明，供源码判定使用。源码检查覆盖各生产 Cargo target 可达的模块，包含共享与同上下文源码。使用实际 Cargo target 根和模块声明，处理 inline 模块、`#[path]`、同路径多 target，以及 feature 分支。模块角色取自职责与合法契约。文件中的 `Depends-on`、crate home 和 `may_depend_on` 不授予越层权限。

| 生产角色 / 当前落点 | 允许的直接方向 |
|---|---|
| 内核与领域（`domain`、`contracts`，另有编译工具 `fail-closed-macro`） | 保留 G-M01-3 的 L0 围栏。当前三者的 normal/build 工作区出边集合为空。域内纯规则可在本层调用。 |
| 应用与出站端口声明（`application`） | `domain`、`contracts`、`projection`、`retrieval` 的纯逻辑与值。消费者在应用层声明窄端口，实现持有 I/O。禁止引入协议实现、具体出站实现、运行时配置或测试工具。 |
| 投影与检索计算（`projection`、`retrieval`） | 投影可用 `domain`。检索可用 `domain`、`contracts`，以及既有 `telemetry::degrade` 的 §53.3 出口（`retrieval/src/envelope.rs:44`、`rerank.rs:21`）。具体 Qdrant、SQL、模型及网络实现留给出站角色。 |
| 技术支持 | 技术方向限于 `cache → domain / telemetry`、`telemetry → domain / fail-closed-macro`、`infra-cell → infra-network / domain`、`infra-egress → infra-network / domain / contracts` 和 `local-secret-scan → domain / projection / retrieval`。`infra-network` 无工作区出边。既有网络、外部披露、扩展和版别闸继续同时检查。新增可消费能力需按目标职责评审。 |
| 协议（`protocol`） | 使用应用入口、领域与契约，保持解析和 wire 映射边界。不得借应用 re-export 引入具体出站实现。 |
| 入站运行路径（`bins/*` 中请求、CLI 和 worker loop） | 应用入口、领域和契约、对应协议、计算与进程所需技术能力。现有 DTO 禁令继续适用。单一 bin manifest 可以包含多个角色的依赖。源码逐处按角色判定。入站小写自由调用扩面由 U2 决定。 |
| 出站实现（`adapters`、`retrieval-provider`、`public-pool` 的 I/O，以及嵌入 bin 的出站客户端） | 实现应用声明的端口，可用领域、契约、计算、明确的技术能力。同职责出站协作另受 CONTEXT、版别围栏与 D7a 限制。禁止导入协议入口或进程。实际事务保持在 PG adapter 内。混合 crate 按实际内容定角色。`public-pool/src/bootstrap.rs` 实现端口并执行仓储调用，属于出站实现。`public_pool::vocab::model` 属纯接口，消费它不授予同 crate 的 repo 实现访问权限。 |
| 组合入口（配置、资源构建与接线） | 可在明确的接线范围引用具体实现和 typed pool，并注入应用端口。装配授权按纯接线文件或具名函数绑定，对混合入口只承认获准的构造与注入位置。相邻 handler、运行循环和回调不继承授权。 |

`xtask` 和真正的测试支撑仍参与归属对账。其测试引用不参与产品方向判断。生产 target normal/build 依赖测试工具应报错。豁免需要 Cargo 目标与 cfg 共同证明该边只在测试或明确隔离的测试 feature 可达。文件名、可选依赖或 `#[allow]` 单独不能证明隔离。台账可按包默认角色加明确的路径覆写，复用 `modules.toml` 归属项。重复、缺失角色或无法区分的生产路径进入待处置，禁止借共享归属或 fallback 去掉检查。

解析 import、re-export、类型、trait 及能确定来源的路径，检查引用方、每个 facade 的导出和最终实现归属。消费方只看见合法端口，由装配注入实现时允许。通过允许的 facade 拿到禁止层的具体符号时按真实目标判。对应用与内核等禁止方向，能解析到的完整限定路径和别名等价。首版只对已解析的静态证据作违规断言，未决的生产跨层候选须入 H。宏展开、动态分派和 Rust 名称解析不在现有语法索引的证明范围。若新生产边主要出现在这些位置，或注错证明合法源码路径能稳定绕过已启用的判据，升级提案需核对 Cargo feature/target 与编译器级解析。

方向检查先于上下文豁免。同上下文、共享文件、已允许的 `may_depend_on` 和 [ADR-0132](0132-residual-cross-context-exceptions.md) 的现有例外没有越层授权。D7a 合法窄门仅在有权 PG adapter 的同一事务内可通过。以 `in_txn_door` 提供登记依据，实施时对每条实际调用核对源位置和具体目标。把同一调用移到应用或入口即失效，真实 PG 事务注错继续由 §79 验证。

## 基线影响与启用

本 ADR 提交后的 **0 / 0 / 8** 由已有闸复验。包级预检没有需登记的新拒绝行。唯一的测试支撑声明有上文逐行依据。新规则的源码差集尚未获得，当前不能量化。首张实现卡在一个固定 main SHA 上出完整候选差集，逐行记录 `源文件:行 / 角色 / 解析后的目标 / 角色 / 规则 / 根据 / 处置`。同一稳定键的多处引用合并为一行并保留全部行号。比对真实活跃的旧基线与 ADR-0132 例外键，禁止把现有判错误报为新增债务。

| 处置 | 逐行准入依据 |
|---|---|
| R | 违规依赖可消除。迁移到已有应用端口，或将纯逻辑搬回正确层，提供该行消失及行为不变证明。 |
| X | 有持续必要性且获得单独批准的窄例外。精确键、所有人、依据、不变量、正负控、退出或复审条件齐备。默认没有新增 X。 |
| M | 当前证据支持角色或已发布契约映射纠正。先改真源，跑方向、上下文及覆盖回归。新增目录边本身不构成方向许可。 |
| B | 职责或事务耦合需新边界。先写端口和事务契约，再拆实现卡。 |
| H | 名称、角色、可达性或合法性未证。保留行号和待核证据，进入启用阻塞。 |

推荐新方向臂以零未处置违规启动。先审全部新增行，再收敛 R、M、B，H 保持阻塞。X 仅在单独裁决后进入精确例外清单，逐行检测 stale、重复及替换。缺证据的初始报告不能当作通过。保留原三份基线及其对账。候选新增行数或处置变化必须重绑源码 SHA，并在启用前独立复核。

### 小写直接调用

推荐将入站运行路径的小写 adapter 自由调用另开 ADR。历史 `MEASURE.md` 的逐行表有 **48 个文件＋符号键、63 个调用点、13 个文件**，其中 8 个是装配候选，19 个是持久化直调候选（优先审 R，需新事务契约时为 B），21 个是纯逻辑或遥测归位候选（按用途审 R/M/B）。48 行是待在当前 main 复测的历史候选。8 个装配键须逐个证明接线角色，证实后是允许项。无法证明的候选保留 H。

把所有小写调用直接交给旧 DTO 判据会把装配、纯逻辑和业务 I/O 的处理混在一起，且历史探针只收集直接调用，无法代表方法和回调。分卡后先更新清单，再裁定运行中的 I/O、纯逻辑归位和装配边界。以直调、注入端口、可疑间接调用三类注错定义新的可测范围。本提案的包和模块方向已经禁止的边仍按其原始目标判断，无需增加小写调用键。

## 验收注错设计

在独立磁盘夹具走 `architecture-check` 的实际门禁入口，复用 HEX 的 fixture 和报告方式。每组保存惰性或旧门实测结果、启用后精确诊断、删除或恢复后通过的 run id，绑定源码及夹具 SHA。

| 注错 / 对照 | 必须观察到的结果 |
|---|---|
| 同一上下文的应用模块给出站 DTO 设函数块内别名，或共享的应用模块通过 re-export 引用该 DTO | 旧分层闸对夹具该边漏报。方向臂两种情况均红并定位原始目标。恢复为消费应用端口后绿。 |
| 合法应用端口由出站实现，接线根构造并注入。随后将同一具体引用搬到混合文件里的 handler | 合法组合与合法端口均绿。搬到 handler 后红，恢复后绿。 |
| 已登记 PG 同事务窄门，对照将调用搬到应用层或替换未登记目标 | 窄门绿，两个反例各自红，恢复后绿。真实 PG 原子性接受标准仍按 §79。 |
| dev-only 和隔离 `test-support`，对照给生产 target 添一条改名、optional 或 target-specific 的反向 manifest 边 | 测试配置绿，生产声明逐个红。删除违规声明恢复绿，未归属文件仍由 COVERAGE 点名。 |
| 角色缺失、冲突或不可解析的生产候选，及用同数量的新键替换已批准例外 | 精确点名并阻断启用。补齐证明或恢复精确键后绿。空例外集以注入的夹具例外做双向对账。 |

最后在最新 main 的同树基准上复跑 fmt、Clippy、定向用例和 `cargo xtask architecture-check`，确认包含旧规则的 **0 / 0 / 8**、新规则已审差集和零未处置项。现有闭合事务、版别与上下文门不得失效。独立复核核对正负控及具体角色目录。仅宣告通过各已覆盖静态判据。

## 实施拆卡

每张卡用最新 main 锁定精确写集。下列额度含登记和生成文件。出现更大的业务改动时按一条要消除的边拆分。

| 卡及上限 | 责任与出场 |
|---|---|
| M01-5-DIRECTION-INVENTORY（≤4 文件） | 在 `xtask/src/architecture_check.rs` 复用引用与 manifest 解析，在 `docs/architecture/modules.toml` 登记角色所需覆写，最多一个生成依赖文档和一个证据文件。先出只读差集、覆盖分母、无法解析范围和逐行处置。该阶段通过只读运行取得证据。 |
| M01-5-DIRECTION-REPAIR-`<scope>`（每张 ≤10 文件） | 仅在有已确认新增行时开卡。每条路径按上下文、角色和真实事务边界分组。单卡最多 2 个入口/装配、2 个应用/端口、2 个出站或纯算法、2 个测试、2 个目录/生成文件。卡面须点名精确路径、受影响契约和恢复绿的回执。 |
| M01-5-DIRECTION-GATE（≤5 文件） | `xtask/src/architecture_check.rs` 接正式检查与夹具，`docs/architecture/modules.toml` 校验角色。如有批准的 X，在 xtask 下新增单一精确例外文件。允许 1 个生成依赖文档与 Baseline §78 的一行索引。固定输入跑完全部注错与归还对照，现有基线和上下文键保持。 |

## 待产品负责人裁决

1. **U1 生效策略**。推荐先出差集、消债后以独立 `HEX-DIRECTION` 启用，保留 0 / 0 / 8。默认 0 个新 X，确需 X 时逐行另批。
2. **U2 入站小写调用**。推荐单列后续 ADR，刷新 48 键盘点后再定政策。当前卡只批准可证明的层方向与装配范围。
3. **U3 混合入口授权粒度**。推荐纯接线文件可整体登记，混合入口仅登记具名接线位置。若归属证据不足，先把接线挪到既有 bootstrap 再放行。
