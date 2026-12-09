# ADR-0139 — 层方向覆盖

- 状态 — U1–U3 已裁决，实施待启用
- 日期 — 2026-11-22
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

在 `cargo xtask architecture-check` 增加独立的 `HEX-DIRECTION`。先复用 #787 收集器、`hex_index` 的模块与 re-export 索引、现有 Cargo manifest 解析。需要新增引用位置或种类时只补所需字段。保留现有 LAYER、CONTEXT、WRITER 和 COVERAGE 判据。包级方向检查覆盖 Cargo normal/build 声明及 alias、optional 和 target-specific 声明，供源码判定使用。源码检查覆盖各生产 Cargo target 可达的模块，包含共享与同上下文源码。使用实际 Cargo target 根和模块声明，处理 inline 模块、`#[path]`、同路径多 target，以及 feature 分支。模块角色取自职责与合法契约。文件中的 `Depends-on`、crate home 和 `may_depend_on` 不授予越层权限。

| 生产角色 / 当前落点 | 允许的直接方向 |
|---|---|
| 内核与领域（`domain`、`contracts`，另有编译工具 `fail-closed-macro`） | 保留 G-M01-3 的 L0 围栏。当前三者的 normal/build 工作区出边集合为空。域内纯规则可在本层调用。 |
| 应用与出站端口声明（`application`） | `domain`、`contracts`、`projection`、`retrieval` 的纯逻辑与值。消费者在应用层声明窄端口，实现持有 I/O。禁止引入协议实现、具体出站实现、运行时配置或测试工具。 |
| 投影与检索计算（`projection`、`retrieval`） | 投影可用 `domain`。检索可用 `domain`、`contracts`，以及既有 `telemetry::degrade` 的 §53.3 出口（`retrieval/src/envelope.rs:44`、`rerank.rs:21`）。具体 Qdrant、SQL、模型及网络实现留给出站角色。 |
| 技术支持 | 技术方向限于 `cache → domain / telemetry`、`telemetry → domain / fail-closed-macro`、`infra-cell → infra-network / domain`、`infra-egress → infra-network / domain / contracts` 和 `local-secret-scan → domain / projection / retrieval`。`infra-network` 无工作区出边。既有网络、外部披露、扩展和版别闸继续同时检查。新增可消费能力需按目标职责评审。 |
| 协议（`protocol`） | 使用应用入口、领域与契约，保持解析和 wire 映射边界。不得借应用 re-export 引入具体出站实现。 |
| 入站运行路径（`bins/*` 中请求、CLI 和 worker loop） | 应用入口、领域和契约、对应协议、计算与进程所需的已登记技术能力。从入站运行路径直接调用具体出站小写自由函数按 U2 判红，DTO 继续由已有规则检查。单一 bin manifest 可以包含多个角色的依赖。源码逐处按角色判定。 |
| 出站实现（`adapters`、`retrieval-provider`、`public-pool` 的 I/O，以及嵌入 bin 的出站客户端） | 实现应用声明的端口，可用领域、契约、计算、明确的技术能力。同职责出站协作另受 CONTEXT、版别围栏与 D7a 限制。禁止导入协议入口或进程。实际事务保持在 PG adapter 内。混合 crate 按实际内容定角色。`public-pool/src/bootstrap.rs` 实现端口并执行仓储调用，属于出站实现。`public_pool::vocab::model` 属纯接口，消费它不授予同 crate 的 repo 实现访问权限。 |
| 组合入口（配置、资源构建与接线） | 可在明确的接线范围引用具体实现和 typed pool，并注入应用端口。纯接线文件可整体登记。混合入口只登记具名接线位置。相邻 handler、运行循环和运行期回调按自身角色检查。归属证据不足时先将接线搬到既有 bootstrap。 |

`xtask` 和真正的测试支撑仍参与归属对账。其测试引用不参与产品方向判断。生产 target normal/build 依赖测试工具应报错。豁免需要 Cargo 目标与 cfg 共同证明该边只在测试或明确隔离的测试 feature 可达。文件名、可选依赖或 `#[allow]` 单独不能证明隔离。台账可按包默认角色加明确的路径覆写，复用 `modules.toml` 归属项。重复、缺失角色或无法区分的生产路径进入待处置，禁止借共享归属或 fallback 去掉检查。

解析 import、re-export、类型、trait 及能确定来源的路径，检查引用方、每个 facade 的导出和最终实现归属。消费方只看见合法端口，由装配注入实现时允许。通过允许的 facade 拿到禁止层的具体符号时按真实目标判。对应用与内核等禁止方向，能解析到的完整限定路径和别名等价。首版只对已解析的静态证据作违规断言，未决的生产跨层候选须入 H。宏展开、动态分派和 Rust 名称解析不在现有语法索引的证明范围。若新生产边主要出现在这些位置，或注错证明合法源码路径能稳定绕过已启用的判据，升级提案需核对 Cargo feature/target 与编译器级解析。

方向检查先于上下文豁免。同上下文、共享文件、已允许的 `may_depend_on` 和 [ADR-0132](0132-residual-cross-context-exceptions.md) 的现有例外没有越层授权。D7a 合法窄门仅在有权 PG adapter 的同一事务内可通过。以 `in_txn_door` 提供登记依据，实施时对每条实际调用核对源位置和具体目标。把同一调用移到应用或入口即失效，真实 PG 事务注错继续由 §79 验证。

## 基线影响与启用

本 ADR 提交后的 **0 / 0 / 8** 由已有闸复验。包级预检没有需登记的新拒绝行。唯一的测试支撑声明有上文逐行依据。小写调用候选见附录。完整方向差集仍为 **UNKNOWN**，由盘点卡在固定的最新 main SHA 上实测，逐行记录 `源文件:行 / 角色 / 解析后的目标 / 角色 / 规则 / 根据 / 处置`。同一报告键的多处引用合并为一行并保留全部位置。原基线与 ADR-0132 键仅用于追溯既有结论，不能减去 `HEX-DIRECTION` 差集。即使跨上下文边已在 ADR-0132 获准，越层命中仍逐行做 R/X/M/B/H。

| 处置 | 逐行准入依据 |
|---|---|
| R | 违规依赖可消除。迁移到已有应用端口，或将纯逻辑搬回正确层，提供该行消失及行为不变证明。 |
| X | 有持续必要性且获得单独批准的窄例外。精确键、所有人、依据、不变量、正负控、退出或复审条件齐备。默认没有新增 X。 |
| M | 当前证据支持角色、具名接线位置或已发布契约的映射纠正。先改真源，跑方向、上下文及覆盖回归。新增目录边本身不构成方向许可。 |
| B | 职责或事务耦合需新边界。先写端口和事务契约，再拆实现卡。 |
| H | 名称、角色、可达性或合法性未证。保留行号和待核证据，进入启用阻塞。 |

新方向臂以零未处置行启用。先审全部新增行，再收敛 R、M、B，H 保持阻塞。默认零新增 X。X 仅在产品负责人逐行裁决后进入精确例外清单，逐行检测 stale、重复及替换。缺证据的初始报告不能当作通过。保留原三份基线及其对账。候选新增行数或处置变化必须重绑源码 SHA，并在启用前独立复核。

### 小写直接调用

U2 覆盖 `bins/*` 可达的生产 Rust 源码。检查直接调用表达式中解析为小写自由函数的目标。使用真实定义的角色判断，包括 `adapters`、`public-pool`、`retrieval-provider` 和登记为出站的进程内客户端。正常的应用入口、注入端口调用和已登记的技术能力通过。大小写只筛选候选，函数身份和目标角色由解析出的定义及登记决定。

1. 全限定、`use` 直接导入、模块或函数别名、块内别名、raw identifier 与可解析 re-export 的同一目标归一。只有调用发生才记入 U2 调用清单。单独的 import 按原有依赖判据及本 ADR 的一般方向判据处理。函数值经回调或变量逃逸、无法解析的疑似具体出站调用记 H 并留证据。方法、动态分派及宏展开不计入直接自由调用覆盖，已能证明违反其他判据的路径仍按对应闸处理。
2. 报告按规范源文件和规范目标聚合，保留全部行号、具名调用位置、Cargo target/feature 与角色判定。许可按每个调用点判定。同一报告键里有一个调用点越界即报违规，同文件另一处装配不能抵消。重复诊断保留归属来源并合并同一处新增债务。
3. U3 的接线登记只放行已经证明的构造、初始化和注入。混合位置的登记键绑定文件、具名实现或函数及允许目标。裸 repo 调用、运行期闭包和执行调用不继承外层接线授权。已明确登记的出站端口实现按出站协作规则判断，保留事务、版别与 CONTEXT 限制。

H2 比较 #217 前后冷、暖工件时，以旧、新 `Cargo.lock` 全文的 Git blob 对绑定 crates.io 来源、归档校验和及依赖图。对 `same-file-role` 的未登记 ALLOW，仅当 rustc 声明来自这两个 `serde_core` 归档的同一 trait 方法时，允许路径中的包版本从 1.0.229 变为 1.0.230。`Serialize::serialize` 位于 `src/ser/mod.rs:265:5`，`Deserialize::deserialize` 位于 `src/de/mod.rs:561:5`。原始行保留两个版本的路径，逐项比较调用方、角色、选中定义、判定和次数。其他锁文件组合按原始定义文件比较。准入回执须分别记录草稿 PR 的生产与比较步骤，以及合并后 resolver 首次实际选中的 main SHA、run 和 artifact。

H3D 为 gateway 的语义召回装配补充编译器证据。它从实际 Tokio 进程入口的无参 `serve` 分支追踪静态调用，跨 bin 和 lib 时用 rustc 的定义哈希对接。沿途每个装配函数只允许一个引用，异步调用须直接 `await`，`GatewayBootstrap::build` 须在同一语句块内早于监听。配置前置语句和 `Result` 早退保留原有顺序。三处构造分别核对实际类型化端口与消费参数，embedding 允许同一实例另外供 readiness 使用。H2 仍要求逐处精确登记。H3D 不新增生产登记。运行期按请求装配、函数值间接调用以及其他二进制的模式分派不在本次证据范围。

H3E 为 `retrieval-worker` 和 `private-worker` 补充字面 CLI 模式的启动证据。仅从真实 Tokio 入口出发，核对参数来自进程、参数个数为一、模式由字面量匹配、异步启动调用直接等待。retrieval-worker 的 `--serve-rpc` 在守卫绑定前装配 readiness 与 rerank，由绑定后交给服务的 router 消费两个类型化应用端口。private-worker 的 RPC 与 Distill 两条启动路径共享 bootstrap；RPC 由 `--serve-rpc` 选择，Distill 由 `--distill-once` 或 `--distill-serve` 选择。编译器跨 bin/lib 核对所有引用及共享配置和 DNS resolver 的去向，直到实际提交给 RPC 或 Distill。动态模式、模式分支外装配和请求期构造不在此证据范围。H2 逐处精确登记要求继续适用。

H4 在 H2-068 核对 rustc 解析出的 `Default::default` 实现。精确登记同时绑定调用位置、选中的实现定义、默认策略的纯值体以及它在 `with_egress_transport` 中的第 5 个参数位置。选中 trait 自带方法体时，声明与选中定义相同。泛型调用点可产生不同的单态化目标，H2 保留其开放分派状态。H4 的登记仅覆盖这一处策略参数，ENFORCE 维持 HOLD。

`MEASURE.md` 的历史同口径为 48 键、63 个调用点。用当前基准的 #787 收集器复测得到 **51 键、66 个调用点**。47 个历史键仍在，新增 4 个 `gateway/src/auth.rs` 键。原 `gateway/src/guard.rs` 的 `confirm_token_repo::mint_with_audit` 键离开旧扫描域，同一目标在 `gateway/src/bootstrap.rs:2839` 的运行期闭包中仍在，按 B 处置。

扩大只读候选扫描，在 74 个 `bins/*/src` Rust 文件上使用 #787 的作用域与 alias 解析，观察三个具名 crate 根下的直接小写路径，包含旧排除文件及 postgres 配置调用。排除明确的测试支撑文件和 `cfg(test)` 模块。共 **97 键、115 个调用点、22 个文件**，含历史同口径的 51 键。逐键结果为 **R 28 / X 0 / M 42 / B 21 / H 6**，见附录。M 中接线另按 U3 登记，出站与遥测按角色审核。该探针未展开宏、跨文件 re-export 或编译特征图，也未纳入进程内客户端的完整角色索引。盘点卡以真实生产 target 和 feature 校验全量覆盖及候选角色。语法夹具验证三种写法归一并排除遮蔽和测试模块，不构成正式门禁注错。

本地证据位于 `.orchestrator/cards/M01-5-GAP/evidence/`。探针 `adr-0139-call-probe.py` SHA-256 `f7bf74567c1d0a48fe383eaad6c38fa78481cee54963d039536bb70fc2e750f3`，原始带具名位置的 `adr-0139-calls-bf162dc9.tsv` SHA-256 `fd0f989f3be966b017f5cd6a197a1981165b850a392ee7b2677322c1b8bf3f9f`。两次读取产生相同字节，探针夹具输出记录在 `adr-0139-call-probe-fixture.tsv`。

## 验收注错设计

在独立磁盘夹具走 `architecture-check` 的实际门禁入口，复用 HEX 的 fixture 和报告方式。每组保存惰性或旧门实测结果、启用后精确诊断、删除或恢复后通过的 run id，绑定源码及夹具 SHA。

| 注错 / 对照 | 必须观察到的结果 |
|---|---|
| 同一上下文的应用模块给出站 DTO 设函数块内别名，或共享的应用模块通过 re-export 引用该 DTO | 旧分层闸对夹具该边漏报。方向臂两种情况均红并定位原始目标。恢复为消费应用端口后绿。 |
| 合法应用端口由出站实现，接线根构造具体适配器并注入。随后在混合文件的 handler 引用同一个具体 DTO 或构造器 | 合法组合与合法端口均绿。handler 的 DTO 或构造器引用报红，移除恢复绿。 |
| 在同一混合文件中，具名装配调用小写工厂通过，handler 通过全限定、直接导入、块内 alias 和 re-export 调用同一目标 | 每种 handler 写法都定位到同一规范目标，保留装配与违规位置，旧 DTO 规则的 verdict 保持。换成调用已注入端口后精确恢复绿。 |
| 把具名接线位置换成异名函数或移入运行期闭包，保留原登记。另把具体函数当值交给不能解析的回调 | 超出登记范围的直调红。回调产生 H 并阻断启用。抽取到已证明的出站端口实现再注入后绿，测试支撑内等价调用也通过。 |
| 已登记 PG 同事务窄门，对照将调用搬到应用层或替换未登记目标 | 窄门绿，两个反例各自红，恢复后绿。真实 PG 原子性接受标准仍按 §79。 |
| dev-only 和隔离 `test-support`，对照给生产 target 添一条改名、optional 或 target-specific 的反向 manifest 边 | 测试配置绿，生产声明逐个红。删除违规声明恢复绿，未归属文件仍由 COVERAGE 点名。 |
| 角色缺失、冲突或不可解析的生产候选，及用同数量的新键替换已批准例外 | 精确点名并阻断启用。补齐证明或恢复精确键后绿。空例外集以注入的夹具例外做双向对账。 |

最后在最新 main 的同树基准上复跑 fmt、Clippy、定向用例和 `cargo xtask architecture-check`，确认包含旧规则的 **0 / 0 / 8**、新规则已审差集和零未处置项。现有闭合事务、版别与上下文门不得失效。独立复核核对正负控及具体角色目录。仅宣告通过各已覆盖静态判据。

## 实施拆卡

每张卡用最新 main 锁定精确写集。下列额度含登记和生成文件。出现更大的业务改动时按一条要消除的边拆分。

| 卡及上限 | 责任与出场 |
|---|---|
| M01-5-DIRECTION-INVENTORY（≤4 文件） | 接在 CALL-INVENTORY 后。复用其收集结果以及 manifest、角色和 re-export 索引，合并完整方向差集与覆盖分母。写集限 `xtask/src/architecture_check.rs`、`docs/architecture/modules.toml`、最多一个生成依赖文档及一个证据文件。 |
| M01-5-DIRECTION-REPAIR-`<scope>`（每张 ≤10 文件） | 仅在有已确认新增行时开卡。每条路径按上下文、角色和真实事务边界分组。单卡最多 2 个入口/装配、2 个应用/端口、2 个出站或纯算法、2 个测试、2 个目录/生成文件。卡面须点名精确路径、受影响契约和恢复绿的回执。 |
| M01-5-DIRECTION-GATE（≤5 文件） | 所有盘点与处置通过后，`xtask/src/architecture_check.rs` 接正式检查与夹具，`docs/architecture/modules.toml` 校验角色。如有批准的 X，在 xtask 下新增单一精确例外文件。允许 1 个生成依赖文档与 Baseline §78 的一行索引。跑完层方向和 U2 的注错与归还对照，现有基线和上下文键保持。 |

U2 新增 **15 张实施卡**。先完成 CALL-INVENTORY，合并方向差集后再按下表派发。名称的前缀为 `M01-5-DIRECTION-CALL-`，附录使用后缀指明每键实施组。组内按已确认的 R/M/B 处置和 H 核证据。触及相同文件的卡串行。每卡派发前锁定精确写集，依赖声明、生成文件与测试都计入上限。

| 新增卡后缀 | 文件上限 | 责任和专项验收 |
|---|---:|---|
| INVENTORY | 4 | 首卡。在现有收集器增加只读调用观测，核验真实目标、alias、re-export、feature 与具名位置，发布带 R/X/M/B/H 的全量差集和覆盖分母。 |
| WIRING | 6 | 在角色目录登记逐处 M。复用现有 bootstrap 与出站实现。以同文件接线正例、handler 与运行闭包反例验收。 |
| GATEWAY-AUTH | 10 | grant/工作区读取和凭据触达端口。锁定撤销、当前可见性、并发批写与取消行为。 |
| GATEWAY-OAUTH | 10 | 静态注册、DCR、chooser 候选和出码的窄边界。真实 OAuth/MCP 客户端矩阵，保留候选权限和原子出码的真实 PG 反例。 |
| GATEWAY-BILLING | 8 | webhook 的幂等 inbox 入口，保留重复、应答顺序及失败见证。 |
| GATEWAY-COORD | 10 | 任务读写应用入口，锁定任务归属与状态顺序。 |
| GATEWAY-MEMORY | 10 | 记忆目标拒绝及确认 mint/audit，保留授权与同事务故障对照。 |
| GATEWAY-NORMALIZE | 9 | 将 affect/subject 与 JSON 纯校验归位，保留 wire 错误及拒绝行为。 |
| MAINT-SWEEP | 10 | 收口 scheduler 的六个 PG 调用，保证角色、阈值、限量、幂等及原窄门不变量。 |
| MAINT-OPS | 8 | tenant onboarding 的配额动作和 pepper 窗口的入口边界，保留命令权限及动作顺序。 |
| MAINT-BACKUP | 10 | 核验、绑定、预算历史读经窄端口，纯公式归位。核对回执和备份身份。 |
| MAINT-DRILL | 10 | 判定恢复接缝与闭包的实际角色，H 要有出站边界证据或搬迁。保留探测语义和数据源绑定。 |
| METRICS-MAINT | 10 | 维护指标归位，逐项核对计数、缺样和零样。 |
| METRICS-WORKER | 8 | 私有 worker 指标归位，保留名称、标签和计数。 |
| WORKER-CAPABILITIES | 10 | 角色健康、凭据检查、wire 翻译、readiness 连接设置。锁定拒绝语义与 fresh probe 行为，H 逐处核证。 |

## 产品负责人已裁决

1. **U1 生效策略 — 已裁决**。先出差集，消债至零未处置行后以独立 `HEX-DIRECTION` 启用。`0/0/8` 保持。默认零新增 X，确需例外时由产品负责人逐行另批。
2. **U2 入站小写调用 — 已裁决**。并入本 ADR 的分层判据、注错和实施拆卡。刷新历史盘点后逐键处置，混合接线按 U3。
3. **U3 混合入口授权粒度 — 已裁决**。纯接线文件可整体登记。混合入口只登记具名接线位置。归属证据不足先把接线搬到既有 bootstrap。

## 附录 — 调用候选逐键处置

† 表示历史同口径在当前基准测得的键。每行保留该键的全部调用行号。M 为待登记的具体角色或接线位置，H 为启用阻塞。表中的类与实施组须在盘点卡按实际可达性和定义角色复核。

| 源文件与行（相对 `bins/`） | 规范调用目标 | 处置 | 依据及实施组 |
|---|---|---|---|
| `admin/src/mechanism.rs:24` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `billing-worker/src/process.rs:22`† | `humaux_adapters::billing_processor_repo::processor_inbox` | M | 接线：构造 inbox 端口并交给 billing_process（WIRING） |
| `consolidation-worker/src/bootstrap.rs:167` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `consolidation-worker/src/inference_client.rs:209` | `humaux_adapters::private_inference_rpc::purpose_db_str` | M | 出站：PrivateReasoningPort 的请求编码（WIRING） |
| `gateway/src/auth.rs:345`† | `humaux_adapters::credential_repo::load_live_workspace_ids` | B | grant 生效与工作区可见性的读取边界（GATEWAY-AUTH） |
| `gateway/src/auth.rs:166`† | `humaux_adapters::credential_repo::mark_used` | B | 凭据触达写入与批队列取消语义（GATEWAY-AUTH） |
| `gateway/src/auth.rs:205`† | `humaux_adapters::credential_repo::mark_used_batch` | B | 凭据触达写入与批队列取消语义（GATEWAY-AUTH） |
| `gateway/src/auth.rs:336`† | `humaux_adapters::oauth_repo::begin` | B | grant 生效与工作区可见性的读取边界（GATEWAY-AUTH） |
| `gateway/src/billing_webhook.rs:142`† | `humaux_adapters::billing_repo::inbox_insert` | B | 入站持久化，保全幂等收件及应答顺序（GATEWAY-BILLING） |
| `gateway/src/bootstrap.rs:3049` | `humaux_adapters::affect_repo::recall_affect_reader` | M | 接线：构造 recall hydration 端口（WIRING） |
| `gateway/src/bootstrap.rs:2839` | `humaux_adapters::confirm_token_repo::mint_with_audit` | B | 运行期回调执行原子 mint/audit，从构造点拆出（GATEWAY-MEMORY） |
| `gateway/src/bootstrap.rs:2751` | `humaux_adapters::entitlement_repo::mcp_entitlement_for_tenants` | B | 绑定注册、候选批读或原子出码事务（GATEWAY-OAUTH） |
| `gateway/src/bootstrap.rs:3050` | `humaux_adapters::memory_repo::canonical_text_reader` | M | 接线：构造 recall hydration 端口（WIRING） |
| `gateway/src/bootstrap.rs:2677,2733` | `humaux_adapters::oauth_repo::begin` | B | 绑定注册、候选批读或原子出码事务（GATEWAY-OAUTH） |
| `gateway/src/bootstrap.rs:2781` | `humaux_adapters::oauth_repo::begin_chooser_consent` | B | 绑定注册、候选批读或原子出码事务（GATEWAY-OAUTH） |
| `gateway/src/bootstrap.rs:2706` | `humaux_adapters::oauth_repo::register_dcr` | B | 绑定注册、候选批读或原子出码事务（GATEWAY-OAUTH） |
| `gateway/src/bootstrap.rs:2631,2969,2980` | `humaux_adapters::postgres::commercial_write_quota` | M | 接线：在三个 store 构造点注入 quota 端口（WIRING） |
| `gateway/src/bootstrap.rs:588` | `humaux_adapters::retrieve::install_token_keys` | M | 接线：唯一进程 key-set 安装点（WIRING） |
| `gateway/src/mcp_application.rs:338,454,1447,1685`† | `humaux_adapters::affect_repo::parse_affects` | R | 纯输入解析或校验归位（GATEWAY-NORMALIZE） |
| `gateway/src/mcp_application.rs:2352`† | `humaux_adapters::affect_repo::parse_filter` | R | 纯输入解析或校验归位（GATEWAY-NORMALIZE） |
| `gateway/src/mcp_application.rs:2353`† | `humaux_adapters::affect_repo::parse_mood` | R | 纯输入解析或校验归位（GATEWAY-NORMALIZE） |
| `gateway/src/mcp_application.rs:301`† | `humaux_adapters::byok::json_has_nul` | R | 纯输入解析或校验归位（GATEWAY-NORMALIZE） |
| `gateway/src/mcp_application.rs:1537`† | `humaux_adapters::coord_repo::complete` | B | 任务写入或归属读取收口到应用入口（GATEWAY-COORD） |
| `gateway/src/mcp_application.rs:1543`† | `humaux_adapters::coord_repo::fail` | B | 任务写入或归属读取收口到应用入口（GATEWAY-COORD） |
| `gateway/src/mcp_application.rs:1531`† | `humaux_adapters::coord_repo::heartbeat` | B | 任务写入或归属读取收口到应用入口（GATEWAY-COORD） |
| `gateway/src/mcp_application.rs:1517`† | `humaux_adapters::coord_repo::submit` | B | 任务写入或归属读取收口到应用入口（GATEWAY-COORD） |
| `gateway/src/mcp_application.rs:2632`† | `humaux_adapters::coord_repo::task_of_run` | B | 任务写入或归属读取收口到应用入口（GATEWAY-COORD） |
| `gateway/src/mcp_application.rs:1603,1712,1809`† | `humaux_adapters::memory_governance_repo::refuse_note_targets` | B | 保留目标拒绝顺序及授权范围（GATEWAY-MEMORY） |
| `gateway/src/mcp_application.rs:333,453,1679,1888`† | `humaux_adapters::subject_repo::parse_declaration` | R | 纯输入解析或校验归位（GATEWAY-NORMALIZE） |
| `maintenance/src/backup.rs:301`† | `humaux_adapters::maintenance_repo::bind_backup_set` | B | 验证回执与绑定、估算读取边界（MAINT-BACKUP） |
| `maintenance/src/backup.rs:527`† | `humaux_adapters::maintenance_repo::estimate_from_set_bytes` | R | 纯预算公式归位（MAINT-BACKUP） |
| `maintenance/src/backup.rs:284`† | `humaux_adapters::maintenance_repo::first_verified_manifest` | B | 验证回执与绑定、估算读取边界（MAINT-BACKUP） |
| `maintenance/src/backup.rs:523`† | `humaux_adapters::maintenance_repo::newest_verified_set_repo_bytes` | B | 验证回执与绑定、估算读取边界（MAINT-BACKUP） |
| `maintenance/src/bootstrap.rs:294` | `humaux_adapters::maintenance_repo::tenant_page` | H | 恢复路径或回调执行 I/O，须证明具名出站位置或搬迁（MAINT-DRILL） |
| `maintenance/src/bootstrap.rs:113` | `humaux_adapters::provisioning::audit_maintenance_redrive` | M | 出站：MaintenanceGuardPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:127` | `humaux_adapters::provisioning::audit_retention_effect` | M | 出站：MaintenanceGuardPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:86` | `humaux_adapters::provisioning::install_maintenance_tenant` | M | 出站：MaintenanceGuardPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:95` | `humaux_adapters::provisioning::require_retention_admin` | M | 出站：MaintenanceGuardPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:289` | `humaux_adapters::rebuild::all_tenants` | H | 恢复路径或回调执行 I/O，须证明具名出站位置或搬迁（MAINT-DRILL） |
| `maintenance/src/bootstrap.rs:375` | `humaux_adapters::rebuild::close_run` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:225` | `humaux_adapters::rebuild::collection_names` | H | 恢复路径或回调执行 I/O，须证明具名出站位置或搬迁（MAINT-DRILL） |
| `maintenance/src/bootstrap.rs:236` | `humaux_adapters::rebuild::drill_closed_deps` | M | 接线：闭合投影运行依赖构造（WIRING） |
| `maintenance/src/bootstrap.rs:336` | `humaux_adapters::rebuild::issue_tickets` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:320` | `humaux_adapters::rebuild::open_run` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:317` | `humaux_adapters::rebuild::precheck` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:311` | `humaux_adapters::rebuild::streams` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:360` | `humaux_adapters::rebuild::verify_run` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:367` | `humaux_adapters::rebuild::verify_stream` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:344` | `humaux_adapters::rebuild::wait_drill_generation` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/bootstrap.rs:283` | `humaux_adapters::rebuild::worker_label` | H | 恢复路径或回调执行 I/O，须证明具名出站位置或搬迁（MAINT-DRILL） |
| `maintenance/src/bootstrap.rs:323` | `humaux_adapters::retrieval_provisioning::ensure_collection` | M | 出站：DrillProjectionPort 的实现（WIRING） |
| `maintenance/src/main.rs:398`† | `humaux_adapters::quota_repo::issue_window` | B | 租户开通后配额或集群 pepper 状态变更（MAINT-OPS） |
| `maintenance/src/main.rs:626`† | `humaux_adapters::role_hygiene::set_pepper_window` | B | 租户开通后配额或集群 pepper 状态变更（MAINT-OPS） |
| `maintenance/src/rebuild_cli.rs:65`† | `humaux_adapters::rebuild::maintenance_port` | M | 接线：投影维护端口构造（WIRING） |
| `maintenance/src/roles.rs:201`† | `humaux_adapters::role_hygiene::deploy_checks` | M | 接线：部署检查的 port、角色及连接配置（WIRING） |
| `maintenance/src/roles.rs:184`† | `humaux_adapters::role_hygiene::dsn_user` | M | 接线：部署检查的 port、角色及连接配置（WIRING） |
| `maintenance/src/roles.rs:194`† | `humaux_adapters::role_hygiene::probe_options` | M | 接线：部署检查的 port、角色及连接配置（WIRING） |
| `maintenance/src/roles.rs:160`† | `humaux_adapters::role_hygiene::role_dsn` | M | 接线：部署检查的 port、角色及连接配置（WIRING） |
| `maintenance/src/serve.rs:383`† | `humaux_adapters::confirm_token_repo::sweep_expired` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/serve.rs:787`† | `humaux_adapters::maintenance_repo::authority_i4_violations` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:422,427,448,453,592,595,613,670`† | `humaux_adapters::maintenance_repo::count_task_call` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:757`† | `humaux_adapters::maintenance_repo::maintenance_task_rows_total` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:746`† | `humaux_adapters::maintenance_repo::maintenance_task_runs_total` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:762`† | `humaux_adapters::maintenance_repo::partition_horizon_months` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:452`† | `humaux_adapters::maintenance_repo::reset_authority_i4_violations` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:426`† | `humaux_adapters::maintenance_repo::reset_partition_horizon_months` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:447`† | `humaux_adapters::maintenance_repo::set_authority_i4_violations` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:421`† | `humaux_adapters::maintenance_repo::set_partition_horizon_months` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:845` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `maintenance/src/serve.rs:376`† | `humaux_adapters::provider_budget::reap_expired_provider_budgets` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/serve.rs:776`† | `humaux_adapters::quota_repo::quota_window_horizon_seconds` | R | 遥测归位，保留缺样与零样差异（METRICS-MAINT） |
| `maintenance/src/serve.rs:359`† | `humaux_adapters::quota_repo::reap_expired` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/serve.rs:364`† | `humaux_adapters::quota_repo::renew_period` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/serve.rs:355`† | `humaux_adapters::stream_repo::expire_ingest_tickets` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/serve.rs:351`† | `humaux_adapters::stream_repo::sweep_lost` | R | 接入既有 scheduler/MaintenanceServePort，保留原 PG 窄门（MAINT-SWEEP） |
| `maintenance/src/switch_visible.rs:174`† | `humaux_adapters::retrieve::private_memory_projection_family` | R | 纯投影族键归位（MAINT-DRILL） |
| `maintenance/src/switch_visible.rs:131`† | `humaux_adapters::retrieve::visible_stream_counter` | M | 接线：构造计数端口并交给应用（WIRING） |
| `private-worker/src/bootstrap.rs:206` | `humaux_adapters::consolidation_reasoner::consolidation_prompt_contract` | M | 接线：推理配置或用例 I/O 端口构造（WIRING） |
| `private-worker/src/bootstrap.rs:121` | `humaux_adapters::contribution_reasoner::contribution_execution_io` | M | 接线：推理配置或用例 I/O 端口构造（WIRING） |
| `private-worker/src/bootstrap.rs:143` | `humaux_adapters::jobs::private_claim` | M | 出站：ContributionJobLease 的实现（WIRING） |
| `private-worker/src/bootstrap.rs:177` | `humaux_adapters::reasoning_route_admission::observe_route_health` | H | 运行回调记录健康，须明确实现角色或搬迁（WORKER-CAPABILITIES） |
| `private-worker/src/inference_rpc.rs:302`† | `humaux_adapters::private_inference_rpc::reasoning_failure` | R | wire 错误翻译归位（WORKER-CAPABILITIES） |
| `private-worker/src/main.rs:104`† | `humaux_adapters::distill_repo::private_distill_outputs_total` | R | 指标读取改走已发布的遥测接口（METRICS-WORKER） |
| `private-worker/src/main.rs:100`† | `humaux_adapters::distill_repo::private_distill_runs_total` | R | 指标读取改走已发布的遥测接口（METRICS-WORKER） |
| `private-worker/src/main.rs:108`† | `humaux_adapters::model_call_ledger::private_reasoning_usage_total` | R | 指标读取改走已发布的遥测接口（METRICS-WORKER） |
| `private-worker/src/main.rs:154` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `private-worker/src/route_providers.rs:396` | `humaux_adapters::byok::ssrf::https_host` | M | 出站：出站 provider 构造的 host 判据（WIRING） |
| `private-worker/src/route_providers.rs:332` | `humaux_adapters::reasoning_route_admission::credential_accounts` | H | 启动检查实际需要 PG 读，须明确窄端口（WORKER-CAPABILITIES） |
| `public-worker/src/main.rs:66` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `retrieval-worker/src/main.rs:274` | `humaux_adapters::postgres::load_pool_settings` | M | 接线：具名 connect_pool 配置（WIRING） |
| `retrieval-worker/src/main.rs:533`† | `humaux_adapters::projection_worker::projection_worker_port` | M | 接线：构造投影 worker 端口（WIRING） |
| `retrieval-worker/src/main.rs:739` | `humaux_retrieval_provider::adapters::embedding_provider_for_worker` | M | 接线：具名 provider 工厂（WIRING） |
| `retrieval-worker/src/main.rs:166` | `humaux_retrieval_provider::metrics::snapshot_cost_total` | M | 登记已独立的技术遥测模块及四个目标（WIRING） |
| `retrieval-worker/src/main.rs:152` | `humaux_retrieval_provider::metrics::snapshot_latency_seconds` | M | 登记已独立的技术遥测模块及四个目标（WIRING） |
| `retrieval-worker/src/main.rs:150` | `humaux_retrieval_provider::metrics::snapshot_requests_total` | M | 登记已独立的技术遥测模块及四个目标（WIRING） |
| `retrieval-worker/src/main.rs:161` | `humaux_retrieval_provider::metrics::snapshot_tokens_total` | M | 登记已独立的技术遥测模块及四个目标（WIRING） |
| `retrieval-worker/src/rpc.rs:182` | `humaux_adapters::postgres::load_pool_settings` | R | readiness handler 的纯配置移到连接构建边界，保留 fresh probe（WORKER-CAPABILITIES） |
