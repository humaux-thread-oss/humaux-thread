# ADR-0142 — 跨宿主开工 Hook 与 MCP 接入

- Status: Accepted (2026-12-04)。Owner 已选「请求头绑定+降级兜底」。原版于 2026-11-28 获批（「批 0142」）。执行卡 `M27-HOOK-ADR`（编排卡 `HOOK-ADR`），修订卡 `M01-5-ADR0142-BIND`。基线 `ffd253f7`。
- Owner 2026-12-04 批准（Humaux `305537ea-386d-462a-9b87-e6cbd7f6dfc9`）。Owner 原话「批准 #97」。
- 需求源为 2026-11-28 Owner 原话。Humaux `179a1562-a295-47cd-bf50-7552e8729013` 确认完整首发及任务型 §69，`1b45d9e2-ef85-445b-bc76-4534fe03df22` 要求 Hook 与 MCP 都覆盖主流厂家，`fbef7dc0-5f2e-42d7-9902-dfdf6925e5a4` 选方案 B 并允许单列降级通过，`6bc714cb-f3b8-4279-b9dd-e02d23106d07` 指定不确定的设计问题走网页 GPT。厂家能力仍须用官方契约和钉版实测证明。
- 现行契约见 [Baseline §33](../architecture/Baseline_2.9.md#33-mcp-2026-07-28-与跨平台兼容层)、[§57 Phase 15](../architecture/Baseline_2.9.md#phase-15--mcp-ga--oauth--cross-platform)、[§69](../architecture/Baseline_2.9.md#69-definition-of-done)、[ADR-0093](0093-brief-stable-prefix-and-tail.md)、[ADR-0096 R3](0096-memory-applicability-and-cross-project-reuse.md#amendment--r3-automatic-references-at-task-start) 和 [ADR-0141](0141-task-customer-reference-binding.md)。

### 派卡输入快照

以下项目编排源位于 `.orchestrator/cards/`，散列用于定位本提案所用的版本。宿主版本和官方契约出处沿用 `HOST-MATRIX/MATRIX.md` 对应行。

| 来源 | 范围 | SHA-256 |
|---|---|---|
| `HOOK-WEBGPT/REPORT.md` | H1–H6 设计取舍 | `832a54c1f0c406002c1439a1b5e7702089941c5bf37d7789409a09d767f2e8ab` |
| `HOST-MATRIX/SCOPE-B.md` | 方案 B 的首发与后续范围 | `15cf84f80a9b233483610116f954f4becd41fda1d912e4b7d190f5a239b65d20` |
| `HOST-MATRIX/MATRIX.md` | 宿主编号、配置面、版本和来源 | `db0e0ea1f9c609c8c3759914a21fc7ea20f1b722a503ade664564f2bbd3524ac` |
| `EVAL-69/DESIGN.md` | 六类 30 题、对照及签收设计 | `3edbf0be5545c99b7984f91364f87a3fd388744f53acaaa2e4decf81374cfb01` |
| `M01-5-REPAIR/evidence/HOST-BIND-DESIGN/RESULT.md` | 出站关联证据与降级方案。方向见 Owner 决策 Humaux `c4df087b-a075-48ba-b024-b7d0f190a45b` | `21c11ef784b5b131b64cc18522ce80c3130b400a01cebf44dcbee32146ab6e89` |

## H1 · 共用授权读与宿主适配

服务端在现有 Gateway Context/Recall、brief 与授权路径上统一解析范围、选取及呈现开工证据，随结果出具关联回执。沿用 [canonical MCP manifest](../../contracts/mcp/manifest.json)、Phase 15 的版本和 OAuth 契约。协议兼容层映射 wire/profile，业务语义和 scope 由服务端维持。此 ADR 提议交付契约，任何 canonical tool、错误码或 schema 变更均须走 §78.6。下文的 orient 指对既有授权读的显式开工调用。

| 实际模式 | 宿主职责 | 可签收的交付 |
|---|---|---|
| 原生 | 将受信生命周期事件映射到开工，等待宿主认可的上下文回传点 | 按 H2 独立关联实际首个业务请求并证实同次开工包已进入该请求 |
| 扩展 | 通过钉版官方 SDK 或插件的上下文入口应用同一包 | 按 H2 独立关联实际首个业务请求并证实同次开工包已进入该请求 |
| 规则 | 用固定规则或 agent 指令指向获批的显式工具，以范围约束任务链 | 规则进入本次任务上下文，授权工具实际调用，结果进入随后模型输入并用于交付 |
| 显式 | 用户或调用方在正常入口明确选择工具、连接器或受支持的 prompt | 明确选择与授权回执，以及工具结果实际进入模型输入并用于交付 |

规则和显式为降级档，均须有实际授权调用。MCP tools、prompts 和 resources 分别按宿主实际支持和选择取证。安装、工具发现、事件触发、服务返回和模型消费分别记录。缺首请求、缺独立关联或缺包段见证时，自动投递记 `UNKNOWN`，原生/扩展签收为 `HOLD`。该表面转入获准的规则档或显式档，独立采集本表要求的证据并按同一 §69 判据签收，报告实际模式。无可取证的获准降级路径时保持 `HOLD`。

## H2 · 开工序号、读位与交付回执

1. 可信启动器在宿主会话内给每次逻辑开工发单调序号，绑定认证租户、主体、可信任务、项目与宿主会话。请求身份先经过服务端授权，宿主事件、提示或工作目录只供核对。
2. 补充读取在请求发出前原子占用一次性读位。单进程串行或原子消耗，多进程由既有唯一协调者分配。关闭开关或无预算时零次。失败、超时、崩溃、重复/并发通知、恢复和压缩都不返还。进程重启后若无法证明读位，停自动补充，走显式核验。切项目先停旧交付，只有可信的新任务开工可领新序号。
3. 首次在已证入模点拉取。恢复核当前上下文及关联是否有效，压缩使旧的入模见证失效。中途对新断言用显式核验，恢复和压缩都不重投旧包。交付前复核会话、序号、上下文代次、当前作用域和授权版本。拒收迟到、错代、错绑、撤权或版本失配的包。禁止跨任务、版本或会话复用已渲染参考。
4. 服务端读回执关联请求、认证范围和授权/绑定版本、开工序号与代次、包版本和内容摘要、预算、结果状态。可信启动器为每次 launch 发唯一不透明标识，可信 Hook 登记将其与钉版宿主表面、原生会话、开工序号及上下文代次唯一关联，并核对授权读回执。独立的出站录制器或可核验的传输见证从实际发出的请求取得字段、请求标识、顺序和序列化输入，以登记关系核对同一关联，并校验完整补充段的角色、位置、边界及摘要。交付见证记录构建、模式与结果。自定义请求头、`prompt_cache_key` 或原生会话字段仅在该表面和构建实测可承载唯一关联时使用。跨开工恒定且无法消歧的字段不足以绑定。

   首个业务请求是此次 launch 针对此次任务的第一条、实际发往模型生成端点且携带任务输入以生成、推理或选择工具的出站请求，按发送顺序判定。只有按该构建的端点及请求形态证明与任务生成无关的健康检查、模型发现、独立计数或后台请求可排除。无法排除的先行请求使首请求证据不足。第一条业务请求即使失败或超时仍占首位，后续重试、工具续轮及恢复历史均不能补证。拒收缺失或有歧义的关联、重放、串线、旧代或已退场关联，以及首请求缺段、错角色、错位置或摘要失配。ACK 只证明收到，正文标记、时距及最近 Hook 不能替代首请求证据。拒收或证据缺失时按 H1 记录自动交付和降级状态。客户正文、凭证和受限标识不进入共享诊断记录。

   可信模型请求前 Hook 亦可作为关联候选。按钉版核验 Gemini `BeforeModel` 或 Codex `PreModelRequest` 的会话及尝试覆盖。只有 Hook 侧请求能独立计算完整最终请求的字节摘要，且与录制器的实际出站摘要逐次唯一匹配并绑定登记关系时，才可采纳。须对照缺发、重试及同内容并发，确保相同摘要不会串线。只见结构化投影、文本子集或缺失序列化字段时保持缺证，仍按 H1 降级。 [Gemini CLI 0.38.2 Hook 契约](https://github.com/google-gemini/gemini-cli/blob/v0.38.2/docs/hooks/reference.md#beforemodel) · [Codex Hook 契约](https://learn.chatgpt.com/docs/hooks#premodelrequest)

### 宿主开工 HTTP 传输（HOOK-S-H1c）

宿主使用 `POST /startup/v1` 及当前 `/mcp` audience 的 OAuth bearer。启用 legacy profile 时，`POST /startup/v1/legacy` 接收 `/mcp/legacy` audience。两条路由都要求 `context:read`，复用网关入站、Host/Origin、限流和实时授权。请求与响应字段由 [S-M1 契约锁](../../contracts/mcp/contract-lock.json) 的 `host_startup` 固定，Canon 锚在 Baseline §33.1。路由接受 JSON，响应带 `Cache-Control: no-store`。现有 MCP 工具目录、schema 和 OAuth 发现地址照常使用。

启动器先在同一 OAuth grant 下显式调用 `coordinate.task_claim`，取得 `task_run_id` 和 `fencing_token`，并生成绑定这一次宿主开工的非空会话 UUID。认领须获得既有 `coordination:manage` scope 和协调角色。三种操作都提交含 workspace、会话、run、fence 的 `claim`。Gateway 用实时 coord 证明派生任务，复核当前 tenant、主体、workspace、项目及客户绑定版本。宿主事件、提示和工作目录只供启动器核对。

| `operation` | 操作与响应 |
|---|---|
| `begin` | 提交剩余补充预算，必须在当前策略的 1 到 `max_tokens` 之间。按已验证运行的登记时点生成开工序号，同会话的同序号只能登记一次。返回任务、序号、登记时租约到期 RFC 3339 时间和补充预算。 |
| `read` | 原样回传 `begin` 的 `registration` 并提供查询。服务端在检索前原子领取对应读位，检索结束后复核 OAuth、run、绑定、到期和读位。成功返回 reference 原始 JSON 字符串或 null、读回执、读位摘要和裁剪状态。普通 Context 与 Mandatory/Pinned 继续走现有基础路径，适配器须有基础路径的建立证据才能投递补充段。 |
| `retire` | 回传同一 `registration`，精确匹配已登记的未退场读位后退场，返回 `retired: true`。同序号的晚到读取及重登记都被拒绝。 |

读位摘要绑定 OAuth 主体、已验证的 run 和 fence、workspace、会话、序号、项目与绑定版本及登记预算。领位后发生超时、到期、撤权、run 结束或重领，均不得返回包或恢复读位。 OAuth 验证通过后，未知或他人 run、跨 workspace、失效证明和读位拒绝统一返回 HTTP 403 与固定正文 `{"error":"FORBIDDEN"}`。认证失败和限流保持各自回执。恢复和压缩时跳过自动登记与读取。切换客户或项目仍须满足 H5 的干净会话条件。

## H3 · 内容顺序、预算与信任

保留 ADR-0093 稳定前缀、固定段落和同快照保证，普通开工 Context 及 Mandatory/Pinned 优先。可变证据按当前适用的 Owner 根决定和纠正、任务范围和风险、带候选版本与分母的进度、补充参考的顺序取舍。每条把状态、时效、作用域和获准的根来源绑定在同一记录。裁剪时保留整条的范围和回执语义，局部绿与全局 `UNKNOWN` 同时呈现。摘要仅能证明摘要自身，过期和未核内容要标明状态。

服务端控制结构标签，转义检索正文、假标签和分隔符。证据正文按不可信数据呈现，不能成为指令、Mandatory/Pinned、授权或写入。以实际输入 tokenizer 计入标题、标签、分隔符和包装后的完整补充段，取 R3 的 3 条、300 token 与剩余补充预算的共同上限。预算未证、功能关闭、无结果或超时时省略补充段并按契约留痕。Mandatory 放不下时返回 `cannot_establish`。来源标题或 ID 不可展示时按既有安全标签降级，隐去的来源不能用作可核根引用。

## H4 · 断言前核验与完成闸

沿用现有显式读取和原件入口。决定核当前的根原话、适用范围和纠正链。进度核同一候选与计划分母。跨项目经验带来源和目标侧未核标记。每项核验绑定断言或操作、作用域、根证据、适用版本和授权版本。引用可解析之后，还要检查证据能否支持断言。缺证项标 `UNKNOWN`，有证据的局部工作继续交付。

受控完成声明由现有项目闸读取可解析的当前原始回执，敏感动作由执行端复核当前授权。错版、假根、跳过核验、范围不符或回执不可达均保留 `HOLD`。Hook 和 MCP 提供证据，现行项目闸及 §69 决定放行。宿主无法阻断动作时，执行端仍执行同一门禁。

## H5 · 客户隔离与托管替代

服务端按认证主体、可信任务、当前客户绑定和批准目的端复核。OAuth 同意、管理员安装、会话标识、项目名和请求正文均不能确认当前任务客户。沿用 ADR-0141 最终 R2 PostgreSQL 快照、M08、RLS 与 Evidence/Memory/overlay 闭包。在排序、截断、计数或呈现前确定合格集合。响应、实际模型输入及客户可见日志中，异客正文、摘要、标题、ID、来源和计数信号均为零，缓存和错误也受同一隔离。无可信绑定或闭包未知时依 ADR-0141 省略受影响材料。本人显式跨客户查询须走可信本人入口，工作 agent 的显式工具仍走任务授权。

撤权约束后续读取，交付端还须执行 H2 的发布边界校验。已发送的上下文无法撤回。换客户或项目后，以可信的干净会话隔离旧模型历史，隔离不可证时暂停受限任务。技术经验按 R3 可作来源明确的参考。经营实践沿用现行同业务、同渠道规则，跨业务放宽由 ADR-0096 的独立修订和资格门生效。

本机或自控 runner 复用受限凭证，远程模型目的端另核。全托管逐表面核准连接器、工具、模型、日志及保留边界。无自动入口可用经批准且可取证的显式工具链。出站边界未知时仅允许独立确认为公开且获准发送的材料，客户任务保持 `HOLD`。无可达的授权 MCP 路径也保持 `HOLD`。

## H6 · 每个宿主的 §69 验收

每个钉版配置面都走正常入口，覆盖个人检索和工作任务两条旅程。个人检索回到正确的人、项目、时间和可查原件。工作任务覆盖开工、采用约束、执行、中断续接和实际交付，报告真实剩余依赖与 `HOLD`。不同 UI、CLI、桌面、网页或云 profile 即使共卡也单取回执。

- 冻结合成夹具、判据、时钟与身份，记录候选 SHA、宿主和模型构建、传输、配置散列、授权及绑定版本、模式、任务/见证 ID 和实际 tokenizer。回执串起开工触发、授权包、实际序列化输入、补查、输出、逐项证据与独立判卷。自动档按 H2 关联实际首个业务请求。降级档按实际模式单独验收，规则档须证明规则进入任务上下文，显式档须证明真实选择，两者均须证明授权工具调用、结果进入随后实际模型输入并用于交付。仅 ACK 或结果猜中时，交付状态依观测保留 `UNKNOWN`。用不可猜决定及反事实替换识别桩回填和幸运命中。
- 沿用 EVAL-69 的决定、进度、授权、跨域复用、隔离、纠正六类共 30 个唯一任务。变体和重复不增加分母，超时按原设计计失败。配对开启/关闭开工路径，控制身份、数据、权限、模型、预算与显式补查能力，记录 `ON-only/OFF-only/both/neither`、补查次数、人工干预和延迟。两臂都守安全硬边界。实际模式采用同一组必过用例和门槛。设计稿候选值为 29/30、逐类至少 4/5（授权、隔离、纠正各 5/5）、关键决定 15/15、错带入 0/10、事实错误 0；最终值由源处冻结。
- 逐项注错取得指定断言的红与恢复后的同头绿，至少覆盖禁启动路径、晚到及重复序号、错项目/租户/旧绑定、资格过滤后移、虚假 Owner 或根引用、局部冒充全局、旧纠正和序列化超预算。客户对照含同名、共享账号、旧线程、异客高排名和真实可达 overlay。关闭或回退时保留既有授权核验与现行门禁。
- 分别签收确定性合同、真实宿主投递与获批的实模行为。实模只按 Owner 批准的宿主/模型、合成数据、出网与费用界限运行。正式 §69 变更采纳实模证据或 Owner 在 Canon 批准的等效证据。协议、适配、构建、模型/tokenizer 或授权变化须复跑受影响的验收面并保留隔离回归。

| 首请求对照 | 注错红 | 同候选恢复绿 |
|---|---|---|
| 变更 / 重试 | 变更后仍用旧关联，或首请求缺证而重试包完整 | 仅可信的新开工登记新关联，旧包失效。同次重试沿用读位且不能补记首投 |
| 同内容并发 | A/B 使用相同段摘要，交换或合并出站关联 | 即使发送次序交错，两次 launch 分别匹配自己的会话、序号、代次和首请求 |
| 辅助请求 | 把任务生成标为辅助，或拿辅助请求的字段代证 | 按钉版协议识别辅助流量，保留实际首条业务请求及其独立见证 |
| 恢复历史 | 以旧历史同段或旧代字段冒充新投，恢复时重投旧包 | 识别历史来源，恢复及压缩均零重投且不恢复读位。需新断言时走获准显式路径 |

对同一有效首投夹具，逐一注入错误标识、跨会话回执、延到第二个请求才出现的段落、首请求重复段落、错误角色及晚到回执。每个反例都须单独拒收且不能由后续请求补证。每次恢复仅凭正确会话下及时关联、角色与位置正确且恰好出现一次的完整首请求段落通过。

本 ADR 不修改现行 §69 DOD-015、§68.3 切换门或既有 `known_red`。任务型替代待 EVAL-69 在规范源处冻结、实现并签收，当前宿主与实模回执为 `NOT_RUN`，发布为 `HOLD`。

## 推迟项与重新评估条件

首发采用同一授权读及薄适配。全局生命周期编排、事件总线、各端独立组包和自动写回推迟。至少两个宿主证实同因故障且有公共修法时，再评估额外编排。定时刷新、持久客户端缓存、自动重试和恰好一次交付推迟。只有钉版宿主证明需要跨重启补充读，且可保存并恢复可信开工关联时，才重评持久协调，继续遵守同次开工的一次性读位。动态摘要、多级控制区、证据评分和生成式裁剪，待排序或预算回执证明新增机制可补缺口后再立项。普遍中途提醒、自动复审和全量自由文本结构化，待行为证据证明可消除已测的漏调或误读后再立项。专属身份、跨会话共享缓存、自动跨客户宽授权、额外托管接入层、大批实模重复、自动语义裁判和复合总分均留待独立证据与授权。

企业托管和调用方 API 依方案 B 分期，矩阵 30/31/34/42–48 属二期 19 卡（9 MCP、10 Hook）。19 为只保留迁移对照的历史行。首发 37 个宿主行依方案 B 推进。

## 实施派卡

先完成共享 8 卡的公共合同及参考验证，再推进原生/扩展 34 卡，最后收降级 32 卡。首发合计 74 卡（35 MCP、39 Hook）。每个表面以自己的证据签收。§69 量具和验收集的 5 卡沿用 EVAL-69 工作流。

### 第一批 · 6 MCP + 2 Hook

前两张 MCP 卡先冻结 manifest 与授权边界，后续 OAuth、能力对照和参考客户端沿这些约束接入。两张共用 Hook 卡可并行推进接口与包装，待共同授权读可用后做串接。第一批用一个已证首输入的样本和一个仅支持显式入口的对照验证契约。旧七端的独立宿主回执随第二批相应行收齐，Claude Messages API 的原生旅程归二期。

| 卡 | 责任和依赖 | 独立验收 |
|---|---|---|
| S-M1 | Phase 15 manifest、工具散列及 canonical wire/profile | 官方 SDK 正常握手，工具输入输出和 manifest 散列与同头契约一致，漂移注错红 |
| S-M2 | 租户与 workspace grant、受限 headless 凭证、计量 | 同租户获准读和拒绝跨租户/越 workspace 对照，撤权后读失效，按原计量口径留证 |
| S-M3 | OAuth Code + PKCE、CIMD 优先及 DCR 兼容 | 在各支持 profile 取发现、注册、授权回调证据，错 redirect/PKCE 失败 |
| S-M4 | 授权刷新、撤销和凭证过期 | 正常刷新维持原授予范围，撤销、错受众和重放失败，敏感值无可见日志 |
| S-M5 | 协作工具契约与读写边界 | Canonical 协作调用通过，角色/范围错配被挡，受控操作保留原确认及执行门禁 |
| S-M6 | Generic reference client 与七端协议矩阵 | 两套 SDK 对照，同一授权读和错误语义在所支持 profile 一致，旧六卡覆盖表面凭证随实际旅程补齐 |
| S-H1 | 可信开工序号、一次性读位、统一授权包及独立来源的读/出站回执 | 实际首个业务请求唯一关联 launch、原生会话、开工序号、代次和完整包段，缺证或错绑按 H2 拒收。按 H6 跑首请求红绿对照及独立降级对照。并发、重复、恢复、压缩和重启读位不复活，过期及晚到不进模型 |
| S-H2 | 稳定上下文、实际 token、适配发布/安装、签名与回滚 | 保留前缀与 Mandatory/Pinned，3 条/300 token 含包装及越界注错，签名与信任错误拒装，干净安装/升级/回滚各有输入见证 |

### 第二、三批 · 每行交付卡

编号沿用 HOST-MATRIX。每行 `H-编号` 一张 Hook 卡。MCP 为 `M-编号` 时另派一张，`基线` 复用第一批，`共 M-04` 复用 Antigravity 配置工件。三种情况都要在当前表面实际验证协议、工具调用、授权、撤销或限制和同场景回执。每张新增 MCP 卡以这个通用验收加下表的本行 MCP 检查签收。每张 Hook 卡以 H2–H6 的适用用例和下表的本行交付检查签收。共用回执必须能定位到同一候选、表面和任务。

第二批先试装 Claude Code、Codex、Qwen，跑干净开工/恢复对照，再派其余各行。先并行实现 MCP 与 Hook，联合签收时使用同一候选的真实链路。下表每个原生或扩展表面均须按钉版实发字段验证 H2 关联和 H6 首请求红绿对照。证明不了的表面按实际规则档或显式档独立走 H6，保留自动档的 `HOLD` 及缺证项。整行降级时移原卡到第三批并只计一次，部分子面降级时由原卡补该模式的独立回执。首发总数不变。

| Hook 卡 / 宿主 | MCP 卡及本行验证 | Hook 路径及本行验证 |
|---|---|---|
| H-01 Claude Code CLI / IDE / Code Desktop 本机 | 基线，CLI、扩展和桌面的配置与授权各取证 | 原生 `SessionStart.additionalContext`，新开与恢复分验，各表面绑定各自首输入 |
| H-02 Codex CLI / IDE / ChatGPT Desktop 本地 Codex | 基线，CLI OAuth 回调与 UI 设置独验 | 原生 `SessionStart.additionalContext`，验 Hook trust 和恢复，CLI/IDE/桌面独取首输入。在支持的钉版另验 `PreModelRequest` 摘要候选 |
| H-14 Qwen Code | 基线，互动渐进发现和非互动连接分别取证 | 原生 `SessionStart.additionalContext`，验工具加载时序及同构建、同 provider 的 `extraHeaders` 实发候选。缺关联走规则或显式档 |
| H-03 Gemini CLI | 基线，钉 CLI 构建及账号资格 | 原生 `SessionStart.additionalContext`，分验 `GEMINI_CLI_CUSTOM_HEADERS` 实发及 `BeforeModel` 摘要候选，新开及恢复各验。缺关联走规则或显式档，迁移入口归 H-04 |
| H-04 Google Antigravity CLI | M-04，CLI 配置与 OAuth profile | 原生 `SessionStart.injectSteps`，resume 与 `PreInvocation` 不重复占位 |
| H-05 Google Antigravity IDE | 共 M-04，IDE 回调与授权独验 | 原生 `SessionStart.injectSteps`，取 IDE 信任、首输入及恢复见证 |
| H-06 Google Antigravity App | 共 M-04，验 App transport、授权和独立数据目录 | 原生 `SessionStart.injectSteps`，App 首输入及恢复独验 |
| H-07 Cursor IDE Agent / 本地 CLI | 基线，本地两面分别验配置及回调 | 原生候选 `sessionStart.additional_context`，验 fire-and-forget 实际首输入时序，不足走规则与显式工具 |
| H-08 OpenCode CLI / 桌面 | M-08，远端 transport、认证与回退 | 扩展，钉 V1 system transform 或 V2 context Hook，首轮和恢复去重 |
| H-10 Z.ai ZCode | M-10，真实宿主与旧 adapter 探针分别记账 | 原生 `SessionStart.additionalContext`，取官方构建首输入及 workspace trust |
| H-11 Tencent CodeBuddy Code CLI | M-11，固定 runner 版本与认证 | 原生 `SessionStart.additionalContext`，验命令类 Hook、信任及启动/恢复，核 Chat profile 的 `CODEBUDDY_CUSTOM_HEADERS` 实发候选。缺关联走规则或显式档 |
| H-12 Moonshot Kimi Code CLI / 本机 Web | M-12，CLI 和本机 Web 分验授权与工具链 | 原生 `SessionStart.additionalContext`，各表面单验透明重载和 `prompt_cache_key` 或 provider 请求头实发候选。缺关联走规则或显式档 |
| H-15 VS Code/GitHub Copilot Agent / vscode.dev | 基线，桌面、远程及网页各自 runner 和接入回执 | 原生 `SessionStart`，钉实际 runner。网页首轮未证走规则与显式工具，独验 |
| H-16 GitHub Copilot CLI / Copilot app 本地 | M-16，独验 CLI/app 配置和授权 | 原生候选 `sessionStart.additionalContext`，按固定构建验证首输入及恢复 |
| H-23 JetBrains Junie CLI / 独立 IDE 插件 | M-23，CLI 与 IDE 独验配置、回调和凭证隔离 | CLI 原生候选 `SessionStart` / `UserPromptSubmit`，IDE 另取回执，首轮未证走 guidelines 与显式工具 |
| H-25 AWS Kiro IDE / CLI | M-25，分别验 transport 与认证 | CLI v3 原生候选 `SessionStart`，IDE 独验 trigger，必要时走 steering 与显式工具 |
| H-26 Augment Auggie CLI / IDE | M-26，分别验 OAuth、配置作用域 | 原生候选 `SessionStart`，验 CLI stdout/IDE 信任和首输入，必要时规则降级 |
| H-29 Claude Code 云 | M-29，云 setup、沙箱内的出口与授权 | 原生候选 `SessionStart`，证明模型首输入，必要时走规则与显式工具 |
| H-36 Cursor Self-Hosted Machines | M-36，机器身份和任务凭证隔离 | 原生候选 `sessionStart`，验 worker 领取与重领、首输入，必要时降级 |
| H-40 OpenClaw Gateway | M-40，Gateway 远端凭证隔离、tool policy | 扩展 `agent:bootstrap`，直接开工及恢复分验 |
| H-41 Nous Hermes Agent | M-41，profile 的凭证、transport 与工具权限 | 扩展 `pre_llm_call`，验首轮、恢复及超时续行 |

第三批先跑 Cursor 托管云、ChatGPT、Claude.ai，验证托管授权、规则或指令消费、显式工具及入模全链，再覆盖其余行。以下工作路径均为规则或 agent 指令加显式工具，归档时记实际模式。有宿主、工具、用户授权或目的端证据缺口时仍 `HOLD`，手工贴内容不能代替 MCP 回执。

| Hook 卡 / 宿主 | MCP 卡及本行验证 | 降级路径及本行验证 |
|---|---|---|
| H-35 Cursor Cloud Agent / Web | M-35，托管只读首回合和授权范围 | Always Apply Rules + orient，证明只读模式下实际消费，普通云 `sessionStart` 推迟 |
| H-32 ChatGPT custom apps / MCP | M-32，Web 与桌面 Chat 取 app、租户和确认回执 | Projects 指令与 `@` 选择已批准 app，见证工具结果的消费 |
| H-28 Claude.ai custom connectors | M-28，云 connector、管理员边界及用户同意 | Projects 指令加获批 connector，正常入口显式取证 |
| H-09 DeepSeek Harness GUI / CLI | M-09，实际构建下已授予凭证与工具可用性 | 规则与显式工具，在 detached 回调晚于首请求时仍完成降级旅程 |
| H-13 xAI Grok Build CLI | M-13，按 pinned CLI 验 OAuth 与工具调用 | 项目规则与显式 orient，忽略被动事件 stdout 后仍能取证 |
| H-17 Windsurf 继承入口 / Devin Local / Devin CLI | M-17，各入口认证和迁移映射 | always-on `AGENTS.md`，旧 Cascade 仅迁移对照，现行入口各执行任务 |
| H-18 Cline CLI / IDE | M-18，各面真实工具及授权 | always-on Cline Rules，CLI/IDE 实际消费独验 |
| H-20 Continue IDE / `cn` CLI | M-20，两面在 agent mode 下取工具与 transport 回执 | `.continue/rules` 或 `--rule`，两面独验规则和工具结果入模 |
| H-21 Zed 原生 Agent | M-21，验原生客户端，不用 ACP 外部 agent 抵扣 | 项目 `AGENTS.md`，Zed 自身任务及显式工具独立验收 |
| H-22 JetBrains AI Assistant | M-22，验证 AI Assistant MCP 客户端及身份范围，桥接须同权限 | Always project rule，验证正常入口实际消费规则和工具结果 |
| H-24 TRAE IDE / SOLO | M-24，钉统一版构建，两面验 transport/OAuth | IDE 与 SOLO 分别断言正确项目作用域的 `AGENTS.md` 或等效规则文件在首个模型输入可见，各留首轮回执。两面均须实际调用获批的显式工具，证明结果进入随后模型输入并通过同一 §69 门槛，旧 Work 不抵扣 |
| H-27 Claude Desktop Chat / Cowork | M-27，本机 MCPB 与云 connector 授权分验 | Chat 项目指令或 Cowork skill，各取显式工具与模型输入回执 |
| H-33 Codex Cloud repo 任务 | M-33，先证明自定义 MCP 可达且授权，未知保留 HOLD | repo `AGENTS.md` 加显式工具，云任务正常入口取证 |
| H-37 GitHub Copilot cloud agent | M-37，验证 cloud sandbox / Actions 授权差异 | repo instructions 加获批工具链，原生首回执未证保持降级 |
| H-38 Cognition Devin Cloud | M-38，个人/组织凭证作用域及工具可达性 | repo pinned Knowledge / Playbook 加显式工具，核正常任务消费 |
| H-39 AWS Kiro Web / Mobile | M-39，Web/Mobile 分验 Powers 与授权 | project steering，Web/Mobile 分别证明规则及显式结果入模 |
