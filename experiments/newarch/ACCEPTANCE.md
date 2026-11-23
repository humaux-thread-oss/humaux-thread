# 新架构检索实验 · 已批准协议

批准回执 msg_cd85a916f914（2026-11-23）。源 `origin/main=f4f1a1e15832d205843ca31406ed0e2e8dfe9e32`。执行仅用公开仓 CI、真 PG19/Qdrant1.19、Gateway、private worker 与 retrieval worker。零付费、无 SSH、无生产和产品代码改动。每子项 20 runner 小时硬上限，不超过总卡的停止发起线。数据及结论只看新架构产出；旧 E-FUSION、旧已知项、旧索引和旧对照率均标历史，无准入效力。

## 一、接缝与候选基准

用现行产品路径 `remember.put → Distill → 投影 → recall.search`；允许证据充分的 `memory.note_put → 投影 → recall.search`。记录写回执、真实 settled ticket 与 PG/Qdrant 索引数。候选互比固定 a8m dense、hs-embed-1 dense、BM25、以及两模型分别与 BM25 的 RRF k60；只在调参集按 hit@5、pool@25、MRR、延迟顺序提名同骨干权重候选，确认集各臂一次。预设同骨干比较使用其 dense-only，对模型互换使用预注册 a8m dense 对照并给双侧区间；BM25 对同批 a8m dense；若建议任何方案替换基准，非劣下界 >−2pp，且有实测成本或尾延迟收益。优越下界 >0。所有判断只适用于测过的候选，必须写「未与 v4 比较」。v4 NOT_RUN，云端不参与本机并发比较。不同模型使用独立 collection、同一完整投影语料及同一主配置；现行函数按授权/过滤、生命周期闸和可观察 completeness 取结果。候选参数不同必须具体披露。已冻结生产默认只用来核行为，不能拿 stub embedding 作模型质量。

固定 SHA 的实际 recall 在嵌入成功后才构建 sparse leg，嵌入缺失走错误/拒绝（`crates/application/src/recall_read.rs:2270`、`:2317`）；不支持原生 pure BM25 或稠密超限后切 BM25。全产品的两项标 NOT_RUN，产品代码不改。若用实验接缝测 BM25-only/超限续答，必须保留真实投影与同等授权、hydrate、lifecycle gate，单列接缝结果；不能把实验行为称为现行产品或替代独立硬闸。由本产品读取回执逐格验证，而不是由 Qdrant 原始排名证明权限。先复用已有 synthetic workflow smoke：已有 gateway/Qdrant/PG 接缝和 Distill FakeProvider 各自报告，未接成单条链前不出端到端结论。独立运行现有 main NVIDIA manual live 作为真蒸馏链路预检，使用其固定合成夹具；它不覆盖下面的生成语料或完整问集。

## 二、可重建的确定性合成语料

冻结整数 seed 20261123；用 ASCII 字段 `seed:cohort:project:session:row:axis` 的 SHA-256 取序，project/session/source family 整簇 60/40，正负共享 gold/同版本链归一簇。合成主题固定为虚构岛屿温室、维修工坊、配送站和会员社群。每主题混合人物、事业承诺、业务主体/产品、项目变更、偏好、情感、长期恢复，均用人工写的固定词表与模板。每类先生成至少 125 个独立场景（预期 75 调参、50 holdout），由确定的事件表生成对话、写入参数、问句和预期状态，用不同句式且不引用主题唯一号作为区分；干扰项用同项目错主体、同人错时间、同词错业务、被替代旧版本。输入先存场景和 gold 规则哈希，模型只见合成 Evidence；用写入回执、新 source link、结构字段及冻结的断言唯一解析新 memory_id。模型产生零条、多条或不可唯一确定时按失配计覆盖，绝不让模型决定题或 gold。不在别的 cohort 补造通过样本。

真实 NVIDIA 组每轮只在 `minimax m3` 环境、密钥仅在测试 step，沿 NVIDIA-LIVE-MANUAL 的默认分支授权、≤40 次全部调用（蒸馏、consolidation 合计）、429 即停止且不重试；仅合成输入。先验证规则、写入与接缝，再启动真蒸馏生成语料。没有合法执行入口或组细分 <50 有效题，则相应格 NOT_RUN；历史/烟雾模型输出不作冻结语料。私有 L0 后跑，在 CI 解封校验，仅原始正文进真实写入口，FakeProvider 产生确定性结构化答复并由真实产品落地。标「非真实蒸馏」。旧 title/tag/status/layer/ID/向量不可变成新系统字段；旧 ID 仅在解封层对账，禁止进题/索引。私有 LLM 蒸馏 NOT_RUN。显式标题、note 首行回退、蒸馏陈述前 80 字、长 identity note 分窗单列。缺失实体/摘录源须标缺失，规则抽取标近似。

## 三、门槛、运行时与证据

- Gold 由新入库回执与参考状态确定。每类 ≥50 有效题，覆盖 preference、decision、rejection、state、issue、lesson、constraint、procedure、reference、subject、affect、project continuity、版本取最新、跨 agent 接续；不足的整格 NOT_RUN。按主体、项目、会话、版本链和共享 gold 成簇、先生成和提交域分离 HMAC 再评分。无产品直接类型或项目过滤的，类型按 `memory.enumerate.note_kinds` 已支持精确入口测，项目按 continuity/exact-census 各自入口测，语义分层不同于过滤验收。绝不把 workspace 当 project。任意 as-of/agent 过滤和未交付类型强筛选一概标缺口。
- 0 违规硬闸：越权可见性、默认 recall 旧 superseded/归档/不再有效误返、支持的类型/主体/情感负例误入均为 0。包含跨租户/空间/个人、同词错主体、情感标签/轴不在同一条注解、过时头版本、投影未到达、不可用依赖、合法空集、应弃权与契约不支持。逐例核完备性 class/reason、计数和降级标志；不允许以全弃权通过。报告硬闸各格的分母和证据 URI。负向基准测试须先注错红再恢复绿；报告直接模型 quality 与功能接缝差别。
- hit@5 主终点，另报 hit@1、MRR@5、可观测时 pool@25。项目/会话/源簇配对 bootstrap 10,000 次，每个新增比较（候选×主要族，预先冻结）的单侧 95% Bonferroni 下界。非劣 −2pp，优越 0。未经预注册的分层仅描述。硬闸或必测分层缺证据则无候选推荐。
- 容量是候选 SLO（用户仍可改）。沿 E-EMB-SHORT LOAD.md 的 100 人 L1–L5 及其开环相关峰谷、L4 paced/simultaneous、L5 受害者、冷热缓存分层、每档 ≥300 秒和预热。实测新卡 token/槽数分布才冻结读写负载。嵌入 p95≤200ms、p99≤500ms，整体 p95≤700ms、p99≤1500ms，错误 0、拒绝 <0.1%、写入排空在 600 秒内；超限拟走已索引 BM25 并计降级率，若适配不在现行路径则只作实验，不能报现行路径通过。降级/拒绝/错误均按已提供请求计，另报通过请求延迟、写未提交、CPU/RSS 与公平。对照固定加 200ms，同时比较并发、队限、合并与长文 256/512 切分。保持读写数据、随机到达和已授权语料相同。缺失任何产品可用性证据，容量建议注明适用边界。
- CI 仅导出聚合和证据哈希，守 12 字窗口及结构闸。不得输出逐题/原文/向量/密钥。记录确切 run/提交 SHA、生成脚本与 fixture SHA、HMAC、模型 pin、缺失格、超时、runner 计账。临时分支收尾删除。

## 四、DOC-MAP D1 合并 · 2026-11-23

权威入口是本协议、msg_cd85a916f914、msg_c92d04e8e18f 及其指定的 DOC-MAP D1 与 LINKS.tsv。DOC-MAP 报告 SHA-256 `cdca716c180098d36ad3b5cbd69e539a51412550df81901d6f06e9998a8b9d21`。D2 待 owner，任何未运行接口或量具不进入通过分母。

| D1 | 冻结的增加项和有效证据 |
|---|---|
| 1 | STATUS 准入只指向本协议最新 SHA。ADDENDUM 较早的 v4、旧 198 和旧系统成功率均不能恢复为门槛。 |
| 2 | ADR-0140 Accepted D-G 仅可信 post-seal 普通 best-effort，锁同 serving 代、U6 同回执两个零、开关、同 Cell 政策、剩余期限及最终 PG hydrate。严格读/token、扫描或权限拒绝、未证明封口、错调用身份、整库/稀疏/PG 故障均保留终止。断言已授权返回时 dense=failed、sparse=ok、cannot_establish、DENSE_LANE_UNAVAILABLE 与指标各一。D-E 预算拒绝另测，当前全产品续答无实装 SUT，标 NOT_RUN，禁止替换成实验分支产品代码。见 ADR-0140:65–90,121–146。 |
| 3 | 对照合法零条、应弃权、未交付 mode、投影滞后、provider/transport/PG 故障和同请求的可返回控制。逐例对账 HTTP/MCP 的成功或失败 wire、错误 code、envelope class/reason、真实 counts/lanes、投影状态和指标。不能因合法空而虚报失败或 exact，也不能以全弃权规避漏召。 |
| 4 | Strict 用 ADR-0134:13–44。单轴注错 scope、expiry、family、retired generation 和 authoritative tombstone；late-frontier 用候选查询前同 serving 快照，最终 PG 重验 token/版本/投影并补 overlay；no-serving 分别测 permissive 空/strict PG-only 成功与终止。严格失败断言正确 MCP code、无成功结果；不从错误猜权限。 |
| 5 | 同一 serving 代、相同候选谓词、真 Qdrant multilingual BM25，验证 IDF 授权域隔离及同域改变结果的正对照，稀疏独中、按 Memory 折叠跨窗口、稳定 ties、PG 对陈旧/未授权的候选最终剔除。RRF 是授权的 memory-level Gateway k60，对照实验权重也按该粒度，禁止将 point 当命中。见 ADR-0083 G-RET-3/7–10。 |
| 6 | 固定同批为每题记录 projected reachable、每腿池、union oracle、PG 授权池、top5 命中与 top5/授权池 conversion。分母逐层独立，未投影与后置候选丢失不能混同。只在调参集做单轴的 depth 25/50/100/200、query role、可证的上下文前缀，确认集仅冻结候选。报 N 与 b/c；McNemar 只在适用的诊断，主推断为配对簇 bootstrap。见 ADR-0081 E-RET-0–4。 |
| 7 | 按 submitted、accepted、distilled/materialized、projection settled、reachable gold、查询执行及成功各报分母。显式标题、note 首行回退、distill 前 80 字、worker 缺省回退、缺实体/摘录、长 note、多窗、stub/真蒸馏分别报。无法唯一落到新 MemoryID 的 gold 不用猜，不补样以越过 50。 |
| 8 | 锁 collection spec、真实 projection fingerprint、serving route/generation、tokenizer/模型/revision/维度/归一化、查询与文档角色、切分与前缀、profile 及最终可寻址字节。冷/热及缓存键按租户、主体、角色和路由代复核，结果/权限不得被缓存代替。云溢出和 OSS parity 仅在各自准入后另测，默认 NOT_RUN。见 ADR-0081/0086/0122/0133/0140。 |
| 9 | 区分个人可见性与 PERSON aboutness，BUSINESS/BRAND/PRODUCT/WEBSITE 与事业 Plan 组合。不同主体、同空间不同项目、跨客户同词设互串负例；项目走 continuity/exact-census。客户专属会话键/权限、CAREER 独立类型及统一 recall project/type/as-of/agent 参数无 SUT，分别标 NOT_RUN。 |
| 10 | 续接以中断→同用户授权后继读取→接手继续的产品旅程为准。验证版本与来源、CURRENT/MISSING/UNAVAILABLE/STALE/CONFLICTED 原因、项目独立权限、租约 fence 和下一动作。仅 continuity.get/分面查询通过可以报组件证据，闭环未跑标 NOT_RUN。 |
| 11 | freshness、有效历史、grounding 和纠正分格。核旧但仍有效偏好、新状态、外部证据缺/撤销、合法 supersession、relocation 正对照、missing vs error、revert 与 finalization CAS。任意历史 as-of 和动作前 CHECK 无现行完整 SUT，NOT_RUN，不造入口。 |
| 12 | 量具登记见下。正式承重需要 B §55.3/§69 与 ADR-0007 的 set_id、固定分母/分层、decision_depth、实测 resolution/spread、measured_at、frozen_by、manifest source/version/license/hash/profile。独立三轮量具用开发控制，绝不重新打开 holdout 补分辨率。已声明的维度只在原证据范围承重。 |

条件 13 的重排须先有待优化 conversion 缺口，再锁 pin/截断/同授权池/共载/超时回融合；条件 14 中图谱、客户专用会话、递归、公开演化、提醒、代码和文档各用正式入口与独立证据，非本轮无条件门槛。无 SUT 或授权标 NOT_RUN。

| 量具 | 候选归属 | 此轮状态 |
|---|---|---|
| long-term | M07/M13/M14/M19 | NOT_DECLARED，未确认承重；长期恢复与精确时态分别核。 |
| project_continuity | M14/M29 | NOT_DECLARED，未确认承重；保留接口/旅程范围。 |
| workflow | M18/M14 | NOT_DECLARED，未确认承重；真实中断与 fence 另验。 |
| code / grounding | M16/M17、M07 | NOT_DECLARED；当前接口证明不能外推通用召回。 |
| safety Action | M14/R10 | BLOCKED_ON_SUT，NOT_RUN；不进入 Write/Recall/Repair 既有分母。 |

### 锁定顺序

合成组先锁生成的输入语料、题面和按项目簇分隔的计划样本，HMAC 域分开，禁止输出逐条文本或 ID。任务真正写入并投影后，还需用收据核定新 MemoryID/可见标签与实际投影指纹，生成实测资格和 gold 的第二份 HMAC，在任何候选看确认集前提交。第一个锁的 source key 是可重建的真值规则，不是有效 gold ID 或排名分母。新链中合成与接缝先于私有；私有真实 L0 的 HMAC 只能在断网 CI 中按新写与真实投影证据生成，缺流程不得复制旧锁。
