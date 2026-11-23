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
