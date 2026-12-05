# 注错回执 head 绑定试点

`PR card / Mutation receipts (report only)` 在 PR 打开、更新或编辑时检查正文的 `mutation-receipts` 块。逐条输出 `PASS`、`REJECT` 或 `UNVERIFIED` 到 Actions summary。无块时输出 `NOT_APPLICABLE`；检查任务允许失败，PR 按既有门禁处理。

## 回执

保留 COMMON 要求的 patch 文件、注错命令、首红原始日志和恢复绿日志。以下结构是正文回执的机器可读部分，SHA 与 run id 用本卡实际值替换。

```mutation-receipts
[
  {
    "name": "named-assertion",
    "clean_head": "<40 位 PR head>",
    "mutant_head": "<直接以 clean_head 为父的注错提交>",
    "patch_sha256": "<下方 canonical diff 的 SHA-256>",
    "mutant_tree": "<git rev-parse MUTANT^{tree}>",
    "test_entry": "cargo test --locked -p example check_contract -- --exact --nocapture --test-threads=1",
    "first_red": {
      "test": "check_contract",
      "location": "tests/example.rs:42:9",
      "message": "assertion `left == right` failed"
    },
    "red_run_id": 100,
    "restored_green_run_id": 101
  }
]
```

提交注错 commit 前先写明预期的测试、断言位置与 panic 后第一行诊断。红和恢复绿沿用 `targeted.yml`，载入同一 `cargo_args`（即去掉上方 `cargo test ` 的前缀），先注错，再在未变异的 PR head 恢复。原生节流照 COMMON。保留可由仓库解析的红提交。

```sh
git -c core.quotePath=true diff --binary --full-index --no-ext-diff --no-textconv \
  --no-renames --no-color --diff-algorithm=myers --no-indent-heuristic \
  --src-prefix=a/ --dst-prefix=b/ "$CLEAN_HEAD" "$MUTANT_HEAD" -- > mutation.patch
shasum -a 256 mutation.patch
git rev-parse "$MUTANT_HEAD^{tree}"
```

检查器先对照 PR 事件的 `pull_request.head.sha`，然后核验父提交、patch 字节与 tree，再读取同仓库 Actions 当前 attempt 的 `targeted cargo test` 回执工件。本地命令读取该 job 的原始日志。两种入口都要求实际 checkout、同一测试入口、正确的退出码，以及第一个 panic 的测试、位置和诊断。恢复绿必须列出这个测试的 `ok`。PR 正文中的命令只用于字符串比对。

试点支持普通 Rust `targeted cargo test`。合跑时可登记整次运行的第一个具名首红，后续断言原始日志仍供人工复核。Promtool、H2 等不同日志格式沿用原有人工验收。旧 `targeted.yml` 没有回执工件，CI 会报告 `UNVERIFIED`；用本卡或更新版本的 `targeted.yml` 重取。复核仍须确认 patch 的语义以及预期断言本身是否正确。

## 度量

`baseline.tsv` 截在本 PR 开出前。按 PR 创建顺序，从 #133 向前选最近 10 个有独立 `cards/R<number>/REVIEW.md` 且审稿涉及红绿/注错证据的 PR。范围内排除 #130（ADR 提案）。原件路径相对 `/Volumes/data/humaux-thread/cards`，逐文件 SHA-256 已钉住。

- **旧 head 退回次数**只统计独审原件中的明确退回。无记录的 `0` 表示该份原件未记载此类退回。#126 一次，P1 后重放并恢复。
- **独审查证耗时**只统计复核人核查注错证据的秒数。十份原件都没记录该时间。PR 或 CI 墙钟跨度含排队与其他工作，不能用来填补。
- **误报**在后续 10 卡的独审记录中，抄录 `REJECT` 的 PR/head、回执名、Actions run 和原因。独审确认同一份证据有效时计为误报，已逐条对照且无误报计为 `0`，未核写 `UNKNOWN`。基线期没有该报告入口。

```sh
python3 -B .github/scripts/mutation_receipt_metrics.py evidence/MUTANT-HEAD/baseline.tsv \
  --review-root /Volumes/data/humaux-thread/cards
```
