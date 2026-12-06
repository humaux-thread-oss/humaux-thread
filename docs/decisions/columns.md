# 装饰列裁决登记（§9.1 ops.column_vitality 的登记去处）

`cargo xtask column-vitality` 在只读事务中读取获准的一次性 CI PostgreSQL 的 `ops.column_vitality`，按列取 `window_start` 最新的观测。`total = 0` 记作 `no_data`，没有可判定观测时报告 `not_applicable`。

每个裁决只登记一次。列名用 `schema.table.column`，与证据表中 `schema.table` 形式的 `table_name` 和 `column_name` 对应。日期用 `YYYY-MM-DD`，起止日都包含在有效期内。

- `keep` 的理由须写明保留用途和预期出现非默认值的因果条件，截止日填写预期首次出现非默认值的日期。
- `DROP COLUMN` 的理由须写明删除依据，截止日填写计划通过迁移删除的日期。登记本身只作限期裁决。

| 列 | 裁决 | 生效日（UTC） | 截止日（UTC） | 理由 |
|---|---|---|---|---|
