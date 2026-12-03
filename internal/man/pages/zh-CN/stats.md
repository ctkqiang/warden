# stats — 查看本地情报库 KPI 与数据源健康度

输出库体量、指标总数、类型分布、主要恶意家族、数据源贡献与上次同步摘要。
`--json` 与仪表盘使用同一份数据结构。

## 用法

      warden stats [--json]

## 示例

      warden stats
      warden stats --json | jq '.totals'
