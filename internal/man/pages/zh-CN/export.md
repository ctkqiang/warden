# export — 导出指标为 JSON、CSV 或 STIX 2.1

默认写标准输出，`--out` 写文件。STIX 使用确定性 indicator id，
重复导出可被下游按 id 去重。

## 用法

      warden export [--format json|csv|stix2] [--type url|domain|ip|hash|cve] [--since 24h] [--limit 5000] [--out file|-]

## 示例

      warden export --format stix2 --out iocs.stix.json
      warden export --format csv --type domain > domains.csv
      warden export --since 7d --format json

## 参见

      warden man feeds
