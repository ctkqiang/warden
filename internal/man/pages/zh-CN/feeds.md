# feeds — 列出情报源目录与上次同步状态

展示全部内置与自定义情报源的状态、条目数、去重数与上次成功时间。
没有 abuse.ch Key 时，URLhaus 与 ThreatFox 显示 `unconfigured` 而不是错误。

## 用法

      warden feeds [--region global|cn] [--json]

## 示例

      warden feeds
      warden feeds --json
      warden feeds --region cn

## 参见

      warden man sync
      warden man export
