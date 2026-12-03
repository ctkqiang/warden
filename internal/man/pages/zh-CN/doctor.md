# doctor — 诊断环境、数据库与情报源连通性

只读诊断，逐项给出 pass/warn/fail：运行环境、配置、权限、数据库、完整性、
磁盘写入、语言、代理、abuse.ch Key 与情报源可达性。网络探测只发 HEAD，
不下载情报源内容。

## 用法

      warden doctor [--offline] [--json]

## 示例

      warden doctor
      warden doctor --offline
      warden doctor --json

## 退出码

      0   没有失败项（允许警告）
      1   至少一项检查失败
