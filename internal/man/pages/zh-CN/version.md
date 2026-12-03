# version — 版本、构建信息与路径

输出当前版本、构建来源（发布流水线、`go install` 或本地构建）、VCS 提交号与
提交时间、平台、Go 版本、数据目录，以及对应的升级命令。

## 用法

      warden version [--json]

## 选项

      --json     输出稳定的 JSON 字段，适合脚本解析

## 说明

`--version` / `-V` 不打印 banner 与开发者信息块，只输出一行版本号，
适合打包脚本使用。
