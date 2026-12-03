# update — 检查是否有新版本

查询 GitHub Releases API 的最新 tag 并与当前二进制比较。它不会替换正在
运行的二进制；请用包管理器或下载发布资产升级。

## 用法

      warden update [--check] [--json]

## 示例

      warden update
      warden update --check --json
