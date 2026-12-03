# db — 数据库维护

查看、校验与压缩内嵌 SQLite 数据库。破坏性操作需要交互确认或 `--yes`。

## 用法

      warden db info|integrity|vacuum|optimize|prune|backup|reset

## 子命令

      info       路径、大小、行数、结构版本、上次同步
      integrity  PRAGMA integrity_check
      vacuum     重建库文件并报告回收空间
      optimize   更新查询计划并截断 WAL
      prune      删除超过 --days 天的指标（默认 180）
      backup     用 VACUUM INTO 生成一致性快照
      reset      清空指标、源状态与同步历史

## 示例

      warden db info
      warden db prune --days 90 --yes
      warden db backup /tmp/warden-backup.db
