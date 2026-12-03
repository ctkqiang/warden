# sync — 把启用的情报源同步进 SQLite

立即执行一次同步：并发抓取与解析、单写者入库、逐源状态与同步历史。
默认情报源无需 Key；URLhaus/ThreatFox 需要 abuse.ch 免费 Auth-Key。

## 用法

      warden sync [--feed name[,name]] [--region global|cn] [--timeout 45s] [--concurrency 4] [--dry-run] [--json]

## 选项

      --feed <names>       只同步指定情报源
      --region global|cn   cn 表示优先使用国内镜像
      --timeout <dur>      单源请求超时
      --concurrency <n>    并发抓取数（1..32）
      --dry-run            只抓取解析，不写库
      --json               输出机器可读报告

## 示例

      warden sync
      warden sync --region cn
      warden sync --feed openphish,feodo --dry-run

## 参见

      warden man feeds
      warden man configuration
