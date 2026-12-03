# config — 查看、初始化或修改配置

## 用法

      warden config path
      warden config show
      warden config init [--force]
      warden config set <key> <value>

## 选项

      --force    在 init 时覆盖已存在的配置文件

## 可配置项

      language、listen、region、database、sync_interval、request_timeout、
      max_feed_bytes、concurrency、proxy、api.token、feeds.abusech_auth_key、
      enrichment.shodan_internetdb、enrichment.threatbook_key、
      enrichment.fofa_email、enrichment.fofa_key、logging.level、logging.format

`config show` 永远对密钥做脱敏；生产环境建议通过环境变量注入密钥
（见配置手册）。
