# configuration — config.yaml、环境变量与优先级

配置目录：`$WARDEN_HOME` 或系统配置目录（Linux/Termux 为 `~/.config/warden`，
macOS 为 `~/Library/Application Support/warden`，Windows 为 `%AppData%\warden`）。
配置文件权限为 0600。

## 配置项

      language: auto            # auto | en | zh | zh-CN（auto 自动检测系统/环境变量区域）
      listen: 127.0.0.1:8080
      region: global            # global | cn
      database: ""              # 空 = <配置目录>/warden.db
      sync_interval: 30m
      request_timeout: 45s
      max_feed_bytes: 67108864
      concurrency: 4
      proxy: ""
      api:
        token: ""
      feeds:
        disabled: []
        abusech_auth_key: ""
        extra: []
      enrichment:
        shodan_internetdb: true
        threatbook_key: ""
        fofa_email: ""
        fofa_key: ""
      logging:
        level: info
        format: text

## 环境变量

      WARDEN_HOME、WARDEN_LANG、WARDEN_LISTEN、WARDEN_REGION、WARDEN_PROXY、
      WARDEN_TOKEN、WARDEN_ABUSECH_AUTH_KEY、WARDEN_THREATBOOK_KEY、
      WARDEN_FOFA_EMAIL、WARDEN_FOFA_KEY、WARDEN_LOG_LEVEL、HTTPS_PROXY

优先级：命令行参数 > 环境变量 > 配置文件 > 内置默认值。

## 命令

      warden config path
      warden config show      # 密钥会被脱敏
      warden config init
      warden config set language zh-CN
