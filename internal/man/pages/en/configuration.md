# configuration — config.yaml, environment and precedence

Config directory: `$WARDEN_HOME` or the OS config dir (`~/.config/warden` on
Linux/Termux, `~/Library/Application Support/warden` on macOS,
`%AppData%\warden` on Windows). The file is created with mode 0600.

## Keys

      language: auto            # auto | en | zh | zh-CN (auto detects OS/env locale)
      listen: 127.0.0.1:8080
      region: global            # global | cn
      database: ""              # empty = <config dir>/warden.db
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

## Environment

      WARDEN_HOME, WARDEN_LANG, WARDEN_LISTEN, WARDEN_REGION, WARDEN_PROXY,
      WARDEN_TOKEN, WARDEN_ABUSECH_AUTH_KEY, WARDEN_THREATBOOK_KEY,
      WARDEN_FOFA_EMAIL, WARDEN_FOFA_KEY, WARDEN_LOG_LEVEL, HTTPS_PROXY

Precedence: CLI flag > environment > config file > built-in default.

## Commands

      warden config path
      warden config show      # secrets are redacted
      warden config init
      warden config set language zh-CN
