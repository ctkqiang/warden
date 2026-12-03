# serve — 启动 Web 控制台与 REST API

提供内嵌仪表盘与 JSON API。默认只监听回环地址；监听非回环地址时必须有
API 令牌，否则拒绝启动（fail-closed）。

## 用法

      warden serve [--listen host:port] [--open] [--no-sync] [--sync-interval 30m] [--token t] [--insecure-bind]

## 选项

      --listen <addr>        监听地址（默认 127.0.0.1:8080）
      --open                 用默认浏览器打开控制台
      --no-sync              启动时不自动同步情报源
      --sync-interval <dur>  后台同步间隔（15m..24h）
      --token <token>        写接口所需的 Bearer 令牌
      --insecure-bind        允许无令牌监听非回环地址

## 示例

      warden serve
      warden serve --listen 127.0.0.1:9090 --open
      WARDEN_TOKEN=... warden serve --listen 0.0.0.0:8080

## 参见

      warden man sync
      warden man configuration
