# serve — Start the web dashboard and REST API

Serves the embedded dashboard and JSON API. Binds to loopback by default; a
non-loopback bind requires an API token (fail-closed).

## Synopsis

      warden serve [--listen host:port] [--open] [--no-sync] [--sync-interval 30m] [--token t] [--insecure-bind]

## Options

      --listen <addr>        listen address (default 127.0.0.1:8080)
      --open                 open the dashboard in the default browser
      --no-sync              do not sync feeds on startup
      --sync-interval <dur>  background sync interval (15m..24h)
      --token <token>        bearer token required by write endpoints
      --insecure-bind        allow a non-loopback bind without a token

## Examples

      warden serve
      warden serve --listen 127.0.0.1:9090 --open
      WARDEN_TOKEN=... warden serve --listen 0.0.0.0:8080

## See also

      warden man sync
      warden man configuration
