# Configuration

Warden has one YAML config file. It is optional: without it every default is
safe. Secrets can also come from the environment, which is the preferred way in
containers and CI.

## Location

| OS | Default path |
| --- | --- |
| Linux / Termux | `~/.config/warden/config.yaml` |
| macOS | `~/Library/Application Support/warden/config.yaml` |
| Windows | `%AppData%\warden\config.yaml` |

Overrides, in order: `--config <path>`, `WARDEN_CONFIG`, `WARDEN_HOME`.
`WARDEN_HOME` relocates the whole data directory (config, database, backups).

```bash
warden config path     # print the resolved path
warden config init     # write defaults (mode 0600)
warden config show     # print redacted YAML
```

## Full reference

```yaml
# Output/UI language: auto | en | zh | zh-CN. "auto" follows WARDEN_LANG,
# LC_ALL / LC_MESSAGES / LANG / LANGUAGE, and the OS user locale (Windows
# GetUserDefaultLocaleName, macOS AppleLanguages/AppleLocale, Linux locale.conf),
# then falls back to English.
language: auto

# Web dashboard + REST API listen address. Non-loopback requires a token.
listen: 127.0.0.1:8080

# Feed delivery region: global | cn.
# cn = China-friendly mirrors first for GitHub-hosted feeds.
region: global

# SQLite file. Empty = <config dir>/warden.db.
database: ""

# Background sync interval, 15m..24h.
sync_interval: 30m

# Per-feed HTTP timeout, 5s..10m.
request_timeout: 45s

# Per-feed response cap in bytes, 1MiB..1GiB.
max_feed_bytes: 67108864

# Parallel feed fetches, 1..32.
concurrency: 4

# Proxy for every outgoing request. Empty = honour HTTPS_PROXY/HTTP_PROXY/NO_PROXY.
proxy: ""

feeds:
  # Built-in feed names to disable, e.g. [phishing_army].
  disabled: []
  # Free Auth-Key from https://auth.abuse.ch/ (required for URLhaus/ThreatFox).
  abusech_auth_key: ""
  # Custom feeds; see docs/en/feeds.md for the schema.
  extra: []

api:
  # Bearer token for POST /api/sync and GET /api/enrich.
  token: ""
  # Allowed cross-origin browser origins, e.g. ["https://soc.example"].
  cors_origins: []

enrichment:
  # Free, no key: Shodan InternetDB (IP only).
  shodan_internetdb: true
  # Optional commercial providers. Empty = the provider reports "disabled".
  threatbook_key: ""
  fofa_email: ""
  fofa_key: ""

logging:
  # verbose | debug | info | warn | error | quiet
  level: info
  # text | json
  format: text
```

Durations accept Go syntax (`30m`, `1h30m`) or plain seconds (`1800`). Sizes are
bytes.

## Environment variables

| Variable | Overrides |
| --- | --- |
| `WARDEN_HOME` | Data directory (config, DB, backups) |
| `WARDEN_CONFIG` | Config file path |
| `WARDEN_LANG` | `language` |
| `WARDEN_LISTEN` | `listen` |
| `WARDEN_REGION` | `region` |
| `WARDEN_PROXY` | `proxy` |
| `WARDEN_TOKEN` | `api.token` |
| `WARDEN_ABUSECH_AUTH_KEY` | `feeds.abusech_auth_key` |
| `WARDEN_THREATBOOK_KEY` | `enrichment.threatbook_key` |
| `WARDEN_FOFA_EMAIL` / `WARDEN_FOFA_KEY` | FOFA credentials |
| `WARDEN_LOG_LEVEL` | `logging.level` |
| `WARDEN_DATABASE` | `database` |
| `WARDEN_CONCURRENCY` | `concurrency` |
| `WARDEN_MAX_FEED_BYTES` | `max_feed_bytes` |
| `NO_COLOR` / `FORCE_COLOR` | ANSI colour behaviour |
| `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` | Outgoing HTTP proxy (standard) |

Precedence: **CLI flag > environment > config file > built-in default**.

## Permissions and secrets

- The config file is written with mode `0600`; the data directory with `0750`;
  the SQLite file is chmod-ed to `0600` on open (WAL/SHM sidecars too).
- `warden config show` and `GET /api/config` never return secrets.
- `warden doctor` reports files that are more permissive than `0600` and strips
  credentials from proxy URLs.
- Prefer environment variables in production: a mounted secret beats a file on
  disk that ends up in a backup.

## Precedence examples

```bash
# Config says region: global; CLI wins for this run only.
warden sync --region cn

# Environment wins over config for the server bind.
WARDEN_LISTEN=127.0.0.1:9090 warden serve

# A one-off database without touching the config.
warden --db /tmp/scratch.db stats
```

## Validation

Warden validates the config at start-up and refuses to run with an invalid value
(unknown language/region, malformed listen address, sync interval outside
15m–24h, concurrency outside 1–32, unsupported logging format, custom feed with a
colliding name or non-HTTP URL). The error names the offending key and value.
