# CLI reference

Warden exposes one command with subcommands. Every command answers `--help`, and
the embedded manual (`warden man <page>`) works offline.

```text
warden [global options] <command> [command options]
```

## Global options

Global options may appear before or after the command name.

| Option | Meaning |
| --- | --- |
| `--lang en\|zh-CN` | Output language (default: config → `WARDEN_LANG` → locale → en) |
| `--json` | Machine-readable output (stable field names) |
| `--no-color` | Disable ANSI colour (also `NO_COLOR`) |
| `-v, --verbose` | Verbose logs |
| `-q, --quiet` | Only warnings and errors |
| `--config <path>` | Config file (overrides `WARDEN_CONFIG` and the default) |
| `--db <path>` | SQLite path (overrides config) |
| `--region global\|cn` | Feed delivery region |
| `--proxy <url>` | HTTP(S)/SOCKS proxy for outgoing requests |
| `-V, --version` | Print version and exit |
| `-h, --help` | Help |

Precedence: CLI flag > environment variable > config file > built-in default.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime error (I/O, database, network failure) |
| `2` | Usage error (unknown flag, missing argument, invalid indicator) |
| `3` | `lookup` found no exact or pattern match |
| `130` | Interrupted (Ctrl+C) |

## Commands

### `serve`

Start the dashboard and REST API.

```bash
warden serve
warden serve --listen 127.0.0.1:9090 --open
WARDEN_TOKEN=secret warden serve --listen 0.0.0.0:8080
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--listen host:port` | `127.0.0.1:8080` | Listen address |
| `--open` | off | Open the dashboard in the default browser |
| `--no-sync` | off | Do not sync feeds on startup (the ticker still runs) |
| `--sync-interval 30m` | `30m` | Background sync interval, 15m–24h |
| `--token <token>` | config/env | Bearer token required by `POST /api/sync` and `/api/enrich` |
| `--insecure-bind` | off | Allow a non-loopback bind without a token |

Serving a non-loopback address without a token fails fast with an explanation.

### `sync`

Fetch every enabled feed once.

```bash
warden sync
warden sync --region cn
warden sync --feed openphish,feodo
warden sync --dry-run --json
```

| Flag | Meaning |
| --- | --- |
| `--feed name[,name]` | Only sync these feeds (unknown/disabled is an error) |
| `--region global\|cn` | Mirror ordering |
| `--timeout 45s` | Per-feed request timeout (5s–10m) |
| `--concurrency 4` | Parallel fetches (1–32) |
| `--dry-run` | Fetch + parse, report counts, write nothing |
| `--json` | Print the full sync report |

### `lookup`

Triage indicators, a file or a pasted log block. Defanged input is accepted.

```bash
warden lookup 'hxxp://evil[.]com/gate.php'
warden lookup 47.98.12.34 CVE-2021-44228
cat access.log | warden lookup --stdin
warden lookup --file iocs.txt --json
warden lookup suspicious.example --enrich
```

| Flag | Meaning |
| --- | --- |
| `--stdin` | Read one indicator or log line per line from stdin |
| `--file <path>` | Read indicators/log lines from a file |
| `--enrich` | Passively enrich indicators that have no match |
| `--limit 100` | Maximum indicators to analyse |
| `--json` | One verdict object, or `{count, results}` for multiple |

Exit code `3` when nothing matched (useful in pipelines). An unparsable input is
a usage error (`2`).

### `stats`

```bash
warden stats
warden stats --json
```

Prints database size, IOC count, type distribution, top malware families, feed
contribution and the last sync summary.

### `patterns`

```bash
warden patterns
warden patterns --kind root_domain --limit 50
warden patterns --json
```

| Flag | Meaning |
| --- | --- |
| `--kind root_domain\|ip_prefix_24\|url_path` | One dimension (default: all) |
| `--limit 25` | Rows per dimension, max 500 |
| `--json` | `{kind, clusters: {...}, took_ms}` |

### `feeds`

```bash
warden feeds
warden feeds --region cn --json
```

Shows every feed with status, items, new, duplicates and last success. Feeds that
need an abuse.ch Auth-Key show `auth-key required`, not an error.

### `enrich`

```bash
warden enrich 47.98.12.34
warden enrich mingrenx.cn --provider apnic_rdap --json
```

Passively queries the configured providers (Shodan InternetDB for IPs, APNIC
RDAP for IPs/domains, ThreatBook and FOFA when keys are configured). Providers
without credentials report `disabled`, never an error.

### `export`

```bash
warden export --format json
warden export --format csv --type domain --out domains.csv
warden export --format stix2 --since 7d > iocs.stix.json
```

| Flag | Meaning |
| --- | --- |
| `--format json\|csv\|stix2` | Output format (default json) |
| `--type url\|domain\|ip\|hash\|cve` | Filter by IOC type |
| `--since 24h\|7d` | Only indicators observed in the window |
| `--limit 5000` | Maximum rows (1–5000) |
| `--out file\|-` | Destination, default `-` (stdout) |

STIX output uses deterministic indicator ids, so repeated exports are stable.

### `db`

```bash
warden db info
warden db integrity
warden db vacuum
warden db optimize
warden db prune --days 90 --yes
warden db backup /tmp/warden-$(date +%F).db
warden db reset --yes
```

Destructive operations (`prune`, `reset`) require `--yes` in non-interactive
contexts; in a terminal they ask for confirmation.

### `config`

```bash
warden config path
warden config show        # secrets redacted
warden config init
warden config set language zh-CN
warden config set feeds.abusech_auth_key <key>
```

Supported keys: `language`, `listen`, `region`, `database`, `sync_interval`,
`request_timeout`, `max_feed_bytes`, `concurrency`, `proxy`, `api.token`,
`feeds.abusech_auth_key`, `enrichment.shodan_internetdb`,
`enrichment.threatbook_key`, `enrichment.fofa_email`, `enrichment.fofa_key`,
`logging.level`, `logging.format`.

### `doctor`

```bash
warden doctor
warden doctor --offline
warden doctor --json
```

Read-only checks: runtime, config path, file permissions, database + WAL,
integrity, disk write, language, proxy, abuse.ch key, feed reachability (HEAD
requests only). Exit code `1` when a check fails.

### `update`

```bash
warden update
warden update --check --json
```

Queries GitHub Releases and compares the latest tag with the running binary. It
does not replace the binary; installs stay under your package manager.

### `man`

```bash
warden man --list
warden man serve
warden man configuration --lang zh-CN
```

Pages are compiled into the binary in English and Simplified Chinese.

### `version`

```bash
warden version
warden version --json
warden version -v
```

`--json` fields: `version`, `organization`, `source`, `commit`, `build_time`,
`dirty`, `platform`, `go`, `repo`, `license`, `config_path`, `data_dir`,
`database`, `language`.

## Worked example

```bash
# 1. first sync (no keys needed for the eight default feeds)
warden sync

# 2. triage a URL received by email
warden lookup 'hxxp://a1b2.evil[.]example/gate.php'

# 3. the URL is new, but its root domain is known -> pattern match
warden patterns --kind root_domain --limit 10

# 4. export corroborated indicators for the SIEM
warden export --format stix2 --out warden.stix.json
```
