# Warden

<p align="center">
  <img src="assets/logo.png" alt="Warden" width="150">
</p>

<p align="center">
  <code>IOC</code> · <code>SQLite</code> · <code>STIX 2.1</code> · <code>Web UI</code> · Go 1.23+ · single static binary · EN / 中文
</p>

<p align="center">
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="https://github.com/ctkqiang/warden/actions/workflows/ci.yml"><img src="https://github.com/ctkqiang/warden/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ctkqiang/warden/releases"><img src="https://img.shields.io/github/v/release/ctkqiang/warden?color=red" alt="release"></a>
  <img src="https://img.shields.io/badge/go-1.23%2B-00ADD8?logo=go" alt="Go 1.23+">
  <img src="https://img.shields.io/badge/license-GPLv3-blue" alt="GPLv3">
</p>

**Warden is a local-first blue-team IOC workbench**: one Go binary that keeps a
threat-intelligence corpus on your own machine, triages indicators offline, and
shows you the patterns hiding between feeds — without ever resolving or visiting
the malicious infrastructure it stores.

It is built for SOC analysts and incident responders who need a fast, private,
scriptable answer to three questions:

1. **Have we seen this exact indicator before?**
2. **Is it related to known infrastructure** (same registrable domain, same `/24`,
   same URI path)?
3. **Which feeds corroborate it, and when was it last observed?**

> Warden is defensive tooling. It downloads public OSINT feeds as inert text and
> never scans, probes or "hacks back". Some feeds contain live malicious URLs —
> never open them.

---

## Why another IOC tool?

Most IOC tooling falls into two camps: heavyweight platforms that want your data
in their cloud, or scripts that grep a text file with no memory of history.
Warden sits in between:

- **One binary, zero runtime dependencies.** `CGO_ENABLED=0`, pure-Go SQLite
  (`modernc.org/sqlite`), embedded dashboard (`go:embed`). Copy it anywhere.
- **Deduplication is the core data model,** not an afterthought. Repeat
  observations bump `seen_count`; a second feed appends to the `sources` array
  and increments `source_count`. Multi-feed corroboration becomes a first-class
  signal instead of an exercise in spreadsheet merging.
- **Patterns, not just matches.** Subdomain rotation, VPS-neighbour IP rotation
  and reused phishing-kit paths are grouped and scored automatically.
- **Passive by construction.** The collector only makes HTTPS requests to the
  published feed endpoints. Enrichment is opt-in and tells you exactly what it
  discloses to which provider.
- **Bilingual for real.** UI, CLI, errors, manual pages and this README exist in
  English and Simplified Chinese. `--lang` or `WARDEN_LANG` switches at runtime.
- **China-mainland aware.** GitHub-hosted feeds are rewritten to jsDelivr /
  gh-proxy mirrors when `--region cn` is set, proxies are honoured, and APNIC
  RDAP is the default IP-registry enrichment source.

## Screenshots

| Dashboard | Indicator triage |
| --- | --- |
| ![Dashboard](assets/screenshot-dashboard.png) | ![Lookup](assets/screenshot-lookup.png) |

| Pattern clusters | Feeds |
| --- | --- |
| ![Clusters](assets/screenshot-clusters.png) | ![Feeds](assets/screenshot-feeds.png) |

<p align="center">
  <img src="assets/screenshot-mobile.png" alt="Mobile" width="300">
  <br>
  <sub>Responsive down to 360 px — usable from Termux.</sub>
</p>

## Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                        Single Go binary (warden)                           │
│                                                                            │
│  ┌──────────────────────┐          ┌────────────────────────────────────┐  │
│  │ Embedded Web UI      │◄────────►│ REST / JSON API (net/http)         │  │
│  │ go:embed HTML/CSS/JS │          │ /api/lookup  /api/stats            │  │
│  │ EN + zh-CN, CSP-safe │          │ /api/patterns /api/feeds  /api/sync│  │
│  └──────────────────────┘          └───────────────┬────────────────────┘  │
│                                                    │                       │
│  ┌──────────────────────┐          ┌───────────────▼────────────────────┐  │
│  │ Passive collector    │─────────►│ SQLite (WAL, single file)          │  │
│  │ startup + ticker     │          │ UNIQUE(ioc_type, normalized_value) │  │
│  │ 10 public feeds      │          │ indexes: root_domain, /24, path    │  │
│  │ mirrors · ETag · zip │          │ feeds health · sync history        │  │
│  └──────────────────────┘          └────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

Packages: `internal/{constants,model,utilities,i18n,storage,db,analyzer,collector,enrich,web,functions,app,man,version,exporter}`, plus `cmd/warden` and `tests/`.
See [architecture](docs/en/architecture.md) for the data flow and schema.

## Quick start

```bash
# 1. install (Go 1.23+)
go install github.com/ctkqiang/warden@latest

# 2. pull public IOC feeds into the local SQLite corpus
warden sync

# 3. serve the dashboard + API
warden serve
# → http://127.0.0.1:8080
```

That is it. The first sync takes a few seconds; afterwards lookups work offline.

```bash
# triage a defanged URL from an email
warden lookup 'hxxp://evil[.]example/gate.php'

# paste a log block (multi-indicator) from stdin
cat access.log | warden lookup --stdin

# what hides in the corpus?
warden patterns --limit 20

# export for a SIEM / MISP
warden export --format stix2 --out warden.stix.json
```

## Installation

### `go install` (recommended)

```bash
go install github.com/ctkqiang/warden@latest
warden version
```

### Prebuilt binaries

Download from [Releases](https://github.com/ctkqiang/warden/releases) and verify
against `checksums.txt`:

| Platform | Asset example |
| --- | --- |
| macOS (Apple Silicon) | `warden_1.0.0_darwin-arm64.tar.gz` |
| macOS (Intel) | `warden_1.0.0_darwin-amd64.tar.gz` |
| Linux x86_64 | `warden_1.0.0_linux-amd64.tar.gz` |
| Linux ARM64 | `warden_1.0.0_linux-arm64.tar.gz` |
| Linux ARMv7 | `warden_1.0.0_linux-arm.tar.gz` |
| Windows | `warden_1.0.0_windows-amd64.zip` |
| Windows ARM64 | `warden_1.0.0_windows-arm64.zip` |
| FreeBSD | `warden_1.0.0_freebsd-amd64.tar.gz` |
| Termux / Android | `warden_1.0.0_android-arm64.tar.gz` |

### Termux (Android)

```bash
pkg update && pkg install golang
go install github.com/ctkqiang/warden@latest

warden sync
warden serve
# open http://127.0.0.1:8080 in the phone browser
```

Optional: `termux-wake-lock` keeps the background sync alive; set
`WARDEN_HOME=~/storage/shared/warden` (after `termux-setup-storage`) to store the
database on shared storage.

### Docker

```bash
docker run --rm \
  -e WARDEN_TOKEN=change-me \
  -p 127.0.0.1:8080:8080 \
  -v warden-data:/data \
  ghcr.io/ctkqiang/warden:latest
```

The container fails closed: serving on a non-loopback address requires
`WARDEN_TOKEN`. See [operations](docs/en/operations.md) for compose, systemd and
reverse-proxy examples.

## CLI

```text
warden [global options] <command> [command options]
```

| Command | What it does |
| --- | --- |
| `serve` | Start the dashboard + REST API (default `127.0.0.1:8080`) |
| `sync` | Fetch all enabled feeds into SQLite (`--feed`, `--dry-run`) |
| `lookup` | Triage an indicator, file or raw log block (`--stdin`, `--enrich`) |
| `stats` | Corpus KPIs and feed health |
| `patterns` | Root-domain / `/24` / URI-path clusters |
| `feeds` | Feed catalog and last sync status |
| `enrich` | Passive enrichment via Shodan InternetDB / APNIC RDAP / ThreatBook / FOFA |
| `export` | JSON, CSV or STIX 2.1 |
| `db` | `info`, `integrity`, `vacuum`, `optimize`, `prune`, `backup`, `reset` |
| `config` | `path`, `show` (redacted), `init`, `set` |
| `doctor` | Environment, permissions, database and connectivity diagnostics |
| `update` | Check GitHub Releases for a newer version |
| `man` | Bilingual offline manual pages |
| `version` | Version, build metadata, paths |
| `help` | Grouped help |

Global options: `--lang en|zh-CN`, `--json`, `--no-color`, `-v/--verbose`,
`-q/--quiet`, `--config`, `--db`, `--region global|cn`, `--proxy`, `-V/--version`,
`-h/--help`.

Exit codes: `0` success, `1` runtime error, `2` usage error, `3` lookup found no
match, `130` interrupted. `--json` output is stable for scripts.

Full reference: [CLI manual](docs/en/cli.md) · `warden man serve`.

## Feeds

| Feed | Format | Category | Upstream |
| --- | --- | --- | --- |
| OpenPhish | URLs | phishing | `https://openphish.com/feed.txt` |
| Feodo Tracker | CSV | C2 | `https://feodotracker.abuse.ch/downloads/ipblocklist.csv` |
| Blocklist.de | IPs | brute-force | `https://lists.blocklist.de/lists/all.txt` |
| CISA KEV | JSON | vulnerability | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| ET Compromised | IPs | compromised host | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` |
| malware-filter URLhaus | hosts | malware | `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt` |
| malware-filter Phishing | hosts | phishing | `https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt` |
| Phishing Army | hosts | phishing | `https://phishing.army/download/phishing_army_blocklist_extended.txt` |
| URLhaus | CSV (Auth-Key) | malware | `https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv` |
| ThreatFox | CSV-in-ZIP (Auth-Key) | C2 | `https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip` |

> **abuse.ch Auth-Key:** since 21 October 2026 the file exports require a free
> Auth-Key. Warden treats those two feeds as `unconfigured` (not failed) until
> you set `WARDEN_ABUSECH_AUTH_KEY` or `feeds.abusech_auth_key` in the config.
> Get a key at <https://auth.abuse.ch/>.

Custom feeds live in `config.yaml` under `feeds.extra` (URL, format, type,
category, region, mirrors). Details: [feeds](docs/en/feeds.md).

## Pattern engine in one example

Suppose OpenPhish reports `a1b2.evil.example`, and two days later ThreatFox
reports `c3d4.evil.example` — different URLs, same registrable domain:

```text
lookup e5f6.evil.example
  → PATTERN MATCH (medium, score 61)
  → 2 sibling indicators share root domain evil.example
```

Rotation-aware clusters:

| Dimension | Catches | Example |
| --- | --- | --- |
| `root_domain` | subdomain rotation | `a1b2.evil.example` → `c3d4.evil.example` |
| `ip_prefix_24` | VPS-neighbour rotation | `47.98.12.11` → `47.98.12.99` |
| `url_path` | reused phishing kit / C2 beacon | `/wp-admin/css/colors/blue/...` across unrelated hosts |

Scoring: exact match starts at 90 and gains points for multi-feed corroboration
and high confidence; pattern matches start at 35–55 and gain points with cluster
size. Risk levels: `critical`, `high`, `medium`, `low`, `info`.

## China mainland & international

- `--region cn` puts verified China-friendly mirrors first for GitHub-hosted
  feeds (`cdn.jsdelivr.net`, `gh-proxy.com`, `ghfast.top`), direct last.
  `--region global` does the opposite.
- `--proxy` or `HTTPS_PROXY` is honoured for every outbound request.
- Enrichment for Chinese IPs defaults to **APNIC RDAP**; ThreatBook is supported
  with an optional key.
- UI, CLI, errors, manual pages and docs ship in English and Simplified Chinese.
- No government/CNCERT feed integration is claimed — none exists here.

## REST API

Loopback-only by default, strict CSP, no telemetry.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/health` | liveness + corpus counts |
| `GET /api/stats` | dashboard KPIs |
| `GET /api/lookup?q=` | triage one indicator or a log block |
| `GET /api/patterns` | cluster data (all three dimensions) |
| `GET /api/feeds` | feed catalog + sync status |
| `GET /api/iocs` | paginated corpus browse |
| `POST /api/sync` | trigger a background sync (token when configured) |
| `GET /api/enrich?target=` | passive enrichment (token + rate limit) |
| `GET /api/export` | `json` / `csv` / `stix2` download |
| `GET /api/config` | redacted runtime config |
| `GET /api/version` | build info |

Details and example payloads: [API](docs/en/api.md). Serving a non-loopback
address without a token is refused unless `--insecure-bind` is passed.

## Security & privacy

- Passive collection only; no DNS resolution or connection to stored indicators.
- The SQLite file and config are created `0600`; the data directory `0750`.
- Enrichment is explicit and discloses the indicator to a third party — the UI
  and CLI say so before every call.
- Feeds may contain personal data (e.g. compromised-host IPs). Apply your own
  retention policy: `warden db prune --days 90`.
- Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Documentation

| English | 简体中文 |
| --- | --- |
| [Architecture](docs/en/architecture.md) | [架构](docs/zh-CN/architecture.md) |
| [CLI reference](docs/en/cli.md) | [命令行](docs/zh-CN/cli.md) |
| [REST API](docs/en/api.md) | [REST API](docs/zh-CN/api.md) |
| [Feeds](docs/en/feeds.md) | [情报源](docs/zh-CN/feeds.md) |
| [Configuration](docs/en/configuration.md) | [配置](docs/zh-CN/configuration.md) |
| [Operations](docs/en/operations.md) | [运维部署](docs/zh-CN/operations.md) |
| [Troubleshooting](docs/en/troubleshooting.md) | [故障排查](docs/zh-CN/troubleshooting.md) |

## Development

```bash
make help        # list targets
make check       # gofmt + vet + race tests
make build       # build/warden with version ldflags
make cross-build # 9 targets, CGO_ENABLED=0
make termux      # android/arm64
warden man serve # offline manual
```

Requirements: Go 1.23+. No Node.js, no C toolchain, no external services for
tests (network-dependent collectors are tested against `httptest` fixtures).

## License

GPLv3. See [LICENSE](LICENSE).

Built by **钟智强 / 哪吒网络安全** · <johnmelodymel@qq.com>.
Warranty disclaimer: this tool is provided as-is; validate feed data before using
it to block production traffic.
