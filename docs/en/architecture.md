# Architecture

Warden is deliberately small: a single Go binary that owns its data, serves its
own UI and never depends on a cloud service. This page describes the moving
parts, the data model and the design decisions behind them.

## Component map

```text
        ┌──────────── CLI (internal/app, internal/functions) ────────────┐
        │ serve  sync  lookup  stats  patterns  feeds  export  enrich    │
        │ db  config  doctor  update  man  version  help                 │
        └───────┬───────────────────────────────────────────┬────────────┘
                │                                           │
   ┌────────────▼────────────┐                 ┌────────────▼────────────┐
   │ internal/web            │                 │ internal/collector      │
   │ net/http, embedded UI,  │                 │ registry, fetcher,      │
   │ JSON API, auth, limits  │                 │ parsers, scheduler      │
   └────────────┬────────────┘                 └────────────┬────────────┘
                │                                           │
   ┌────────────▼────────────┐                 ┌────────────▼────────────┐
   │ internal/analyzer       │◄────────────────┤ internal/enrich         │
   │ normalize, extract,     │                 │ Shodan, RDAP,           │
   │ verdict scoring         │                 │ ThreatBook, FOFA        │
   └────────────┬────────────┘                 └─────────────────────────┘
                │
   ┌────────────▼────────────┐
   │ internal/db (SQLite)    │  WAL · UNIQUE dedupe · pattern indexes
   └─────────────────────────┘
```

Supporting packages: `internal/constants` (identity, defaults, permissions),
`internal/model` (data types), `internal/utilities` (colour, layout, tables,
logging), `internal/i18n` (EN/zh-CN catalogues), `internal/storage` (paths and
YAML config), `internal/exporter` (JSON/CSV/STIX), `internal/man` (embedded
manual pages), `internal/version` (build metadata).

## Data flow

1. **Trigger.** `serve` starts a background scheduler (startup + ticker),
   `warden sync` runs one pass, `POST /api/sync` triggers one pass from the UI.
2. **Fetch.** The collector picks candidate URLs (mirrors first when
   `region=cn`), sends conditional requests (`If-None-Match` only to the last
   successful URL), enforces a byte cap, follows at most five redirects and
   unpacks zip archives.
3. **Parse.** A format-specific parser turns the payload into indicators. CSV
   headers are detected tolerantly (URLhaus / ThreatFox / Feodo synonyms), with
   a generic cell-scan fallback when the format drifts.
4. **Normalize.** Every value goes through `analyzer.Normalize`: defang/refang,
   IDN→punycode, default ports removed, userinfo stripped, fragment dropped,
   eTLD+1 extracted with `publicsuffix`, `/24` and URI path derived.
5. **Write.** Fetching/parsing run concurrently; a single goroutine performs the
   upserts (one transaction per 5000 rows) so SQLite never hits write contention.
6. **Record.** Per-feed state (status, ETag, last success, error) and one sync-run
   row are persisted; the UI polls `/api/feeds` for progress.
7. **Query.** Lookups read exact matches first, then pattern evidence, and return
   a scored verdict; clusters are aggregated from the same indexes.

## Schema

```sql
CREATE TABLE iocs (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_type         TEXT NOT NULL,          -- url | domain | ip | hash | cve
  normalized_value TEXT NOT NULL,
  root_domain      TEXT NOT NULL DEFAULT '',
  ip_prefix_24     TEXT NOT NULL DEFAULT '', -- IPv4 /24, IPv6 /64
  url_path         TEXT NOT NULL DEFAULT '',
  malware_family   TEXT NOT NULL DEFAULT '',
  tags             TEXT NOT NULL DEFAULT '[]',
  sources          TEXT NOT NULL DEFAULT '[]',
  source_count     INTEGER NOT NULL DEFAULT 1,
  seen_count       INTEGER NOT NULL DEFAULT 1,
  confidence       INTEGER NOT NULL DEFAULT 50,
  first_seen       DATETIME NOT NULL,
  last_seen        DATETIME NOT NULL,
  UNIQUE(ioc_type, normalized_value)
);
CREATE INDEX idx_iocs_root_domain ON iocs(root_domain);
CREATE INDEX idx_iocs_ip_prefix   ON iocs(ip_prefix_24);
CREATE INDEX idx_iocs_url_path    ON iocs(url_path);
CREATE INDEX idx_iocs_type        ON iocs(ioc_type);
CREATE INDEX idx_iocs_last_seen   ON iocs(last_seen);

CREATE TABLE feeds (name TEXT PRIMARY KEY, status, region, category, url,
  resolved_url, etag, last_modified, last_run, last_success, items_total,
  items_new, duplicates, duration_ms, error, ...);
CREATE TABLE sync_runs (id, started_at, finished_at, mode, feeds_total,
  feeds_ok, feeds_failed, items_total, items_new, duplicates, duration_ms, error);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

`PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`.
The file is chmod-ed to `0600` on open.

## Deduplication & corroboration

The upsert is hand-written in Go (select → merge → insert/update) rather than a
single SQL statement, because merging two JSON arrays of sources inside SQLite
is harder to read and to test than ten lines of Go.

| Situation | Result |
| --- | --- |
| New `(type, value)` | new row, `first_seen = last_seen = now`, `seen_count = 1` |
| Same feed sees it again | `last_seen` moves, `seen_count += 1`, row count unchanged |
| A different feed sees it | `sources` gains a name, `source_count += 1`, `confidence = max(...)` |
| Same feed reports it twice in one payload | merged before the write (tags/family union) |

`source_count >= 2` is the "independent corroboration" signal used by the
verdict engine.

## Pattern engine

| Dimension | Column | Catches |
| --- | --- | --- |
| `root_domain` | `root_domain` | subdomain rotation under one registrable domain |
| `ip_prefix_24` | `ip_prefix_24` | IP rotation inside one VPS `/24` (`/64` for IPv6) |
| `url_path` | `url_path` | reused phishing-kit / C2 beacon paths across hosts |

Cluster score: `min(30 + count*4, 90)`; level is `high` at ≥10, `medium` at ≥4,
otherwise `low`.

Verdict scoring:

- exact match: `90 + min(source_count-1, 3)*3 + (confidence>=80 ? 4 : 0)`, capped 100;
  risk `critical` when corroborated or confidence ≥85, otherwise `high`;
- pattern match: best hit score + 5 per additional hit, capped 85; risk `medium`
  at ≥55, otherwise `low`;
- no match: `not_found`, risk `info`;
- unparsable input: `invalid`, risk `unknown`.

Pattern hit bases: sibling domain 55, subnet neighbour 52, URI path 45 (a path
must appear on at least three distinct registrable domains to count).

## Concurrency & lifecycle

- One sync run at a time (singleflight with a mutex; the API returns `409`).
- Bounded HTTP concurrency (`concurrency`, default 4) and a single writer.
- Graceful termination on `SIGINT`/`SIGTERM`: the HTTP server drains in-flight
  requests for up to 10 seconds, the scheduler stops, the DB closes.
- Every outbound request has a timeout; feeds are capped (default 64 MiB, max
  500k indicators per feed).

## Security model

- Passive only: the collector talks to feed endpoints; enrichment talks to the
  selected APIs. Warden never resolves or connects to stored indicators.
- Default bind is loopback. A non-loopback bind without an API token is refused
  unless `--insecure-bind` is given.
- Write/expensive endpoints (`POST /api/sync`, `GET /api/enrich`) require a
  bearer token when one is configured; read-only dashboard endpoints stay
  available on loopback.
- Strict CSP without `unsafe-inline`; the dashboard builds DOM via
  `createElement`/`textContent` (regression-tested), so feed data cannot inject
  script.
- Request limits: lookup query ≤ 64 KiB, rate limit 120 req/min per IP, security
  headers on every response.
- Secrets never leave the process: config output is redacted, proxy URLs are
  stripped of credentials in `doctor`, tokens are compared in constant time.

## Design decisions & trade-offs

- **Pure-Go SQLite (`modernc.org/sqlite`)** keeps `CGO_ENABLED=0`, which is what
  makes nine cross-build targets (including Termux) realistic. Cost: a larger
  binary and a slightly slower engine than the C library.
- **Hand-written CLI instead of cobra** keeps dependencies at two and the help
  output exactly bilingual; the registry is a single map.
- **Embedded single-page UI without a build step** means `go build` is the only
  build; no Node toolchain in the supply chain.
- **Single-writer upserts** sacrifice theoretical throughput for predictable
  behaviour on the smallest machines (Termux, single-core VPS).
- **No DNS enrichment of the indicator itself** by design: resolving a malicious
  domain from an analyst's network leaks interest and can hit a sinkhole.

## Project layout

```text
.
├── cmd/warden            thin main (clear screen + app.Run)
├── internal/
│   ├── app               global flags, config, dispatch, exit codes
│   ├── analyzer          normalize / extract / verdict / cluster scoring
│   ├── collector         registry, fetcher, parsers, scheduler
│   ├── constants         identity, defaults, colours, permissions
│   ├── db                schema, WAL, upsert, queries, patterns, maintenance
│   ├── enrich            Shodan InternetDB, RDAP, ThreatBook, FOFA
│   ├── exporter          JSON / CSV / STIX 2.1
│   ├── functions         one file per command
│   ├── i18n              EN + zh-CN catalogues (parity tested)
│   ├── man               embedded bilingual manual pages
│   ├── model             data types shared across layers
│   ├── storage           per-OS paths + YAML config
│   ├── utilities         output, layout, tables, logging
│   ├── version           build metadata
│   └── web               HTTP server + embedded dashboard
├── docs                  this documentation (EN + zh-CN)
├── deploy                Dockerfile, compose, systemd unit
├── tests                 unit + integration + fixture feeds
└── makefile              build, check, cross-build, termux
```
