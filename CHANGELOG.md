# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-04

First public release. Warden is a local-first, passive blue-team IOC workbench:
one static Go binary with an embedded web dashboard, an embedded SQLite corpus
and a mirror-aware OSINT collector.

### Added

- **Single binary** (`warden`) for macOS (amd64/arm64), Linux (amd64/arm64/armv7),
  Windows (amd64/arm64), FreeBSD (amd64) and Termux (android/arm64), built with
  `CGO_ENABLED=0` and pure-Go SQLite (`modernc.org/sqlite`).
- **Embedded dashboard** (`go:embed`, no Node.js) with five views: dashboard,
  indicator triage, pattern clusters, feeds, about. English and Simplified
  Chinese, strict CSP, XSS-safe DOM rendering, responsive down to 360 px.
- **REST/JSON API** (`net/http`, Go 1.22 method routing): health, stats, lookup,
  patterns, feeds, iocs, sync, enrich, config, export, version. Bearer token for
  write/expensive endpoints, per-IP rate limiting, security headers, graceful
  termination.
- **SQLite store** in WAL mode with `UNIQUE(ioc_type, normalized_value)`
  deduplication, merged `sources`/`tags` JSON arrays, `source_count`
  corroboration, `seen_count` observations, per-feed state and sync history.
- **Pattern engine**: root-domain (eTLD+1), `/24` subnet (IPv6 `/64`) and URI-path
  clustering, with 0–100 scores and risk levels surfaced in CLI and UI.
- **Passive collector**: 10 public feeds — OpenPhish, Feodo Tracker,
  Blocklist.de, CISA KEV, ET Compromised, malware-filter (URLhaus + Phishing),
  Phishing Army, plus abuse.ch URLhaus/ThreatFox with Auth-Key. Conditional
  requests, retries with backoff, size caps, zip unpacking, tolerant CSV/JSON/
  hosts parsers.
- **China-mainland support**: verified jsDelivr / gh-proxy / ghfast mirrors
  (mirror-first with `--region cn`), proxy support, APNIC RDAP enrichment,
  bilingual UI, CLI, manual and docs.
- **CLI**: `serve`, `sync`, `lookup`, `stats`, `patterns`, `feeds`, `enrich`,
  `export` (JSON/CSV/STIX 2.1), `db`, `config`, `doctor`, `update`, `man`,
  `version`, `help`; global `--lang/--json/--no-color/--region/--proxy/--db`;
  exit codes 0/1/2/3/130; bilingual offline manual pages.
- **Passive enrichment**: Shodan InternetDB, APNIC RDAP, optional ThreatBook and
  FOFA, with 10-minute caching and explicit privacy warnings.
- **Diagnostics**: `warden doctor` (runtime, config, permissions, DB/WAL,
  integrity, disk, language, proxy, abuse.ch key, feed reachability) and
  `warden db` maintenance (integrity, vacuum, optimize, prune, backup, reset).
- **Operations**: hardened systemd unit, Dockerfile (distroless, non-root),
  docker-compose, Caddy/Nginx examples, GitHub Actions CI + release + GHCR
  workflow, GitLab CI, cross-platform checksums.
- **Tests**: i18n catalogue parity, layout/CJK width, normalization/extraction,
  SQLite dedupe/corroboration/patterns, parser fixtures, conditional fetch/retry/
  zip/auth, end-to-end sync, API contracts, dashboard asset/CSP guarantees, CLI
  exit codes and JSON output, man page coverage.

### Changed

- abuse.ch file exports require an Auth-Key since 21 October 2026; Warden uses
  the new `urlhaus-api`/`threatfox-api` endpoints and reports `unconfigured`
  (not an error) when the key is missing.

### Security

- Config and SQLite files are created/restricted to `0600`, data directory `0750`.
- A non-loopback bind without an API token is refused unless `--insecure-bind`.
- Strict CSP without `unsafe-inline`; dashboard never uses `innerHTML`/`eval`
  (covered by regression tests).
- Secrets are redacted from `config show`, `/api/config`, `doctor` output and all
  logs; bearer tokens are compared in constant time.
