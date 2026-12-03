# Security policy

Warden is defensive, local-first tooling. This document describes the threat
model, how to report a vulnerability, and the hardening checklist we recommend
before putting it on a network.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | ✅ security fixes |
| < 1.0 | ❌ |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

- GitHub Security Advisories (preferred):
  <https://github.com/ctkqiang/warden/security/advisories/new>
- Email: <johnmelodymel@qq.com> (PGP on request)

Include: affected version (`warden version --json`), platform, a minimal
reproduction, and the impact you believe it has. We aim to acknowledge within
72 hours and to publish an advisory after a fix is available. Please give us a
reasonable window before public disclosure.

## What is in scope

- The Go binary (CLI, collector, analyzer, database layer, HTTP server).
- The embedded dashboard (HTML/CSS/JS) and its API contract.
- Configuration and secret handling.
- Supply-chain concerns in the build (dependencies, release artefacts).

## Threat model

Warden runs on an analyst workstation or a small internal server. It:

- downloads public OSINT feeds over HTTPS and treats them as **inert data**;
- stores indicators in a local SQLite file;
- serves a dashboard/API on loopback by default;
- optionally queries third-party enrichment APIs with the indicator value.

Warden deliberately does **not**:

- resolve, visit, scan or probe the indicators it stores;
- accept inbound telemetry, run a cloud component, or phone home;
- execute feed content, shell out with feed data, or use `eval` in the UI;
- support multiuser authentication (use a reverse proxy with SSO if needed).

Assets and attackers considered:

| Asset | Threat |
| --- | --- |
| Local IOC corpus | Local privilege disclosure, accidental public exposure |
| API token / abuse.ch key / enrichment keys | Leakage via config, logs, screenshots |
| Analyst workstation | A malicious feed trying XSS/command injection |
| Outbound network | SSRF via feed URLs, credential leakage via proxy |

## Built-in hardening

- Default bind `127.0.0.1:8080`; a non-loopback bind without a token is refused
  unless `--insecure-bind` is passed.
- Bearer token (constant-time comparison) required for `POST /api/sync` and
  `GET /api/enrich` when configured.
- Strict CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`; dashboard renders untrusted data via
  `textContent` only.
- Rate limiting (120 req/min/IP) and input caps (64 KiB lookup, 5000 export rows).
- Feed fetches: HTTPS only, TLS 1.2+, ≤5 redirects, per-feed byte cap, no
  execution of downloaded content.
- Config/database files `0600`, data directory `0750`; secrets redacted in output.
- Server timeouts and graceful termination with a 10s drain.
- CI runs `gofmt`, `go vet` and `go test -race` on Linux, macOS and Windows.

## Hardening checklist for operators

1. Keep `listen: 127.0.0.1:8080`; if remote access is required, put Warden behind
   a TLS reverse proxy (Caddy/Nginx) and add SSO or an IP allow-list.
2. Set `WARDEN_TOKEN` before exposing anything beyond loopback, even in a
   container.
3. Inject secrets via environment variables or a secret manager, not a mounted
   world-readable file.
4. Run as a dedicated unprivileged user; the shipped systemd unit already does.
5. Restrict egress (allow only the feed endpoints, APNIC RDAP and the
   enrichment APIs you actually use).
6. Keep the binary and Go dependencies updated; `govulncheck` is recommended in
   your own pipeline.
7. Back up with `warden db backup` and test restore; treat the database as
   sensitive (it can contain internal IPs that matched a feed).
8. Set a retention policy (`warden db prune --days 90`) and respect local privacy
   law for compromised-host data.
9. Review `warden doctor --json` after upgrades; it reports permissive files and
   network reachability.

## Known limitations

- The API has no built-in user accounts; token or network isolation is the
  access control.
- Feed content is untrusted text; parsers are defensive but a malicious feed can
  still inject misleading indicators. Do not auto-block on a single low-confidence
  source.
- Enrichment discloses indicators to third parties by design; treat it as an
  explicit data-sharing action.
- Third-party feeds may be unavailable or change format; failures are surfaced,
  never silently ignored.
