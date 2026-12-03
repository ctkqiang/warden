# REST API

The dashboard is a client of the same JSON API you can script against. The server
binds to `127.0.0.1:8080` by default and refuses a non-loopback bind without an
API token (fail-closed).

## Conventions

- All responses are `application/json; charset=utf-8`, except exports.
- Requests accept `?lang=en|zh-CN` (or `Accept-Language`) and errors carry both
  messages.
- Every response includes `X-Warden-Version` and security headers:
  `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`.
- Errors share one shape:

```json
{
  "error": {
    "code": "invalid_query",
    "message": "invalid query",
    "message_zh": "查询内容无效",
    "status": 400
  }
}
```

| Status | Code | When |
| --- | --- | --- |
| 400 | `invalid_query` | bad/missing parameters |
| 401 | `unauthorized` | token configured and missing/wrong |
| 405 | `method` | path exists, method does not |
| 404 | `not_found` | unknown API path |
| 409 | `sync_running` | a sync is already in progress |
| 429 | `rate_limited` | more than 120 requests/min from one IP |
| 500 | `internal` | unexpected failure (details are logged, not returned) |

## Authentication

When `api.token` (or `WARDEN_TOKEN`) is set, these endpoints require
`Authorization: Bearer <token>`:

- `POST /api/sync`
- `GET /api/enrich`

Read-only endpoints stay open on loopback so the dashboard keeps working. If you
expose Warden beyond loopback, put it behind a TLS reverse proxy anyway.

```bash
export WARDEN_TOKEN="$(openssl rand -hex 24)"
warden serve --listen 127.0.0.1:8080
curl -X POST -H "Authorization: Bearer $WARDEN_TOKEN" http://127.0.0.1:8080/api/sync
```

## Endpoints

### `GET /api/health`

```bash
curl -s http://127.0.0.1:8080/api/health
```

```json
{
  "status": "ok",
  "version": "v1.0.0",
  "uptime_seconds": 42.1,
  "language": "en",
  "time": "2026-12-04T00:00:00Z",
  "database": {
    "path": "/home/analyst/.config/warden/warden.db",
    "size_bytes": 413696,
    "ioc_count": 922
  }
}
```

### `GET /api/stats`

Database summary, `by_type`, `by_family`, `by_source`, the last `sync_run`, and
lifetime totals. `by_source` is computed with SQLite's JSON1 table function, so
an indicator confirmed by three feeds contributes to all three sources.

```bash
curl -s http://127.0.0.1:8080/api/stats | jq '.totals'
```

### `GET /api/lookup?q=<indicator-or-log>`

Accepts defanged input and log blocks. A single indicator returns a verdict
object; a block with multiple indicators returns
`{"verdict":"multi","count":N,"results":[...]}`.

```bash
curl -sG --data-urlencode 'q=hxxp://a1b2.evil[.]example/gate.php' \
  http://127.0.0.1:8080/api/lookup | jq '{verdict, risk, score, patterns}'
```

```json
{
  "query": "hxxp://a1b2.evil[.]example/gate.php",
  "normalized": "http://a1b2.evil.example/gate.php",
  "type": "url",
  "verdict": "exact_match",
  "risk": "critical",
  "score": 97,
  "verdict_label": "EXACT IOC MATCH",
  "summary": "Indicator is present in the local corpus (2 sources).",
  "indicator": {
    "root_domain": "evil.example",
    "ip_prefix_24": "",
    "url_path": "/gate.php"
  },
  "matches": [
    {
      "type": "url",
      "value": "http://a1b2.evil.example/gate.php",
      "malware_family": "Phishing",
      "sources": ["openphish", "urlhaus"],
      "source_count": 2,
      "confidence": 90,
      "first_seen": "2026-12-01T10:00:00Z",
      "last_seen": "2026-12-04T00:00:00Z"
    }
  ],
  "patterns": [
    {
      "kind": "root_domain",
      "value": "evil.example",
      "count": 2,
      "score": 61,
      "detail": "2 sibling indicators share root domain evil.example",
      "samples": ["http://c3d4.evil.example/gate.php"]
    }
  ],
  "notes": ["Corroborated by 2 independent feeds."],
  "took_ms": 3
}
```

`verdict` is one of `exact_match`, `pattern_match`, `not_found`, `invalid`,
`multi`. `risk` is one of `critical`, `high`, `medium`, `low`, `info`, `unknown`.

### `GET /api/patterns`

```bash
curl -s 'http://127.0.0.1:8080/api/patterns?limit=20' | jq '.clusters | keys'
curl -s 'http://127.0.0.1:8080/api/patterns?kind=url_path&limit=10'
```

| Parameter | Meaning |
| --- | --- |
| `kind` | `all` (default), `root_domain`, `ip_prefix_24`, `url_path` |
| `limit` | Clusters per dimension, 1–500 |

Cluster object: `{key, count, score, level, sources, samples}`.

### `GET /api/feeds`

```json
{
  "feeds": [
    {
      "name": "urlhaus",
      "label": "URLhaus",
      "label_zh": "URLhaus 恶意 URL",
      "region": "global",
      "format": "csv",
      "category": "malware",
      "status": "unconfigured",
      "requires_key": true,
      "items_total": 0,
      "items_new": 0,
      "duplicates": 0,
      "last_run": null,
      "last_success": null,
      "error": ""
    }
  ],
  "count": 10,
  "last_sync": {
    "id": 3,
    "mode": "manual",
    "feeds_total": 10,
    "feeds_ok": 9,
    "feeds_failed": 0,
    "items_total": 1200,
    "items_new": 120,
    "duplicates": 1080,
    "duration_ms": 4200,
    "started_at": "2026-12-04T00:00:00Z",
    "finished_at": "2026-12-04T00:00:04Z"
  }
}
```

`status` values: `ok`, `not_modified`, `error`, `running`, `pending`,
`unconfigured`, `disabled`.

### `GET /api/iocs`

```bash
curl -s 'http://127.0.0.1:8080/api/iocs?type=domain&limit=50&offset=0' | jq '.total'
```

Parameters: `type`, `q` (substring), `since` (`24h`, `7d`), `limit` (1–5000),
`offset`.

### `POST /api/sync`

```bash
curl -s -X POST -H "Authorization: Bearer $WARDEN_TOKEN" \
  http://127.0.0.1:8080/api/sync
# 202 {"started": true, "poll": "/api/feeds"}
```

Returns `409` if a sync is already running. Poll `/api/feeds` until no feed is
`running`; the completion summary is then in `last_sync`.

### `GET /api/enrich?target=<ip|domain>`

Passive enrichment. Discloses the target to the providers; the UI shows the same
warning.

```bash
curl -s 'http://127.0.0.1:8080/api/enrich?target=47.98.12.34' \
  -H "Authorization: Bearer $WARDEN_TOKEN" | jq '.providers[] | {name, status}'
```

Provider `status`: `ok`, `disabled` (no credentials), `error`. Results are cached
for 10 minutes.

### `GET /api/config`

Redacted runtime configuration: language, region, listen address, DB path, sync
interval, whether a token/proxy is configured, enrichment availability, version
and repository. Secrets are never returned.

### `GET /api/export`

```bash
curl -s -OJ 'http://127.0.0.1:8080/api/export?format=stix2'
curl -s 'http://127.0.0.1:8080/api/export?format=csv&type=domain' > domains.csv
```

| Parameter | Meaning |
| --- | --- |
| `format` | `json` (default), `csv`, `stix2` |
| `type` | IOC type filter |
| `since` | Time window (`24h`, `7d`) |
| `limit` | Maximum rows, 1–5000 |

MIME types: `application/json`, `text/csv`,
`application/stix+json;version=2.1`. Files are served with
`Content-Disposition: attachment`.

### `GET /api/version`

Build metadata plus Go version and platform. Useful as a deployment marker.

## Rate limits & request limits

- `/api/lookup` and `/api/enrich`: 120 requests/minute per client IP (token
  bucket, burst 120).
- Lookup input: 64 KiB. Browse/export queries: 5000 rows.
- The HTTP server uses 10s read-header, 30s read, 60s write and 120s idle
  timeouts, and drains in-flight requests for 10s on graceful termination.

## Security warning

Do not expose Warden directly to the internet. If you need remote access, run it
behind a TLS reverse proxy (Caddy/Nginx), keep the token enabled, and restrict
source networks. The API can read your entire local corpus and trigger outbound
enrichment.
