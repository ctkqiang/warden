# Feeds

Warden ships with ten public OSINT feeds. Eight work without credentials; two
abuse.ch exports require a free Auth-Key since 21 October 2026.

## Catalog

| Name | Label | Format | Category | Region | Requires key |
| --- | --- | --- | --- | --- | --- |
| `openphish` | OpenPhish | `urls` | phishing | global | no |
| `feodo` | Feodo Tracker | `csv` | c2 | global | no |
| `blocklistde` | Blocklist.de | `ips` | brute-force | global | no |
| `cisa_kev` | CISA KEV | `json` | vulnerability | global | no |
| `et_compromised` | ET Compromised | `ips` | compromised-host | global | no |
| `malwarefilter_urlhaus` | malware-filter URLhaus | `hosts` | malware | global | no |
| `malwarefilter_phishing` | malware-filter Phishing | `hosts` | phishing | global | no |
| `phishing_army` | Phishing Army | `hosts` | phishing | global | no |
| `urlhaus` | URLhaus | `csv` | malware | global | yes |
| `threatfox` | ThreatFox | `csv-zip` | c2 | global | yes |

Upstream endpoints:

```text
openphish              https://openphish.com/feed.txt
feodo                  https://feodotracker.abuse.ch/downloads/ipblocklist.csv
blocklistde            https://lists.blocklist.de/lists/all.txt
cisa_kev               https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
et_compromised         https://rules.emergingthreats.net/blockrules/compromised-ips.txt
malwarefilter_urlhaus  https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt
malwarefilter_phishing https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt
phishing_army          https://phishing.army/download/phishing_army_blocklist_extended.txt
urlhaus                https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv
threatfox              https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip
```

All endpoints were verified at release time. OpenPhish redirects to the project's
GitHub raw feed, which is why a jsDelivr mirror is configured.

## Formats

| Format | Parser behaviour |
| --- | --- |
| `urls` | one URL per line, `#` comments skipped |
| `domains` | one domain per line |
| `ips` | one IP or CIDR per line; IPv4 `/24` and IPv6 `/64` prefixes derived |
| `hosts` | `0.0.0.0 example.com` / plain domains; `localhost` filtered |
| `csv` | header detection (URLhaus / ThreatFox / Feodo synonyms), fallback cell scan |
| `csv-zip` | zip container unpacked, largest CSV/TXT/JSON entry parsed as CSV |
| `json` | CISA KEV schema or generic arrays/objects (strings are normalized) |
| `auto` | sniffing fallback for custom feeds |

## abuse.ch Auth-Key

1. Create a free account at <https://auth.abuse.ch/> and generate an Auth-Key.
2. Provide it in one of these ways (first wins):

```bash
export WARDEN_ABUSECH_AUTH_KEY=...
# or
warden config set feeds.abusech_auth_key <key>
# or edit config.yaml:
feeds:
  abusech_auth_key: "<key>"
```

3. `warden sync --feed urlhaus,threatfox` — or just `warden sync`.

Without a key both feeds show `auth-key required` in `warden feeds` and the
dashboard, and are skipped. That is deliberate: "not configured" is not a
failure and must not turn the whole sync red. `warden doctor` also warns about
the missing key.

## Mirrors and China mainland

Warden rewrites GitHub raw URLs into verified mirrors:

| Mirror | Pattern |
| --- | --- |
| jsDelivr | `https://cdn.jsdelivr.net/gh/OWNER/REPO@REF/PATH` |
| gh-proxy | `https://gh-proxy.com/https://raw.githubusercontent.com/...` |
| ghfast | `https://ghfast.top/https://raw.githubusercontent.com/...` |

- `--region cn` (or `region: cn`): mirrors first, direct last.
- `--region global`: direct first, mirrors as fallback.
- Only `raw.githubusercontent.com` is rewritten automatically. GitLab Pages,
  abuse.ch, CISA and Phishing Army have no general-purpose mirror and are fetched
  directly.
- Custom feeds can declare explicit mirrors in config.

On a mirror failure the collector tries the next candidate; the winning URL is
stored as `resolved_url` and shown in the feed drawer. Conditional requests
(`If-None-Match`) are only sent to the URL that succeeded last time, because
mirror ETags are not interchangeable with origin ETags.

## Custom feeds

```yaml
feeds:
  disabled: [phishing_army]
  extra:
    - name: corp_blocklist
      label: "Corp blocklist"
      label_zh: "企业黑名单"
      url: "https://intranet.example/iocs.txt"
      format: domains         # auto|urls|domains|ips|hosts|csv|csv-zip|json
      category: internal
      region: global
      mirrors: []
```

Rules:

- `name` must be unique and must not collide with a built-in feed.
- `url` must be `http(s)`.
- Formats not understood are parsed as `auto` (line-based detection).
- Disable a built-in feed by adding its name to `feeds.disabled`.

## Status meanings

| Status | Meaning |
| --- | --- |
| `ok` | Parsed and written (or dry-run parsed) |
| `not_modified` | Conditional request returned `304` |
| `running` | In progress (only while a sync is active) |
| `pending` | Never synced yet |
| `unconfigured` | Needs an Auth-Key |
| `disabled` | In `feeds.disabled` |
| `error` | All mirror candidates failed; see the `error` field |

## Troubleshooting feeds

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `http 401` | abuse.ch key missing/invalid | Get a key, set `WARDEN_ABUSECH_AUTH_KEY` |
| `http 410` | Legacy abuse.ch export URL | Upgrade Warden; the catalog uses the new endpoints |
| timeout from mainland China | GitHub raw is unreachable | `--region cn`, or set `HTTPS_PROXY` |
| `feed exceeds the N byte limit` | Unexpected large payload | Raise `max_feed_bytes` |
| Parse produced 0 indicators | Format drifted | Check `warden sync --feed <name> --dry-run --json`; adjust `format` |
| One feed keeps failing | Upstream outage | Disable it temporarily, `warden doctor` reports the rest |

## Adding a new built-in feed

1. Add a `model.FeedDefinition` to `internal/collector/registry.go`.
2. Add a fixture under `tests/testdata/` and a parser test.
3. If the format is new, extend `internal/collector/parsers.go` and the `auto`
   sniffing.
4. Update this page and the README table. Bilingual labels are required:
   `Label` and `LabelZH`.
