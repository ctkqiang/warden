# Troubleshooting

Start with `warden doctor` — it checks configuration, permissions, the database,
integrity, disk writes, language, proxy, the abuse.ch key and feed reachability,
and tells you which item failed. Add `--offline` to skip network probes.

## Common problems

| Symptom | Cause | Fix |
| --- | --- | --- |
| `database is locked` | Two writers (another `sync`, a second server) | One sync at a time is enforced in-process; stop the other process, retry. `busy_timeout` is 5s |
| `permission denied` on start | Data dir owned by another user | `chown` the directory, or set `WARDEN_HOME` to a writable path |
| `refusing to bind ... without an API token` | Non-loopback listen without a token | Set `WARDEN_TOKEN` / `--token`, or keep `127.0.0.1` |
| `http 401` on URLhaus/ThreatFox | abuse.ch requires an Auth-Key | Get one at <https://auth.abuse.ch/>, set `WARDEN_ABUSECH_AUTH_KEY` |
| `http 410` on abuse.ch feeds | Legacy export URL | Upgrade Warden (catalog uses the 2026 endpoints) |
| `feed exceeds the N byte limit` | Unexpected large payload | Raise `max_feed_bytes` after verifying the source |
| Sync times out in mainland China | GitHub raw unreachable | `--region cn`, or configure `HTTPS_PROXY` |
| Lookup always says `not_found` | Corpus empty or feed failing | `warden stats`, `warden feeds`, then `warden sync --dry-run` |
| `not a domain: "..."` | Input is not an indicator | Use a URL/domain/IP/hash/CVE; defanged forms are fine |
| Dashboard shows old data | Browser cache | Hard refresh; static assets are served `no-cache` |
| Colours unreadable on Windows `cmd.exe` | Legacy console | `NO_COLOR=1` or `--no-color`, or use Windows Terminal |
| `no such file or directory` for DB | `--db` path parent missing | The parent directory is created automatically; check permissions |
| High memory on sync | A huge custom feed | Lower `max_feed_bytes`, or disable the feed |
| `man --list` empty | Should not happen | Rebuild; pages are embedded and covered by tests |

## Diagnose step by step

```bash
# 1. environment + database + permissions
warden doctor

# 2. what did the last sync do?
warden feeds
warden db info

# 3. does the feed parse without writing?
warden sync --feed openphish --dry-run --json

# 4. are there indicators at all?
warden stats --json | jq '.database.ioc_count'

# 5. is the DB healthy?
warden db integrity
```

## Database recovery

```bash
# consistent snapshot regardless of running processes
warden db backup /tmp/warden-backup.db

# integrity check (prints "ok" when healthy)
warden db integrity

# reclaim space after pruning
warden db prune --days 180 --yes
warden db vacuum
```

If integrity fails, restore the latest backup: stop Warden, move the damaged
`warden.db` plus its `-wal`/`-shm` files aside, place the backup as `warden.db`,
start Warden. The worst case is a re-sync: `warden db reset --yes && warden sync`.

## Network and feeds

```bash
# is the feed reachable at all? (HEAD only)
curl -I https://openphish.com/feed.txt

# does a mirror work from your network?
curl -I https://cdn.jsdelivr.net/gh/openphish/public_feed@main/feed.txt

# is a proxy configured where you expect it?
env | grep -i proxy
warden doctor --json | jq '.checks[] | select(.name=="Proxy")'
```

## Logs

Logs are written to stderr, never stdout, so `--json` output stays clean.

```bash
warden -v sync              # verbose provider/sync decisions
warden serve -v             # per-request API logs
journalctl -u warden -f     # systemd deployments
```

## Getting help

- `warden man <page>` — offline manual, English and Chinese.
- `warden help <command>` — options and examples.
- GitHub Issues: <https://github.com/ctkqiang/warden/issues> — include
  `warden version --json`, `warden doctor --json` (offline) and the failing
  command's output with secrets removed.
- Security reports: see [SECURITY.md](../../SECURITY.md).
