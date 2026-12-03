# Operations

This page covers deployment, service management, backups and monitoring for
Warden in production-adjacent environments. Warden is a local tool: keep it on
loopback, or put it behind a TLS reverse proxy with a token.

## Linux (systemd)

A hardened unit ships in [`deploy/warden.service`](../../deploy/warden.service).

```bash
sudo useradd --system --home /var/lib/warden --shell /usr/sbin/nologin warden
sudo install -m 0755 warden /usr/local/bin/warden
sudo install -m 0644 deploy/warden.service /etc/systemd/system/warden.service
sudo mkdir -p /var/lib/warden && sudo chown warden:warden /var/lib/warden
sudo systemctl daemon-reload
sudo systemctl enable --now warden
systemctl status warden
```

The unit runs as the `warden` user with `ProtectSystem=strict`, `ReadWritePaths`
limited to the state directory, an empty capability set and `NoNewPrivileges`.
The first start syncs feeds automatically; watch progress with
`journalctl -u warden -f`.

```bash
# stop / start after an upgrade
sudo systemctl stop warden
sudo install -m 0755 warden /usr/local/bin/warden
sudo systemctl start warden
```

## macOS (launchd)

```bash
mkdir -p ~/Library/LaunchAgents
cat > ~/Library/LaunchAgents/com.ctkqiang.warden.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key><string>com.ctkqiang.warden</string>
    <key>ProgramArguments</key>
    <array>
      <string>/usr/local/bin/warden</string>
      <string>serve</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict><key>WARDEN_HOME</key><string>/Users/you/.config/warden</string></dict>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardOutPath</key><string>/tmp/warden.log</string>
    <key>StandardErrorPath</key><string>/tmp/warden.err</string>
  </dict>
</plist>
PLIST
launchctl load ~/Library/LaunchAgents/com.ctkqiang.warden.plist
```

## Windows

### Task Scheduler (no extra tools)

1. Create a basic task, trigger "At log on".
2. Action: start a program `C:\tools\warden.exe`, arguments
   `serve --listen 127.0.0.1:8080`.
3. Set the environment variable `WARDEN_HOME` system-wide if you do not want the
   default `%AppData%\warden`.
4. "Run whether user is logged on or not" + "Start in" `C:\tools`.

Console colours work in Windows Terminal and PowerShell 7. In the legacy
`cmd.exe` console, set `NO_COLOR=1` or use `--no-color`.

### NSSM (service wrapper)

```powershell
nssm install Warden "C:\tools\warden.exe" "serve --listen 127.0.0.1:8080"
nssm set Warden AppEnvironmentExtra WARDEN_HOME=C:\ProgramData\warden
nssm start Warden
```

## Termux (Android)

```bash
pkg install golang
go install github.com/ctkqiang/warden@latest
warden sync
warden serve
```

- Keep the process alive while the screen is off: `termux-wake-lock`.
- Shared storage: `termux-setup-storage` then
  `export WARDEN_HOME=~/storage/shared/warden`.
- The dashboard is usable in the phone browser down to 360 px width.
- `termux-open-url` is used by `serve --open`.

## Docker

The image is a multi-stage build ending in distroless (non-root). It is published
to GHCR by the release workflow when a `v*` tag is pushed.

```bash
docker run -d --name warden \
  -e WARDEN_TOKEN="$(openssl rand -hex 24)" \
  -e WARDEN_REGION=cn \
  -p 127.0.0.1:8080:8080 \
  -v warden-data:/data \
  ghcr.io/ctkqiang/warden:latest
```

The container refuses to bind `0.0.0.0` without `WARDEN_TOKEN` — set it. Data
lives in the `/data` volume (`WARDEN_HOME=/data`).

Compose ships in [`deploy/docker-compose.yml`](../../deploy/docker-compose.yml):

```bash
cd deploy
cat > .env <<'ENV'
WARDEN_TOKEN=change-me
WARDEN_REGION=global
ENV
docker compose up -d
```

Build locally instead of pulling:

```bash
docker build -f deploy/Dockerfile -t warden:local .
```

## Reverse proxy (TLS)

Keep Warden on loopback and terminate TLS in front of it.

### Caddy

```caddyfile
warden.soc.example {
    encode zstd gzip
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options nosniff
    }
    reverse_proxy 127.0.0.1:8080
}
```

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name warden.soc.example;

    ssl_certificate     /etc/ssl/warden/fullchain.pem;
    ssl_certificate_key /etc/ssl/warden/privkey.pem;

    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_set_header   Host $host;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

Because the token is enforced by Warden itself for write endpoints, you do not
need proxy-level auth — but adding SSO/allow-lists is recommended when the
dashboard is reachable from a network you do not fully trust.

## Backups

The database is a single SQLite file in WAL mode. Copying it while Warden runs can
miss the WAL; use the built-in snapshot:

```bash
warden db backup /backups/warden-$(date +%F).db
warden db integrity
```

`VACUUM INTO` produces a consistent, standalone file. Restore by stopping Warden,
replacing `warden.db` (and deleting stale `-wal`/`-shm` files), then starting it
again.

Recommended cron job:

```cron
15 3 * * * /usr/local/bin/warden db backup /backups/warden-$(date +\%F).db >/dev/null 2>&1
30 3 * * 0 /usr/local/bin/warden db prune --days 180 --yes >/dev/null 2>&1
```

## Sizing and retention

| Corpus size | DB file | Typical sync |
| --- | --- | --- |
| ~1k IOCs | < 1 MiB | 2–5 s |
| ~100k IOCs | 20–60 MiB | 10–30 s |
| ~1M IOCs | 200–500 MiB | 1–3 min |

Retention matters for both disk and false positives: `warden db prune --days 90`
removes indicators not observed in three months. `warden db vacuum` reclaims
space afterwards.

## Monitoring

- Liveness: `curl -fsS http://127.0.0.1:8080/api/health | jq -e '.status=="ok"'`.
- Freshness: `curl -s http://127.0.0.1:8080/api/stats | jq '.last_sync.finished_at'`.
- Feed failures: `curl -s http://127.0.0.1:8080/api/feeds | jq '[.feeds[] | select(.status=="error")]'`.
- CLI alternative: `warden doctor --json` (exit code 1 on failures), useful in
  cron/Nagios/Alertmanager probes.
- Logs go to stderr; with systemd use `journalctl -u warden`.

## Upgrading

```bash
# binary replacement is enough; the DB migrates on start
sudo install -m 0755 warden /usr/local/bin/warden
sudo systemctl stop warden && sudo systemctl start warden
warden doctor
```

`warden update` only tells you whether a newer GitHub release exists. Release
assets include `checksums.txt`; verify before installing.

## China mainland networking

- Set `region: cn` (or `--region cn`) so GitHub-hosted feeds use mirrors first.
- If a local proxy is available: `proxy: http://127.0.0.1:7890` or
  `export HTTPS_PROXY=http://127.0.0.1:7890`.
- `go install` itself may need a module proxy, e.g.
  `GOPROXY=https://goproxy.cn,direct`.
- Enrichment: APNIC RDAP works without any key; ThreatBook needs a key.

## Uninstall

```bash
sudo systemctl disable --now warden
sudo rm /usr/local/bin/warden /etc/systemd/system/warden.service
sudo rm /var/lib/warden/warden.db /var/lib/warden/warden.db-wal /var/lib/warden/warden.db-shm
sudo rmdir /var/lib/warden
```

Remove the data directory only after exporting anything you want to keep.
