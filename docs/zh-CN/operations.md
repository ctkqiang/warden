# 运维部署

本文覆盖部署、服务管理、备份与监控。Warden 是本地工具：保持回环监听，
或者放在带令牌的 TLS 反向代理之后。

## Linux（systemd）

加固后的 unit 文件在 [`deploy/warden.service`](../../deploy/warden.service)。

```bash
sudo useradd --system --home /var/lib/warden --shell /usr/sbin/nologin warden
sudo install -m 0755 warden /usr/local/bin/warden
sudo install -m 0644 deploy/warden.service /etc/systemd/system/warden.service
sudo mkdir -p /var/lib/warden && sudo chown warden:warden /var/lib/warden
sudo systemctl daemon-reload
sudo systemctl enable --now warden
systemctl status warden
```

该 unit 以 `warden` 用户运行，开启 `ProtectSystem=strict`，可写路径只有状态目录，
能力集为空并启用 `NoNewPrivileges`。首次启动会自动同步情报源，
可用 `journalctl -u warden -f` 看进度。

```bash
# 升级后的停止 / 启动
sudo systemctl stop warden
sudo install -m 0755 warden /usr/local/bin/warden
sudo systemctl start warden
```

## macOS（launchd）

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

### 任务计划程序（无需额外工具）

1. 新建基本任务，触发器选「登录时」。
2. 操作：启动程序 `C:\tools\warden.exe`，参数 `serve --listen 127.0.0.1:8080`。
3. 不想用默认 `%AppData%\warden` 时，设置系统环境变量 `WARDEN_HOME`。
4. 勾选「不管用户是否登录都运行」，「起始于」填 `C:\tools`。

Windows Terminal 与 PowerShell 7 下颜色正常；旧版 `cmd.exe` 请设置
`NO_COLOR=1` 或加 `--no-color`。

### NSSM（注册为服务）

```powershell
nssm install Warden "C:\tools\warden.exe" "serve --listen 127.0.0.1:8080"
nssm set Warden AppEnvironmentExtra WARDEN_HOME=C:\ProgramData\warden
nssm start Warden
```

## Termux（Android）

```bash
pkg install golang
go install github.com/ctkqiang/warden@latest
warden sync
warden serve
```

- 息屏时保持进程：`termux-wake-lock`。
- 共享存储：先 `termux-setup-storage`，再
  `export WARDEN_HOME=~/storage/shared/warden`。
- 控制台在手机浏览器 360px 宽度下可用。
- `serve --open` 使用 `termux-open-url` 打开浏览器。

## Docker

镜像是多阶段构建、distroless（非 root）运行。推送 `v*` tag 时由发布流水线推到 GHCR。

```bash
docker run -d --name warden \
  -e WARDEN_TOKEN="$(openssl rand -hex 24)" \
  -e WARDEN_REGION=cn \
  -p 127.0.0.1:8080:8080 \
  -v warden-data:/data \
  ghcr.io/ctkqiang/warden:latest
```

容器监听 `0.0.0.0` 时没有 `WARDEN_TOKEN` 会拒绝启动——请设置。
数据在 `/data` 卷（`WARDEN_HOME=/data`）。

Compose 文件在 [`deploy/docker-compose.yml`](../../deploy/docker-compose.yml)：

```bash
cd deploy
cat > .env <<'ENV'
WARDEN_TOKEN=change-me
WARDEN_REGION=global
ENV
docker compose up -d
```

本地构建而非拉取：

```bash
docker build -f deploy/Dockerfile -t warden:local .
```

## 反向代理（TLS）

让 Warden 保持回环监听，在它前面终止 TLS。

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

写接口的令牌由 Warden 自己校验，代理层不强制再加认证；但如果控制台会被
不可信网络访问，建议再加 SSO 或来源白名单。

## 备份

数据库是一个 WAL 模式的 SQLite 文件。运行中直接复制可能漏掉 WAL，
请使用内置快照：

```bash
warden db backup /backups/warden-$(date +%F).db
warden db integrity
```

`VACUUM INTO` 生成的是一致、独立的文件。恢复方式：停掉 Warden，替换
`warden.db`（并删除旧的 `-wal`/`-shm`），再次启动。

推荐的 cron：

```cron
15 3 * * * /usr/local/bin/warden db backup /backups/warden-$(date +\%F).db >/dev/null 2>&1
30 3 * * 0 /usr/local/bin/warden db prune --days 180 --yes >/dev/null 2>&1
```

## 容量与保留期

| 库规模 | 文件大小 | 典型同步耗时 |
| --- | --- | --- |
| ~1 千条 | < 1 MiB | 2–5 秒 |
| ~10 万条 | 20–60 MiB | 10–30 秒 |
| ~100 万条 | 200–500 MiB | 1–3 分钟 |

保留期同时影响磁盘与误报：`warden db prune --days 90` 删除三个月内未再出现的指标，
`warden db vacuum` 回收空间。

## 监控

- 存活：`curl -fsS http://127.0.0.1:8080/api/health | jq -e '.status=="ok"'`。
- 新鲜度：`curl -s http://127.0.0.1:8080/api/stats | jq '.last_sync.finished_at'`。
- 情报源失败：`curl -s http://127.0.0.1:8080/api/feeds | jq '[.feeds[] | select(.status=="error")]'`。
- 命令行替代：`warden doctor --json`（失败时退出码 1），适合 cron/Nagios/Alertmanager 探针。
- 日志走 stderr；systemd 部署用 `journalctl -u warden`。

## 升级

```bash
# 替换二进制即可，数据库会在启动时自动迁移
sudo install -m 0755 warden /usr/local/bin/warden
sudo systemctl stop warden && sudo systemctl start warden
warden doctor
```

`warden update` 只告诉你 GitHub 上有没有新版本。发布资产带 `checksums.txt`，
安装前请校验。

## 中国大陆网络

- 设置 `region: cn`（或 `--region cn`），GitHub 托管的源会优先走镜像。
- 有本地代理时：`proxy: http://127.0.0.1:7890` 或
  `export HTTPS_PROXY=http://127.0.0.1:7890`。
- `go install` 本身可能需要模块代理，例如
  `GOPROXY=https://goproxy.cn,direct`。
- 富化：APNIC RDAP 无需 Key；ThreatBook 需要配置 Key。

## 卸载

```bash
sudo systemctl disable --now warden
sudo rm /usr/local/bin/warden /etc/systemd/system/warden.service
sudo rm /var/lib/warden/warden.db /var/lib/warden/warden.db-wal /var/lib/warden/warden.db-shm
sudo rmdir /var/lib/warden
```

先导出需要保留的数据，再删除数据目录。
