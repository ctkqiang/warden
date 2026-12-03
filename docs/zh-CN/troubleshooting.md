# 故障排查

先跑 `warden doctor`：它会检查配置、权限、数据库、完整性、磁盘写入、语言、代理、
abuse.ch Key 与情报源可达性，并指出哪一项失败。加 `--offline` 跳过网络探测。

## 常见问题

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `database is locked` | 出现两个写者（另一个 `sync`、第二个服务） | 进程内已限制单次同步；停掉另一个进程后重试。`busy_timeout` 为 5 秒 |
| 启动报 `permission denied` | 数据目录属于其他用户 | `chown` 目录，或把 `WARDEN_HOME` 指到可写路径 |
| `refusing to bind ... without an API token` | 非回环监听但没有令牌 | 设置 `WARDEN_TOKEN` / `--token`，或继续监听 `127.0.0.1` |
| URLhaus/ThreatFox 返回 `http 401` | abuse.ch 需要 Auth-Key | 在 <https://auth.abuse.ch/> 申请，设置 `WARDEN_ABUSECH_AUTH_KEY` |
| abuse.ch 源返回 `http 410` | 旧导出地址 | 升级 Warden（目录已使用 2026 新端点） |
| `feed exceeds the N byte limit` | 响应异常变大 | 确认来源后调高 `max_feed_bytes` |
| 中国大陆同步超时 | GitHub raw 不可达 | `--region cn`，或配置 `HTTPS_PROXY` |
| 查询总是 `not_found` | 库为空或源失败 | `warden stats`、`warden feeds`，再 `warden sync --dry-run` |
| `not a domain: "..."` | 输入不是指标 | 用 URL/域名/IP/哈希/CVE；解武装格式可以直接识别 |
| 控制台显示旧数据 | 浏览器缓存 | 强制刷新；静态资源以 `no-cache` 提供 |
| Windows `cmd.exe` 颜色不可读 | 旧版控制台 | `NO_COLOR=1` 或 `--no-color`，或改用 Windows Terminal |
| `--db` 报目录不存在 | 父目录问题 | 父目录会自动创建；检查权限 |
| 同步时内存偏高 | 自定义源过大 | 调低 `max_feed_bytes` 或禁用该源 |
| `man --list` 为空 | 不应发生 | 重新构建；手册页已内嵌且有测试覆盖 |

## 分步诊断

```bash
# 1. 环境 + 数据库 + 权限
warden doctor

# 2. 上次同步做了什么
warden feeds
warden db info

# 3. 情报源能否只解析不写库
warden sync --feed openphish --dry-run --json

# 4. 库里到底有没有数据
warden stats --json | jq '.database.ioc_count'

# 5. 数据库是否健康
warden db integrity
```

## 数据库恢复

```bash
# 与运行中的进程无关的一致性快照
warden db backup /tmp/warden-backup.db

# 完整性检查（健康时输出 ok）
warden db integrity

# 清理后回收空间
warden db prune --days 180 --yes
warden db vacuum
```

完整性检查失败时，用最近备份恢复：停掉 Warden，把损坏的 `warden.db` 及
`-wal`/`-shm` 移走，把备份放成 `warden.db`，再次启动。
最坏情况是重新同步：`warden db reset --yes && warden sync`。

## 网络与情报源

```bash
# 情报源本身是否可达（只发 HEAD）
curl -I https://openphish.com/feed.txt

# 你所在网络能否访问镜像
curl -I https://cdn.jsdelivr.net/gh/openphish/public_feed@main/feed.txt

# 代理是否配置在你以为的位置
env | grep -i proxy
warden doctor --json | jq '.checks[] | select(.name=="代理")'
```

## 日志

日志只写 stderr，不污染 stdout，`--json` 输出因此始终干净。

```bash
warden -v sync              # 详细同步/采集决策
warden serve -v             # 每个 API 请求的日志
journalctl -u warden -f     # systemd 部署
```

## 获取帮助

- `warden man <页面>`：中英双语离线手册。
- `warden help <命令>`：选项与示例。
- GitHub Issues：<https://github.com/ctkqiang/warden/issues>，请附上
  `warden version --json`、`warden doctor --json`（离线）以及失败命令的输出
  （记得去掉密钥）。
- 安全问题请见 [SECURITY.md](../../SECURITY.md)。
