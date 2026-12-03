# 命令行手册

Warden 只有一个命令，下面挂子命令。每个命令都支持 `--help`，内嵌手册
（`warden man <页面>`）离线可用。

```text
warden [全局选项] <命令> [命令选项]
```

## 全局选项

全局选项可以写在命令前或命令后。

| 选项 | 含义 |
| --- | --- |
| `--lang en\|zh-CN` | 输出语言（默认：配置 → `WARDEN_LANG` → 系统 locale → en） |
| `--json` | 机器可读输出（字段稳定） |
| `--no-color` | 关闭 ANSI 颜色（也支持 `NO_COLOR`） |
| `-v, --verbose` | 详细日志 |
| `-q, --quiet` | 只输出警告与错误 |
| `--config <path>` | 配置文件（覆盖 `WARDEN_CONFIG` 与默认路径） |
| `--db <path>` | SQLite 路径（覆盖配置） |
| `--region global\|cn` | 情报源投递区域 |
| `--proxy <url>` | 外发请求的 HTTP(S)/SOCKS 代理 |
| `-V, --version` | 打印版本后退出 |
| `-h, --help` | 帮助 |

优先级：命令行参数 > 环境变量 > 配置文件 > 内置默认值。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功 |
| `1` | 运行时错误（I/O、数据库、网络失败） |
| `2` | 用法错误（未知参数、缺少参数、无法识别的指标） |
| `3` | `lookup` 未命中精确或模式证据 |
| `130` | 用户中断（Ctrl+C） |

## 命令

### `serve`

启动控制台与 REST API。

```bash
warden serve
warden serve --listen 127.0.0.1:9090 --open
WARDEN_TOKEN=secret warden serve --listen 0.0.0.0:8080
```

| 选项 | 默认 | 含义 |
| --- | --- | --- |
| `--listen host:port` | `127.0.0.1:8080` | 监听地址 |
| `--open` | 关 | 用默认浏览器打开控制台 |
| `--no-sync` | 关 | 启动时不同步（定时器仍然工作） |
| `--sync-interval 30m` | `30m` | 后台同步间隔，15m–24h |
| `--token <token>` | 配置/环境 | `POST /api/sync` 与 `/api/enrich` 的 Bearer 令牌 |
| `--insecure-bind` | 关 | 允许无令牌监听非回环地址 |

非回环监听且没有令牌时会立即失败并说明原因。

### `sync`

抓取一次全部启用的情报源。

```bash
warden sync
warden sync --region cn
warden sync --feed openphish,feodo
warden sync --dry-run --json
```

| 选项 | 含义 |
| --- | --- |
| `--feed name[,name]` | 只同步这些源（未知/已禁用会报错） |
| `--region global\|cn` | 镜像顺序 |
| `--timeout 45s` | 单源请求超时（5s–10m） |
| `--concurrency 4` | 并发抓取数（1–32） |
| `--dry-run` | 只抓取解析并报告数量，不写库 |
| `--json` | 输出完整同步报告 |

### `lookup`

研判指标、文件或整段日志。支持解武装输入。

```bash
warden lookup 'hxxp://evil[.]com/gate.php'
warden lookup 47.98.12.34 CVE-2021-44228
cat access.log | warden lookup --stdin
warden lookup --file iocs.txt --json
warden lookup suspicious.example --enrich
```

| 选项 | 含义 |
| --- | --- |
| `--stdin` | 从标准输入逐行读取指标或日志 |
| `--file <path>` | 从文件读取 |
| `--enrich` | 对未命中指标做被动富化 |
| `--limit 100` | 最多研判多少个指标 |
| `--json` | 单条输出结论对象，多条输出 `{count, results}` |

未命中返回 `3`（便于流水线判断）；无法识别返回用法错误 `2`。

### `stats`

```bash
warden stats
warden stats --json
```

输出库体量、指标总数、类型分布、主要恶意家族、数据源贡献与上次同步摘要。

### `patterns`

```bash
warden patterns
warden patterns --kind root_domain --limit 50
warden patterns --json
```

| 选项 | 含义 |
| --- | --- |
| `--kind root_domain\|ip_prefix_24\|url_path` | 单个维度（默认全部） |
| `--limit 25` | 每个维度行数，最大 500 |
| `--json` | `{kind, clusters: {...}, took_ms}` |

### `feeds`

```bash
warden feeds
warden feeds --region cn --json
```

列出全部情报源的状态、条目、新增、去重与上次成功。需要 abuse.ch Key 的源显示
`auth-key required`，不是错误。

### `enrich`

```bash
warden enrich 47.98.12.34
warden enrich mingrenx.cn --provider apnic_rdap --json
```

被动查询已配置的提供方（IP 走 Shodan InternetDB；IP/域名走 APNIC RDAP；
配置 Key 后可用 ThreatBook 与 FOFA）。没有凭据的提供方显示 `disabled`，不是错误。

### `export`

```bash
warden export --format json
warden export --format csv --type domain --out domains.csv
warden export --format stix2 --since 7d > iocs.stix.json
```

| 选项 | 含义 |
| --- | --- |
| `--format json\|csv\|stix2` | 输出格式（默认 json） |
| `--type url\|domain\|ip\|hash\|cve` | 按类型过滤 |
| `--since 24h\|7d` | 只导出窗口内出现过的指标 |
| `--limit 5000` | 最大行数（1–5000） |
| `--out file\|-` | 输出目标，默认 `-`（标准输出） |

STIX 使用确定性 indicator id，重复导出结果稳定。

### `db`

```bash
warden db info
warden db integrity
warden db vacuum
warden db optimize
warden db prune --days 90 --yes
warden db backup /tmp/warden-$(date +%F).db
warden db reset --yes
```

破坏性操作（`prune`、`reset`）在非交互环境必须显式 `--yes`；在终端里会要求确认。

### `config`

```bash
warden config path
warden config show        # 密钥已脱敏
warden config init
warden config set language zh-CN
warden config set feeds.abusech_auth_key <key>
```

支持的键：`language`、`listen`、`region`、`database`、`sync_interval`、
`request_timeout`、`max_feed_bytes`、`concurrency`、`proxy`、`api.token`、
`feeds.abusech_auth_key`、`enrichment.shodan_internetdb`、
`enrichment.threatbook_key`、`enrichment.fofa_email`、`enrichment.fofa_key`、
`logging.level`、`logging.format`。

### `doctor`

```bash
warden doctor
warden doctor --offline
warden doctor --json
```

只读检查：运行环境、配置路径、文件权限、数据库与 WAL、完整性、磁盘写入、语言、
代理、abuse.ch Key、情报源可达性（只发 HEAD）。有失败项时退出码为 `1`。

### `update`

```bash
warden update
warden update --check --json
```

查询 GitHub Releases 并比较最新 tag。它不会替换正在运行的二进制；升级仍走你的
包管理器或发布资产。

### `man`

```bash
warden man --list
warden man serve
warden man configuration --lang zh-CN
```

手册页以中英双语编进二进制。

### `version`

```bash
warden version
warden version --json
warden version -v
```

`--json` 字段：`version`、`organization`、`source`、`commit`、`build_time`、
`dirty`、`platform`、`go`、`repo`、`license`、`config_path`、`data_dir`、
`database`、`language`。

## 完整流程示例

```bash
# 1. 首次同步（默认 8 个源无需 Key）
warden sync

# 2. 研判邮件里收到的 URL
warden lookup 'hxxp://a1b2.evil[.]example/gate.php'

# 3. URL 是新的，但注册域已知 -> 模式命中
warden patterns --kind root_domain --limit 10

# 4. 导出多源确认过的指标给 SIEM
warden export --format stix2 --out warden.stix.json
```
