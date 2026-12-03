# Warden

<p align="center">
  <img src="assets/logo.png" alt="Warden" width="150">
</p>

<p align="center">
  <code>IOC</code> · <code>SQLite</code> · <code>STIX 2.1</code> · <code>Web 控制台</code> · Go 1.23+ · 单文件静态二进制 · 中英双语
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="https://github.com/ctkqiang/warden/actions/workflows/ci.yml"><img src="https://github.com/ctkqiang/warden/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ctkqiang/warden/releases"><img src="https://img.shields.io/github/v/release/ctkqiang/warden?color=red" alt="release"></a>
  <img src="https://img.shields.io/badge/go-1.23%2B-00ADD8?logo=go" alt="Go 1.23+">
  <img src="https://img.shields.io/badge/license-GPLv3-blue" alt="GPLv3">
</p>

**Warden 是本地优先的蓝队威胁情报工作台**：一个 Go 二进制，把威胁情报库放在你自己的
机器上，离线研判指标，并揭示情报源之间隐藏的攻击模式——全程不会解析或访问它存储的
恶意基础设施。

它面向 SOC 分析师与应急响应人员，用最短路径回答三个问题：

1. **这个精确指标以前出现过吗？**
2. **它是否与已知基础设施相关**（同注册域、同 `/24` 网段、同 URI 路径）？
3. **有哪些情报源独立确认过它？最后一次观测是什么时候？**

> Warden 是防御工具。它只把公开 OSINT 情报源当作惰性文本下载，绝不扫描、探测或
> 反向攻击。部分情报源包含仍在活跃的恶意 URL——切勿打开。

---

## 为什么还要一个 IOC 工具？

现有工具大致两类：要么把数据收进自家云平台，要么是一遍遍 grep 文本、没有历史记忆的
脚本。Warden 介于两者之间：

- **一个二进制，零运行时依赖。** `CGO_ENABLED=0`、纯 Go SQLite
  （`modernc.org/sqlite`）、内嵌控制台（`go:embed`），复制到任何机器就能跑。
- **去重是数据模型的核心**，不是补丁。重复观测累加 `seen_count`；第二个情报源
  追加进 `sources` 数组并提升 `source_count`。多源相互印证成为一等信号，
  而不是靠人肉合并表格。
- **不止精确匹配，还有模式。** 子域轮换、VPS 邻址 IP 轮换、复用的钓鱼模板路径
  都会被自动聚类并评分。
- **结构上就是被动的。** 采集器只向公开情报源端点发 HTTPS 请求。情报富化是显式动作，
  并且会明确告诉你数据发给了哪家提供方。
- **真正的中英双语。** 控制台、命令行、错误信息、手册页与本文档都有中英两版；
  `--lang` 或 `WARDEN_LANG` 可运行时切换。
- **为中国大陆网络环境做了适配。** `--region cn` 时托管在 GitHub 的情报源优先走
  jsDelivr / gh-proxy 镜像，支持代理，IP 注册信息富化默认使用 APNIC RDAP。

## 界面截图

| 仪表盘 | 指标研判 |
| --- | --- |
| ![仪表盘](assets/screenshot-dashboard.png) | ![研判](assets/screenshot-lookup.png) |

| 模式聚类 | 数据源 |
| --- | --- |
| ![聚类](assets/screenshot-clusters.png) | ![数据源](assets/screenshot-feeds.png) |

<p align="center">
  <img src="assets/screenshot-mobile.png" alt="手机端" width="300">
  <br>
  <sub>响应式到 360px 宽——Termux 上也能用。</sub>
</p>

## 架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                        单文件 Go 二进制（warden）                          │
│                                                                            │
│  ┌──────────────────────┐          ┌────────────────────────────────────┐  │
│  │ 内嵌 Web 控制台      │◄────────►│ REST / JSON API（net/http）        │  │
│  │ go:embed HTML/CSS/JS │          │ /api/lookup  /api/stats            │  │
│  │ 中英双语，严格 CSP   │          │ /api/patterns /api/feeds  /api/sync│  │
│  └──────────────────────┘          └───────────────┬────────────────────┘  │
│                                                    │                       │
│  ┌──────────────────────┐          ┌───────────────▼────────────────────┐  │
│  │ 被动采集器           │─────────►│ SQLite（WAL，单文件）              │  │
│  │ 启动 + 定时器        │          │ UNIQUE(ioc_type, normalized_value) │  │
│  │ 10 个公开情报源      │          │ 索引：注册域、/24、URI 路径        │  │
│  │ 镜像 · ETag · zip    │          │ 源健康度 · 同步历史                │  │
│  └──────────────────────┘          └────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

代码结构：`internal/{constants,model,utilities,i18n,storage,db,analyzer,collector,enrich,web,functions,app,man,version,exporter}`，
另有 `cmd/warden` 与 `tests/`。数据流与表结构见[架构文档](docs/zh-CN/architecture.md)。

## 快速开始

```bash
# 1. 安装（需要 Go 1.23+）
go install github.com/ctkqiang/warden@latest

# 2. 把公开 IOC 情报源拉进本地 SQLite
warden sync

# 3. 启动控制台与 API
warden serve
# → http://127.0.0.1:8080
```

首次同步只要几秒，之后研判完全离线可用。

```bash
# 研判邮件里解武装的 URL
warden lookup 'hxxp://evil[.]example/gate.php'

# 从标准输入粘贴整段日志（自动多指标）
cat access.log | warden lookup --stdin

# 看看情报库里藏着哪些模式
warden patterns --limit 20

# 导出给 SIEM / MISP
warden export --format stix2 --out warden.stix.json
```

## 安装

### `go install`（推荐）

```bash
go install github.com/ctkqiang/warden@latest
warden version
```

### 预编译二进制

到 [Releases](https://github.com/ctkqiang/warden/releases) 下载，并用
`checksums.txt` 校验：

| 平台 | 资产示例 |
| --- | --- |
| macOS（Apple Silicon） | `warden_1.0.0_darwin-arm64.tar.gz` |
| macOS（Intel） | `warden_1.0.0_darwin-amd64.tar.gz` |
| Linux x86_64 | `warden_1.0.0_linux-amd64.tar.gz` |
| Linux ARM64 | `warden_1.0.0_linux-arm64.tar.gz` |
| Linux ARMv7 | `warden_1.0.0_linux-arm.tar.gz` |
| Windows | `warden_1.0.0_windows-amd64.zip` |
| Windows ARM64 | `warden_1.0.0_windows-arm64.zip` |
| FreeBSD | `warden_1.0.0_freebsd-amd64.tar.gz` |
| Termux / Android | `warden_1.0.0_android-arm64.tar.gz` |

### Termux（Android）

```bash
pkg update && pkg install golang
go install github.com/ctkqiang/warden@latest

warden sync
warden serve
# 手机浏览器打开 http://127.0.0.1:8080
```

可选：`termux-wake-lock` 保持后台同步；执行 `termux-setup-storage` 后可把
`WARDEN_HOME=~/storage/shared/warden` 指到共享存储。

### Docker

```bash
docker run --rm \
  -e WARDEN_TOKEN=change-me \
  -p 127.0.0.1:8080:8080 \
  -v warden-data:/data \
  ghcr.io/ctkqiang/warden:latest
```

容器是 fail-closed 的：监听非回环地址必须提供 `WARDEN_TOKEN`。
compose、systemd 与反向代理示例见[运维部署](docs/zh-CN/operations.md)。

## 命令行

```text
warden [全局选项] <命令> [命令选项]
```

| 命令 | 作用 |
| --- | --- |
| `serve` | 启动控制台 + REST API（默认 `127.0.0.1:8080`） |
| `sync` | 把启用的情报源同步进 SQLite（`--feed`、`--dry-run`） |
| `lookup` | 研判指标、文件或原始日志（`--stdin`、`--enrich`） |
| `stats` | 本地情报库 KPI 与数据源健康度 |
| `patterns` | 注册域 / `/24` 网段 / URI 路径聚类 |
| `feeds` | 情报源目录与上次同步状态 |
| `enrich` | 经 Shodan InternetDB / APNIC RDAP / ThreatBook / FOFA 做被动富化 |
| `export` | JSON、CSV 或 STIX 2.1 |
| `db` | `info`、`integrity`、`vacuum`、`optimize`、`prune`、`backup`、`reset` |
| `config` | `path`、`show`（脱敏）、`init`、`set` |
| `doctor` | 环境、权限、数据库与连通性诊断 |
| `update` | 检查 GitHub Releases 新版本 |
| `man` | 双语离线手册 |
| `version` | 版本、构建信息与路径 |
| `help` | 分组帮助 |

全局选项：`--lang en|zh-CN`、`--json`、`--no-color`、`-v/--verbose`、
`-q/--quiet`、`--config`、`--db`、`--region global|cn`、`--proxy`、
`-V/--version`、`-h/--help`。

退出码：`0` 成功、`1` 运行时错误、`2` 用法错误、`3` 查询未命中、`130` 用户中断。
`--json` 输出字段稳定，适合脚本。

完整参考：[命令行手册](docs/zh-CN/cli.md) · `warden man serve`。

## 情报源

| 情报源 | 格式 | 类别 | 上游地址 |
| --- | --- | --- | --- |
| OpenPhish | URLs | 钓鱼 | `https://openphish.com/feed.txt` |
| Feodo Tracker | CSV | C2 | `https://feodotracker.abuse.ch/downloads/ipblocklist.csv` |
| Blocklist.de | IPs | 暴力破解 | `https://lists.blocklist.de/lists/all.txt` |
| CISA KEV | JSON | 漏洞 | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| ET Compromised | IPs | 失陷主机 | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` |
| malware-filter URLhaus | hosts | 恶意软件 | `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt` |
| malware-filter Phishing | hosts | 钓鱼 | `https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt` |
| Phishing Army | hosts | 钓鱼 | `https://phishing.army/download/phishing_army_blocklist_extended.txt` |
| URLhaus | CSV（Auth-Key） | 恶意软件 | `https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv` |
| ThreatFox | ZIP 内 CSV（Auth-Key） | C2 | `https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip` |

> **abuse.ch Auth-Key：** 2026 年 10 月 21 日起，文件导出需要免费 Auth-Key。
> 未配置时 Warden 把这两个源标为 `unconfigured`（而不是故障），
> 设置 `WARDEN_ABUSECH_AUTH_KEY` 或配置文件里的 `feeds.abusech_auth_key` 即可。
> 申请地址：<https://auth.abuse.ch/>。

自定义情报源写在 `config.yaml` 的 `feeds.extra`（URL、格式、类型、类别、区域、镜像）。
详见[情报源](docs/zh-CN/feeds.md)。

## 一个例子看懂模式引擎

假设 OpenPhish 收录了 `a1b2.evil.example`，两天后 ThreatFox 收录了
`c3d4.evil.example`——URL 不同，注册域相同：

```text
lookup e5f6.evil.example
  → PATTERN MATCH（中危，评分 61）
  → 2 个同族指标共享注册域 evil.example
```

三个维度的聚类：

| 维度 | 能抓住什么 | 示例 |
| --- | --- | --- |
| `root_domain` | 子域轮换 | `a1b2.evil.example` → `c3d4.evil.example` |
| `ip_prefix_24` | VPS 邻址轮换 | `47.98.12.11` → `47.98.12.99` |
| `url_path` | 复用钓鱼模板 / C2 信标 | `/wp-admin/css/colors/blue/...` 跨域名复用 |

评分规则：精确命中基础 90 分，多源印证与高置信度加分；模式命中基础 35–55 分，
随簇规模加分。风险等级：`critical`、`high`、`medium`、`low`、`info`。

## 中国大陆与国际支持

- `--region cn` 时，托管在 GitHub 的情报源优先使用实测可用的国内镜像
  （`cdn.jsdelivr.net`、`gh-proxy.com`、`ghfast.top`），直连兜底；
  `--region global` 则相反。
- 所有外发请求支持 `--proxy` 或 `HTTPS_PROXY`。
- 中国 IP 的注册信息富化默认走 **APNIC RDAP**；ThreatBook 提供可选 Key 支持。
- 控制台、命令行、错误信息、手册页与文档均为中英双语。
- 本项目**不包含**任何政府/CNCERT 情报源接入——没有就是没有。

## REST API

默认仅回环监听、严格 CSP、无遥测。

| 端点 | 用途 |
| --- | --- |
| `GET /api/health` | 存活状态 + 库计数 |
| `GET /api/stats` | 仪表盘 KPI |
| `GET /api/lookup?q=` | 研判单个指标或日志块 |
| `GET /api/patterns` | 三类模式聚类数据 |
| `GET /api/feeds` | 情报源目录 + 同步状态 |
| `GET /api/iocs` | 分页浏览本地库 |
| `POST /api/sync` | 触发后台同步（配置令牌时需 Bearer） |
| `GET /api/enrich?target=` | 被动富化（令牌 + 限流） |
| `GET /api/export` | 下载 `json` / `csv` / `stix2` |
| `GET /api/config` | 脱敏运行配置 |
| `GET /api/version` | 构建信息 |

字段与示例见 [API 文档](docs/zh-CN/api.md)。监听非回环地址又没有令牌时，
`serve` 会拒绝启动（除非显式 `--insecure-bind`）。

## 安全与隐私

- 只做被动采集；不解析、不连接库中存储的指标。
- SQLite 与配置文件以 `0600` 创建，数据目录 `0750`。
- 富化是显式动作，会把指标发送给第三方——控制台与命令行在调用前都会提示。
- 情报源可能包含个人数据（如失陷主机 IP）。请按你的合规要求设置保留期：
  `warden db prune --days 90`。
- 漏洞请私下报告，见 [SECURITY.md](SECURITY.md)。

## 文档

| 简体中文 | English |
| --- | --- |
| [架构](docs/zh-CN/architecture.md) | [Architecture](docs/en/architecture.md) |
| [命令行](docs/zh-CN/cli.md) | [CLI reference](docs/en/cli.md) |
| [REST API](docs/zh-CN/api.md) | [REST API](docs/en/api.md) |
| [情报源](docs/zh-CN/feeds.md) | [Feeds](docs/en/feeds.md) |
| [配置](docs/zh-CN/configuration.md) | [Configuration](docs/en/configuration.md) |
| [运维部署](docs/zh-CN/operations.md) | [Operations](docs/en/operations.md) |
| [故障排查](docs/zh-CN/troubleshooting.md) | [Troubleshooting](docs/en/troubleshooting.md) |

## 开发

```bash
make help        # 列出全部目标
make check       # gofmt + vet + race 测试
make build       # 带版本 ldflags 构建 build/warden
make cross-build # 9 个平台，CGO_ENABLED=0
make termux      # android/arm64
warden man serve # 离线手册
```

要求 Go 1.23+。不需要 Node.js、C 工具链；依赖网络的采集器在测试里用
`httptest` 假服务替代。

## 许可证

GPLv3，见 [LICENSE](LICENSE)。

作者：**钟智强 / 哪吒网络安全** · <johnmelodymel@qq.com>。
免责声明：本工具按“现状”提供；把情报用于生产拦截前请自行验证数据。
