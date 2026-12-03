# 架构

Warden 刻意做小：一个 Go 二进制，自己管理数据、自己提供界面、不依赖任何云服务。
本文说明它的组件、数据模型与设计取舍。

## 组件关系

```text
        ┌────────── 命令行（internal/app, internal/functions）─────────┐
        │ serve  sync  lookup  stats  patterns  feeds  export  enrich  │
        │ db  config  doctor  update  man  version  help               │
        └───────┬───────────────────────────────────────┬──────────────┘
                │                                       │
   ┌────────────▼────────────┐             ┌────────────▼────────────┐
   │ internal/web            │             │ internal/collector      │
   │ net/http、内嵌 UI、      │             │ 目录、抓取、解析、调度   │
   │ JSON API、鉴权、限流     │             └────────────┬────────────┘
   └────────────┬────────────┘                          │
                │                            ┌──────────▼──────────────┐
   ┌────────────▼────────────┐                │ internal/enrich         │
   │ internal/analyzer       │◄───────────────┤ Shodan / RDAP /         │
   │ 归一化、提取、评分       │                │ ThreatBook / FOFA       │
   └────────────┬────────────┘                └─────────────────────────┘
                │
   ┌────────────▼────────────┐
   │ internal/db（SQLite）    │  WAL · 唯一约束去重 · 三条模式索引
   └─────────────────────────┘
```

支撑包：`internal/constants`（身份、默认值、权限）、`internal/model`（数据结构）、
`internal/utilities`（颜色、排版、表格、日志）、`internal/i18n`（中英目录）、
`internal/storage`（路径与 YAML 配置）、`internal/exporter`（JSON/CSV/STIX）、
`internal/man`（内嵌手册）、`internal/version`（构建信息）。

## 数据流

1. **触发**：`serve` 启动后台调度（启动一次 + 定时器）；`warden sync` 执行一次；
   `POST /api/sync` 由界面触发。
2. **抓取**：采集器按区域选择候选地址（`region=cn` 时镜像优先），
   条件请求只发给「上次成功的那个 URL」，限制响应体大小、最多 5 次重定向，
   自动解包 zip。
3. **解析**：按格式解析成指标。CSV 表头做同义词识别（URLhaus / ThreatFox / Feodo），
   格式漂移时回落通用单元格扫描。
4. **归一化**：所有值经过 `analyzer.Normalize`：解武装还原、IDN→punycode、
   去默认端口与账号密码、去 fragment、用 `publicsuffix` 提取 eTLD+1、
   推导 `/24` 与 URI 路径。
5. **写库**：抓取与解析并发，入库由单协程完成（每 5000 行一个事务），
   避免 SQLite 写竞争。
6. **记录**：写入每个源的状态（状态、ETag、上次成功、错误）与一条同步历史；
   界面轮询 `/api/feeds` 显示进度。
7. **查询**：先查精确命中，再查模式证据，输出带评分的结论；聚类走同一批索引。

## 表结构

```sql
CREATE TABLE iocs (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_type         TEXT NOT NULL,          -- url | domain | ip | hash | cve
  normalized_value TEXT NOT NULL,
  root_domain      TEXT NOT NULL DEFAULT '',
  ip_prefix_24     TEXT NOT NULL DEFAULT '', -- IPv4 /24、IPv6 /64
  url_path         TEXT NOT NULL DEFAULT '',
  malware_family   TEXT NOT NULL DEFAULT '',
  tags             TEXT NOT NULL DEFAULT '[]',
  sources          TEXT NOT NULL DEFAULT '[]',
  source_count     INTEGER NOT NULL DEFAULT 1,
  seen_count       INTEGER NOT NULL DEFAULT 1,
  confidence       INTEGER NOT NULL DEFAULT 50,
  first_seen       DATETIME NOT NULL,
  last_seen        DATETIME NOT NULL,
  UNIQUE(ioc_type, normalized_value)
);
CREATE INDEX idx_iocs_root_domain ON iocs(root_domain);
CREATE INDEX idx_iocs_ip_prefix   ON iocs(ip_prefix_24);
CREATE INDEX idx_iocs_url_path    ON iocs(url_path);
CREATE INDEX idx_iocs_type        ON iocs(ioc_type);
CREATE INDEX idx_iocs_last_seen   ON iocs(last_seen);

CREATE TABLE feeds (name TEXT PRIMARY KEY, status, region, category, url,
  resolved_url, etag, last_modified, last_run, last_success, items_total,
  items_new, duplicates, duration_ms, error, ...);
CREATE TABLE sync_runs (id, started_at, finished_at, mode, feeds_total,
  feeds_ok, feeds_failed, items_total, items_new, duplicates, duration_ms, error);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

`PRAGMA journal_mode=WAL`、`synchronous=NORMAL`、`busy_timeout=5000`；
打开后立即把文件权限收紧到 `0600`。

## 去重与多源印证

UPSERT 用 Go 手写（查询 → 合并 → 插入/更新），而不是一条 SQL：在 SQLite 里合并
两个 JSON 数组既难读也难测，十行 Go 更直观。

| 情况 | 结果 |
| --- | --- |
| 新的 `(type, value)` | 新行，`first_seen = last_seen = now`，`seen_count = 1` |
| 同一情报源再次看到 | `last_seen` 前移、`seen_count += 1`，行数不变 |
| 另一个情报源看到 | `sources` 追加、`source_count += 1`、`confidence` 取最大 |
| 同一源在一次响应里重复 | 写库前合并（标签/家族取并集） |

`source_count >= 2` 就是研判引擎使用的「独立多源印证」信号。

## 模式引擎

| 维度 | 列 | 能抓住什么 |
| --- | --- | --- |
| `root_domain` | `root_domain` | 同一注册域下的子域轮换 |
| `ip_prefix_24` | `ip_prefix_24` | 同一 VPS `/24` 内的 IP 轮换（IPv6 为 `/64`） |
| `url_path` | `url_path` | 跨主机复用的钓鱼模板 / C2 信标路径 |

簇评分：`min(30 + 数量*4, 90)`；数量 ≥10 为高、≥4 为中、其余为低。

研判评分：

- 精确命中：`90 + min(source_count-1, 3)*3 + (confidence>=80 ? 4 : 0)`，上限 100；
  多源印证或置信度 ≥85 判定为严重，否则高危；
- 模式命中：最高证据分 + 每多一条证据 +5，上限 85；≥55 中危，否则低危；
- 未命中：`not_found`，提示级；
- 无法识别：`invalid`，未知风险。

模式证据基础分：同注册域 55、同网段 52、同路径 45（路径必须出现在至少 3 个
不同注册域上才算数，避免 `/login` 这类通用路径制造噪音）。

## 并发与生命周期

- 同一时刻只允许一次同步（进程内互斥；API 返回 `409`）。
- HTTP 并发有上限（`concurrency`，默认 4），写库只有一个协程。
- `SIGINT`/`SIGTERM` 优雅退出：HTTP 最多等待 10 秒排空在途请求，调度停止，数据库关闭。
- 每个外发请求都有超时；单个源默认上限 64MiB、50 万条指标。

## 安全模型

- 全程被动：采集器只访问情报源接口，富化只访问所选 API；绝不解析或连接库中指标。
- 默认只监听回环地址。监听非回环地址且没有令牌时拒绝启动（除非 `--insecure-bind`）。
- 配置令牌后，`POST /api/sync` 与 `GET /api/enrich` 需要 Bearer；只读接口在回环上仍可用。
- 严格 CSP（无 `unsafe-inline`）；界面用 `createElement`/`textContent` 构建 DOM，
  并有回归测试，情报数据无法注入脚本。
- 请求限制：查询 ≤64KiB、每 IP 每分钟 120 次；所有响应带安全头。
- 密钥不出进程：`config show` 与 `/api/config` 脱敏，`doctor` 去掉代理里的账号密码，
  令牌比较使用常量时间。

## 设计取舍

- **纯 Go SQLite（`modernc.org/sqlite`）**保证 `CGO_ENABLED=0`，这是九个交叉编译目标
  （含 Termux）能成立的前提；代价是二进制更大、引擎略慢于 C 版本。
- **手写 CLI 而非 cobra**：依赖保持在两个，帮助输出可以精确双语化。
- **内嵌单页 UI、无构建步骤**：`go build` 就是全部构建，供应链里没有 Node。
- **单写者入库**：牺牲理论吞吐，换取在最小机器（Termux、单核 VPS）上的可预测行为。
- **不解析指标本身**：分析员网络去解析恶意域名会泄露关注点，还可能撞上 sinkhole。

## 代码结构

```text
.
├── cmd/warden            薄入口（清屏 + app.Run）
├── internal/
│   ├── app               全局参数、配置、分发、退出码
│   ├── analyzer          归一化 / 提取 / 研判 / 聚类评分
│   ├── collector         目录、抓取、解析、调度
│   ├── constants         身份、默认值、颜色、权限
│   ├── db                表结构、WAL、UPSERT、查询、聚类、维护
│   ├── enrich            Shodan InternetDB、RDAP、ThreatBook、FOFA
│   ├── exporter          JSON / CSV / STIX 2.1
│   ├── functions         每个命令一个文件
│   ├── i18n              中英目录（有 key 一致性测试）
│   ├── man               内嵌双语文档
│   ├── model             跨层共享的数据结构
│   ├── storage           按操作系统的路径 + YAML 配置
│   ├── utilities         输出、排版、表格、日志
│   ├── version           构建信息
│   └── web               HTTP 服务 + 内嵌控制台
├── docs                  本文档（中英）
├── deploy                Dockerfile、compose、systemd
├── tests                 单元/集成测试与情报源样例
└── makefile              构建、检查、交叉编译、Termux
```
