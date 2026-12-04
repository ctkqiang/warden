# 配置

Warden 只有一个 YAML 配置文件，而且可以不存在：没有它时所有默认值都是安全的。
密钥也可以从环境变量注入，容器与 CI 推荐这种方式。

## 位置

| 操作系统 | 默认路径 |
| --- | --- |
| Linux / Termux | `~/.config/warden/config.yaml` |
| macOS | `~/Library/Application Support/warden/config.yaml` |
| Windows | `%AppData%\warden\config.yaml` |

覆盖顺序：`--config <path>`、`WARDEN_CONFIG`、`WARDEN_HOME`。
`WARDEN_HOME` 会整体迁移数据目录（配置、数据库、备份）。

```bash
warden config path     # 打印解析后的路径
warden config init     # 写入默认配置（权限 0600）
warden config show     # 打印脱敏后的 YAML
```

## 完整配置

```yaml
# 输出/界面语言：auto | en | zh | zh-CN。auto 依次读取 WARDEN_LANG、
# LC_ALL/LC_MESSAGES/LANG/LANGUAGE 以及操作系统用户区域（Windows
# GetUserDefaultLocaleName、macOS AppleLanguages/AppleLocale、Linux locale.conf），
# 无法识别时回落英文。
language: auto

# 控制台 + REST API 监听地址。非回环地址必须有令牌。
listen: 127.0.0.1:8080

# 情报源投递区域：global | cn。
# cn = 托管在 GitHub 的源优先走国内镜像。
region: global

# SQLite 文件。留空 = <配置目录>/warden.db。
database: ""

# 后台同步间隔，15m..24h。
sync_interval: 30m

# 单源 HTTP 超时，5s..10m。
request_timeout: 45s

# 单源响应体上限（字节），1MiB..1GiB。
max_feed_bytes: 67108864

# 并发抓取数，1..32。
concurrency: 4

# 所有外发请求的代理。留空 = 使用 HTTPS_PROXY/HTTP_PROXY/NO_PROXY。
proxy: ""

feeds:
  # 要禁用的内置源名称，例如 [phishing_army]。
  disabled: []
  # https://auth.abuse.ch/ 的免费 Auth-Key（URLhaus/ThreatFox 需要）。
  abusech_auth_key: ""
  # 自定义情报源，结构见 docs/zh-CN/feeds.md。
  extra: []

api:
  # POST /api/sync 与 GET /api/enrich 的 Bearer 令牌。
  token: ""
  # 允许跨源的浏览器来源，例如 ["https://soc.example"]。
  cors_origins: []

enrichment:
  # 免费、无需 Key：Shodan InternetDB（仅 IP）。
  shodan_internetdb: true
  # 可选商业提供方。留空时提供方显示 disabled。
  threatbook_key: ""
  fofa_email: ""
  fofa_key: ""

logging:
  # verbose | debug | info | warn | error | quiet
  level: info
  # text | json
  format: text
```

时长支持 Go 语法（`30m`、`1h30m`）或纯秒数（`1800`）；大小单位为字节。

## 环境变量

| 变量 | 覆盖项 |
| --- | --- |
| `WARDEN_HOME` | 数据目录（配置、数据库、备份） |
| `WARDEN_CONFIG` | 配置文件路径 |
| `WARDEN_LANG` | `language` |
| `WARDEN_LISTEN` | `listen` |
| `WARDEN_REGION` | `region` |
| `WARDEN_PROXY` | `proxy` |
| `WARDEN_TOKEN` | `api.token` |
| `WARDEN_ABUSECH_AUTH_KEY` | `feeds.abusech_auth_key` |
| `WARDEN_THREATBOOK_KEY` | `enrichment.threatbook_key` |
| `WARDEN_FOFA_EMAIL` / `WARDEN_FOFA_KEY` | FOFA 凭据 |
| `WARDEN_LOG_LEVEL` | `logging.level` |
| `WARDEN_DATABASE` | `database` |
| `WARDEN_CONCURRENCY` | `concurrency` |
| `WARDEN_MAX_FEED_BYTES` | `max_feed_bytes` |
| `NO_COLOR` / `FORCE_COLOR` | ANSI 颜色行为 |
| `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` | 外发 HTTP 代理（标准变量） |

优先级：**命令行参数 > 环境变量 > 配置文件 > 内置默认值**。

## 权限与密钥

- 配置文件以 `0600` 写入；数据目录 `0750`；SQLite 文件打开后收紧到 `0600`
  （WAL/SHM 边车同样处理）。
- `warden config show` 与 `GET /api/config` 永远不返回密钥。
- `warden doctor` 会报告权限比 `0600` 更宽松的文件，并去掉代理 URL 里的账号密码。
- 生产环境优先用环境变量/挂载密钥：挂在磁盘上的配置文件容易进备份。

## 优先级示例

```bash
# 配置写的是 region: global；这次命令临时用 cn。
warden sync --region cn

# 环境变量覆盖配置里的监听地址。
WARDEN_LISTEN=127.0.0.1:9090 warden serve

# 不动配置，临时用一个临时库。
warden --db /tmp/scratch.db stats
```

## 校验

启动时会校验配置，非法值直接拒绝运行（未知语言/区域、监听地址格式错误、
同步间隔不在 15m–24h、并发不在 1–32、日志格式不支持、自定义源重名或 URL 非 HTTP）。
错误信息会指出具体的键与值。
