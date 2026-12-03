# 情报源

Warden 内置 10 个公开 OSINT 情报源：8 个无需凭据；abuse.ch 的 2 个导出从
2026 年 10 月 21 日起需要免费 Auth-Key。

## 情报源目录

| 名称 | 展示名 | 格式 | 类别 | 区域 | 需要 Key |
| --- | --- | --- | --- | --- | --- |
| `openphish` | OpenPhish | `urls` | 钓鱼 | global | 否 |
| `feodo` | Feodo Tracker | `csv` | C2 | global | 否 |
| `blocklistde` | Blocklist.de | `ips` | 暴力破解 | global | 否 |
| `cisa_kev` | CISA KEV | `json` | 漏洞 | global | 否 |
| `et_compromised` | ET Compromised | `ips` | 失陷主机 | global | 否 |
| `malwarefilter_urlhaus` | malware-filter URLhaus | `hosts` | 恶意软件 | global | 否 |
| `malwarefilter_phishing` | malware-filter Phishing | `hosts` | 钓鱼 | global | 否 |
| `phishing_army` | Phishing Army | `hosts` | 钓鱼 | global | 否 |
| `urlhaus` | URLhaus | `csv` | 恶意软件 | global | 是 |
| `threatfox` | ThreatFox | `csv-zip` | C2 | global | 是 |

上游地址：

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

所有端点都在发布前实测过。OpenPhish 会 302 到项目自己的 GitHub raw 源，
因此额外配置了 jsDelivr 镜像。

## 格式

| 格式 | 解析行为 |
| --- | --- |
| `urls` | 每行一个 URL，跳过 `#` 注释 |
| `domains` | 每行一个域名 |
| `ips` | 每行一个 IP 或 CIDR；推导 IPv4 `/24`、IPv6 `/64` 前缀 |
| `hosts` | `0.0.0.0 example.com` 或纯域名；过滤 `localhost` |
| `csv` | 表头识别（URLhaus / ThreatFox / Feodo 同义词），失败回落单元格扫描 |
| `csv-zip` | 解包 zip，取最大的 CSV/TXT/JSON 当 CSV 解析 |
| `json` | CISA KEV 结构或通用数组/对象（字符串会被归一化） |
| `auto` | 自定义情报源的嗅探兜底 |

## abuse.ch Auth-Key

1. 在 <https://auth.abuse.ch/> 注册并生成免费 Auth-Key。
2. 通过以下任一方式提供（优先级从高到低）：

```bash
export WARDEN_ABUSECH_AUTH_KEY=...
# 或
warden config set feeds.abusech_auth_key <key>
# 或编辑 config.yaml：
feeds:
  abusech_auth_key: "<key>"
```

3. 执行 `warden sync --feed urlhaus,threatfox`，或直接 `warden sync`。

没有 Key 时，`warden feeds` 与控制台把这两个源显示为 `auth-key required` 并跳过。
这是刻意设计：「未配置」不是故障，不能把整次同步标红。`warden doctor` 也会提醒缺少 Key。

## 镜像与中国大陆

Warden 会把 GitHub raw 地址改写成实测可用的镜像：

| 镜像 | 形式 |
| --- | --- |
| jsDelivr | `https://cdn.jsdelivr.net/gh/OWNER/REPO@REF/PATH` |
| gh-proxy | `https://gh-proxy.com/https://raw.githubusercontent.com/...` |
| ghfast | `https://ghfast.top/https://raw.githubusercontent.com/...` |

- `--region cn`（或 `region: cn`）：镜像优先，直连兜底。
- `--region global`：直连优先，镜像兜底。
- 只自动改写 `raw.githubusercontent.com`。GitLab Pages、abuse.ch、CISA、
  Phishing Army 没有通用镜像，直接访问。
- 自定义源可以在配置里显式声明镜像。

某个镜像失败会尝试下一个候选；成功使用的地址记录在 `resolved_url`，可在数据源
详情里看到。条件请求（`If-None-Match`）只发给「上次成功的那个 URL」，
因为镜像与源站的 ETag 不能混用。

## 自定义情报源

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

规则：

- `name` 必须唯一，且不能与内置源重名。
- `url` 必须是 `http(s)`。
- 不认识的格式按 `auto` 处理（按行嗅探）。
- 通过把内置源名字加入 `feeds.disabled` 来禁用它。

## 状态含义

| 状态 | 含义 |
| --- | --- |
| `ok` | 已解析并写入（或 dry-run 已解析） |
| `not_modified` | 条件请求返回 `304` |
| `running` | 正在同步（仅同步期间出现） |
| `pending` | 尚未同步过 |
| `unconfigured` | 缺少 Auth-Key |
| `disabled` | 在 `feeds.disabled` 中 |
| `error` | 全部候选地址都失败；看 `error` 字段 |

## 情报源故障排查

| 现象 | 可能原因 | 处理 |
| --- | --- | --- |
| `http 401` | abuse.ch Key 缺失或无效 | 申请 Key 并设置 `WARDEN_ABUSECH_AUTH_KEY` |
| `http 410` | 旧的 abuse.ch 导出地址 | 升级 Warden（目录已使用 2026 新端点） |
| 中国大陆超时 | GitHub raw 不可达 | `--region cn`，或设置 `HTTPS_PROXY` |
| `feed exceeds the N byte limit` | 响应异常变大 | 确认来源后调高 `max_feed_bytes` |
| 解析出 0 条 | 格式漂移 | `warden sync --feed <name> --dry-run --json` 检查，必要时改 `format` |
| 单个源持续失败 | 上游故障 | 临时禁用；`warden doctor` 会报告其余源状态 |

## 新增内置源

1. 在 `internal/collector/registry.go` 增加 `model.FeedDefinition`。
2. 在 `tests/testdata/` 加样例并补解析测试。
3. 新格式需要扩展 `internal/collector/parsers.go` 与 `auto` 嗅探。
4. 更新本文档与 README 表格；`Label` 与 `LabelZH` 两个展示名必填。
