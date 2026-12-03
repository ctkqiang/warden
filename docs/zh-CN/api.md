# REST API

控制台本身就是这套 JSON API 的客户端，你可以用同样的接口写脚本。服务默认只监听
`127.0.0.1:8080`；监听非回环地址且没有 API 令牌时拒绝启动（fail-closed）。

## 约定

- 除导出外，所有响应都是 `application/json; charset=utf-8`。
- 请求支持 `?lang=en|zh-CN`（或 `Accept-Language`），错误同时带中英文消息。
- 每个响应都带 `X-Warden-Version` 与安全头：`Content-Security-Policy`、
  `X-Content-Type-Options`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。
- 错误结构统一：

```json
{
  "error": {
    "code": "invalid_query",
    "message": "invalid query",
    "message_zh": "查询内容无效",
    "status": 400
  }
}
```

| 状态码 | code | 场景 |
| --- | --- | --- |
| 400 | `invalid_query` | 参数缺失或非法 |
| 401 | `unauthorized` | 已配置令牌但缺失/错误 |
| 405 | `method` | 路径存在但方法不对 |
| 404 | `not_found` | 未知 API 路径 |
| 409 | `sync_running` | 已有同步在运行 |
| 429 | `rate_limited` | 单 IP 每分钟超过 120 次 |
| 500 | `internal` | 未预期错误（详情只进日志） |

## 鉴权

配置了 `api.token`（或 `WARDEN_TOKEN`）时，以下接口需要
`Authorization: Bearer <token>`：

- `POST /api/sync`
- `GET /api/enrich`

只读接口在回环地址上保持开放，控制台才能正常使用。若要跨出回环，仍建议放在
TLS 反向代理之后。

```bash
export WARDEN_TOKEN="$(openssl rand -hex 24)"
warden serve --listen 127.0.0.1:8080
curl -X POST -H "Authorization: Bearer $WARDEN_TOKEN" http://127.0.0.1:8080/api/sync
```

## 接口

### `GET /api/health`

```bash
curl -s http://127.0.0.1:8080/api/health
```

```json
{
  "status": "ok",
  "version": "v1.0.0",
  "uptime_seconds": 42.1,
  "language": "zh-CN",
  "time": "2026-12-04T00:00:00Z",
  "database": {
    "path": "/home/analyst/.config/warden/warden.db",
    "size_bytes": 413696,
    "ioc_count": 922
  }
}
```

### `GET /api/stats`

返回库摘要、`by_type`、`by_family`、`by_source`、最后一次同步与累计统计。
`by_source` 用 SQLite 的 JSON1 表函数展开，一个指标被三个源命中会同时计入三个源。

```bash
curl -s http://127.0.0.1:8080/api/stats | jq '.totals'
```

### `GET /api/lookup?q=<指标或日志>`

支持解武装输入与整段日志。单条返回结论对象；多条返回
`{"verdict":"multi","count":N,"results":[...]}`。

```bash
curl -sG --data-urlencode 'q=hxxp://a1b2.evil[.]example/gate.php' \
  http://127.0.0.1:8080/api/lookup | jq '{verdict, risk, score, patterns}'
```

```json
{
  "query": "hxxp://a1b2.evil[.]example/gate.php",
  "normalized": "http://a1b2.evil.example/gate.php",
  "type": "url",
  "verdict": "exact_match",
  "risk": "critical",
  "score": 97,
  "verdict_label": "本地库精确命中",
  "summary": "该指标已存在于本地情报库（2 个来源）。",
  "indicator": {
    "root_domain": "evil.example",
    "ip_prefix_24": "",
    "url_path": "/gate.php"
  },
  "matches": [
    {
      "type": "url",
      "value": "http://a1b2.evil.example/gate.php",
      "malware_family": "Phishing",
      "sources": ["openphish", "urlhaus"],
      "source_count": 2,
      "confidence": 90,
      "first_seen": "2026-12-01T10:00:00Z",
      "last_seen": "2026-12-04T00:00:00Z"
    }
  ],
  "patterns": [
    {
      "kind": "root_domain",
      "value": "evil.example",
      "count": 2,
      "score": 61,
      "detail": "2 个同族指标共享注册域 evil.example",
      "samples": ["http://c3d4.evil.example/gate.php"]
    }
  ],
  "notes": ["由 2 个独立情报源共同确认。"],
  "took_ms": 3
}
```

`verdict`：`exact_match`、`pattern_match`、`not_found`、`invalid`、`multi`。
`risk`：`critical`、`high`、`medium`、`low`、`info`、`unknown`。

### `GET /api/patterns`

```bash
curl -s 'http://127.0.0.1:8080/api/patterns?limit=20' | jq '.clusters | keys'
curl -s 'http://127.0.0.1:8080/api/patterns?kind=url_path&limit=10'
```

| 参数 | 含义 |
| --- | --- |
| `kind` | `all`（默认）、`root_domain`、`ip_prefix_24`、`url_path` |
| `limit` | 每个维度簇数量，1–500 |

簇对象：`{key, count, score, level, sources, samples}`。

### `GET /api/feeds`

```json
{
  "feeds": [
    {
      "name": "urlhaus",
      "label": "URLhaus",
      "label_zh": "URLhaus 恶意 URL",
      "region": "global",
      "format": "csv",
      "category": "malware",
      "status": "unconfigured",
      "requires_key": true,
      "items_total": 0,
      "items_new": 0,
      "duplicates": 0,
      "last_run": null,
      "last_success": null,
      "error": ""
    }
  ],
  "count": 10,
  "last_sync": {
    "id": 3,
    "mode": "manual",
    "feeds_total": 10,
    "feeds_ok": 9,
    "feeds_failed": 0,
    "items_total": 1200,
    "items_new": 120,
    "duplicates": 1080,
    "duration_ms": 4200,
    "started_at": "2026-12-04T00:00:00Z",
    "finished_at": "2026-12-04T00:00:04Z"
  }
}
```

`status` 取值：`ok`、`not_modified`、`error`、`running`、`pending`、
`unconfigured`、`disabled`。

### `GET /api/iocs`

```bash
curl -s 'http://127.0.0.1:8080/api/iocs?type=domain&limit=50&offset=0' | jq '.total'
```

参数：`type`、`q`（子串）、`since`（`24h`、`7d`）、`limit`（1–5000）、`offset`。

### `POST /api/sync`

```bash
curl -s -X POST -H "Authorization: Bearer $WARDEN_TOKEN" \
  http://127.0.0.1:8080/api/sync
# 202 {"started": true, "poll": "/api/feeds"}
```

已有同步在跑时返回 `409`。轮询 `/api/feeds` 直到没有 `running` 的源，
完成摘要会出现在 `last_sync`。

### `GET /api/enrich?target=<ip|domain>`

被动富化。会把目标发送给提供方；界面会显示同样的隐私提示。

```bash
curl -s 'http://127.0.0.1:8080/api/enrich?target=47.98.12.34' \
  -H "Authorization: Bearer $WARDEN_TOKEN" | jq '.providers[] | {name, status}'
```

提供方 `status`：`ok`、`disabled`（未配置凭据）、`error`。结果缓存 10 分钟。

### `GET /api/config`

脱敏后的运行配置：语言、区域、监听地址、数据库路径、同步间隔、是否配置了
令牌/代理、富化可用性、版本与仓库。绝不返回密钥。

### `GET /api/export`

```bash
curl -s -OJ 'http://127.0.0.1:8080/api/export?format=stix2'
curl -s 'http://127.0.0.1:8080/api/export?format=csv&type=domain' > domains.csv
```

| 参数 | 含义 |
| --- | --- |
| `format` | `json`（默认）、`csv`、`stix2` |
| `type` | 指标类型过滤 |
| `since` | 时间窗口（`24h`、`7d`） |
| `limit` | 最大行数，1–5000 |

MIME：`application/json`、`text/csv`、`application/stix+json;version=2.1`，
响应带 `Content-Disposition: attachment`。

### `GET /api/version`

构建信息、Go 版本与平台，可用作发布标记。

## 限流与请求上限

- `/api/lookup` 与 `/api/enrich`：每个客户端 IP 每分钟 120 次（令牌桶，突发 120）。
- 查询输入上限 64KiB；浏览/导出单次最多 5000 行。
- HTTP 服务读头 10s、读 30s、写 60s、空闲 120s；优雅退出时最多排空 10s。

## 安全警告

不要把 Warden 直接暴露到公网。需要远程访问时，放在 TLS 反向代理（Caddy/Nginx）
之后，保持令牌开启并限制来源网段。这个 API 能读取你本地全部情报库，还能触发外发富化。
