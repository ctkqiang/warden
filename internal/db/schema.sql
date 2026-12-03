-- Warden 的 SQLite 结构。全部语句幂等：每次启动都执行一遍，
-- 新库建表、老库补索引，不需要单独的迁移器。
--
-- WAL + synchronous=NORMAL 是「本地工作台」的性价比选择：
-- 断电最多丢最后一次事务（同步本来就可以重跑），换来批量写入快一个量级。

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 指标主表。UNIQUE(ioc_type, normalized_value) 是去重的唯一依据：
-- 同一个指标被多个情报源命中时只保留一行，来源合并进 sources JSON 数组。
CREATE TABLE IF NOT EXISTS iocs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type         TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    root_domain      TEXT NOT NULL DEFAULT '',
    ip_prefix_24     TEXT NOT NULL DEFAULT '',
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

-- 三条模式索引对应三种「换皮」手法：换子域、换同 /24 的 IP、换域名复用路径。
CREATE INDEX IF NOT EXISTS idx_iocs_root_domain ON iocs(root_domain);
CREATE INDEX IF NOT EXISTS idx_iocs_ip_prefix   ON iocs(ip_prefix_24);
CREATE INDEX IF NOT EXISTS idx_iocs_url_path    ON iocs(url_path);
CREATE INDEX IF NOT EXISTS idx_iocs_type        ON iocs(ioc_type);
CREATE INDEX IF NOT EXISTS idx_iocs_last_seen   ON iocs(last_seen);

-- 每个情报源一行运行期状态：ETag/Last-Modified 用于条件请求，
-- last_success 与 error 用于 UI 的健康度展示。
CREATE TABLE IF NOT EXISTS feeds (
    name          TEXT PRIMARY KEY,
    label         TEXT NOT NULL DEFAULT '',
    label_zh      TEXT NOT NULL DEFAULT '',
    region        TEXT NOT NULL DEFAULT 'global',
    format        TEXT NOT NULL DEFAULT '',
    category      TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    resolved_url  TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'pending',
    requires_key  INTEGER NOT NULL DEFAULT 0,
    enabled       INTEGER NOT NULL DEFAULT 1,
    etag          TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    last_run      DATETIME,
    last_success  DATETIME,
    items_total   INTEGER NOT NULL DEFAULT 0,
    items_new     INTEGER NOT NULL DEFAULT 0,
    duplicates    INTEGER NOT NULL DEFAULT 0,
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT ''
);

-- 同步历史。stats 的「上次新增/去重」与 UI 的 KPI 都从最近一行取。
CREATE TABLE IF NOT EXISTS sync_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   DATETIME NOT NULL,
    finished_at  DATETIME NOT NULL,
    mode         TEXT NOT NULL,
    feeds_total  INTEGER NOT NULL DEFAULT 0,
    feeds_ok     INTEGER NOT NULL DEFAULT 0,
    feeds_failed INTEGER NOT NULL DEFAULT 0,
    items_total  INTEGER NOT NULL DEFAULT 0,
    items_new    INTEGER NOT NULL DEFAULT 0,
    duplicates   INTEGER NOT NULL DEFAULT 0,
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT ''
);
