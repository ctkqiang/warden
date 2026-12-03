package model

import "time"

// NameCount 是「名称 -> 计数」的通用聚合行，家族榜与来源榜共用。
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// DatabaseStats 描述本地库的物理与逻辑体量。
type DatabaseStats struct {
	Path         string     `json:"path"`
	SizeBytes    int64      `json:"size_bytes"`
	WALSizeBytes int64      `json:"wal_size_bytes"`
	IOCCount     int        `json:"ioc_count"`
	FeedCount    int        `json:"feed_count"`
	FirstSeen    *time.Time `json:"first_seen"`
	LastSeen     *time.Time `json:"last_seen"`
}

// Totals 是观测次数级别的累计值：observations 含重复观测，duplicates 是省下来的行数。
type Totals struct {
	Observations int64 `json:"observations"`
	Duplicates   int64 `json:"duplicates"`
	NewLastSync  int   `json:"new_last_sync"`
}

// Stats 是 /api/stats 与 `warden stats` 的响应体。
type Stats struct {
	Database      DatabaseStats  `json:"database"`
	ByType        map[string]int `json:"by_type"`
	ByFamily      []NameCount    `json:"by_family"`
	BySource      []NameCount    `json:"by_source"`
	LastSync      *SyncRun       `json:"last_sync"`
	Totals        Totals         `json:"totals"`
	UptimeSeconds float64        `json:"uptime_seconds"`
	Patterns      map[string]int `json:"patterns,omitempty"`
}
