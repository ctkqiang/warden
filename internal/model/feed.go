package model

import (
	"fmt"
	"time"
)

// FeedFormat 决定用哪个解析器处理响应体。
//
// auto 只做嗅探兜底：先看首字节（JSON / ZIP），再按行形态判断。
// 明确声明格式的源永远优先，避免「猜错一次就把整批数据写歪」。
type FeedFormat string

const (
	FormatAuto    FeedFormat = "auto"
	FormatURLs    FeedFormat = "urls"    // 每行一个 URL
	FormatDomains FeedFormat = "domains" // 每行一个域名
	FormatIPs     FeedFormat = "ips"     // 每行一个 IP/CIDR
	FormatHosts   FeedFormat = "hosts"   // hosts 文件：0.0.0.0 domain
	FormatCSV     FeedFormat = "csv"     // 带表头的 CSV（URLhaus / ThreatFox / Feodo）
	FormatCSVZip  FeedFormat = "csv-zip" // zip 包里的 CSV（abuse.ch 新版导出）
	FormatJSON    FeedFormat = "json"    // CISA KEV 或通用 JSON 数组
)

// Valid 判断格式名是否受支持。
func (f FeedFormat) Valid() bool {
	switch f {
	case FormatAuto, FormatURLs, FormatDomains, FormatIPs, FormatHosts, FormatCSV, FormatCSVZip, FormatJSON:
		return true
	default:
		return false
	}
}

// FeedStatus 是每个情报源的健康状态。
type FeedStatus string

const (
	FeedOK           FeedStatus = "ok"
	FeedError        FeedStatus = "error"
	FeedRunning      FeedStatus = "running"
	FeedPending      FeedStatus = "pending"
	FeedUnconfigured FeedStatus = "unconfigured"
	FeedDisabled     FeedStatus = "disabled"
	FeedNotModified  FeedStatus = "not_modified"
)

// FeedDefinition 是编进二进制的情报源目录（静态部分）。
//
// URL 里允许出现 {key} 占位符：abuse.ch 在 2026-10 之后把 Auth-Key 放进
// 导出路径，同一个源因此有了「没 Key 就跳过」的第三条状态。
type FeedDefinition struct {
	Name        string     `yaml:"name" json:"name"`
	Label       string     `yaml:"label" json:"label"`
	LabelZH     string     `yaml:"label_zh" json:"label_zh"`
	URL         string     `yaml:"url" json:"url"`
	Format      FeedFormat `yaml:"format" json:"format"`
	Category    string     `yaml:"category" json:"category"`
	Region      string     `yaml:"region" json:"region"`
	RequiresKey bool       `yaml:"requires_key" json:"requires_key"`
	Upstream    string     `yaml:"upstream" json:"upstream"`
	Mirrors     []string   `yaml:"mirrors" json:"mirrors"`
	// Family 是该源默认的家族/类别标签，解析器在原始数据没有家族字段时回填。
	Family string `yaml:"family" json:"family"`
}

// Display 按语言返回源名称；中文缺失时回落英文，保证 UI 不出现空标题。
func (f FeedDefinition) Display(lang string) string {
	if lang == "zh-CN" && f.LabelZH != "" {
		return f.LabelZH
	}

	return f.Label
}

// ResolveURL 把 Auth-Key 写进模板；需要 Key 却没配时返回 ok=false。
func (f FeedDefinition) ResolveURL(key string) (string, bool) {
	if !f.RequiresKey {
		return f.URL, true
	}

	if key == "" {
		return "", false
	}

	return replaceKey(f.URL, key), true
}

// replaceKey 只替换 {key}，不引入 fmt 的格式化语义，避免 URL 里的 % 被吃掉。
func replaceKey(template, key string) string {
	out := make([]rune, 0, len(template))

	for index := 0; index < len(template); index++ {
		if index+5 <= len(template) && template[index:index+5] == "{key}" {
			out = append(out, []rune(key)...)
			index += 4
			continue
		}

		out = append(out, rune(template[index]))
	}

	return string(out)
}

// FeedState 是运行期状态 + 静态定义的合并视图，持久化在 feeds 表中。
type FeedState struct {
	Name        string     `json:"name"`
	Label       string     `json:"label"`
	LabelZH     string     `json:"label_zh"`
	Region      string     `json:"region"`
	Format      string     `json:"format"`
	Category    string     `json:"category"`
	URL         string     `json:"url"`
	ResolvedURL string     `json:"resolved_url"`
	Status      FeedStatus `json:"status"`
	Enabled     bool       `json:"enabled"`
	RequiresKey bool       `json:"requires_key"`
	ETag        string     `json:"-"`
	LastMod     string     `json:"-"`
	LastRun     *time.Time `json:"last_run"`
	LastSuccess *time.Time `json:"last_success"`
	ItemsTotal  int        `json:"items_total"`
	ItemsNew    int        `json:"items_new"`
	Duplicates  int        `json:"duplicates"`
	DurationMS  int64      `json:"duration_ms"`
	Error       string     `json:"error"`
}

// Display 按语言返回源名称。
func (s FeedState) Display(lang string) string {
	if lang == "zh-CN" && s.LabelZH != "" {
		return s.LabelZH
	}

	if s.Label != "" {
		return s.Label
	}

	return s.Name
}

// SyncMode 区分手动、启动、定时三种触发方式。
type SyncMode string

const (
	SyncManual SyncMode = "manual"
	SyncBoot   SyncMode = "startup"
	SyncTicker SyncMode = "schedule"
	SyncDryRun SyncMode = "dry-run"
)

// SyncRun 是一次同步的审计记录，stats 与 UI 的 KPI 都从这里取数。
type SyncRun struct {
	ID          int64     `json:"id"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Mode        string    `json:"mode"`
	FeedsTotal  int       `json:"feeds_total"`
	FeedsOK     int       `json:"feeds_ok"`
	FeedsFailed int       `json:"feeds_failed"`
	ItemsTotal  int       `json:"items_total"`
	ItemsNew    int       `json:"items_new"`
	Duplicates  int       `json:"duplicates"`
	DurationMS  int64     `json:"duration_ms"`
	Error       string    `json:"error"`
}

// SyncReport 是 `warden sync` 与 /api/sync 的返回体。
type SyncReport struct {
	Run    SyncRun     `json:"run"`
	Feeds  []FeedState `json:"feeds"`
	DryRun bool        `json:"dry_run,omitempty"`
}

// Summary 输出一行同步摘要，CLI 结束语与日志共用。
func (r SyncReport) Summary(lang string) string {
	if lang == "zh-CN" {
		return fmt.Sprintf("同步完成：%d 个源，%d 个成功，%d 个失败，新增 %d 条，去重 %d 条，耗时 %dms",
			r.Run.FeedsTotal, r.Run.FeedsOK, r.Run.FeedsFailed, r.Run.ItemsNew, r.Run.Duplicates, r.Run.DurationMS)
	}

	return fmt.Sprintf("sync finished: %d feeds, %d ok, %d failed, %d new, %d duplicates, %dms",
		r.Run.FeedsTotal, r.Run.FeedsOK, r.Run.FeedsFailed, r.Run.ItemsNew, r.Run.Duplicates, r.Run.DurationMS)
}
