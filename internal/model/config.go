package model

import (
	"strings"
	"time"
)

// Config 是 Warden 的完整运行配置，映射 config.yaml。
//
// 时长字段用字符串而不是 time.Duration：yaml.v3 对自定义时长类型要额外
// 实现 UnmarshalYAML，而 JSON 输出又得是 "30m" 这种人话；直接存字符串，
// 由 SyncEvery / Timeout 两个方法做解析，配置、REST、日志三处都是同一份文本。
type Config struct {
	Language       string           `yaml:"language" json:"language"`
	Listen         string           `yaml:"listen" json:"listen"`
	Region         string           `yaml:"region" json:"region"`
	Database       string           `yaml:"database" json:"database"`
	SyncInterval   string           `yaml:"sync_interval" json:"sync_interval"`
	RequestTimeout string           `yaml:"request_timeout" json:"request_timeout"`
	MaxFeedBytes   int64            `yaml:"max_feed_bytes" json:"max_feed_bytes"`
	Concurrency    int              `yaml:"concurrency" json:"concurrency"`
	Proxy          string           `yaml:"proxy" json:"proxy"`
	Feeds          FeedsConfig      `yaml:"feeds" json:"feeds"`
	API            APIConfig        `yaml:"api" json:"api"`
	Enrichment     EnrichmentConfig `yaml:"enrichment" json:"enrichment"`
	Logging        LoggingConfig    `yaml:"logging" json:"logging"`

	// Path 是配置文件实际路径；Exists 标记文件是否存在（首次运行提示用）。
	Path   string `yaml:"-" json:"-"`
	Exists bool   `yaml:"-" json:"-"`
}

// FeedsConfig 是情报源相关配置。
type FeedsConfig struct {
	Disabled []string `yaml:"disabled" json:"disabled"`
	// AbuseCHAuthKey 是 abuse.ch 的免费 Auth-Key。2026-10 之后没有它，
	// URLhaus / ThreatFox 的导出接口一律 401；缺 Key 时源状态是
	// unconfigured 而不是 error，避免把「没配」误报成「挂了」。
	AbuseCHAuthKey string       `yaml:"abusech_auth_key" json:"-"`
	Extra          []CustomFeed `yaml:"extra" json:"extra"`
}

// CustomFeed 允许用户把内部/社区情报源接进来，格式与内置源一致。
type CustomFeed struct {
	Name     string   `yaml:"name" json:"name"`
	Label    string   `yaml:"label" json:"label"`
	LabelZH  string   `yaml:"label_zh" json:"label_zh"`
	URL      string   `yaml:"url" json:"url"`
	Format   string   `yaml:"format" json:"format"`
	Type     string   `yaml:"type" json:"type"`
	Category string   `yaml:"category" json:"category"`
	Region   string   `yaml:"region" json:"region"`
	Family   string   `yaml:"family" json:"family"`
	Mirrors  []string `yaml:"mirrors" json:"mirrors"`
}

// APIConfig 是本地 REST 服务的访问控制配置。
type APIConfig struct {
	Token       string   `yaml:"token" json:"-"`
	CORSOrigins []string `yaml:"cors_origins" json:"cors_origins"`
}

// EnrichmentConfig 是被动情报富化的可选凭据与开关。
type EnrichmentConfig struct {
	ShodanInternetDB bool   `yaml:"shodan_internetdb" json:"shodan_internetdb"`
	ThreatBookKey    string `yaml:"threatbook_key" json:"-"`
	FOFAEmail        string `yaml:"fofa_email" json:"-"`
	FOFAKey          string `yaml:"fofa_key" json:"-"`
}

// LoggingConfig 控制日志级别与格式。
type LoggingConfig struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

// SyncEvery 返回经过兜底的同步间隔：解析失败时回到 30 分钟，
// 保证一个坏配置不会让后台同步变成忙等。
func (c Config) SyncEvery() time.Duration {
	parsed, err := time.ParseDuration(strings.TrimSpace(c.SyncInterval))
	if err != nil || parsed <= 0 {
		return 30 * time.Minute
	}

	return parsed
}

// Timeout 返回单次抓取超时，兜底 45 秒。
func (c Config) Timeout() time.Duration {
	parsed, err := time.ParseDuration(strings.TrimSpace(c.RequestTimeout))
	if err != nil || parsed <= 0 {
		return 45 * time.Second
	}

	return parsed
}

// RegionIsCN 判断是否启用面向中国大陆的网络策略（镜像优先）。
func (c Config) RegionIsCN() bool {
	return strings.EqualFold(strings.TrimSpace(c.Region), "cn")
}

// FeedDisabled 判断某个源是否在禁用名单里（大小写不敏感）。
func (c Config) FeedDisabled(name string) bool {
	for _, disabled := range c.Feeds.Disabled {
		if strings.EqualFold(strings.TrimSpace(disabled), name) {
			return true
		}
	}

	return false
}

// HasToken 判断是否配置了 REST 访问令牌。
func (c Config) HasToken() bool {
	return strings.TrimSpace(c.API.Token) != ""
}

// Clone 做一次深拷贝：配置会下发给多个 goroutine（HTTP 服务、采集器），
// 共享切片是数据竞争的温床，统一拷贝一份更省心。
func (c Config) Clone() Config {
	cloned := c
	cloned.Feeds.Disabled = append([]string(nil), c.Feeds.Disabled...)
	cloned.Feeds.Extra = append([]CustomFeed(nil), c.Feeds.Extra...)

	for index := range cloned.Feeds.Extra {
		cloned.Feeds.Extra[index].Mirrors = append([]string(nil), c.Feeds.Extra[index].Mirrors...)
	}

	cloned.API.CORSOrigins = append([]string(nil), c.API.CORSOrigins...)

	return cloned
}

// Redacted 返回可对外展示的副本：所有密钥/令牌置空，只保留「是否配置」的信息
// 由调用方另加布尔字段，避免把 32 字节的令牌打进日志或 /api/config。
func (c Config) Redacted() Config {
	redacted := c.Clone()
	redacted.API.Token = ""
	redacted.Feeds.AbuseCHAuthKey = ""
	redacted.Enrichment.ThreatBookKey = ""
	redacted.Enrichment.FOFAKey = ""
	redacted.Enrichment.FOFAEmail = ""

	return redacted
}
