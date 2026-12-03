package model

// ProviderStatus 表示某个被动情报源本次查询的结果。
type ProviderStatus string

const (
	ProviderOK       ProviderStatus = "ok"
	ProviderDisabled ProviderStatus = "disabled"
	ProviderError    ProviderStatus = "error"
)

// ProviderResult 是单个 enrichment 提供方的输出。
//
// Data 用 map 而不是强类型：Shodan 与 RDAP 的字段差异太大，强类型只会
// 产出一堆用不上的结构。UI 只按键值对渲染，不做语义假设。
type ProviderResult struct {
	Name   string         `json:"name"`
	Status ProviderStatus `json:"status"`
	Data   map[string]any `json:"data,omitempty"`
	Error  string         `json:"error,omitempty"`
	TookMS int64          `json:"took_ms"`
	Docs   string         `json:"docs,omitempty"`
}

// EnrichmentReport 是一次 enrichment 的合并结果。
type EnrichmentReport struct {
	Target    string           `json:"target"`
	Type      string           `json:"type"`
	Providers []ProviderResult `json:"providers"`
	TookMS    int64            `json:"took_ms"`
}
