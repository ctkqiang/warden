package model

// VerdictKind 是查询结论。四态设计是为了让 UI 与脚本都能稳定分支：
// 只有 exact_match 表示本地库里有同一个指标；pattern_match 只表示「同族」。
type VerdictKind string

const (
	VerdictExact   VerdictKind = "exact_match"
	VerdictPattern VerdictKind = "pattern_match"
	VerdictMissing VerdictKind = "not_found"
	VerdictInvalid VerdictKind = "invalid"
	VerdictMulti   VerdictKind = "multi"
)

// RiskLevel 是给分析师看的风险档位，不参与数据库存储。
type RiskLevel string

const (
	RiskCritical RiskLevel = "critical"
	RiskHigh     RiskLevel = "high"
	RiskMedium   RiskLevel = "medium"
	RiskLow      RiskLevel = "low"
	RiskInfo     RiskLevel = "info"
	RiskUnknown  RiskLevel = "unknown"
)

// IndicatorMeta 是归一化过程中提取出的结构化特征。
type IndicatorMeta struct {
	RootDomain string `json:"root_domain"`
	IPPrefix24 string `json:"ip_prefix_24"`
	URLPath    string `json:"url_path"`
}

// PatternHit 是单条查询命中的模式证据。
type PatternHit struct {
	Kind    string   `json:"kind"`
	Value   string   `json:"value"`
	Count   int      `json:"count"`
	Score   int      `json:"score"`
	Detail  string   `json:"detail"`
	Samples []string `json:"samples"`
}

// Verdict 是一次完整研判结果，直接作为 /api/lookup 的响应体。
//
// 同时带 VerdictLabel 与 Summary：UI 需要短标签，脚本/邮件需要一句话结论；
// 两者都在服务端本地化，前端不必再维护一份判定文案。
type Verdict struct {
	Query        string        `json:"query"`
	Normalized   string        `json:"normalized"`
	Type         string        `json:"type"`
	Verdict      VerdictKind   `json:"verdict"`
	Risk         RiskLevel     `json:"risk"`
	Score        int           `json:"score"`
	VerdictLabel string        `json:"verdict_label"`
	Summary      string        `json:"summary"`
	Indicator    IndicatorMeta `json:"indicator"`
	Matches      []IOC         `json:"matches"`
	Patterns     []PatternHit  `json:"patterns"`
	Notes        []string      `json:"notes"`
	TookMS       int64         `json:"took_ms"`
	Multi        bool          `json:"multi,omitempty"`
	Count        int           `json:"count,omitempty"`
	Results      []Verdict     `json:"results,omitempty"`
}
