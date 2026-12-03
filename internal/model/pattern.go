package model

// PatternKind 是可聚类的模式维度。三者对应三种攻击者最常用的「换皮」手法：
//   - root_domain：换子域（a1b2.evil.com -> c3d4.evil.com）但注册域不变；
//   - ip_prefix_24：在同一 VPS 的 /24 里换 IP；
//   - url_path：换域名但复用同一套钓鱼模板 / C2 信标路径。
type PatternKind string

const (
	PatternRootDomain PatternKind = "root_domain"
	PatternIPPrefix   PatternKind = "ip_prefix_24"
	PatternURLPath    PatternKind = "url_path"
)

// AllPatternKinds 是展示顺序：先注册域，再网段，最后路径。
var AllPatternKinds = []PatternKind{PatternRootDomain, PatternIPPrefix, PatternURLPath}

// Valid 判断模式维度是否受支持。
func (k PatternKind) Valid() bool {
	for _, candidate := range AllPatternKinds {
		if k == candidate {
			return true
		}
	}

	return false
}

// Column 返回该维度在 iocs 表里的列名，聚合查询与建索引共用。
func (k PatternKind) Column() string {
	switch k {
	case PatternRootDomain:
		return "root_domain"
	case PatternIPPrefix:
		return "ip_prefix_24"
	case PatternURLPath:
		return "url_path"
	default:
		return ""
	}
}

// Cluster 是一簇共享同一模式键的指标。
type Cluster struct {
	Key     string   `json:"key"`
	Count   int      `json:"count"`
	Score   int      `json:"score"`
	Level   string   `json:"level"`
	Sources []string `json:"sources"`
	Samples []string `json:"samples"`
}
