// Package collector 负责把公开情报源变成本地情报库。
//
// 设计前提（2026-12 的现实）：
//   - abuse.ch 从 2026-10-21 起要求免费 Auth-Key，没有 Key 的导出接口一律 401；
//   - GitHub raw 在中国大陆经常不可达，需要 jsDelivr / gh-proxy 等镜像兜底；
//   - 情报源会下线、改格式、改域名，所以目录、镜像与解析器必须彼此解耦。
//
// 这里只放「有哪些源、长什么样」；抓取重试在 fetcher.go，解析在 parsers.go。
package collector

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/ctkqiang/warden/internal/model"
)

// builtinFeeds 是编进二进制的情报源目录。
//
// 全部端点在发布前实测过（2026-12）：无 Key 源直接可用；abuse.ch 两个源
// 标注 RequiresKey，缺 Key 时状态是 unconfigured 而不是 error。
var builtinFeeds = []model.FeedDefinition{
	{
		Name:     "openphish",
		Label:    "OpenPhish",
		LabelZH:  "OpenPhish 钓鱼 URL",
		URL:      "https://openphish.com/feed.txt",
		Format:   model.FormatURLs,
		Category: "phishing",
		Region:   "global",
		Upstream: "https://openphish.com/",
		// openphish.com/feed.txt 会 302 到 GitHub raw；镜像优先可绕过
		// 中国大陆对 raw.githubusercontent.com 的干扰。
		Mirrors: []string{"https://cdn.jsdelivr.net/gh/openphish/public_feed@main/feed.txt"},
		Family:  "Phishing",
	},
	{
		Name:     "feodo",
		Label:    "Feodo Tracker",
		LabelZH:  "Feodo 僵尸网络 C2",
		URL:      "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
		Format:   model.FormatCSV,
		Category: "c2",
		Region:   "global",
		Upstream: "https://feodotracker.abuse.ch/",
	},
	{
		Name:     "blocklistde",
		Label:    "Blocklist.de",
		LabelZH:  "Blocklist.de 攻击 IP",
		URL:      "https://lists.blocklist.de/lists/all.txt",
		Format:   model.FormatIPs,
		Category: "brute-force",
		Region:   "global",
		Upstream: "https://www.blocklist.de/",
	},
	{
		Name:     "cisa_kev",
		Label:    "CISA KEV",
		LabelZH:  "CISA 已知被利用漏洞",
		URL:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		Format:   model.FormatJSON,
		Category: "vulnerability",
		Region:   "global",
		Upstream: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
	},
	{
		Name:     "et_compromised",
		Label:    "ET Compromised",
		LabelZH:  "ET 失陷主机 IP",
		URL:      "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
		Format:   model.FormatIPs,
		Category: "compromised-host",
		Region:   "global",
		Upstream: "https://rules.emergingthreats.net/",
	},
	{
		Name:     "malwarefilter_urlhaus",
		Label:    "malware-filter URLhaus",
		LabelZH:  "malware-filter URLhaus 域名",
		URL:      "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
		Format:   model.FormatHosts,
		Category: "malware",
		Region:   "global",
		Upstream: "https://gitlab.com/malware-filter/urlhaus-filter",
		Family:   "Malware",
	},
	{
		Name:     "malwarefilter_phishing",
		Label:    "malware-filter Phishing",
		LabelZH:  "malware-filter 钓鱼域名",
		URL:      "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt",
		Format:   model.FormatHosts,
		Category: "phishing",
		Region:   "global",
		Upstream: "https://gitlab.com/malware-filter/phishing-filter",
		Family:   "Phishing",
	},
	{
		Name:     "phishing_army",
		Label:    "Phishing Army",
		LabelZH:  "Phishing Army 钓鱼域名",
		URL:      "https://phishing.army/download/phishing_army_blocklist_extended.txt",
		Format:   model.FormatHosts,
		Category: "phishing",
		Region:   "global",
		Upstream: "https://phishing.army/",
		Family:   "Phishing",
	},
	{
		Name:        "urlhaus",
		Label:       "URLhaus",
		LabelZH:     "URLhaus 恶意 URL",
		URL:         "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
		Format:      model.FormatCSV,
		Category:    "malware",
		Region:      "global",
		RequiresKey: true,
		Upstream:    "https://urlhaus.abuse.ch/api/",
	},
	{
		Name:        "threatfox",
		Label:       "ThreatFox",
		LabelZH:     "ThreatFox 恶意指标",
		URL:         "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
		Format:      model.FormatCSVZip,
		Category:    "c2",
		Region:      "global",
		RequiresKey: true,
		Upstream:    "https://threatfox.abuse.ch/export/",
	},
}

// Registry 是内置源 + 用户自定义源合并后的只读目录。
type Registry struct {
	feeds  []model.FeedDefinition
	byName map[string]model.FeedDefinition
}

// NewRegistry 合并内置源与配置里的 feeds.extra。
//
// 自定义源与内置源重名时直接报错：静默覆盖会让用户以为改的是内置源，
// 实际升级后行为又变回去，属于最难排查的一类配置问题。
func NewRegistry(extra []model.CustomFeed) (*Registry, error) {
	feeds := make([]model.FeedDefinition, 0, len(builtinFeeds)+len(extra))
	feeds = append(feeds, builtinFeeds...)

	byName := make(map[string]model.FeedDefinition, len(feeds))

	for _, feed := range feeds {
		byName[feed.Name] = feed
	}

	for index, custom := range extra {
		name := strings.TrimSpace(custom.Name)
		if name == "" {
			return nil, fmt.Errorf("feeds.extra[%d]: name is required", index)
		}

		if _, exists := byName[name]; exists {
			return nil, fmt.Errorf("feeds.extra[%d]: %q collides with an existing feed", index, name)
		}

		format := model.FeedFormat(strings.ToLower(strings.TrimSpace(custom.Format)))
		if format == "" {
			format = model.FormatAuto
		}

		if !format.Valid() {
			return nil, fmt.Errorf("feeds.extra[%d] %s: unsupported format %q", index, name, custom.Format)
		}

		region := strings.ToLower(strings.TrimSpace(custom.Region))
		if region != "cn" {
			region = "global"
		}

		label := strings.TrimSpace(custom.Label)
		if label == "" {
			label = name
		}

		definition := model.FeedDefinition{
			Name:     name,
			Label:    label,
			LabelZH:  strings.TrimSpace(custom.LabelZH),
			URL:      strings.TrimSpace(custom.URL),
			Format:   format,
			Category: firstNonEmpty(strings.TrimSpace(custom.Category), "custom"),
			Region:   region,
			Mirrors:  append([]string(nil), custom.Mirrors...),
			Family:   strings.TrimSpace(custom.Family),
		}

		if parsed, err := url.Parse(definition.URL); err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("feeds.extra[%d] %s: invalid URL %q", index, name, definition.URL)
		}

		feeds = append(feeds, definition)
		byName[name] = definition
	}

	sort.SliceStable(feeds, func(left, right int) bool {
		return feeds[left].Name < feeds[right].Name
	})

	return &Registry{feeds: feeds, byName: byName}, nil
}

// List 返回全部源（稳定排序）。
func (r *Registry) List() []model.FeedDefinition {
	return append([]model.FeedDefinition(nil), r.feeds...)
}

// Get 按名字取源。
func (r *Registry) Get(name string) (model.FeedDefinition, bool) {
	feed, ok := r.byName[strings.TrimSpace(name)]

	return feed, ok
}

// Enabled 返回未被 feeds.disabled 禁用的源。
func (r *Registry) Enabled(config model.Config) []model.FeedDefinition {
	enabled := make([]model.FeedDefinition, 0, len(r.feeds))

	for _, feed := range r.feeds {
		if config.FeedDisabled(feed.Name) {
			continue
		}

		enabled = append(enabled, feed)
	}

	return enabled
}

// CandidateURLs 返回抓取顺序。
//
// 区域策略：
//   - cn：镜像优先、直连兜底（GitHub raw 在中国大陆经常超时）；
//   - global：直连优先、镜像兜底（镜像站可能限流或延迟更新）。
//
// 返回列表已去重并保持顺序；需要 Auth-Key 但没配置时返回 ok=false。
func CandidateURLs(feed model.FeedDefinition, regionCN bool, authKey string) ([]string, bool) {
	primary, ok := feed.ResolveURL(authKey)
	if !ok {
		return nil, false
	}

	mirrors := append([]string(nil), feed.Mirrors...)
	mirrors = append(mirrors, autoMirrors(primary)...)

	candidates := make([]string, 0, len(mirrors)+1)

	if regionCN {
		candidates = append(candidates, mirrors...)
		candidates = append(candidates, primary)
	} else {
		candidates = append(candidates, primary)
		candidates = append(candidates, mirrors...)
	}

	unique := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))

	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || seen[candidate] {
			continue
		}

		seen[candidate] = true
		unique = append(unique, candidate)
	}

	return unique, true
}

// autoMirrors 为 raw.githubusercontent.com 链接自动生成国内可用镜像。
//
// 只对 GitHub raw 生效：这是被墙/被污染最普遍、也最容易镜像的一类源；
// 其他主机（abuse.ch、CISA、GitLab Pages）没有通用镜像方案，直接走原址。
func autoMirrors(raw string) []string {
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Host, "raw.githubusercontent.com") {
		return nil
	}

	parts := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(parts) < 4 {
		return nil
	}

	owner, repository, reference := parts[0], parts[1], parts[2]
	path := strings.Join(parts[3:], "/")

	return []string{
		fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s", owner, repository, reference, path),
		"https://gh-proxy.com/" + raw,
		"https://ghfast.top/" + raw,
	}
}

// firstNonEmpty 返回第一个非空字符串。
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}
