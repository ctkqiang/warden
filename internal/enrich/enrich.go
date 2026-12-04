// Package enrich 提供「被动情报富化」：把指标值发给第三方 API，
// 换回注册信息、端口/漏洞摘要或信誉分。
//
// 被动是硬约束：本包绝不解析目标域名，也不访问目标 IP。
// 唯一的外发请求都指向公开 API（Shodan InternetDB、APNIC RDAP、
// ThreatBook、FOFA），因此不会把分析员的出口 IP 暴露给攻击者。
package enrich

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

// CacheTTL 是单条富化结果的缓存时间：分析员会反复点同一个指标，
// 没必要每次都消耗第三方配额。
const CacheTTL = 10 * time.Minute

// Endpoints 允许测试替换真实 API 地址。
type Endpoints struct {
	Shodan     string
	RDAPIP     string
	RDAPDomain string
	ThreatBook string
	FOFA       string
}

// DefaultEndpoints 是生产环境的公开端点。
func DefaultEndpoints() Endpoints {
	return Endpoints{
		Shodan:     "https://internetdb.shodan.io",
		RDAPIP:     "https://rdap.apnic.net/ip",
		RDAPDomain: "https://rdap.org/domain",
		ThreatBook: "https://api.threatbook.cn/v3/scene/ip_reputation",
		FOFA:       "https://fofa.info/api/v1/search/all",
	}
}

// Config 是富化所需的开关与凭据。
type Config struct {
	ShodanInternetDB bool
	ThreatBookKey    string
	FOFAEmail        string
	FOFAKey          string
}

// Service 是并发执行多个提供方的富化器。
type Service struct {
	config    Config
	endpoints Endpoints
	client    *http.Client

	mu    sync.Mutex
	cache map[string]cachedReport
}

type cachedReport struct {
	report  model.EnrichmentReport
	expires time.Time
}

// New 构造富化服务。
func New(config Config, timeout time.Duration) *Service {
	return NewWithEndpoints(config, DefaultEndpoints(), timeout)
}

// NewWithEndpoints 允许测试指定 API 地址。
func NewWithEndpoints(config Config, endpoints Endpoints, timeout time.Duration) *Service {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	return &Service{
		config:    config,
		endpoints: endpoints,
		client:    &http.Client{Timeout: timeout},
		cache:     make(map[string]cachedReport),
	}
}

// Enrich 对目标执行全部已配置的提供方。
//
// 目标只接受 IP 或域名；URL 会被拆出主机名（不做 DNS 解析）。
// 结果按提供方名字排序，保证多次调用输出稳定。
func (s *Service) Enrich(ctx context.Context, target string, lang i18n.Lang) (model.EnrichmentReport, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return model.EnrichmentReport{}, fmt.Errorf("empty target")
	}

	host, iocType := normalizeTarget(trimmed)
	if host == "" {
		return model.EnrichmentReport{}, fmt.Errorf("not an IP or domain: %q", target)
	}

	if lang == "" {
		lang = i18n.EN
	}

	cacheKey := string(lang) + "|" + iocType + "|" + host

	s.mu.Lock()
	if cached, ok := s.cache[cacheKey]; ok && time.Now().Before(cached.expires) {
		s.mu.Unlock()

		return cached.report, nil
	}
	s.mu.Unlock()

	started := time.Now()

	providers := s.providersFor(host, iocType, lang)
	results := make([]model.ProviderResult, len(providers))

	var wait sync.WaitGroup

	for index, entry := range providers {
		wait.Add(1)

		go func(index int, item provider) {
			defer wait.Done()

			results[index] = item.run(ctx)
		}(index, entry)
	}

	wait.Wait()

	sort.SliceStable(results, func(left, right int) bool {
		return results[left].Name < results[right].Name
	})

	report := model.EnrichmentReport{
		Target:    target,
		Type:      iocType,
		Providers: results,
		TookMS:    time.Since(started).Milliseconds(),
	}

	s.mu.Lock()
	s.cache[cacheKey] = cachedReport{report: report, expires: time.Now().Add(CacheTTL)}
	s.mu.Unlock()

	return report, nil
}

// providersFor 根据目标类型与凭据决定跑哪些提供方。
func (s *Service) providersFor(host string, iocType string, lang i18n.Lang) []provider {
	providers := make([]provider, 0, 4)

	providers = append(providers, provider{
		name: "apnic_rdap",
		docs: "https://rdap.org/",
		run: func(ctx context.Context) model.ProviderResult {
			return s.rdap(ctx, host, iocType)
		},
	})

	if iocType == "ip" && s.config.ShodanInternetDB {
		providers = append(providers, provider{
			name: "shodan_internetdb",
			docs: "https://internetdb.shodan.io/",
			run: func(ctx context.Context) model.ProviderResult {
				return s.shodan(ctx, host)
			},
		})
	}

	providers = append(providers, provider{
		name: "threatbook",
		docs: "https://www.threatbook.cn/",
		run: func(ctx context.Context) model.ProviderResult {
			return s.threatBook(ctx, host, iocType, lang)
		},
	})

	providers = append(providers, provider{
		name: "fofa",
		docs: "https://fofa.info/",
		run: func(ctx context.Context) model.ProviderResult {
			return s.fofa(ctx, host, iocType, lang)
		},
	})

	return providers
}

// provider 是一个可并发执行的富化提供方。
type provider struct {
	name string
	docs string
	run  func(ctx context.Context) model.ProviderResult
}

// disabled 构造「未配置」结果，提示需要哪个 Key。
func disabled(name string, docs string, lang i18n.Lang) model.ProviderResult {
	return model.ProviderResult{
		Name:   name,
		Status: model.ProviderDisabled,
		Data: map[string]any{
			"hint": i18n.T(lang, "web.enrich.disabled"),
		},
		Docs: docs,
	}
}

// shodan 查询 InternetDB（免费、无需 Key，仅 IP）。
func (s *Service) shodan(ctx context.Context, host string) model.ProviderResult {
	started := time.Now()
	result := model.ProviderResult{Name: "shodan_internetdb", Docs: "https://internetdb.shodan.io/"}

	data, err := s.getJSON(ctx, s.endpoints.Shodan+"/"+url.PathEscape(host))
	result.TookMS = time.Since(started).Milliseconds()

	if err != nil {
		result.Status = model.ProviderError
		result.Error = err.Error()

		return result
	}

	result.Status = model.ProviderOK
	result.Data = data

	return result
}

// rdap 查询 APNIC RDAP：中国 IP 的注册信息以 APNIC 为准。
func (s *Service) rdap(ctx context.Context, host string, iocType string) model.ProviderResult {
	started := time.Now()
	result := model.ProviderResult{Name: "apnic_rdap", Docs: "https://rdap.org/"}

	endpoint := s.endpoints.RDAPIP + "/" + url.PathEscape(host)
	if iocType == "domain" {
		endpoint = s.endpoints.RDAPDomain + "/" + url.PathEscape(host)
	}

	data, err := s.getJSON(ctx, endpoint)
	result.TookMS = time.Since(started).Milliseconds()

	if err != nil {
		result.Status = model.ProviderError
		result.Error = err.Error()

		return result
	}

	result.Status = model.ProviderOK
	result.Data = summarizeRDAP(data)

	return result
}

// threatBook 查询微步在线的 IP 信誉（需要 API Key）。
func (s *Service) threatBook(ctx context.Context, host string, iocType string, lang i18n.Lang) model.ProviderResult {
	if s.config.ThreatBookKey == "" || iocType != "ip" {
		return disabled("threatbook", "https://www.threatbook.cn/", lang)
	}

	started := time.Now()
	result := model.ProviderResult{Name: "threatbook", Docs: "https://www.threatbook.cn/", TookMS: 0}

	form := url.Values{}
	form.Set("apikey", s.config.ThreatBookKey)
	form.Set("resource", host)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoints.ThreatBook, strings.NewReader(form.Encode()))
	if err != nil {
		result.Status = model.ProviderError
		result.Error = err.Error()

		return result
	}

	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	data, err := s.doJSON(request)
	result.TookMS = time.Since(started).Milliseconds()

	if err != nil {
		result.Status = model.ProviderError
		result.Error = err.Error()

		return result
	}

	result.Status = model.ProviderOK
	result.Data = data

	return result
}

// fofa 按 IP/域名 检索资产（需要 email + key）。
func (s *Service) fofa(ctx context.Context, host string, iocType string, lang i18n.Lang) model.ProviderResult {
	if s.config.FOFAEmail == "" || s.config.FOFAKey == "" {
		return disabled("fofa", "https://fofa.info/", lang)
	}

	started := time.Now()
	result := model.ProviderResult{Name: "fofa", Docs: "https://fofa.info/"}

	query := `ip="` + host + `"`
	if iocType == "domain" {
		query = `domain="` + host + `"`
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(query))

	endpoint := fmt.Sprintf("%s?email=%s&key=%s&qbase64=%s&fields=host,ip,port,title,server&size=10",
		s.endpoints.FOFA, url.QueryEscape(s.config.FOFAEmail), url.QueryEscape(s.config.FOFAKey), url.QueryEscape(encoded))

	data, err := s.getJSON(ctx, endpoint)
	result.TookMS = time.Since(started).Milliseconds()

	if err != nil {
		result.Status = model.ProviderError
		result.Error = err.Error()

		return result
	}

	result.Status = model.ProviderOK
	result.Data = data

	return result
}

// getJSON 执行 GET 并把响应体解析成 map。
func (s *Service) getJSON(ctx context.Context, endpoint string) (map[string]any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "warden/1.0 (+https://github.com/ctkqiang/warden)")

	return s.doJSON(request)
}

// doJSON 执行请求并解析 JSON；非 2xx 视为错误。
func (s *Service) doJSON(request *http.Request) (map[string]any, error) {
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}

	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d: %s", response.StatusCode, truncate(string(body), 200))
	}

	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("invalid json: %w", err)
	}

	// 统一成 map：数组结果包一层，避免 callers 各自判断类型。
	if object, ok := decoded.(map[string]any); ok {
		return object, nil
	}

	return map[string]any{"results": decoded}, nil
}

// summarizeRDAP 只保留分析员真正会看的字段：注册网段、名称、国家、机构。
func summarizeRDAP(data map[string]any) map[string]any {
	summary := map[string]any{}

	keep := []string{
		"handle", "name", "country", "startAddress", "endAddress", "ipVersion",
		"type", "ldhName", "status", "port43", "objectClassName",
	}

	for _, key := range keep {
		if value, ok := data[key]; ok {
			summary[key] = value
		}
	}

	if entities, ok := data["entities"].([]any); ok {
		names := make([]string, 0, 3)

		for _, entity := range entities {
			object, ok := entity.(map[string]any)
			if !ok {
				continue
			}

			if handle, ok := object["handle"].(string); ok {
				names = append(names, handle)
			}

			if len(names) >= 3 {
				break
			}
		}

		if len(names) > 0 {
			summary["entities"] = names
		}
	}

	return summary
}

// normalizeTarget 从输入里提取 IP 或域名（不解析 DNS）。
func normalizeTarget(target string) (host string, iocType string) {
	trimmed := strings.TrimSpace(target)

	if strings.Contains(trimmed, "://") {
		if parsed, err := url.Parse(trimmed); err == nil {
			trimmed = parsed.Hostname()
		}
	}

	// 去掉 ip:port 的端口；IPv6 带方括号时由 SplitHostPort 处理。
	if strings.Count(trimmed, ":") == 1 {
		if hostPart, _, err := net.SplitHostPort(trimmed); err == nil {
			trimmed = hostPart
		}
	}

	trimmed = strings.TrimSuffix(trimmed, ".")
	trimmed = strings.ToLower(trimmed)

	if parsed := net.ParseIP(trimmed); parsed != nil {
		return parsed.String(), "ip"
	}

	if trimmed == "" || !strings.Contains(trimmed, ".") || strings.ContainsAny(trimmed, " /") {
		return "", ""
	}

	return trimmed, "domain"
}

// truncate 截断错误信息里的响应体，避免把整页 HTML 塞进错误。
func truncate(value string, limit int) string {
	value = strings.TrimSpace(value)

	if len(value) <= limit {
		return value
	}

	return value[:limit] + "…"
}
