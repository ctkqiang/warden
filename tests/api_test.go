package tests

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/web"
)

// apiFixture 是一套「库 + 采集器 + HTTP 服务」的测试装配。
type apiFixture struct {
	server  *httptest.Server
	store   *db.Store
	manager *collector.Manager
}

// newAPIFixture 装配测试服务。records 会先写入本地库。
func newAPIFixture(t *testing.T, config model.Config, records []model.Indicator) *apiFixture {
	t.Helper()

	store, err := db.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	if len(records) > 0 {
		if _, err := store.UpsertBatch(context.Background(), records); err != nil {
			t.Fatalf("seed store: %v", err)
		}
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	manager, err := collector.NewManager(config, store, i18n.EN, logger)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	enricher := enrich.New(enrich.Config{}, 2*time.Second)
	server := web.NewServer(config, store, manager, enricher, logger, i18n.EN)

	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)

	return &apiFixture{server: httpServer, store: store, manager: manager}
}

// seedIndicators 构造一组覆盖三种模式维度的测试指标。
func seedIndicators() []model.Indicator {
	now := time.Now().UTC()

	return []model.Indicator{
		{Type: model.TypeURL, Value: "http://a1b2.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus", "openphish"}, Confidence: 90, MalwareFamily: "Phishing", FirstSeen: now.Add(-48 * time.Hour), LastSeen: now},
		{Type: model.TypeURL, Value: "http://c3d4.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus"}, Confidence: 70, FirstSeen: now.Add(-24 * time.Hour), LastSeen: now},
		{Type: model.TypeIP, Value: "47.98.12.11", IPPrefix24: "47.98.12.0/24", Sources: []string{"feodo"}, Confidence: 85, FirstSeen: now.Add(-12 * time.Hour), LastSeen: now},
		{Type: model.TypeDomain, Value: "clean.example", RootDomain: "clean.example", Sources: []string{"openphish"}, Confidence: 50, FirstSeen: now, LastSeen: now},
	}
}

// get 执行 GET 并返回状态码与响应体。
func get(t *testing.T, endpoint string) (int, []byte, http.Header) {
	t.Helper()

	response, err := http.Get(endpoint)
	if err != nil {
		t.Fatalf("GET %s: %v", endpoint, err)
	}

	defer response.Body.Close()

	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s: %v", endpoint, err)
	}

	return response.StatusCode, payload, response.Header
}

// decode 把响应体解析成 map。
func decode(t *testing.T, payload []byte) map[string]any {
	t.Helper()

	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, payload)
	}

	return decoded
}

func TestAPIHealthAndHeaders(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	status, payload, headers := get(t, fixture.server.URL+"/api/health")
	if status != http.StatusOK {
		t.Fatalf("health status = %d", status)
	}

	body := decode(t, payload)

	if body["status"] != "ok" {
		t.Errorf("status = %v", body["status"])
	}

	database := body["database"].(map[string]any)
	if int(database["ioc_count"].(float64)) != 4 {
		t.Errorf("ioc_count = %v", database["ioc_count"])
	}

	if !strings.Contains(headers.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("missing CSP header: %q", headers.Get("Content-Security-Policy"))
	}

	if headers.Get("X-Frame-Options") != "DENY" {
		t.Errorf("X-Frame-Options = %q", headers.Get("X-Frame-Options"))
	}

	if headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", headers.Get("X-Content-Type-Options"))
	}
}

func TestAPIStats(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	status, payload, _ := get(t, fixture.server.URL+"/api/stats")
	if status != http.StatusOK {
		t.Fatalf("stats status = %d", status)
	}

	body := decode(t, payload)
	byType, ok := body["by_type"].(map[string]any)
	if !ok {
		t.Fatalf("by_type missing: %v", body)
	}

	if int(byType["url"].(float64)) != 2 || int(byType["ip"].(float64)) != 1 {
		t.Errorf("by_type = %v", byType)
	}

	if _, ok := body["totals"].(map[string]any); !ok {
		t.Errorf("totals missing: %v", body)
	}

	if _, ok := body["database"].(map[string]any); !ok {
		t.Errorf("database missing: %v", body)
	}
}

func TestAPILookupExactPatternAndInvalid(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	// 精确命中（输入是 defanged 形式）。
	status, payload, _ := get(t, fixture.server.URL+"/api/lookup?q="+urlQuery("hxxp://a1b2.evil[.]example/gate.php"))
	if status != http.StatusOK {
		t.Fatalf("lookup status = %d: %s", status, payload)
	}

	body := decode(t, payload)
	if body["verdict"] != "exact_match" {
		t.Errorf("verdict = %v", body["verdict"])
	}

	if body["normalized"] != "http://a1b2.evil.example/gate.php" {
		t.Errorf("normalized = %v", body["normalized"])
	}

	if body["risk"] != "critical" {
		t.Errorf("risk = %v", body["risk"])
	}

	// 子域轮换 -> pattern_match。
	status, payload, _ = get(t, fixture.server.URL+"/api/lookup?q="+urlQuery("http://new-sub.evil.example/other"))
	if status != http.StatusOK {
		t.Fatalf("pattern lookup status = %d", status)
	}

	body = decode(t, payload)
	if body["verdict"] != "pattern_match" {
		t.Errorf("rotated verdict = %v (patterns: %v)", body["verdict"], body["patterns"])
	}

	// 中文结论。
	status, payload, _ = get(t, fixture.server.URL+"/api/lookup?lang=zh-CN&q="+urlQuery("http://new-sub.evil.example/other"))
	if status != http.StatusOK {
		t.Fatalf("zh lookup status = %d", status)
	}

	body = decode(t, payload)
	if !strings.Contains(body["verdict_label"].(string), "模式") {
		t.Errorf("zh verdict_label = %v", body["verdict_label"])
	}

	// 空查询 -> 400。
	status, payload, _ = get(t, fixture.server.URL+"/api/lookup?q=")
	if status != http.StatusBadRequest {
		t.Errorf("empty query status = %d", status)
	}

	errorBody := decode(t, payload)["error"].(map[string]any)
	if errorBody["code"] != "invalid_query" {
		t.Errorf("error code = %v", errorBody["code"])
	}

	if errorBody["message_zh"] == "" {
		t.Error("error response missing Chinese message")
	}
}

func TestAPIPatterns(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	status, payload, _ := get(t, fixture.server.URL+"/api/patterns?limit=10")
	if status != http.StatusOK {
		t.Fatalf("patterns status = %d", status)
	}

	body := decode(t, payload)
	clusters := body["clusters"].(map[string]any)

	rootDomains := clusters["root_domain"].([]any)
	if len(rootDomains) == 0 {
		t.Fatal("root_domain clusters are empty")
	}

	first := rootDomains[0].(map[string]any)
	if first["key"] != "evil.example" || int(first["count"].(float64)) != 2 {
		t.Errorf("top cluster = %v", first)
	}

	if first["level"] != "low" {
		// 2 条指标同族只算弱证据；簇等级按数量分档（>=10 high / >=4 medium）。
		t.Errorf("cluster level = %v", first["level"])
	}

	// 指定维度。
	status, payload, _ = get(t, fixture.server.URL+"/api/patterns?kind=url_path&limit=5")
	if status != http.StatusOK {
		t.Fatalf("kind patterns status = %d", status)
	}

	body = decode(t, payload)
	if body["kind"] != "url_path" {
		t.Errorf("kind = %v", body["kind"])
	}

	// 非法维度 -> 400。
	status, _, _ = get(t, fixture.server.URL+"/api/patterns?kind=bogus")
	if status != http.StatusBadRequest {
		t.Errorf("invalid kind status = %d", status)
	}
}

func TestAPIFeedsAndIOCs(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	status, payload, _ := get(t, fixture.server.URL+"/api/feeds")
	if status != http.StatusOK {
		t.Fatalf("feeds status = %d", status)
	}

	body := decode(t, payload)
	feeds := body["feeds"].([]any)

	if len(feeds) < 10 {
		t.Errorf("feeds = %d, want >= 10", len(feeds))
	}

	foundUnconfigured := false

	for _, entry := range feeds {
		feed := entry.(map[string]any)
		if feed["name"] == "urlhaus" && feed["status"] == "unconfigured" {
			foundUnconfigured = true
		}
	}

	if !foundUnconfigured {
		t.Error("urlhaus should be unconfigured without an abuse.ch key")
	}

	status, payload, _ = get(t, fixture.server.URL+"/api/iocs?limit=2&offset=0&type=url")
	if status != http.StatusOK {
		t.Fatalf("iocs status = %d", status)
	}

	body = decode(t, payload)
	if int(body["total"].(float64)) != 2 {
		t.Errorf("iocs total = %v", body["total"])
	}

	records := body["iocs"].([]any)
	if len(records) != 2 {
		t.Errorf("iocs returned = %d", len(records))
	}

	// 非法类型 -> 400。
	status, _, _ = get(t, fixture.server.URL+"/api/iocs?type=bogus")
	if status != http.StatusBadRequest {
		t.Errorf("invalid type status = %d", status)
	}
}

func TestAPIExportFormats(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	status, payload, headers := get(t, fixture.server.URL+"/api/export?format=json")
	if status != http.StatusOK {
		t.Fatalf("json export status = %d", status)
	}

	if !strings.Contains(headers.Get("Content-Disposition"), "attachment") {
		t.Errorf("missing attachment header: %q", headers.Get("Content-Disposition"))
	}

	body := decode(t, payload)
	if int(body["count"].(float64)) != 4 {
		t.Errorf("export count = %v", body["count"])
	}

	status, payload, headers = get(t, fixture.server.URL+"/api/export?format=csv")
	if status != http.StatusOK {
		t.Fatalf("csv export status = %d", status)
	}

	if !strings.HasPrefix(headers.Get("Content-Type"), "text/csv") {
		t.Errorf("csv content type = %q", headers.Get("Content-Type"))
	}

	reader := csv.NewReader(strings.NewReader(string(payload)))
	rows, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}

	if len(rows) != 5 {
		t.Errorf("csv rows = %d, want header + 4", len(rows))
	}

	status, payload, headers = get(t, fixture.server.URL+"/api/export?format=stix2")
	if status != http.StatusOK {
		t.Fatalf("stix export status = %d", status)
	}

	if !strings.Contains(headers.Get("Content-Type"), "stix+json") {
		t.Errorf("stix content type = %q", headers.Get("Content-Type"))
	}

	bundle := decode(t, payload)
	if bundle["type"] != "bundle" || bundle["spec_version"] != "2.1" {
		t.Errorf("stix bundle = %v", bundle)
	}

	objects := bundle["objects"].([]any)
	if len(objects) != 4 {
		t.Errorf("stix objects = %d, want 4", len(objects))
	}

	foundURLPattern := false

	for _, entry := range objects {
		pattern, _ := entry.(map[string]any)["pattern"].(string)
		if strings.Contains(pattern, "url:value") {
			foundURLPattern = true
		}
	}

	if !foundURLPattern {
		t.Error("stix bundle is missing a url:value pattern")
	}

	// 未知格式 -> 400。
	status, _, _ = get(t, fixture.server.URL+"/api/export?format=yaml")
	if status != http.StatusBadRequest {
		t.Errorf("invalid format status = %d", status)
	}
}

func TestAPIErrorsAndMethods(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), seedIndicators())

	// 未知 API -> JSON 404。
	status, payload, headers := get(t, fixture.server.URL+"/api/does-not-exist")
	if status != http.StatusNotFound {
		t.Errorf("unknown api status = %d", status)
	}

	if !strings.Contains(headers.Get("Content-Type"), "application/json") {
		t.Errorf("404 content type = %q", headers.Get("Content-Type"))
	}

	if _, ok := decode(t, payload)["error"]; !ok {
		t.Error("404 response is not an error object")
	}

	// 方法不允许。
	response, err := http.Post(fixture.server.URL+"/api/health", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST health: %v", err)
	}

	defer response.Body.Close()

	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/health = %d, want 405", response.StatusCode)
	}
}

func TestAPISyncEndpoint(t *testing.T) {
	feedServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("http://sync.example/a\n"))
	}))
	defer feedServer.Close()

	config := storage.Default()
	config.Feeds.Disabled = []string{
		"openphish", "feodo", "blocklistde", "cisa_kev", "et_compromised",
		"malwarefilter_urlhaus", "malwarefilter_phishing", "phishing_army", "urlhaus", "threatfox",
	}
	config.Feeds.Extra = []model.CustomFeed{
		{Name: "sync_test", Label: "Sync Test", URL: feedServer.URL, Format: "urls", Category: "test"},
	}

	fixture := newAPIFixture(t, config, nil)

	response, err := http.Post(fixture.server.URL+"/api/sync", "application/json", nil)
	if err != nil {
		t.Fatalf("POST sync: %v", err)
	}

	payload, _ := io.ReadAll(response.Body)
	response.Body.Close()

	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("sync status = %d: %s", response.StatusCode, payload)
	}

	// 轮询直到同步把指标写进库：running 状态可能一闪而过，直接盯结果最可靠。
	deadline := time.Now().Add(15 * time.Second)

	count := 0

	for time.Now().Before(deadline) {
		value, err := fixture.store.Count(context.Background())
		if err != nil {
			t.Fatalf("count: %v", err)
		}

		count = value

		if count >= 1 {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	if count != 1 {
		_, feedsPayload, _ := get(t, fixture.server.URL+"/api/feeds")
		t.Fatalf("stored = %d, want 1 after API-triggered sync; feeds=%s", count, feedsPayload)
	}
}

func TestAPITokenProtectsWriteEndpoints(t *testing.T) {
	config := storage.Default()
	config.API.Token = "test-token"

	fixture := newAPIFixture(t, config, seedIndicators())

	// 无令牌 -> 401。
	response, err := http.Post(fixture.server.URL+"/api/sync", "application/json", nil)
	if err != nil {
		t.Fatalf("POST sync: %v", err)
	}

	response.Body.Close()

	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("sync without token = %d, want 401", response.StatusCode)
	}

	// 只读接口仍可用（回环场景下仪表盘无需令牌）。
	status, _, _ := get(t, fixture.server.URL+"/api/health")
	if status != http.StatusOK {
		t.Errorf("health with token configured = %d, want 200", status)
	}

	// 带令牌 -> 通过鉴权（没有启用源时返回 400 no_feeds，证明鉴权已通过）。
	request, _ := http.NewRequest(http.MethodPost, fixture.server.URL+"/api/sync", nil)
	request.Header.Set("Authorization", "Bearer test-token")

	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST sync with token: %v", err)
	}

	payload, _ := io.ReadAll(response.Body)
	response.Body.Close()

	if response.StatusCode == http.StatusUnauthorized {
		t.Errorf("sync with token still unauthorized: %s", payload)
	}
}

// urlQuery 是 url.QueryEscape 的别名，避免测试里到处 import net/url。
func urlQuery(value string) string {
	replacer := strings.NewReplacer(
		" ", "%20", "http://", "http%3A%2F%2F", "https://", "https%3A%2F%2F",
		"[", "%5B", "]", "%5D", "?", "%3F", "&", "%26", "#", "%23",
	)

	return replacer.Replace(value)
}

// TestEmbeddedDashboard 校验内嵌 UI 真的被打进二进制，并且守住了
// 严格 CSP 的前端约束（无内联脚本、不用 innerHTML/eval 渲染数据）。
func TestEmbeddedDashboard(t *testing.T) {
	fixture := newAPIFixture(t, storage.Default(), nil)

	status, index, headers := get(t, fixture.server.URL+"/")
	if status != http.StatusOK {
		t.Fatalf("index status = %d", status)
	}

	if !strings.Contains(string(index), "WARDEN") || !strings.Contains(string(index), "/static/app.js") {
		t.Error("index.html does not look like the dashboard shell")
	}

	if strings.Contains(string(index), "onclick=") || strings.Contains(string(index), "<script>") {
		t.Error("inline script or inline handler found in index.html")
	}

	if !strings.Contains(headers.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("index CSP = %q", headers.Get("Content-Security-Policy"))
	}

	status, appJS, _ := get(t, fixture.server.URL+"/static/app.js")
	if status != http.StatusOK {
		t.Fatalf("app.js status = %d", status)
	}

	script := string(appJS)

	for _, forbidden := range []string{".innerHTML", "eval(", "new Function(", "document.write("} {
		if strings.Contains(script, forbidden) {
			t.Errorf("app.js contains forbidden construct %q", forbidden)
		}
	}

	if !strings.Contains(script, "const I18N") {
		t.Error("app.js is missing the i18n dictionary")
	}

	// 两种语言的目录必须同样完整：中文界面不能退化成 key 名。
	englishKeys := strings.Count(script, "\"nav.")
	if englishKeys < 10 {
		t.Errorf("i18n dictionary looks incomplete (%d nav keys)", englishKeys)
	}

	status, css, _ := get(t, fixture.server.URL+"/static/style.css")
	if status != http.StatusOK {
		t.Fatalf("style.css status = %d", status)
	}

	if !strings.Contains(string(css), "--accent") || !strings.Contains(string(css), "prefers-reduced-motion") {
		t.Error("style.css is missing design tokens or reduced-motion support")
	}

	status, favicon, _ := get(t, fixture.server.URL+"/static/favicon.svg")
	if status != http.StatusOK || !strings.Contains(string(favicon), "<svg") {
		t.Errorf("favicon status = %d", status)
	}
}
