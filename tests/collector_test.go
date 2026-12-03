package tests

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/storage"
)

// fixture 读取测试数据文件。
func fixture(t *testing.T, name string) []byte {
	t.Helper()

	payload, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}

	return payload
}

// feedByName 从内置目录取源定义。
func feedByName(t *testing.T, name string) model.FeedDefinition {
	t.Helper()

	registry, err := collector.NewRegistry(nil)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	feed, ok := registry.Get(name)
	if !ok {
		t.Fatalf("feed %q not found", name)
	}

	return feed
}

func TestParseURLhausCSV(t *testing.T) {
	feed := feedByName(t, "urlhaus")

	indicators, err := collector.Parse(feed, fixture(t, "urlhaus.csv"), time.Now().UTC())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(indicators) != 2 {
		t.Fatalf("indicators = %d, want 2", len(indicators))
	}

	first := indicators[0]

	if first.Type != model.TypeURL || first.Value != "http://evil.example/gate.php" {
		t.Errorf("first indicator = %+v", first)
	}

	if first.RootDomain != "evil.example" || first.URLPath != "/gate.php" {
		t.Errorf("pattern fields = %q / %q", first.RootDomain, first.URLPath)
	}

	if first.FirstSeen.IsZero() {
		t.Error("first_seen not parsed")
	}

	if !contains(first.Tags, "urlhaus") || !contains(first.Tags, "elf") {
		t.Errorf("tags = %v", first.Tags)
	}
}

func TestParseThreatFoxCSV(t *testing.T) {
	feed := feedByName(t, "threatfox")

	indicators, err := collector.Parse(feed, fixture(t, "threatfox.csv"), time.Now().UTC())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(indicators) != 2 {
		t.Fatalf("indicators = %d, want 2", len(indicators))
	}

	if indicators[0].Value != "http://c2.example/beacon" || indicators[0].MalwareFamily != "AsyncRAT" {
		t.Errorf("url indicator = %+v", indicators[0])
	}

	if indicators[0].Confidence != 90 {
		t.Errorf("confidence = %d, want 90", indicators[0].Confidence)
	}

	if indicators[1].Type != model.TypeIP || indicators[1].Value != "45.33.12.9:8443" {
		t.Errorf("ip:port indicator = %+v", indicators[1])
	}

	if indicators[1].IPPrefix24 != "45.33.12.0/24" {
		t.Errorf("prefix = %q", indicators[1].IPPrefix24)
	}
}

func TestParseFeodoCSV(t *testing.T) {
	feed := feedByName(t, "feodo")

	indicators, err := collector.Parse(feed, fixture(t, "feodo.csv"), time.Now().UTC())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(indicators) != 1 {
		t.Fatalf("indicators = %d, want 1", len(indicators))
	}

	indicator := indicators[0]

	if indicator.Value != "185.220.101.5:443" || indicator.MalwareFamily != "Emotet" {
		t.Errorf("indicator = %+v", indicator)
	}

	if !contains(indicator.Tags, "c2") {
		t.Errorf("tags = %v", indicator.Tags)
	}
}

func TestParseTextFeedFormats(t *testing.T) {
	now := time.Now().UTC()

	openphish := feedByName(t, "openphish")

	urls, err := collector.Parse(openphish, fixture(t, "openphish.txt"), now)
	if err != nil {
		t.Fatalf("openphish: %v", err)
	}

	if len(urls) != 2 || urls[0].Type != model.TypeURL {
		t.Fatalf("openphish indicators = %+v", urls)
	}

	blocklist := feedByName(t, "blocklistde")

	ips, err := collector.Parse(blocklist, fixture(t, "blocklist.txt"), now)
	if err != nil {
		t.Fatalf("blocklist: %v", err)
	}

	if len(ips) != 3 || ips[0].Type != model.TypeIP {
		t.Fatalf("blocklist indicators = %+v", ips)
	}

	hosts := feedByName(t, "malwarefilter_urlhaus")

	domains, err := collector.Parse(hosts, fixture(t, "hosts.txt"), now)
	if err != nil {
		t.Fatalf("hosts: %v", err)
	}

	if len(domains) != 2 {
		t.Fatalf("hosts indicators = %d, want 2 (localhost filtered)", len(domains))
	}

	for _, indicator := range domains {
		if indicator.Type != model.TypeDomain {
			t.Errorf("hosts indicator type = %q", indicator.Type)
		}
	}
}

func TestParseCISAKEVJSON(t *testing.T) {
	feed := feedByName(t, "cisa_kev")

	indicators, err := collector.Parse(feed, fixture(t, "kev.json"), time.Now().UTC())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(indicators) != 2 {
		t.Fatalf("indicators = %d, want 2", len(indicators))
	}

	if indicators[0].Type != model.TypeCVE || indicators[0].Value != "CVE-2021-44228" {
		t.Errorf("cve indicator = %+v", indicators[0])
	}

	if !contains(indicators[0].Tags, "cisa-kev") || !contains(indicators[0].Tags, "ransomware") {
		t.Errorf("tags = %v", indicators[0].Tags)
	}
}

func TestAutoDetectFormat(t *testing.T) {
	cases := map[string]string{
		"urlhaus.csv":   "urlhaus",
		"openphish.txt": "openphish",
		"hosts.txt":     "malwarefilter_urlhaus",
		"kev.json":      "cisa_kev",
	}

	for fixtureName, feedName := range cases {
		feed := feedByName(t, feedName)
		feed.Format = model.FormatAuto

		indicators, err := collector.Parse(feed, fixture(t, fixtureName), time.Now().UTC())
		if err != nil {
			t.Fatalf("%s: %v", fixtureName, err)
		}

		if len(indicators) == 0 {
			t.Errorf("%s: auto-detect produced no indicators", fixtureName)
		}
	}
}

func TestCandidateURLOrder(t *testing.T) {
	openphish := feedByName(t, "openphish")

	global, ok := collector.CandidateURLs(openphish, false, "")
	if !ok {
		t.Fatal("openphish should not require a key")
	}

	if global[0] != openphish.URL {
		t.Errorf("global order: first = %q, want direct primary", global[0])
	}

	china, ok := collector.CandidateURLs(openphish, true, "")
	if !ok {
		t.Fatal("openphish should not require a key")
	}

	if !strings.Contains(china[0], "cdn.jsdelivr.net") {
		t.Errorf("cn order: first = %q, want jsDelivr mirror", china[0])
	}

	if china[len(china)-1] != openphish.URL {
		t.Errorf("cn order: last = %q, want direct primary", china[len(china)-1])
	}

	urlhaus := feedByName(t, "urlhaus")

	if _, ok := collector.CandidateURLs(urlhaus, false, ""); ok {
		t.Error("urlhaus without auth key should report not configured")
	}

	withKey, ok := collector.CandidateURLs(urlhaus, false, "SECRETKEY")
	if !ok || !strings.Contains(withKey[0], "SECRETKEY") {
		t.Errorf("urlhaus with key = %v", withKey)
	}

	// 自定义 GitHub raw 源应自动获得镜像（中国大陆常见需求）。
	custom := model.FeedDefinition{
		Name:   "custom",
		URL:    "https://raw.githubusercontent.com/owner/repo/main/iocs.txt",
		Format: model.FormatDomains,
	}

	urls, ok := collector.CandidateURLs(custom, true, "")
	if !ok || len(urls) < 2 {
		t.Fatalf("custom github urls = %v", urls)
	}

	if !strings.Contains(urls[0], "cdn.jsdelivr.net/gh/owner/repo@main/iocs.txt") {
		t.Errorf("auto mirror = %q", urls[0])
	}
}

func TestFetcherConditionalRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-None-Match") == `"v1"` {
			writer.WriteHeader(http.StatusNotModified)

			return
		}

		writer.Header().Set("ETag", `"v1"`)
		_, _ = writer.Write([]byte("payload"))
	}))

	defer server.Close()

	fetcher, err := collector.NewFetcher(10*time.Second, "", "test")
	if err != nil {
		t.Fatalf("fetcher: %v", err)
	}

	first, err := fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}

	if string(first.Body) != "payload" || first.ETag != `"v1"` {
		t.Fatalf("first fetch = %+v", first)
	}

	second, err := fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL, ETag: first.ETag, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("conditional fetch: %v", err)
	}

	if !second.NotModified {
		t.Error("expected 304 for conditional request")
	}
}

func TestFetcherErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/auth":
			writer.WriteHeader(http.StatusUnauthorized)
		case "/big":
			_, _ = writer.Write(bytes.Repeat([]byte("a"), 2048))
		case "/zip":
			buffer := &bytes.Buffer{}
			archive := zip.NewWriter(buffer)
			entry, _ := archive.Create("recent.csv")
			_, _ = entry.Write([]byte("ioc_value,ioc_type\nhttp://zip.example/x,url\n"))
			_ = archive.Close()
			_, _ = writer.Write(buffer.Bytes())
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))

	defer server.Close()

	fetcher, err := collector.NewFetcher(10*time.Second, "", "test")
	if err != nil {
		t.Fatalf("fetcher: %v", err)
	}

	var authErr *collector.AuthRequiredError

	_, err = fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL + "/auth"})
	if !errors.As(err, &authErr) {
		t.Errorf("401 error = %v, want AuthRequiredError", err)
	}

	_, err = fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL + "/big", MaxBytes: 128})
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("size limit error = %v", err)
	}

	zipped, err := fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL + "/zip", MaxBytes: 4096})
	if err != nil {
		t.Fatalf("zip fetch: %v", err)
	}

	if !zipped.Compressed || !strings.Contains(string(zipped.Body), "http://zip.example/x") {
		t.Errorf("zip body = %q compressed=%v", zipped.Body, zipped.Compressed)
	}
}

func TestFetcherRetriesServerErrors(t *testing.T) {
	attempts := 0

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		attempts++
		if attempts == 1 {
			writer.WriteHeader(http.StatusInternalServerError)

			return
		}

		_, _ = writer.Write([]byte("recovered"))
	}))

	defer server.Close()

	fetcher, err := collector.NewFetcher(10*time.Second, "", "test")
	if err != nil {
		t.Fatalf("fetcher: %v", err)
	}

	result, err := fetcher.Fetch(context.Background(), collector.FetchRequest{URL: server.URL, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}

	if string(result.Body) != "recovered" || attempts < 2 {
		t.Errorf("body = %q attempts = %d", result.Body, attempts)
	}
}

func TestManagerSyncEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/urls.txt", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("http://one.example/a\nhttp://two.example/b\n"))
	})
	mux.HandleFunc("/ips.txt", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("45.33.12.9\n"))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	store, err := db.Open(filepath.Join(t.TempDir(), "collector.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	config := storage.Default()
	config.Concurrency = 2
	config.Feeds.Extra = []model.CustomFeed{
		{Name: "local_urls", Label: "Local URLs", URL: server.URL + "/urls.txt", Format: "urls", Category: "test"},
		{Name: "local_ips", Label: "Local IPs", URL: server.URL + "/ips.txt", Format: "ips", Category: "test"},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	manager, err := collector.NewManager(config, store, i18n.EN, logger)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	ctx := context.Background()

	report, err := manager.Sync(ctx, collector.SyncOptions{Feeds: []string{"local_urls", "local_ips"}})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}

	if report.Run.FeedsTotal != 2 || report.Run.FeedsOK != 2 {
		t.Errorf("run = %+v", report.Run)
	}

	if report.Run.ItemsNew != 3 {
		t.Errorf("new = %d, want 3", report.Run.ItemsNew)
	}

	total, err := store.Count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}

	if total != 3 {
		t.Errorf("stored = %d, want 3", total)
	}

	// 第二次同步：内容不变，全部命中已有行。
	second, err := manager.Sync(ctx, collector.SyncOptions{Feeds: []string{"local_urls", "local_ips"}})
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}

	if second.Run.ItemsNew != 0 || second.Run.Duplicates != 3 {
		for _, state := range second.Feeds {
			t.Logf("feed=%s status=%s items=%d new=%d dup=%d error=%q",
				state.Name, state.Status, state.ItemsTotal, state.ItemsNew, state.Duplicates, state.Error)
		}

		t.Errorf("second run = %+v, want 0 new / 3 duplicates", second.Run)
	}

	states, err := manager.FeedStates(ctx)
	if err != nil {
		t.Fatalf("feed states: %v", err)
	}

	// 内置源 + 2 个自定义源全部在列。
	if len(states) < 12 {
		t.Errorf("feed states = %d, want >= 12", len(states))
	}

	for _, state := range states {
		if state.Name == "local_urls" && state.Status != model.FeedOK {
			t.Errorf("local_urls status = %q", state.Status)
		}

		// 没配 Auth-Key 时 abuse.ch 的两个源必须是 unconfigured 而不是 error。
		if state.Name == "urlhaus" && state.Status != model.FeedUnconfigured {
			t.Errorf("urlhaus status = %q, want unconfigured", state.Status)
		}
	}

	// dry-run 不写库。
	dryStart := time.Now()

	dry, err := manager.Sync(ctx, collector.SyncOptions{Feeds: []string{"local_urls"}, DryRun: true, Mode: model.SyncDryRun})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}

	if !dry.DryRun || dry.Run.ItemsNew != 0 {
		t.Errorf("dry run report = %+v", dry)
	}

	afterDry, err := store.Count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}

	if afterDry != total {
		t.Errorf("dry run changed the database: %d -> %d", total, afterDry)
	}

	if time.Since(dryStart) > 30*time.Second {
		t.Error("dry run took too long")
	}
}

func TestManagerRejectsUnknownFeed(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "collector-reject.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	config := storage.Default()
	manager, err := collector.NewManager(config, store, i18n.EN, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	if _, err := manager.Sync(context.Background(), collector.SyncOptions{Feeds: []string{"does-not-exist"}}); err == nil {
		t.Error("expected an error for an unknown feed")
	}
}

func TestManagerWithAuthKeyMarksFeedsPending(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "collector-key.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	config := storage.Default()
	config.Feeds.AbuseCHAuthKey = "TESTKEY"

	manager, err := collector.NewManager(config, store, i18n.ZH, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	states, err := manager.FeedStates(context.Background())
	if err != nil {
		t.Fatalf("feed states: %v", err)
	}

	for _, state := range states {
		if state.Name == "urlhaus" && state.Status == model.FeedUnconfigured {
			t.Errorf("urlhaus should not be unconfigured with a key configured")
		}
	}
}

// contains 判断字符串切片是否包含某值。
func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}

	return false
}
