package tests

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/analyzer"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

// analyzer.Store 必须能被 *db.Store 满足；编译期断言比运行期报错更早失败。
var _ analyzer.Store = (*db.Store)(nil)

func TestRefang(t *testing.T) {
	cases := map[string]string{
		"hxxps://evil[.]com/a":  "https://evil.com/a",
		"hXXp://bad(.)example":  "http://bad.example",
		"evil[dot]com/path":     "evil.com/path",
		"evil(dot)com":          "evil.com",
		"(http://evil[.]com/x)": "http://evil.com/x",
		"1[.]2[.]3[.]4":         "1.2.3.4",
		"evil．example":          "evil.example",
		"user[at]evil.example":  "user@evil.example",
		`"http://evil.com/x",`:  "http://evil.com/x",
	}

	for input, expected := range cases {
		if got := analyzer.Refang(input); got != expected {
			t.Errorf("Refang(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	indicator, err := analyzer.Normalize("HXXPS://User:Pass@EVIL.COM:443/a/b/?x=1#frag")
	if err != nil {
		t.Fatalf("normalize url: %v", err)
	}

	if indicator.Type != model.TypeURL {
		t.Errorf("type = %q, want url", indicator.Type)
	}

	if indicator.Value != "https://evil.com/a/b?x=1" {
		t.Errorf("value = %q, want canonical https://evil.com/a/b?x=1", indicator.Value)
	}

	if strings.Contains(indicator.Value, "Pass") || strings.Contains(indicator.Value, "User") {
		t.Error("userinfo leaked into the normalized indicator")
	}

	if indicator.RootDomain != "evil.com" {
		t.Errorf("root domain = %q", indicator.RootDomain)
	}

	if indicator.URLPath != "/a/b" {
		t.Errorf("url path = %q", indicator.URLPath)
	}
}

func TestNormalizeDomainAndRootDomain(t *testing.T) {
	cases := map[string]string{
		"Evil.Example.":        "evil.example",
		"a1b2.mingrenx.com.cn": "mingrenx.com.cn",
		"deep.sub.evil.co.uk":  "evil.co.uk",
	}

	for input, expectedRoot := range cases {
		indicator, err := analyzer.Normalize(input)
		if err != nil {
			t.Fatalf("normalize %q: %v", input, err)
		}

		if indicator.Type != model.TypeDomain {
			t.Errorf("%q type = %q, want domain", input, indicator.Type)
		}

		if indicator.RootDomain != expectedRoot {
			t.Errorf("%q root domain = %q, want %q", input, indicator.RootDomain, expectedRoot)
		}
	}
}

func TestNormalizeIPAndPrefix(t *testing.T) {
	indicator, err := analyzer.Normalize("47.98.12.34")
	if err != nil {
		t.Fatalf("normalize ip: %v", err)
	}

	if indicator.Type != model.TypeIP || indicator.Value != "47.98.12.34" {
		t.Errorf("ip = %+v", indicator)
	}

	if indicator.IPPrefix24 != "47.98.12.0/24" {
		t.Errorf("prefix = %q", indicator.IPPrefix24)
	}

	withPort, err := analyzer.Normalize("47.98.12.34:8080")
	if err != nil {
		t.Fatalf("normalize ip:port: %v", err)
	}

	if withPort.Value != "47.98.12.34:8080" || withPort.IPPrefix24 != "47.98.12.0/24" {
		t.Errorf("ip:port = %+v", withPort)
	}

	ipv6, err := analyzer.Normalize("2001:db8::1")
	if err != nil {
		t.Fatalf("normalize ipv6: %v", err)
	}

	if !strings.HasSuffix(ipv6.IPPrefix24, "/64") {
		t.Errorf("ipv6 prefix = %q, want /64", ipv6.IPPrefix24)
	}
}

func TestNormalizeHashAndCVE(t *testing.T) {
	hash := strings.Repeat("AB", 32) // 64 hex chars

	indicator, err := analyzer.Normalize(hash)
	if err != nil {
		t.Fatalf("normalize hash: %v", err)
	}

	if indicator.Type != model.TypeHash || indicator.Value != strings.ToLower(hash) {
		t.Errorf("hash = %+v", indicator)
	}

	cve, err := analyzer.Normalize("cve-2021-44228")
	if err != nil {
		t.Fatalf("normalize cve: %v", err)
	}

	if cve.Type != model.TypeCVE || cve.Value != "CVE-2021-44228" {
		t.Errorf("cve = %+v", cve)
	}
}

func TestNormalizeRejectsJunk(t *testing.T) {
	for _, input := range []string{"", "   ", "not-an-indicator", "999.999.999.999", "evil.com:8080"} {
		if _, err := analyzer.Normalize(input); err == nil {
			t.Errorf("Normalize(%q) should fail", input)
		}
	}
}

func TestExtractFromLogBlock(t *testing.T) {
	block := `
2026-12-04T10:00:00Z GET hxxp://a1b2.mingrenx[.]cn/wp-admin/css/colors/blue/x.php 200
2026-12-04T10:00:01Z DNS bad-c2[.]example resolved 47.98.12.34
hash=9f2a5c0d1e8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a21
alert CVE-2021-44228 exploited from 10.0.0.5
`
	indicators := analyzer.Extract(block)

	types := make(map[model.IOType]int)
	values := make(map[string]bool)

	for _, indicator := range indicators {
		types[indicator.Type]++
		values[indicator.Value] = true
	}

	if types[model.TypeURL] == 0 {
		t.Error("no URL extracted")
	}

	if !values["http://a1b2.mingrenx.cn/wp-admin/css/colors/blue/x.php"] {
		t.Errorf("defanged URL not extracted: %v", values)
	}

	if !values["bad-c2.example"] {
		t.Errorf("defanged domain not extracted: %v", values)
	}

	if !values["47.98.12.34"] {
		t.Errorf("IP not extracted: %v", values)
	}

	if !values["CVE-2021-44228"] {
		t.Errorf("CVE not extracted: %v", values)
	}

	if types[model.TypeHash] != 1 {
		t.Errorf("hashes = %d, want 1", types[model.TypeHash])
	}
}

func TestLookupWithRealStore(t *testing.T) {
	store, err := db.Open(t.TempDir() + "/analyzer.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	records := []model.Indicator{
		{Type: model.TypeURL, Value: "http://a1b2.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus", "openphish"}, Confidence: 85, FirstSeen: now, LastSeen: now},
		{Type: model.TypeURL, Value: "http://c3d4.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus"}, Confidence: 60, FirstSeen: now, LastSeen: now},
		{Type: model.TypeURL, Value: "http://unrelated.example/gate.php", RootDomain: "unrelated.example", URLPath: "/gate.php", Sources: []string{"openphish"}, Confidence: 50, FirstSeen: now, LastSeen: now},
		{Type: model.TypeIP, Value: "47.98.12.11", IPPrefix24: "47.98.12.0/24", Sources: []string{"feodo"}, Confidence: 70, FirstSeen: now, LastSeen: now},
	}

	if _, err := store.UpsertBatch(ctx, records); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	service := analyzer.New(store, i18n.EN)

	exact, err := service.Lookup(ctx, "hxxp://a1b2.evil[.]example/gate.php")
	if err != nil {
		t.Fatalf("lookup exact: %v", err)
	}

	if exact.Verdict != model.VerdictExact {
		t.Fatalf("verdict = %q, want exact_match", exact.Verdict)
	}

	if exact.Risk != model.RiskCritical {
		t.Errorf("risk = %q, want critical for 2-source corroboration", exact.Risk)
	}

	if exact.Score < 90 {
		t.Errorf("score = %d", exact.Score)
	}

	if len(exact.Patterns) == 0 {
		t.Error("exact match should also surface sibling/path patterns")
	}

	// 子域轮换：c3d4 与 a1b2 同注册域，应判为模式命中而不是未收录。
	rotated, err := service.Lookup(ctx, "http://e5f6.evil.example/other")
	if err != nil {
		t.Fatalf("lookup rotated: %v", err)
	}

	if rotated.Verdict != model.VerdictPattern {
		t.Fatalf("rotated subdomain verdict = %q, want pattern_match", rotated.Verdict)
	}

	if rotated.Risk != model.RiskMedium {
		t.Errorf("rotated risk = %q, want medium", rotated.Risk)
	}

	// 同 /24 邻址。
	neighbour, err := service.Lookup(ctx, "47.98.12.99")
	if err != nil {
		t.Fatalf("lookup neighbour: %v", err)
	}

	if neighbour.Verdict != model.VerdictPattern {
		t.Errorf("neighbour verdict = %q, want pattern_match", neighbour.Verdict)
	}

	// 未知指标。
	missing, err := service.Lookup(ctx, "https://clean.example/nothing")
	if err != nil {
		t.Fatalf("lookup missing: %v", err)
	}

	if missing.Verdict != model.VerdictMissing {
		t.Errorf("missing verdict = %q", missing.Verdict)
	}

	if missing.Type != "url" {
		t.Errorf("missing type = %q", missing.Type)
	}

	// 无法识别。
	invalid, err := service.Lookup(ctx, "not an indicator at all")
	if err != nil {
		t.Fatalf("lookup invalid: %v", err)
	}

	if invalid.Verdict != model.VerdictInvalid {
		t.Errorf("invalid verdict = %q", invalid.Verdict)
	}

	// 日志块 -> 多指标。
	multi, err := service.Lookup(ctx, "hxxp://a1b2.evil[.]example/gate.php and 47.98.12.11")
	if err != nil {
		t.Fatalf("lookup multi: %v", err)
	}

	if multi.Verdict != model.VerdictMulti || len(multi.Results) != 2 {
		t.Errorf("multi = %+v", multi)
	}
}

func TestLookupLocalizesIntoChinese(t *testing.T) {
	store, err := db.Open(t.TempDir() + "/analyzer-zh.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	service := analyzer.New(store, i18n.ZH)

	verdict, err := service.Lookup(context.Background(), "https://clean.example/")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}

	if verdict.Verdict != model.VerdictMissing {
		t.Fatalf("verdict = %q", verdict.Verdict)
	}

	if !strings.Contains(verdict.VerdictLabel, "本地库") {
		t.Errorf("zh label = %q", verdict.VerdictLabel)
	}

	if strings.Contains(verdict.Summary, "No exact match") {
		t.Errorf("summary was not localized: %q", verdict.Summary)
	}
}

// TestLookupAcceptsLogLine 覆盖「整行日志」输入：不是单个规范指标，
// 但包含可提取的 IOC，必须给出精准/模式结论而不是 invalid。
func TestLookupAcceptsLogLine(t *testing.T) {
	store, err := db.Open(t.TempDir() + "/analyzer-logline.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	if _, err := store.UpsertBatch(ctx, []model.Indicator{
		{
			Type:       model.TypeURL,
			Value:      "http://a1b2.evil.example/gate.php",
			RootDomain: "evil.example",
			URLPath:    "/gate.php",
			Sources:    []string{"urlhaus"},
			Confidence: 70,
			FirstSeen:  now,
			LastSeen:   now,
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	service := analyzer.New(store, i18n.EN)

	verdict, err := service.Lookup(ctx, "2026-12-04 GET hxxp://a1b2.evil[.]example/gate.php HTTP/1.1 200")
	if err != nil {
		t.Fatalf("lookup log line: %v", err)
	}

	if verdict.Verdict != model.VerdictExact {
		t.Errorf("log line verdict = %q, want exact_match", verdict.Verdict)
	}

	// 带前缀的 C2 行同样应识别出 IP。
	ipVerdict, err := service.Lookup(ctx, "C2 server: 47.98.12.34")
	if err != nil {
		t.Fatalf("lookup ip line: %v", err)
	}

	if ipVerdict.Verdict == model.VerdictInvalid {
		t.Errorf("ip line should not be invalid: %+v", ipVerdict)
	}

	// 真正无法识别的文本仍然是 invalid。
	invalid, err := service.Lookup(ctx, "this line contains no indicators at all")
	if err != nil {
		t.Fatalf("lookup junk: %v", err)
	}

	if invalid.Verdict != model.VerdictInvalid {
		t.Errorf("junk verdict = %q, want invalid", invalid.Verdict)
	}
}
