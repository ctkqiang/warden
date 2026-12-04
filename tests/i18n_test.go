package tests

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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

// TestCatalogsHaveSameKeys 是双语文案的第一道门禁：
// 两种语言的 key 集合必须完全一致，否则界面会退化成显示 key 名。
func TestCatalogsHaveSameKeys(t *testing.T) {
	english := i18n.Keys(i18n.EN)
	chinese := i18n.Keys(i18n.ZH)

	if len(english) == 0 || len(chinese) == 0 {
		t.Fatal("catalog is empty")
	}

	sort.Strings(english)
	sort.Strings(chinese)

	englishSet := make(map[string]bool, len(english))
	for _, key := range english {
		englishSet[key] = true
	}

	for _, key := range chinese {
		if !englishSet[key] {
			t.Errorf("key %q exists in zh-CN but not in en", key)
		}
	}

	chineseSet := make(map[string]bool, len(chinese))
	for _, key := range chinese {
		chineseSet[key] = true
	}

	for _, key := range english {
		if !chineseSet[key] {
			t.Errorf("key %q exists in en but not in zh-CN", key)
		}
	}
}

// TestCatalogValuesNonEmpty 防止「翻译成空串」这种静默失败。
func TestCatalogValuesNonEmpty(t *testing.T) {
	for _, lang := range i18n.Supported() {
		for _, key := range i18n.Keys(lang) {
			if strings.TrimSpace(i18n.Lookup(lang, key)) == "" {
				t.Errorf("%s: empty value for %q", lang, key)
			}
		}
	}
}

// extractPositionalVerbs 解析 Go fmt 格式串中每个参数下标对应的动词类型（支持 %[2]s 等显式下标）。
func extractPositionalVerbs(format string) map[int]byte {
	verbPattern := regexp.MustCompile(`%%|%(\[\d+\])?[-+#0-9.]*([a-zA-Z])`)
	matches := verbPattern.FindAllStringSubmatch(format, -1)

	result := make(map[int]byte, len(matches))
	nextPos := 1

	for _, match := range matches {
		if match[0] == "%%" {
			continue
		}

		pos := nextPos
		if match[1] != "" {
			idxStr := strings.Trim(match[1], "[]")
			if idx, err := strconv.Atoi(idxStr); err == nil {
				pos = idx
			}
		}

		nextPos = pos + 1
		result[pos] = match[2][0]
	}

	return result
}

// TestCatalogFormatVerbsMatch 检查同一 key 在两种语言里的 fmt 动词数量、位置与类型一致。
// 不一致会导致中文界面出现 %!d(string=...) 或参数顺序颠倒这类坏输出。
func TestCatalogFormatVerbsMatch(t *testing.T) {
	for _, key := range i18n.Keys(i18n.EN) {
		enVerbs := extractPositionalVerbs(i18n.Lookup(i18n.EN, key))
		zhVerbs := extractPositionalVerbs(i18n.Lookup(i18n.ZH, key))

		if len(enVerbs) != len(zhVerbs) {
			t.Errorf("%q: en verbs=%v, zh-CN verbs=%v", key, enVerbs, zhVerbs)

			continue
		}

		for pos, enVerb := range enVerbs {
			zhVerb, ok := zhVerbs[pos]
			if !ok || zhVerb != enVerb {
				t.Errorf("%q arg #%d: en uses %%%c, zh-CN uses %%%c (en=%q, zh=%q)",
					key, pos, enVerb, zhVerb, i18n.Lookup(i18n.EN, key), i18n.Lookup(i18n.ZH, key))
			}
		}
	}
}

// TestLocalizedFormatRendering 验证曾出现过参数错位/占位符错误的文案在中文下正常渲染。
func TestLocalizedFormatRendering(t *testing.T) {
	cases := []struct {
		key      string
		args     []any
		contains []string
	}{
		{
			key:      "web.pattern.subnet",
			args:     []any{3, "47.98.12.0/24"},
			contains: []string{"47.98.12.0/24", "3"},
		},
		{
			key:      "err.invalid_value",
			args:     []any{"bogus", "--lang"},
			contains: []string{"--lang", `"bogus"`},
		},
		{
			key:      "patterns.top",
			args:     []any{10, 50},
			contains: []string{"50", "10"},
		},
		{
			key:      "doctor.detail.wal",
			args:     []any{"delete"},
			contains: []string{"journal_mode=delete"},
		},
		{
			key:      "doctor.detail.permissive",
			args:     []any{"0644"},
			contains: []string{"0644"},
		},
	}

	for _, tc := range cases {
		for _, lang := range i18n.Supported() {
			rendered := i18n.T(lang, tc.key, tc.args...)
			if strings.Contains(rendered, "%!") {
				t.Errorf("T(%s, %q) produced fmt error: %q", lang, tc.key, rendered)
			}

			for _, want := range tc.contains {
				if !strings.Contains(rendered, want) {
					t.Errorf("T(%s, %q) = %q, missing %q", lang, tc.key, rendered, want)
				}
			}
		}
	}
}

// TestReferencedGoI18nKeysExist 确保 Go 源码里引用的每个静态 i18n key 在中英目录中都存在。
func TestReferencedGoI18nKeysExist(t *testing.T) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\btr\(\s*"([^"]+)"`),
		regexp.MustCompile(`\bi18n\.T\([^,]+,\s*"([^"]+)"`),
		regexp.MustCompile(`writeError\([^,]+,\s*[^,]+,\s*[^,]+,\s*"[^"]+",\s*"([^"]+)"`),
		regexp.MustCompile(`(?:SummaryKey|TitleKey):\s*"([^"]+)"`),
		regexp.MustCompile(`\{"(?:--[^"]*|-[a-z], --[^"]*)",\s*"([^"]+)"\}`),
	}

	root := filepath.Join("..", "internal")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.Contains(path, "catalog_") {
			return nil
		}

		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		content := string(raw)
		for _, pattern := range patterns {
			for _, match := range pattern.FindAllStringSubmatch(content, -1) {
				key := match[1]
				if strings.HasSuffix(key, ".") {
					// 动态拼接前缀（例如 "risk." + level / "usage." + name），跳过静态检查。
					continue
				}

				for _, lang := range i18n.Supported() {
					if !i18n.Has(lang, key) {
						t.Errorf("%s references missing i18n key %q for %s", path, key, lang)
					}
				}
			}
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
}

// TestWebI18nCatalogConsistency 校验前端 app.js 中英词典完全对齐且覆盖 index.html 与 app.js 的全部 key。
func TestWebI18nCatalogConsistency(t *testing.T) {
	jsRaw, err := os.ReadFile(filepath.Join("..", "internal", "web", "static", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}

	htmlRaw, err := os.ReadFile(filepath.Join("..", "internal", "web", "static", "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}

	js := string(jsRaw)
	html := string(htmlRaw)

	enBlock := regexp.MustCompile(`(?s)\ben:\s*\{(.*?)\n    \},`).FindStringSubmatch(js)
	zhBlock := regexp.MustCompile(`(?s)"zh-CN":\s*\{(.*?)\n    \}`).FindStringSubmatch(js)
	if len(enBlock) < 2 || len(zhBlock) < 2 {
		t.Fatal("could not locate en / zh-CN blocks in app.js")
	}

	pairRe := regexp.MustCompile(`"([^"]+)":\s*"((?:[^"\\]|\\.)*)"`)
	enMap := make(map[string]string)
	zhMap := make(map[string]string)

	for _, match := range pairRe.FindAllStringSubmatch(enBlock[1], -1) {
		enMap[match[1]] = match[2]
	}

	for _, match := range pairRe.FindAllStringSubmatch(zhBlock[1], -1) {
		zhMap[match[1]] = match[2]
	}

	if len(enMap) == 0 || len(zhMap) == 0 {
		t.Fatal("web i18n dictionary is empty")
	}

	placeholderRe := regexp.MustCompile(`\{[a-zA-Z0-9_]+\}`)

	for key, enVal := range enMap {
		zhVal, ok := zhMap[key]
		if !ok {
			t.Errorf("app.js key %q exists in en but missing in zh-CN", key)

			continue
		}

		if strings.TrimSpace(enVal) == "" || strings.TrimSpace(zhVal) == "" {
			t.Errorf("app.js key %q has empty translation", key)
		}

		enVars := placeholderRe.FindAllString(enVal, -1)
		zhVars := placeholderRe.FindAllString(zhVal, -1)
		sort.Strings(enVars)
		sort.Strings(zhVars)

		if strings.Join(enVars, ",") != strings.Join(zhVars, ",") {
			t.Errorf("app.js key %q placeholder mismatch: en=%v zh-CN=%v", key, enVars, zhVars)
		}
	}

	for key := range zhMap {
		if _, ok := enMap[key]; !ok {
			t.Errorf("app.js key %q exists in zh-CN but missing in en", key)
		}
	}

	// 检查 index.html 中所有 data-i18n* 引用。
	htmlKeyRe := regexp.MustCompile(`data-i18n(?:-[a-z-]+)?="([^"]+)"`)
	for _, match := range htmlKeyRe.FindAllStringSubmatch(html, -1) {
		key := match[1]
		if _, ok := enMap[key]; !ok {
			t.Errorf("index.html references missing i18n key %q", key)
		}
	}

	// 检查 app.js 中所有静态 t("...") 引用。
	jsCallRe := regexp.MustCompile(`\bt\(\s*"([^"]+)"`)
	for _, match := range jsCallRe.FindAllStringSubmatch(js, -1) {
		key := match[1]
		if strings.HasSuffix(key, ".") {
			continue
		}

		if _, ok := enMap[key]; !ok {
			t.Errorf("app.js references missing i18n key %q", key)
		}
	}
}

func TestParseLanguage(t *testing.T) {
	cases := map[string]i18n.Lang{
		"zh":          i18n.ZH,
		"zh-CN":       i18n.ZH,
		"zh_CN.UTF-8": i18n.ZH,
		"zh_CN@hans":  i18n.ZH,
		"zh-Hans-CN":  i18n.ZH,
		"zh-TW":       i18n.ZH,
		"zh-HK":       i18n.ZH,
		"cn":          i18n.ZH,
		"chinese":     i18n.ZH,
		"en":          i18n.EN,
		"en_US.UTF-8": i18n.EN,
		"en_GB@euro":  i18n.EN,
		"EN-GB":       i18n.EN,
		"english":     i18n.EN,
	}

	for input, expected := range cases {
		got, ok := i18n.Parse(input)
		if !ok || got != expected {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, true)", input, got, ok, expected)
		}
	}

	for _, unsupported := range []string{"", "auto", "fr-FR", "ja-JP", "UTF-8", "C", "POSIX"} {
		if _, ok := i18n.Parse(unsupported); ok {
			t.Errorf("Parse(%q) should return ok=false", unsupported)
		}
	}
}

func TestParseAcceptLanguage(t *testing.T) {
	cases := []struct {
		header string
		want   i18n.Lang
		ok     bool
	}{
		{"zh-CN,zh;q=0.9,en;q=0.8", i18n.ZH, true},
		{"en;q=0.5, zh-CN;q=0.9", i18n.ZH, true},
		{"zh-CN;q=0, en-US;q=0.8", i18n.EN, true},
		{"fr-FR, ja-JP;q=0.9, zh-Hans;q=0.7", i18n.ZH, true},
		{"en-GB, zh-CN", i18n.EN, true},
		{"fr-FR, de-DE;q=0.8", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := i18n.ParseAcceptLanguage(tc.header)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ParseAcceptLanguage(%q) = (%q, %v), want (%q, %v)", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	restoreOS := i18n.SetOSLocaleProvider(func() string { return "en-US" })
	defer restoreOS()

	// 清掉可能影响断言的环境变量，测试结束由 testing 恢复。
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("LANGUAGE", "")
	t.Setenv("WARDEN_LANG", "")

	if got := i18n.Resolve(""); got != i18n.ZH {
		t.Errorf("Resolve(\"\") with zh locale = %q, want zh-CN", got)
	}

	if got := i18n.Resolve("en"); got != i18n.EN {
		t.Errorf("Resolve(\"en\") = %q, want en", got)
	}

	t.Setenv("WARDEN_LANG", "en")

	if got := i18n.Resolve("auto"); got != i18n.EN {
		t.Errorf("Resolve(auto) with WARDEN_LANG=en = %q, want en", got)
	}

	// 显式 --lang 必须压过环境变量。
	if got := i18n.Resolve("zh-CN"); got != i18n.ZH {
		t.Errorf("Resolve(zh-CN) = %q, want zh-CN", got)
	}

	if got := i18n.Resolve("zh"); got != i18n.ZH {
		t.Errorf("Resolve(zh) = %q, want zh-CN", got)
	}
}

func TestResolveSystemLocaleFallback(t *testing.T) {
	t.Run("OS locale used when env vars empty (Windows / macOS GUI)", func(t *testing.T) {
		restore := i18n.SetOSLocaleProvider(func() string { return "zh-CN" })
		defer restore()

		t.Setenv("WARDEN_LANG", "")
		t.Setenv("LC_ALL", "")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", "")
		t.Setenv("LANGUAGE", "")

		if got := i18n.Resolve("auto"); got != i18n.ZH {
			t.Errorf("Resolve(auto) with OS locale zh-CN = %q, want zh-CN", got)
		}

		if got := i18n.SystemLocale(); got != "zh-CN" {
			t.Errorf("SystemLocale() = %q, want zh-CN", got)
		}
	})

	t.Run("macOS bare LANG=UTF-8 falls back to OS AppleLanguages", func(t *testing.T) {
		restore := i18n.SetOSLocaleProvider(func() string { return "zh-Hans-CN:en-US" })
		defer restore()

		t.Setenv("WARDEN_LANG", "")
		t.Setenv("LC_ALL", "")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", "UTF-8")
		t.Setenv("LANGUAGE", "")

		if got := i18n.Resolve("auto"); got != i18n.ZH {
			t.Errorf("Resolve(auto) with LANG=UTF-8 + OS zh-Hans-CN = %q, want zh-CN", got)
		}
	})

	t.Run("LANGUAGE colon list resolves first supported language", func(t *testing.T) {
		restore := i18n.SetOSLocaleProvider(func() string { return "en-US" })
		defer restore()

		t.Setenv("WARDEN_LANG", "")
		t.Setenv("LC_ALL", "")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", "fr_FR.UTF-8")
		t.Setenv("LANGUAGE", "fr_FR:ja_JP:zh_CN:en_US")

		if got := i18n.Resolve("auto"); got != i18n.ZH {
			t.Errorf("Resolve(auto) with LANGUAGE list = %q, want zh-CN", got)
		}
	})

	t.Run("explicit POSIX C locale stays English and does not fall back to OS", func(t *testing.T) {
		restore := i18n.SetOSLocaleProvider(func() string { return "zh-CN" })
		defer restore()

		t.Setenv("WARDEN_LANG", "")
		t.Setenv("LC_ALL", "C")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", "")
		t.Setenv("LANGUAGE", "")

		if got := i18n.Resolve("auto"); got != i18n.EN {
			t.Errorf("Resolve(auto) with LC_ALL=C = %q, want en", got)
		}
	})

	t.Run("explicit unsupported LANG without LANGUAGE falls back to English", func(t *testing.T) {
		restore := i18n.SetOSLocaleProvider(func() string { return "zh-CN" })
		defer restore()

		t.Setenv("WARDEN_LANG", "")
		t.Setenv("LC_ALL", "")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", "fr_FR.UTF-8")
		t.Setenv("LANGUAGE", "")

		if got := i18n.Resolve("auto"); got != i18n.EN {
			t.Errorf("Resolve(auto) with LANG=fr_FR.UTF-8 = %q, want en", got)
		}
	})
}

func TestConfigLocaleHeaderAndNormalization(t *testing.T) {
	dir := t.TempDir()
	zhPath := filepath.Join(dir, "zh.yaml")
	enPath := filepath.Join(dir, "en.yaml")

	cfg := storage.Default()
	if err := storage.SaveWithLang(zhPath, cfg, i18n.ZH); err != nil {
		t.Fatalf("SaveWithLang(zh): %v", err)
	}

	zhRaw, err := os.ReadFile(zhPath)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(zhRaw), "Warden 配置文件") || !strings.Contains(string(zhRaw), "docs/zh-CN/configuration.md") {
		t.Errorf("zh config header missing Chinese docs/comments:\n%s", zhRaw)
	}

	if err := storage.SaveWithLang(enPath, cfg, i18n.EN); err != nil {
		t.Fatalf("SaveWithLang(en): %v", err)
	}

	enRaw, err := os.ReadFile(enPath)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(enRaw), "Warden configuration") || !strings.Contains(string(enRaw), "docs/en/configuration.md") {
		t.Errorf("en config header missing English docs/comments:\n%s", enRaw)
	}

	updated, err := storage.Set(cfg, "language", "zh")
	if err != nil {
		t.Fatalf("Set(language, zh): %v", err)
	}

	if updated.Language != string(i18n.ZH) {
		t.Errorf("Set(language, zh) = %q, want %q", updated.Language, i18n.ZH)
	}

	updated, err = storage.Set(updated, "language", "AUTO")
	if err != nil {
		t.Fatalf("Set(language, AUTO): %v", err)
	}

	if updated.Language != "auto" {
		t.Errorf("Set(language, AUTO) = %q, want auto", updated.Language)
	}

	if _, err := storage.Set(updated, "language", "klingon"); err == nil {
		t.Error("Set(language, klingon) should fail validation")
	}
}

// TestWebLocalizationViaHandler 使用 httptest.NewRecorder（无需回环 socket），
// 验证 Accept-Language q 权重、?lang=zh 简写、HTML 初始语言属性、/api/config 与中文模式详情。
func TestWebLocalizationViaHandler(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "i18n-web.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	t.Cleanup(func() { _ = store.Close() })

	now := time.Now().UTC()
	if _, err := store.UpsertBatch(context.Background(), []model.Indicator{
		{
			Type:       model.TypeIP,
			Value:      "47.98.12.11",
			IPPrefix24: "47.98.12.0/24",
			Sources:    []string{"feodo"},
			Confidence: 85,
			FirstSeen:  now,
			LastSeen:   now,
		},
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	cfg := storage.Default()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	manager, err := collector.NewManager(cfg, store, i18n.EN, logger)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}

	enricher := enrich.New(enrich.Config{}, 2*time.Second)
	server := web.NewServer(cfg, store, manager, enricher, logger, i18n.EN)
	handler := server.Handler()

	// 1. Accept-Language q-weight negotiation on index HTML.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Language", "en-US;q=0.5, zh-CN;q=0.9")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="zh-CN" data-server-lang="en" data-config-lang="auto">`) {
		t.Errorf("index HTML missing negotiated lang attributes:\n%s", body[:200])
	}

	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Language") {
		t.Errorf("Vary header missing Accept-Language: %q", rec.Header().Get("Vary"))
	}

	// 2. ?lang=zh shorthand on /api/lookup + Chinese subnet pattern formatting.
	req = httptest.NewRequest(http.MethodGet, "/api/lookup?lang=zh&q=47.98.12.99", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/lookup status = %d: %s", rec.Code, rec.Body.String())
	}

	var verdict map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &verdict); err != nil {
		t.Fatalf("decode lookup: %v", err)
	}

	if !strings.Contains(verdict["verdict_label"].(string), "模式") {
		t.Errorf("zh verdict_label = %v", verdict["verdict_label"])
	}

	patterns := verdict["patterns"].([]any)
	if len(patterns) == 0 {
		t.Fatal("expected subnet pattern hit")
	}

	detail := patterns[0].(map[string]any)["detail"].(string)
	if strings.Contains(detail, "%!") || !strings.Contains(detail, "47.98.12.0/24") || !strings.Contains(detail, "1") {
		t.Errorf("broken zh subnet detail: %q", detail)
	}

	// 3. /api/config exposes configured_language and system_locale.
	req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
	req.Header.Set("Accept-Language", "zh-CN")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d", rec.Code)
	}

	var cfgResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode config: %v", err)
	}

	if cfgResp["language"] != "zh-CN" {
		t.Errorf("config language = %v, want zh-CN", cfgResp["language"])
	}

	if cfgResp["configured_language"] != "auto" {
		t.Errorf("configured_language = %v, want auto", cfgResp["configured_language"])
	}

	if _, ok := cfgResp["system_locale"]; !ok {
		t.Error("/api/config missing system_locale")
	}
}

func TestMain(m *testing.M) {
	// 测试不得读写开发者真实的数据目录。
	if os.Getenv("WARDEN_HOME") == "" {
		_ = os.Setenv("WARDEN_HOME", os.TempDir()+"/warden-tests-home")
	}

	os.Exit(m.Run())
}
