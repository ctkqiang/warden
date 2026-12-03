package tests

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ctkqiang/warden/internal/i18n"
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

// TestCatalogFormatVerbsMatch 检查同一 key 在两种语言里的 fmt 动词一致。
// 不一致会导致中文界面出现 %!d(string=...) 这类坏输出。
func TestCatalogFormatVerbsMatch(t *testing.T) {
	verbPattern := regexp.MustCompile(`%[-+#0-9.]*[a-zA-Z]`)

	for _, key := range i18n.Keys(i18n.EN) {
		englishVerbs := verbPattern.FindAllString(i18n.Lookup(i18n.EN, key), -1)
		chineseVerbs := verbPattern.FindAllString(i18n.Lookup(i18n.ZH, key), -1)

		if len(englishVerbs) != len(chineseVerbs) {
			t.Errorf("%q: en has %v verbs, zh-CN has %v", key, englishVerbs, chineseVerbs)
		}
	}
}

func TestParseLanguage(t *testing.T) {
	cases := map[string]i18n.Lang{
		"zh":          i18n.ZH,
		"zh-CN":       i18n.ZH,
		"zh_CN.UTF-8": i18n.ZH,
		"zh-Hans-CN":  i18n.ZH,
		"cn":          i18n.ZH,
		"en":          i18n.EN,
		"en_US.UTF-8": i18n.EN,
		"EN-GB":       i18n.EN,
	}

	for input, expected := range cases {
		got, ok := i18n.Parse(input)
		if !ok || got != expected {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, true)", input, got, ok, expected)
		}
	}

	if _, ok := i18n.Parse("fr-FR"); ok {
		t.Error("Parse(fr-FR) should not be supported")
	}
}

func TestResolvePrecedence(t *testing.T) {
	// 清掉可能影响断言的环境变量，测试结束由 testing 恢复。
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "zh_CN.UTF-8")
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
}

func TestMain(m *testing.M) {
	// 测试不得读写开发者真实的数据目录。
	if os.Getenv("WARDEN_HOME") == "" {
		_ = os.Setenv("WARDEN_HOME", os.TempDir()+"/warden-tests-home")
	}

	os.Exit(m.Run())
}
