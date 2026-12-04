package tests

import (
	"strings"
	"testing"

	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/man"
)

// TestManPagesAreBilingual 守住手册页的两条底线：
// 两种语言都能列出页面，且每个页面的首行摘要非空。
func TestManPagesAreBilingual(t *testing.T) {
	for _, lang := range []string{"en", "zh-CN"} {
		entries := man.Pages(lang)

		if len(entries) < 10 {
			t.Fatalf("%s: only %d pages embedded", lang, len(entries))
		}

		for _, entry := range entries {
			if entry.Summary == "" {
				t.Errorf("%s/%s: empty summary", lang, entry.Name)
			}
		}
	}

	// 已覆盖的命令必须有对应页面。
	for _, name := range []string{"serve", "sync", "lookup", "feeds", "export", "doctor", "configuration"} {
		if !man.Has("en", name) {
			t.Errorf("missing English page %q", name)
		}

		if !man.Has("zh-CN", name) {
			t.Errorf("missing Chinese page %q", name)
		}
	}

	// 不存在的页面必须返回 ok=false，而不是空内容。
	if _, ok, _ := man.Page("en", "does-not-exist"); ok {
		t.Error("missing page reported as found")
	}

	if _, ok, _ := man.Page("en", "../escape"); ok {
		t.Error("path traversal in page name must be rejected")
	}
}

// TestManPageStartsWithTitle 确保约定「首行 # 名称 — 摘要」没被破坏。
func TestManPageStartsWithTitle(t *testing.T) {
	for _, lang := range []string{"en", "zh-CN"} {
		for _, name := range man.Names(lang) {
			content, ok, _ := man.Page(lang, name)
			if !ok {
				t.Errorf("%s/%s unreadable", lang, name)

				continue
			}

			first := strings.SplitN(content, "\n", 2)[0]
			if !strings.HasPrefix(first, "# ") {
				t.Errorf("%s/%s: first line must be a markdown H1, got %q", lang, name, first)
			}
		}
	}
}

// TestManFallbackToEnglish 中文缺失时回落英文，并明确告知未本地化。
func TestManFallbackToEnglish(t *testing.T) {
	_ = i18n.EN

	content, ok, localized := man.Page("zh-CN", "serve")
	if !ok {
		t.Fatal("serve page missing")
	}

	if content == "" {
		t.Fatal("empty page content")
	}

	if !localized {
		t.Error("serve page should be localized in zh-CN")
	}

	// 构造一个只存在于英文的页面名是不现实的（两边目录一致），
	// 这里验证未知语言回落到英文目录，以及 zh / zh_CN 简写能命中中文页。
	content, ok, _ = man.Page("fr-FR", "serve")
	if !ok || content == "" {
		t.Error("unknown language must fall back to English pages")
	}

	content, ok, localized = man.Page("zh", "serve")
	if !ok || !localized || !strings.Contains(content, "控制台") {
		t.Errorf("man.Page(zh, serve) should return Chinese manual page")
	}
}
