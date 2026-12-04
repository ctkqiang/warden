// Package man 提供编进二进制的中英双语离线手册。
//
// 用 embed + Markdown 而不是 roff：输出直接进终端，Markdown 的标题/列表
// 在纯文本里可读性更好，也省掉一层格式解析；同时中英各一份目录，
// `warden man serve --lang zh-CN` 拿到的就是中文页，不依赖系统 man。
package man

import (
	"embed"
	"sort"
	"strings"

	"github.com/ctkqiang/warden/internal/i18n"
)

//go:embed pages/en/*.md pages/zh-CN/*.md
var pages embed.FS

// Entry 是一个手册页的索引项。
type Entry struct {
	Name    string
	Summary string
}

// normalizeLang 把外部传入的语言标签归一化（如 "zh" / "zh_CN" -> "zh-CN"），
// 未知标签回落英文。
func normalizeLang(lang string) i18n.Lang {
	if parsed, ok := i18n.Parse(lang); ok {
		return parsed
	}

	return i18n.EN
}

// baseDir 把语言映射到嵌入目录；未知语言回落英文。
//
// 不带尾斜杠：fs.ReadDir 要求路径通过 fs.ValidPath，结尾的 "/" 会让它
// 返回错误，表现为「man <page> 能读、man --list 却是空」这种诡异现象。
func baseDir(lang string) string {
	if normalizeLang(lang) == i18n.ZH {
		return "pages/zh-CN"
	}

	return "pages/en"
}

// Page 返回指定语言的手册页正文。
//
// localized=false 表示该页没有对应语言版本、已回落到英文——
// CLI 用这个标志提示「该页面仅有英文版」，而不是假装翻译过。
func Page(lang string, name string) (content string, ok bool, localized bool) {
	name = strings.TrimSpace(strings.TrimSuffix(name, ".md"))
	if name == "" || strings.ContainsAny(name, `/\`) {
		return "", false, false
	}

	normalized := normalizeLang(lang)

	raw, err := pages.ReadFile(baseDir(string(normalized)) + "/" + name + ".md")
	if err == nil {
		return strings.TrimSpace(string(raw)), true, true
	}

	if normalized != i18n.ZH {
		return "", false, false
	}

	raw, err = pages.ReadFile(baseDir("en") + "/" + name + ".md")
	if err != nil {
		return "", false, false
	}

	return strings.TrimSpace(string(raw)), true, false
}

// Pages 返回某语言的全部页面索引（按文件名排序）。
func Pages(lang string) []Entry {
	normalized := normalizeLang(lang)

	entries, err := pages.ReadDir(baseDir(string(normalized)))
	if err != nil {
		if normalized == i18n.ZH {
			return Pages("en")
		}

		return nil
	}

	index := make([]Entry, 0, len(entries))

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}

		name := strings.TrimSuffix(entry.Name(), ".md")
		content, ok, _ := Page(lang, name)
		if !ok {
			continue
		}

		index = append(index, Entry{Name: name, Summary: summary(content)})
	}

	sort.Slice(index, func(left, right int) bool {
		return index[left].Name < index[right].Name
	})

	return index
}

// Names 返回页面名列表。
func Names(lang string) []string {
	entries := Pages(lang)
	names := make([]string, 0, len(entries))

	for _, entry := range entries {
		names = append(names, entry.Name)
	}

	return names
}

// Has 判断页面是否存在。
func Has(lang string, name string) bool {
	_, ok, _ := Page(lang, name)

	return ok
}

// summary 取首行「# 名称 — 摘要」横线之后的部分。
func summary(content string) string {
	line := strings.SplitN(content, "\n", 2)[0]
	line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
	line = strings.TrimSpace(line)

	for _, separator := range []string{"—", "-", "—", "·"} {
		if index := strings.Index(line, separator); index >= 0 {
			return strings.TrimSpace(line[index+len(separator):])
		}
	}

	return line
}
