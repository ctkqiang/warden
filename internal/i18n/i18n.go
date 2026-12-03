// Package i18n 提供进程内中英双语目录。
//
// 为什么不用 golang.org/x/text/message：本项目的文案边界很清晰——CLI 输出、
// REST 错误、手册页各是一批短句，没有复数/性别/语序变化，一张 map 足够；
// 引入 message 包会带来一整套 locale 文件与额外依赖，收益不抵成本。
//
// 约定：目录里每个 key 必须两种语言都有（tests/i18n_test.go 会断言），
// 缺失时回落英文、再回落 key 本身，绝不 panic——运维工具宁可显示 key，
// 也不能因为一句翻译缺失把主流程打断。
package i18n

import (
	"fmt"
	"os"
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
)

// Lang 是受支持的语言标签。
type Lang string

const (
	EN Lang = "en"
	ZH Lang = "zh-CN"
)

// Supported 返回受支持的语言（帮助与 UI 的语言切换项顺序）。
func Supported() []Lang {
	return []Lang{EN, ZH}
}

// Parse 把用户输入/环境变量归一化成受支持的语言。
// 返回 ok=false 表示无法识别，调用方应继续用默认值。
func Parse(raw string) (Lang, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.ReplaceAll(value, "_", "-")

	// 去掉 ".UTF-8" 这类编码后缀与 "zh-hans-cn" 的 script 段。
	if index := strings.IndexByte(value, '.'); index >= 0 {
		value = value[:index]
	}

	if value == "" || value == "auto" {
		return "", false
	}

	switch {
	case value == "zh", strings.HasPrefix(value, "zh-"), value == "cn":
		return ZH, true
	case strings.HasPrefix(value, "en"):
		return EN, true
	default:
		return "", false
	}
}

// LocaleEnv 返回当前系统的语言环境（用于 `auto` 解析与 doctor 展示）。
func LocaleEnv() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}

	return ""
}

// Resolve 按优先级决定界面语言：
//  1. 显式参数（--lang 或 config.language，值为 auto 时跳过）
//  2. WARDEN_LANG 环境变量
//  3. LC_ALL / LC_MESSAGES / LANG
//  4. 英文
func Resolve(explicit string) Lang {
	if explicit != "" && !strings.EqualFold(strings.TrimSpace(explicit), "auto") {
		if lang, ok := Parse(explicit); ok {
			return lang
		}
	}

	if value := os.Getenv(constants.ENV_LANG); value != "" {
		if lang, ok := Parse(value); ok {
			return lang
		}
	}

	if lang, ok := Parse(LocaleEnv()); ok {
		return lang
	}

	return EN
}

// T 返回 key 的本地化文本；args 非空时按 fmt 语义填充。
func T(lang Lang, key string, args ...any) string {
	format := Lookup(lang, key)

	if len(args) == 0 {
		return format
	}

	return fmt.Sprintf(format, args...)
}

// Lookup 只做目录查找：当前语言 -> 英文 -> key。
func Lookup(lang Lang, key string) string {
	if catalog := catalogFor(lang); catalog != nil {
		if format, ok := catalog[key]; ok {
			return format
		}
	}

	if format, ok := catalogs[EN][key]; ok {
		return format
	}

	return key
}

// Has 判断某语言目录是否包含 key（测试与 UI 覆盖检查用）。
func Has(lang Lang, key string) bool {
	catalog := catalogFor(lang)
	if catalog == nil {
		return false
	}

	_, ok := catalog[key]

	return ok
}

// Keys 返回某语言目录的全部 key（排序由调用方决定）。
func Keys(lang Lang) []string {
	catalog := catalogFor(lang)
	if catalog == nil {
		return nil
	}

	keys := make([]string, 0, len(catalog))
	for key := range catalog {
		keys = append(keys, key)
	}

	return keys
}

// catalogFor 把语言标签映射到目录；未知标签回落英文目录。
func catalogFor(lang Lang) map[string]string {
	switch lang {
	case ZH:
		return catalogs[ZH]
	case EN:
		return catalogs[EN]
	default:
		return catalogs[EN]
	}
}

// catalogs 是唯一目录表；新增语言只需要在这里加一项 + 一个 catalog 文件。
var catalogs = map[Lang]map[string]string{
	EN: catalogEN,
	ZH: catalogZH,
}
