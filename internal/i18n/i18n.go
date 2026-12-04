// Package i18n 提供进程内中英双语目录与跨平台系统区域检测。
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
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/ctkqiang/warden/internal/constants"
)

// Lang 是受支持的语言标签。
type Lang string

const (
	EN Lang = "en"
	ZH Lang = "zh-CN"
)

var (
	osLocaleProviderMu sync.RWMutex
	osLocaleProvider   = detectOSLocale
)

// SetOSLocaleProvider 允许测试替换操作系统级区域探测器，返回恢复函数。
func SetOSLocaleProvider(provider func() string) func() {
	osLocaleProviderMu.Lock()
	previous := osLocaleProvider
	if provider == nil {
		osLocaleProvider = detectOSLocale
	} else {
		osLocaleProvider = provider
	}
	osLocaleProviderMu.Unlock()

	return func() {
		osLocaleProviderMu.Lock()
		osLocaleProvider = previous
		osLocaleProviderMu.Unlock()
	}
}

// osLocale 读取操作系统原生区域设置。
func osLocale() string {
	osLocaleProviderMu.RLock()
	provider := osLocaleProvider
	osLocaleProviderMu.RUnlock()

	if provider == nil {
		return ""
	}

	return strings.TrimSpace(provider())
}

// Supported 返回受支持的语言（帮助与 UI 的语言切换项顺序）。
func Supported() []Lang {
	return []Lang{EN, ZH}
}

// IsAuto 判断配置或参数是否为自动检测模式。
func IsAuto(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "auto")
}

// Parse 把用户输入/环境变量归一化成受支持的语言。
// 返回 ok=false 表示无法识别，调用方应继续用默认值。
func Parse(raw string) (Lang, bool) {
	value := normalizeLocaleToken(raw)
	if value == "" || value == "auto" {
		return "", false
	}

	switch {
	case value == "zh", strings.HasPrefix(value, "zh-"), value == "cn", value == "chinese":
		return ZH, true
	case value == "en", strings.HasPrefix(value, "en-"), value == "english":
		return EN, true
	default:
		return "", false
	}
}

// normalizeLocaleToken 去除编码后缀（.UTF-8）与修饰符（@hans/@euro），统一为小写连字符形式。
func normalizeLocaleToken(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.ReplaceAll(value, "_", "-")

	if index := strings.IndexByte(value, '@'); index >= 0 {
		value = value[:index]
	}

	if index := strings.IndexByte(value, '.'); index >= 0 {
		value = value[:index]
	}

	return strings.TrimSpace(value)
}

// isPOSIXLocale 判断是否为显式 POSIX/C 英文区域（如 C、POSIX、C.UTF-8）。
func isPOSIXLocale(raw string) bool {
	token := normalizeLocaleToken(raw)

	return token == "c" || token == "posix"
}

// isBareEncoding 判断是否为不含语言代码的纯编码标记（例如 macOS 终端常见的 LANG=UTF-8）。
func isBareEncoding(raw string) bool {
	token := strings.ToLower(strings.TrimSpace(raw))

	return token == "" || token == "utf-8" || token == "utf8"
}

// resolveLocaleList 解析单个区域或冒号分隔的偏好列表（如 LANGUAGE="ja_JP:zh_CN:en_US"）。
func resolveLocaleList(raw string) (Lang, bool) {
	for _, entry := range strings.Split(raw, ":") {
		entry = strings.TrimSpace(entry)
		if isBareEncoding(entry) {
			continue
		}

		if isPOSIXLocale(entry) {
			return EN, true
		}

		if lang, ok := Parse(entry); ok {
			return lang, true
		}
	}

	return "", false
}

// ParseAcceptLanguage 按 RFC 9110 权重（q=）解析 HTTP Accept-Language 请求头。
func ParseAcceptLanguage(header string) (Lang, bool) {
	if strings.TrimSpace(header) == "" {
		return "", false
	}

	type weightedCandidate struct {
		tag   string
		q     float64
		order int
	}

	parts := strings.Split(header, ",")
	candidates := make([]weightedCandidate, 0, len(parts))

	for index, part := range parts {
		segments := strings.Split(part, ";")
		tag := strings.TrimSpace(segments[0])
		if tag == "" {
			continue
		}

		weight := 1.0
		validWeight := true

		for _, param := range segments[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "q") {
				continue
			}

			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || parsed < 0 || parsed > 1 {
				validWeight = false

				break
			}

			weight = parsed
		}

		if !validWeight || weight <= 0 {
			continue
		}

		candidates = append(candidates, weightedCandidate{
			tag:   tag,
			q:     weight,
			order: index,
		})
	}

	sort.SliceStable(candidates, func(left, right int) bool {
		if candidates[left].q == candidates[right].q {
			return candidates[left].order < candidates[right].order
		}

		return candidates[left].q > candidates[right].q
	})

	for _, candidate := range candidates {
		if lang, ok := Parse(candidate.tag); ok {
			return lang, true
		}
	}

	return "", false
}

// LocaleEnv 返回当前环境变量里的语言设置（按 LC_ALL > LC_MESSAGES > LANG > LANGUAGE）。
func LocaleEnv() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}

	return ""
}

// SystemLocale 返回当前检测到的用户系统区域（环境变量优先，缺省时回落操作系统原生设置）。
// 用于 doctor 诊断与 /api/config 展示。
func SystemLocale() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"} {
		value := strings.TrimSpace(os.Getenv(key))
		if !isBareEncoding(value) {
			return value
		}
	}

	if detected := osLocale(); detected != "" {
		return detected
	}

	return LocaleEnv()
}

// ResolveSystem 从系统环境变量与操作系统原生区域设置解析语言（不读 WARDEN_LANG）。
func ResolveSystem() Lang {
	envSpecified := false

	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		value := strings.TrimSpace(os.Getenv(key))
		if isBareEncoding(value) {
			continue
		}

		envSpecified = true

		if isPOSIXLocale(value) {
			return EN
		}

		if lang, ok := Parse(value); ok {
			return lang
		}

		// 若环境变量指明了其他不受支持的语言（如 fr_FR），继续检查 LANGUAGE 偏好列表。
		break
	}

	if languageList := strings.TrimSpace(os.Getenv("LANGUAGE")); languageList != "" {
		envSpecified = true

		if lang, ok := resolveLocaleList(languageList); ok {
			return lang
		}
	}

	if !envSpecified {
		if detected := osLocale(); detected != "" {
			if lang, ok := resolveLocaleList(detected); ok {
				return lang
			}
		}
	}

	return EN
}

// Resolve 按优先级决定界面语言：
//  1. 显式参数（--lang 或 config.language，值为 auto 时跳过）
//  2. WARDEN_LANG 环境变量（值为 auto 时跳过）
//  3. LC_ALL / LC_MESSAGES / LANG / LANGUAGE（支持冒号分隔列表）
//  4. 操作系统原生用户区域（Windows GetUserDefaultLocaleName / macOS AppleLanguages / Linux locale.conf）
//  5. 英文
func Resolve(explicit string) Lang {
	if explicit != "" && !IsAuto(explicit) {
		if lang, ok := Parse(explicit); ok {
			return lang
		}
	}

	if value := strings.TrimSpace(os.Getenv(constants.ENV_LANG)); value != "" && !IsAuto(value) {
		if lang, ok := Parse(value); ok {
			return lang
		}
	}

	return ResolveSystem()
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
