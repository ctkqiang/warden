package utilities

import (
	"strings"
)

// 布局层：把「终端有多宽」与「文字怎么摆」从输出逻辑里抽出来。
//
// 同一个二进制会被塞进 40 列的 Termux 竖屏、80 列的经典终端、200 列的
// 分屏 iTerm，也会被 `| tee` 到文件。硬编码缩进在窄屏上折行错位，在管道里
// 又会被无谓截断。这里统一给出：
//
//	ContentWidth()  真实可用列数（0 = 未知，通常是管道）
//	SizeNow()       三档断点：compact / normal / wide
//	Wrap/Ellipsis   按显示宽（CJK=2）折行与中间截断
//
// 约定：宽度未知时不做截断也不强制折行，保证重定向到文件的数据完整。

const (
	// sizeCompact 以下按单列排版：一行只放标签，值/描述换行。
	sizeCompact = 64
	// sizeWide 以上才启用最宽松的排版。
	sizeWide = 100
	// fallbackWidth 是装饰性元素的默认预算。
	fallbackWidth = 80
	// minUsefulWidth 以下的 COLUMNS 视为无效输入（很多脚本乱设）。
	minUsefulWidth = 20
)

// Size 是排版断点。
type Size int

const (
	SizeCompact Size = iota
	SizeNormal
	SizeWide
)

// ContentWidth 返回真实可用列数：
//  1. COLUMNS 环境变量（最权威：用户/CI 显式指定）
//  2. 终端 ioctl 查询结果
//  3. 0 —— 未知，调用方不应截断
func ContentWidth() int {
	if raw, ok := EnvInt("COLUMNS"); ok && raw >= minUsefulWidth {
		return raw
	}

	return terminalWidth()
}

// LayoutWidth 返回排版预算：宽度未知时用 80 兜底，只用于装饰性对齐。
func LayoutWidth() int {
	if width := ContentWidth(); width > 0 {
		return width
	}

	return fallbackWidth
}

// SizeNow 返回当前断点。宽度未知时按 normal 处理。
func SizeNow() Size {
	width := ContentWidth()

	switch {
	case width <= 0:
		return SizeNormal
	case width < sizeCompact:
		return SizeCompact
	case width < sizeWide:
		return SizeNormal
	default:
		return SizeWide
	}
}

// Width 返回字符串的终端显示宽：ANSI 不计宽，CJK/全角按 2 列。
func Width(text string) int {
	width := 0

	for _, char := range StripANSI(text) {
		width += runeWidth(char)
	}

	return width
}

// runeWidth 判断单个字符的显示宽。范围表参照 Unicode East Asian Width 的
// Wide/Fullwidth 主要区段；emoji 仅覆盖常见区间，够用于表格对齐。
func runeWidth(char rune) int {
	switch {
	case char == 0:
		return 0
	case char < 0x20:
		return 0
	case char < 0x1100:
		return 1
	case char <= 0x115F:
		return 2
	case char == 0x2329 || char == 0x232A:
		return 2
	case char >= 0x2E80 && char <= 0x303E:
		return 2
	case char >= 0x3041 && char <= 0x33FF:
		return 2
	case char >= 0x3400 && char <= 0x4DBF:
		return 2
	case char >= 0x4E00 && char <= 0x9FFF:
		return 2
	case char >= 0xA000 && char <= 0xA4CF:
		return 2
	case char >= 0xA960 && char <= 0xA97F:
		return 2
	case char >= 0xAC00 && char <= 0xD7A3:
		return 2
	case char >= 0xF900 && char <= 0xFAFF:
		return 2
	case char >= 0xFE10 && char <= 0xFE19:
		return 2
	case char >= 0xFE30 && char <= 0xFE6F:
		return 2
	case char >= 0xFF00 && char <= 0xFF60:
		return 2
	case char >= 0xFFE0 && char <= 0xFFE6:
		return 2
	case char >= 0x1F300 && char <= 0x1F64F:
		return 2
	case char >= 0x1F900 && char <= 0x1F9FF:
		return 2
	case char >= 0x20000 && char <= 0x3FFFD:
		return 2
	default:
		return 1
	}
}

// StripANSI 去掉 ANSI 转义序列（只用于计算显示宽）。
func StripANSI(text string) string {
	if !strings.Contains(text, "\x1b[") {
		return text
	}

	var builder strings.Builder

	runes := []rune(text)

	for index := 0; index < len(runes); index++ {
		if runes[index] != 0x1b || index+1 >= len(runes) || runes[index+1] != '[' {
			builder.WriteRune(runes[index])

			continue
		}

		index += 2
		for index < len(runes) && !(runes[index] >= 'a' && runes[index] <= 'z') {
			index++
		}
	}

	return builder.String()
}

// Ellipsis 按显示宽从中间截断，形如 "http://evil…/gate.php"。
//
// 为什么从中间截：URL、域名、路径的有效信息在两端——截尾会丢路径，
// 截头会丢 scheme/host。中间省略同时保住「这是什么」与「指向哪」。
func Ellipsis(text string, limit int) string {
	if limit <= 0 || Width(text) <= limit {
		return text
	}

	plain := text

	if limit <= 1 {
		return "…"
	}

	budget := limit - 1
	headBudget := budget / 2
	tailBudget := budget - headBudget

	return takeWidth(plain, headBudget) + "…" + takeTailWidth(plain, tailBudget)
}

// PadRight 用空格补齐到给定显示宽；已超宽时原样返回。
func PadRight(text string, width int) string {
	padding := width - Width(text)
	if padding <= 0 {
		return text
	}

	return text + strings.Repeat(" ", padding)
}

// PadLeft 左补空格，用于右对齐的数字列。
func PadLeft(text string, width int) string {
	padding := width - Width(text)
	if padding <= 0 {
		return text
	}

	return strings.Repeat(" ", padding) + text
}

// Wrap 按显示宽折行，返回每行内容（不含缩进）。
//
// 规则：优先在空格处断行；单个词超限时按显示宽硬切（长 URL 的典型情况）；
// 保留原有换行。
func Wrap(text string, limit int) []string {
	if limit <= 0 {
		return []string{text}
	}

	lines := make([]string, 0, 2)

	for _, paragraph := range strings.Split(text, "\n") {
		var current strings.Builder

		flush := func() {
			if current.Len() > 0 {
				lines = append(lines, current.String())
				current.Reset()
			}
		}

		for _, word := range strings.Fields(paragraph) {
			wordWidth := Width(word)

			if wordWidth > limit {
				flush()
				lines = append(lines, hardWrap(word, limit)...)

				continue
			}

			if current.Len() == 0 {
				current.WriteString(word)

				continue
			}

			if Width(current.String())+1+wordWidth > limit {
				flush()
				current.WriteString(word)

				continue
			}

			current.WriteString(" ")
			current.WriteString(word)
		}

		flush()

		if strings.TrimSpace(paragraph) == "" {
			lines = append(lines, "")
		}
	}

	return lines
}

// Indent 给多行文本统一加前缀，用于折行后的悬挂缩进。
func Indent(lines []string, prefix string) []string {
	out := make([]string, 0, len(lines))

	for _, line := range lines {
		if line == "" {
			out = append(out, line)

			continue
		}

		out = append(out, prefix+line)
	}

	return out
}

// takeWidth 从头取不超过 limit 显示宽的文本。
func takeWidth(text string, limit int) string {
	width := 0
	end := 0

	for index, char := range text {
		charWidth := runeWidth(char)
		if width+charWidth > limit {
			return text[:index]
		}

		width += charWidth
		end = index + len(string(char))
	}

	return text[:end]
}

// takeTailWidth 从尾取不超过 limit 显示宽的文本。
func takeTailWidth(text string, limit int) string {
	runes := []rune(text)
	width := 0
	start := len(runes)

	for index := len(runes) - 1; index >= 0; index-- {
		charWidth := runeWidth(runes[index])
		if width+charWidth > limit {
			break
		}

		width += charWidth
		start = index
	}

	return string(runes[start:])
}

// hardWrap 把超长单词按显示宽切开，避免窄屏上撑破布局。
func hardWrap(word string, limit int) []string {
	lines := make([]string, 0, 2)
	current := make([]rune, 0, limit)
	width := 0

	for _, char := range word {
		charWidth := runeWidth(char)
		if width+charWidth > limit && len(current) > 0 {
			lines = append(lines, string(current))
			current = current[:0]
			width = 0
		}

		current = append(current, char)
		width += charWidth
	}

	if len(current) > 0 {
		lines = append(lines, string(current))
	}

	return lines
}
