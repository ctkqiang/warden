package utilities

import (
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
)

// 输出原语：小节标题 / 分隔线 / 键值块 / 表格。
//
// 三种宽度形态都要能看：
//
//	wide   (>=100) 完整表格
//	normal (64..99) 表格，列宽按内容收缩
//	compact(<64)   单列堆叠：标签一行、值换行缩进（Termux 竖屏）
//
// 所有排版只依赖 ContentWidth()；宽度未知（管道/重定向）时不做裁剪，
// 保证落盘数据完整。

// Heading 输出小节标题：左侧竖条 + 标题 + 暗灰说明。
func Heading(title string, note string) {
	Println()

	bar := Cyan("│")
	label := Bold(title)

	if note != "" && SizeNow() == SizeCompact {
		Printf("%s %s\n", bar, label)
		Printf("  %s\n", Dim(note))

		return
	}

	if note == "" {
		Printf("%s %s\n", bar, label)

		return
	}

	Printf("%s %s %s\n", bar, label, Dim(note))
}

// Rule 输出一条暗灰分隔线，宽度随终端收缩（20..100）。
func Rule() {
	width := LayoutWidth()
	if width > 100 {
		width = 100
	}

	if width < 20 {
		width = 20
	}

	Println(Dim(strings.Repeat("─", width)))
}

// KeyValue 是键值块的一行。
type KeyValue struct {
	Key   string
	Value string
}

// Block 输出「标签 : 值」块。
//
// normal/wide：冒号对齐成两列，值过长时在值列内折行（悬挂缩进）；
// compact：标签一行、值缩进换行。
func Block(pairs []KeyValue, indent int) {
	if len(pairs) == 0 {
		return
	}

	prefix := strings.Repeat(" ", indent)

	labelWidth := 0

	for _, pair := range pairs {
		if width := Width(pair.Key); width > labelWidth {
			labelWidth = width
		}
	}

	contentWidth := ContentWidth()
	compact := SizeNow() == SizeCompact

	for _, pair := range pairs {
		value := pair.Value
		if value == "" {
			value = "—"
		}

		if compact {
			Printf("%s%s\n", prefix, Dim(pair.Key))
			Printf("%s  %s\n", prefix, value)

			continue
		}

		padding := strings.Repeat(" ", labelWidth-Width(pair.Key))

		valueBudget := 0
		if contentWidth > 0 {
			valueBudget = contentWidth - indent - labelWidth - 3
		}

		if valueBudget > 0 && Width(value) > valueBudget {
			lines := Wrap(value, valueBudget)

			Printf("%s%s%s : %s\n", prefix, Dim(pair.Key), padding, lines[0])

			valueIndent := prefix + strings.Repeat(" ", labelWidth+3)
			for _, line := range lines[1:] {
				Printf("%s%s\n", valueIndent, line)
			}

			continue
		}

		Printf("%s%s%s : %s\n", prefix, Dim(pair.Key), padding, value)
	}
}

// KeyValues 是 Block 的默认缩进版本。
func KeyValues(pairs []KeyValue) {
	Block(pairs, 2)
}

// Column 定义表格一列。Color 为 nil 表示不着色。
type Column[T any] struct {
	Header     string
	Value      func(T) string
	Color      func(string) string
	AlignRight bool
}

// tableMaxColumnWidth 限制单列宽，避免一个超长 URL 把整张表挤到折行。
const tableMaxColumnWidth = 56

// Table 渲染表格；窄屏或超出可用宽度时自动退化为逐行堆叠。
func Table[T any](columns []Column[T], rows []T) {
	if len(columns) == 0 {
		return
	}

	if len(rows) == 0 {
		Println(Dim("  —"))

		return
	}

	widths := make([]int, len(columns))
	for index, column := range columns {
		widths[index] = Width(column.Header)
	}

	for _, row := range rows {
		for index, column := range columns {
			cell := column.Value(row)

			width := Width(cell)
			if width > tableMaxColumnWidth {
				width = tableMaxColumnWidth
			}

			if width > widths[index] {
				widths[index] = width
			}
		}
	}

	total := 0
	for _, width := range widths {
		total += width + 3
	}

	contentWidth := ContentWidth()
	if SizeNow() == SizeCompact || (contentWidth > 0 && total-3 > contentWidth) {
		stackedTable(columns, rows)

		return
	}

	// 表头：暗灰 + 下划线，让数据行更突出。
	var header strings.Builder

	for index, column := range columns {
		header.WriteString("  ")
		header.WriteString(padCell(column.Header, widths[index], column.AlignRight, false))
	}

	Println(Dim(header.String()))

	var divider strings.Builder

	for index := range columns {
		divider.WriteString("  ")
		divider.WriteString(strings.Repeat("─", widths[index]))
	}

	Println(Dim(divider.String()))

	for _, row := range rows {
		var line strings.Builder

		for index, column := range columns {
			cell := column.Value(row)
			if Width(cell) > widths[index] {
				cell = Ellipsis(cell, widths[index])
			}

			if column.Color != nil {
				cell = column.Color(cell)
			}

			line.WriteString("  ")
			line.WriteString(padCell(cell, widths[index], column.AlignRight, column.Color != nil))
		}

		Println(line.String())
	}
}

// padCell 按显示宽补齐；含 ANSI 的单元格用显示宽计算，避免颜色码被当字符。
func padCell(cell string, width int, alignRight bool, hasColor bool) string {
	if hasColor {
		plainWidth := Width(cell)
		if alignRight {
			return strings.Repeat(" ", maxInt(width-plainWidth, 0)) + cell
		}

		return cell + strings.Repeat(" ", maxInt(width-plainWidth, 0))
	}

	if alignRight {
		return PadLeft(cell, width)
	}

	return PadRight(cell, width)
}

// stackedTable 是窄屏形态：每行折叠成「表头 : 值」，适合手机竖屏。
func stackedTable[T any](columns []Column[T], rows []T) {
	labelWidth := 0
	for _, column := range columns {
		if width := Width(column.Header); width > labelWidth {
			labelWidth = width
		}
	}

	for rowIndex, row := range rows {
		if rowIndex > 0 {
			Blank()
		}

		for _, column := range columns {
			value := column.Value(row)

			if column.Color != nil {
				value = column.Color(value)
			}

			padding := strings.Repeat(" ", labelWidth-Width(column.Header))
			Printf("  %s%s : %s\n", Dim(column.Header), padding, value)
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}

	return b
}

// StatusPaint 按语义给状态文本上色，供表格与提示行复用：
// ok/healthy -> 绿，warn/pattern -> 黄，error/critical -> 红，其余 -> 青。
func StatusPaint(text string, level string) string {
	switch strings.ToLower(level) {
	case "ok", "healthy", "success", "clean", "exact":
		return Green(text)
	case "warn", "warning", "pattern", "medium", "not_modified", "unconfigured":
		return Yellow(text)
	case "error", "critical", "failed", "high", "invalid":
		return Red(text)
	case "info", "low", "pending", "disabled", "running":
		return Cyan(text)
	default:
		return Dim(text)
	}
}

// Icon 返回状态符号。颜色关闭时仍然是可读的纯 ASCII，方便日志。
func Icon(level string) string {
	switch strings.ToLower(level) {
	case "ok", "healthy", "success", "clean":
		return Paint("✓", constants.ColorGreen)
	case "warn", "warning", "pattern", "medium":
		return Paint("!", constants.ColorYellow)
	case "error", "critical", "failed", "high":
		return Paint("✗", constants.ColorRed)
	case "running", "pending":
		return Paint("·", constants.ColorCyan)
	default:
		return Paint("·", constants.ColorDim)
	}
}
