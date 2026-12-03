package utilities

import (
	"os"

	"github.com/ctkqiang/warden/internal/constants"
)

// 颜色开关集中在这里判定，避免每个输出函数各查一次环境变量。
//
// 约定（与 no-color.org 一致）：
//   - NO_COLOR 任意非空值 => 关闭；
//   - stdout 不是终端（管道/重定向/CI）=> 关闭，落盘内容不带转义序列；
//   - FORCE_COLOR / CLICOLOR_FORCE => 强制开启（`warden stats | less -R` 场景）。
func ColorEnabled() bool {
	// 捕获输出（测试）时绝不上色，避免 ANSI 混进断言文本。
	if OutputCaptured() {
		return false
	}

	if os.Getenv(constants.ENV_NO_COLOR) != "" {
		return false
	}

	if os.Getenv(constants.ENV_FORCE_COLOR) != "" || os.Getenv("CLICOLOR_FORCE") != "" {
		return true
	}

	return IsTerminal(os.Stdout)
}

// InteractiveOutput 判断是否值得输出装饰性内容（banner、分隔线）。
//
// 与 ColorEnabled 的区别：NO_COLOR 只要求「不上色」，并不等于「不要 banner」。
// 交互终端上即便关掉颜色，也应打印纯文本 banner。
func InteractiveOutput() bool {
	if OutputCaptured() {
		return false
	}

	if os.Getenv(constants.ENV_FORCE_COLOR) != "" || os.Getenv("CLICOLOR_FORCE") != "" {
		return true
	}

	return IsTerminal(os.Stdout)
}

// Paint 给文本上色；颜色关闭或 color 为空时原样返回。
// 统一入口的价值：调用方不再手写转义序列，NO_COLOR 场景不会漏掉颜色码。
func Paint(text string, color string) string {
	if !ColorEnabled() || color == "" {
		return text
	}

	return color + text + constants.ColorReset
}

// 语义化着色快捷方式。
func Dim(text string) string     { return Paint(text, constants.ColorDim) }
func Bold(text string) string    { return Paint(text, constants.ColorBold) }
func Green(text string) string   { return Paint(text, constants.ColorGreen) }
func Cyan(text string) string    { return Paint(text, constants.ColorCyan) }
func Yellow(text string) string  { return Paint(text, constants.ColorYellow) }
func Red(text string) string     { return Paint(text, constants.ColorRed) }
func Magenta(text string) string { return Paint(text, constants.ColorMagenta) }
func Gray(text string) string    { return Paint(text, constants.ColorGray) }
func Blue(text string) string    { return Paint(text, constants.ColorBlue) }
