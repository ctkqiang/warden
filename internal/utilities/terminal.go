package utilities

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// IsTerminal 判断 w 是否连着交互终端。
func IsTerminal(file *os.File) bool {
	return term.IsTerminal(int(file.Fd()))
}

// StdinIsTerminal 用于确认「能不能安全地等用户输入」：
// 被 systemd / 管道调用时确认框必须自动拒绝，否则进程会挂死。
func StdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// terminalWidth 读取终端列数；失败返回 0（未知）。
func terminalWidth() int {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		return 0
	}

	return width
}

// EnvInt 读取一个正整数环境变量，供 WARDEN_COLUMNS 之类的调试开关复用。
func EnvInt(name string) (int, bool) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, false
	}

	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, false
	}

	return value, true
}
