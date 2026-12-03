package utilities

import (
	"fmt"
	"os"
	"strings"
)

// ClearScreen 在交互终端上清屏，让 banner 从干净页面开始。
//
// 非交互场景（管道、重定向、CI、systemd）必须跳过：把 ANSI 写进日志
// 或机器可读输出是典型的「工具看起来坏了」的原因。TERM=dumb 也跳过。
func ClearScreen() {
	if !InteractiveOutput() {
		return
	}

	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return
	}

	fmt.Fprint(os.Stdout, "\x1b[2J\x1b[H")
}
