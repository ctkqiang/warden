// warden 是命令行入口。真正的注册与启动逻辑在 internal/app，
// 这里只多一步清屏，让 banner 从干净页面开始（非交互场景自动跳过）。
package main

import (
	"github.com/ctkqiang/warden/internal/app"
	"github.com/ctkqiang/warden/internal/utilities"
)

func main() {
	utilities.ClearScreen()
	app.Run()
}
