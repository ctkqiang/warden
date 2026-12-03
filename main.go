// 根包入口：让下面的安装路径也能直接得到 warden 二进制——
//
//	go install github.com/ctkqiang/warden@latest
//
// 与 cmd/warden 共用 internal/app 的注册与启动逻辑。
package main

import "github.com/ctkqiang/warden/internal/app"

func main() {
	app.Run()
}
