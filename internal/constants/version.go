package constants

import "runtime/debug"

// BuildVersion 由构建时经 ldflags 注入：
//
//	go build -ldflags "-X github.com/ctkqiang/warden/internal/constants.BuildVersion=v1.0.0"
//
// 留空则回落到 debug.ReadBuildInfo：`go install pkg@version` 构建的二进制
// 拿不到 ldflags，版本号只存在于 BuildInfo 里，是唯一可靠的来源。
var BuildVersion = ""

// EffectiveVersion 返回可展示的版本号，优先级：
// ldflags 注入值 > go install 记录的模块版本 > "dev"。
// "(devel)" 是本地 go build 的占位值，不代表任何发布版本。
func EffectiveVersion() string {
	if BuildVersion != "" {
		return BuildVersion
	}

	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}

	return "dev"
}
