// Package version 从 Go 构建信息里提取版本、提交号与构建时间。
//
// `go install pkg@v1.2.3` 构建的二进制没有 ldflags，模块版本只存在于
// debug.ReadBuildInfo；发布流水线则用 -X 注入 constants.BuildVersion。
// 两条路径都要能回答「我装的是哪个版本」，否则升级排查无从谈起。
package version

import (
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// NormalizeSemver 把 "v1.2.3" / "1.2.3-rc1" 归一化为 "1.2.3"。
//
// ok=false 表示这不是一个发布版本：本地构建注入的 "dev"、git describe
// 得到的 "fda5819-dirty"、Go 生成的 v0.0.0-<时间>-<提交> 伪版本都属于
// 「知道是哪个提交，但没有版本号」，不应该伪装成 v0.0.0。
func NormalizeSemver(raw string) (string, bool) {
	value := strings.TrimPrefix(strings.TrimSpace(raw), "v")

	if value == "" || IsPseudoVersion(raw) {
		return "", false
	}

	if index := strings.IndexAny(value, "-+"); index >= 0 {
		value = value[:index]
	}

	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return "", false
	}

	for _, part := range parts {
		if _, err := strconv.Atoi(part); err != nil {
			return "", false
		}
	}

	return strings.Join(parts, "."), true
}

// Source 返回版本号的来源，供 version 命令展示「该怎么升级」。
func Source(buildVersion string) string {
	// 只有发布流水线注入的语义化版本才算 release；直接把 "dev" 或
	// git describe 的输出当成发布版本会给出错误的升级建议。
	if _, ok := NormalizeSemver(buildVersion); ok {
		return "release"
	}

	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		if _, normalized := NormalizeSemver(info.Main.Version); normalized {
			return "go-install"
		}
	}

	return "source"
}

// IsPseudoVersion 判断是否为 Go 的 VCS 伪版本（v0.0.0-<时间>-<提交>）。
func IsPseudoVersion(version string) bool {
	trimmed := strings.TrimSpace(version)

	return strings.HasPrefix(trimmed, "v0.0.0-") || strings.HasPrefix(trimmed, "0.0.0-")
}

// Commit 返回 vcs.revision；未注入时为空。
func Commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}

	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			if len(setting.Value) > 12 {
				return setting.Value[:12]
			}

			return setting.Value
		}
	}

	return ""
}

// BuildTime 返回 vcs.time（RFC3339）；未注入时为空。
func BuildTime() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}

	for _, setting := range info.Settings {
		if setting.Key == "vcs.time" {
			return setting.Value
		}
	}

	return ""
}

// IsDirty 判断工作区是否有未提交改动（vcs.modified=true）。
func IsDirty() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}

	for _, setting := range info.Settings {
		if setting.Key == "vcs.modified" {
			return setting.Value == "true"
		}
	}

	return false
}

// Compare 比较两个版本号：a>b 返回 1，a<b 返回 -1，相等返回 0。
//
// 只比较前导数字（去掉 v 前缀与 -rc1/+meta 后缀）：本项目的发布版本都是
// vX.Y.Z，不需要完整的 semver 预发布优先级——update 只需要回答「有没有更新」。
func Compare(a string, b string) int {
	left := numericParts(a)
	right := numericParts(b)

	for index := 0; index < 3; index++ {
		if left[index] > right[index] {
			return 1
		}

		if left[index] < right[index] {
			return -1
		}
	}

	return 0
}

// numericParts 提取版本号的前三段数字。
func numericParts(version string) [3]int {
	result := [3]int{}

	trimmed := strings.TrimPrefix(strings.TrimSpace(version), "v")

	if index := strings.IndexAny(trimmed, "-+ "); index >= 0 {
		trimmed = trimmed[:index]
	}

	for index, part := range strings.Split(trimmed, ".") {
		if index > 2 {
			break
		}

		number, err := strconv.Atoi(part)
		if err != nil {
			continue
		}

		result[index] = number
	}

	return result
}

// FormatBuildTime 把 vcs.time 归一化为 UTC RFC3339；解析失败原样返回。
func FormatBuildTime(raw string) string {
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}

	return parsed.UTC().Format(time.RFC3339)
}
