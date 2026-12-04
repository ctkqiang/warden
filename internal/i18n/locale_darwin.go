//go:build darwin

package i18n

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var (
	osLocaleOnce  sync.Once
	osLocaleCache string
)

// detectOSLocale 在 POSIX 环境变量未指明语言时（如 macOS 图形终端常见的 LANG=UTF-8
// 或 launchd 空环境），读取系统偏好 AppleLanguages / AppleLocale。
func detectOSLocale() string {
	osLocaleOnce.Do(func() {
		if langs := readMacDefaults("AppleLanguages"); langs != "" {
			if parsed := parseAppleLanguages(langs); parsed != "" {
				osLocaleCache = parsed

				return
			}
		}

		osLocaleCache = strings.TrimSpace(readMacDefaults("AppleLocale"))
	})

	return osLocaleCache
}

// readMacDefaults 带短超时调用 `defaults read -g <key>`，避免异常环境阻塞启动。
func readMacDefaults(key string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	output, err := exec.CommandContext(ctx, "defaults", "read", "-g", key).Output()
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(output))
}

// parseAppleLanguages 把 `defaults read -g AppleLanguages` 的 plist 数组输出
// 解析成冒号分隔的偏好列表（如 "zh-Hans-CN:en-US"）。
func parseAppleLanguages(raw string) string {
	lines := strings.Split(raw, "\n")
	items := make([]string, 0, len(lines))

	for _, line := range lines {
		token := strings.TrimSpace(line)
		token = strings.Trim(token, "(),")
		token = strings.TrimSpace(token)
		token = strings.Trim(token, `"'`)
		token = strings.TrimSpace(token)

		if token == "" {
			continue
		}

		items = append(items, token)
	}

	return strings.Join(items, ":")
}
