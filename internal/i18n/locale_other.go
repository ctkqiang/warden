//go:build !windows && !darwin

package i18n

import (
	"os"
	"strings"
	"sync"
)

var (
	osLocaleOnce  sync.Once
	osLocaleCache string
)

// detectOSLocale 在 POSIX 环境变量为空时读取发行版全局 locale 配置文件
// （systemd 的 /etc/locale.conf 或 Debian/Ubuntu 的 /etc/default/locale）。
func detectOSLocale() string {
	osLocaleOnce.Do(func() {
		for _, path := range []string{"/etc/locale.conf", "/etc/default/locale"} {
			if locale := readLocaleConf(path); locale != "" {
				osLocaleCache = locale

				return
			}
		}
	})

	return osLocaleCache
}

// readLocaleConf 按 LC_ALL > LC_MESSAGES > LANG > LANGUAGE 优先级解析键值文件。
func readLocaleConf(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	values := make(map[string]string, 4)

	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		trimmed = strings.TrimPrefix(trimmed, "export ")

		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)

		if value != "" {
			values[key] = value
		}
	}

	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"} {
		if value := values[key]; value != "" {
			return value
		}
	}

	return ""
}
