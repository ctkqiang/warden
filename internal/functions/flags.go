package functions

import (
	"strconv"
	"strings"
	"time"
)

// parseLimit 解析 --limit（1..5000）。
func parseLimit(raw string, target *int) error {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value < 1 || value > 5000 {
		return usageError(tr("err.invalid_value", raw, "--limit"))
	}

	*target = value

	return nil
}

// parseSince 解析导出的时间窗口："24h"、"7d"、"90m"。
func parseSince(raw string) (time.Duration, error) {
	value := strings.TrimSpace(strings.ToLower(raw))

	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days <= 0 {
			return 0, usageError(tr("err.invalid_value", raw, "--since"))
		}

		return time.Duration(days) * 24 * time.Hour, nil
	}

	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, usageError(tr("err.invalid_value", raw, "--since"))
	}

	return parsed, nil
}
