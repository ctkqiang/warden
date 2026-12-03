package storage

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// parseDuration 解析 "30m" 这类时长，同时兼容纯数字（按秒解释），
// 因为老用户可能把配置写成 sync_interval: 1800。
func parseDuration(raw string) (int64, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, fmt.Errorf("empty duration")
	}

	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return int64(time.Duration(seconds) * time.Second), nil
	}

	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid duration")
	}

	return int64(parsed), nil
}

// parseBound 把常量区间边界转成 int64 纳秒，供 parseDurationField 比较。
func parseBound(bound interface{ String() string }) int64 {
	parsed, err := time.ParseDuration(bound.String())
	if err != nil {
		return 0
	}

	return int64(parsed)
}
