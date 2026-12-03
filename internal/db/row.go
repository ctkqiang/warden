package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// iocColumns 是查询 iocs 时统一的列顺序；scanIOC 按同一顺序读取。
// 两处写在同一个文件里，避免「加了字段忘了改扫描」这种经典事故。
const iocColumns = `id, ioc_type, normalized_value, root_domain, ip_prefix_24, url_path,
	malware_family, tags, sources, source_count, seen_count, confidence, first_seen, last_seen`

// scanIOC 把一行扫描进 model.IOC。
func scanIOC(scanner interface{ Scan(dest ...any) error }) (model.IOC, error) {
	var (
		record  model.IOC
		tags    string
		sources string
		first   any
		last    any
	)

	err := scanner.Scan(
		&record.ID,
		&record.Type,
		&record.Value,
		&record.RootDomain,
		&record.IPPrefix24,
		&record.URLPath,
		&record.MalwareFamily,
		&tags,
		&sources,
		&record.SourceCount,
		&record.SeenCount,
		&record.Confidence,
		&first,
		&last,
	)
	if err != nil {
		return model.IOC{}, err
	}

	record.Tags = decodeStrings(tags)
	record.Sources = decodeStrings(sources)
	record.FirstSeen = toTime(first)
	record.LastSeen = toTime(last)

	return record, nil
}

// decodeStrings 解析 JSON 字符串数组；坏数据回落空切片而不是报错——
// 一条脏 JSON 不应该让整个查询失败。
func decodeStrings(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}

	var values []string

	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return []string{}
	}

	return values
}

// encodeStrings 序列化为 JSON 字符串数组；nil 写成 []。
func encodeStrings(values []string) string {
	if values == nil {
		values = []string{}
	}

	encoded, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}

	return string(encoded)
}

// toTime 兼容多种时间表示：modernc 对 DATETIME 列通常返回 time.Time，
// 但旧库/手工数据可能是字符串。统一转 UTC。
func toTime(value any) time.Time {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC()
	case string:
		return parseTimeString(typed)
	case []byte:
		return parseTimeString(string(typed))
	case int64:
		return time.Unix(typed, 0).UTC()
	default:
		return time.Time{}
	}
}

// parseTimeString 尝试本项目会写入的几种时间格式。
func parseTimeString(raw string) time.Time {
	value := strings.TrimSpace(raw)
	if value == "" {
		return time.Time{}
	}

	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}

	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}

	return time.Time{}
}

// nullableTime 把零值时间转成 NULL，避免 UI 显示 0001-01-01。
func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}

	return value.UTC()
}

// timePtr 把 sql.NullTime 转成 *time.Time。
func timePtr(value sql.NullTime) *time.Time {
	if !value.Valid || value.Time.IsZero() {
		return nil
	}

	parsed := value.Time.UTC()

	return &parsed
}

// ensureColumn 在 log 里拼接 SQL 时用于白名单校验，杜绝把用户输入当列名。
func ensureColumn(candidate string, allowed ...string) (string, error) {
	for _, column := range allowed {
		if candidate == column {
			return column, nil
		}
	}

	return "", fmt.Errorf("unsupported column %q", candidate)
}
