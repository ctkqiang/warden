// Package exporter 把本地指标编码成对外格式：JSON、CSV、STIX 2.1。
//
// 独立成包的原因：REST 导出与 `warden export` 必须给出逐字节一致的输出，
// 否则「浏览器下载的文件」和「命令行导出的文件」会被下游当成两种数据源。
package exporter

import (
	"bytes"
	"crypto/sha1"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// JSONDocument 是 JSON 导出的稳定结构。
type JSONDocument struct {
	GeneratedAt string      `json:"generated_at"`
	Count       int         `json:"count"`
	IOCs        []model.IOC `json:"iocs"`
}

// JSON 编码为带缩进的 JSON。
func JSON(records []model.IOC) ([]byte, error) {
	payload := JSONDocument{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Count:       len(records),
		IOCs:        records,
	}

	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}

	return encoded, nil
}

// CSV 编码为 RFC 4180 CSV。
func CSV(records []model.IOC) []byte {
	buffer := &bytes.Buffer{}
	writer := csv.NewWriter(buffer)

	_ = writer.Write([]string{
		"type", "value", "root_domain", "ip_prefix_24", "url_path", "malware_family",
		"sources", "source_count", "seen_count", "confidence", "first_seen", "last_seen",
	})

	rows := make([][]string, 0, len(records))

	for _, record := range records {
		rows = append(rows, []string{
			record.Type,
			record.Value,
			record.RootDomain,
			record.IPPrefix24,
			record.URLPath,
			record.MalwareFamily,
			strings.Join(record.Sources, ";"),
			fmt.Sprintf("%d", record.SourceCount),
			fmt.Sprintf("%d", record.SeenCount),
			fmt.Sprintf("%d", record.Confidence),
			record.FirstSeen.UTC().Format(time.RFC3339),
			record.LastSeen.UTC().Format(time.RFC3339),
		})
	}

	_ = writer.WriteAll(rows)
	writer.Flush()

	return buffer.Bytes()
}

// STIX 编码为 STIX 2.1 bundle。
func STIX(records []model.IOC) ([]byte, error) {
	return json.MarshalIndent(STIXBundle(records), "", "  ")
}

// STIXBundle 构造 bundle 对象（测试与 Web 导出共用）。
//
// 只输出 indicator 对象：本地库没有完整的 STIX 关系图，
// 伪造 relationship/observed-data 反而会让下游 SIEM 误判。
func STIXBundle(records []model.IOC) map[string]any {
	objects := make([]map[string]any, 0, len(records))

	for _, record := range records {
		pattern := STIXPattern(record)
		if pattern == "" {
			continue
		}

		created := record.FirstSeen.UTC()
		if created.IsZero() {
			created = time.Now().UTC()
		}

		modified := record.LastSeen.UTC()
		if modified.IsZero() {
			modified = created
		}

		object := map[string]any{
			"type":                  "indicator",
			"spec_version":          "2.1",
			"id":                    "indicator--" + DeterministicUUID(record.Type+"|"+record.Value),
			"created":               created.Format(time.RFC3339),
			"modified":              modified.Format(time.RFC3339),
			"valid_from":            created.Format(time.RFC3339),
			"pattern":               pattern,
			"pattern_type":          "stix",
			"name":                  record.Value,
			"confidence":            record.Confidence,
			"labels":                STIXLabels(record),
			"x_warden_sources":      record.Sources,
			"x_warden_source_count": record.SourceCount,
		}

		if record.MalwareFamily != "" {
			object["description"] = "malware family: " + record.MalwareFamily
		}

		objects = append(objects, object)
	}

	return map[string]any{
		"type":         "bundle",
		"id":           "bundle--" + DeterministicUUID("bundle|"+time.Now().UTC().Format(time.RFC3339Nano)),
		"spec_version": "2.1",
		"objects":      objects,
	}
}

// STIXLabels 生成 indicator 的 labels。
func STIXLabels(record model.IOC) []string {
	labels := []string{"warden", record.Type}

	if record.MalwareFamily != "" {
		labels = append(labels, record.MalwareFamily)
	}

	return labels
}

// STIXPattern 把 IOC 映射成 STIX pattern；无法映射时返回空串。
func STIXPattern(record model.IOC) string {
	value := EscapeSTIX(record.Value)

	switch model.IOType(record.Type) {
	case model.TypeURL:
		return fmt.Sprintf("[url:value = '%s']", value)
	case model.TypeDomain:
		return fmt.Sprintf("[domain-name:value = '%s']", value)
	case model.TypeIP:
		ipValue := value

		// IP:port 的端口不属于 STIX 的 ipv4-addr 值。
		if index := strings.LastIndex(ipValue, ":"); index > 0 && !strings.Contains(ipValue[index+1:], ":") {
			if len(strings.Split(ipValue, ":")) == 2 {
				ipValue = strings.Trim(ipValue[:index], "[]")
			}
		}

		if strings.Contains(ipValue, ":") {
			return fmt.Sprintf("[ipv6-addr:value = '%s']", ipValue)
		}

		return fmt.Sprintf("[ipv4-addr:value = '%s']", ipValue)
	case model.TypeHash:
		switch len(record.Value) {
		case 32:
			return fmt.Sprintf("[file:hashes.MD5 = '%s']", EscapeSTIX(strings.ToUpper(record.Value)))
		case 40:
			return fmt.Sprintf("[file:hashes.'SHA-1' = '%s']", EscapeSTIX(strings.ToUpper(record.Value)))
		case 64:
			return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", EscapeSTIX(strings.ToUpper(record.Value)))
		default:
			return ""
		}
	case model.TypeCVE:
		return fmt.Sprintf("[vulnerability:name = '%s']", value)
	default:
		return ""
	}
}

// EscapeSTIX 转义 STIX pattern 里的单引号。
func EscapeSTIX(value string) string {
	return strings.ReplaceAll(value, `'`, `\'`)
}

// DeterministicUUID 生成稳定的 UUIDv5 风格标识：同一个指标导出多次 id 不变，
// 下游按 id 去重时不会因为每次导出生成新 UUID 而重复建单。
func DeterministicUUID(seed string) string {
	sum := sha1.Sum([]byte("warden|" + seed))
	content := sum[:16]
	content[6] = (content[6] & 0x0f) | 0x50
	content[8] = (content[8] & 0x3f) | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x", content[0:4], content[4:6], content[6:8], content[8:10], content[10:16])
}
