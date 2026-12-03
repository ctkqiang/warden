package collector

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/analyzer"
	"github.com/ctkqiang/warden/internal/model"
)

// maxLineBytes 是单行上限。情报源里的长 URL 偶尔超过 bufio 默认 64KiB，
// 但 1MiB 已经远超正常行，用来兜住畸形数据。
const maxLineBytes = 1 << 20

// Parse 把响应体解析成指标。
//
// 所有值都会经过 analyzer.Normalize：即使解析器给了显式类型，
// 大小写、端口、punycode 这些细节也必须在入库前统一，否则去重失效。
func Parse(feed model.FeedDefinition, body []byte, now time.Time) ([]model.Indicator, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("empty response body")
	}

	format := feed.Format
	if format == "" || format == model.FormatAuto {
		format = detectFormat(trimmed)
	}

	switch format {
	case model.FormatURLs:
		return parseLineFeed(body, lineKindURL, now), nil
	case model.FormatDomains:
		return parseLineFeed(body, lineKindDomain, now), nil
	case model.FormatIPs:
		return parseLineFeed(body, lineKindIP, now), nil
	case model.FormatHosts:
		return parseLineFeed(body, lineKindHosts, now), nil
	case model.FormatCSV, model.FormatCSVZip:
		return parseCSV(body, now)
	case model.FormatJSON:
		return parseJSON(body, now)
	default:
		return parseLineFeed(body, lineKindDomain, now), nil
	}
}

// detectFormat 在源没有声明格式时兜底嗅探。
func detectFormat(body []byte) model.FeedFormat {
	sample := body
	if len(sample) > 8192 {
		sample = sample[:8192]
	}

	text := strings.TrimSpace(string(sample))

	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return model.FormatJSON
	}

	lines := make([]string, 0, 40)

	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() && len(lines) < 40 {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}

		lines = append(lines, line)
	}

	if len(lines) == 0 {
		return model.FormatDomains
	}

	hosts, urls, ips, csvRows := 0, 0, 0, 0

	for _, line := range lines {
		lower := strings.ToLower(line)

		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			urls++
		}

		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
			hosts++
		} else if _, _, err := net.ParseCIDR(line); err == nil {
			ips++
		} else if net.ParseIP(line) != nil {
			ips++
		}

		if strings.Contains(line, ",") {
			csvRows++
		}
	}

	total := len(lines)

	switch {
	case hosts*2 >= total:
		return model.FormatHosts
	case urls*2 >= total:
		return model.FormatURLs
	case ips*2 >= total:
		return model.FormatIPs
	case csvRows*2 >= total:
		return model.FormatCSV
	default:
		return model.FormatDomains
	}
}

// lineKind 是逐行格式的内容类型。
type lineKind int

const (
	lineKindURL lineKind = iota
	lineKindDomain
	lineKindIP
	lineKindHosts
)

// parseLineFeed 解析「一行一个指标」的文本源。
func parseLineFeed(body []byte, kind lineKind, now time.Time) []model.Indicator {
	indicators := make([]model.Indicator, 0, 512)
	seen := make(map[string]bool, 512)

	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 64*1024), maxLineBytes)

	for scanner.Scan() {
		if len(indicators) >= 500000 {
			break
		}

		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}

		candidate := line

		switch kind {
		case lineKindHosts:
			// hosts 行：`0.0.0.0 evil.com`，也接受只有一列域名的变体。
			candidate = hostFromHostsLine(line)
		case lineKindURL:
			if fields := strings.Fields(line); len(fields) > 0 {
				candidate = fields[0]
			}
		case lineKindIP:
			candidate = strings.TrimSpace(strings.SplitN(line, " ", 2)[0])
		case lineKindDomain:
			candidate = strings.TrimSpace(strings.SplitN(line, " ", 2)[0])
		}

		candidate = strings.TrimSpace(candidate)
		if candidate == "" || candidate == "localhost" || candidate == "0.0.0.0" || candidate == "::" {
			continue
		}

		// CIDR 不是单个 IP，单独处理：保留网段并挂上对应前缀标签。
		if kind == lineKindIP && strings.Contains(candidate, "/") {
			indicator, ok := indicatorFromCIDR(candidate, now)
			if !ok {
				continue
			}

			key := indicator.NormalizedKey()
			if !seen[key] {
				seen[key] = true
				indicators = append(indicators, indicator)
			}

			continue
		}

		indicator, err := analyzer.Normalize(candidate)
		if err != nil {
			continue
		}

		key := indicator.NormalizedKey()
		if seen[key] {
			continue
		}

		seen[key] = true
		indicators = append(indicators, indicator)
	}

	return indicators
}

// hostFromHostsLine 从 hosts 行里取域名。
func hostFromHostsLine(line string) string {
	if index := strings.IndexByte(line, '#'); index >= 0 {
		line = line[:index]
	}

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}

	if len(fields) >= 2 {
		switch fields[0] {
		case "0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255":
			return fields[1]
		}
	}

	return fields[0]
}

// indicatorFromCIDR 构造网段指标；IPv4 /24 直接作为聚类前缀。
func indicatorFromCIDR(raw string, now time.Time) (model.Indicator, bool) {
	_, network, err := net.ParseCIDR(raw)
	if err != nil {
		return model.Indicator{}, false
	}

	prefix := network.String()

	indicator := model.Indicator{
		Type:       model.TypeIP,
		Value:      prefix,
		Tags:       []string{"cidr"},
		Sources:    []string{},
		Confidence: 50,
		FirstSeen:  now,
		LastSeen:   now,
	}

	if ones, bits := network.Mask.Size(); bits == 32 && ones == 24 {
		indicator.IPPrefix24 = prefix
	} else if ipv4 := network.IP.To4(); ipv4 != nil {
		indicator.IPPrefix24 = fmt.Sprintf("%d.%d.%d.0/24", ipv4[0], ipv4[1], ipv4[2])
	} else if ipv6 := network.IP.To16(); ipv6 != nil {
		indicator.IPPrefix24 = ipv6.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}

	return indicator, true
}

// parseCSV 解析带表头的 CSV。URLhaus / ThreatFox / Feodo 的注释头
// 都是以 # 开头的行，所以先剥注释再找表头。
func parseCSV(body []byte, now time.Time) ([]model.Indicator, error) {
	lines := splitLines(body)

	headerLine := ""
	headerIndex := -1

	// 第一遍只看注释行：URLhaus / ThreatFox / Feodo 都把表头写在 # 里。
	// 不能把数据行也当候选——数据里的 `https://.../url/1/` 会命中 "url"
	// 这个 token，从而把最后一行数据误认成表头。
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			continue
		}

		candidate := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
		if candidate == "" || !strings.Contains(candidate, ",") {
			continue
		}

		if isHeaderCandidate(candidate) {
			headerLine = candidate
			headerIndex = index
		}
	}

	// 没有可识别的注释头时，退化为「首个非注释行即表头」；若首行也不像
	// 表头，走通用单元格扫描，绝不因为格式变化丢整份数据。
	if headerLine == "" {
		for index, line := range lines {
			candidate := strings.TrimSpace(line)
			if candidate == "" || strings.HasPrefix(candidate, "#") || !strings.Contains(candidate, ",") {
				continue
			}

			if isHeaderCandidate(candidate) {
				headerLine = candidate
				headerIndex = index
			}

			break
		}
	}

	dataLines := make([]string, 0, len(lines))

	for index, line := range lines {
		if index == headerIndex {
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		dataLines = append(dataLines, trimmed)
	}

	records, err := readCSV(dataLines)
	if err != nil {
		return nil, err
	}

	if headerLine == "" {
		return genericFromRecords(records, now), nil
	}

	columns := headerIndexes(headerLine)

	// 列名键已被 normalizeHeader 去掉下划线/连字符，所以这里用压平后的名字。
	switch {
	case columns.has("iocvalue"):
		return parseThreatFox(columns, records, now), nil
	case columns.has("dstip"):
		return parseFeodo(columns, records, now), nil
	case columns.has("url"):
		return parseURLhaus(columns, records, now), nil
	default:
		return genericFromRecords(records, now), nil
	}
}

// splitLines 按行拆分并去掉 BOM。
func splitLines(body []byte) []string {
	raw := strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(body), "\r\n", "\n"), "\r", "\n"), "\n")
	for index := range raw {
		raw[index] = strings.TrimPrefix(raw[index], "\ufeff")
	}

	return raw
}

// normalizeHeader 把表头压成小写、去引号、去空格。
func normalizeHeader(header string) string {
	header = strings.ToLower(header)
	header = strings.ReplaceAll(header, "\"", "")
	header = strings.ReplaceAll(header, "#", "")
	header = strings.ReplaceAll(header, "_", "")
	header = strings.ReplaceAll(header, "-", "")
	header = strings.ReplaceAll(header, " ", "")

	return strings.TrimSpace(header)
}

// isHeaderCandidate 判断一行是否像表头。
//
// 两个额外约束把数据行排除掉：表头以字母开头（数据行首列通常是日期/ID），
// 且至少有三列——两列的 CSV 更可能是数据。
func isHeaderCandidate(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}

	first := trimmed[0]
	if !(first == '_' || (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
		return false
	}

	if strings.Count(trimmed, ",") < 2 {
		return false
	}

	return isKnownHeader(normalizeHeader(trimmed))
}

// isKnownHeader 判断一行是否包含已知列名。
func isKnownHeader(normalized string) bool {
	known := []string{"iocvalue", "iocid", "dstip", "dstport", "url", "threat", "firstseen",
		"first", "lastseen", "malware", "ip", "domain", "value", "dateadded", "c2status", "tags"}

	for _, token := range known {
		if strings.Contains(normalized, token) {
			return true
		}
	}

	return false
}

// columnIndexes 把表头映射成「标准化列名 -> 下标」。
type columnIndexes map[string]int

// has 判断列是否存在（支持同义词）。
func (c columnIndexes) has(names ...string) bool {
	for _, name := range names {
		if _, ok := c[name]; ok {
			return true
		}
	}

	return false
}

// get 按多个候选列名取值，找不到返回空串。
func (c columnIndexes) get(record []string, names ...string) string {
	for _, name := range names {
		index, ok := c[name]
		if !ok || index >= len(record) {
			continue
		}

		return strings.TrimSpace(record[index])
	}

	return ""
}

// headerIndexes 解析表头行。
func headerIndexes(headerLine string) columnIndexes {
	fields := strings.Split(headerLine, ",")
	indexes := make(columnIndexes, len(fields))

	for index, field := range fields {
		normalized := normalizeHeader(field)
		if normalized == "" {
			continue
		}

		indexes[normalized] = index
	}

	return indexes
}

// readCSV 用 encoding/csv 逐行解析，容忍脏引号。
func readCSV(lines []string) ([][]string, error) {
	if len(lines) == 0 {
		return nil, nil
	}

	reader := csv.NewReader(strings.NewReader(strings.Join(lines, "\n")))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.TrimLeadingSpace = true

	records := make([][]string, 0, len(lines))

	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, csv.ErrFieldCount) {
				continue
			}

			break
		}

		records = append(records, record)
	}

	return records, nil
}

// parseThreatFox 解析 ThreatFox 的 CSV（新旧导出列名都做了同义词）。
func parseThreatFox(columns columnIndexes, records [][]string, now time.Time) []model.Indicator {
	indicators := make([]model.Indicator, 0, len(records))

	for _, record := range records {
		value := columns.get(record, "iocvalue", "ioc")
		if value == "" {
			continue
		}

		kind := strings.ToLower(columns.get(record, "ioctype", "type"))

		if strings.Contains(kind, "filename") {
			continue
		}

		indicator, err := analyzer.Normalize(value)
		if err != nil {
			continue
		}

		family := columns.get(record, "malwareprintable", "malware", "malwarefamily")
		if family == "" {
			family = columns.get(record, "threattype", "threat")
		}

		indicator.MalwareFamily = family
		indicator.Confidence = parseIntDefault(columns.get(record, "confidencelevel", "confidence"), 60)
		indicator.Tags = splitTags(columns.get(record, "tags"))
		indicator.FirstSeen = parseTimeFlexible(columns.get(record, "firstseen", "dateadded"), now)
		indicator.LastSeen = parseTimeFlexible(columns.get(record, "lastseen"), indicator.FirstSeen)

		indicators = append(indicators, indicator)

		if len(indicators) >= 500000 {
			break
		}
	}

	return indicators
}

// parseURLhaus 解析 URLhaus 的 CSV。
func parseURLhaus(columns columnIndexes, records [][]string, now time.Time) []model.Indicator {
	indicators := make([]model.Indicator, 0, len(records))

	for _, record := range records {
		value := columns.get(record, "url")
		if value == "" {
			continue
		}

		indicator, err := analyzer.Normalize(value)
		if err != nil {
			continue
		}

		first := parseTimeFlexible(columns.get(record, "dateadded", "firstseen"), now)
		last := parseTimeFlexible(columns.get(record, "lastonline", "lastseen"), first)

		indicator.FirstSeen = first
		indicator.LastSeen = last
		indicator.Confidence = 75
		indicator.Tags = append(splitTags(columns.get(record, "tags")), "urlhaus")

		if threat := columns.get(record, "threat"); threat != "" {
			indicator.Tags = append(indicator.Tags, threat)
		}

		indicators = append(indicators, indicator)

		if len(indicators) >= 500000 {
			break
		}
	}

	return indicators
}

// parseFeodo 解析 Feodo Tracker 的 C2 IP 列表。
func parseFeodo(columns columnIndexes, records [][]string, now time.Time) []model.Indicator {
	indicators := make([]model.Indicator, 0, len(records))

	for _, record := range records {
		host := columns.get(record, "dstip", "ip")
		if host == "" {
			continue
		}

		port := columns.get(record, "dstport", "port")

		value := host
		if port != "" {
			value = host + ":" + port
		}

		indicator, err := analyzer.Normalize(value)
		if err != nil {
			// 端口字段异常时退回纯 IP，别丢这条 C2。
			indicator, err = analyzer.Normalize(host)
			if err != nil {
				continue
			}
		}

		first := parseTimeFlexible(columns.get(record, "firstseen", "first"), now)
		last := parseTimeFlexible(columns.get(record, "lastseen", "lastonline", "last"), first)

		indicator.FirstSeen = first
		indicator.LastSeen = last
		indicator.MalwareFamily = columns.get(record, "malware", "malwareprintable")
		indicator.Confidence = 85
		indicator.Tags = append(splitTags(columns.get(record, "c2status")), "c2")

		if status := columns.get(record, "c2status"); status != "" {
			indicator.Tags = append(indicator.Tags, status)
		}

		indicators = append(indicators, indicator)

		if len(indicators) >= 500000 {
			break
		}
	}

	return indicators
}

// genericFromRecords 是格式未知时的兜底：扫描每个单元格，
// 能被归一化成一个指标就收下。宁可多收，也不要因为列名变化整源丢失。
func genericFromRecords(records [][]string, now time.Time) []model.Indicator {
	indicators := make([]model.Indicator, 0, len(records))
	seen := make(map[string]bool, len(records))

	for _, record := range records {
		for _, cell := range record {
			cell = strings.TrimSpace(cell)
			if len(cell) < 4 || len(cell) > 2048 {
				continue
			}

			indicator, err := analyzer.Normalize(cell)
			if err != nil {
				continue
			}

			key := indicator.NormalizedKey()
			if seen[key] {
				continue
			}

			seen[key] = true
			indicator.FirstSeen = now
			indicator.LastSeen = now
			indicators = append(indicators, indicator)

			if len(indicators) >= 500000 {
				return indicators
			}
		}
	}

	return indicators
}

// kevDocument 是 CISA KEV 的最小结构（其余字段不参与检索）。
type kevDocument struct {
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// parseJSON 解析 CISA KEV 与通用 JSON 指标列表。
func parseJSON(body []byte, now time.Time) ([]model.Indicator, error) {
	var document kevDocument

	if err := json.Unmarshal(body, &document); err == nil && len(document.Vulnerabilities) > 0 {
		indicators := make([]model.Indicator, 0, len(document.Vulnerabilities))

		for _, item := range document.Vulnerabilities {
			indicator, err := analyzer.Normalize(item.CVEID)
			if err != nil {
				continue
			}

			indicator.FirstSeen = parseTimeFlexible(item.DateAdded, now)
			indicator.LastSeen = indicator.FirstSeen
			indicator.Confidence = 90
			indicator.Tags = []string{"cisa-kev"}

			for _, tag := range []string{item.VendorProject, item.Product} {
				if tag = strings.TrimSpace(tag); tag != "" {
					indicator.Tags = append(indicator.Tags, strings.ToLower(tag))
				}
			}

			if strings.EqualFold(item.KnownRansomwareCampaignUse, "known") {
				indicator.Tags = append(indicator.Tags, "ransomware")
			}

			if item.VulnerabilityName != "" {
				indicator.MalwareFamily = ""
			}

			indicators = append(indicators, indicator)
		}

		return indicators, nil
	}

	indicators := make([]model.Indicator, 0, 64)
	seen := make(map[string]bool, 64)

	walkJSON(body, now, &indicators, seen, 0)

	return indicators, nil
}

// walkJSON 递归遍历任意 JSON，把可归一化的字符串收集为指标。
func walkJSON(body []byte, now time.Time, indicators *[]model.Indicator, seen map[string]bool, depth int) {
	if depth > 8 || len(*indicators) >= 500000 {
		return
	}

	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return
	}

	walkValue(decoded, now, indicators, seen, depth)
}

// walkValue 是 walkJSON 的递归实现。
func walkValue(value any, now time.Time, indicators *[]model.Indicator, seen map[string]bool, depth int) {
	if depth > 8 || len(*indicators) >= 500000 {
		return
	}

	switch typed := value.(type) {
	case string:
		trimmed := strings.TrimSpace(typed)
		if len(trimmed) < 4 || len(trimmed) > 512 {
			return
		}

		indicator, err := analyzer.Normalize(trimmed)
		if err != nil {
			return
		}

		key := indicator.NormalizedKey()
		if seen[key] {
			return
		}

		seen[key] = true
		indicator.FirstSeen = now
		indicator.LastSeen = now
		*indicators = append(*indicators, indicator)
	case []any:
		for _, item := range typed {
			walkValue(item, now, indicators, seen, depth+1)
		}
	case map[string]any:
		for _, item := range typed {
			walkValue(item, now, indicators, seen, depth+1)
		}
	}
}

// parseTimeFlexible 兼容情报源里出现过的几种时间写法。
func parseTimeFlexible(raw string, fallback time.Time) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}

	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02",
		"2006/01/02",
		"2006-01-02 15:04:05Z07:00",
	}

	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC()
		}
	}

	return fallback
}

// splitTags 拆分情报源里的标签串（分号或逗号分隔）。
func splitTags(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	parts := strings.FieldsFunc(raw, func(char rune) bool {
		return char == ';' || char == ','
	})

	tags := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		tags = append(tags, part)

		if len(tags) >= 8 {
			break
		}
	}

	return tags
}

// parseIntDefault 解析整数，失败返回默认值。
func parseIntDefault(raw string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}

	if value < 0 {
		return 0
	}

	if value > 100 {
		return 100
	}

	return value
}
