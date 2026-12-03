package web

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/version"
)

// handleHealth 返回存活状态与库摘要，供监控探针使用。
func (s *Server) handleHealth(writer http.ResponseWriter, request *http.Request) {
	total, err := s.store.Count(request.Context())
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	s.writeJSON(writer, http.StatusOK, map[string]any{
		"status":         "ok",
		"version":        s.version,
		"uptime_seconds": time.Since(s.startedAt).Seconds(),
		"language":       string(s.requestLang(request)),
		"time":           time.Now().UTC().Format(time.RFC3339),
		"database": map[string]any{
			"path":       s.store.Path(),
			"size_bytes": s.store.SizeBytes(),
			"ioc_count":  total,
		},
	})
}

// handleStats 返回仪表盘 KPI。
func (s *Server) handleStats(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()

	stats, err := s.store.Stats(ctx, time.Since(s.startedAt).Seconds())
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	stats.Patterns = make(map[string]int, len(model.AllPatternKinds))

	for _, kind := range model.AllPatternKinds {
		if count, err := s.store.CountClusters(ctx, kind); err == nil {
			stats.Patterns[string(kind)] = count
		}
	}

	s.writeJSON(writer, http.StatusOK, stats)
}

// handleLookup 研判单个指标或整段日志。
func (s *Server) handleLookup(writer http.ResponseWriter, request *http.Request) {
	query := strings.TrimSpace(request.URL.Query().Get("q"))

	if query == "" || len(query) > constants.MaxLookupInput {
		s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

		return
	}

	verdict, err := s.analyzerFor(request).Lookup(request.Context(), query)
	if err != nil {
		s.logger.Error("lookup failed", "error", err)
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	s.writeJSON(writer, http.StatusOK, verdict)
}

// patternsResponse 是 /api/patterns 的响应体。
type patternsResponse struct {
	Kind     string                     `json:"kind"`
	Clusters map[string][]model.Cluster `json:"clusters"`
	TookMS   int64                      `json:"took_ms"`
}

// handlePatterns 返回模式聚类。
func (s *Server) handlePatterns(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()

	kindParam := strings.ToLower(strings.TrimSpace(request.URL.Query().Get("kind")))
	limit := parseIntQuery(request, "limit", constants.DefaultPatternLimit, 1, constants.MaxPatternLimit)

	service := s.analyzerFor(request)
	response := patternsResponse{Clusters: make(map[string][]model.Cluster, 3)}
	started := time.Now()

	switch kindParam {
	case "", "all":
		response.Kind = "all"

		for _, kind := range model.AllPatternKinds {
			clusters, err := service.Clusters(ctx, kind, limit)
			if err != nil {
				s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

				return
			}

			response.Clusters[string(kind)] = clusters
		}
	default:
		kind := model.PatternKind(kindParam)
		if !kind.Valid() {
			s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

			return
		}

		clusters, err := service.Clusters(ctx, kind, limit)
		if err != nil {
			s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

			return
		}

		response.Kind = kindParam
		response.Clusters[kindParam] = clusters
	}

	response.TookMS = time.Since(started).Milliseconds()

	s.writeJSON(writer, http.StatusOK, response)
}

// feedsResponse 是 /api/feeds 的响应体。
type feedsResponse struct {
	Feeds    []model.FeedState `json:"feeds"`
	Count    int               `json:"count"`
	LastSync *model.SyncRun    `json:"last_sync"`
}

// handleFeeds 返回情报源目录与健康度。
func (s *Server) handleFeeds(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()

	states, err := s.manager.FeedStates(ctx)
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	lastSync, err := s.store.LastSyncRun(ctx)
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	s.writeJSON(writer, http.StatusOK, feedsResponse{Feeds: states, Count: len(states), LastSync: lastSync})
}

// iocsResponse 是 /api/iocs 的响应体。
type iocsResponse struct {
	Total  int         `json:"total"`
	Limit  int         `json:"limit"`
	Offset int         `json:"offset"`
	IOCs   []model.IOC `json:"iocs"`
}

// handleIOCs 分页浏览本地情报库（UI 的「浏览」能力）。
func (s *Server) handleIOCs(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()

	typeParam := strings.TrimSpace(request.URL.Query().Get("type"))
	normalizedType := ""

	if typeParam != "" {
		normalizedType = db.NormalizeType(typeParam)
		if normalizedType == "" {
			s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

			return
		}
	}

	limit := parseIntQuery(request, "limit", constants.DefaultQueryLimit, 1, constants.MaxQueryLimit)
	offset := parseIntQuery(request, "offset", 0, 0, 1_000_000)

	filter := db.Filter{
		Type:   normalizedType,
		Query:  strings.TrimSpace(request.URL.Query().Get("q")),
		Limit:  limit,
		Offset: offset,
	}

	if raw := strings.TrimSpace(request.URL.Query().Get("since")); raw != "" {
		window, err := parseWindow(raw)
		if err != nil {
			s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

			return
		}

		filter.Since = time.Now().UTC().Add(-window)
	}

	total, err := s.store.CountFiltered(ctx, filter)
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	records, err := s.store.List(ctx, filter)
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	s.writeJSON(writer, http.StatusOK, iocsResponse{Total: total, Limit: limit, Offset: offset, IOCs: records})
}

// handleSync 触发一次后台同步。
//
// 返回 202 后前端轮询 /api/feeds 看进度；同步在独立 goroutine 里跑，
// 请求本身不阻塞（情报源最慢要几十秒，挂住请求会拖死浏览器）。
func (s *Server) handleSync(writer http.ResponseWriter, request *http.Request) {
	if s.manager.Running() {
		s.writeError(writer, request, http.StatusConflict, "sync_running", "web.err.sync_running")

		return
	}

	if len(s.manager.Registry().Enabled(s.config)) == 0 {
		s.writeError(writer, request, http.StatusBadRequest, "no_feeds", "sync.no_feeds")

		return
	}

	go func() {
		if _, err := s.manager.Sync(context.Background(), collector.SyncOptions{Mode: model.SyncManual}); err != nil {
			s.logger.Warn("api sync failed", "error", err)
		}
	}()

	s.writeJSON(writer, http.StatusAccepted, map[string]any{
		"started": true,
		"poll":    "/api/feeds",
	})
}

// handleEnrich 执行被动富化（会把指标发给第三方 API）。
func (s *Server) handleEnrich(writer http.ResponseWriter, request *http.Request) {
	target := strings.TrimSpace(request.URL.Query().Get("target"))
	if target == "" {
		s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

		return
	}

	report, err := s.enricher.Enrich(request.Context(), target, s.requestLang(request))
	if err != nil {
		s.logger.Warn("enrichment failed", "target", target, "error", err)
		s.writeError(writer, request, http.StatusBadRequest, "enrich_failed", "web.err.enrich_failed")

		return
	}

	s.writeJSON(writer, http.StatusOK, report)
}

// handleConfig 返回脱敏后的运行配置（绝不包含任何密钥）。
func (s *Server) handleConfig(writer http.ResponseWriter, request *http.Request) {
	s.writeJSON(writer, http.StatusOK, map[string]any{
		"language":      string(s.requestLang(request)),
		"region":        s.config.Region,
		"listen":        s.config.Listen,
		"database":      s.store.Path(),
		"sync_interval": s.config.SyncInterval,
		"proxy":         strings.TrimSpace(s.config.Proxy) != "",
		"auth_enabled":  s.config.HasToken(),
		"enrichment": map[string]bool{
			"shodan_internetdb": s.config.Enrichment.ShodanInternetDB,
			"threatbook_ip":     s.config.Enrichment.ThreatBookKey != "",
			"fofa":              s.config.Enrichment.FOFAEmail != "" && s.config.Enrichment.FOFAKey != "",
		},
		"version": s.version,
		"repo":    constants.REPO,
	})
}

// handleVersion 返回构建信息。
func (s *Server) handleVersion(writer http.ResponseWriter, request *http.Request) {
	s.writeJSON(writer, http.StatusOK, map[string]any{
		"version": s.version,
		"go":      runtime.Version(),
		"os":      runtime.GOOS,
		"arch":    runtime.GOARCH,
		"commit":  version.Commit(),
		"built":   version.FormatBuildTime(version.BuildTime()),
		"license": constants.LICENSE_NAME,
		"repo":    constants.REPO,
	})
}

// handleExport 导出指标：JSON / CSV / STIX 2.1。
func (s *Server) handleExport(writer http.ResponseWriter, request *http.Request) {
	ctx := request.Context()

	format := strings.ToLower(strings.TrimSpace(defaultString(request.URL.Query().Get("format"), "json")))

	typeParam := strings.TrimSpace(request.URL.Query().Get("type"))
	normalizedType := ""

	if typeParam != "" {
		normalizedType = db.NormalizeType(typeParam)
		if normalizedType == "" {
			s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

			return
		}
	}

	limit := parseIntQuery(request, "limit", 5000, 1, 5000)

	filter := db.Filter{Type: normalizedType, Limit: limit}

	if raw := strings.TrimSpace(request.URL.Query().Get("since")); raw != "" {
		window, err := parseWindow(raw)
		if err != nil {
			s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.invalid_query")

			return
		}

		filter.Since = time.Now().UTC().Add(-window)
	}

	records, err := s.store.List(ctx, filter)
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "web.err.export_failed", "web.err.export_failed")

		return
	}

	filename := fmt.Sprintf("warden-export-%s", time.Now().UTC().Format("20060102-150405"))

	switch format {
	case "json":
		payload := struct {
			GeneratedAt string      `json:"generated_at"`
			Count       int         `json:"count"`
			IOCs        []model.IOC `json:"iocs"`
		}{
			GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			Count:       len(records),
			IOCs:        records,
		}

		s.download(writer, filename+".json", "application/json; charset=utf-8", mustIndent(payload))
	case "csv":
		s.download(writer, filename+".csv", "text/csv; charset=utf-8", encodeCSV(records))
	case "stix2":
		s.download(writer, filename+".stix.json", "application/stix+json;version=2.1", mustIndent(buildSTIXBundle(records)))
	default:
		s.writeError(writer, request, http.StatusBadRequest, "invalid_query", "web.err.export_failed")
	}
}

// download 输出附件响应。
func (s *Server) download(writer http.ResponseWriter, filename string, contentType string, payload []byte) {
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(payload)
}

// encodeCSV 生成 CSV 导出。
func encodeCSV(records []model.IOC) []byte {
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
			strconv.Itoa(record.SourceCount),
			strconv.Itoa(record.SeenCount),
			strconv.Itoa(record.Confidence),
			record.FirstSeen.UTC().Format(time.RFC3339),
			record.LastSeen.UTC().Format(time.RFC3339),
		})
	}

	_ = writer.WriteAll(rows)
	writer.Flush()

	return buffer.Bytes()
}

// mustIndent 把结构体编码为带缩进的 JSON；失败时返回空对象。
func mustIndent(payload any) []byte {
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return []byte("{}")
	}

	return encoded
}

// buildSTIXBundle 生成 STIX 2.1 指标包。
//
// 只输出 indicator 对象：Warden 的本地库没有完整的 STIX 关系图，
// 伪造 relationship/observed-data 反而会让下游 SIEM 误判。
func buildSTIXBundle(records []model.IOC) map[string]any {
	objects := make([]map[string]any, 0, len(records))

	for _, record := range records {
		pattern := stixPattern(record)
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
			"id":                    "indicator--" + deterministicUUID(record.Type+"|"+record.Value),
			"created":               created.Format(time.RFC3339),
			"modified":              modified.Format(time.RFC3339),
			"valid_from":            created.Format(time.RFC3339),
			"pattern":               pattern,
			"pattern_type":          "stix",
			"name":                  record.Value,
			"confidence":            record.Confidence,
			"labels":                stixLabels(record),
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
		"id":           "bundle--" + deterministicUUID("bundle|"+time.Now().UTC().Format(time.RFC3339Nano)),
		"spec_version": "2.1",
		"objects":      objects,
	}
}

// stixLabels 生成 STIX labels。
func stixLabels(record model.IOC) []string {
	labels := []string{"warden", string(record.Type)}

	if record.MalwareFamily != "" {
		labels = append(labels, record.MalwareFamily)
	}

	return labels
}

// stixPattern 把 IOC 映射成 STIX pattern；无法映射时返回空串。
func stixPattern(record model.IOC) string {
	value := escapeSTIX(record.Value)

	switch model.IOType(record.Type) {
	case model.TypeURL:
		return fmt.Sprintf("[url:value = '%s']", value)
	case model.TypeDomain:
		return fmt.Sprintf("[domain-name:value = '%s']", value)
	case model.TypeIP:
		ipValue := value
		if host, _, err := netSplitHostPort(ipValue); err == nil {
			ipValue = host
		}

		if strings.Contains(ipValue, ":") {
			return fmt.Sprintf("[ipv6-addr:value = '%s']", ipValue)
		}

		return fmt.Sprintf("[ipv4-addr:value = '%s']", ipValue)
	case model.TypeHash:
		switch len(record.Value) {
		case 32:
			return fmt.Sprintf("[file:hashes.MD5 = '%s']", escapeSTIX(strings.ToUpper(record.Value)))
		case 40:
			return fmt.Sprintf("[file:hashes.'SHA-1' = '%s']", escapeSTIX(strings.ToUpper(record.Value)))
		case 64:
			return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", escapeSTIX(strings.ToUpper(record.Value)))
		default:
			return ""
		}
	case model.TypeCVE:
		return fmt.Sprintf("[vulnerability:name = '%s']", value)
	default:
		return ""
	}
}

// escapeSTIX 转义 STIX pattern 里的单引号。
func escapeSTIX(value string) string {
	return strings.ReplaceAll(value, `'`, `\'`)
}

// deterministicUUID 生成稳定的 UUIDv5 风格标识：同一个指标导出多次 id 不变，
// 下游按 id 去重时不会因为每次导出生成新 UUID 而重复建单。
func deterministicUUID(seed string) string {
	sum := sha1.Sum([]byte("warden|" + seed))
	bytes := sum[:16]
	bytes[6] = (bytes[6] & 0x0f) | 0x50
	bytes[8] = (bytes[8] & 0x3f) | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

// netSplitHostPort 是 net.SplitHostPort 的薄包装，便于在 pattern 生成里复用。
func netSplitHostPort(value string) (string, string, error) {
	index := strings.LastIndex(value, ":")
	if index <= 0 {
		return value, "", fmt.Errorf("no port")
	}

	return strings.Trim(value[:index], "[]"), value[index+1:], nil
}

// parseIntQuery 读取整数查询参数并夹紧到区间。
func parseIntQuery(request *http.Request, name string, fallback int, minimum int, maximum int) int {
	raw := strings.TrimSpace(request.URL.Query().Get(name))
	if raw == "" {
		return fallback
	}

	value, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}

	if value < minimum {
		return minimum
	}

	if value > maximum {
		return maximum
	}

	return value
}

// parseWindow 解析 "24h" / "7d" / "90m" 形式的时间窗口。
func parseWindow(raw string) (time.Duration, error) {
	value := strings.TrimSpace(strings.ToLower(raw))

	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid window %q", raw)
		}

		return time.Duration(days) * 24 * time.Hour, nil
	}

	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("invalid window %q", raw)
	}

	return parsed, nil
}

// defaultString 返回第一个非空字符串。
func defaultString(value string, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}

	return value
}

// ensure url import is used by future query helpers.
var _ = url.PathEscape
