package analyzer

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/ctkqiang/warden/internal/model"
)

// maxExtracted 限制一次从文本里提取的指标数量：粘贴一整份日志时
// 前端与 CLI 都不该被上百条结果拖慢。
const maxExtracted = 50

// 批量提取用的正则。全部要求边界，避免把 "version1.2.3.4" 里的半个 IP
// 或 URL 查询串里的普通单词当成指标。
var (
	extractURL    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>）】]{3,}`)
	extractIP     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	extractDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,})\b`)
	extractCVE    = regexp.MustCompile(`(?i)\bcve-\d{4}-\d{4,}\b`)
	extractMD5    = regexp.MustCompile(`(?i)\b[a-f0-9]{32}\b`)
	extractSHA1   = regexp.MustCompile(`(?i)\b[a-f0-9]{40}\b`)
	extractSHA256 = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)
)

// Extract 从任意文本里提取指标。
//
// 识别顺序决定结果顺序：CVE 与哈希是强格式，先取；URL 比域名长，
// 先取 URL 才能让「一个 URL 同时贡献一条 url 与一条 domain 指标」
// 的结果稳定；IP 在域名之前，避免 8.8.8.8 被顶级域规则误伤。
// 同一 (type,value) 只保留第一次出现。
func Extract(raw string) []model.Indicator {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	fanged := Refang(raw)

	results := make([]model.Indicator, 0, 8)
	seen := make(map[string]bool, 16)

	add := func(candidate string) {
		if len(results) >= maxExtracted {
			return
		}

		indicator, err := Normalize(candidate)
		if err != nil {
			return
		}

		key := string(indicator.Type) + "|" + indicator.Value
		if seen[key] {
			return
		}

		seen[key] = true
		results = append(results, indicator)
	}

	for _, match := range extractCVE.FindAllString(fanged, -1) {
		add(match)
	}

	for _, pattern := range []*regexp.Regexp{extractSHA256, extractSHA1, extractMD5} {
		for _, match := range pattern.FindAllString(fanged, -1) {
			add(match)
		}
	}

	urlHosts := make(map[string]bool, 8)

	for _, match := range extractURL.FindAllString(fanged, -1) {
		candidate := strings.TrimRight(match, ".,;:!?")
		add(candidate)

		if parsed, err := url.Parse(candidate); err == nil {
			urlHosts[strings.ToLower(parsed.Hostname())] = true
		}
	}

	for _, match := range extractIP.FindAllString(fanged, -1) {
		add(match)
	}

	for _, match := range extractDomain.FindAllString(fanged, -1) {
		candidate := strings.TrimRight(match, ".")

		// 日志里的文件名（/x.php、gate.aspx）长得像域名，但不是指标；
		// 出现在 URL 路径里的同名主机也不必再单独记一条。
		if isFileName(candidate) || urlHosts[strings.ToLower(candidate)] {
			continue
		}

		add(candidate)
	}

	return results
}

// fileExtensions 是日志里最常见、也最容易被域名正则误抓的扩展名。
var fileExtensions = map[string]bool{
	"php": true, "html": true, "htm": true, "js": true, "css": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "txt": true,
	"json": true, "xml": true, "yml": true, "yaml": true, "exe": true, "dll": true,
	"log": true, "asp": true, "aspx": true, "jsp": true, "do": true, "action": true,
	"pdf": true, "zip": true, "gz": true, "tar": true, "sh": true, "py": true,
	"md": true, "bak": true, "conf": true, "ini": true, "csv": true,
}

// isFileName 判断「域名」是否其实是文件名。
func isFileName(candidate string) bool {
	index := strings.LastIndex(candidate, ".")
	if index < 0 {
		return false
	}

	return fileExtensions[strings.ToLower(candidate[index+1:])]
}

// FirstIndicator 返回文本里第一个可识别的指标，供「单条查询但输入带空格」
// 的场景使用（比如 "evil.com (C2)"）。
func FirstIndicator(raw string) (model.Indicator, bool) {
	indicators := Extract(raw)
	if len(indicators) == 0 {
		return model.Indicator{}, false
	}

	return indicators[0], true
}
