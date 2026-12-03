// Package analyzer 把用户输入/情报源原始数据归一化成可检索的指标，
// 并基于本地库给出研判结论。
//
// 这一层是「去重能不能生效」的关键：同一个指标从 URLhaus 与 OpenPhish
// 进来时，写法可能相差大小写、默认端口、末尾斜杠、甚至被 defang 成
// hxxp://evil[.]com。只有先把它们压成唯一的规范形式，SQLite 的唯一约束
// 才有意义。
package analyzer

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/ctkqiang/warden/internal/model"
)

// maxInputLength 是单次归一化的长度上限：防御把整段二进制/日志粘进来
// 导致正则回溯与内存放大。
const maxInputLength = 8192

// 预编译正则集中在这里，避免每条记录都重新编译。
var (
	schemePattern = regexp.MustCompile(`(?i)\bhxxps?`)
	dotPattern    = regexp.MustCompile(`(?i)\[\.\]|\(\.\)|\{\.\}|<dot>|\[dot\]|\(dot\)|\[d0t\]`)
	atPattern     = regexp.MustCompile(`(?i)\[at\]|\(at\)|\[@\]`)
	slashPattern  = regexp.MustCompile(`(?i)\[://\]|\[:\]//|\(://\)`)
	ipv4Pattern   = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)
	cvePattern    = regexp.MustCompile(`(?i)^cve-\d{4}-\d{4,}$`)
	labelPattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	hashPatterns  = map[int]*regexp.Regexp{
		32: regexp.MustCompile(`^[a-f0-9]{32}$`),
		40: regexp.MustCompile(`^[a-f0-9]{40}$`),
		64: regexp.MustCompile(`^[a-f0-9]{64}$`),
	}
)

// Refang 还原被「解武装」的指标。
//
// 情报邮件与博客为避免读者误点，普遍把 http 写成 hxxp、把点写成 [.]；
// 分析员会直接复制这些文本，所以入口必须先还原，否则永远查不到。
func Refang(raw string) string {
	value := strings.TrimSpace(raw)

	// 常见零宽字符与全角字符：从网页/PDF 复制时常带进来。
	value = strings.NewReplacer(
		"\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "",
		"．", ".", "。", ".", "：", ":", "／", "/", "？", "?", "－", "-",
	).Replace(value)

	value = schemePattern.ReplaceAllStringFunc(value, func(match string) string {
		if strings.HasSuffix(strings.ToLower(match), "s") {
			return "https"
		}

		return "http"
	})

	value = dotPattern.ReplaceAllString(value, ".")
	value = slashPattern.ReplaceAllString(value, "://")
	value = atPattern.ReplaceAllString(value, "@")
	value = strings.ReplaceAll(value, "[:]", ":")

	// 去掉包裹的引号/括号与行尾标点。
	//
	// 循环处理而不是一次 Trim：Markdown 链接会同时带 "(" 与 ")"，日志行
	// 末尾可能是 `",`，只剥一层会留下另一个符号，导致归一化失败。
	for {
		before := value

		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		value = strings.TrimRight(value, ",;:")

		for _, pair := range [][2]string{{"(", ")"}, {"[", "]"}, {"<", ">"}} {
			// 平衡包裹：`(http://evil.com/x)` 首尾成对但不是指标本身，
			// 整体剥掉；只剥「外层包裹」，不会动 URL 内部的括号。
			if strings.HasPrefix(value, pair[0]) && strings.HasSuffix(value, pair[1]) && strings.Contains(value, "://") {
				value = strings.TrimSuffix(strings.TrimPrefix(value, pair[0]), pair[1])

				continue
			}

			if strings.HasPrefix(value, pair[0]) && strings.Count(value, pair[0]) > strings.Count(value, pair[1]) {
				value = strings.TrimPrefix(value, pair[0])
			}

			if strings.HasSuffix(value, pair[1]) && strings.Count(value, pair[1]) > strings.Count(value, pair[0]) {
				value = strings.TrimSuffix(value, pair[1])
			}
		}

		if value == before {
			break
		}
	}

	return value
}

// openingOf 返回配对的开括号。
func openingOf(closing string) string {
	switch closing {
	case ")":
		return "("
	case "]":
		return "["
	default:
		return "<"
	}
}

// Normalize 把单条输入解析成指标。
//
// 识别顺序是刻意的：CVE 与哈希是纯格式匹配，先判能避免它们被当成域名；
// URL 比域名更长，反过来会失败。
func Normalize(raw string) (model.Indicator, error) {
	value := Refang(raw)

	if value == "" {
		return model.Indicator{}, errors.New("empty indicator")
	}

	if len(value) > maxInputLength {
		return model.Indicator{}, fmt.Errorf("indicator exceeds %d characters", maxInputLength)
	}

	now := time.Now().UTC()

	switch {
	case cvePattern.MatchString(value):
		return newIndicator(model.TypeCVE, strings.ToUpper(value), now), nil

	case isHash(value):
		return newIndicator(model.TypeHash, strings.ToLower(value), now), nil

	case hasScheme(value):
		return normalizeURLIndicator(value, now)

	case net.ParseIP(stripBrackets(value)) != nil:
		parsed := net.ParseIP(stripBrackets(value))
		indicator := newIndicator(model.TypeIP, canonicalIP(parsed), now)
		indicator.IPPrefix24 = prefixOf(parsed)

		return indicator, nil

	case looksLikeHostPort(value):
		return normalizeHostPort(value, now)

	default:
		return normalizeDomainIndicator(value, now)
	}
}

// newIndicator 构造带默认值的基础指标。
func newIndicator(iocType model.IOType, value string, now time.Time) model.Indicator {
	return model.Indicator{
		Type:       iocType,
		Value:      value,
		Tags:       []string{},
		Sources:    []string{},
		Confidence: 50,
		FirstSeen:  now,
		LastSeen:   now,
	}
}

// hasScheme 判断是否带协议头。
func hasScheme(value string) bool {
	lowered := strings.ToLower(value)

	for _, scheme := range []string{"http://", "https://", "ftp://"} {
		if strings.HasPrefix(lowered, scheme) {
			return true
		}
	}

	return false
}

// isHash 判断是否为 MD5 / SHA1 / SHA256 的纯十六进制串。
func isHash(value string) bool {
	pattern, ok := hashPatterns[len(value)]
	if !ok {
		return false
	}

	return pattern.MatchString(strings.ToLower(value))
}

// looksLikeHostPort 判断是否为 host:port（IP 直连 C2 的常见形态）。
func looksLikeHostPort(value string) bool {
	index := strings.LastIndex(value, ":")
	if index <= 0 || index == len(value)-1 {
		return false
	}

	port := value[index+1:]
	if _, err := strconv.Atoi(port); err != nil {
		return false
	}

	return net.ParseIP(stripBrackets(value[:index])) != nil
}

// stripBrackets 去掉 IPv6 的方括号。
func stripBrackets(value string) string {
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")

	return value
}

// normalizeHostPort 处理 ip:port；IPv6 统一成 [addr]:port。
func normalizeHostPort(value string, now time.Time) (model.Indicator, error) {
	index := strings.LastIndex(value, ":")
	host := stripBrackets(value[:index])
	port := value[index+1:]

	parsed := net.ParseIP(host)
	if parsed == nil {
		return model.Indicator{}, fmt.Errorf("invalid ip %q", host)
	}

	canonical := canonicalIP(parsed)

	display := canonical
	if strings.Contains(canonical, ":") {
		display = "[" + canonical + "]"
	}

	indicator := newIndicator(model.TypeIP, display+":"+port, now)
	indicator.IPPrefix24 = prefixOf(parsed)

	return indicator, nil
}

// normalizeURLIndicator 处理带协议头的 URL。
func normalizeURLIndicator(value string, now time.Time) (model.Indicator, error) {
	canonical, host, path, err := canonicalizeURL(value)
	if err != nil {
		return model.Indicator{}, err
	}

	indicator := newIndicator(model.TypeURL, canonical, now)
	indicator.URLPath = path

	if parsed := net.ParseIP(host); parsed != nil {
		indicator.IPPrefix24 = prefixOf(parsed)
	} else {
		indicator.RootDomain = rootDomainOf(host)
	}

	return indicator, nil
}

// canonicalizeURL 输出唯一形式的 URL，并返回主机与用于聚类的路径。
//
// 归一化规则（每一条都对应一次「同一指标写成两种样子」的真实情况）：
//   - scheme/host 小写，IDN 转 punycode；
//   - 去掉默认端口 80/443 与 URL 里的账号密码（不把凭据抄进情报库）；
//   - 去掉 fragment（#... 不参与服务器寻址）；
//   - 去掉尾部斜杠；根路径 / 视为空路径，避免「所有域名都共享 /」的假聚类。
func canonicalizeURL(value string) (canonical string, host string, path string, err error) {
	parsed, parseErr := url.Parse(value)
	if parseErr != nil || parsed.Host == "" {
		return "", "", "", fmt.Errorf("invalid url %q", value)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "ftp" {
		return "", "", "", fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}

	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", "", "", errors.New("url without host")
	}

	asciiHost := hostname

	if net.ParseIP(hostname) == nil {
		if converted, idnaErr := idna.Lookup.ToASCII(hostname); idnaErr == nil {
			asciiHost = converted
		} else if !isDomain(hostname) {
			return "", "", "", fmt.Errorf("invalid host %q", hostname)
		}
	}

	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") || (scheme == "ftp" && port == "21") {
		port = ""
	}

	hostWithPort := asciiHost
	if port != "" {
		if strings.Contains(asciiHost, ":") {
			hostWithPort = "[" + asciiHost + "]:" + port
		} else {
			hostWithPort = asciiHost + ":" + port
		}
	}

	urlPath := parsed.EscapedPath()

	// 去掉尾部斜杠；根路径直接视为空。
	trimmedPath := strings.TrimRight(urlPath, "/")

	query := parsed.RawQuery

	canonical = scheme + "://" + hostWithPort + trimmedPath
	if query != "" {
		canonical += "?" + query
	}

	// 路径用于聚类时统一小写：钓鱼模板在同一路径上大小写混用很常见。
	pathForCluster := strings.ToLower(trimmedPath)
	if pathForCluster == "" {
		pathForCluster = ""
	}

	return canonical, asciiHost, pathForCluster, nil
}

// normalizeDomainIndicator 处理裸域名。
func normalizeDomainIndicator(value string, now time.Time) (model.Indicator, error) {
	candidate := strings.TrimSuffix(strings.ToLower(value), ".")

	// 端口写在域名后面（evil.com:8080）不是合法域名，直接报错而不是静默截断。
	if strings.Contains(candidate, ":") {
		return model.Indicator{}, fmt.Errorf("invalid domain %q", value)
	}

	ascii, err := idna.Lookup.ToASCII(candidate)
	if err != nil || !isDomain(ascii) {
		return model.Indicator{}, fmt.Errorf("not a domain: %q", value)
	}

	indicator := newIndicator(model.TypeDomain, ascii, now)
	indicator.RootDomain = rootDomainOf(ascii)

	return indicator, nil
}

// isDomain 校验主机名结构：至少两段、标签 1..63、字母数字与连字符。
func isDomain(host string) bool {
	if strings.ContainsAny(host, " /@?#") || strings.HasSuffix(host, ".") {
		return false
	}

	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}

	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return false
		}
	}

	// 顶级域不能是纯数字（否则 1.2.3.4 会被当域名）。
	topLevel := labels[len(labels)-1]
	if _, err := strconv.Atoi(topLevel); err == nil {
		return false
	}

	return len(topLevel) >= 2 || strings.HasPrefix(topLevel, "xn--")
}

// rootDomainOf 提取 eTLD+1（例如 a1b2.mingrenx.com.cn -> mingrenx.com.cn）。
// 解析失败时回落原主机名：宁可少聚合，也不要把两个不相干域名并成一族。
func rootDomainOf(host string) string {
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || root == "" {
		return host
	}

	return root
}

// canonicalIP 把 IPv4-mapped IPv6 压回 IPv4，并返回标准文本形式。
func canonicalIP(parsed net.IP) string {
	if ipv4 := parsed.To4(); ipv4 != nil {
		return ipv4.String()
	}

	return parsed.String()
}

// prefixOf 返回 IPv4 的 /24 或 IPv6 的 /64 标签。
//
// 列名沿用 ip_prefix_24：v4 是攻击者最常复用的「VPS 邻址」粒度；
// IPv6 用 /64 才有意义（一个 /64 就是一台机器的地址空间）。
func prefixOf(parsed net.IP) string {
	if ipv4 := parsed.To4(); ipv4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", ipv4[0], ipv4[1], ipv4[2])
	}

	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// ipv4PrefixFromString 从 IP 文本推导 /24；非 IPv4 返回空。
func ipv4PrefixFromString(value string) string {
	parsed := net.ParseIP(stripBrackets(value))
	if parsed == nil {
		return ""
	}

	return prefixOf(parsed)
}

// LooksLikeBulk 判断输入是否像一段日志/批量清单（含空白或多个候选）。
func LooksLikeBulk(raw string) bool {
	if strings.ContainsAny(raw, "\n\r\t") {
		return true
	}

	return len(strings.Fields(raw)) >= 3
}
