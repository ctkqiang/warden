package collector

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/constants"
)

// HTTPStatusError 表示服务器返回了非 2xx/304 状态。
type HTTPStatusError struct {
	URL    string
	Status int
}

// Error 实现 error。
func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("http %d from %s", e.Status, e.URL)
}

// AuthRequiredError 表示源需要 Auth-Key（abuse.ch 的 401）。
type AuthRequiredError struct {
	URL    string
	Status int
}

// Error 实现 error。
func (e *AuthRequiredError) Error() string {
	return fmt.Sprintf("auth key required for %s (http %d)", e.URL, e.Status)
}

// TooLargeError 表示响应体超过配置上限。
type TooLargeError struct {
	Limit int64
}

// Error 实现 error。
func (e *TooLargeError) Error() string {
	return fmt.Sprintf("feed exceeds the %d byte limit", e.Limit)
}

// FetchRequest 是一次抓取请求。
type FetchRequest struct {
	URL          string
	ETag         string
	LastModified string
	Timeout      time.Duration
	MaxBytes     int64
}

// FetchResult 是一次成功抓取的结果。
//
// Body 可能是 zip 解压后的 CSV：调用方只关心「解析用的文本」，
// 压缩容器在这里就被消化掉，解析器不必认识 zip。
type FetchResult struct {
	Body         []byte
	URL          string
	Status       int
	ETag         string
	LastModified string
	NotModified  bool
	Compressed   bool
}

// Fetcher 是带重试、大小上限与 zip 解包的 HTTP 客户端。
type Fetcher struct {
	client    *http.Client
	userAgent string
}

// NewFetcher 构造抓取器。
//
// 代理优先级：显式配置 > 环境变量（HTTPS_PROXY/HTTP_PROXY）。
// 中国大陆用户常把本地代理写在配置里，而容器部署更习惯环境变量。
func NewFetcher(timeout time.Duration, proxyURL string, userAgent string) (*Fetcher, error) {
	if timeout <= 0 {
		timeout = constants.DefaultRequestTimeout
	}

	if userAgent == "" {
		userAgent = constants.FeedUserAgent
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}

	if strings.TrimSpace(proxyURL) != "" {
		parsed, err := url.Parse(strings.TrimSpace(proxyURL))
		if err != nil {
			return nil, fmt.Errorf("invalid proxy %q: %w", proxyURL, err)
		}

		transport.Proxy = http.ProxyURL(parsed)
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			// 5 跳足够覆盖 openphish -> GitHub raw 这类迁移；
			// 无限重定向是 SSRF/循环的常见载体。
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}

			return nil
		},
	}

	return &Fetcher{client: client, userAgent: userAgent}, nil
}

// Fetch 抓取一个 URL，带条件请求、重试与 zip 解包。
func (f *Fetcher) Fetch(ctx context.Context, request FetchRequest) (FetchResult, error) {
	limit := request.MaxBytes
	if limit <= 0 {
		limit = constants.DefaultMaxFeedBytes
	}

	var lastErr error

	for attempt := 0; attempt < constants.FeedRetryAttempts; attempt++ {
		if attempt > 0 {
			delay := backoff(attempt)

			select {
			case <-ctx.Done():
				return FetchResult{}, ctx.Err()
			case <-time.After(delay):
			}
		}

		result, err := f.fetchOnce(ctx, request, limit)
		if err == nil {
			return result, nil
		}

		lastErr = err

		if !retryable(err) {
			break
		}
	}

	return FetchResult{}, lastErr
}

// fetchOnce 执行单次 HTTP 请求。
func (f *Fetcher) fetchOnce(ctx context.Context, request FetchRequest, limit int64) (FetchResult, error) {
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, request.URL, nil)
	if err != nil {
		return FetchResult{}, err
	}

	httpRequest.Header.Set("User-Agent", f.userAgent)
	httpRequest.Header.Set("Accept", "text/csv, text/plain, application/json, application/zip, */*")

	// 条件请求只在同一个 URL 上有意义；镜像的 ETag 与源站不互通，
	// 由 Manager 决定是否带上这两个头。
	if request.ETag != "" {
		httpRequest.Header.Set("If-None-Match", request.ETag)
	}

	if request.LastModified != "" {
		httpRequest.Header.Set("If-Modified-Since", request.LastModified)
	}

	response, err := f.client.Do(httpRequest)
	if err != nil {
		return FetchResult{}, err
	}

	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}()

	result := FetchResult{
		URL:          request.URL,
		Status:       response.StatusCode,
		ETag:         response.Header.Get("ETag"),
		LastModified: response.Header.Get("Last-Modified"),
	}

	switch {
	case response.StatusCode == http.StatusNotModified:
		result.NotModified = true

		return result, nil
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return FetchResult{}, &AuthRequiredError{URL: request.URL, Status: response.StatusCode}
	case response.StatusCode == http.StatusTooManyRequests:
		retryAfter := parseRetryAfter(response.Header.Get("Retry-After"))

		return FetchResult{}, &retryError{err: &HTTPStatusError{URL: request.URL, Status: response.StatusCode}, after: retryAfter}
	case response.StatusCode < 200 || response.StatusCode >= 300:
		return FetchResult{}, &HTTPStatusError{URL: request.URL, Status: response.StatusCode}
	}

	// +1 字节用于判断「是否恰好超限」，避免把超限响应截断后当成功。
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return FetchResult{}, err
	}

	if int64(len(body)) > limit {
		return FetchResult{}, &TooLargeError{Limit: limit}
	}

	if isZip(body) {
		unpacked, err := unzipFirst(body, limit)
		if err != nil {
			return FetchResult{}, err
		}

		body = unpacked
		result.Compressed = true
	}

	result.Body = body

	return result, nil
}

// retryError 携带 Retry-After 语义，让重试等待更礼貌。
type retryError struct {
	err   error
	after time.Duration
}

// Error 实现 error。
func (e *retryError) Error() string {
	return e.err.Error()
}

// Unwrap 保留根因。
func (e *retryError) Unwrap() error {
	return e.err
}

// retryable 判断错误是否值得重试：
// 网络错误、5xx、429 值得；4xx（含 401/404/410）重试只会浪费配额。
func retryable(err error) bool {
	var status *HTTPStatusError

	if errors.As(err, &status) {
		return status.Status >= 500 || status.Status == http.StatusTooManyRequests
	}

	var auth *AuthRequiredError
	if errors.As(err, &auth) {
		return false
	}

	var tooLarge *TooLargeError
	if errors.As(err, &tooLarge) {
		return false
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	return true
}

// backoff 返回带抖动的指数退避：多实例同时同步时避免齐步走。
func backoff(attempt int) time.Duration {
	base := constants.FeedRetryBaseDelay * time.Duration(1<<uint(attempt-1))
	jitter := time.Duration(rand.Int63n(int64(base/2 + 1)))

	return base + jitter
}

// parseRetryAfter 解析 Retry-After（秒数或 HTTP 日期）。
func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}

	if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}

	if parsed, err := http.ParseTime(raw); err == nil {
		if delay := time.Until(parsed); delay > 0 {
			return delay
		}
	}

	return 0
}

// isZip 通过魔数判断是否为 zip 容器。
func isZip(body []byte) bool {
	return len(body) >= 4 && body[0] == 'P' && body[1] == 'K' && body[2] == 3 && body[3] == 4
}

// unzipFirst 解压 zip 里第一个像数据的文件（csv/txt/json）。
//
// abuse.ch 的全量导出是 zip 包，里面通常只有一个文件；选择「体积最大」
// 而不是「第一个」，可以跳过 README / LICENSE 这类附属文件。
func unzipFirst(body []byte, limit int64) ([]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}

	var best *zip.File

	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}

		name := strings.ToLower(file.Name)
		if !strings.HasSuffix(name, ".csv") && !strings.HasSuffix(name, ".txt") && !strings.HasSuffix(name, ".json") {
			continue
		}

		if best == nil || file.UncompressedSize64 > best.UncompressedSize64 {
			best = file
		}
	}

	if best == nil {
		return nil, errors.New("zip archive contains no csv/txt/json file")
	}

	if int64(best.UncompressedSize64) > limit {
		return nil, &TooLargeError{Limit: limit}
	}

	opened, err := best.Open()
	if err != nil {
		return nil, err
	}

	defer opened.Close()

	content, err := io.ReadAll(io.LimitReader(opened, limit+1))
	if err != nil {
		return nil, err
	}

	if int64(len(content)) > limit {
		return nil, &TooLargeError{Limit: limit}
	}

	return content, nil
}
