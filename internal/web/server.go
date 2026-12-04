// Package web 提供内嵌的 REST API 与 Web 控制台。
//
// 安全基线（默认即安全）：
//   - 默认只监听 127.0.0.1，非回环地址必须配 API 令牌（由 serve 命令强制）；
//   - 所有响应带 CSP/X-Frame-Options 等安全头，前端不加载任何外部资源；
//   - 请求体与查询长度有上限，写接口有令牌校验，查询/富化有速率限制；
//   - 错误响应同时给出中英文消息，前端按语言取用。
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ctkqiang/warden/internal/analyzer"
	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

//go:embed static
var staticFiles embed.FS

// Server 是本地控制台服务。
type Server struct {
	config    model.Config
	store     *db.Store
	manager   *collector.Manager
	enricher  *enrich.Service
	logger    *slog.Logger
	lang      i18n.Lang
	version   string
	startedAt time.Time
	handler   http.Handler
	limiter   *rateLimiter
	ready     chan struct{}
}

// NewServer 组装路由与中间件。
func NewServer(config model.Config, store *db.Store, manager *collector.Manager, enricher *enrich.Service, logger *slog.Logger, lang i18n.Lang) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	if lang == "" {
		lang = i18n.Resolve(config.Language)
	}

	server := &Server{
		config:    config,
		store:     store,
		manager:   manager,
		enricher:  enricher,
		logger:    logger,
		lang:      lang,
		version:   constants.EffectiveVersion(),
		startedAt: time.Now(),
		limiter:   newRateLimiter(),
		ready:     make(chan struct{}),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", server.handleHealth)
	mux.HandleFunc("GET /api/stats", server.handleStats)
	mux.HandleFunc("GET /api/lookup", server.rateLimited(server.handleLookup))
	mux.HandleFunc("GET /api/patterns", server.handlePatterns)
	mux.HandleFunc("GET /api/feeds", server.handleFeeds)
	mux.HandleFunc("GET /api/iocs", server.handleIOCs)
	mux.HandleFunc("POST /api/sync", server.requireToken(server.handleSync))
	mux.HandleFunc("GET /api/enrich", server.requireToken(server.rateLimited(server.handleEnrich)))
	mux.HandleFunc("GET /api/config", server.handleConfig)
	mux.HandleFunc("GET /api/export", server.handleExport)
	mux.HandleFunc("GET /api/version", server.handleVersion)

	staticRoot, err := fs.Sub(staticFiles, "static")
	if err != nil {
		// embed 路径写死，这里的错误只可能是发布包里漏了目录。
		panic(fmt.Sprintf("web: embedded static assets missing: %v", err))
	}

	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheBustingHandler(http.FileServer(http.FS(staticRoot)))))

	mux.HandleFunc("GET /{$}", server.handleIndex)
	mux.HandleFunc("/", server.handleNotFound)

	server.handler = server.recoverer(server.securityHeaders(server.cors(server.accessLog(mux))))

	return server
}

// Handler 返回装配好的 http.Handler（测试直接用它起 httptest）。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Run 启动 HTTP 服务，直到 ctx 取消或监听失败。
//
// 关闭流程用 http.Server 自带的优雅停止：等待在途请求（最多
// constants.ServerStopGrace），避免同步任务写库到一半被切断。
func (s *Server) Run(ctx context.Context, listen string) error {
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}

	// 监听成功后才关闭 ready：serve 命令据此打印「就绪」并可选打开浏览器，
	// 避免端口被占用时先报成功再报错。
	close(s.ready)

	server := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: constants.ServerReadHeaderTimeout,
		ReadTimeout:       constants.ServerReadTimeout,
		WriteTimeout:      constants.ServerWriteTimeout,
		IdleTimeout:       constants.ServerIdleTimeout,
	}

	errCh := make(chan error, 1)

	go func() {
		errCh <- server.Serve(listener)
	}()

	s.logger.Info("http server listening", "address", listener.Addr().String())

	select {
	case <-ctx.Done():
		stopCtx, cancel := context.WithTimeout(context.Background(), constants.ServerStopGrace)
		defer cancel()

		_ = server.Shutdown(stopCtx)
		<-errCh

		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}

		return err
	}
}

// Ready 在监听成功后关闭，供调用方等待真正的可访问状态。
func (s *Server) Ready() <-chan struct{} {
	return s.ready
}

// DashboardURL 把监听地址转成可点击的本地 URL（0.0.0.0 → 127.0.0.1）。
func DashboardURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}

	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}

	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	return "http://" + host + ":" + port
}

// cacheBustingHandler 给静态资源加上保守缓存头：本地工作台不需要强缓存，
// 升级二进制后浏览器应立刻拿到新 UI。
func cacheBustingHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-cache")

		next.ServeHTTP(writer, request)
	})
}

// recoverer 捕获 panic，返回 500 JSON 而不是断开连接。
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("http handler panic", "path", request.URL.Path, "panic", recovered)

				s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")
			}
		}()

		next.ServeHTTP(writer, request)
	})
}

// securityHeaders 设置与内嵌 UI 匹配的安全头。
//
// CSP 里没有 'unsafe-inline'：前端脚本/样式都是独立文件，XSS 面被压到最小。
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		header := writer.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		header.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
				"connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		header.Set("X-Warden-Version", s.version)

		next.ServeHTTP(writer, request)
	})
}

// cors 只在显式配置了允许来源时生效；默认同源，避免把本地情报库暴露给任意网页。
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		origin := request.Header.Get("Origin")

		if origin != "" && s.originAllowed(origin) {
			writer.Header().Set("Access-Control-Allow-Origin", origin)
			writer.Header().Set("Vary", "Origin")
			writer.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}

		if request.Method == http.MethodOptions {
			writer.WriteHeader(http.StatusNoContent)

			return
		}

		next.ServeHTTP(writer, request)
	})
}

// originAllowed 判断来源是否在白名单里。
func (s *Server) originAllowed(origin string) bool {
	for _, allowed := range s.config.API.CORSOrigins {
		if strings.EqualFold(strings.TrimSpace(allowed), origin) {
			return true
		}
	}

	return false
}

// accessLog 记录 API 访问（静态资源不记，避免日志噪音）。
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.URL.Path, "/api/") {
			next.ServeHTTP(writer, request)

			return
		}

		started := time.Now()
		next.ServeHTTP(writer, request)

		s.logger.Debug("api request",
			"method", request.Method,
			"path", request.URL.Path,
			"duration_ms", time.Since(started).Milliseconds(),
		)
	})
}

// requireToken 给写接口加 Bearer 校验。
//
// 只保护「会消耗配额或改变状态」的接口（sync / enrich），
// 只读的仪表盘在回环地址上无需令牌即可使用。
func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		expected := strings.TrimSpace(s.config.API.Token)
		if expected == "" {
			next(writer, request)

			return
		}

		provided := strings.TrimSpace(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))

		if subtleCompare(provided, expected) {
			next(writer, request)

			return
		}

		s.writeError(writer, request, http.StatusUnauthorized, "unauthorized", "web.err.unauthorized")
	}
}

// rateLimited 给查询/富化接口加每 IP 限流：本机工具也不能被一个坏脚本打爆。
func (s *Server) rateLimited(next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !s.limiter.allow(clientIP(request), 120, 2) {
			s.writeError(writer, request, http.StatusTooManyRequests, "rate_limited", "web.err.rate_limited")

			return
		}

		next(writer, request)
	}
}

// subtleCompare 用异或做常量时间比较，避免令牌被计时侧信道逐字符猜出。
func subtleCompare(left string, right string) bool {
	if len(left) != len(right) {
		return false
	}

	difference := byte(0)
	for index := 0; index < len(left); index++ {
		difference |= left[index] ^ right[index]
	}

	return difference == 0
}

// clientIP 取连接对端地址；不信任 X-Forwarded-For（除非部署方自己加代理）。
func clientIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}

	return host
}

// rateLimiter 是简单的令牌桶：burst 个令牌，按 refillPerSecond 补充。
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// newRateLimiter 构造限流器。
func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[string]*tokenBucket)}
}

// allow 判断 key 当前是否还有配额。
func (l *rateLimiter) allow(key string, burst float64, refillPerSecond float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()

	bucket, ok := l.buckets[key]
	if !ok {
		bucket = &tokenBucket{tokens: burst, last: now}
		l.buckets[key] = bucket
	}

	elapsed := now.Sub(bucket.last).Seconds()
	bucket.tokens = minFloat(burst, bucket.tokens+elapsed*refillPerSecond)
	bucket.last = now

	// 定期清理：上限 4096 个 key，防止被扫描器撑爆内存。
	if len(l.buckets) > 4096 {
		for candidate, entry := range l.buckets {
			if now.Sub(entry.last) > 10*time.Minute {
				delete(l.buckets, candidate)
			}
		}
	}

	if bucket.tokens < 1 {
		return false
	}

	bucket.tokens--

	return true
}

// minFloat 返回较小值。
func minFloat(left float64, right float64) float64 {
	if left < right {
		return left
	}

	return right
}

// writeJSON 输出 JSON 响应。
func (s *Server) writeJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)

	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(payload)
}

// apiError 是错误响应体：同时携带中英文，前端按语言取用。
type apiError struct {
	Error apiErrorBody `json:"error"`
}

type apiErrorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	MessageZH string `json:"message_zh"`
	Status    int    `json:"status"`
}

// writeError 输出本地化错误。
func (s *Server) writeError(writer http.ResponseWriter, request *http.Request, status int, code string, key string, args ...any) {
	lang := s.requestLang(request)

	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)

	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(apiError{Error: apiErrorBody{
		Code:      code,
		Message:   i18n.T(lang, key, args...),
		MessageZH: i18n.T(i18n.ZH, key, args...),
		Status:    status,
	}})
}

// requestLang 从 ?lang= > Accept-Language（含 q 权重） > 默认语言 依次解析。
func (s *Server) requestLang(request *http.Request) i18n.Lang {
	if raw := strings.TrimSpace(request.URL.Query().Get("lang")); raw != "" {
		if !i18n.IsAuto(raw) {
			if lang, ok := i18n.Parse(raw); ok {
				return lang
			}
		}
	}

	if header := request.Header.Get("Accept-Language"); header != "" {
		if lang, ok := i18n.ParseAcceptLanguage(header); ok {
			return lang
		}
	}

	return s.lang
}

// analyzerFor 构造带请求语言的研判服务（analyzer.Service 保存语言字段，
// 共享实例会有数据竞争，按请求创建成本极低）。
func (s *Server) analyzerFor(request *http.Request) *analyzer.Service {
	return analyzer.New(s.store, s.requestLang(request))
}

// configLangAttr 返回传给前端的语言模式："auto" 或规范语言标签（en / zh-CN）。
func (s *Server) configLangAttr() string {
	if s.config.Language == "" || i18n.IsAuto(s.config.Language) {
		return "auto"
	}

	if parsed, ok := i18n.Parse(s.config.Language); ok {
		return string(parsed)
	}

	return "auto"
}

// handleIndex 返回内嵌的控制台页面，并在 <html> 上注入服务端语言元属性（零内联脚本，保持严格 CSP）。
func (s *Server) handleIndex(writer http.ResponseWriter, request *http.Request) {
	payload, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		s.writeError(writer, request, http.StatusInternalServerError, "internal", "web.err.internal")

		return
	}

	resolved := s.requestLang(request)
	htmlTag := fmt.Sprintf(`<html lang="%s" data-server-lang="%s" data-config-lang="%s">`, resolved, s.lang, s.configLangAttr())
	rendered := strings.Replace(string(payload), `<html lang="en">`, htmlTag, 1)

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-cache")
	writer.Header().Set("Vary", "Accept-Language")
	_, _ = writer.Write([]byte(rendered))
}

// apiMethods 记录已知 API 路径允许的方法。
//
// Go 1.22 的 ServeMux 在「路径匹配、方法不匹配」时本应回 405，但注册了
// "/" catch-all 之后 405 会被吞成 404；这里显式查表，保证脚本能区分
// 「接口不存在」与「方法用错」。
var apiMethods = map[string][]string{
	"/api/health":   {http.MethodGet},
	"/api/stats":    {http.MethodGet},
	"/api/lookup":   {http.MethodGet},
	"/api/patterns": {http.MethodGet},
	"/api/feeds":    {http.MethodGet},
	"/api/iocs":     {http.MethodGet},
	"/api/sync":     {http.MethodPost},
	"/api/enrich":   {http.MethodGet},
	"/api/config":   {http.MethodGet},
	"/api/export":   {http.MethodGet},
	"/api/version":  {http.MethodGet},
}

// handleNotFound 对 API 返回 JSON 404/405，对页面返回纯文本 404。
func (s *Server) handleNotFound(writer http.ResponseWriter, request *http.Request) {
	if strings.HasPrefix(request.URL.Path, "/api/") {
		if methods, ok := apiMethods[request.URL.Path]; ok {
			writer.Header().Set("Allow", strings.Join(methods, ", "))
			s.writeError(writer, request, http.StatusMethodNotAllowed, "method", "web.err.method")

			return
		}

		s.writeError(writer, request, http.StatusNotFound, "not_found", "web.err.not_found")

		return
	}

	http.NotFound(writer, request)
}
