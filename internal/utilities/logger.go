package utilities

import (
	"log/slog"
	"os"
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
)

// InitLogger 初始化进程级 slog。日志一律写 stderr：
// stdout 留给命令结果与 --json，重定向时两者不会互相污染。
func InitLogger(level string, format string) *slog.Logger {
	options := &slog.HandlerOptions{Level: ParseLevel(level)}

	var handler slog.Handler

	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(os.Stderr, options)
	} else {
		handler = slog.NewTextHandler(os.Stderr, options)
	}

	logger := slog.New(handler)
	slog.SetDefault(logger)

	return logger
}

// ParseLevel 把配置里的级别名映射成 slog 级别；
// verbose 比 debug 更低一档，只有 -v 显式要求时才打开逐请求日志。
func ParseLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "verbose":
		return constants.LevelVerbose
	case "debug":
		return constants.LevelDebug
	case "warn", "warning":
		return constants.LevelWarn
	case "error":
		return constants.LevelError
	case "quiet", "off":
		return slog.LevelError + 4
	default:
		return constants.LevelInfo
	}
}

// Logger 返回进程级 slog。InitLogger 之后它就是带级别/格式配置的实例；
// 未初始化时是 slog 默认 logger（stderr 文本），不会返回 nil。
func Logger() *slog.Logger {
	return slog.Default()
}
