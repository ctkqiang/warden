// Package constants 收口所有「一改就要全仓库跟着改」的值：工具身份、目录名、
// 权限、颜色、网络默认参数。散落在各处的魔法数字是运维事故的常见来源，
// 尤其是权限与超时这两类——统一在这里改，审计时只看一个文件。
package constants

import (
	"log/slog"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// 工具身份。仓库地址参与 update 检查与 README 链接，二进制名与模块名对齐。
const (
	PROJECT_NAME = "Warden"
	TOOL_NAME    = "warden"
	REPO         = "https://github.com/ctkqiang/warden"
	MODULE_PATH  = "github.com/ctkqiang/warden"

	TAGLINE_EN = "Local-first blue-team IOC workbench"
	TAGLINE_ZH = "本地优先的蓝队威胁情报工作台"

	// LICENSE_NAME 出现在 version / 关于页，避免每个界面各写一遍。
	LICENSE_NAME = "GPLv3"

	// DEFAULT_LANG 是既不是中文环境、也没有显式配置时的语言。
	DEFAULT_LANG = "en"
	LANG_ZH_CN   = "zh-CN"
)

// 运行期目录。数据全部落在用户配置目录下，不污染当前工作目录：
// 安全工具常被 cd 到任意目录执行，用相对路径存库迟早会写丢。
const (
	CONFIG_DIR_NAME    = "warden"
	CONFIG_FILE_NAME   = "config.yaml"
	DATABASE_FILE_NAME = "warden.db"
	BACKUP_DIR_NAME    = "backups"

	// 目录 0750 / 文件 0600：情报库里可能有内部资产被命中的记录，
	// 同机其他用户不该读到；配置文件里还有 abuse.ch Auth-Key。
	DIR_PERMISSION  = 0o750
	FILE_PERMISSION = 0o600
)

// 环境变量名集中声明，文档、doctor、配置加载三处引用同一批常量，
// 不会出现「文档写 WARDEN_DB、代码读 WARDEN_DATABASE」这种错位。
const (
	ENV_HOME        = "WARDEN_HOME"
	ENV_LANG        = "WARDEN_LANG"
	ENV_LISTEN      = "WARDEN_LISTEN"
	ENV_REGION      = "WARDEN_REGION"
	ENV_PROXY       = "WARDEN_PROXY"
	ENV_TOKEN       = "WARDEN_TOKEN"
	ENV_ABUSECH_KEY = "WARDEN_ABUSECH_AUTH_KEY"
	ENV_THREATBOOK  = "WARDEN_THREATBOOK_KEY"
	ENV_FOFA_EMAIL  = "WARDEN_FOFA_EMAIL"
	ENV_FOFA_KEY    = "WARDEN_FOFA_KEY"
	ENV_LOG_LEVEL   = "WARDEN_LOG_LEVEL"
	ENV_CONFIG      = "WARDEN_CONFIG"
	ENV_DATABASE    = "WARDEN_DATABASE"

	// NO_COLOR 遵循 no-color.org 约定；FORCE_COLOR 让管道里也能保留颜色。
	ENV_NO_COLOR    = "NO_COLOR"
	ENV_FORCE_COLOR = "FORCE_COLOR"
)

// ANSI 颜色。与同系列工具保持同一套取值，多终端切换时观感一致。
const (
	ColorReset   = "\033[0m"
	ColorBold    = "\033[1m"
	ColorDim     = "\033[2m"
	ColorGray    = "\033[90m"
	ColorBlue    = "\033[34m"
	ColorCyan    = "\033[36m"
	ColorGreen   = "\033[32m"
	ColorYellow  = "\033[33m"
	ColorRed     = "\033[31m"
	ColorMagenta = "\033[35m"
	ColorWhite   = "\033[37m"
)

// 日志级别：Verbose 比 Debug 更低一档，-v 才打开，默认不刷屏。
const (
	LevelVerbose = slog.LevelDebug - 4
	LevelDebug   = slog.LevelDebug
	LevelInfo    = slog.LevelInfo
	LevelWarn    = slog.LevelWarn
	LevelError   = slog.LevelError
)

// 网络与服务默认参数。这些数字来自公开情报源的实测形态：
//   - 单源 45s：Feodo 与 CISA 在跨境线路上偶尔要 20s+，30s 会误判超时；
//   - 单源 64MiB：Phishing Army 与 ThreatFox 全量包都在 10MiB 量级，
//     64MiB 留足余量又能挡住「被重定向到镜像 ISO」这类事故；
//   - 4 并发：既能跑满家用带宽，又不会触发 abuse.ch 的公平使用限流。
const (
	DefaultListen         = "127.0.0.1:8080"
	DefaultSyncInterval   = 30 * time.Minute
	MinSyncInterval       = 15 * time.Minute
	MaxSyncInterval       = 24 * time.Hour
	DefaultRequestTimeout = 45 * time.Second
	MinRequestTimeout     = 5 * time.Second
	MaxRequestTimeout     = 10 * time.Minute
	DefaultMaxFeedBytes   = int64(64 << 20)
	MinMaxFeedBytes       = int64(1 << 20)
	MaxMaxFeedBytes       = int64(1 << 30)
	DefaultConcurrency    = 4
	MaxConcurrency        = 32

	// HTTP 服务超时。本地工作台不该有长连接挂死，读写都给短超时。
	ServerReadHeaderTimeout = 10 * time.Second
	ServerReadTimeout       = 30 * time.Second
	ServerWriteTimeout      = 60 * time.Second
	ServerIdleTimeout       = 120 * time.Second
	ServerStopGrace         = 10 * time.Second

	// 请求体上限：sync 与 lookup 都只收很小的 JSON，1MiB 足够。
	MaxRequestBody = int64(1 << 20)
	// MaxLookupInput 防止有人把 10MB 日志整段粘进查询框。
	MaxLookupInput = 64 << 10

	// 出口 HTTP 客户端参数。
	FeedUserAgent      = "warden/" + "1.0 (+https://github.com/ctkqiang/warden)"
	FeedRetryAttempts  = 3
	FeedRetryBaseDelay = 800 * time.Millisecond

	// 单次同步最多接受的行数，防住恶意源用超大文件打爆内存。
	MaxFeedItems = 500_000
)

// 数据库默认值。
const (
	SQLiteBusyTimeoutMS = 5000
	// MaxPatternLimit 限制聚合查询返回的簇数量，避免 UI 一次拉十万行。
	MaxPatternLimit     = 500
	DefaultPatternLimit = 25
	DefaultQueryLimit   = 100
	MaxQueryLimit       = 5000
	// PruneDefaultDays 是保留窗口：180 天之外的指标不再主动展示。
	PruneDefaultDays = 180
)

// DeveloperMetadata 是项目署名，banner / version / 关于页共用。
var DeveloperMetadata = model.Developer{
	Name:         "钟智强",
	Organisation: "哪吒网络安全",
	Email:        "johnmelodymel@qq.com",
	Weixin:       "ctkqiang",
	Version:      EffectiveVersion(),
	ProjectUrl:   REPO,
}
