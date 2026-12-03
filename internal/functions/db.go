package functions

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
)

// openStore 按当前配置打开数据库并确保结构已迁移。
//
// 所有需要数据库的命令都从这里进：路径解析、目录创建、WAL 配置、
// 结构迁移只在一个地方做，避免某个命令绕过迁移读到半旧结构。
func openStore() (*db.Store, error) {
	path := storage.DatabasePath(Current().Config)

	store, err := db.Open(path)
	if err != nil {
		return nil, runtimeError(fmt.Errorf(tr("err.db_open", path, err)))
	}

	return store, nil
}

// dbInfoReport 是 `db info --json` 的稳定输出。
type dbInfoReport struct {
	Path          string         `json:"path"`
	SizeBytes     int64          `json:"size_bytes"`
	WALSizeBytes  int64          `json:"wal_size_bytes"`
	IOCCount      int            `json:"ioc_count"`
	FeedCount     int            `json:"feed_count"`
	SchemaVersion int            `json:"schema_version"`
	Empty         bool           `json:"empty"`
	LastSync      *model.SyncRun `json:"last_sync"`
}

// Database 实现 `warden db` 子命令族。
func Database(arguments []string) error {
	subcommand := "info"
	rest := arguments

	if len(arguments) > 0 && !strings.HasPrefix(arguments[0], "-") {
		subcommand = arguments[0]
		rest = arguments[1:]
	}

	ctx := context.Background()

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	switch subcommand {
	case "-h", "--help":
		printCommandHelp("db")

		return nil
	case "info":
		return dbInfo(ctx, store)
	case "integrity":
		return dbIntegrity(ctx, store)
	case "vacuum":
		return dbVacuum(ctx, store)
	case "optimize":
		return dbOptimize(ctx, store)
	case "prune":
		return dbPrune(ctx, store, rest)
	case "backup":
		return dbBackup(ctx, store, rest)
	case "reset":
		return dbReset(ctx, store, rest)
	default:
		return usageError(tr("err.unknown_flag", subcommand) + " · " + tr("usage.db"))
	}
}

// dbInfo 输出库体量与最近一次同步。
func dbInfo(ctx context.Context, store *db.Store) error {
	report := dbInfoReport{
		Path:          store.Path(),
		SizeBytes:     store.SizeBytes(),
		WALSizeBytes:  store.WALSizeBytes(),
		SchemaVersion: 0,
	}

	total, err := store.Count(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	report.IOCCount = total
	report.Empty = total == 0

	if version, err := store.SchemaVersion(ctx); err == nil {
		report.SchemaVersion = version
	}

	states, err := store.LoadFeedStates(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	report.FeedCount = len(states)

	lastSync, err := store.LastSyncRun(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	report.LastSync = lastSync

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Heading(tr("db.info.title"), "")

	pairs := []utilities.KeyValue{
		{Key: tr("label.path"), Value: store.Path()},
		{Key: tr("label.size"), Value: formatBytes(report.SizeBytes)},
		{Key: tr("stats.wal"), Value: formatBytes(report.WALSizeBytes)},
		{Key: tr("label.total"), Value: fmt.Sprintf("%d", report.IOCCount)},
		{Key: tr("stats.feed_count"), Value: fmt.Sprintf("%d", report.FeedCount)},
		{Key: tr("db.schema"), Value: fmt.Sprintf("%d", report.SchemaVersion)},
	}

	if report.LastSync != nil {
		pairs = append(pairs,
			utilities.KeyValue{Key: tr("stats.last_sync"), Value: formatTimestamp(report.LastSync.FinishedAt)},
			utilities.KeyValue{Key: tr("label.new"), Value: fmt.Sprintf("%d", report.LastSync.ItemsNew)},
			utilities.KeyValue{Key: tr("label.duplicates"), Value: fmt.Sprintf("%d", report.LastSync.Duplicates)},
		)
	} else {
		pairs = append(pairs, utilities.KeyValue{Key: tr("stats.last_sync"), Value: tr("stats.no_sync")})
	}

	utilities.KeyValues(pairs)

	if report.Empty {
		utilities.Println()
		utilities.Println(utilities.Yellow("· ") + fmt.Sprintf(tr("db.empty.hint"), constants.TOOL_NAME))
	}

	utilities.Println()

	return nil
}

// dbIntegrity 运行 PRAGMA integrity_check。
func dbIntegrity(ctx context.Context, store *db.Store) error {
	result, err := store.IntegrityCheck(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	ok := strings.EqualFold(result, "ok")

	if Current().JSON {
		return outputJSON(struct {
			Status string `json:"status"`
			Detail string `json:"detail"`
		}{Status: statusWord(ok), Detail: result})
	}

	if ok {
		utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.integrity.ok"))

		return nil
	}

	return runtimeError(fmt.Errorf(tr("db.integrity.fail", result)))
}

// dbVacuum 重建库文件并报告回收空间。
func dbVacuum(ctx context.Context, store *db.Store) error {
	started := time.Now()

	reclaimed, err := store.Vacuum(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	elapsed := time.Since(started)

	if Current().JSON {
		return outputJSON(struct {
			ReclaimedBytes int64 `json:"reclaimed_bytes"`
			DurationMS     int64 `json:"duration_ms"`
		}{ReclaimedBytes: reclaimed, DurationMS: elapsed.Milliseconds()})
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.vacuum.done", elapsed.Round(time.Millisecond), formatBytes(reclaimed)))

	return nil
}

// dbOptimize 更新查询计划并截断 WAL。
func dbOptimize(ctx context.Context, store *db.Store) error {
	started := time.Now()

	if err := store.Optimize(ctx); err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	elapsed := time.Since(started)

	if Current().JSON {
		return outputJSON(struct {
			DurationMS int64 `json:"duration_ms"`
		}{DurationMS: elapsed.Milliseconds()})
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.optimize.done", elapsed.Round(time.Millisecond)))

	return nil
}

// dbPrune 按保留窗口删除旧指标。
func dbPrune(ctx context.Context, store *db.Store, arguments []string) error {
	days := constants.PruneDefaultDays
	assumeYes := false

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "--yes" || argument == "-y":
			assumeYes = true
		case argument == "--days":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--days"))
			}

			index++

			parsed, err := strconv.Atoi(arguments[index])
			if err != nil || parsed < 1 || parsed > 3650 {
				return usageError(tr("err.invalid_value", arguments[index], "--days"))
			}

			days = parsed
		case strings.HasPrefix(argument, "--days="):
			parsed, err := strconv.Atoi(strings.TrimPrefix(argument, "--days="))
			if err != nil || parsed < 1 || parsed > 3650 {
				return usageError(tr("err.invalid_value", strings.TrimPrefix(argument, "--days="), "--days"))
			}

			days = parsed
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	if !assumeYes {
		// 非交互场景（cron / systemd）绝不允许静默删除；必须显式 --yes。
		if !utilities.StdinIsTerminal() {
			return usageError(tr("err.destructive"))
		}

		if !utilities.Confirm(tr("db.prune.ask", days), false) {
			utilities.Println(utilities.Dim(tr("err.cancelled")))

			return nil
		}
	}

	cutoff := time.Now().UTC().AddDate(0, 0, -days)

	deleted, err := store.PruneOlderThan(ctx, cutoff)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	if Current().JSON {
		return outputJSON(struct {
			Deleted int64 `json:"deleted"`
			Days    int   `json:"days"`
		}{Deleted: deleted, Days: days})
	}

	if deleted == 0 {
		utilities.Printf("%s %s\n", utilities.Yellow("·"), tr("db.prune.none", days))

		return nil
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.prune.done", deleted, days))

	return nil
}

// dbBackup 生成一致性备份。
func dbBackup(ctx context.Context, store *db.Store, arguments []string) error {
	destination := ""

	for _, argument := range arguments {
		if strings.HasPrefix(argument, "-") {
			return usageError(tr("err.unknown_flag", argument))
		}

		if destination != "" {
			return usageError(tr("usage.db"))
		}

		destination = argument
	}

	if destination == "" {
		destination = filepath.Join(
			storage.Resolve().Backups,
			"warden-"+time.Now().Format("20060102-150405")+".db",
		)
	}

	size, err := store.Backup(ctx, destination)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	if Current().JSON {
		return outputJSON(struct {
			Path      string `json:"path"`
			SizeBytes int64  `json:"size_bytes"`
		}{Path: destination, SizeBytes: size})
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.backup.done", destination, formatBytes(size)))

	return nil
}

// dbReset 清空全部业务数据。
func dbReset(ctx context.Context, store *db.Store, arguments []string) error {
	assumeYes := false

	for _, argument := range arguments {
		switch argument {
		case "--yes", "-y":
			assumeYes = true
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	if !assumeYes {
		if !utilities.StdinIsTerminal() {
			return usageError(tr("err.destructive"))
		}

		if !utilities.Confirm(tr("db.reset.ask"), false) {
			utilities.Println(utilities.Dim(tr("db.reset.cancel")))

			return nil
		}
	}

	removed, err := store.Reset(ctx)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	if Current().JSON {
		return outputJSON(struct {
			Removed int64 `json:"removed"`
		}{Removed: removed})
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("db.reset.done", removed))

	return nil
}

// outputJSON 是 --json 的统一出口。
func outputJSON(payload any) error {
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.json_encode", err)))
	}

	utilities.Println(string(encoded))

	return nil
}

// formatBytes 把字节数压缩成人类可读单位。
//
// 注意后缀下标与循环次数一致：除一次 1024 就是 KiB，不是 MiB。
// 这类差一位的错误在「空库显示 132 MiB」时才会暴露，所以单独抽出来写测试。
func formatBytes(bytes int64) string {
	const unit = 1024

	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}

	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}

	value := float64(bytes)
	exponent := 0

	for value >= unit && exponent < len(suffixes)-1 {
		value /= unit
		exponent++
	}

	return fmt.Sprintf("%.1f %s", value, suffixes[exponent-1])
}

// formatTimestamp 输出本地时区的时间戳；零值返回破折号。
func formatTimestamp(value time.Time) string {
	if value.IsZero() {
		return "—"
	}

	return value.Local().Format("2006-01-02 15:04:05")
}

// statusWord 把布尔值映射为 JSON 状态词。
func statusWord(ok bool) string {
	if ok {
		return "ok"
	}

	return "error"
}

// FormatBytesForTest 仅供测试断言字节格式化，不在生产路径使用。
func FormatBytesForTest(bytes int64) string {
	return formatBytes(bytes)
}

func init() {
	utilities.RegisterCommand("db", Database)
}
