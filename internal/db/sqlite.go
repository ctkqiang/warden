// Package db 封装 SQLite：建库、去重写入、聚合查询与维护。
//
// 驱动选 modernc.org/sqlite（纯 Go）：CGO_ENABLED=0 才能覆盖
// macOS / Linux / Windows / FreeBSD / Termux 全平台交叉编译，
// 这是「单文件二进制、零运行时依赖」承诺的前提。
package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	sqlite "modernc.org/sqlite"

	"github.com/ctkqiang/warden/internal/constants"
)

//go:embed schema.sql
var schemaSQL string

// schemaVersion 记录结构版本。结构变化时 +1，并在 Migrate 里补迁移分支。
const schemaVersion = 1

// Store 是数据库句柄。
type Store struct {
	path string
	db   *sql.DB
}

// Open 打开（必要时创建）数据库并配置 WAL。
//
// DSN 用 net/url 拼装：macOS 的 Application Support 与 Windows 的
// AppData 路径都可能带空格，手工拼 "file:" + 查询串会打不开。
func Open(path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	if directory := filepath.Dir(absolute); directory != "" {
		if err := os.MkdirAll(directory, constants.DIR_PERMISSION); err != nil {
			return nil, err
		}
	}

	registerPragmas()

	// 刻意用纯文件路径而不是 file: URI：
	//   - Windows 的盘符路径在 URI 里要写成 file:///C:/...，稍有偏差驱动就会
	//     把查询串当文件名的一部分，表现为 "SQL logic error: out of memory"；
	//   - 纯路径在所有平台上语义一致，参数化的 pragma 交给连接钩子处理。
	handle, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, err
	}

	// 连接池与 WAL 的配合：读可以并发，写由 SQLite 串行化；
	// busy_timeout 让并发写等待而不是立刻报 SQLITE_BUSY。
	handle.SetMaxOpenConns(8)
	handle.SetMaxIdleConns(4)
	handle.SetConnMaxLifetime(0)

	ctx := context.Background()

	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()

		return nil, fmt.Errorf("ping %s: %w", absolute, err)
	}

	store := &Store{path: absolute, db: handle}

	if err := store.Migrate(ctx); err != nil {
		_ = handle.Close()

		return nil, fmt.Errorf("migrate %s: %w", absolute, err)
	}

	// SQLite 按 umask 建文件（常见 0644），情报库不该被同机其他用户读到；
	// 显式收紧权限，并顺带处理迁移时已经生成的 WAL/SHM 边车。
	if err := os.Chmod(absolute, constants.FILE_PERMISSION); err != nil {
		return nil, err
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if _, statErr := os.Stat(absolute + suffix); statErr == nil {
			_ = os.Chmod(absolute+suffix, constants.FILE_PERMISSION)
		}
	}

	return store, nil
}

// Migrate 执行幂等结构脚本，并把结构版本写进 meta。
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}

	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES('schema_version', ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		fmt.Sprintf("%d", schemaVersion),
	); err != nil {
		return fmt.Errorf("record schema version: %w", err)
	}

	return nil
}

// Close 关闭连接池。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}

	return s.db.Close()
}

// Path 返回数据库绝对路径。
func (s *Store) Path() string {
	return s.path
}

// SizeBytes 返回主库 + WAL 文件的总字节数（-wal 可能还没生成）。
func (s *Store) SizeBytes() int64 {
	total := fileSize(s.path)
	total += fileSize(s.path + "-wal")
	total += fileSize(s.path + "-shm")

	return total
}

// WALSizeBytes 返回 -wal 文件大小。
func (s *Store) WALSizeBytes() int64 {
	return fileSize(s.path + "-wal")
}

// fileSize 返回文件大小；不存在或不可读时返回 0。
func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}

	return info.Size()
}

// SchemaVersion 返回当前库里的结构版本。
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var raw string

	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}

		return 0, err
	}

	version := 0

	if _, scanErr := fmt.Sscanf(raw, "%d", &version); scanErr != nil {
		return 0, nil
	}

	return version, nil
}

// IntegrityCheck 运行 PRAGMA integrity_check。
func (s *Store) IntegrityCheck(ctx context.Context) (string, error) {
	var result string

	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return "", err
	}

	return strings.TrimSpace(result), nil
}

// JournalMode 返回当前日志模式（wal / delete / memory...）。
// doctor 用它确认 WAL 真的生效，而不是「配置写了但没打开」。
func (s *Store) JournalMode(ctx context.Context) (string, error) {
	var mode string

	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return "", err
	}

	return strings.ToLower(strings.TrimSpace(mode)), nil
}

// pragmaOnce 保证连接钩子只注册一次（package 级 driver 是全局的）。
var pragmaOnce sync.Once

// registerPragmas 为每个新连接设置 PRAGMA。
//
// 为什么必须用连接钩子而不是只执行一次：database/sql 是连接池，
// 每次新建物理连接都会继承 SQLite 的默认值；只在新连接上设一次，
// 后续连接就丢了 busy_timeout，表现为偶发 SQLITE_BUSY。
// 另外先设 busy_timeout 再切 WAL，避免切日志模式时恰好撞上写事务。
func registerPragmas() {
	pragmaOnce.Do(func() {
		sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, _ string) error {
			pragmas := []string{
				fmt.Sprintf("PRAGMA busy_timeout = %d", constants.SQLiteBusyTimeoutMS),
				"PRAGMA synchronous = NORMAL",
				"PRAGMA foreign_keys = ON",
				"PRAGMA journal_mode = WAL",
			}

			for _, pragma := range pragmas {
				if _, err := conn.ExecContext(context.Background(), pragma, []driver.NamedValue{}); err != nil {
					return fmt.Errorf("%s: %w", pragma, err)
				}
			}

			return nil
		})
	})
}
