package db

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PruneOlderThan 删除 last_seen 早于 cutoff 的指标，返回删除行数。
//
// 保留窗口是防误报的实用手段：钓鱼域名通常活几天到几周，
// 半年前的最后观测继续留在库里只会让「本地有记录」变成噪音。
func (s *Store) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM iocs WHERE last_seen < ?`, cutoff.UTC())
	if err != nil {
		return 0, err
	}

	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}

	// 删除后立即回收页空间，避免库文件只增不减。
	if deleted > 0 {
		if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return deleted, err
		}
	}

	return deleted, nil
}

// Vacuum 重建库文件并返回回收的字节数。
func (s *Store) Vacuum(ctx context.Context) (int64, error) {
	before := s.SizeBytes()

	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return 0, err
	}

	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return 0, err
	}

	after := s.SizeBytes()
	if before <= after {
		return 0, nil
	}

	return before - after, nil
}

// Optimize 让 SQLite 更新查询计划并截断 WAL。
func (s *Store) Optimize(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `PRAGMA optimize`); err != nil {
		return err
	}

	_, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)

	return err
}

// Backup 用 VACUUM INTO 生成一致性快照。
//
// 直接复制 .db 文件在 WAL 模式下可能拿到「主库有索引、WAL 里还有数据」
// 的中间态；VACUUM INTO 由 SQLite 自己保证快照一致，且不会阻塞读。
func (s *Store) Backup(ctx context.Context, destination string) (int64, error) {
	absolute, err := filepath.Abs(destination)
	if err != nil {
		return 0, err
	}

	if directory := filepath.Dir(absolute); directory != "" {
		if err := os.MkdirAll(directory, 0o750); err != nil {
			return 0, err
		}
	}

	// VACUUM INTO 要求目标不存在；覆盖语义由调用方决定，这里直接替换。
	if _, err := os.Stat(absolute); err == nil {
		if err := os.Remove(absolute); err != nil {
			return 0, err
		}
	}

	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, absolute); err != nil {
		return 0, err
	}

	info, err := os.Stat(absolute)
	if err != nil {
		return 0, err
	}

	return info.Size(), nil
}

// Reset 清空全部业务数据并回收空间。
func (s *Store) Reset(ctx context.Context) (int64, error) {
	var removed int64

	for _, table := range []string{"iocs", "sync_runs", "feeds"} {
		result, err := s.db.ExecContext(ctx, `DELETE FROM `+table)
		if err != nil {
			return removed, err
		}

		if table == "iocs" {
			if affected, err := result.RowsAffected(); err == nil {
				removed = affected
			}
		}
	}

	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM sqlite_sequence WHERE name IN ('iocs', 'sync_runs')`); err != nil {
		// sqlite_sequence 只在有 AUTOINCREMENT 且有插入时存在，忽略该错误。
		_ = err
	}

	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return removed, err
	}

	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return removed, err
	}

	return removed, nil
}

// DeleteIOC 按 id 删除单条指标（误报处理入口，供后续 CLI 使用）。
func (s *Store) DeleteIOC(ctx context.Context, id int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM iocs WHERE id = ?`, id)
	if err != nil {
		return false, err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}

	return affected > 0, nil
}

// NormalizeType 把用户输入的类型名归一化为小写枚举；未知返回空串。
func NormalizeType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "url", "domain", "ip", "hash", "cve":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}
