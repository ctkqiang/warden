package db

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// SaveFeedState 写入/更新单个情报源状态。
func (s *Store) SaveFeedState(ctx context.Context, state model.FeedState) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO feeds(
			name, label, label_zh, region, format, category, url, resolved_url,
			status, requires_key, enabled, etag, last_modified, last_run, last_success,
			items_total, items_new, duplicates, duration_ms, error
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			label = excluded.label,
			label_zh = excluded.label_zh,
			region = excluded.region,
			format = excluded.format,
			category = excluded.category,
			url = excluded.url,
			resolved_url = excluded.resolved_url,
			status = excluded.status,
			requires_key = excluded.requires_key,
			enabled = excluded.enabled,
			etag = excluded.etag,
			last_modified = excluded.last_modified,
			last_run = excluded.last_run,
			last_success = excluded.last_success,
			items_total = excluded.items_total,
			items_new = excluded.items_new,
			duplicates = excluded.duplicates,
			duration_ms = excluded.duration_ms,
			error = excluded.error`,
		state.Name, state.Label, state.LabelZH, state.Region, state.Format, state.Category,
		state.URL, state.ResolvedURL, string(state.Status), boolToInt(state.RequiresKey),
		boolToInt(state.Enabled), state.ETag, state.LastMod, nullableTimePtr(state.LastRun),
		nullableTimePtr(state.LastSuccess), state.ItemsTotal, state.ItemsNew, state.Duplicates,
		state.DurationMS, state.Error,
	)

	return err
}

// LoadFeedStates 返回全部情报源状态（按名称排序）。
func (s *Store) LoadFeedStates(ctx context.Context) ([]model.FeedState, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT name, label, label_zh, region, format, category, url, resolved_url,
		        status, requires_key, enabled, etag, last_modified, last_run, last_success,
		        items_total, items_new, duplicates, duration_ms, error
		   FROM feeds ORDER BY name`)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	states := make([]model.FeedState, 0, 12)

	for rows.Next() {
		var (
			state       model.FeedState
			status      string
			requiresKey int
			enabled     int
			lastRun     sql.NullTime
			lastSuccess sql.NullTime
		)

		if err := rows.Scan(
			&state.Name, &state.Label, &state.LabelZH, &state.Region, &state.Format,
			&state.Category, &state.URL, &state.ResolvedURL, &status, &requiresKey,
			&enabled, &state.ETag, &state.LastMod, &lastRun, &lastSuccess,
			&state.ItemsTotal, &state.ItemsNew, &state.Duplicates, &state.DurationMS,
			&state.Error,
		); err != nil {
			return nil, err
		}

		state.Status = model.FeedStatus(status)
		state.RequiresKey = requiresKey == 1
		state.Enabled = enabled == 1
		state.LastRun = timePtr(lastRun)
		state.LastSuccess = timePtr(lastSuccess)

		states = append(states, state)
	}

	return states, rows.Err()
}

// RecordSyncRun 写入一次同步记录并返回自增 id。
func (s *Store) RecordSyncRun(ctx context.Context, run model.SyncRun) (int64, error) {
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO sync_runs(
			started_at, finished_at, mode, feeds_total, feeds_ok, feeds_failed,
			items_total, items_new, duplicates, duration_ms, error
		) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		run.StartedAt, run.FinishedAt, run.Mode, run.FeedsTotal, run.FeedsOK,
		run.FeedsFailed, run.ItemsTotal, run.ItemsNew, run.Duplicates,
		run.DurationMS, run.Error)
	if err != nil {
		return 0, err
	}

	return result.LastInsertId()
}

// LastSyncRun 返回最近一次同步；没有记录时返回 nil。
func (s *Store) LastSyncRun(ctx context.Context) (*model.SyncRun, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, started_at, finished_at, mode, feeds_total, feeds_ok, feeds_failed,
		        items_total, items_new, duplicates, duration_ms, error
		   FROM sync_runs ORDER BY id DESC LIMIT 1`)

	run, err := scanSyncRun(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}

		return nil, err
	}

	return &run, nil
}

// ListSyncRuns 返回最近 N 次同步记录。
func (s *Store) ListSyncRuns(ctx context.Context, limit int) ([]model.SyncRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, started_at, finished_at, mode, feeds_total, feeds_ok, feeds_failed,
		        items_total, items_new, duplicates, duration_ms, error
		   FROM sync_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	runs := make([]model.SyncRun, 0, limit)

	for rows.Next() {
		run, err := scanSyncRun(rows)
		if err != nil {
			return nil, err
		}

		runs = append(runs, run)
	}

	return runs, rows.Err()
}

// scanSyncRun 扫描一行同步记录。
func scanSyncRun(scanner interface{ Scan(dest ...any) error }) (model.SyncRun, error) {
	var (
		run      model.SyncRun
		started  any
		finished any
	)

	if err := scanner.Scan(
		&run.ID, &started, &finished, &run.Mode, &run.FeedsTotal, &run.FeedsOK,
		&run.FeedsFailed, &run.ItemsTotal, &run.ItemsNew, &run.Duplicates,
		&run.DurationMS, &run.Error,
	); err != nil {
		return model.SyncRun{}, err
	}

	run.StartedAt = toTime(started)
	run.FinishedAt = toTime(finished)

	return run, nil
}

// Stats 汇总本地库的 KPI，直接映射为 /api/stats 的响应。
func (s *Store) Stats(ctx context.Context, uptimeSeconds float64) (model.Stats, error) {
	stats := model.Stats{
		Database: model.DatabaseStats{
			Path:         s.path,
			SizeBytes:    s.SizeBytes(),
			WALSizeBytes: s.WALSizeBytes(),
		},
		ByType:        make(map[string]int, len(model.AllTypes)),
		UptimeSeconds: uptimeSeconds,
	}

	for _, iocType := range model.AllTypes {
		stats.ByType[string(iocType)] = 0
	}

	// MIN/MAX 聚合会丢掉列的 DATETIME 声明，驱动只能按字符串返回；
	// 先扫进 any 再统一用 toTime 解析，避免 "unsupported Scan" 错误。
	var (
		firstSeen any
		lastSeen  any
	)

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(first_seen), MAX(last_seen) FROM iocs`).
		Scan(&stats.Database.IOCCount, &firstSeen, &lastSeen); err != nil {
		return stats, err
	}

	stats.Database.FirstSeen = timePtrFromAny(firstSeen)
	stats.Database.LastSeen = timePtrFromAny(lastSeen)

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM feeds`).Scan(&stats.Database.FeedCount); err != nil {
		return stats, err
	}

	typeCounts, err := s.CountByType(ctx)
	if err != nil {
		return stats, err
	}

	for iocType, count := range typeCounts {
		stats.ByType[iocType] = count
	}

	stats.ByFamily, err = s.TopFamilies(ctx, 10)
	if err != nil {
		return stats, err
	}

	stats.BySource, err = s.TopSources(ctx, 10)
	if err != nil {
		return stats, err
	}

	stats.LastSync, err = s.LastSyncRun(ctx)
	if err != nil {
		return stats, err
	}

	var observations int64

	var total int

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(seen_count), 0) FROM iocs`).
		Scan(&total, &observations); err != nil {
		return stats, err
	}

	stats.Totals.Observations = observations
	stats.Totals.Duplicates = observations - int64(total)
	if stats.Totals.Duplicates < 0 {
		stats.Totals.Duplicates = 0
	}

	if stats.LastSync != nil {
		stats.Totals.NewLastSync = stats.LastSync.ItemsNew
	}

	return stats, nil
}

// TopFamilies 返回命中最多的恶意家族。
func (s *Store) TopFamilies(ctx context.Context, limit int) ([]model.NameCount, error) {
	return s.nameCountQuery(ctx,
		`SELECT malware_family, COUNT(*) FROM iocs
		  WHERE malware_family <> '' GROUP BY malware_family
		  ORDER BY COUNT(*) DESC, malware_family ASC LIMIT ?`, limit)
}

// TopSources 按 sources JSON 数组展开统计来源贡献。
//
// json_each 是 SQLite 的 JSON1 表函数：把数组元素变成行，
// 这样「一个指标被 3 个源命中」会正确计入三条来源贡献，而不是只算第一源。
func (s *Store) TopSources(ctx context.Context, limit int) ([]model.NameCount, error) {
	return s.nameCountQuery(ctx,
		`SELECT json_each.value AS source, COUNT(*) FROM iocs, json_each(iocs.sources)
		  GROUP BY json_each.value
		  ORDER BY COUNT(*) DESC, source ASC LIMIT ?`, limit)
}

// nameCountQuery 执行「名称 -> 计数」聚合。
func (s *Store) nameCountQuery(ctx context.Context, query string, limit int) ([]model.NameCount, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}

	rows, err := s.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	items := make([]model.NameCount, 0, limit)

	for rows.Next() {
		var item model.NameCount
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}

		items = append(items, item)
	}

	return items, rows.Err()
}

// SortedTypes 返回按数量降序的类型列表，供 CLI 表格使用。
func (s *Store) SortedTypes(ctx context.Context) ([]model.NameCount, error) {
	counts, err := s.CountByType(ctx)
	if err != nil {
		return nil, err
	}

	items := make([]model.NameCount, 0, len(counts))
	for name, count := range counts {
		items = append(items, model.NameCount{Name: name, Count: count})
	}

	sort.Slice(items, func(left, right int) bool {
		if items[left].Count == items[right].Count {
			return items[left].Name < items[right].Name
		}

		return items[left].Count > items[right].Count
	})

	return items, nil
}

// boolToInt 把 bool 存成 0/1（SQLite 没有布尔类型）。
func boolToInt(value bool) int {
	if value {
		return 1
	}

	return 0
}

// timePtrFromAny 把驱动返回的任意时间表示转成 *time.Time。
func timePtrFromAny(value any) *time.Time {
	parsed := toTime(value)
	if parsed.IsZero() {
		return nil
	}

	return &parsed
}

// nullableTimePtr 把 *time.Time 转成可写入的 NULL/时间值。
func nullableTimePtr(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}

	return value.UTC()
}

// SortSources 返回排序后的来源副本，供 UI 稳定渲染。
func SortSources(sources []string) []string {
	copied := append([]string(nil), sources...)
	sort.Strings(copied)

	return copied
}

var _ = time.Now
