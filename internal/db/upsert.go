package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// UpsertResult 是一次批量写入的统计。
//
// Existing 是「本次观测到的重复行」：它不等于库里的重复数据，
// 而是这次同步省下来的行数——UI 的「duplicates ignored」KPI 用它。
type UpsertResult struct {
	Inserted int
	Existing int
}

// upsertChunk 是单事务的行数上限。
//
// 一个情报源动辄几万行：单事务虽然最快，但失败时整批回滚、WAL 也会膨胀；
// 5000 行一个事务在「失败只丢一小段」与「提交开销可忽略」之间平衡。
const upsertChunk = 5000

// UpsertBatch 把指标写入库，按 (ioc_type, normalized_value) 去重：
//   - 新指标：插入一行，first_seen=last_seen=now，seen_count=1；
//   - 已存在：不新增行，last_seen 前移、seen_count+1，合并 sources/tags，
//     source_count 等于独立来源数量（多源相互印证的关键指标）。
func (s *Store) UpsertBatch(ctx context.Context, indicators []model.Indicator) (UpsertResult, error) {
	result := UpsertResult{}

	if len(indicators) == 0 {
		return result, nil
	}

	for start := 0; start < len(indicators); start += upsertChunk {
		end := start + upsertChunk
		if end > len(indicators) {
			end = len(indicators)
		}

		inserted, existing, err := s.upsertChunkTx(ctx, indicators[start:end])
		if err != nil {
			return result, err
		}

		result.Inserted += inserted
		result.Existing += existing
	}

	return result, nil
}

// upsertChunkTx 在一个事务里处理一批指标。
func (s *Store) upsertChunkTx(ctx context.Context, indicators []model.Indicator) (int, int, error) {
	transaction, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}

	defer func() {
		_ = transaction.Rollback()
	}()

	lookup, err := transaction.PrepareContext(ctx,
		`SELECT id, sources, tags, confidence, malware_family, first_seen
		   FROM iocs WHERE ioc_type = ? AND normalized_value = ?`)
	if err != nil {
		return 0, 0, err
	}

	defer lookup.Close()

	insert, err := transaction.PrepareContext(ctx,
		`INSERT INTO iocs(
			ioc_type, normalized_value, root_domain, ip_prefix_24, url_path,
			malware_family, tags, sources, source_count, seen_count, confidence,
			first_seen, last_seen
		) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?)`)
	if err != nil {
		return 0, 0, err
	}

	defer insert.Close()

	update, err := transaction.PrepareContext(ctx,
		`UPDATE iocs
		    SET last_seen = ?, seen_count = seen_count + 1, sources = ?,
		        source_count = ?, tags = ?, confidence = ?, malware_family = ?
		  WHERE id = ?`)
	if err != nil {
		return 0, 0, err
	}

	defer update.Close()

	inserted := 0
	existing := 0

	for _, indicator := range indicators {
		prepared, err := prepareIndicator(indicator)
		if err != nil {
			return inserted, existing, err
		}

		var (
			id           int64
			sourcesJSON  string
			tagsJSON     string
			confidence   int
			family       string
			firstSeenRaw any
		)

		err = lookup.QueryRowContext(ctx, string(prepared.Type), prepared.Value).
			Scan(&id, &sourcesJSON, &tagsJSON, &confidence, &family, &firstSeenRaw)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := insert.ExecContext(ctx,
				string(prepared.Type), prepared.Value, prepared.RootDomain, prepared.IPPrefix24,
				prepared.URLPath, prepared.MalwareFamily, encodeStrings(prepared.Tags),
				encodeStrings(prepared.Sources), len(prepared.Sources), prepared.Confidence,
				prepared.FirstSeen, prepared.LastSeen,
			); err != nil {
				return inserted, existing, err
			}

			inserted++

		case err != nil:
			return inserted, existing, err

		default:
			mergedSources := mergeSorted(decodeStrings(sourcesJSON), prepared.Sources)
			mergedTags := mergeSorted(decodeStrings(tagsJSON), prepared.Tags)
			mergedConfidence := confidence
			if prepared.Confidence > mergedConfidence {
				mergedConfidence = prepared.Confidence
			}

			mergedFamily := family
			if mergedFamily == "" {
				mergedFamily = prepared.MalwareFamily
			}

			if _, err := update.ExecContext(ctx,
				prepared.LastSeen, encodeStrings(mergedSources), len(mergedSources),
				encodeStrings(mergedTags), mergedConfidence, mergedFamily, id,
			); err != nil {
				return inserted, existing, err
			}

			existing++
		}
	}

	if err := transaction.Commit(); err != nil {
		return inserted, existing, err
	}

	return inserted, existing, nil
}

// Upsert 是单条写入的便捷包装。
func (s *Store) Upsert(ctx context.Context, indicator model.Indicator) (bool, error) {
	result, err := s.UpsertBatch(ctx, []model.Indicator{indicator})
	if err != nil {
		return false, err
	}

	return result.Inserted > 0, nil
}

// prepareIndicator 校验并补齐默认值。
//
// 校验失败直接报错而不是静默跳过：解析器写出非法类型属于代码缺陷，
// 让它在校验阶段炸掉，比把脏数据写进带唯一约束的表更容易排查。
func prepareIndicator(indicator model.Indicator) (model.Indicator, error) {
	if !indicator.Type.Valid() {
		return indicator, fmt.Errorf("invalid ioc type %q", indicator.Type)
	}

	if indicator.Value == "" {
		return indicator, errors.New("empty indicator value")
	}

	now := time.Now().UTC()

	if indicator.FirstSeen.IsZero() {
		indicator.FirstSeen = now
	} else {
		indicator.FirstSeen = indicator.FirstSeen.UTC()
	}

	if indicator.LastSeen.IsZero() {
		indicator.LastSeen = indicator.FirstSeen
	} else {
		indicator.LastSeen = indicator.LastSeen.UTC()
	}

	if indicator.LastSeen.Before(indicator.FirstSeen) {
		indicator.FirstSeen = indicator.LastSeen
	}

	if indicator.Confidence <= 0 {
		indicator.Confidence = 50
	}

	if indicator.Confidence > 100 {
		indicator.Confidence = 100
	}

	if len(indicator.Sources) == 0 {
		indicator.Sources = []string{"unknown"}
	}

	indicator.Sources = uniqueStrings(indicator.Sources)
	indicator.Tags = uniqueStrings(indicator.Tags)

	return indicator, nil
}

// uniqueStrings 去重并保持顺序；顺手剔除空串。
func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))

	for _, value := range values {
		trimmed := value
		if trimmed == "" || seen[trimmed] {
			continue
		}

		seen[trimmed] = true
		result = append(result, trimmed)
	}

	return result
}

// mergeSorted 合并两个字符串集合，返回排序去重后的结果。
// 排序让 sources JSON 在库里的表示稳定，比较与断言都更容易。
func mergeSorted(existing []string, incoming []string) []string {
	merged := uniqueStrings(append(append([]string{}, existing...), incoming...))
	sort.Strings(merged)

	return merged
}

// EncodeSources 暴露给测试与导出使用的稳定序列化。
func EncodeSources(sources []string) string {
	encoded, _ := json.Marshal(sources)

	return string(encoded)
}
