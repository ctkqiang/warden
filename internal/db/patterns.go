package db

import (
	"context"
	"sort"

	"github.com/ctkqiang/warden/internal/model"
)

// Clusters 按模式维度聚合。
//
// 返回的 Cluster 只有 Key/Count/Sources/Samples，评分与等级由 analyzer
// 负责：数据库只回答「有多少、来自哪里」，不掺业务判定。
func (s *Store) Clusters(ctx context.Context, kind model.PatternKind, limit int) ([]model.Cluster, error) {
	column, err := ensureColumn(kind.Column(), "root_domain", "ip_prefix_24", "url_path")
	if err != nil {
		return nil, err
	}

	if !kind.Valid() {
		return nil, err
	}

	if limit <= 0 {
		limit = 25
	}

	if limit > 500 {
		limit = 500
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT `+column+` AS key, COUNT(*) AS count
		   FROM iocs
		  WHERE `+column+` <> ''
		  GROUP BY `+column+`
		  ORDER BY count DESC, key ASC
		  LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	clusters := make([]model.Cluster, 0, limit)

	for rows.Next() {
		var cluster model.Cluster
		if err := rows.Scan(&cluster.Key, &cluster.Count); err != nil {
			return nil, err
		}

		clusters = append(clusters, cluster)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	for index := range clusters {
		sources, samples, err := s.clusterEvidence(ctx, column, clusters[index].Key)
		if err != nil {
			return nil, err
		}

		clusters[index].Sources = sources
		clusters[index].Samples = samples
	}

	return clusters, nil
}

// clusterEvidence 取一个簇的来源并集与样本指标。
func (s *Store) clusterEvidence(ctx context.Context, column string, key string) ([]string, []string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT normalized_value, sources FROM iocs
		  WHERE `+column+` = ? ORDER BY last_seen DESC LIMIT 5`, key)
	if err != nil {
		return nil, nil, err
	}

	defer rows.Close()

	sourceSet := make(map[string]bool, 4)
	samples := make([]string, 0, 5)

	for rows.Next() {
		var (
			value   string
			sources string
		)

		if err := rows.Scan(&value, &sources); err != nil {
			return nil, nil, err
		}

		if len(samples) < 5 {
			samples = append(samples, value)
		}

		for _, source := range decodeStrings(sources) {
			sourceSet[source] = true
		}
	}

	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	sources := make([]string, 0, len(sourceSet))
	for source := range sourceSet {
		sources = append(sources, source)
	}

	sort.Strings(sources)

	return sources, samples, nil
}

// CountClusters 返回某维度的簇数量，用于 stats 概览。
func (s *Store) CountClusters(ctx context.Context, kind model.PatternKind) (int, error) {
	column, err := ensureColumn(kind.Column(), "root_domain", "ip_prefix_24", "url_path")
	if err != nil {
		return 0, err
	}

	var count int

	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM (SELECT 1 FROM iocs WHERE `+column+` <> '' GROUP BY `+column+`)`).Scan(&count)

	return count, err
}
