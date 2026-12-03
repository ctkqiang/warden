package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/model"
)

// Filter 是列表/导出查询的过滤条件。
type Filter struct {
	Type   string
	Query  string
	Since  time.Time
	Limit  int
	Offset int
	Order  string
}

// FindExact 按 (type, value) 精确查找。
func (s *Store) FindExact(ctx context.Context, iocType string, value string) (model.IOC, bool, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+iocColumns+` FROM iocs WHERE ioc_type = ? AND normalized_value = ?`,
		iocType, value)

	record, err := scanIOC(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.IOC{}, false, nil
		}

		return model.IOC{}, false, err
	}

	return record, true, nil
}

// FindByRootDomain 返回同注册域的其它指标。
func (s *Store) FindByRootDomain(ctx context.Context, root string, excludeID int64, limit int) ([]model.IOC, error) {
	return s.findByColumn(ctx, "root_domain", root, excludeID, limit)
}

// FindByPrefix 返回同 /24 网段的其它指标。
func (s *Store) FindByPrefix(ctx context.Context, prefix string, excludeID int64, limit int) ([]model.IOC, error) {
	return s.findByColumn(ctx, "ip_prefix_24", prefix, excludeID, limit)
}

// FindByPath 返回复用同一 URI 路径的其它指标。
func (s *Store) FindByPath(ctx context.Context, path string, excludeID int64, limit int) ([]model.IOC, error) {
	return s.findByColumn(ctx, "url_path", path, excludeID, limit)
}

// findByColumn 是按模式列查询的通用实现；列名走白名单，杜绝注入。
func (s *Store) findByColumn(ctx context.Context, column string, value string, excludeID int64, limit int) ([]model.IOC, error) {
	safeColumn, err := ensureColumn(column, "root_domain", "ip_prefix_24", "url_path")
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(value) == "" {
		return nil, nil
	}

	if limit <= 0 || limit > 500 {
		limit = 100
	}

	query := fmt.Sprintf(
		`SELECT %s FROM iocs WHERE %s = ? AND id <> ? ORDER BY last_seen DESC LIMIT ?`,
		iocColumns, safeColumn)

	rows, err := s.db.QueryContext(ctx, query, value, excludeID, limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	return collectIOCs(rows)
}

// Search 是「浏览」用的模糊查询：value / root_domain / malware_family 任一命中。
func (s *Store) Search(ctx context.Context, query string, limit int, offset int) ([]model.IOC, int, error) {
	query = strings.TrimSpace(query)

	if limit <= 0 || limit > 5000 {
		limit = 100
	}

	if offset < 0 {
		offset = 0
	}

	if query == "" {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+iocColumns+` FROM iocs ORDER BY last_seen DESC LIMIT ? OFFSET ?`, limit, offset)
		if err != nil {
			return nil, 0, err
		}

		defer rows.Close()

		records, err := collectIOCs(rows)
		if err != nil {
			return nil, 0, err
		}

		total, err := s.Count(ctx)

		return records, total, err
	}

	pattern := "%" + escapeLike(query) + "%"

	where := `WHERE normalized_value LIKE ? ESCAPE '\'
		OR root_domain LIKE ? ESCAPE '\'
		OR malware_family LIKE ? ESCAPE '\'`

	var total int

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iocs `+where, pattern, pattern, pattern).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT `+iocColumns+` FROM iocs `+where+` ORDER BY last_seen DESC LIMIT ? OFFSET ?`,
		pattern, pattern, pattern, limit, offset)
	if err != nil {
		return nil, 0, err
	}

	defer rows.Close()

	records, err := collectIOCs(rows)

	return records, total, err
}

// buildFilter 把 Filter 编译成 WHERE 子句与参数；List 与 CountFiltered 共用，
// 保证「列表有多少条」与「实际返回多少条」用的是同一套条件。
func buildFilter(filter Filter) (string, []any) {
	conditions := make([]string, 0, 3)
	arguments := make([]any, 0, 4)

	if filter.Type != "" {
		conditions = append(conditions, "ioc_type = ?")
		arguments = append(arguments, filter.Type)
	}

	if filter.Query != "" {
		pattern := "%" + escapeLike(filter.Query) + "%"
		conditions = append(conditions, "(normalized_value LIKE ? ESCAPE '\\' OR root_domain LIKE ? ESCAPE '\\')")
		arguments = append(arguments, pattern, pattern)
	}

	if !filter.Since.IsZero() {
		conditions = append(conditions, "last_seen >= ?")
		arguments = append(arguments, filter.Since.UTC())
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}

	return where, arguments
}

// CountFiltered 返回符合过滤条件的行数（分页与导出用）。
func (s *Store) CountFiltered(ctx context.Context, filter Filter) (int, error) {
	where, arguments := buildFilter(filter)

	var total int

	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iocs `+where, arguments...).Scan(&total)

	return total, err
}

// List 按 Filter 返回指标（导出与 /api/iocs 使用）。
func (s *Store) List(ctx context.Context, filter Filter) ([]model.IOC, error) {
	where, arguments := buildFilter(filter)

	limit := filter.Limit
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}

	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	order := "last_seen DESC"
	if filter.Order == "value" {
		order = "normalized_value ASC"
	}

	rows, err := s.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT %s FROM iocs %s ORDER BY %s LIMIT ? OFFSET ?`, iocColumns, where, order),
		append(arguments, limit, offset)...)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	return collectIOCs(rows)
}

// Count 返回指标总数。
func (s *Store) Count(ctx context.Context) (int, error) {
	var total int

	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iocs`).Scan(&total)

	return total, err
}

// CountByType 返回各类型数量。
func (s *Store) CountByType(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ioc_type, COUNT(*) FROM iocs GROUP BY ioc_type`)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	counts := make(map[string]int, len(model.AllTypes))

	for rows.Next() {
		var (
			iocType string
			count   int
		)

		if err := rows.Scan(&iocType, &count); err != nil {
			return nil, err
		}

		counts[iocType] = count
	}

	return counts, rows.Err()
}

// collectIOCs 把结果集读成切片。
func collectIOCs(rows *sql.Rows) ([]model.IOC, error) {
	records := make([]model.IOC, 0, 32)

	for rows.Next() {
		record, err := scanIOC(rows)
		if err != nil {
			return nil, err
		}

		records = append(records, record)
	}

	return records, rows.Err()
}

// escapeLike 转义 LIKE 通配符，避免用户输入的 % 变成全表匹配。
func escapeLike(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)

	return replacer.Replace(value)
}
