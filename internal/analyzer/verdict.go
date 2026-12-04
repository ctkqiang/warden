package analyzer

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

// Store 是研判需要的只读查询能力。
//
// 用接口而不是直接依赖 *db.Store：analyzer 的判定逻辑可以用假数据
// 做单测，也不会把「数据库实现」和「评分规则」绑死在一起。
type Store interface {
	FindExact(ctx context.Context, iocType string, value string) (model.IOC, bool, error)
	FindByRootDomain(ctx context.Context, root string, excludeID int64, limit int) ([]model.IOC, error)
	FindByPrefix(ctx context.Context, prefix string, excludeID int64, limit int) ([]model.IOC, error)
	FindByPath(ctx context.Context, path string, excludeID int64, limit int) ([]model.IOC, error)
	Count(ctx context.Context) (int, error)
	Clusters(ctx context.Context, kind model.PatternKind, limit int) ([]model.Cluster, error)
	CountClusters(ctx context.Context, kind model.PatternKind) (int, error)
}

// Service 是研判入口；语言决定结论文案，规则本身与语言无关。
type Service struct {
	store Store
	lang  i18n.Lang
}

// New 构造研判服务。
func New(store Store, lang i18n.Lang) *Service {
	if lang == "" {
		lang = i18n.EN
	}

	return &Service{store: store, lang: lang}
}

// Lang 返回当前语言。
func (s *Service) Lang() i18n.Lang {
	return s.lang
}

// SetLang 切换结论语言（Web 请求按 Accept-Language 切换时使用）。
func (s *Service) SetLang(lang i18n.Lang) {
	if lang == "" {
		lang = i18n.EN
	}

	s.lang = lang
}

// tr 是带当前语言的三元运算简写。
func (s *Service) tr(key string, args ...any) string {
	return i18n.T(s.lang, key, args...)
}

// Lookup 研判一段输入：单个指标直接给结论；像日志块则拆成多条。
func (s *Service) Lookup(ctx context.Context, raw string) (model.Verdict, error) {
	started := time.Now()

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return s.invalidVerdict(raw, started), nil
	}

	if LooksLikeBulk(trimmed) {
		if indicators := Extract(trimmed); len(indicators) > 1 {
			return s.multiVerdict(ctx, raw, indicators, started)
		}
	}

	indicator, err := Normalize(trimmed)
	if err != nil {
		// 不是单个规范指标时，再试一次「从自由文本里提取」：
		// 分析员经常整行粘贴 `GET hxxp://... 200` 或 `C2 47.98.12.34`，
		// 直接判 invalid 会让日志管道这个核心用法失效。
		if extracted := Extract(trimmed); len(extracted) == 1 {
			return s.evaluate(ctx, raw, extracted[0], started)
		} else if len(extracted) > 1 {
			return s.multiVerdict(ctx, raw, extracted, started)
		}

		return s.invalidVerdict(raw, started), nil
	}

	return s.evaluate(ctx, raw, indicator, started)
}

// LookupIndicator 研判一条已经归一化的指标（批量查询/文件导入使用）。
func (s *Service) LookupIndicator(ctx context.Context, indicator model.Indicator) (model.Verdict, error) {
	return s.evaluate(ctx, indicator.Value, indicator, time.Now())
}

// invalidVerdict 构造「无法识别」结论。
func (s *Service) invalidVerdict(query string, started time.Time) model.Verdict {
	return model.Verdict{
		Query:        query,
		Verdict:      model.VerdictInvalid,
		Risk:         model.RiskUnknown,
		VerdictLabel: s.tr("verdict.invalid.label"),
		Summary:      s.tr("web.summary.invalid"),
		Matches:      []model.IOC{},
		Patterns:     []model.PatternHit{},
		Notes:        []string{s.tr("verdict.invalid.hint")},
		TookMS:       time.Since(started).Milliseconds(),
	}
}

// multiVerdict 把多条指标打包成一个结论，供 UI 列表渲染。
func (s *Service) multiVerdict(ctx context.Context, query string, indicators []model.Indicator, started time.Time) (model.Verdict, error) {
	if len(indicators) > 25 {
		indicators = indicators[:25]
	}

	results := make([]model.Verdict, 0, len(indicators))

	for _, indicator := range indicators {
		result, err := s.evaluate(ctx, indicator.Value, indicator, started)
		if err != nil {
			return model.Verdict{}, err
		}

		results = append(results, result)
	}

	return model.Verdict{
		Query:        query,
		Verdict:      model.VerdictMulti,
		VerdictLabel: s.tr("verdict.multi.label"),
		Summary:      s.tr("web.summary.multi", len(results)),
		Risk:         highestRisk(results),
		Matches:      []model.IOC{},
		Patterns:     []model.PatternHit{},
		Notes:        []string{},
		Multi:        true,
		Count:        len(results),
		Results:      results,
		TookMS:       time.Since(started).Milliseconds(),
	}, nil
}

// evaluate 是核心判定：先精确命中，再看模式关联。
func (s *Service) evaluate(ctx context.Context, query string, indicator model.Indicator, started time.Time) (model.Verdict, error) {
	verdict := model.Verdict{
		Query:      query,
		Normalized: indicator.Value,
		Type:       string(indicator.Type),
		Indicator: model.IndicatorMeta{
			RootDomain: indicator.RootDomain,
			IPPrefix24: indicator.IPPrefix24,
			URLPath:    indicator.URLPath,
		},
		Matches:  []model.IOC{},
		Patterns: []model.PatternHit{},
		Notes:    []string{},
	}

	record, found, err := s.store.FindExact(ctx, string(indicator.Type), indicator.Value)
	if err != nil {
		return verdict, err
	}

	if found {
		verdict.Verdict = model.VerdictExact
		verdict.Matches = append(verdict.Matches, record)
		verdict.Score = exactScore(record)
		verdict.Risk = exactRisk(record)
		verdict.VerdictLabel = s.tr("verdict.exact.label")

		if record.SourceCount >= 2 {
			verdict.Summary = s.tr("web.summary.exact", record.SourceCount)
			verdict.Notes = append(verdict.Notes, s.tr("web.note.corroborated", record.SourceCount))
		} else {
			verdict.Summary = s.tr("web.summary.exact_one")
		}

		if record.MalwareFamily != "" {
			verdict.Notes = append(verdict.Notes, s.tr("web.note.family", record.MalwareFamily))
		}

		verdict.Notes = append(verdict.Notes, s.tr("web.note.recent", formatClock(record.LastSeen)))

		patterns, err := s.patternHits(ctx, indicator, record.ID)
		if err != nil {
			return verdict, err
		}

		verdict.Patterns = patterns
	} else {
		patterns, err := s.patternHits(ctx, indicator, 0)
		if err != nil {
			return verdict, err
		}

		verdict.Patterns = patterns

		if len(patterns) > 0 {
			verdict.Verdict = model.VerdictPattern
			verdict.VerdictLabel = s.tr("verdict.pattern.label")
			verdict.Summary = s.tr("web.summary.pattern", len(patterns))
			verdict.Score = patternScore(patterns)
			verdict.Risk = patternRisk(verdict.Score)
		} else {
			verdict.Verdict = model.VerdictMissing
			verdict.VerdictLabel = s.tr("verdict.not_found.label")
			verdict.Summary = s.tr("web.summary.not_found")
			verdict.Risk = model.RiskInfo
			verdict.Notes = append(verdict.Notes, s.tr("verdict.not_found.hint"))

			total, countErr := s.store.Count(ctx)
			if countErr == nil && total == 0 {
				verdict.Notes = append(verdict.Notes, s.tr("web.note.empty_corpus"))
			}
		}
	}

	verdict.TookMS = time.Since(started).Milliseconds()

	return verdict, nil
}

// patternHits 汇总三种模式证据，按分值降序返回。
func (s *Service) patternHits(ctx context.Context, indicator model.Indicator, excludeID int64) ([]model.PatternHit, error) {
	hits := make([]model.PatternHit, 0, 3)

	if indicator.RootDomain != "" {
		siblings, err := s.store.FindByRootDomain(ctx, indicator.RootDomain, excludeID, 50)
		if err != nil {
			return nil, err
		}

		if len(siblings) > 0 {
			// 只要有 1 条同族指标就值得提醒：注册域相同意味着同一控制者
			// 很可能正在换子域，基础分直接落在「中危」阈值上。
			score := 55 + minInt(len(siblings), 8)*3
			hits = append(hits, model.PatternHit{
				Kind:    string(model.PatternRootDomain),
				Value:   indicator.RootDomain,
				Count:   len(siblings),
				Score:   minInt(score, 75),
				Detail:  s.tr("web.pattern.sibling", len(siblings), indicator.RootDomain),
				Samples: sampleValues(siblings, 5),
			})
		}
	}

	if indicator.IPPrefix24 != "" {
		neighbours, err := s.store.FindByPrefix(ctx, indicator.IPPrefix24, excludeID, 50)
		if err != nil {
			return nil, err
		}

		if len(neighbours) > 0 {
			score := 52 + minInt(len(neighbours), 8)*3
			hits = append(hits, model.PatternHit{
				Kind:    string(model.PatternIPPrefix),
				Value:   indicator.IPPrefix24,
				Count:   len(neighbours),
				Score:   minInt(score, 70),
				Detail:  s.tr("web.pattern.subnet", len(neighbours), indicator.IPPrefix24),
				Samples: sampleValues(neighbours, 5),
			})
		}
	}

	if indicator.URLPath != "" {
		reused, err := s.store.FindByPath(ctx, indicator.URLPath, excludeID, 100)
		if err != nil {
			return nil, err
		}

		// 只有路径在至少 3 个不同注册域上复用时才算「模板指纹」：
		// /index.html、/login 这类通用路径几乎每个站都有，不能当证据。
		domains := make(map[string]bool, len(reused)+1)
		if indicator.RootDomain != "" {
			domains[indicator.RootDomain] = true
		}

		for _, record := range reused {
			if record.RootDomain != "" {
				domains[record.RootDomain] = true
			}
		}

		if len(reused) > 0 && len(domains) >= 3 {
			score := 30 + minInt(len(reused), 10)*3
			hits = append(hits, model.PatternHit{
				Kind:    string(model.PatternURLPath),
				Value:   indicator.URLPath,
				Count:   len(reused),
				Score:   minInt(score, 60),
				Detail:  s.tr("web.pattern.path", len(reused), indicator.URLPath),
				Samples: sampleValues(reused, 5),
			})
		}
	}

	sort.SliceStable(hits, func(left, right int) bool {
		return hits[left].Score > hits[right].Score
	})

	return hits, nil
}

// Clusters 返回打分后的模式聚类。
func (s *Service) Clusters(ctx context.Context, kind model.PatternKind, limit int) ([]model.Cluster, error) {
	if !kind.Valid() {
		kind = model.PatternRootDomain
	}

	clusters, err := s.store.Clusters(ctx, kind, limit)
	if err != nil {
		return nil, err
	}

	for index := range clusters {
		clusters[index].Score, clusters[index].Level = ScoreCluster(clusters[index].Count)
	}

	return clusters, nil
}

// CountClusters 返回某维度的簇数量。
func (s *Service) CountClusters(ctx context.Context, kind model.PatternKind) (int, error) {
	return s.store.CountClusters(ctx, kind)
}

// ScoreCluster 是簇评分的唯一实现：数量越多越像成建制的攻击基础设施。
// 30 分起步是「有关联但不足以定级」；10 个以上同族指标基本可以确认为
// 同一批基础设施。
func ScoreCluster(count int) (int, string) {
	score := 30 + count*4
	if score > 90 {
		score = 90
	}

	switch {
	case count >= 10:
		return score, string(model.RiskHigh)
	case count >= 4:
		return score, string(model.RiskMedium)
	default:
		return score, string(model.RiskLow)
	}
}

// exactScore 是精确命中的置信度分值：基础 90，多源印证与高置信度加分。
func exactScore(record model.IOC) int {
	score := 90 + minInt(record.SourceCount-1, 3)*3

	if record.Confidence >= 80 {
		score += 4
	}

	return minInt(score, 100)
}

// exactRisk 把精确命中映射为风险档位。
func exactRisk(record model.IOC) model.RiskLevel {
	if record.SourceCount >= 2 || record.Confidence >= 85 {
		return model.RiskCritical
	}

	return model.RiskHigh
}

// patternScore 取最高分模式证据，多条证据额外加分（上限 85）。
func patternScore(hits []model.PatternHit) int {
	if len(hits) == 0 {
		return 0
	}

	best := hits[0].Score

	return minInt(best+maxInt(len(hits)-1, 0)*5, 85)
}

// patternRisk 把模式分映射为风险档位：单条弱关联只是低危，多条才有中危。
func patternRisk(score int) model.RiskLevel {
	if score >= 55 {
		return model.RiskMedium
	}

	return model.RiskLow
}

// highestRisk 返回多条结论里最高的风险等级（用于多指标汇总）。
func highestRisk(verdicts []model.Verdict) model.RiskLevel {
	order := map[model.RiskLevel]int{
		model.RiskCritical: 5,
		model.RiskHigh:     4,
		model.RiskMedium:   3,
		model.RiskLow:      2,
		model.RiskInfo:     1,
		model.RiskUnknown:  0,
	}

	best := model.RiskUnknown

	for _, verdict := range verdicts {
		if order[verdict.Risk] > order[best] {
			best = verdict.Risk
		}
	}

	return best
}

// sampleValues 取前 n 条指标的 value 作为样本。
func sampleValues(records []model.IOC, limit int) []string {
	samples := make([]string, 0, limit)

	for _, record := range records {
		if len(samples) >= limit {
			break
		}

		samples = append(samples, record.Value)
	}

	return samples
}

// formatClock 用本地时区输出分钟级时间戳。
func formatClock(value time.Time) string {
	if value.IsZero() {
		return "—"
	}

	return value.Local().Format("2006-01-02 15:04")
}

func minInt(left int, right int) int {
	if left < right {
		return left
	}

	return right
}

func maxInt(left int, right int) int {
	if left > right {
		return left
	}

	return right
}
