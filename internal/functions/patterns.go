package functions

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/analyzer"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// patternsReport 是 `patterns --json` 的稳定输出。
type patternsReport struct {
	Kind     string                     `json:"kind"`
	Clusters map[string][]model.Cluster `json:"clusters"`
	TookMS   int64                      `json:"took_ms"`
}

// Patterns 实现 `warden patterns`：注册域 / /24 网段 / URI 路径三类聚类。
func Patterns(arguments []string) error {
	kindParam := "all"
	limit := constants.DefaultPatternLimit

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("patterns")

			return nil
		case argument == "--kind":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--kind"))
			}

			index++
			kindParam = strings.ToLower(strings.TrimSpace(arguments[index]))
		case strings.HasPrefix(argument, "--kind="):
			kindParam = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(argument, "--kind=")))
		case argument == "--limit":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--limit"))
			}

			index++

			if err := parseLimit(arguments[index], &limit); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--limit="):
			if err := parseLimit(strings.TrimPrefix(argument, "--limit="), &limit); err != nil {
				return err
			}
		case argument == "--json":
			// 全局参数。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	if limit > constants.MaxPatternLimit {
		limit = constants.MaxPatternLimit
	}

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	ctx := context.Background()
	service := analyzer.New(store, Current().Lang)

	response := patternsReport{Kind: kindParam, Clusters: make(map[string][]model.Cluster, len(model.AllPatternKinds))}
	started := time.Now()

	kinds := model.AllPatternKinds

	if kindParam != "all" {
		kind := model.PatternKind(kindParam)
		if !kind.Valid() {
			return usageError(tr("err.invalid_value", kindParam, "--kind"))
		}

		kinds = []model.PatternKind{kind}
	}

	for _, kind := range kinds {
		clusters, err := service.Clusters(ctx, kind, limit)
		if err != nil {
			return runtimeError(fmt.Errorf(tr("err.db_query", err)))
		}

		response.Clusters[string(kind)] = clusters
	}

	response.TookMS = time.Since(started).Milliseconds()

	if Current().JSON {
		return outputJSON(response)
	}

	utilities.Heading(tr("patterns.title"), fmt.Sprintf("%d ms", response.TookMS))

	total := 0

	for _, kind := range kinds {
		clusters := response.Clusters[string(kind)]
		total += len(clusters)

		utilities.Heading(patternTitle(kind), patternHint(kind))

		if len(clusters) == 0 {
			utilities.Println(utilities.Dim("  " + fmt.Sprintf(tr("patterns.empty"), constants.TOOL_NAME)))

			continue
		}

		utilities.Table([]utilities.Column[model.Cluster]{
			{Header: tr("clusters.key"), Value: func(cluster model.Cluster) string { return cluster.Key }, Color: utilities.Cyan},
			{Header: tr("clusters.count"), Value: func(cluster model.Cluster) string { return fmt.Sprintf("%d", cluster.Count) }, AlignRight: true},
			{Header: tr("clusters.score"), Value: func(cluster model.Cluster) string { return fmt.Sprintf("%d", cluster.Score) }, AlignRight: true},
			{Header: tr("clusters.level"), Value: func(cluster model.Cluster) string { return tr("risk." + cluster.Level) }, Color: func(value string) string {
				return utilities.StatusPaint(value, riskToneKey(value))
			}},
			{Header: tr("clusters.sources"), Value: func(cluster model.Cluster) string { return strings.Join(cluster.Sources, ",") }},
			{Header: tr("clusters.samples"), Value: func(cluster model.Cluster) string {
				if len(cluster.Samples) == 0 {
					return "—"
				}

				return utilities.Ellipsis(cluster.Samples[0], 48)
			}},
		}, clusters)
	}

	if total == 0 {
		utilities.Println()
		utilities.Println(utilities.Dim(fmt.Sprintf(tr("patterns.empty"), constants.TOOL_NAME)))
	}

	utilities.Println()

	return nil
}

// patternTitle 返回类别的展示名。
func patternTitle(kind model.PatternKind) string {
	switch kind {
	case model.PatternIPPrefix:
		return tr("clusters.subnet")
	case model.PatternURLPath:
		return tr("clusters.path")
	default:
		return tr("clusters.rootDomain")
	}
}

// patternHint 返回类别的一句话说明。
func patternHint(kind model.PatternKind) string {
	switch kind {
	case model.PatternIPPrefix:
		return tr("patterns.hint.ip_prefix")
	case model.PatternURLPath:
		return tr("patterns.hint.url_path")
	default:
		return tr("patterns.hint.root_domain")
	}
}

// riskToneKey 把本地化后的风险词映射回颜色语义，供 StatusPaint 使用。
func riskToneKey(label string) string {
	switch label {
	case tr("risk.critical"), tr("risk.high"):
		return "error"
	case tr("risk.medium"):
		return "warn"
	case tr("risk.low"), tr("risk.info"):
		return "info"
	default:
		return "neutral"
	}
}

func init() {
	utilities.RegisterCommand("patterns", Patterns)
}
