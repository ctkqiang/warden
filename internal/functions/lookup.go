package functions

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ctkqiang/warden/internal/analyzer"
	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// lookupOutcome 汇总一次查询，决定退出码。
type lookupOutcome struct {
	Exact    int
	Pattern  int
	Unknown  int
	Invalid  int
	Verdicts []model.Verdict
}

// Lookup 实现 `warden lookup`：单个指标、文件或 stdin 批量研判。
func Lookup(arguments []string) error {
	var (
		inputs     []string
		readStdin  bool
		filePath   string
		withEnrich bool
		limit      = 100
	)

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("lookup")

			return nil
		case argument == "--stdin":
			readStdin = true
		case argument == "--enrich":
			withEnrich = true
		case argument == "--file":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--file"))
			}

			index++
			filePath = arguments[index]
		case strings.HasPrefix(argument, "--file="):
			filePath = strings.TrimPrefix(argument, "--file=")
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
			// 全局参数已由 app 解析。
		case strings.HasPrefix(argument, "-"):
			return usageError(tr("err.unknown_flag", argument))
		default:
			inputs = append(inputs, argument)
		}
	}

	if readStdin {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)

		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				inputs = append(inputs, line)
			}
		}

		if err := scanner.Err(); err != nil {
			return runtimeError(errors.New(tr("err.io", err)))
		}
	}

	if filePath != "" {
		payload, err := os.ReadFile(filePath)
		if err != nil {
			return runtimeError(errors.New(tr("err.io", err)))
		}

		for _, line := range strings.Split(string(payload), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				inputs = append(inputs, line)
			}
		}
	}

	if len(inputs) == 0 {
		return usageError(tr("err.empty_query"))
	}

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	ctx := context.Background()
	service := analyzer.New(store, Current().Lang)

	outcome := lookupOutcome{Verdicts: make([]model.Verdict, 0, len(inputs))}

	for _, input := range inputs {
		if len(outcome.Verdicts) >= limit {
			break
		}

		verdict, err := service.Lookup(ctx, input)
		if err != nil {
			return runtimeError(errors.New(tr("err.db_query", err)))
		}

		if verdict.Multi {
			outcome.Verdicts = append(outcome.Verdicts, verdict.Results...)
		} else {
			outcome.Verdicts = append(outcome.Verdicts, verdict)
		}
	}

	if len(outcome.Verdicts) > limit {
		outcome.Verdicts = outcome.Verdicts[:limit]
	}

	for _, verdict := range outcome.Verdicts {
		switch verdict.Verdict {
		case model.VerdictExact:
			outcome.Exact++
		case model.VerdictPattern:
			outcome.Pattern++
		case model.VerdictInvalid:
			outcome.Invalid++
		default:
			outcome.Unknown++
		}
	}

	if Current().JSON {
		payload := any(outcome.Verdicts[0])

		if len(outcome.Verdicts) != 1 {
			payload = map[string]any{
				"count":   len(outcome.Verdicts),
				"exact":   outcome.Exact,
				"pattern": outcome.Pattern,
				"unknown": outcome.Unknown,
				"invalid": outcome.Invalid,
				"results": outcome.Verdicts,
			}
		}

		if err := outputJSON(payload); err != nil {
			return err
		}
	} else {
		printVerdicts(outcome)
	}

	if withEnrich {
		if err := enrichVerdicts(ctx, outcome.Verdicts); err != nil {
			return err
		}
	}

	switch {
	case outcome.Exact > 0:
		return nil
	case outcome.Pattern > 0:
		return nil
	case outcome.Invalid == len(outcome.Verdicts):
		return usageError(tr("err.invalid_indicator", outcome.Verdicts[0].Query))
	default:
		return notFoundError(tr("err.lookup_missing", outcome.Verdicts[0].Query))
	}
}

// printVerdicts 输出人类可读的研判结果。
func printVerdicts(outcome lookupOutcome) {
	utilities.Heading(tr("lookup.title"), tr("lookup.summary", outcome.Exact, outcome.Pattern, outcome.Unknown))

	for index, verdict := range outcome.Verdicts {
		if index > 0 {
			utilities.Rule()
		}

		tone := "info"
		switch verdict.Verdict {
		case model.VerdictExact:
			tone = "danger"
		case model.VerdictPattern:
			tone = "warn"
		case model.VerdictInvalid:
			tone = "neutral"
		}

		utilities.Printf("\n  %s  %s\n", utilities.StatusPaint(verdict.VerdictLabel, tone), utilities.Dim(fmt.Sprintf("%s %d/100", tr("label.score"), verdict.Score)))

		if verdict.Normalized != "" && verdict.Normalized != verdict.Query {
			utilities.Printf("  %s %s\n", utilities.Dim(tr("label.normalized")+":"), verdict.Normalized)
		}

		if verdict.Summary != "" {
			utilities.Printf("  %s\n", verdict.Summary)
		}

		if verdict.Indicator.RootDomain != "" || verdict.Indicator.IPPrefix24 != "" || verdict.Indicator.URLPath != "" {
			utilities.Printf("  %s\n", utilities.Dim(fmt.Sprintf("%s=%s  %s=%s  %s=%s",
				tr("label.root_domain"), verdict.Indicator.RootDomain,
				tr("label.ip_prefix"), verdict.Indicator.IPPrefix24,
				tr("label.url_path"), verdict.Indicator.URLPath)))
		}

		if len(verdict.Matches) > 0 {
			utilities.Heading(tr("lookup.matches"), "")

			rows := verdict.Matches
			utilities.Table([]utilities.Column[model.IOC]{
				{Header: tr("label.value"), Value: func(record model.IOC) string { return record.Value }, Color: utilities.Cyan},
				{Header: tr("label.family"), Value: func(record model.IOC) string { return firstNonEmptyText(record.MalwareFamily, "—") }},
				{Header: tr("label.sources"), Value: func(record model.IOC) string { return strings.Join(record.Sources, ",") }},
				{Header: tr("label.count"), Value: func(record model.IOC) string { return fmt.Sprintf("%d", record.SourceCount) }, AlignRight: true},
				{Header: tr("label.first_seen"), Value: func(record model.IOC) string { return formatTimestamp(record.FirstSeen) }},
				{Header: tr("label.last_seen"), Value: func(record model.IOC) string { return formatTimestamp(record.LastSeen) }},
			}, rows)
		}

		if len(verdict.Patterns) > 0 {
			utilities.Heading(tr("lookup.pattern_hits"), "")

			rows := verdict.Patterns
			utilities.Table([]utilities.Column[model.PatternHit]{
				{Header: tr("label.type"), Value: func(hit model.PatternHit) string { return patternTitle(model.PatternKind(hit.Kind)) }, Color: utilities.Yellow},
				{Header: tr("label.value"), Value: func(hit model.PatternHit) string { return hit.Value }},
				{Header: tr("label.count"), Value: func(hit model.PatternHit) string { return fmt.Sprintf("%d", hit.Count) }, AlignRight: true},
				{Header: tr("label.score"), Value: func(hit model.PatternHit) string { return fmt.Sprintf("%d", hit.Score) }, AlignRight: true},
				{Header: tr("label.notes"), Value: func(hit model.PatternHit) string { return hit.Detail }},
			}, rows)
		}

		if len(verdict.Notes) > 0 {
			utilities.Heading(tr("lookup.notes"), "")
			for _, note := range verdict.Notes {
				utilities.Printf("  %s %s\n", utilities.Dim("·"), note)
			}
		}
	}

	utilities.Println()
}

// enrichVerdicts 对未命中指标执行被动富化（显式动作，会外发指标）。
func enrichVerdicts(ctx context.Context, verdicts []model.Verdict) error {
	service := enrich.New(enrich.Config{
		ShodanInternetDB: Current().Config.Enrichment.ShodanInternetDB,
		ThreatBookKey:    Current().Config.Enrichment.ThreatBookKey,
		FOFAEmail:        Current().Config.Enrichment.FOFAEmail,
		FOFAKey:          Current().Config.Enrichment.FOFAKey,
	}, 10e9)

	utilities.Heading(tr("enrich.title"), tr("enrich.privacy"))

	for _, verdict := range verdicts {
		if verdict.Verdict != model.VerdictMissing || verdict.Normalized == "" {
			continue
		}

		report, err := service.Enrich(ctx, verdict.Normalized, Current().Lang)
		if err != nil {
			utilities.Printf("  %s %s\n", utilities.Yellow("·"), tr("err.enrich_failed", err))

			continue
		}

		utilities.Printf("\n  %s\n", utilities.Bold(report.Target))

		rows := report.Providers
		utilities.Table([]utilities.Column[model.ProviderResult]{
			{Header: tr("label.provider"), Value: func(result model.ProviderResult) string { return result.Name }, Color: utilities.Cyan},
			{Header: tr("label.status"), Value: func(result model.ProviderResult) string { return providerStatusLabel(result.Status) }},
			{Header: tr("label.duration"), Value: func(result model.ProviderResult) string { return fmt.Sprintf("%dms", result.TookMS) }, AlignRight: true},
		}, rows)
	}

	return nil
}

// firstNonEmptyText 返回第一个非空字符串。
func firstNonEmptyText(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}

func init() {
	utilities.RegisterCommand("lookup", Lookup)
}
