package functions

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Enrich 实现 `warden enrich <ip|domain>`。
func Enrich(arguments []string) error {
	target := ""
	provider := ""

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("enrich")

			return nil
		case argument == "--provider":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--provider"))
			}

			index++
			provider = arguments[index]
		case strings.HasPrefix(argument, "--provider="):
			provider = strings.TrimPrefix(argument, "--provider=")
		case argument == "--json":
			// 全局参数。
		case strings.HasPrefix(argument, "-"):
			return usageError(tr("err.unknown_flag", argument))
		default:
			if target != "" {
				return usageError(tr("err.invalid_option", argument, tr("usage.enrich")))
			}

			target = argument
		}
	}

	if target == "" {
		return usageError(tr("enrich.no_target"))
	}

	service := enrich.New(enrich.Config{
		ShodanInternetDB: Current().Config.Enrichment.ShodanInternetDB,
		ThreatBookKey:    Current().Config.Enrichment.ThreatBookKey,
		FOFAEmail:        Current().Config.Enrichment.FOFAEmail,
		FOFAKey:          Current().Config.Enrichment.FOFAKey,
	}, 10e9)

	report, err := service.Enrich(context.Background(), target, Current().Lang)
	if err != nil {
		return usageError(fmt.Sprintf(tr("err.invalid_indicator"), target))
	}

	if provider != "" {
		filtered := make([]model.ProviderResult, 0, len(report.Providers))

		for _, item := range report.Providers {
			if strings.EqualFold(item.Name, provider) {
				filtered = append(filtered, item)
			}
		}

		if len(filtered) == 0 {
			return usageError(tr("err.invalid_value", provider, "--provider"))
		}

		report.Providers = filtered
	}

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Heading(tr("enrich.title"), report.Target)

	utilities.Table([]utilities.Column[model.ProviderResult]{
		{Header: tr("label.provider"), Value: func(result model.ProviderResult) string { return result.Name }, Color: utilities.Cyan},
		{Header: tr("label.status"), Value: func(result model.ProviderResult) string { return string(result.Status) }, Color: func(value string) string {
			return utilities.StatusPaint(value, value)
		}},
		{Header: tr("label.duration"), Value: func(result model.ProviderResult) string { return fmt.Sprintf("%dms", result.TookMS) }, AlignRight: true},
	}, report.Providers)

	for _, result := range report.Providers {
		if result.Status == model.ProviderDisabled {
			continue
		}

		if result.Status == model.ProviderError {
			utilities.Printf("\n  %s %s\n", utilities.Yellow("·"), result.Error)

			continue
		}

		if len(result.Data) == 0 {
			continue
		}

		utilities.Heading(result.Name, result.Docs)

		pairs := make([]utilities.KeyValue, 0, 8)

		keys := make([]string, 0, len(result.Data))
		for key := range result.Data {
			keys = append(keys, key)
		}

		// 固定输出顺序，保证多次执行结果可比。
		sort.Strings(keys)

		if len(keys) > 8 {
			keys = keys[:8]
		}

		for _, key := range keys {
			pairs = append(pairs, utilities.KeyValue{
				Key:   key,
				Value: formatProviderValue(result.Data[key]),
			})
		}

		utilities.KeyValues(pairs)
	}

	utilities.Println()
	utilities.Println(utilities.Dim(tr("enrich.privacy")))
	utilities.Println()

	return nil
}

// formatProviderValue 把任意 JSON 值压成一行可读文本。
func formatProviderValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return "—"
	case string:
		return typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, fmt.Sprintf("%v", item))
		}

		return strings.Join(parts, ", ")
	default:
		return fmt.Sprintf("%v", typed)
	}
}

func init() {
	utilities.RegisterCommand("enrich", Enrich)
}
