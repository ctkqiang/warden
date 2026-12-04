package functions

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// feedsReport 是 `warden feeds --json` 的稳定输出。
type feedsReport struct {
	Feeds    []model.FeedState `json:"feeds"`
	Count    int               `json:"count"`
	LastSync *model.SyncRun    `json:"last_sync"`
}

// Feeds 实现 `warden feeds`：列出目录与上次同步状态。
func Feeds(arguments []string) error {
	config := Current().Config.Clone()

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("feeds")

			return nil
		case argument == "--region":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--region"))
			}

			index++

			if err := applyRegion(&config, arguments[index]); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--region="):
			if err := applyRegion(&config, strings.TrimPrefix(argument, "--region=")); err != nil {
				return err
			}
		case argument == "--json":
			// 全局 --json 已处理。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	manager, store, err := openCollector(config)
	if err != nil {
		return err
	}

	defer store.Close()

	ctx := context.Background()

	states, err := manager.FeedStates(ctx)
	if err != nil {
		return runtimeError(errors.New(tr("err.db_query", err)))
	}

	lastSync, err := store.LastSyncRun(ctx)
	if err != nil {
		return runtimeError(errors.New(tr("err.db_query", err)))
	}

	report := feedsReport{Feeds: states, Count: len(states), LastSync: lastSync}

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Heading(tr("feeds.title"), fmt.Sprintf("%d · %s", len(states), regionLabel(config.Region)))

	rows := make([]model.FeedState, len(states))
	copy(rows, states)

	utilities.Table([]utilities.Column[model.FeedState]{
		{
			Header: tr("label.name"),
			Value: func(state model.FeedState) string {
				return state.Display(string(Current().Lang))
			},
		},
		{
			Header: tr("label.status"),
			Value: func(state model.FeedState) string {
				return statusLabel(state.Status)
			},
			Color: func(value string) string {
				return paintStatus(value)
			},
		},
		{
			Header: tr("label.items"),
			Value: func(state model.FeedState) string {
				return fmt.Sprintf("%d", state.ItemsTotal)
			},
			AlignRight: true,
		},
		{
			Header: tr("label.new"),
			Value: func(state model.FeedState) string {
				return fmt.Sprintf("%d", state.ItemsNew)
			},
			AlignRight: true,
		},
		{
			Header: tr("label.duplicates"),
			Value: func(state model.FeedState) string {
				return fmt.Sprintf("%d", state.Duplicates)
			},
			AlignRight: true,
		},
		{
			Header: tr("label.last_success"),
			Value: func(state model.FeedState) string {
				if state.LastSuccess == nil {
					return "—"
				}

				return formatTimestamp(*state.LastSuccess)
			},
		},
	}, rows)

	unconfigured := 0

	for _, state := range states {
		if state.Status == model.FeedUnconfigured {
			unconfigured++
		}
	}

	utilities.Println()

	if unconfigured > 0 {
		utilities.Println(utilities.Yellow("· ") + tr("feeds.key", config.Path))
	}

	utilities.Println(utilities.Dim(tr("feeds.hint", config.Path)))

	if lastSync != nil {
		utilities.Println(utilities.Dim(fmt.Sprintf("%s %s · %s", tr("stats.last_sync"), formatTimestamp(lastSync.FinishedAt), syncModeLabel(lastSync.Mode))))
	}

	utilities.Println()

	return nil
}

// statusLabel 返回状态的中文/英文标签；缺翻译时回落原始状态。
func statusLabel(status model.FeedStatus) string {
	key := "status." + string(status)

	label := tr(key)
	if label == key {
		return string(status)
	}

	return label
}

// paintStatus 给状态列上色。
func paintStatus(label string) string {
	lowered := strings.ToLower(label)

	switch {
	case strings.Contains(lowered, "ok"), strings.Contains(lowered, "正常"), strings.Contains(lowered, "无变化"):
		return utilities.Green(label)
	case strings.Contains(lowered, "error"), strings.Contains(lowered, "错误"), strings.Contains(lowered, "失败"):
		return utilities.Red(label)
	case strings.Contains(lowered, "key"), strings.Contains(lowered, "缺少"), strings.Contains(lowered, "disabled"), strings.Contains(lowered, "禁用"):
		return utilities.Yellow(label)
	default:
		return utilities.Cyan(label)
	}
}

func init() {
	utilities.RegisterCommand("feeds", Feeds)
}
