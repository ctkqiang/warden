package functions

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Sync 实现 `warden sync`：立即抓取全部启用的情报源。
func Sync(arguments []string) error {
	config := Current().Config.Clone()

	var (
		feedNames []string
		dryRun    bool
	)

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("sync")

			return nil
		case argument == "--dry-run":
			dryRun = true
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
		case argument == "--timeout":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--timeout"))
			}

			index++

			if err := applyTimeout(&config, arguments[index]); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--timeout="):
			if err := applyTimeout(&config, strings.TrimPrefix(argument, "--timeout=")); err != nil {
				return err
			}
		case argument == "--concurrency":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--concurrency"))
			}

			index++

			if err := applyConcurrency(&config, arguments[index]); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--concurrency="):
			if err := applyConcurrency(&config, strings.TrimPrefix(argument, "--concurrency=")); err != nil {
				return err
			}
		case argument == "--feed":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--feed"))
			}

			index++

			feedNames = append(feedNames, splitList(arguments[index])...)
		case strings.HasPrefix(argument, "--feed="):
			feedNames = append(feedNames, splitList(strings.TrimPrefix(argument, "--feed="))...)
		case argument == "--json":
			// 全局 --json 已由 app 处理；这里接受它是为了 `sync --json` 的直觉写法。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	manager, store, err := openCollector(config)
	if err != nil {
		return err
	}

	defer store.Close()

	if !Current().JSON {
		utilities.Heading(tr("sync.title"), "")

		enabled := manager.Registry().Enabled(config)
		utilities.StepInfo(tr("sync.starting", len(enabled), config.Region), "")

		if config.RegionIsCN() {
			utilities.StepInfo(tr("sync.region_note", "cn"), "")
		}
	}

	onFeed := func(state model.FeedState) {
		if Current().JSON {
			return
		}

		label := state.Display(string(Current().Lang))
		elapsed := time.Duration(state.DurationMS) * time.Millisecond

		switch state.Status {
		case model.FeedOK:
			utilities.StepOK(fmt.Sprintf(tr("sync.feed.ok", label, state.ItemsTotal, state.ItemsNew, state.Duplicates)), elapsed)
		case model.FeedNotModified:
			utilities.StepInfo(tr("sync.feed.notmod", label), "")
		case model.FeedUnconfigured:
			utilities.StepSkip(label, tr("status.unconfigured"))
		case model.FeedDisabled:
			utilities.StepSkip(label, tr("status.disabled"))
		case model.FeedError:
			utilities.StepFail(label, errors.New(state.Error))
		default:
			utilities.StepInfo(label, string(state.Status))
		}
	}

	started := time.Now()

	report, err := manager.Sync(context.Background(), collector.SyncOptions{
		Feeds:  feedNames,
		DryRun: dryRun,
		Mode:   modeFor(dryRun),
		OnFeed: onFeed,
	})

	if err != nil {
		switch {
		case errors.Is(err, collector.ErrSyncRunning):
			return runtimeError(errors.New(tr("sync.already")))
		case errors.Is(err, collector.ErrNoFeeds):
			return runtimeError(errors.New(tr("sync.no_feeds")))
		default:
			return runtimeError(err)
		}
	}

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Println()

	if dryRun {
		utilities.Println(utilities.Yellow("· ") + tr("sync.dry_run"))
	}

	elapsed := time.Since(started)

	utilities.Printf("%s %s\n",
		utilities.Green("✓"),
		tr("sync.done", elapsed.Round(time.Millisecond), report.Run.FeedsTotal,
			report.Run.FeedsOK, report.Run.FeedsFailed, report.Run.ItemsNew, report.Run.Duplicates))

	total, err := store.Count(context.Background())
	if err == nil {
		utilities.Println(utilities.Dim(fmt.Sprintf(tr("sync.totals"), total)))
	}

	unconfigured := 0

	for _, state := range report.Feeds {
		if state.Status == model.FeedUnconfigured {
			unconfigured++
		}
	}

	if unconfigured > 0 {
		utilities.Println()
		utilities.Println(utilities.Yellow("· ") + fmt.Sprintf(tr("feeds.key"), Current().Config.Path))
	}

	utilities.Println()

	return nil
}

// modeFor 把 dry-run 标记映射为同步模式。
func modeFor(dryRun bool) model.SyncMode {
	if dryRun {
		return model.SyncDryRun
	}

	return model.SyncManual
}

// applyRegion 校验并写入区域。
func applyRegion(config *model.Config, value string) error {
	normalized := strings.ToLower(strings.TrimSpace(value))

	if normalized != "global" && normalized != "cn" {
		return usageError(tr("err.invalid_value", value, "--region"))
	}

	config.Region = normalized

	return nil
}

// applyTimeout 校验并写入请求超时。
func applyTimeout(config *model.Config, value string) error {
	parsed, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || parsed < constants.MinRequestTimeout || parsed > constants.MaxRequestTimeout {
		return usageError(tr("err.invalid_value", value, "--timeout"))
	}

	config.RequestTimeout = parsed.String()

	return nil
}

// applyConcurrency 校验并写入并发度。
func applyConcurrency(config *model.Config, value string) error {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < 1 || parsed > constants.MaxConcurrency {
		return usageError(tr("err.invalid_value", value, "--concurrency"))
	}

	config.Concurrency = parsed

	return nil
}

// splitList 拆分逗号分隔的情报源名单。
func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	values := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			values = append(values, part)
		}
	}

	return values
}

func init() {
	utilities.RegisterCommand("sync", Sync)
}
