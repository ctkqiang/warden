package functions

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Stats 实现 `warden stats`。
func Stats(arguments []string) error {
	for _, argument := range arguments {
		switch argument {
		case "-h", "--help":
			printCommandHelp("stats")

			return nil
		case "--json":
			// 全局参数。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	ctx := context.Background()

	stats, err := store.Stats(ctx, 0)
	if err != nil {
		return runtimeError(errors.New(tr("err.db_query", err)))
	}

	stats.Patterns = make(map[string]int, len(model.AllPatternKinds))

	for _, kind := range model.AllPatternKinds {
		if count, err := store.CountClusters(ctx, kind); err == nil {
			stats.Patterns[string(kind)] = count
		}
	}

	if Current().JSON {
		return outputJSON(stats)
	}

	utilities.Heading(tr("stats.title"), "")

	pairs := []utilities.KeyValue{
		{Key: tr("label.database"), Value: stats.Database.Path},
		{Key: tr("label.size"), Value: formatBytes(stats.Database.SizeBytes)},
		{Key: tr("stats.wal"), Value: formatBytes(stats.Database.WALSizeBytes)},
		{Key: tr("label.total"), Value: fmt.Sprintf("%d", stats.Database.IOCCount)},
		{Key: tr("stats.feed_count"), Value: fmt.Sprintf("%d", stats.Database.FeedCount)},
	}

	if stats.Database.FirstSeen != nil {
		pairs = append(pairs, utilities.KeyValue{Key: tr("label.first_seen"), Value: formatTimestamp(*stats.Database.FirstSeen)})
	}

	if stats.Database.LastSeen != nil {
		pairs = append(pairs, utilities.KeyValue{Key: tr("label.last_seen"), Value: formatTimestamp(*stats.Database.LastSeen)})
	}

	pairs = append(pairs, utilities.KeyValue{Key: tr("label.observations"), Value: fmt.Sprintf("%d", stats.Totals.Observations)})
	utilities.KeyValues(pairs)

	utilities.Heading(tr("stats.by_type"), "")

	typeRows := make([]model.NameCount, 0, len(stats.ByType))
	for name, count := range stats.ByType {
		typeRows = append(typeRows, model.NameCount{Name: name, Count: count})
	}

	// 固定顺序：按数量降序、同数量按名称升序，避免 map 随机迭代导致输出抖动。
	sort.Slice(typeRows, func(left, right int) bool {
		if typeRows[left].Count == typeRows[right].Count {
			return typeRows[left].Name < typeRows[right].Name
		}

		return typeRows[left].Count > typeRows[right].Count
	})

	utilities.Table([]utilities.Column[model.NameCount]{
		{Header: tr("label.type"), Value: func(item model.NameCount) string { return item.Name }},
		{Header: tr("label.count"), Value: func(item model.NameCount) string { return fmt.Sprintf("%d", item.Count) }, AlignRight: true},
	}, typeRows)

	utilities.Heading(tr("stats.by_family"), "")
	utilities.Table([]utilities.Column[model.NameCount]{
		{Header: tr("label.family"), Value: func(item model.NameCount) string { return item.Name }},
		{Header: tr("label.count"), Value: func(item model.NameCount) string { return fmt.Sprintf("%d", item.Count) }, AlignRight: true},
	}, stats.ByFamily)

	utilities.Heading(tr("stats.by_source"), "")
	utilities.Table([]utilities.Column[model.NameCount]{
		{Header: tr("label.sources"), Value: func(item model.NameCount) string { return item.Name }},
		{Header: tr("label.count"), Value: func(item model.NameCount) string { return fmt.Sprintf("%d", item.Count) }, AlignRight: true},
	}, stats.BySource)

	utilities.Heading(tr("stats.last_sync"), "")

	if stats.LastSync == nil {
		utilities.Println(utilities.Dim("  " + tr("stats.no_sync")))
	} else {
		sync := stats.LastSync
		utilities.KeyValues([]utilities.KeyValue{
			{Key: tr("label.mode"), Value: syncModeLabel(sync.Mode)},
			{Key: tr("label.duration"), Value: (time.Duration(sync.DurationMS) * time.Millisecond).String()},
			{Key: tr("label.feeds"), Value: fmt.Sprintf("%d / %d", sync.FeedsOK, sync.FeedsTotal)},
			{Key: tr("label.new"), Value: fmt.Sprintf("%d", sync.ItemsNew)},
			{Key: tr("label.duplicates"), Value: fmt.Sprintf("%d", sync.Duplicates)},
			{Key: tr("label.last_seen"), Value: formatTimestamp(sync.FinishedAt)},
		})
	}

	if stats.Database.IOCCount == 0 {
		utilities.Println()
		utilities.Println(utilities.Yellow("· ") + tr("db.empty.hint", constants.TOOL_NAME))
	}

	utilities.Println()

	return nil
}

func init() {
	utilities.RegisterCommand("stats", Stats)
}
