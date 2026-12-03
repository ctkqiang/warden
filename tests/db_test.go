package tests

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/functions"
	"github.com/ctkqiang/warden/internal/model"
)

// newTestStore 每个测试一个临时库，避免测试之间互相污染。
func newTestStore(t *testing.T) *db.Store {
	t.Helper()

	path := filepath.Join(t.TempDir(), "warden.db")

	store, err := db.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Logf("close store: %v", err)
		}
	})

	return store
}

func testIndicator(iocType model.IOType, value string, source string) model.Indicator {
	return model.Indicator{
		Type:       iocType,
		Value:      value,
		Sources:    []string{source},
		Confidence: 60,
		FirstSeen:  time.Now().UTC().Add(-time.Hour),
		LastSeen:   time.Now().UTC(),
	}
}

// TestUpsertDeduplicatesAndCorroborates 覆盖去重与多源印证：
// 同一指标第二次出现不得新增行，只更新 last_seen/seen_count 并合并来源。
func TestUpsertDeduplicatesAndCorroborates(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	first := testIndicator(model.TypeDomain, "evil.example", "urlhaus")
	first.RootDomain = "evil.example"
	first.FirstSeen = time.Now().UTC().Add(-48 * time.Hour)

	result, err := store.UpsertBatch(ctx, []model.Indicator{first})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	if result.Inserted != 1 || result.Existing != 0 {
		t.Fatalf("first upsert = %+v, want 1 inserted", result)
	}

	second := testIndicator(model.TypeDomain, "evil.example", "openphish")
	second.RootDomain = "evil.example"
	second.MalwareFamily = "Phishing"
	second.Confidence = 90

	result, err = store.UpsertBatch(ctx, []model.Indicator{second})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	if result.Inserted != 0 || result.Existing != 1 {
		t.Fatalf("second upsert = %+v, want 0 inserted / 1 existing", result)
	}

	record, found, err := store.FindExact(ctx, string(model.TypeDomain), "evil.example")
	if err != nil {
		t.Fatalf("find: %v", err)
	}

	if !found {
		t.Fatal("record missing after upsert")
	}

	if record.SourceCount != 2 || len(record.Sources) != 2 {
		t.Errorf("sources = %v (count %d), want two distinct sources", record.Sources, record.SourceCount)
	}

	if record.SeenCount != 2 {
		t.Errorf("seen_count = %d, want 2", record.SeenCount)
	}

	if record.Confidence != 90 {
		t.Errorf("confidence = %d, want max(60,90)=90", record.Confidence)
	}

	if record.MalwareFamily != "Phishing" {
		t.Errorf("family = %q, want Phishing", record.MalwareFamily)
	}

	// first_seen 必须保留第一次观测时间，否则保留策略会误删老指标。
	if time.Since(record.FirstSeen) < 47*time.Hour {
		t.Errorf("first_seen moved forward: %v", record.FirstSeen)
	}

	total, err := store.Count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}

	if total != 1 {
		t.Errorf("total = %d, want 1 row after dedupe", total)
	}
}

// TestClustersAcrossPatternDimensions 验证三种模式维度的聚合与样本。
func TestClustersAcrossPatternDimensions(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	indicators := []model.Indicator{
		{Type: model.TypeURL, Value: "http://a1b2.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus"}},
		{Type: model.TypeURL, Value: "http://c3d4.evil.example/gate.php", RootDomain: "evil.example", URLPath: "/gate.php", Sources: []string{"urlhaus", "openphish"}},
		{Type: model.TypeURL, Value: "http://other.example/gate.php", RootDomain: "other.example", URLPath: "/gate.php", Sources: []string{"openphish"}},
		{Type: model.TypeIP, Value: "47.98.12.11", IPPrefix24: "47.98.12.0/24", Sources: []string{"feodo"}},
		{Type: model.TypeIP, Value: "47.98.12.12", IPPrefix24: "47.98.12.0/24", Sources: []string{"feodo"}},
		{Type: model.TypeIP, Value: "47.98.12.13", IPPrefix24: "47.98.12.0/24", Sources: []string{"feodo", "threatfox"}},
	}

	for index := range indicators {
		if indicators[index].FirstSeen.IsZero() {
			indicators[index].FirstSeen = time.Now().UTC().Add(-time.Minute)
			indicators[index].LastSeen = time.Now().UTC()
			indicators[index].Confidence = 70
		}
	}

	if _, err := store.UpsertBatch(ctx, indicators); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	domains, err := store.Clusters(ctx, model.PatternRootDomain, 10)
	if err != nil {
		t.Fatalf("root domain clusters: %v", err)
	}

	if len(domains) != 2 {
		t.Fatalf("root domains = %d, want 2", len(domains))
	}

	if domains[0].Key != "evil.example" || domains[0].Count != 2 {
		t.Errorf("top domain cluster = %+v", domains[0])
	}

	if len(domains[0].Sources) != 2 {
		t.Errorf("cluster sources = %v, want merged sources", domains[0].Sources)
	}

	if len(domains[0].Samples) == 0 {
		t.Error("cluster samples are empty")
	}

	paths, err := store.Clusters(ctx, model.PatternURLPath, 10)
	if err != nil {
		t.Fatalf("path clusters: %v", err)
	}

	if len(paths) != 1 || paths[0].Key != "/gate.php" || paths[0].Count != 3 {
		t.Errorf("path clusters = %+v", paths)
	}

	subnets, err := store.Clusters(ctx, model.PatternIPPrefix, 10)
	if err != nil {
		t.Fatalf("prefix clusters: %v", err)
	}

	if len(subnets) != 1 || subnets[0].Count != 3 {
		t.Errorf("subnet clusters = %+v", subnets)
	}
}

// TestStatsAndFeedState 验证 KPI 与情报源状态持久化。
func TestStatsAndFeedState(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC()

	if _, err := store.UpsertBatch(ctx, []model.Indicator{
		testIndicator(model.TypeDomain, "a.example", "urlhaus"),
		testIndicator(model.TypeIP, "1.2.3.4", "feodo"),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// 再观测一次第一条，制造一次去重。
	if _, err := store.UpsertBatch(ctx, []model.Indicator{
		testIndicator(model.TypeDomain, "a.example", "openphish"),
	}); err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	state := model.FeedState{
		Name:        "urlhaus",
		Label:       "URLhaus",
		Region:      "global",
		Format:      "csv",
		Category:    "malware",
		URL:         "https://example.invalid/feed.csv",
		Status:      model.FeedOK,
		Enabled:     true,
		LastRun:     &now,
		LastSuccess: &now,
		ItemsTotal:  10,
		ItemsNew:    2,
		Duplicates:  8,
		DurationMS:  42,
	}

	if err := store.SaveFeedState(ctx, state); err != nil {
		t.Fatalf("save feed state: %v", err)
	}

	states, err := store.LoadFeedStates(ctx)
	if err != nil {
		t.Fatalf("load feed states: %v", err)
	}

	if len(states) != 1 || states[0].Name != "urlhaus" || states[0].Status != model.FeedOK {
		t.Fatalf("feed states = %+v", states)
	}

	if states[0].LastSuccess == nil {
		t.Error("last_success was not persisted")
	}

	runID, err := store.RecordSyncRun(ctx, model.SyncRun{
		StartedAt:  now.Add(-time.Second),
		FinishedAt: now,
		Mode:       string(model.SyncManual),
		FeedsTotal: 1,
		FeedsOK:    1,
		ItemsTotal: 10,
		ItemsNew:   2,
		Duplicates: 8,
		DurationMS: 1000,
	})
	if err != nil {
		t.Fatalf("record sync run: %v", err)
	}

	if runID == 0 {
		t.Fatal("sync run id is zero")
	}

	stats, err := store.Stats(ctx, 12.5)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}

	if stats.Database.IOCCount != 2 {
		t.Errorf("ioc count = %d, want 2", stats.Database.IOCCount)
	}

	if stats.ByType["domain"] != 1 || stats.ByType["ip"] != 1 {
		t.Errorf("by type = %v", stats.ByType)
	}

	if stats.LastSync == nil || stats.LastSync.ItemsNew != 2 {
		t.Errorf("last sync = %+v", stats.LastSync)
	}

	if stats.Totals.Duplicates != 1 {
		t.Errorf("lifetime duplicates = %d, want 1", stats.Totals.Duplicates)
	}

	// 来源贡献依赖 SQLite 的 JSON1 表函数；这一断言同时验证驱动自带 JSON1。
	if len(stats.BySource) < 2 {
		t.Errorf("by source = %v, want at least 2 sources", stats.BySource)
	}
}

// TestPruneVacuumAndBackup 覆盖维护操作。
func TestPruneVacuumAndBackup(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	old := time.Now().UTC().AddDate(0, 0, -400)

	stale := model.Indicator{
		Type:      model.TypeDomain,
		Value:     "stale.example",
		Sources:   []string{"urlhaus"},
		FirstSeen: old,
		LastSeen:  old,
	}

	fresh := testIndicator(model.TypeDomain, "fresh.example", "urlhaus")

	if _, err := store.UpsertBatch(ctx, []model.Indicator{stale, fresh}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	deleted, err := store.PruneOlderThan(ctx, time.Now().UTC().AddDate(0, 0, -180))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}

	if deleted != 1 {
		t.Errorf("pruned %d rows, want 1", deleted)
	}

	remaining, err := store.Count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}

	if remaining != 1 {
		t.Errorf("remaining = %d, want 1", remaining)
	}

	if _, err := store.Vacuum(ctx); err != nil {
		t.Fatalf("vacuum: %v", err)
	}

	backupPath := filepath.Join(t.TempDir(), "backup.db")

	size, err := store.Backup(ctx, backupPath)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	if size <= 0 {
		t.Errorf("backup size = %d", size)
	}

	info, err := os.Stat(backupPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("backup file missing or empty: %v", err)
	}

	// 备份必须能独立打开并读出同样的行数。
	restored, err := db.Open(backupPath)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}

	defer restored.Close()

	count, err := restored.Count(ctx)
	if err != nil {
		t.Fatalf("count backup: %v", err)
	}

	if count != 1 {
		t.Errorf("backup row count = %d, want 1", count)
	}

	result, err := store.IntegrityCheck(ctx)
	if err != nil || result != "ok" {
		t.Fatalf("integrity check = %q, %v", result, err)
	}
}

// TestSearchEscapesWildcards 确认用户输入里的 % 不会变成全表匹配。
func TestSearchEscapesWildcards(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	if _, err := store.UpsertBatch(ctx, []model.Indicator{
		testIndicator(model.TypeDomain, "a.example", "urlhaus"),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	records, total, err := store.Search(ctx, "%", 10, 0)
	if err != nil {
		t.Fatalf("search: %v", err)
	}

	if total != 0 || len(records) != 0 {
		t.Errorf("search %% matched %d rows; wildcard escaping is broken", total)
	}

	records, total, err = store.Search(ctx, "a.example", 10, 0)
	if err != nil {
		t.Fatalf("search: %v", err)
	}

	if total != 1 || len(records) != 1 {
		t.Errorf("search a.example = %d rows, want 1", total)
	}
}

// TestFormatBytesUnits 守护字节格式化的单位下标：空库曾因为差一位
// 显示成「132 MiB」，运维看到会以为库坏了。
func TestFormatBytesUnits(t *testing.T) {
	cases := map[int64]string{
		512:      "512 B",
		1024:     "1.0 KiB",
		57344:    "56.0 KiB",
		1048576:  "1.0 MiB",
		67108864: "64.0 MiB",
	}

	for input, expected := range cases {
		if got := functions.FormatBytesForTest(input); got != expected {
			t.Errorf("formatBytes(%d) = %q, want %q", input, got, expected)
		}
	}
}
