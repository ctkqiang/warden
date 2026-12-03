package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

// ErrSyncRunning 表示已有同步任务在跑（同进程内 singleflight）。
var ErrSyncRunning = errors.New("a sync is already running")

// ErrNoFeeds 表示没有启用的情报源。
var ErrNoFeeds = errors.New("no feeds enabled")

// SyncOptions 控制一次同步。
type SyncOptions struct {
	// Feeds 为空表示全部启用源；指定时只跑这些（含被禁用源会报错）。
	Feeds []string
	// DryRun 抓取并解析，但不写库、不写状态。
	DryRun bool
	Mode   model.SyncMode
	// OnFeed 在每个源完成时回调（CLI 进度行 / UI 轮询都靠它）。
	OnFeed func(model.FeedState)
}

// Manager 编排抓取、解析、入库与调度。
type Manager struct {
	config   model.Config
	store    *db.Store
	registry *Registry
	fetcher  *Fetcher
	logger   *slog.Logger
	lang     i18n.Lang

	mu      sync.Mutex
	running bool
	last    *model.SyncReport
}

// NewManager 构造采集器。
func NewManager(config model.Config, store *db.Store, lang i18n.Lang, logger *slog.Logger) (*Manager, error) {
	registry, err := NewRegistry(config.Feeds.Extra)
	if err != nil {
		return nil, err
	}

	userAgent := fmt.Sprintf("%s/%s (+%s)",
		constants.TOOL_NAME, constants.EffectiveVersion(), constants.REPO)

	fetcher, err := NewFetcher(config.Timeout(), config.Proxy, userAgent)
	if err != nil {
		return nil, err
	}

	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		config:   config,
		store:    store,
		registry: registry,
		fetcher:  fetcher,
		logger:   logger,
		lang:     lang,
	}, nil
}

// Registry 返回情报源目录。
func (m *Manager) Registry() *Registry {
	return m.registry
}

// Running 判断是否有同步任务在跑。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.running
}

// LastReport 返回最近一次同步报告。
func (m *Manager) LastReport() *model.SyncReport {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.last
}

// Sync 执行一次同步。
//
// 流程刻意分成两段：并发抓取+解析，单协程顺序写库。
// SQLite 同一时刻只允许一个写事务；先并行把网络/解析的等待时间重叠起来，
// 再把写操作串行化，既跑满带宽又避免 SQLITE_BUSY 与锁等待。
func (m *Manager) Sync(ctx context.Context, options SyncOptions) (model.SyncReport, error) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()

		return model.SyncReport{}, ErrSyncRunning
	}

	m.running = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()

	started := time.Now().UTC()

	feeds, err := m.selectFeeds(options.Feeds)
	if err != nil {
		return model.SyncReport{}, err
	}

	if len(feeds) == 0 {
		return model.SyncReport{}, ErrNoFeeds
	}

	if options.Mode == "" {
		options.Mode = model.SyncManual
	}

	previous := m.previousStates(ctx)

	results := make(chan feedOutcome, len(feeds))
	semaphore := make(chan struct{}, m.config.Concurrency)

	var wait sync.WaitGroup

	for _, feed := range feeds {
		wait.Add(1)

		go func(feed model.FeedDefinition) {
			defer wait.Done()

			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			results <- m.processFeed(ctx, feed, previous[feed.Name], options.DryRun)
		}(feed)
	}

	go func() {
		wait.Wait()
		close(results)
	}()

	report := model.SyncReport{DryRun: options.DryRun}
	states := make([]model.FeedState, 0, len(feeds))

	for outcome := range results {
		state := outcome.state

		// 单写者：抓取协程只解析，写库统一在这里顺序执行。
		if !options.DryRun && len(outcome.indicators) > 0 {
			upserted, err := m.store.UpsertBatch(ctx, outcome.indicators)
			if err != nil {
				now := time.Now().UTC()
				state.Status = model.FeedError
				state.Error = fmt.Sprintf("store: %v", err)
				state.LastRun = &now

				outcome.err = err
			} else {
				now := time.Now().UTC()
				state.ItemsNew = upserted.Inserted
				state.Duplicates = upserted.Existing
				state.Status = model.FeedOK
				state.LastRun = &now
				state.LastSuccess = &now
				state.Error = ""
			}
		}

		states = append(states, state)

		if !options.DryRun {
			if err := m.store.SaveFeedState(ctx, state); err != nil {
				m.logger.Warn("save feed state failed", "feed", state.Name, "error", err)
			}
		}

		if options.OnFeed != nil {
			options.OnFeed(state)
		}

		if outcome.err != nil {
			m.logger.Warn("feed failed", "feed", state.Name, "error", outcome.err)
		}

		report.Run.ItemsTotal += state.ItemsTotal
		report.Run.ItemsNew += state.ItemsNew
		report.Run.Duplicates += state.Duplicates

		if state.Status == model.FeedOK || state.Status == model.FeedNotModified {
			report.Run.FeedsOK++
		} else {
			report.Run.FeedsFailed++
		}
	}

	sort.Slice(states, func(left, right int) bool {
		return states[left].Name < states[right].Name
	})

	finished := time.Now().UTC()

	report.Run.FeedsTotal = len(feeds)
	report.Run.StartedAt = started
	report.Run.FinishedAt = finished
	report.Run.Mode = string(options.Mode)
	report.Run.DurationMS = finished.Sub(started).Milliseconds()
	report.Feeds = states

	if !options.DryRun {
		if id, err := m.store.RecordSyncRun(ctx, report.Run); err != nil {
			m.logger.Warn("record sync run failed", "error", err)
		} else {
			report.Run.ID = id
		}
	}

	m.mu.Lock()
	m.last = &report
	m.mu.Unlock()

	return report, nil
}

// feedOutcome 是单个源的执行结果。
//
// indicators 由抓取协程产出、由 Sync 的主循环统一写库：SQLite 同一时刻
// 只允许一个写事务，写操作集中在一个 goroutine 里才能既保序又避免 BUSY。
type feedOutcome struct {
	state      model.FeedState
	indicators []model.Indicator
	err        error
}

// processFeed 抓取、解析、入库单个源。
func (m *Manager) processFeed(ctx context.Context, feed model.FeedDefinition, previous model.FeedState, dryRun bool) feedOutcome {
	started := time.Now()

	state := model.FeedState{
		Name:        feed.Name,
		Label:       feed.Label,
		LabelZH:     feed.LabelZH,
		Region:      feed.Region,
		Format:      string(feed.Format),
		Category:    feed.Category,
		URL:         feed.URL,
		ResolvedURL: previous.ResolvedURL,
		Status:      model.FeedRunning,
		Enabled:     true,
		RequiresKey: feed.RequiresKey,
		ETag:        previous.ETag,
		LastMod:     previous.LastMod,
		LastRun:     previous.LastRun,
		LastSuccess: previous.LastSuccess,
	}

	candidates, configured := CandidateURLs(feed, m.config.RegionIsCN(), m.config.Feeds.AbuseCHAuthKey)
	if !configured {
		state.Status = model.FeedUnconfigured
		state.DurationMS = time.Since(started).Milliseconds()

		return feedOutcome{state: state}
	}

	var lastErr error

	for _, candidate := range candidates {
		request := FetchRequest{
			URL:      candidate,
			Timeout:  m.config.Timeout(),
			MaxBytes: m.config.MaxFeedBytes,
		}

		// 条件请求只发给「上次成功解析的那个 URL」：镜像与源站的 ETag 不通用，
		// 发给别的镜像可能拿到 304 而内容其实变了（或反之）。
		if candidate == previous.ResolvedURL {
			request.ETag = previous.ETag
			request.LastModified = previous.LastMod
		}

		result, err := m.fetcher.Fetch(ctx, request)
		if err != nil {
			var authErr *AuthRequiredError
			if errors.As(err, &authErr) {
				state.Status = model.FeedUnconfigured
				state.Error = ""
				state.DurationMS = time.Since(started).Milliseconds()

				return feedOutcome{state: state, err: nil}
			}

			lastErr = err
			m.logger.Debug("feed attempt failed", "feed", feed.Name, "url", candidate, "error", err)

			continue
		}

		state.ResolvedURL = candidate
		state.ETag = result.ETag
		state.LastMod = result.LastModified

		if result.NotModified {
			now := time.Now().UTC()
			state.Status = model.FeedNotModified
			state.LastRun = &now
			state.DurationMS = time.Since(started).Milliseconds()

			return feedOutcome{state: state}
		}

		indicators, parseErr := Parse(feed, result.Body, time.Now().UTC())
		if parseErr != nil {
			lastErr = fmt.Errorf("parse: %w", parseErr)

			continue
		}

		indicators = m.decorate(feed, indicators)

		state.ItemsTotal = len(indicators)

		state.ItemsTotal = len(indicators)
		state.Status = model.FeedOK
		state.DurationMS = time.Since(started).Milliseconds()

		if dryRun {
			now := time.Now().UTC()
			state.LastRun = &now

			return feedOutcome{state: state}
		}

		// 解析结果交给 Sync 的主循环写库（单写者），这里只回传。
		return feedOutcome{state: state, indicators: indicators}
	}

	now := time.Now().UTC()
	state.Status = model.FeedError
	state.LastRun = &now
	state.DurationMS = time.Since(started).Milliseconds()

	if lastErr != nil {
		state.Error = lastErr.Error()
	} else {
		state.Error = "all mirrors failed"
	}

	return feedOutcome{state: state, err: lastErr}
}

// decorate 补齐来源、家族、置信度与时间去重，并做单源内合并。
//
// 单源内同值多次出现（同一 URL 被多个标签命中）不应写成多行：
// here 先合并，跨源的合并交给 SQLite 的 UPSERT。
func (m *Manager) decorate(feed model.FeedDefinition, indicators []model.Indicator) []model.Indicator {
	now := time.Now().UTC()

	merged := make(map[string]model.Indicator, len(indicators))
	order := make([]string, 0, len(indicators))

	for _, indicator := range indicators {
		if !indicator.Type.Valid() || indicator.Value == "" {
			continue
		}

		if indicator.MalwareFamily == "" {
			indicator.MalwareFamily = feed.Family
		}

		if indicator.Confidence <= 0 {
			indicator.Confidence = 50
		}

		if indicator.FirstSeen.IsZero() {
			indicator.FirstSeen = now
		}

		if indicator.LastSeen.IsZero() {
			indicator.LastSeen = indicator.FirstSeen
		}

		indicator.Sources = []string{feed.Name}

		key := indicator.NormalizedKey()

		existing, found := merged[key]
		if !found {
			merged[key] = indicator
			order = append(order, key)

			continue
		}

		existing.Confidence = max(existing.Confidence, indicator.Confidence)

		if existing.MalwareFamily == "" {
			existing.MalwareFamily = indicator.MalwareFamily
		}

		if indicator.FirstSeen.Before(existing.FirstSeen) {
			existing.FirstSeen = indicator.FirstSeen
		}

		if indicator.LastSeen.After(existing.LastSeen) {
			existing.LastSeen = indicator.LastSeen
		}

		existing.Tags = mergeStrings(existing.Tags, indicator.Tags)
		merged[key] = existing
	}

	result := make([]model.Indicator, 0, len(order))

	for _, key := range order {
		result = append(result, merged[key])

		if len(result) >= constants.MaxFeedItems {
			break
		}
	}

	return result
}

// previousStates 读取上次的源状态，供条件请求与「上次成功」沿用。
func (m *Manager) previousStates(ctx context.Context) map[string]model.FeedState {
	states := make(map[string]model.FeedState)

	stored, err := m.store.LoadFeedStates(ctx)
	if err != nil {
		m.logger.Warn("load feed states failed", "error", err)

		return states
	}

	for _, state := range stored {
		states[state.Name] = state
	}

	return states
}

// selectFeeds 解析 --feed 过滤并拒绝未知/禁用源。
func (m *Manager) selectFeeds(names []string) ([]model.FeedDefinition, error) {
	enabled := m.registry.Enabled(m.config)

	if len(names) == 0 {
		return enabled, nil
	}

	requested := make(map[string]bool, len(names))

	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		requested[name] = true
	}

	selected := make([]model.FeedDefinition, 0, len(requested))
	unknown := make([]string, 0, len(requested))

	for _, feed := range enabled {
		if requested[feed.Name] {
			selected = append(selected, feed)
			delete(requested, feed.Name)
		}
	}

	for name := range requested {
		if _, exists := m.registry.Get(name); exists {
			unknown = append(unknown, name+" (disabled)")
		} else {
			unknown = append(unknown, name)
		}
	}

	if len(unknown) > 0 {
		sort.Strings(unknown)

		return nil, fmt.Errorf("unknown or disabled feed(s): %s", strings.Join(unknown, ", "))
	}

	return selected, nil
}

// FeedStates 合并内置目录与库内状态，返回可直接展示的列表。
//
// 状态优先级：禁用 > 缺 Key > 库内状态（running 视为 pending，
// 因为进程重启后不可能还有任务在跑）。
func (m *Manager) FeedStates(ctx context.Context) ([]model.FeedState, error) {
	stored := m.previousStates(ctx)

	states := make([]model.FeedState, 0, len(m.registry.List()))

	for _, feed := range m.registry.List() {
		state, exists := stored[feed.Name]

		if !exists {
			state = model.FeedState{
				Name:   feed.Name,
				Status: model.FeedPending,
			}
		}

		state.Label = feed.Label
		state.LabelZH = feed.LabelZH
		state.Region = feed.Region
		state.Format = string(feed.Format)
		state.Category = feed.Category
		state.URL = feed.URL
		state.RequiresKey = feed.RequiresKey
		state.Enabled = !m.config.FeedDisabled(feed.Name)

		switch {
		case !state.Enabled:
			state.Status = model.FeedDisabled
		case feed.RequiresKey && m.config.Feeds.AbuseCHAuthKey == "":
			state.Status = model.FeedUnconfigured
		case state.Status == model.FeedRunning || state.Status == "":
			state.Status = model.FeedPending
		}

		states = append(states, state)
	}

	sort.Slice(states, func(left, right int) bool {
		return states[left].Name < states[right].Name
	})

	return states, nil
}

// StartScheduler 启动后台同步：启动时先跑一次（可选），之后按间隔重复。
//
// 返回的函数用于停止调度；ctx 取消同样会停止。
func (m *Manager) StartScheduler(ctx context.Context, interval time.Duration, runInitial bool) func() {
	stop := make(chan struct{})

	var once sync.Once

	go func() {
		if runInitial {
			if _, err := m.Sync(ctx, SyncOptions{Mode: model.SyncBoot}); err != nil && !errors.Is(err, ErrSyncRunning) {
				m.logger.Warn("startup sync failed", "error", err)
			}
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				if _, err := m.Sync(ctx, SyncOptions{Mode: model.SyncTicker}); err != nil && !errors.Is(err, ErrSyncRunning) {
					m.logger.Warn("scheduled sync failed", "error", err)
				}
			}
		}
	}()

	return func() {
		once.Do(func() {
			close(stop)
		})
	}
}

// mergeStrings 合并两个字符串切片并去重。
func mergeStrings(existing []string, incoming []string) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	merged := make([]string, 0, len(existing)+len(incoming))

	for _, value := range append(append([]string{}, existing...), incoming...) {
		if value == "" || seen[value] {
			continue
		}

		seen[value] = true
		merged = append(merged, value)
	}

	return merged
}
