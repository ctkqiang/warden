package functions

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
)

// doctorCheck 是单条诊断结果。
type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | warn | fail | skip
	Detail string `json:"detail"`
}

// doctorReport 是 `doctor --json` 的稳定输出。
type doctorReport struct {
	Checks  []doctorCheck `json:"checks"`
	Pass    int           `json:"pass"`
	Warn    int           `json:"warn"`
	Fail    int           `json:"fail"`
	Skipped int           `json:"skipped"`
}

// Doctor 实现 `warden doctor`：环境、权限、数据库与网络连通性诊断。
//
// 设计原则：只读、可重复、不修改任何数据；网络检查用 HEAD 探活，
// 不下载情报源内容，也不解析任何恶意目标。
func Doctor(arguments []string) error {
	offline := false

	for _, argument := range arguments {
		switch argument {
		case "-h", "--help":
			printCommandHelp("doctor")

			return nil
		case "--offline":
			offline = true
		case "--json":
			// 全局参数。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	report := doctorReport{Checks: make([]doctorCheck, 0, 10)}

	report.Checks = append(report.Checks, doctorCheck{
		Name:   tr("doctor.check.runtime"),
		Status: "pass",
		Detail: fmt.Sprintf("%s %s · %s/%s · %s", constants.PROJECT_NAME, DisplayVersion(), runtime.GOOS, runtime.GOARCH, runtime.Version()),
	})

	paths := storage.Resolve()
	created, err := storage.Ensure(paths)
	if err != nil {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   tr("doctor.check.config"),
			Status: "fail",
			Detail: err.Error(),
		})
	} else if len(created) > 0 {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   tr("doctor.check.config"),
			Status: "pass",
			Detail: fmt.Sprintf("%s (%s)", Current().Config.Path, strings.Join(created, ", ")),
		})
	} else if !Current().Config.Exists {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   tr("doctor.check.config"),
			Status: "warn",
			Detail: tr("doctor.detail.missing_config"),
		})
	} else {
		report.Checks = append(report.Checks, doctorCheck{
			Name:   tr("doctor.check.config"),
			Status: "pass",
			Detail: Current().Config.Path,
		})
	}

	report.Checks = append(report.Checks, doctorPermissions(paths)...)

	store, storeErr := openStore()
	if storeErr != nil {
		report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.database"), Status: "fail", Detail: functionsErrorMessage(storeErr)})
		report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.integrity"), Status: "skip", Detail: tr("doctor.detail.db_unavailable")})
	} else {
		defer store.Close()

		ctx := context.Background()

		count, countErr := store.Count(ctx)
		if countErr != nil {
			report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.database"), Status: "fail", Detail: countErr.Error()})
		} else {
			mode, _ := store.JournalMode(ctx)
			status := "pass"
			detail := tr("doctor.detail.db_summary", store.Path(), count, mode)

			if mode != "wal" {
				status = "warn"
				detail = tr("doctor.detail.wal", mode)
			}

			report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.database"), Status: status, Detail: detail})
		}

		if result, err := store.IntegrityCheck(ctx); err != nil {
			report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.integrity"), Status: "fail", Detail: err.Error()})
		} else if strings.EqualFold(result, "ok") {
			report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.integrity"), Status: "pass", Detail: tr("doctor.detail.ok")})
		} else {
			report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.integrity"), Status: "fail", Detail: result})
		}
	}

	report.Checks = append(report.Checks, doctorDisk(paths))

	systemLocale := i18n.SystemLocale()
	if systemLocale == "" {
		systemLocale = tr("label.none")
	}

	report.Checks = append(report.Checks, doctorCheck{
		Name:   tr("doctor.check.language"),
		Status: "pass",
		Detail: tr("doctor.detail.locale", Current().Lang, Current().Config.Language, systemLocale),
	})
	report.Checks = append(report.Checks, doctorProxy())
	report.Checks = append(report.Checks, doctorAbuseCH())

	if offline {
		report.Checks = append(report.Checks, doctorCheck{Name: tr("doctor.check.network"), Status: "skip", Detail: tr("doctor.network_off")})
	} else {
		report.Checks = append(report.Checks, doctorNetwork())
	}

	for _, check := range report.Checks {
		switch check.Status {
		case "pass":
			report.Pass++
		case "warn":
			report.Warn++
		case "fail":
			report.Fail++
		default:
			report.Skipped++
		}
	}

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Heading(tr("doctor.title"), fmt.Sprintf("%s %s", constants.PROJECT_NAME, DisplayVersion()))

	utilities.Table([]utilities.Column[doctorCheck]{
		{Header: tr("label.checks"), Value: func(check doctorCheck) string { return check.Name }},
		{Header: tr("label.result"), Value: func(check doctorCheck) string { return doctorStatusLabel(check.Status) }, Color: func(value string) string {
			return utilities.StatusPaint(value, doctorStatusTone(value))
		}},
		{Header: tr("label.value"), Value: func(check doctorCheck) string { return check.Detail }},
	}, report.Checks)

	if report.Fail > 0 || report.Warn > 0 {
		utilities.Heading(tr("doctor.suggest"), "")

		for _, check := range report.Checks {
			if check.Status != "warn" && check.Status != "fail" {
				continue
			}

			utilities.Printf("  %s %s: %s\n", utilities.Yellow("·"), check.Name, check.Detail)
		}
	}

	utilities.Println()
	utilities.Printf("  %s\n", utilities.Dim(tr("doctor.summary", report.Pass, report.Warn, report.Fail)))
	utilities.Println()

	if report.Fail > 0 {
		return runtimeError(errors.New(tr("doctor.summary", report.Pass, report.Warn, report.Fail)))
	}

	return nil
}

// doctorPermissions 检查配置文件与数据库权限。
func doctorPermissions(paths storage.Paths) []doctorCheck {
	checks := make([]doctorCheck, 0, 1)

	targets := []string{paths.Config, storage.DatabasePath(Current().Config)}

	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			continue
		}

		mode := info.Mode().Perm()

		if mode&0o077 != 0 {
			checks = append(checks, doctorCheck{
				Name:   tr("doctor.check.permissions"),
				Status: "warn",
				Detail: fmt.Sprintf("%s: %s", target, tr("doctor.detail.permissive", fmt.Sprintf("0%o", mode))),
			})

			continue
		}

		checks = append(checks, doctorCheck{
			Name:   tr("doctor.check.permissions"),
			Status: "pass",
			Detail: fmt.Sprintf("%s: 0%o", filepath.Base(target), mode),
		})
	}

	if len(checks) == 0 {
		checks = append(checks, doctorCheck{
			Name:   tr("doctor.check.permissions"),
			Status: "skip",
			Detail: tr("doctor.detail.no_files"),
		})
	}

	return checks
}

// doctorDisk 验证配置目录可写（SQLite 与备份都落在这里）。
func doctorDisk(paths storage.Paths) doctorCheck {
	probe, err := os.CreateTemp(paths.Root, ".doctor-*")
	if err != nil {
		return doctorCheck{Name: tr("doctor.check.disk"), Status: "fail", Detail: err.Error()}
	}

	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)

	return doctorCheck{Name: tr("doctor.check.disk"), Status: "pass", Detail: fmt.Sprintf("%s: %s", paths.Root, tr("doctor.detail.write_ok"))}
}

// doctorProxy 报告代理配置（凭据部分必须脱敏）。
func doctorProxy() doctorCheck {
	config := Current().Config

	raw := strings.TrimSpace(config.Proxy)
	source := tr("doctor.detail.proxy_source_config")

	if raw == "" {
		raw = firstEnv("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
		source = tr("doctor.detail.proxy_source_env")
	}

	if raw == "" {
		return doctorCheck{Name: tr("doctor.check.proxy"), Status: "pass", Detail: tr("doctor.detail.proxy_none")}
	}

	return doctorCheck{Name: tr("doctor.check.proxy"), Status: "pass", Detail: fmt.Sprintf("%s (%s)", redactProxy(raw), source)}
}

// doctorAbuseCH 报告 abuse.ch Auth-Key 是否就绪。
func doctorAbuseCH() doctorCheck {
	if strings.TrimSpace(Current().Config.Feeds.AbuseCHAuthKey) == "" {
		return doctorCheck{Name: tr("doctor.check.abusech"), Status: "warn", Detail: tr("doctor.detail.key_missing")}
	}

	return doctorCheck{Name: tr("doctor.check.abusech"), Status: "pass", Detail: tr("doctor.detail.key_present")}
}

// doctorNetwork 并行探活全部启用的情报源（HEAD，不下载内容）。
func doctorNetwork() doctorCheck {
	registry, err := collector.NewRegistry(Current().Config.Feeds.Extra)
	if err != nil {
		return doctorCheck{Name: tr("doctor.check.network"), Status: "fail", Detail: err.Error()}
	}

	feeds := registry.Enabled(Current().Config)
	client := &http.Client{Timeout: 6 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	var (
		wait      sync.WaitGroup
		mu        sync.Mutex
		reachable int
		probed    int
	)

	for _, feed := range feeds {
		candidates, ok := collector.CandidateURLs(feed, Current().Config.RegionIsCN(), Current().Config.Feeds.AbuseCHAuthKey)
		if !ok || len(candidates) == 0 {
			continue
		}

		probed++

		wait.Add(1)

		go func(target string) {
			defer wait.Done()

			request, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
			if err != nil {
				return
			}

			request.Header.Set("User-Agent", constants.FeedUserAgent)

			response, err := client.Do(request)
			if err != nil {
				return
			}

			_ = response.Body.Close()

			mu.Lock()
			reachable++
			mu.Unlock()
		}(candidates[0])
	}

	wait.Wait()

	if probed == 0 {
		return doctorCheck{Name: tr("doctor.check.network"), Status: "warn", Detail: tr("sync.no_feeds")}
	}

	if reachable == 0 {
		return doctorCheck{Name: tr("doctor.check.network"), Status: "warn", Detail: tr("doctor.detail.unreachable", probed)}
	}

	status := "pass"
	if reachable < probed {
		status = "warn"
	}

	return doctorCheck{Name: tr("doctor.check.network"), Status: status, Detail: tr("doctor.detail.reachable", reachable, probed)}
}

// doctorStatusLabel 把状态码映射为本地化标签。
func doctorStatusLabel(status string) string {
	switch status {
	case "pass":
		return tr("doctor.pass")
	case "warn":
		return tr("doctor.warn")
	case "fail":
		return tr("doctor.fail")
	case "skip":
		return tr("doctor.skip")
	default:
		return "—"
	}
}

// doctorStatusTone 把中文/英文标签映射为颜色语义。
func doctorStatusTone(label string) string {
	switch label {
	case tr("doctor.pass"):
		return "ok"
	case tr("doctor.warn"):
		return "warn"
	case tr("doctor.fail"):
		return "error"
	default:
		return "info"
	}
}

// functionsErrorMessage 返回可打印的错误文本。
func functionsErrorMessage(err error) string {
	return Message(err)
}

// redactProxy 去掉代理 URL 里的账号密码。
func redactProxy(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}

	return parsed.Scheme + "://" + parsed.Host
}

// firstEnv 返回第一个非空环境变量。
func firstEnv(names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}

	return ""
}

func init() {
	utilities.RegisterCommand("doctor", Doctor)
}
