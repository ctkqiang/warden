package functions

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ctkqiang/warden/internal/collector"
	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
	"github.com/ctkqiang/warden/internal/web"
)

// Serve 实现 `warden serve`：启动内嵌控制台与 REST API。
func Serve(arguments []string) error {
	config := Current().Config.Clone()

	listen := config.Listen
	openBrowser := false
	noSync := false
	insecureBind := false

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("serve")

			return nil
		case argument == "--open":
			openBrowser = true
		case argument == "--no-sync":
			noSync = true
		case argument == "--insecure-bind":
			insecureBind = true
		case argument == "--listen":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--listen"))
			}

			index++
			listen = arguments[index]
		case strings.HasPrefix(argument, "--listen="):
			listen = strings.TrimPrefix(argument, "--listen=")
		case argument == "--token":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--token"))
			}

			index++
			config.API.Token = arguments[index]
		case strings.HasPrefix(argument, "--token="):
			config.API.Token = strings.TrimPrefix(argument, "--token=")
		case argument == "--sync-interval":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--sync-interval"))
			}

			index++

			if err := applySyncInterval(&config, arguments[index]); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--sync-interval="):
			if err := applySyncInterval(&config, strings.TrimPrefix(argument, "--sync-interval=")); err != nil {
				return err
			}
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	config.Listen = listen

	if err := validateListenAddress(listen); err != nil {
		return usageError(tr("err.listen_invalid", listen))
	}

	// 默认即安全：非回环地址没有令牌时拒绝启动。
	// 这不是「多一步配置」，而是防止一次 `--listen 0.0.0.0` 把本地情报库
	// 和可触发的同步接口暴露到整个内网。
	if !isLoopbackAddress(listen) && !config.HasToken() && !insecureBind {
		return runtimeError(errors.New(tr("err.insecure_bind", listen)))
	}

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	manager, err := collector.NewManager(config, store, Current().Lang, utilities.Logger())
	if err != nil {
		return runtimeError(err)
	}

	enricher := enrich.New(enrich.Config{
		ShodanInternetDB: config.Enrichment.ShodanInternetDB,
		ThreatBookKey:    config.Enrichment.ThreatBookKey,
		FOFAEmail:        config.Enrichment.FOFAEmail,
		FOFAKey:          config.Enrichment.FOFAKey,
	}, 10*time.Second)

	server := web.NewServer(config, store, manager, enricher, utilities.Logger(), Current().Lang)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	// 后台同步：启动时先跑一轮（--no-sync 可关），之后按间隔重复。
	stopScheduler := manager.StartScheduler(ctx, config.SyncEvery(), !noSync)
	defer stopScheduler()

	dashboard := web.DashboardURL(listen)
	version := DisplayVersion()

	utilities.Heading(tr("serve.starting", constants.PROJECT_NAME, version), "")

	authStatus := tr("serve.no_token")
	if config.HasToken() {
		authStatus = tr("serve.token")
	}

	utilities.KeyValues([]utilities.KeyValue{
		{Key: tr("label.dashboard"), Value: dashboard},
		{Key: "API", Value: dashboard + "/api"},
		{Key: tr("label.database"), Value: store.Path()},
		{Key: tr("label.region"), Value: regionLabel(config.Region)},
		{Key: tr("label.sync_interval"), Value: config.SyncInterval},
		{Key: tr("label.auth"), Value: authStatus},
	})

	utilities.Println()

	runErr := make(chan error, 1)

	go func() {
		runErr <- server.Run(ctx, listen)
	}()

	select {
	case <-server.Ready():
		utilities.Printf("%s %s\n", utilities.Green("✓"), tr("serve.ready", dashboard))
		utilities.Println(utilities.Dim(tr("serve.signals")))
		utilities.Println()

		if openBrowser {
			go func() {
				// 等一拍让 HTTP 服务进入 accept 循环，避免个别桌面环境打开过快。
				time.Sleep(300 * time.Millisecond)

				if err := launchBrowser(dashboard); err != nil {
					utilities.Printf("%s %s\n", utilities.Yellow("·"), tr("serve.open_fail", err))
				}
			}()
		}
	case err := <-runErr:
		if err != nil {
			return runtimeError(err)
		}

		return nil
	}

	err = <-runErr

	utilities.Println(utilities.Dim(tr("serve.stop")))

	if err != nil && !errors.Is(err, context.Canceled) {
		return runtimeError(err)
	}

	return nil
}

// applySyncInterval 校验并写入后台同步间隔。
func applySyncInterval(config *model.Config, value string) error {
	parsed, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || parsed < constants.MinSyncInterval || parsed > constants.MaxSyncInterval {
		return usageError(tr("err.invalid_value", value, "--sync-interval"))
	}

	config.SyncInterval = parsed.String()

	return nil
}

// validateListenAddress 检查 host:port。
func validateListenAddress(listen string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return err
	}

	if port == "" {
		return fmt.Errorf("missing port")
	}

	if host != "" && net.ParseIP(host) == nil && host != "localhost" {
		// 主机名也允许，但必须能被解析成监听地址；这里只做最宽松的字符检查。
		if strings.ContainsAny(host, " /") {
			return fmt.Errorf("invalid host %q", host)
		}
	}

	return nil
}

// isLoopbackAddress 判断监听地址是否只对本机可见。
func isLoopbackAddress(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return false
	}

	if host == "localhost" {
		return true
	}

	parsed := net.ParseIP(host)

	return parsed != nil && parsed.IsLoopback()
}

// launchBrowser 跨平台打开默认浏览器。
//
// Termux 没有 xdg-open，用 termux-open-url；Windows 用 rundll32 的
// FileProtocolHandler，避免依赖 cmd /c start 的引号地狱。
func launchBrowser(target string) error {
	var command string

	args := make([]string, 0, 2)

	switch runtime.GOOS {
	case "darwin":
		command = "open"
		args = append(args, target)
	case "windows":
		command = "rundll32"
		args = append(args, "url.dll,FileProtocolHandler", target)
	case "android":
		command = "termux-open-url"
		args = append(args, target)
	default:
		command = "xdg-open"
		args = append(args, target)
	}

	process := exec.Command(command, args...)

	return process.Start()
}

func init() {
	utilities.RegisterCommand("serve", Serve)
}
