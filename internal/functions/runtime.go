// Package functions 实现各个子命令。
//
// 每个命令是一个 `func(arguments []string) error`，在 init() 里注册进
// utilities 的命令表（见 app 的分发逻辑）。运行期状态（配置、语言、JSON
// 开关）集中放在 Runtime 里，由 app 在启动时注入一次：命令实现不需要
// 自己解析全局参数，单测也能直接构造 Runtime 调用函数。
package functions

import (
	"strings"

	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/storage"
)

// Runtime 是一次 CLI 调用的上下文。
type Runtime struct {
	Config  model.Config
	Lang    i18n.Lang
	JSON    bool
	Verbose bool
	Quiet   bool
}

// active 是当前运行上下文。默认值让测试可以直接调用命令而不初始化 app。
var active = Runtime{Config: storage.Default(), Lang: i18n.EN}

// Configure 由 app 在完成参数解析、配置加载、日志初始化之后调用。
func Configure(runtime Runtime) {
	active = runtime
}

// Current 返回当前运行上下文；命令里需要配置/语言/JSON 开关时使用。
func Current() Runtime {
	return active
}

// tr 是 tr 的简写：按当前语言取目录并填充参数。
func tr(key string, args ...any) string {
	return i18n.T(active.Lang, key, args...)
}

// localized 在需要显式指定语言时使用（比如手册语言与界面语言不一致）。
func localized(lang i18n.Lang, key string, args ...any) string {
	return i18n.T(lang, key, args...)
}

// regionLabel 返回区域的本地化名称。
func regionLabel(region string) string {
	if strings.EqualFold(strings.TrimSpace(region), "cn") {
		return tr("label.region_cn")
	}

	return tr("label.region_global")
}

// syncModeLabel 返回同步模式的本地化标签。
func syncModeLabel(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case string(model.SyncManual):
		return tr("sync.mode.manual")
	case string(model.SyncBoot):
		return tr("sync.mode.startup")
	case string(model.SyncTicker):
		return tr("sync.mode.schedule")
	case string(model.SyncDryRun):
		return tr("sync.mode.dry_run")
	default:
		return mode
	}
}

// providerStatusLabel 返回富化提供方状态的本地化标签。
func providerStatusLabel(status model.ProviderStatus) string {
	key := "status." + string(status)
	label := tr(key)
	if label == key {
		return string(status)
	}

	return label
}
