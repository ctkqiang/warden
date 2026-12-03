package utilities

import (
	"sort"
	"sync"
)

// CommandFunction 是子命令的实现签名。
//
// 只传参数、返回 error：退出码、i18n、配置由 app 层统一注入（见
// internal/functions.Runtime），子命令不需要知道全局状态从哪来，
// 单测也能直接调函数而不启动进程。
type CommandFunction func(arguments []string) error

var (
	commandMu       sync.RWMutex
	commandRegistry = make(map[string]CommandFunction)
)

// RegisterCommand 登记子命令；重复登记会覆盖，便于测试里替换实现。
func RegisterCommand(name string, handler CommandFunction) {
	commandMu.Lock()
	defer commandMu.Unlock()

	commandRegistry[name] = handler
}

// Command 按名字取子命令。
func Command(name string) (CommandFunction, bool) {
	commandMu.RLock()
	defer commandMu.RUnlock()

	handler, ok := commandRegistry[name]

	return handler, ok
}

// CommandNames 返回已登记的命令名（排序后），用于帮助与补全。
func CommandNames() []string {
	commandMu.RLock()
	defer commandMu.RUnlock()

	names := make([]string, 0, len(commandRegistry))
	for name := range commandRegistry {
		names = append(names, name)
	}

	sort.Strings(names)

	return names
}
