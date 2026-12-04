// Package app 组装全局参数解析、配置加载、日志与命令分发，并启动 CLI。
//
// 抽成独立包的原因：同一个仓库需要支持两条安装路径——
//
//	go install github.com/ctkqiang/warden@latest           → 二进制名 warden
//	go install github.com/ctkqiang/warden/cmd/warden@latest
//
// 两份 main 只是薄壳，注册与启动逻辑集中在这里，避免两条路径的命令集走偏。
package app

import (
	"fmt"
	"os"
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/functions"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
)

// globalOptions 是解析后的全局参数；Rest 里保留命令名与命令自己的参数。
type globalOptions struct {
	Language    string
	ConfigPath  string
	Database    string
	Region      string
	Proxy       string
	LogLevel    string
	JSON        bool
	NoColor     bool
	Verbose     bool
	Quiet       bool
	ShowVersion bool
	ShowHelp    bool
	Rest        []string
}

// optionError 在语言尚未确定时报错：只记下 i18n key 与参数，
// 等 app 解析出 --lang 后再格式化。
type optionError struct {
	Key  string
	Args []any
}

func (e *optionError) Error() string {
	return e.Key
}

// valueOptions 是「需要一个值」的全局选项。
var valueOptions = map[string]bool{
	"--lang":      true,
	"--config":    true,
	"--db":        true,
	"--region":    true,
	"--proxy":     true,
	"--log-level": true,
}

// parseGlobalOptions 解析全局选项。
//
// 只消费自己认识的选项，其余原样留在 Rest：这样 `warden serve --listen ..`
// 里的 --listen 会交给 serve 自己解析，新增命令不需要改这里。
func parseGlobalOptions(args []string) (globalOptions, error) {
	options := globalOptions{Rest: make([]string, 0, len(args))}

	for index := 0; index < len(args); index++ {
		argument := args[index]

		// 支持 --flag=value 形式。
		if strings.HasPrefix(argument, "--") && strings.Contains(argument, "=") {
			name, value, _ := strings.Cut(argument, "=")

			if valueOptions[name] {
				applyValueOption(&options, name, value)

				continue
			}
		}

		if valueOptions[argument] {
			if index+1 >= len(args) {
				return options, &optionError{Key: "err.missing_value", Args: []any{argument}}
			}

			index++
			applyValueOption(&options, argument, args[index])

			continue
		}

		switch argument {
		case "--json":
			options.JSON = true
		case "--no-color":
			options.NoColor = true
		case "-v", "--verbose":
			options.Verbose = true
		case "-q", "--quiet":
			options.Quiet = true
		case "-V", "--version":
			options.ShowVersion = true
		case "-h", "--help":
			options.ShowHelp = true
		default:
			options.Rest = append(options.Rest, argument)
		}
	}

	return options, nil
}

// applyValueOption 把 --key value 写进结构体。
func applyValueOption(options *globalOptions, name string, value string) {
	value = strings.TrimSpace(value)

	switch name {
	case "--lang":
		options.Language = value
	case "--config":
		options.ConfigPath = value
	case "--db":
		options.Database = value
	case "--region":
		options.Region = value
	case "--proxy":
		options.Proxy = value
	case "--log-level":
		options.LogLevel = value
	}
}

// peekLanguage 在配置加载失败时也尽量用用户要求的语言报错：
// 扫描原始的 --lang，其次环境变量，最后英文。
func peekLanguage(args []string) i18n.Lang {
	explicit := ""

	for index := 0; index < len(args); index++ {
		argument := args[index]

		switch {
		case argument == "--lang" && index+1 < len(args):
			explicit = args[index+1]
		case strings.HasPrefix(argument, "--lang="):
			explicit = strings.TrimPrefix(argument, "--lang=")
		}
	}

	return i18n.Resolve(explicit)
}

// Run 是进程入口。
func Run() {
	os.Exit(Execute(os.Args[1:]))
}

// Execute 执行一次 CLI 调用并返回退出码，便于测试与脚本复用。
func Execute(args []string) int {
	options, parseErr := parseGlobalOptions(args)

	lang := peekLanguage(args)

	if parseErr != nil {
		message := localizeOptionError(lang, parseErr)
		utilities.Printf("%s %s\n", utilities.Red("✗"), message)

		return 2
	}

	if options.Language != "" && !i18n.IsAuto(options.Language) {
		if _, ok := i18n.Parse(options.Language); !ok {
			utilities.Printf("%s %s\n", utilities.Red("✗"), i18n.T(lang, "err.invalid_value", options.Language, "--lang"))

			return 2
		}
	}

	if options.NoColor {
		_ = os.Setenv(constants.ENV_NO_COLOR, "1")
	}

	if options.Verbose && options.LogLevel == "" {
		options.LogLevel = "verbose"
	}

	configPath := storage.ConfigPath(options.ConfigPath)

	config, _, err := storage.Load(configPath)
	if err != nil {
		utilities.Printf("%s %s\n", utilities.Red("✗"), i18n.T(lang, "err.config_load", configPath, err))

		return 1
	}

	// 全局 flag 覆盖配置文件（优先级：flag > env > file > default）。
	if options.Database != "" {
		config.Database = options.Database
	}

	if options.Region != "" {
		config.Region = options.Region
	}

	if options.Proxy != "" {
		config.Proxy = options.Proxy
	}

	if options.LogLevel != "" {
		config.Logging.Level = options.LogLevel
	}

	if options.Quiet && options.LogLevel == "" {
		config.Logging.Level = "error"
	}

	if options.Language != "" {
		lang = i18n.Resolve(options.Language)
	} else {
		lang = i18n.Resolve(config.Language)
	}

	utilities.InitLogger(config.Logging.Level, config.Logging.Format)

	functions.Configure(functions.Runtime{
		Config:  config,
		Lang:    lang,
		JSON:    options.JSON,
		Verbose: options.Verbose,
		Quiet:   options.Quiet,
	})

	if options.ShowVersion {
		utilities.Printf("%s %s\n", constants.TOOL_NAME, functions.DisplayVersion())

		return 0
	}

	showBanner := !options.JSON && !options.Quiet && utilities.InteractiveOutput()
	if showBanner {
		functions.PrintBanner()
	}

	if len(options.Rest) == 0 {
		if err := functions.Help(nil); err != nil {
			utilities.Printf("%s %s\n", utilities.Red("✗"), functions.Message(err))

			return functions.ExitCode(err)
		}

		return 0
	}

	command := options.Rest[0]
	commandArgs := options.Rest[1:]

	if options.ShowHelp {
		if err := functions.Help([]string{command}); err != nil {
			utilities.Printf("%s %s\n", utilities.Red("✗"), functions.Message(err))

			return functions.ExitCode(err)
		}

		return 0
	}

	handler, ok := utilities.Command(command)
	if !ok {
		utilities.Printf("%s %s\n", utilities.Red("✗"), i18n.T(lang, "err.unknown_command", command, constants.TOOL_NAME))

		return 2
	}

	if err := handler(commandArgs); err != nil {
		utilities.Printf("%s %s\n", utilities.Red("✗"), functions.Message(err))

		return functions.ExitCode(err)
	}

	return 0
}

// localizeOptionError 把 optionError 格式化为当前语言的文案。
func localizeOptionError(lang i18n.Lang, err error) string {
	if typed, ok := err.(*optionError); ok {
		return i18n.T(lang, typed.Key, typed.Args...)
	}

	return fmt.Sprintf("%v", err)
}
