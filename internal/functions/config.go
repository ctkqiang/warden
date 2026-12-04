package functions

import (
	"errors"

	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Config 实现 `warden config` 子命令族。
func Config(arguments []string) error {
	if len(arguments) == 0 {
		printCommandHelp("config")

		return nil
	}

	switch arguments[0] {
	case "-h", "--help":
		printCommandHelp("config")

		return nil
	case "path":
		utilities.Println(Current().Config.Path)

		return nil
	case "show":
		payload, err := storage.RedactedYAML(Current().Config)
		if err != nil {
			return runtimeError(errors.New(tr("err.config_save", Current().Config.Path, err)))
		}

		utilities.Println(payload)

		return nil
	case "init":
		return configInit(arguments[1:])
	case "set":
		return configSet(arguments[1:])
	default:
		return usageError(tr("err.unknown_flag", arguments[0]) + " · " + tr("usage.config"))
	}
}

// configInit 写入一份带注释的默认配置。
func configInit(arguments []string) error {
	force := false

	for _, argument := range arguments {
		switch argument {
		case "--force":
			force = true
		case "-h", "--help":
			printCommandHelp("config")

			return nil
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	config := Current().Config

	if config.Exists && !force {
		utilities.Printf("%s %s\n", utilities.Yellow("·"), tr("config.exists", config.Path))

		return nil
	}

	fresh := storage.Default()
	fresh.Path = config.Path

	if err := storage.SaveWithLang(config.Path, fresh, Current().Lang); err != nil {
		return runtimeError(errors.New(tr("err.config_save", config.Path, err)))
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("config.created", config.Path))

	return nil
}

// configSet 修改单个白名单配置项。
func configSet(arguments []string) error {
	if len(arguments) < 2 {
		return usageError(tr("usage.config"))
	}

	key := arguments[0]
	value := arguments[1]

	config := Current().Config

	updated, err := storage.Set(config, key, value)
	if err != nil {
		return usageError(err.Error())
	}

	headerLang := Current().Lang
	if key == "language" {
		headerLang = i18n.Resolve(updated.Language)
	}

	if err := storage.SaveWithLang(config.Path, updated, headerLang); err != nil {
		return runtimeError(errors.New(tr("err.config_save", config.Path, err)))
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("config.updated", key, config.Path))

	return nil
}

func init() {
	utilities.RegisterCommand("config", Config)
}
