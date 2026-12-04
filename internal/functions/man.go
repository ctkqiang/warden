package functions

import (
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/man"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Man 实现 `warden man [page]`。
//
// 手册页语言默认跟随 CLI 语言；`--lang` 允许单独切换而不影响界面语言，
// 方便中文用户在英文终端里查中文页（反之亦然）。
func Man(arguments []string) error {
	lang := Current().Lang
	list := false
	page := ""

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("man")

			return nil
		case argument == "--list":
			list = true
		case argument == "--lang":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--lang"))
			}

			index++

			if i18n.IsAuto(arguments[index]) {
				lang = i18n.Resolve("auto")
			} else if parsed, ok := i18n.Parse(arguments[index]); ok {
				lang = parsed
			} else {
				return usageError(tr("err.invalid_value", arguments[index], "--lang"))
			}
		case strings.HasPrefix(argument, "--lang="):
			rawLang := strings.TrimPrefix(argument, "--lang=")
			if i18n.IsAuto(rawLang) {
				lang = i18n.Resolve("auto")
			} else if parsed, ok := i18n.Parse(rawLang); ok {
				lang = parsed
			} else {
				return usageError(tr("err.invalid_value", rawLang, "--lang"))
			}
		case strings.HasPrefix(argument, "-"):
			return usageError(tr("err.unknown_flag", argument))
		default:
			if page != "" {
				return usageError(tr("err.invalid_option", argument, tr("usage.man")))
			}

			page = argument
		}
	}

	if list {
		printManIndex(lang)

		return nil
	}

	if page == "" {
		printManIndex(lang)
		utilities.Printf("\n%s %s\n", utilities.Dim(tr("label.hint")+":"), utilities.Cyan(tr("man.hint", constants.TOOL_NAME)))

		return nil
	}

	content, ok, localized := man.Page(string(lang), page)
	if !ok {
		return usageError(tr("err.man_missing", page, constants.TOOL_NAME))
	}

	utilities.Println()

	if !localized {
		utilities.Println(utilities.Dim(tr("man.not_localized")))
		utilities.Println()
	}

	utilities.Println(content)
	utilities.Println()

	return nil
}

// printManIndex 列出手册页与一句话摘要。
func printManIndex(lang i18n.Lang) {
	entries := man.Pages(string(lang))
	if len(entries) == 0 {
		utilities.Println(utilities.Dim(tr("err.no_data")))

		return
	}

	utilities.Heading(tr("man.title"), string(lang))

	rows := make([]struct {
		Name    string
		Summary string
	}, 0, len(entries))

	for _, entry := range entries {
		rows = append(rows, struct {
			Name    string
			Summary string
		}{Name: entry.Name, Summary: entry.Summary})
	}

	utilities.Table([]utilities.Column[struct {
		Name    string
		Summary string
	}]{
		{Header: tr("label.name"), Value: func(row struct {
			Name    string
			Summary string
		}) string {
			return row.Name
		}, Color: utilities.Green},
		{Header: tr("label.value"), Value: func(row struct {
			Name    string
			Summary string
		}) string {
			return row.Summary
		}},
	}, rows)
}

func init() {
	utilities.RegisterCommand("man", Man)
}
