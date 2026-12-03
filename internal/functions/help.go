package functions

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/utilities"
)

// helpGroup 是一组命令（按工作流阶段分组，而不是按字母序：
// 用户是「先同步、再查询、最后导出」这样用的）。
type helpGroup struct {
	TitleKey string
	Commands []helpCommand
}

// helpCommand 是一个命令的帮助元数据。
type helpCommand struct {
	Name       string
	SummaryKey string
	Flags      []helpFlag
	Examples   []string
}

// helpFlag 把「语法列」与「说明的 i18n key」分开：
// 说明在多个命令间复用，只翻译一次。
type helpFlag struct {
	Syntax string
	Key    string
}

// helpGroups 是唯一的命令目录。新增命令时改这里 + 在文件里 init 注册，
// 帮助与用法页自动跟上，不会出现「有命令没帮助」。
var helpGroups = []helpGroup{
	{
		TitleKey: "help.group.collect",
		Commands: []helpCommand{
			{
				Name:       "serve",
				SummaryKey: "cmd.serve.summary",
				Flags: []helpFlag{
					{"--listen <host:port>", "flag.listen"},
					{"--open", "flag.open"},
					{"--no-sync", "flag.no_sync"},
					{"--sync-interval <dur>", "flag.sync_interval"},
					{"--token <token>", "flag.token"},
					{"--insecure-bind", "flag.insecure_bind"},
				},
				Examples: []string{"warden serve", "warden serve --listen 127.0.0.1:9090 --open"},
			},
			{
				Name:       "sync",
				SummaryKey: "cmd.sync.summary",
				Flags: []helpFlag{
					{"--feed <name[,name]>", "flag.feed"},
					{"--region global|cn", "flag.region"},
					{"--timeout <dur>", "flag.timeout"},
					{"--concurrency <n>", "flag.concurrency"},
					{"--dry-run", "flag.dry_run"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden sync", "warden sync --feed urlhaus,openphish", "warden sync --dry-run"},
			},
			{
				Name:       "feeds",
				SummaryKey: "cmd.feeds.summary",
				Flags: []helpFlag{
					{"--region global|cn", "flag.region"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden feeds", "warden feeds --json"},
			},
		},
	},
	{
		TitleKey: "help.group.query",
		Commands: []helpCommand{
			{
				Name:       "lookup",
				SummaryKey: "cmd.lookup.summary",
				Flags: []helpFlag{
					{"--stdin", "flag.stdin"},
					{"--file <path>", "flag.file"},
					{"--enrich", "flag.enrich"},
					{"--limit <n>", "flag.limit"},
					{"--json", "flag.json"},
				},
				Examples: []string{
					"warden lookup hxxp://evil[.]com/gate.php",
					"cat access.log | warden lookup --stdin",
					"warden lookup --file iocs.txt --json",
				},
			},
			{
				Name:       "patterns",
				SummaryKey: "cmd.patterns.summary",
				Flags: []helpFlag{
					{"--kind <kind>", "flag.kind"},
					{"--limit <n>", "flag.limit"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden patterns", "warden patterns --kind root_domain --limit 50"},
			},
			{
				Name:       "stats",
				SummaryKey: "cmd.stats.summary",
				Flags: []helpFlag{
					{"--json", "flag.json"},
				},
				Examples: []string{"warden stats", "warden stats --json"},
			},
			{
				Name:       "enrich",
				SummaryKey: "cmd.enrich.summary",
				Flags: []helpFlag{
					{"--provider <name>", "flag.provider"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden enrich 47.98.12.34", "warden enrich mingrenx.cn --json"},
			},
		},
	},
	{
		TitleKey: "help.group.maintain",
		Commands: []helpCommand{
			{
				Name:       "export",
				SummaryKey: "cmd.export.summary",
				Flags: []helpFlag{
					{"--format json|csv|stix2", "flag.format"},
					{"--type <type>", "flag.type"},
					{"--since <dur>", "flag.since"},
					{"--limit <n>", "flag.limit"},
					{"--out <file|->", "flag.output"},
				},
				Examples: []string{
					"warden export --format stix2 --out iocs.json",
					"warden export --format csv --type domain",
				},
			},
			{
				Name:       "db",
				SummaryKey: "cmd.db.summary",
				Flags: []helpFlag{
					{"--days <n>", "flag.since"},
					{"--yes", "flag.yes"},
				},
				Examples: []string{"warden db info", "warden db integrity", "warden db prune --days 90"},
			},
			{
				Name:       "config",
				SummaryKey: "cmd.config.summary",
				Flags: []helpFlag{
					{"--force", "flag.yes"},
				},
				Examples: []string{"warden config path", "warden config show", "warden config set language zh-CN"},
			},
			{
				Name:       "doctor",
				SummaryKey: "cmd.doctor.summary",
				Flags: []helpFlag{
					{"--offline", "flag.offline"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden doctor", "warden doctor --offline"},
			},
			{
				Name:       "update",
				SummaryKey: "cmd.update.summary",
				Flags: []helpFlag{
					{"--check", "flag.check"},
					{"--json", "flag.json"},
				},
				Examples: []string{"warden update --check"},
			},
			{
				Name:       "man",
				SummaryKey: "cmd.man.summary",
				Flags: []helpFlag{
					{"--list", "flag.list"},
					{"--lang en|zh-CN", "flag.lang"},
				},
				Examples: []string{"warden man --list", "warden man serve --lang zh-CN"},
			},
			{
				Name:       "version",
				SummaryKey: "cmd.version.summary",
				Flags: []helpFlag{
					{"--json", "flag.json"},
				},
				Examples: []string{"warden version", "warden version --json"},
			},
			{
				Name:       "help",
				SummaryKey: "cmd.help.summary",
				Examples:   []string{"warden help", "warden help lookup"},
			},
		},
	},
}

// globalFlags 是帮助里单独列出的全局选项（可在任何命令前后出现）。
var globalFlags = []helpFlag{
	{"--lang en|zh-CN", "flag.lang"},
	{"--json", "flag.json"},
	{"--no-color", "flag.no_color"},
	{"--config <path>", "flag.config"},
	{"--db <path>", "flag.db"},
	{"--region global|cn", "flag.region"},
	{"--proxy <url>", "flag.proxy"},
	{"-v, --verbose", "flag.verbose"},
	{"-q, --quiet", "flag.quiet"},
}

// findCommand 在目录里按名字找命令。
func findCommand(name string) (helpCommand, bool) {
	name = strings.ToLower(strings.TrimSpace(name))

	for _, group := range helpGroups {
		for _, command := range group.Commands {
			if command.Name == name {
				return command, true
			}
		}
	}

	return helpCommand{}, false
}

// Help 是 `warden help` 与 `warden help <command>` 的实现。
func Help(arguments []string) error {
	if len(arguments) == 0 {
		PrintOverview()

		return nil
	}

	topic := strings.ToLower(strings.TrimSpace(arguments[0]))

	if topic == "-h" || topic == "--help" || topic == "help" {
		PrintOverview()

		return nil
	}

	if _, ok := findCommand(topic); !ok {
		return usageError(tr("help.no_topic", topic, strings.Join(HelpTopics(), ", ")))
	}

	printCommandHelp(topic)

	return nil
}

// HelpTopics 返回可查询帮助的命令名。
func HelpTopics() []string {
	topics := make([]string, 0, 16)

	for _, group := range helpGroups {
		for _, command := range group.Commands {
			topics = append(topics, command.Name)
		}
	}

	sort.Strings(topics)

	return topics
}

// PrintOverview 输出分组总览。
func PrintOverview() {
	utilities.Printf("%s  %s <command> [options]\n", utilities.Bold(tr("help.line_usage")), constants.TOOL_NAME)
	utilities.Printf("         %s\n", utilities.Dim(fmt.Sprintf(tr("help.line_hint"), constants.TOOL_NAME)))

	for _, group := range helpGroups {
		printGroup(group)
	}

	printGlobalOptions()
	printExamples()
	printFooter()
}

// shortUsage 把完整用法裁成「命令 + 位置参数」，选项留给 help <command>。
// 总览里一屏塞下全部 flag 会让签名列吃掉半个终端。
func shortUsage(usage string) string {
	if index := strings.Index(usage, " ["); index > 0 {
		return usage[:index]
	}

	return usage
}

// printGroup 输出一组命令；签名列对齐，窄屏改为两行。
func printGroup(group helpGroup) {
	printSectionTitle(tr(group.TitleKey), "")

	signatureWidth := 0

	for _, command := range group.Commands {
		signature := constants.TOOL_NAME + " " + shortUsage(tr("usage."+command.Name))
		if width := utilities.Width(signature); width > signatureWidth {
			signatureWidth = width
		}
	}

	compact := utilities.SizeNow() == utilities.SizeCompact

	for _, command := range group.Commands {
		signature := constants.TOOL_NAME + " " + shortUsage(tr("usage."+command.Name))
		summary := tr(command.SummaryKey)

		if compact {
			utilities.Printf("  %s\n", utilities.Green(signature))

			for _, line := range utilities.Wrap(summary, utilities.ContentWidth()-6) {
				utilities.Printf("      %s\n", utilities.Dim(line))
			}

			continue
		}

		if utilities.Width(signature) > utilities.LayoutWidth()-8 {
			utilities.Printf("  %s\n", utilities.Green(signature))
			utilities.Printf("      %s\n", utilities.Dim(summary))

			continue
		}

		padding := strings.Repeat(" ", signatureWidth-utilities.Width(signature))
		utilities.Printf("  %s%s  %s\n", utilities.Green(signature), padding, utilities.Dim(summary))
	}
}

// printGlobalOptions 输出全局选项表。
func printGlobalOptions() {
	printSectionTitle(tr("label.options"), "global")

	width := 0

	for _, flag := range globalFlags {
		if value := utilities.Width(flag.Syntax); value > width {
			width = value
		}
	}

	compact := utilities.SizeNow() == utilities.SizeCompact

	for _, flag := range globalFlags {
		description := tr(flag.Key)

		if compact {
			utilities.Printf("  %s\n", utilities.Green(flag.Syntax))
			utilities.Printf("      %s\n", utilities.Dim(description))

			continue
		}

		padding := strings.Repeat(" ", width-utilities.Width(flag.Syntax))
		utilities.Printf("  %s%s  %s\n", utilities.Green(flag.Syntax), padding, utilities.Dim(description))
	}
}

// printExamples 输出示例段。
func printExamples() {
	printSectionTitle(tr("help.examples"), "")

	examples := [][2]string{
		{constants.TOOL_NAME + " sync", tr("cmd.sync.summary")},
		{constants.TOOL_NAME + " lookup hxxp://evil[.]com/a", tr("cmd.lookup.summary")},
		{constants.TOOL_NAME + " serve --open", tr("cmd.serve.summary")},
		{constants.TOOL_NAME + " patterns --limit 10", tr("cmd.patterns.summary")},
	}

	width := 0

	for _, example := range examples {
		if value := utilities.Width(example[0]); value > width {
			width = value
		}
	}

	compact := utilities.SizeNow() == utilities.SizeCompact

	for _, example := range examples {
		if compact {
			utilities.Printf("  %s %s\n", utilities.Cyan("$"), example[0])
			utilities.Printf("      %s\n", utilities.Dim(example[1]))

			continue
		}

		padding := strings.Repeat(" ", width-utilities.Width(example[0]))
		utilities.Printf("  %s %s%s  %s\n", utilities.Cyan("$"), example[0], padding, utilities.Dim(example[1]))
	}
}

// printFooter 输出尾部的进阶入口。
func printFooter() {
	printSectionTitle(tr("label.more"), "")

	rows := [][2]string{
		{constants.TOOL_NAME + " man warden", tr("help.footer.man")},
		{constants.TOOL_NAME + " stats --json", tr("help.footer.json")},
	}

	width := 0

	for _, row := range rows {
		if value := utilities.Width(row[0]); value > width {
			width = value
		}
	}

	compact := utilities.SizeNow() == utilities.SizeCompact

	for _, row := range rows {
		if compact {
			utilities.Printf("  %s\n", utilities.Green(row[0]))
			utilities.Printf("      %s\n", utilities.Dim(row[1]))

			continue
		}

		padding := strings.Repeat(" ", width-utilities.Width(row[0]))
		utilities.Printf("  %s%s  %s\n", utilities.Green(row[0]), padding, utilities.Dim(row[1]))
	}

	utilities.Println()
}

// printSectionTitle 输出「── 标题 ────」形式的小节标题。
func printSectionTitle(title string, note string) {
	utilities.Println()

	label := "── " + title + " "

	width := utilities.LayoutWidth()
	if width > 76 {
		width = 76
	}

	if utilities.SizeNow() == utilities.SizeCompact || width-utilities.Width(label)-utilities.Width(note)-1 < 3 {
		if note == "" {
			utilities.Println(utilities.Cyan(label + "──"))

			return
		}

		utilities.Println(utilities.Cyan(label+"──") + " " + utilities.Dim(note))

		return
	}

	filler := strings.Repeat("─", width-utilities.Width(label)-utilities.Width(note)-1)

	if note == "" {
		utilities.Printf("%s%s\n", utilities.Dim(label+filler), "")

		return
	}

	utilities.Printf("%s %s\n", utilities.Dim(label+filler), utilities.Dim(note))
}

// printCommandHelp 输出单个命令的用法、说明、选项与示例。
func printCommandHelp(name string) {
	command, ok := findCommand(name)
	if !ok {
		return
	}

	utilities.Println()
	utilities.Printf("%s %s\n", utilities.Bold(tr("label.usage")+":"), utilities.Green(constants.TOOL_NAME+" "+tr("usage."+command.Name)))
	utilities.Println()
	utilities.Println(tr(command.SummaryKey))

	if len(command.Flags) > 0 {
		printSectionTitle(tr("label.options"), "")

		width := 0

		for _, flag := range command.Flags {
			if value := utilities.Width(flag.Syntax); value > width {
				width = value
			}
		}

		compact := utilities.SizeNow() == utilities.SizeCompact

		for _, flag := range command.Flags {
			if compact {
				utilities.Printf("  %s\n", utilities.Green(flag.Syntax))
				utilities.Printf("      %s\n", utilities.Dim(tr(flag.Key)))

				continue
			}

			padding := strings.Repeat(" ", width-utilities.Width(flag.Syntax))
			utilities.Printf("  %s%s  %s\n", utilities.Green(flag.Syntax), padding, utilities.Dim(tr(flag.Key)))
		}
	}

	if len(command.Examples) > 0 {
		printSectionTitle(tr("label.examples"), "")

		for _, example := range command.Examples {
			utilities.Printf("  %s %s\n", utilities.Cyan("$"), example)
		}
	}

	utilities.Println()
}

func init() {
	utilities.RegisterCommand("help", Help)
}
