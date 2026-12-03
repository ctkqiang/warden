package functions

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/exporter"
	"github.com/ctkqiang/warden/internal/utilities"
)

// Export 实现 `warden export`：把本地指标导出为 JSON / CSV / STIX 2.1。
func Export(arguments []string) error {
	format := "json"
	typeName := ""
	since := ""
	out := "-"
	limit := 5000

	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]

		switch {
		case argument == "-h" || argument == "--help":
			printCommandHelp("export")

			return nil
		case argument == "--format":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--format"))
			}

			index++
			format = strings.ToLower(strings.TrimSpace(arguments[index]))
		case strings.HasPrefix(argument, "--format="):
			format = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(argument, "--format=")))
		case argument == "--type":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--type"))
			}

			index++
			typeName = arguments[index]
		case strings.HasPrefix(argument, "--type="):
			typeName = strings.TrimPrefix(argument, "--type=")
		case argument == "--since":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--since"))
			}

			index++
			since = arguments[index]
		case strings.HasPrefix(argument, "--since="):
			since = strings.TrimPrefix(argument, "--since=")
		case argument == "--limit":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--limit"))
			}

			index++

			if err := parseLimit(arguments[index], &limit); err != nil {
				return err
			}
		case strings.HasPrefix(argument, "--limit="):
			if err := parseLimit(strings.TrimPrefix(argument, "--limit="), &limit); err != nil {
				return err
			}
		case argument == "--out":
			if index+1 >= len(arguments) {
				return usageError(tr("err.missing_value", "--out"))
			}

			index++
			out = arguments[index]
		case strings.HasPrefix(argument, "--out="):
			out = strings.TrimPrefix(argument, "--out=")
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	if format != "json" && format != "csv" && format != "stix2" {
		return usageError(tr("err.export_format", format))
	}

	filter := db.Filter{Limit: limit}

	if typeName != "" {
		normalized := db.NormalizeType(typeName)
		if normalized == "" {
			return usageError(tr("err.unsupported_type", typeName))
		}

		filter.Type = normalized
	}

	if since != "" {
		window, err := parseSince(since)
		if err != nil {
			return err
		}

		filter.Since = time.Now().UTC().Add(-window)
	}

	store, err := openStore()
	if err != nil {
		return err
	}

	defer store.Close()

	records, err := store.List(context.Background(), filter)
	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.db_query", err)))
	}

	if len(records) == 0 {
		utilities.Println(utilities.Dim(tr("export.empty")))

		return nil
	}

	started := time.Now()

	var payload []byte

	switch format {
	case "csv":
		payload = exporter.CSV(records)
	case "stix2":
		payload, err = exporter.STIX(records)
	default:
		payload, err = exporter.JSON(records)
	}

	if err != nil {
		return runtimeError(fmt.Errorf(tr("err.export_write", err)))
	}

	elapsed := time.Since(started).Round(time.Millisecond)

	if out == "-" || out == "" {
		utilities.Print(string(payload))

		if len(payload) == 0 || payload[len(payload)-1] != '\n' {
			utilities.Print("\n")
		}

		return nil
	}

	if err := os.WriteFile(out, payload, 0o600); err != nil {
		return runtimeError(fmt.Errorf(tr("err.export_write", err)))
	}

	utilities.Printf("%s %s\n", utilities.Green("✓"), tr("export.done", len(records), format, elapsed))
	utilities.Printf("  %s\n", utilities.Dim(fmt.Sprintf(tr("export.to_file"), out)))

	return nil
}

func init() {
	utilities.RegisterCommand("export", Export)
}
