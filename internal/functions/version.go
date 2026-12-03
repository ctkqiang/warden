package functions

import (
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
	"github.com/ctkqiang/warden/internal/version"
)

// versionReport 是 --json 的输出结构：字段稳定，不随展示文案变化。
type versionReport struct {
	Version      string `json:"version"`
	Organization string `json:"organization"`
	Source       string `json:"source"`
	Commit       string `json:"commit,omitempty"`
	BuildTime    string `json:"build_time,omitempty"`
	Dirty        bool   `json:"dirty,omitempty"`
	Platform     string `json:"platform"`
	Go           string `json:"go"`
	Repo         string `json:"repo"`
	License      string `json:"license"`
	ConfigPath   string `json:"config_path"`
	DataDir      string `json:"data_dir"`
	Database     string `json:"database"`
	Language     string `json:"language"`
}

// sourceKey 把源码里的来源标识映射到可翻译的 i18n key。
func sourceKey(source string) string {
	switch source {
	case "release":
		return "version.source.release"
	case "go-install":
		return "version.source.go_install"
	default:
		return "version.source.source"
	}
}

// upgradeHint 按安装方式给出升级命令：
// go install 装出来的二进制继续用 go install 升级最自然。
func upgradeHint(source string) string {
	if source == "go-install" {
		return fmt.Sprintf(tr("version.upgrade_go"), constants.MODULE_PATH)
	}

	return fmt.Sprintf(tr("version.upgrade_release"), constants.REPO)
}

// Version 实现 `warden version`。
func Version(arguments []string) error {
	jsonOutput := Current().JSON
	verbose := false

	for _, argument := range arguments {
		switch argument {
		case "-h", "--help":
			printCommandHelp("version")

			return nil
		case "--json":
			jsonOutput = true
		case "-v", "--verbose":
			verbose = true
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	source := version.Source(constants.BuildVersion)
	report := versionReport{
		Version:      DisplayVersion(),
		Organization: constants.DeveloperMetadata.Organisation,
		Source:       source,
		Commit:       version.Commit(),
		BuildTime:    version.FormatBuildTime(version.BuildTime()),
		Dirty:        version.IsDirty(),
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		Go:           runtime.Version(),
		Repo:         constants.REPO,
		License:      constants.LICENSE_NAME,
		ConfigPath:   Current().Config.Path,
		DataDir:      storage.Resolve().Root,
		Database:     storage.DatabasePath(Current().Config),
		Language:     string(Current().Lang),
	}

	if jsonOutput {
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return runtimeError(fmt.Errorf(tr("err.json_encode"), err))
		}

		utilities.Println(string(encoded))

		return nil
	}

	utilities.Heading(constants.PROJECT_NAME, tr("label.version")+" "+report.Version)

	pairs := []utilities.KeyValue{
		{Key: tr("label.version"), Value: report.Version},
		{Key: "组织 / Organization", Value: report.Organization},
		{Key: "来源 / Source", Value: tr(sourceKey(source))},
	}

	if report.Commit != "" {
		commit := report.Commit
		if report.Dirty {
			commit += " (+dirty)"
		}

		pairs = append(pairs, utilities.KeyValue{Key: tr("label.commit"), Value: commit})
	}

	if report.BuildTime != "" {
		pairs = append(pairs, utilities.KeyValue{Key: tr("label.build_time"), Value: report.BuildTime})
	}

	pairs = append(pairs,
		utilities.KeyValue{Key: tr("label.platform"), Value: report.Platform},
		utilities.KeyValue{Key: tr("label.go"), Value: report.Go},
		utilities.KeyValue{Key: "License", Value: report.License},
		utilities.KeyValue{Key: tr("label.repo"), Value: report.Repo},
		utilities.KeyValue{Key: tr("label.config"), Value: report.ConfigPath},
		utilities.KeyValue{Key: tr("label.data_dir"), Value: report.DataDir},
		utilities.KeyValue{Key: tr("label.database"), Value: report.Database},
		utilities.KeyValue{Key: tr("label.upgrade"), Value: upgradeHint(source)},
	)

	utilities.KeyValues(pairs)
	utilities.Println()

	if verbose {
		PrintDeveloper()
	}

	return nil
}

func init() {
	utilities.RegisterCommand("version", Version)
}
