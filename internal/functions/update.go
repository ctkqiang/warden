package functions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/utilities"
	"github.com/ctkqiang/warden/internal/version"
)

// errNoReleases 表示仓库还没有发布任何 Release（新建仓库的正常状态）。
var errNoReleases = errors.New("no published releases")

// releaseInfo 是 GitHub Release API 的最小结构。
type releaseInfo struct {
	Tag       string `json:"tag_name"`
	URL       string `json:"html_url"`
	Name      string `json:"name"`
	Published string `json:"published_at"`
}

// updateReport 是 `update --json` 的稳定输出。
type updateReport struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	URL       string `json:"url,omitempty"`
	Published string `json:"published_at,omitempty"`
}

// Update 实现 `warden update`：检查 GitHub 上是否有新版本。
func Update(arguments []string) error {
	checkOnly := false

	for _, argument := range arguments {
		switch argument {
		case "-h", "--help":
			printCommandHelp("update")

			return nil
		case "--check":
			checkOnly = true
		case "--json":
			// 全局参数。
		default:
			return usageError(tr("err.unknown_flag", argument))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	release, err := fetchLatestRelease(ctx)
	if err != nil {
		if errors.Is(err, errNoReleases) {
			if Current().JSON {
				return outputJSON(updateReport{Current: DisplayVersion(), Available: false})
			}

			utilities.Printf("%s %s\n", utilities.Yellow("·"), tr("update.none"))

			return nil
		}

		return runtimeError(fmt.Errorf(tr("err.update_check"), err))
	}

	current := DisplayVersion()
	available := version.Compare(release.Tag, current) > 0

	report := updateReport{
		Current:   current,
		Latest:    release.Tag,
		Available: available,
		URL:       release.URL,
		Published: release.Published,
	}

	if Current().JSON {
		return outputJSON(report)
	}

	utilities.Heading(tr("label.release"), constants.REPO)
	utilities.KeyValues([]utilities.KeyValue{
		{Key: tr("label.version"), Value: current},
		{Key: tr("update.latest"), Value: release.Tag},
		{Key: tr("label.path"), Value: release.URL},
	})

	utilities.Println()

	if available {
		utilities.Printf("%s %s\n", utilities.Yellow("·"), fmt.Sprintf(tr("update.available"), current, release.Tag))
		utilities.Printf("  %s\n", utilities.Dim(tr("update.hint", upgradeHint(version.Source(constants.BuildVersion)))))
	} else {
		utilities.Printf("%s %s\n", utilities.Green("✓"), tr("update.current", current))
	}

	if checkOnly {
		utilities.Println()
	}

	utilities.Println()

	return nil
}

// fetchLatestRelease 读取 GitHub 最新 Release。
//
// WARDEN_UPDATE_API 只用于测试/镜像；默认端点指向本项目仓库。
func fetchLatestRelease(ctx context.Context) (releaseInfo, error) {
	endpoint := strings.TrimSpace(os.Getenv("WARDEN_UPDATE_API"))
	if endpoint == "" {
		endpoint = constants.REPO + "/releases/latest"
		endpoint = strings.Replace(endpoint, "https://github.com/", "https://api.github.com/repos/", 1)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return releaseInfo{}, err
	}

	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", constants.FeedUserAgent)

	client := &http.Client{Timeout: 12 * time.Second}

	response, err := client.Do(request)
	if err != nil {
		return releaseInfo{}, err
	}

	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return releaseInfo{}, errNoReleases
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return releaseInfo{}, err
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return releaseInfo{}, fmt.Errorf("http %d", response.StatusCode)
	}

	var release releaseInfo
	if err := json.Unmarshal(body, &release); err != nil {
		return releaseInfo{}, err
	}

	if release.Tag == "" {
		return releaseInfo{}, errNoReleases
	}

	return release, nil
}

func init() {
	utilities.RegisterCommand("update", Update)
}
