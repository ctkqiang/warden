package functions

import (
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/utilities"
	versionpkg "github.com/ctkqiang/warden/internal/version"
)

// bannerWordmark 是启动 banner 的字标（纯 ASCII 的 WARDEN）。
//
// 三条约束决定了它长这样：
//   - 纯 ASCII：不依赖 Unicode 框线/块字符，任何终端的 CJK 宽度设置都不会错位；
//   - 定宽 44 列：80 列终端可完整显示，更窄时退回单行品牌；
//   - 大写字形：小写在 SSH 低对比度与 13px 字号下容易糊。
var bannerWordmark = []string{
	` __        __             _            `,
	` \ \      / /_ _ _ __ ___| | ___ _ __  `,
	`  \ \ /\ / / _` + "`" + ` | '__/ _ \ |/ _ \ '_ \ `,
	`   \ V  V / (_| | | |  __/ |  __/ | | |`,
	`    \_/\_/ \__,_|_|  \___|_|\___|_| |_|`,
}

// bannerWidth 是字标显示宽（纯 ASCII，宽度即列数）。
const bannerWidth = 42

// organizationName 出现在 banner 与 version 命令里。
const organizationName = "哪吒网络安全"

// PrintBanner 输出启动 banner；由 app 在交互场景调用一次。
//
// 布局：字标居中，下面依次是组织名、工具名+版本、定位语；宽屏再加一行许可证。
// 终端窄到放不下字标时退回单行品牌，避免折行把 ASCII 字标打散。
func PrintBanner() {
	version := DisplayVersion()
	utilities.Println()

	contentWidth := utilities.ContentWidth()

	if utilities.SizeNow() == utilities.SizeCompact || (contentWidth > 0 && contentWidth-4 < bannerWidth) {
		printCompactBanner(version)

		return
	}

	indent := 2
	if contentWidth > 0 {
		indent = (contentWidth - bannerWidth) / 2
		if indent < 2 {
			indent = 2
		}
	}

	gutter := strings.Repeat(" ", indent)

	for index, line := range bannerWordmark {
		paint := utilities.Cyan

		// 顶部两行压暗、中间两行提亮、末行压暗：给字标一点纵深感，
		// 又不至于逐行换色显得花。
		switch {
		case index < 2, index == len(bannerWordmark)-1:
			paint = utilities.Dim
		}

		utilities.Println(paint(gutter + strings.TrimRight(line, " ")))
	}

	utilities.Println(centered(indent, utilities.Bold(utilities.Red(organizationName))))
	utilities.Println(centered(indent, utilities.Bold(constants.PROJECT_NAME+" "+version)))

	tagline := constants.TAGLINE_EN
	if Current().Lang == i18n.ZH {
		tagline = constants.TAGLINE_ZH
	}

	utilities.Println(centered(indent, utilities.Dim(tagline)))

	if utilities.SizeNow() == utilities.SizeWide {
		listen := Current().Config.Listen
		if listen == "" {
			listen = constants.DefaultListen
		}

		utilities.Println(centered(indent, utilities.Dim(tr("banner.meta", constants.LICENSE_NAME, listen))))
	}

	utilities.Println()
}

// printCompactBanner 是窄屏 banner：组织名 + 品牌行 + 定位行，不占垂直空间。
func printCompactBanner(version string) {
	tagline := constants.TAGLINE_EN
	if Current().Lang == i18n.ZH {
		tagline = constants.TAGLINE_ZH
	}

	utilities.Println(utilities.Bold(utilities.Red(organizationName)))
	utilities.Println(utilities.Bold(constants.PROJECT_NAME + " " + version))
	utilities.Println(utilities.Dim(tagline))
	utilities.Println()
}

// centered 在给定缩进的基础上把一行文本居中到字标宽度。
func centered(indent int, text string) string {
	padding := (bannerWidth - utilities.Width(text)) / 2
	if padding < 0 {
		padding = 0
	}

	return strings.Repeat(" ", indent+padding) + text
}

// DisplayVersion 归一化展示用版本号：去掉构建后缀，保留 v 前缀。
func DisplayVersion() string {
	normalized, ok := versionpkg.NormalizeSemver(constants.EffectiveVersion())
	if !ok {
		return "dev"
	}

	return "v" + normalized
}

// PrintDeveloper 输出开发者信息块（`warden version -v` 使用）。
func PrintDeveloper() {
	metadata := constants.DeveloperMetadata
	metadata.Version = DisplayVersion()

	utilities.Rule()
	utilities.KeyValues([]utilities.KeyValue{
		{Key: tr("label.developer.name"), Value: metadata.Name},
		{Key: tr("label.developer.org"), Value: metadata.Organisation},
		{Key: tr("label.developer.email"), Value: metadata.Email},
		{Key: tr("label.developer.weixin"), Value: metadata.Weixin},
		{Key: tr("label.version"), Value: metadata.Version},
		{Key: tr("label.developer.project"), Value: metadata.ProjectUrl},
	})
	utilities.Rule()
}
