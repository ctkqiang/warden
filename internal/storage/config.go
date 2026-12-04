package storage

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/i18n"
	"github.com/ctkqiang/warden/internal/model"
)

// configHeaderEN / configHeaderZH 写进生成的 config.yaml 顶部：
// 按当前系统语言生成注释，用户第一眼就知道哪些键可以改、文档在哪，
// 以及「密钥不要提交进版本库」这条硬规矩。
const configHeaderEN = `# Warden configuration
# Docs: https://github.com/ctkqiang/warden/blob/main/docs/en/configuration.md
# Language defaults to "auto" (follows WARDEN_LANG and your system locale, falling back to en).
# Secrets may also be supplied through environment variables (they win over this file):
#   WARDEN_TOKEN, WARDEN_ABUSECH_AUTH_KEY, WARDEN_THREATBOOK_KEY, WARDEN_FOFA_EMAIL, WARDEN_FOFA_KEY
# This file is created with mode 0600: it can hold API keys.

`

const configHeaderZH = `# Warden 配置文件
# 文档：https://github.com/ctkqiang/warden/blob/main/docs/zh-CN/configuration.md
# language 默认为 "auto"（自动跟随 WARDEN_LANG 与操作系统区域设置，无法识别时回落 en）。
# 密钥也可通过环境变量传入（优先级高于本文件）：
#   WARDEN_TOKEN, WARDEN_ABUSECH_AUTH_KEY, WARDEN_THREATBOOK_KEY, WARDEN_FOFA_EMAIL, WARDEN_FOFA_KEY
# 本文件默认以 0600 权限创建，请勿提交到版本库。

`

func configHeaderFor(lang i18n.Lang) string {
	if lang == i18n.ZH {
		return configHeaderZH
	}

	return configHeaderEN
}

// Default 返回一份可直接运行的默认配置。
func Default() model.Config {
	return model.Config{
		Language:       "auto",
		Listen:         constants.DefaultListen,
		Region:         "global",
		Database:       "",
		SyncInterval:   "30m",
		RequestTimeout: "45s",
		MaxFeedBytes:   constants.DefaultMaxFeedBytes,
		Concurrency:    constants.DefaultConcurrency,
		Proxy:          "",
		Feeds: model.FeedsConfig{
			Disabled: []string{},
			Extra:    []model.CustomFeed{},
		},
		API: model.APIConfig{
			CORSOrigins: []string{},
		},
		Enrichment: model.EnrichmentConfig{
			ShodanInternetDB: true,
		},
		Logging: model.LoggingConfig{
			Level:  "info",
			Format: "text",
		},
	}
}

// Load 读取配置文件并应用环境变量。
//
// 文件不存在不是错误：首次运行的用户应该直接拿到一套能用的默认值，
// 由调用方决定是否提示 `warden config init`。但解析失败必须报错——
// 静默忽略一个写坏的 YAML，会让用户以为配置生效了。
func Load(path string) (model.Config, []string, error) {
	config := Default()
	config.Path = path

	notes := make([]string, 0, 2)

	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		config.Exists = true

		if parseErr := yaml.Unmarshal(raw, &config); parseErr != nil {
			return config, notes, fmt.Errorf("parse %s: %w", path, parseErr)
		}

		config.Path = path
		config.Exists = true
	case errors.Is(err, os.ErrNotExist):
		notes = append(notes, fmt.Sprintf("config %s not found, using defaults", path))
	default:
		return config, notes, err
	}

	applyEnv(&config)

	// 配置可能来自旧版本：缺字段用默认值补齐，非法值在 Validate 里报出来。
	fillDefaults(&config)

	if err := Validate(config); err != nil {
		return config, notes, fmt.Errorf("%s: %w", path, err)
	}

	return config, notes, nil
}

// fillDefaults 补齐空字段。yaml.Unmarshal 到已有结构体时，缺字段会保留
// 默认值；但用户显式写了空串（比如 sync_interval: ""）时这里要兜住。
func fillDefaults(config *model.Config) {
	if config.SyncInterval == "" {
		config.SyncInterval = "30m"
	}

	if config.RequestTimeout == "" {
		config.RequestTimeout = "45s"
	}

	if config.MaxFeedBytes <= 0 {
		config.MaxFeedBytes = constants.DefaultMaxFeedBytes
	}

	if config.Concurrency <= 0 {
		config.Concurrency = constants.DefaultConcurrency
	}

	if config.Logging.Level == "" {
		config.Logging.Level = "info"
	}

	if config.Logging.Format == "" {
		config.Logging.Format = "text"
	}

	if config.Language == "" {
		config.Language = "auto"
	}

	if config.Region == "" {
		config.Region = "global"
	}
}

// applyEnv 用环境变量覆盖配置。优先级：CLI flag > 环境变量 > 配置文件。
// 顺序不可颠倒：容器部署习惯用环境变量注入密钥，而不能把密钥写进挂载文件。
func applyEnv(config *model.Config) {
	setString := func(env string, target *string) {
		if value := strings.TrimSpace(os.Getenv(env)); value != "" {
			*target = value
		}
	}

	setString(constants.ENV_LANG, &config.Language)
	setString(constants.ENV_LISTEN, &config.Listen)
	setString(constants.ENV_REGION, &config.Region)
	setString(constants.ENV_PROXY, &config.Proxy)
	setString(constants.ENV_TOKEN, &config.API.Token)
	setString(constants.ENV_ABUSECH_KEY, &config.Feeds.AbuseCHAuthKey)
	setString(constants.ENV_THREATBOOK, &config.Enrichment.ThreatBookKey)
	setString(constants.ENV_FOFA_EMAIL, &config.Enrichment.FOFAEmail)
	setString(constants.ENV_FOFA_KEY, &config.Enrichment.FOFAKey)
	setString(constants.ENV_LOG_LEVEL, &config.Logging.Level)
	setString(constants.ENV_DATABASE, &config.Database)

	if raw := strings.TrimSpace(os.Getenv("WARDEN_CONCURRENCY")); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil {
			config.Concurrency = value
		}
	}

	if raw := strings.TrimSpace(os.Getenv("WARDEN_MAX_FEED_BYTES")); raw != "" {
		if value, err := strconv.ParseInt(raw, 10, 64); err == nil {
			config.MaxFeedBytes = value
		}
	}
}

// Validate 校验配置。宁可启动时失败，也不要带着「同步间隔 0s」跑成忙等，
// 或者把监听地址写成 8080 却没人发现。
func Validate(config model.Config) error {
	if _, ok := i18n.Parse(config.Language); !ok && !i18n.IsAuto(config.Language) {
		return fmt.Errorf("language %q: expected auto, en, zh or zh-CN", config.Language)
	}

	if region := strings.ToLower(config.Region); region != "global" && region != "cn" {
		return fmt.Errorf("region %q: expected global or cn", config.Region)
	}

	if err := validateListen(config.Listen); err != nil {
		return err
	}

	interval, err := parseDurationField("sync_interval", config.SyncInterval, constants.MinSyncInterval, constants.MaxSyncInterval)
	if err != nil {
		return err
	}

	_ = interval

	if _, err := parseDurationField("request_timeout", config.RequestTimeout, constants.MinRequestTimeout, constants.MaxRequestTimeout); err != nil {
		return err
	}

	if config.MaxFeedBytes < constants.MinMaxFeedBytes || config.MaxFeedBytes > constants.MaxMaxFeedBytes {
		return fmt.Errorf("max_feed_bytes %d: expected %d..%d", config.MaxFeedBytes, constants.MinMaxFeedBytes, constants.MaxMaxFeedBytes)
	}

	if config.Concurrency < 1 || config.Concurrency > constants.MaxConcurrency {
		return fmt.Errorf("concurrency %d: expected 1..%d", config.Concurrency, constants.MaxConcurrency)
	}

	if strings.TrimSpace(config.Proxy) != "" {
		parsed, err := url.Parse(config.Proxy)
		if err != nil || parsed.Host == "" {
			return fmt.Errorf("proxy %q: invalid URL", config.Proxy)
		}

		switch strings.ToLower(parsed.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("proxy %q: expected http, https or socks5", config.Proxy)
		}
	}

	switch strings.ToLower(config.Logging.Format) {
	case "text", "json":
	default:
		return fmt.Errorf("logging.format %q: expected text or json", config.Logging.Format)
	}

	switch strings.ToLower(config.Logging.Level) {
	case "verbose", "debug", "info", "warn", "warning", "error", "quiet":
	default:
		return fmt.Errorf("logging.level %q: expected verbose, debug, info, warn, error or quiet", config.Logging.Level)
	}

	if strings.TrimSpace(config.Database) != "" {
		if info, err := os.Stat(config.Database); err == nil && info.IsDir() {
			return fmt.Errorf("database %q is a directory", config.Database)
		}
	}

	seen := make(map[string]bool, len(config.Feeds.Extra))

	for index, feed := range config.Feeds.Extra {
		name := strings.TrimSpace(feed.Name)
		if name == "" {
			return fmt.Errorf("feeds.extra[%d]: name is required", index)
		}

		if seen[name] {
			return fmt.Errorf("feeds.extra[%d]: duplicate feed name %q", index, name)
		}

		seen[name] = true

		if parsed, err := url.Parse(strings.TrimSpace(feed.URL)); err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("feeds.extra[%d] %s: url must be http(s)", index, name)
		}

		format := model.FeedFormat(strings.ToLower(strings.TrimSpace(feed.Format)))
		if format == "" {
			format = model.FormatAuto
		}

		if !format.Valid() {
			return fmt.Errorf("feeds.extra[%d] %s: unsupported format %q", index, name, feed.Format)
		}
	}

	return nil
}

// validateListen 检查 host:port。
func validateListen(listen string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return fmt.Errorf("listen %q: %w", listen, err)
	}

	_ = host

	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("listen %q: invalid port %q", listen, port)
	}

	return nil
}

// parseDurationField 解析时长字段并检查区间。
func parseDurationField(field string, raw string, min, max interface{ String() string }) (int64, error) {
	// 这里刻意接受 string 而不是 time.Duration：配置里写 "30m" 比写纳秒数友好。
	value, err := parseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q: %w", field, raw, err)
	}

	minimum := parseBound(min)
	maximum := parseBound(max)

	if value < minimum || value > maximum {
		return 0, fmt.Errorf("%s %q: expected %s..%s", field, raw, min.String(), max.String())
	}

	return value, nil
}

// Save 写配置文件：先写临时文件再改名，避免写一半断电留下半个 YAML。
// 文件头注释自动按配置或系统区域选择中文/英文。
func Save(path string, config model.Config) error {
	return SaveWithLang(path, config, i18n.Resolve(config.Language))
}

// SaveWithLang 按指定语言写入配置文件注释头并原子落盘。
func SaveWithLang(path string, config model.Config, lang i18n.Lang) error {
	if err := os.MkdirAll(filepath.Dir(path), constants.DIR_PERMISSION); err != nil {
		return err
	}

	payload, err := yaml.Marshal(config)
	if err != nil {
		return err
	}

	content := configHeaderFor(lang) + string(payload)

	temp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return err
	}

	tempName := temp.Name()

	defer func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}()

	if _, err := temp.WriteString(content); err != nil {
		return err
	}

	if err := temp.Sync(); err != nil {
		return err
	}

	if err := temp.Close(); err != nil {
		return err
	}

	if err := os.Chmod(tempName, constants.FILE_PERMISSION); err != nil {
		return err
	}

	return os.Rename(tempName, path)
}

// Set 修改单个配置项（点号路径），返回改后的配置。
//
// 只暴露白名单键：否则 `config set api.token x` 这类操作会变成任意字段写入，
// 用户打错一个键名就会静默失效。
func Set(config model.Config, key string, value string) (model.Config, error) {
	key = strings.TrimSpace(key)
	value = strings.TrimSpace(value)

	switch key {
	case "language":
		if i18n.IsAuto(value) {
			config.Language = "auto"
		} else if parsed, ok := i18n.Parse(value); ok {
			config.Language = string(parsed)
		} else {
			config.Language = value
		}
	case "listen":
		config.Listen = value
	case "region":
		config.Region = value
	case "database":
		config.Database = value
	case "sync_interval":
		config.SyncInterval = value
	case "request_timeout":
		config.RequestTimeout = value
	case "max_feed_bytes":
		number, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return config, fmt.Errorf("max_feed_bytes %q: expected an integer", value)
		}

		config.MaxFeedBytes = number
	case "concurrency":
		number, err := strconv.Atoi(value)
		if err != nil {
			return config, fmt.Errorf("concurrency %q: expected an integer", value)
		}

		config.Concurrency = number
	case "proxy":
		config.Proxy = value
	case "api.token":
		config.API.Token = value
	case "feeds.abusech_auth_key":
		config.Feeds.AbuseCHAuthKey = value
	case "enrichment.shodan_internetdb":
		config.Enrichment.ShodanInternetDB = value == "true" || value == "1" || value == "yes"
	case "enrichment.threatbook_key":
		config.Enrichment.ThreatBookKey = value
	case "enrichment.fofa_email":
		config.Enrichment.FOFAEmail = value
	case "enrichment.fofa_key":
		config.Enrichment.FOFAKey = value
	case "logging.level":
		config.Logging.Level = value
	case "logging.format":
		config.Logging.Format = value
	default:
		return config, fmt.Errorf("unknown config key %q", key)
	}

	if err := Validate(config); err != nil {
		return config, err
	}

	return config, nil
}

// RedactedYAML 返回用于展示的 YAML（密钥置空）。
func RedactedYAML(config model.Config) (string, error) {
	payload, err := yaml.Marshal(config.Redacted())
	if err != nil {
		return "", err
	}

	return string(payload), nil
}
