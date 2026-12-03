// Package storage 负责运行期目录、配置文件与路径解析。
//
// 数据一律落在操作系统的用户配置目录下（macOS: Library/Application Support，
// Linux/Termux: ~/.config，Windows: %AppData%），不写当前工作目录：
// 安全工具常被 cd 到任意目录运行，用相对路径存库迟早写丢。
package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/ctkqiang/warden/internal/constants"
	"github.com/ctkqiang/warden/internal/model"
)

// Paths 是一次运行会用到的全部绝对路径。
type Paths struct {
	Root     string
	Config   string
	Database string
	Backups  string
}

// RootDir 返回配置根目录：WARDEN_HOME 优先，其次 os.UserConfigDir()/warden。
//
// WARDEN_HOME 既方便测试（不碰开发者真实家目录），也方便 Termux 用户
// 把库放到外置存储（termux-setup-storage 之后指向 ~/storage/shared）。
func RootDir() string {
	if override := strings.TrimSpace(os.Getenv(constants.ENV_HOME)); override != "" {
		return expandHome(override)
	}

	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return constants.CONFIG_DIR_NAME
		}

		base = filepath.Join(home, ".config")
	}

	return filepath.Join(base, constants.CONFIG_DIR_NAME)
}

// Resolve 计算全部路径（不创建目录）。
func Resolve() Paths {
	root := RootDir()

	return Paths{
		Root:     root,
		Config:   filepath.Join(root, constants.CONFIG_FILE_NAME),
		Database: filepath.Join(root, constants.DATABASE_FILE_NAME),
		Backups:  filepath.Join(root, constants.BACKUP_DIR_NAME),
	}
}

// DatabasePath 按「显式配置 > 默认路径」返回库文件位置。
func DatabasePath(config model.Config) string {
	if strings.TrimSpace(config.Database) != "" {
		return expandHome(strings.TrimSpace(config.Database))
	}

	return Resolve().Database
}

// ConfigPath 按「--config > WARDEN_CONFIG > 默认路径」返回配置文件位置。
func ConfigPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return expandHome(strings.TrimSpace(explicit))
	}

	if env := strings.TrimSpace(os.Getenv(constants.ENV_CONFIG)); env != "" {
		return expandHome(env)
	}

	return Resolve().Config
}

// Ensure 创建缺失的目录，返回本次实际创建的路径。
// 返回新建清单而不是布尔值，是为了首次运行时逐个打印「初始化了什么」。
func Ensure(paths Paths) ([]string, error) {
	created := make([]string, 0, 2)

	for _, path := range []string{paths.Root, paths.Backups} {
		if _, err := os.Stat(path); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return created, err
		}

		if err := os.MkdirAll(path, constants.DIR_PERMISSION); err != nil {
			return created, err
		}

		created = append(created, path)
	}

	return created, nil
}

// IsFirstRun 判断配置根目录是否存在，用于首次运行提示。
func IsFirstRun() bool {
	_, err := os.Stat(RootDir())

	return errors.Is(err, os.ErrNotExist)
}

// expandHome 把 "~/x" 展开为用户家目录。Windows 上 ~ 不生效，
// 但用户配置里写 ~ 的直觉来自 Unix，统一兼容比报错更友好。
func expandHome(path string) string {
	if !strings.HasPrefix(path, "~") {
		return path
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}

	if path == "~" {
		return home
	}

	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, "~\\") {
		return filepath.Join(home, path[2:])
	}

	return path
}
