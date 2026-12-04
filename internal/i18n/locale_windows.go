//go:build windows

package i18n

import (
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	osLocaleOnce  sync.Once
	osLocaleCache string
)

// detectOSLocale 通过 Windows kernel32 API 读取当前用户（或系统）的区域设置，
// 返回类似 "zh-CN" / "en-US" 的 BCP 47 标签。
func detectOSLocale() string {
	osLocaleOnce.Do(func() {
		if locale := queryWindowsLocale("GetUserDefaultLocaleName"); locale != "" {
			osLocaleCache = locale

			return
		}

		osLocaleCache = queryWindowsLocale("GetSystemDefaultLocaleName")
	})

	return osLocaleCache
}

// queryWindowsLocale 调用 kernel32.dll 中的 locale 查询函数。
func queryWindowsLocale(procName string) string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc(procName)

	if err := proc.Find(); err != nil {
		return ""
	}

	// LOCALE_NAME_MAX_LENGTH = 85 (Windows SDK winnls.h).
	buf := make([]uint16, 85)

	ret, _, _ := proc.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if ret == 0 {
		return ""
	}

	return strings.TrimSpace(syscall.UTF16ToString(buf))
}
