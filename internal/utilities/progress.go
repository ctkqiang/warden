package utilities

import (
	"fmt"
	"time"
)

// 步骤行。同步、诊断、升级这类多阶段命令统一用同一套符号与对齐，
// 让输出看起来是一条时间线，而不是散落的 print。
//
// 刻意不做动态 spinner：Windows 老终端、Termux 与 `tee` 管道里
// 光标控制序列经常留下残影；静态终态行在日志里反而更好读。

// StepOK 输出成功步骤。
func StepOK(label string, elapsed time.Duration) {
	Printf("  %s %s %s\n", Green("✓"), label, Dim(formatElapsed(elapsed)))
}

// StepFail 输出失败步骤。
func StepFail(label string, err error) {
	Printf("  %s %s %s\n", Red("✗"), label, Dim(err.Error()))
}

// StepSkip 输出跳过步骤（没配 Key、被禁用等，不是错误）。
func StepSkip(label string, reason string) {
	Printf("  %s %s %s\n", Yellow("·"), label, Dim(reason))
}

// StepInfo 输出中性信息行。
func StepInfo(label string, note string) {
	if note == "" {
		Printf("  %s %s\n", Cyan("·"), label)

		return
	}

	Printf("  %s %s %s\n", Cyan("·"), label, Dim(note))
}

// formatElapsed 把耗时压缩成人类可读的短格式。
func formatElapsed(elapsed time.Duration) string {
	switch {
	case elapsed <= 0:
		return ""
	case elapsed < time.Millisecond:
		return fmt.Sprintf("%dµs", elapsed.Microseconds())
	case elapsed < time.Second:
		return fmt.Sprintf("%dms", elapsed.Milliseconds())
	case elapsed < time.Minute:
		return fmt.Sprintf("%.1fs", elapsed.Seconds())
	default:
		return fmt.Sprintf("%dm%02ds", int(elapsed.Minutes()), int(elapsed.Seconds())%60)
	}
}
