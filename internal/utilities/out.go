package utilities

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// 统一输出网关。
//
// 所有人类可读文本都必须经过这里：一把锁保证多 goroutine（HTTP 请求日志、
// 采集器进度、命令结果）不会互相插行；JSON 输出也走同一把锁，避免
// `warden stats --json | jq` 的结果被并发日志污染。
var (
	outputMu sync.Mutex
	// stdoutWriter 是所有人类可读输出的唯一写目标；测试可替换为缓冲区。
	stdoutWriter io.Writer = os.Stdout
	// lastWriteBlank 记录上一次输出是否以空行结尾，用于压掉连续空行。
	lastWriteBlank = true
)

// Printf 输出格式化文本。
func Printf(format string, args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()

	writeLocked(fmt.Sprintf(format, args...))
}

// Println 输出一行文本（自动补换行）。
func Println(args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()

	writeLocked(fmt.Sprintln(args...))
}

// Print 输出不带换行的文本。
func Print(args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()

	writeLocked(fmt.Sprint(args...))
}

// Blank 输出一个空行，但连续空行只保留一个。
func Blank() {
	outputMu.Lock()
	defer outputMu.Unlock()

	if lastWriteBlank {
		return
	}

	writeLocked("\n")
}

// writeLocked 是唯一真正写 stdout 的地方；调用方必须持 outputMu。
func writeLocked(text string) {
	fmt.Fprint(stdoutWriter, text)

	if strings.HasSuffix(text, "\n") {
		lastWriteBlank = strings.HasSuffix(text, "\n\n") || text == "\n"

		return
	}

	lastWriteBlank = false
}
