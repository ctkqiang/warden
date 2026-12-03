package utilities

import (
	"bytes"
	"io"
	"sync"
)

// 输出捕获。测试里需要断言命令到底打印了什么，而 fmt.Print* 直写 stdout
// 无法直接读取；这里在进程内替换写目标（不碰文件描述符），
// 顺带让 ColorEnabled 在捕获期间返回 false，避免断言里混进 ANSI 码。
var (
	captureMu     sync.Mutex
	capturedFlag  bool
	restoreWriter io.Writer = stdoutWriter
)

// CaptureOutput 把人类可读输出重定向到缓冲区，返回缓冲区与还原函数。
// 还原函数必须 defer 调用，否则后续测试的输出会被吞掉。
func CaptureOutput() (*bytes.Buffer, func()) {
	captureMu.Lock()
	defer captureMu.Unlock()

	buffer := &bytes.Buffer{}
	stdoutWriter = buffer
	capturedFlag = true

	return buffer, func() {
		captureMu.Lock()
		defer captureMu.Unlock()

		stdoutWriter = restoreWriter
		capturedFlag = false
	}
}

// OutputCaptured 判断当前是否处于输出捕获状态。
func OutputCaptured() bool {
	captureMu.Lock()
	defer captureMu.Unlock()

	return capturedFlag
}
