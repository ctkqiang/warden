package functions

import (
	"errors"
	"fmt"
)

// ExitError 携带退出码与已本地化的消息。
//
// 为什么把退出码放进 error：CLI 需要区分「用法错误(2)」「查询未命中(3)」
// 与普通失败(1)，而 Go 的 error 是唯一能跨层传递的东西。命令实现只需要
// 返回 usageError/notFoundError，app 负责打印与 os.Exit。
type ExitError struct {
	Code    int
	Message string
	Cause   error
}

// Error 实现 error。
func (e *ExitError) Error() string {
	if e.Cause != nil && e.Message != "" {
		return e.Message + ": " + e.Cause.Error()
	}

	if e.Cause != nil {
		return e.Cause.Error()
	}

	return e.Message
}

// Unwrap 让 errors.Is/As 能追到根因。
func (e *ExitError) Unwrap() error {
	return e.Cause
}

// usageError 是参数/用法错误（退出码 2）。
func usageError(format string, args ...any) error {
	if len(args) == 0 {
		return &ExitError{Code: 2, Message: format}
	}

	return &ExitError{Code: 2, Message: fmt.Sprintf(format, args...)}
}

// runtimeError 是普通运行失败（退出码 1）。
func runtimeError(cause error) error {
	return &ExitError{Code: 1, Cause: cause}
}

// notFoundError 是查询未命中（退出码 3，脚本友好）。
func notFoundError(message string) error {
	return &ExitError{Code: 3, Message: message}
}

// ExitCode 把任意 error 映射成进程退出码。
func ExitCode(err error) int {
	if err == nil {
		return 0
	}

	var exit *ExitError
	if errors.As(err, &exit) && exit.Code >= 0 {
		return exit.Code
	}

	return 1
}

// Message 返回可打印的本地化消息（避免调用方重复拼 %v）。
func Message(err error) string {
	if err == nil {
		return ""
	}

	var exit *ExitError
	if errors.As(err, &exit) {
		return exit.Error()
	}

	return err.Error()
}
