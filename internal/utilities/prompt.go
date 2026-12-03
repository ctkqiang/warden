package utilities

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Confirm 是破坏性操作前的确认框。
//
// 两条安全默认值：
//   - assumeYes=false 时，非交互终端（systemd/管道/CI）直接返回 false，
//     绝不让进程挂在等待输入上；
//   - 空回车视为拒绝，而不是「默认同意」。
func Confirm(question string, assumeYes bool) bool {
	if assumeYes {
		return true
	}

	if !StdinIsTerminal() {
		return false
	}

	Printf("%s [y/N] ", Bold(question))

	reader := bufio.NewReader(os.Stdin)

	line, err := reader.ReadString('\n')
	if err != nil {
		Println()

		return false
	}

	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "是", "确认":
		return true
	default:
		return false
	}
}

// Prompt 读取一行自由文本输入；非交互终端返回空串。
func Prompt(question string) string {
	if !StdinIsTerminal() {
		return ""
	}

	Printf("%s: ", Bold(question))

	reader := bufio.NewReader(os.Stdin)

	line, err := reader.ReadString('\n')
	if err != nil {
		return ""
	}

	return strings.TrimSpace(line)
}

// Errorf 打印一条错误并返回 error，省掉调用方重复的 print + return 两行。
func Errorf(format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	Printf("%s %v\n", Red("✗"), err)

	return err
}
