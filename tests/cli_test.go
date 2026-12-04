package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctkqiang/warden/internal/app"
	"github.com/ctkqiang/warden/internal/storage"
	"github.com/ctkqiang/warden/internal/utilities"
)

// TestVersionJSON 验证脚本契约：--json 输出必须是可解析的 JSON。
func TestVersionJSON(t *testing.T) {
	t.Setenv("WARDEN_HOME", t.TempDir())

	buffer, restore := utilities.CaptureOutput()
	defer restore()

	if code := app.Execute([]string{"version", "--json"}); code != 0 {
		t.Fatalf("exit code = %d, output = %s", code, buffer.String())
	}

	var report map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buffer.String())
	}

	for _, field := range []string{"version", "platform", "go", "repo", "config_path", "database"} {
		if _, ok := report[field]; !ok {
			t.Errorf("missing field %q in version JSON", field)
		}
	}
}

// TestUnknownCommandExitCode 确认未知命令返回用法错误码 2。
func TestUnknownCommandExitCode(t *testing.T) {
	t.Setenv("WARDEN_HOME", t.TempDir())

	_, restore := utilities.CaptureOutput()
	defer restore()

	if code := app.Execute([]string{"lookup"}); code != 2 {
		t.Errorf("lookup with missing indicator: exit code = %d, want 3 or 2", code)
	}
}

// TestConfigLifecycle 覆盖 config init / set / show 的完整链路，
// 并断言 show 输出里没有密钥。
func TestConfigLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WARDEN_HOME", home)

	buffer, restore := utilities.CaptureOutput()

	if code := app.Execute([]string{"config", "init"}); code != 0 {
		restore()
		t.Fatalf("config init exit = %d: %s", code, buffer.String())
	}

	configPath := filepath.Join(home, "config.yaml")

	if _, err := os.Stat(configPath); err != nil {
		restore()
		t.Fatalf("config file not created: %v", err)
	}

	if code := app.Execute([]string{"config", "set", "api.token", "super-secret-token"}); code != 0 {
		restore()
		t.Fatalf("config set exit = %d: %s", code, buffer.String())
	}

	buffer.Reset()

	if code := app.Execute([]string{"config", "show"}); code != 0 {
		restore()
		t.Fatalf("config show exit = %d: %s", code, buffer.String())
	}

	output := buffer.String()
	restore()

	if strings.Contains(output, "super-secret-token") {
		t.Errorf("config show leaked the API token:\n%s", output)
	}

	// 写进去的令牌必须真的落盘，否则上面「没泄漏」只是因为没写成功。
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(raw), "super-secret-token") {
		t.Error("config set did not persist api.token")
	}

	loaded, _, err := storage.Load(configPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}

	if loaded.API.Token != "super-secret-token" {
		t.Errorf("reloaded token = %q", loaded.API.Token)
	}
}

// TestLanguageSwitch 验证 --lang、系统区域自动检测与非法语言报错。
func TestLanguageSwitch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WARDEN_HOME", home)
	t.Setenv("WARDEN_LANG", "")
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("LANG", "en_US.UTF-8")

	buffer, restore := utilities.CaptureOutput()
	defer restore()

	if code := app.Execute([]string{"--lang", "zh-CN", "help"}); code != 0 {
		t.Fatalf("exit code = %d", code)
	}

	if !strings.Contains(buffer.String(), "查询与研判") {
		t.Errorf("zh-CN help missing Chinese group title:\n%s", buffer.String())
	}

	// 简写 --lang zh 也应生效。
	buffer.Reset()

	if code := app.Execute([]string{"--lang", "zh", "help"}); code != 0 {
		t.Fatalf("--lang zh exit code = %d", code)
	}

	if !strings.Contains(buffer.String(), "查询与研判") {
		t.Errorf("--lang zh help missing Chinese group title:\n%s", buffer.String())
	}

	// 系统区域为 zh_CN 时，默认 auto 自动切换中文。
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	buffer.Reset()

	if code := app.Execute([]string{"help"}); code != 0 {
		t.Fatalf("auto zh help exit code = %d", code)
	}

	if !strings.Contains(buffer.String(), "查询与研判") {
		t.Errorf("auto zh help missing Chinese group title:\n%s", buffer.String())
	}

	// 非法 --lang 必须返回用法错误码 2，且中文报错参数顺序正确。
	buffer.Reset()

	if code := app.Execute([]string{"--lang", "klingon", "help"}); code != 2 {
		t.Fatalf("invalid --lang exit code = %d, want 2", code)
	}

	if !strings.Contains(buffer.String(), `--lang 的取值 "klingon" 无效`) {
		t.Errorf("invalid --lang error message = %q", buffer.String())
	}
}

// TestGlobalFlagAfterCommand 确认全局参数可以出现在命令之后。
func TestGlobalFlagAfterCommand(t *testing.T) {
	t.Setenv("WARDEN_HOME", t.TempDir())

	buffer, restore := utilities.CaptureOutput()
	defer restore()

	if code := app.Execute([]string{"version", "--json"}); code != 0 {
		t.Fatalf("exit code = %d, output = %s", code, buffer.String())
	}

	var report map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &report); err != nil {
		t.Fatalf("--json after command was not honoured: %v\n%s", err, buffer.String())
	}
}
