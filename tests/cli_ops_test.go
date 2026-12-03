package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/app"
	"github.com/ctkqiang/warden/internal/db"
	"github.com/ctkqiang/warden/internal/model"
	"github.com/ctkqiang/warden/internal/utilities"
)

// seedHome 在临时 WARDEN_HOME 里建库并写入两条指标，返回目录。
func seedHome(t *testing.T) string {
	t.Helper()

	home := t.TempDir()

	store, err := db.Open(filepath.Join(home, "warden.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	now := time.Now().UTC()

	_, err = store.UpsertBatch(context.Background(), []model.Indicator{
		{
			Type:       model.TypeURL,
			Value:      "http://a1b2.evil.example/gate.php",
			RootDomain: "evil.example",
			URLPath:    "/gate.php",
			Sources:    []string{"urlhaus", "openphish"},
			Confidence: 90,
			FirstSeen:  now,
			LastSeen:   now,
		},
		{
			Type:       model.TypeIP,
			Value:      "47.98.12.34",
			IPPrefix24: "47.98.12.0/24",
			Sources:    []string{"feodo"},
			Confidence: 80,
			FirstSeen:  now,
			LastSeen:   now,
		},
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	return home
}

// runCLI 执行 CLI 并返回退出码与 stdout。
func runCLI(t *testing.T, args ...string) (int, string) {
	t.Helper()

	buffer, restore := utilities.CaptureOutput()
	defer restore()

	code := app.Execute(args)

	return code, buffer.String()
}

func TestLookupCLI(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	// 精确命中：退出码 0。
	code, output := runCLI(t, "lookup", "--lang", "en", "hxxp://a1b2.evil[.]example/gate.php")
	if code != 0 {
		t.Fatalf("exact lookup exit = %d\n%s", code, output)
	}

	if !strings.Contains(output, "EXACT IOC MATCH") {
		t.Errorf("exact lookup output missing verdict:\n%s", output)
	}

	// 未命中：退出码 3（脚本可判断）。
	code, _ = runCLI(t, "lookup", "--lang", "en", "https://nobody.example/x")
	if code != 3 {
		t.Errorf("missing lookup exit = %d, want 3", code)
	}

	// 无法识别：用法错误 2。
	code, _ = runCLI(t, "lookup", "--lang", "en", "not-an-indicator")
	if code != 2 {
		t.Errorf("invalid lookup exit = %d, want 2", code)
	}

	// 空输入：2。
	code, _ = runCLI(t, "lookup")
	if code != 2 {
		t.Errorf("empty lookup exit = %d, want 2", code)
	}

	// --json 契约。
	code, output = runCLI(t, "lookup", "--json", "--lang", "en", "47.98.12.34")
	if code != 0 {
		t.Fatalf("json lookup exit = %d", code)
	}

	var verdict map[string]any
	if err := json.Unmarshal([]byte(output), &verdict); err != nil {
		t.Fatalf("lookup --json is not JSON: %v\n%s", err, output)
	}

	if verdict["verdict"] != "exact_match" {
		t.Errorf("verdict = %v", verdict["verdict"])
	}
}

func TestStatsAndPatternsJSON(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	code, output := runCLI(t, "stats", "--json")
	if code != 0 {
		t.Fatalf("stats exit = %d", code)
	}

	var stats map[string]any
	if err := json.Unmarshal([]byte(output), &stats); err != nil {
		t.Fatalf("stats JSON: %v", err)
	}

	database := stats["database"].(map[string]any)
	if int(database["ioc_count"].(float64)) != 2 {
		t.Errorf("ioc_count = %v", database["ioc_count"])
	}

	code, output = runCLI(t, "patterns", "--json", "--limit", "5")
	if code != 0 {
		t.Fatalf("patterns exit = %d", code)
	}

	var patterns map[string]any
	if err := json.Unmarshal([]byte(output), &patterns); err != nil {
		t.Fatalf("patterns JSON: %v", err)
	}

	clusters := patterns["clusters"].(map[string]any)
	if len(clusters) != 3 {
		t.Errorf("cluster kinds = %d, want 3", len(clusters))
	}

	if patterns["kind"] != "all" {
		t.Errorf("kind = %v", patterns["kind"])
	}
}

func TestExportCLI(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	outPath := filepath.Join(t.TempDir(), "export.csv")

	code, output := runCLI(t, "export", "--format", "csv", "--out", outPath)
	if code != 0 {
		t.Fatalf("export exit = %d\n%s", code, output)
	}

	payload, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(payload)), "\n")
	if len(lines) != 3 {
		t.Errorf("csv lines = %d, want header + 2", len(lines))
	}

	if !strings.HasPrefix(lines[0], "type,value,root_domain") {
		t.Errorf("csv header = %q", lines[0])
	}

	// STIX 直接输出到 stdout。
	code, output = runCLI(t, "export", "--format", "stix2")
	if code != 0 {
		t.Fatalf("stix export exit = %d", code)
	}

	var bundle map[string]any
	if err := json.Unmarshal([]byte(output), &bundle); err != nil {
		t.Fatalf("stix output is not JSON: %v\n%s", err, output)
	}

	if bundle["type"] != "bundle" || bundle["spec_version"] != "2.1" {
		t.Errorf("stix bundle = %v", bundle["type"])
	}

	// 未知格式：用法错误。
	code, _ = runCLI(t, "export", "--format", "yaml")
	if code != 2 {
		t.Errorf("unknown format exit = %d, want 2", code)
	}
}

func TestFeedsAndDBCommands(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	code, output := runCLI(t, "feeds", "--json")
	if code != 0 {
		t.Fatalf("feeds exit = %d", code)
	}

	var report map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("feeds JSON: %v", err)
	}

	if int(report["count"].(float64)) < 10 {
		t.Errorf("feed count = %v", report["count"])
	}

	code, output = runCLI(t, "db", "info", "--json")
	if code != 0 {
		t.Fatalf("db info exit = %d", code)
	}

	var info map[string]any
	if err := json.Unmarshal([]byte(output), &info); err != nil {
		t.Fatalf("db info JSON: %v", err)
	}

	if int(info["ioc_count"].(float64)) != 2 {
		t.Errorf("db info ioc_count = %v", info["ioc_count"])
	}

	if int(info["schema_version"].(float64)) < 1 {
		t.Errorf("schema version = %v", info["schema_version"])
	}
}

func TestDoctorOfflineJSON(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	code, output := runCLI(t, "doctor", "--offline", "--json")
	if code != 0 {
		t.Fatalf("doctor exit = %d\n%s", code, output)
	}

	var report map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("doctor JSON: %v", err)
	}

	checks := report["checks"].([]any)
	if len(checks) < 8 {
		t.Errorf("doctor checks = %d, want >= 8", len(checks))
	}

	names := make([]string, 0, len(checks))
	for _, item := range checks {
		check := item.(map[string]any)
		names = append(names, check["name"].(string))
	}

	// 网络检查被显式跳过，而不是偷偷联网。
	foundSkip := false

	for _, item := range checks {
		check := item.(map[string]any)
		if check["status"] == "skip" {
			foundSkip = true
		}
	}

	if !foundSkip {
		t.Errorf("--offline should skip network checks: %v", names)
	}
}

func TestManListCLI(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	code, output := runCLI(t, "man", "--list", "--lang", "en")
	if code != 0 {
		t.Fatalf("man --list exit = %d", code)
	}

	for _, expected := range []string{"serve", "sync", "lookup", "configuration"} {
		if !strings.Contains(output, expected) {
			t.Errorf("man --list missing %q:\n%s", expected, output)
		}
	}
}

func TestUpdateUsingLocalReleaseAPI(t *testing.T) {
	home := seedHome(t)
	t.Setenv("WARDEN_HOME", home)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.invalid/release","name":"v9.9.9"}`))
	}))
	defer server.Close()

	t.Setenv("WARDEN_UPDATE_API", server.URL)

	code, output := runCLI(t, "update", "--json")
	if code != 0 {
		t.Fatalf("update exit = %d: %s", code, output)
	}

	var report map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("update JSON: %v", err)
	}

	if report["latest"] != "v9.9.9" {
		t.Errorf("latest = %v", report["latest"])
	}

	if report["available"] != true {
		t.Errorf("available = %v (dev build should be behind v9.9.9)", report["available"])
	}
}
