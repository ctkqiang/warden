package tests

import (
	"strings"
	"testing"

	"github.com/ctkqiang/warden/internal/utilities"
)

func TestWidthCountsCJKAsTwoColumns(t *testing.T) {
	cases := map[string]int{
		"warden":            6,
		"威胁情报":              8,
		"w威胁":               5,
		"":                  0,
		"\x1b[36mok\x1b[0m": 2,
	}

	for input, expected := range cases {
		if got := utilities.Width(input); got != expected {
			t.Errorf("Width(%q) = %d, want %d", input, got, expected)
		}
	}
}

func TestEllipsisKeepsBothEnds(t *testing.T) {
	long := "https://very-long-subdomain.evil.com/gate.php?token=abcdef"

	short := utilities.Ellipsis(long, 30)

	if utilities.Width(short) > 30 {
		t.Errorf("Ellipsis width = %d, want <= 30", utilities.Width(short))
	}

	if !strings.HasPrefix(short, "https://") {
		t.Errorf("Ellipsis lost the scheme: %q", short)
	}

	if !strings.HasSuffix(short, "abcdef") {
		t.Errorf("Ellipsis lost the tail: %q", short)
	}

	if !strings.Contains(short, "…") {
		t.Errorf("Ellipsis missing marker: %q", short)
	}
}

func TestWrapHonoursLimit(t *testing.T) {
	text := "the quick brown fox jumps over the lazy dog"
	lines := utilities.Wrap(text, 20)

	if len(strings.Fields(strings.Join(lines, " "))) != len(strings.Fields(text)) {
		t.Fatalf("Wrap lost words: %q", lines)
	}

	for _, line := range lines {
		if utilities.Width(line) > 20 {
			t.Errorf("line %q exceeds limit", line)
		}
	}
}

func TestPadRightAndLeft(t *testing.T) {
	if got := utilities.PadRight("ab", 5); got != "ab   " {
		t.Errorf("PadRight = %q", got)
	}

	if got := utilities.PadLeft("ab", 5); got != "   ab" {
		t.Errorf("PadLeft = %q", got)
	}

	// CJK 按两列计算：威胁=4 列，补 2 个空格到 6 列。
	if got := utilities.PadRight("威胁", 6); got != "威胁  " {
		t.Errorf("PadRight(CJK) = %q", got)
	}
}

func TestStatusPaintRespectsNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	if got := utilities.StatusPaint("ok", "ok"); got != "ok" {
		t.Errorf("StatusPaint with NO_COLOR = %q, want plain text", got)
	}
}
