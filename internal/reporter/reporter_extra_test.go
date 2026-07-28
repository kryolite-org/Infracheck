package reporter

import (
	"testing"
	"time"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestHTMLReporterGenerateHTMLWithAllSeverities(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     45,
		Version:   "1.0.0",
		Duration:  "200ms",
		Findings: []types.Finding{
			{ID: "C-001", Severity: types.SeverityCritical, Title: "Critical issue"},
			{ID: "H-001", Severity: types.SeverityHigh, Title: "High issue"},
			{ID: "M-001", Severity: types.SeverityMedium, Title: "Medium issue"},
			{ID: "L-001", Severity: types.SeverityLow, Title: "Low issue"},
			{ID: "I-001", Severity: types.SeverityInfo, Title: "Info issue"},
		},
	}

	r := &HTMLReporter{Log: log}
	html, err := r.generateHTML(report)
	if err != nil {
		t.Fatalf("generateHTML() error = %v", err)
	}

	for _, id := range []string{"C-001", "H-001", "M-001", "L-001", "I-001"} {
		if !contains(html, id) {
			t.Errorf("expected finding %s in HTML output", id)
		}
	}
}

func TestHTMLReporterGenerateHTMLScoreRanges(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	testCases := []struct {
		score       int
		expectClass string
	}{
		{30, "text-critical"},
		{60, "text-high"},
		{80, "text-medium"},
		{95, "text-info"},
	}

	for _, tc := range testCases {
		report := &types.Report{
			Target:    "/test",
			Timestamp: time.Now().UTC(),
			Score:     tc.score,
			Version:   "1.0.0",
			Duration:  "100ms",
		}

		r := &HTMLReporter{Log: log}
		html, err := r.generateHTML(report)
		if err != nil {
			t.Fatalf("generateHTML() error for score %d: %v", tc.score, err)
		}
		if !contains(html, tc.expectClass) {
			t.Errorf("expected class %q in HTML for score %d", tc.expectClass, tc.score)
		}
	}
}

func TestConsoleReporterColorize(t *testing.T) {
	r := &ConsoleReporter{noColor: false, writer: nil}

	colored := r.colorize("\033[31m", "test")
	if colored != "\033[31mtest\033[0m" {
		t.Errorf("expected colored text, got %q", colored)
	}

	r2 := &ConsoleReporter{noColor: true}
	plain := r2.colorize("\033[31m", "test")
	if plain != "test" {
		t.Errorf("expected plain text, got %q", plain)
	}
}

func TestJSONReporterWriteToFile(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     85,
		Version:   "1.0.0",
		Findings: []types.Finding{
			{ID: "T1", Severity: types.SeverityHigh, Title: "Test"},
		},
	}

	dir := t.TempDir()
	path := dir + "/report.json"

	r := &JSONReporter{Log: log}
	if err := r.WriteToFile(report, path); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}
}

func TestHTMLReporterWriteToFile(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     85,
		Version:   "1.0.0",
		Findings: []types.Finding{
			{ID: "T1", Severity: types.SeverityMedium, Title: "Test"},
		},
	}

	dir := t.TempDir()
	path := dir + "/report.html"

	r := &HTMLReporter{Log: log}
	if err := r.WriteToFile(report, path); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}
}

func TestConsoleReporterWriteFindingWithFile(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     70,
		Version:   "1.0.0",
		Duration:  "100ms",
		Findings: []types.Finding{
			{
				ID:       "F-001",
				Severity: types.SeverityHigh,
				Title:    "Test with file",
				File:     "/path/to/file.conf",
				Line:     42,
			},
			{
				ID:       "F-002",
				Severity: types.SeverityLow,
				Title:    "Test without file",
			},
		},
	}

	r := NewConsoleReporter(log, true)
	buf := &limitedBuffer{}
	r.writer = buf

	if err := r.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
}

type limitedBuffer struct {
	data []byte
}

func (b *limitedBuffer) Write(p []byte) (n int, err error) {
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return string(b.data)
}

func contains(s, substr string) bool {
	return len(s) > 0 && len(substr) > 0 && stringSearch(s, substr)
}

func stringSearch(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestNewConsoleReporter(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	r := NewConsoleReporter(log, true)
	if r == nil {
		t.Fatal("expected non-nil ConsoleReporter")
	}
	if !r.noColor {
		t.Error("expected noColor to be true")
	}
}

func TestWrapTextShort(t *testing.T) {
	text := "Short text"
	lines := wrapText(text, 72)
	if len(lines) != 1 {
		t.Errorf("expected 1 line, got %d", len(lines))
	}
	if lines[0] != "Short text" {
		t.Errorf("expected 'Short text', got %q", lines[0])
	}
}

func TestWrapTextExactWidth(t *testing.T) {
	text := "12345678901234567890"
	lines := wrapText(text, 20)
	if len(lines) != 1 {
		t.Errorf("expected 1 line, got %d", len(lines))
	}
}

func TestTrimLeftSpaces(t *testing.T) {
	input := []rune("  hello")
	result := trimLeftSpaces(input)
	if string(result) != "hello" {
		t.Errorf("expected 'hello', got %q", string(result))
	}

	empty := []rune("")
	result = trimLeftSpaces(empty)
	if len(result) != 0 {
		t.Errorf("expected empty, got %v", result)
	}
}
