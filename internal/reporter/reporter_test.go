package reporter

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestConsoleReporterWrite(t *testing.T) {
	var buf bytes.Buffer
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     85,
		Version:   "1.0.0",
		Duration:  "100ms",
		Findings: []types.Finding{
			{
				ID:       "TEST-001",
				Severity: types.SeverityHigh,
				Title:    "Test finding",
			},
		},
	}

	r := NewConsoleReporter(log, true)
	r.writer = &buf
	if err := r.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if !strings.Contains(buf.String(), "InfraCheck") {
		t.Error("expected 'InfraCheck' in output, got:", buf.String())
	}
	if !strings.Contains(buf.String(), "85/100") {
		t.Error("expected score in output")
	}
	if !strings.Contains(buf.String(), "TEST-001") {
		t.Error("expected finding ID in output")
	}
}

func TestConsoleReporterWriteEmptyFindings(t *testing.T) {
	var buf bytes.Buffer
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     100,
		Version:   "1.0.0",
		Duration:  "50ms",
		Findings:  []types.Finding{},
	}

	r := NewConsoleReporter(log, true)
	r.writer = &buf
	if err := r.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if !strings.Contains(buf.String(), "No issues found") {
		t.Error("expected 'No issues found' in output, got:", buf.String())
	}
}

func TestJSONReporterWrite(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     85,
		Version:   "1.0.0",
		Findings: []types.Finding{
			{ID: "TEST-001", Severity: types.SeverityHigh, Title: "Test"},
		},
	}

	r := &JSONReporter{Log: log}
	_ = r // JSONReporter writes to stdout, skip testing output

	// Just verify no error
	if err := r.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
}

func TestHTMLReporterGenerateHTML(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     85,
		Version:   "1.0.0",
		Duration:  "100ms",
		Findings: []types.Finding{
			{
				ID:       "TEST-001",
				Severity: types.SeverityHigh,
				Title:    "Test finding",
				Risk:     "Test risk",
				Solution: "Test solution",
			},
		},
	}

	r := &HTMLReporter{Log: log}
	html, err := r.generateHTML(report)
	if err != nil {
		t.Fatalf("generateHTML() error = %v", err)
	}

	if !strings.Contains(html, "TEST-001") {
		t.Error("expected finding ID in HTML")
	}
	if !strings.Contains(html, "85") {
		t.Error("expected score in HTML")
	}
	if !strings.Contains(html, "Test finding") {
		t.Error("expected finding title in HTML")
	}
}

func TestNewReporter(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))

	r := NewReporter("json", log)
	if _, ok := r.(*JSONReporter); !ok {
		t.Error("expected JSONReporter for json format")
	}

	r = NewReporter("html", log)
	if _, ok := r.(*HTMLReporter); !ok {
		t.Error("expected HTMLReporter for html format")
	}

	r = NewReporter("console", log)
	if _, ok := r.(*ConsoleReporter); !ok {
		t.Error("expected ConsoleReporter for console format")
	}

	r = NewReporter("text", log)
	if _, ok := r.(*ConsoleReporter); !ok {
		t.Error("expected ConsoleReporter for default format")
	}
}

func TestWrapText(t *testing.T) {
	text := "This is a long text that should be wrapped to multiple lines for testing"
	lines := wrapText(text, 20)

	if len(lines) < 2 {
		t.Errorf("expected at least 2 lines, got %d", len(lines))
	}

	for _, line := range lines {
		if len(line) > 20+5 {
			t.Errorf("line too long: %d chars: %s", len(line), line)
		}
	}
}
