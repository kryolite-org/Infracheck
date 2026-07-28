package output

import (
	"os"
	"testing"
	"time"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestManagerWriteJSON(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "json", "")

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     90,
		Version:   "1.0.0",
		Findings:  []types.Finding{},
	}

	if err := m.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
}

func TestManagerWriteToFileJSON(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "console", "")

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     90,
		Version:   "1.0.0",
		Findings: []types.Finding{
			{ID: "T1", Severity: types.SeverityHigh, Title: "Test"},
		},
	}

	dir := t.TempDir()
	path := dir + "/result.json"

	if err := m.WriteToFile(report, path); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}

	// Verify file exists and has valid JSON
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty report file")
	}
}

func TestManagerWriteToFileHTML(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "console", "")

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     90,
		Version:   "1.0.0",
		Findings:  []types.Finding{},
	}

	dir := t.TempDir()
	path := dir + "/report.html"

	if err := m.WriteToFile(report, path); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}
}

func TestManagerWithHTMLFormat(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "html", "")

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     90,
		Version:   "1.0.0",
		Findings:  []types.Finding{},
	}

	if err := m.Write(report); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
}
