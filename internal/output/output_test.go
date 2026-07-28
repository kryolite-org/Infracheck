package output

import (
	"testing"
	"time"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestNewManager(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "console", "")
	if m == nil {
		t.Fatal("expected non-nil Manager")
	}
	if m.format != "console" {
		t.Errorf("expected format 'console', got %q", m.format)
	}
}

func TestManagerWriteConsole(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "console", "")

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

func TestManagerWriteToFileUnsupportedFormat(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	m := New(log, "console", "")

	report := &types.Report{
		Target:    "/test",
		Timestamp: time.Now().UTC(),
		Score:     90,
		Version:   "1.0.0",
	}

	err := m.WriteToFile(report, "/tmp/report.txt")
	if err == nil {
		t.Error("expected error for unsupported format")
	}
}
