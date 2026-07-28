package types

import (
	"testing"
)

func TestSeverityColor(t *testing.T) {
	colors := map[Severity]string{
		SeverityCritical: "\033[1;31m",
		SeverityHigh:     "\033[31m",
		SeverityMedium:   "\033[33m",
		SeverityLow:      "\033[34m",
		SeverityInfo:     "\033[36m",
	}

	for sev, expected := range colors {
		if color := sev.Color(); color != expected {
			t.Errorf("%s.Color() = %q, want %q", sev, color, expected)
		}
	}

	unknown := Severity(99).Color()
	if unknown != "\033[0m" {
		t.Errorf("expected reset color for unknown severity, got %q", unknown)
	}
}

func TestReportSummaryBySeverityEmpty(t *testing.T) {
	report := &Report{}
	summary := report.SummaryBySeverity()
	if len(summary) != 0 {
		t.Errorf("expected empty summary, got %v", summary)
	}
}

func TestConfigDefault(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.SkipDirs == nil {
		t.Error("expected non-nil SkipDirs")
	}
	if len(cfg.SkipDirs) != 4 {
		t.Errorf("expected 4 skip dirs, got %d", len(cfg.SkipDirs))
	}
}
