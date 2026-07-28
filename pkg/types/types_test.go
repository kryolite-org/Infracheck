package types

import (
	"testing"
)

func TestSeverityString(t *testing.T) {
	tests := []struct {
		severity Severity
		expected string
	}{
		{SeverityCritical, "critical"},
		{SeverityHigh, "high"},
		{SeverityMedium, "medium"},
		{SeverityLow, "low"},
		{SeverityInfo, "info"},
		{Severity(99), "unknown"},
	}

	for _, tt := range tests {
		if got := tt.severity.String(); got != tt.expected {
			t.Errorf("Severity(%d).String() = %q, want %q", tt.severity, got, tt.expected)
		}
	}
}

func TestSeverityWeight(t *testing.T) {
	tests := []struct {
		severity Severity
		expected int
	}{
		{SeverityCritical, 10},
		{SeverityHigh, 5},
		{SeverityMedium, 3},
		{SeverityLow, 1},
		{SeverityInfo, 0},
		{Severity(99), 0},
	}

	for _, tt := range tests {
		if got := tt.severity.Weight(); got != tt.expected {
			t.Errorf("Severity(%d).Weight() = %d, want %d", tt.severity, got, tt.expected)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		input    string
		expected Severity
		ok       bool
	}{
		{"critical", SeverityCritical, true},
		{"CRITICAL", SeverityCritical, true},
		{"Critical", SeverityCritical, true},
		{"high", SeverityHigh, true},
		{"medium", SeverityMedium, true},
		{"low", SeverityLow, true},
		{"info", SeverityInfo, true},
		{"unknown", SeverityInfo, false},
		{"", SeverityInfo, false},
	}

	for _, tt := range tests {
		got, ok := ParseSeverity(tt.input)
		if ok != tt.ok {
			t.Errorf("ParseSeverity(%q) ok = %v, want %v", tt.input, ok, tt.ok)
		}
		if ok && got != tt.expected {
			t.Errorf("ParseSeverity(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}

func TestFindingString(t *testing.T) {
	f := Finding{
		ID:               "TEST-001",
		Severity:         SeverityHigh,
		Title:            "Test finding",
		EstimatedFixTime: "15 min",
		Difficulty:       DifficultyEasy,
		Priority:         PriorityP1,
	}
	str := f.String()
	expected := "[high] TEST-001: Test finding (Priority: P1, Fix: 15 min, Difficulty: easy)"
	if str != expected {
		t.Errorf("Finding.String() = %q, want %q", str, expected)
	}
}

func TestReportSummaryBySeverity(t *testing.T) {
	report := &Report{
		Findings: []Finding{
			{ID: "1", Severity: SeverityCritical},
			{ID: "2", Severity: SeverityHigh},
			{ID: "3", Severity: SeverityHigh},
			{ID: "4", Severity: SeverityMedium},
			{ID: "5", Severity: SeverityInfo},
		},
	}

	summary := report.SummaryBySeverity()
	if summary[SeverityCritical] != 1 {
		t.Errorf("expected 1 critical, got %d", summary[SeverityCritical])
	}
	if summary[SeverityHigh] != 2 {
		t.Errorf("expected 2 high, got %d", summary[SeverityHigh])
	}
	if summary[SeverityMedium] != 1 {
		t.Errorf("expected 1 medium, got %d", summary[SeverityMedium])
	}
	if summary[SeverityInfo] != 1 {
		t.Errorf("expected 1 info, got %d", summary[SeverityInfo])
	}
}

func TestCategoryString(t *testing.T) {
	if CategoryDocker.String() != "docker" {
		t.Errorf("CategoryDocker.String() = %q", CategoryDocker.String())
	}
	if CategoryLinux.String() != "linux" {
		t.Errorf("CategoryLinux.String() = %q", CategoryLinux.String())
	}
}

func TestDifficultyString(t *testing.T) {
	tests := []struct {
		difficulty Difficulty
		expected   string
	}{
		{DifficultyEasy, "easy"},
		{DifficultyMedium, "medium"},
		{DifficultyHard, "hard"},
		{Difficulty(99), "unknown"},
	}

	for _, tt := range tests {
		if got := tt.difficulty.String(); got != tt.expected {
			t.Errorf("Difficulty(%d).String() = %q, want %q", tt.difficulty, got, tt.expected)
		}
	}
}

func TestPriorityString(t *testing.T) {
	tests := []struct {
		priority Priority
		expected string
	}{
		{PriorityP3, "P3"},
		{PriorityP2, "P2"},
		{PriorityP1, "P1"},
		{PriorityP0, "P0"},
		{Priority(99), "P3"},
	}

	for _, tt := range tests {
		if got := tt.priority.String(); got != tt.expected {
			t.Errorf("Priority(%d).String() = %q, want %q", tt.priority, got, tt.expected)
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Output != "console" {
		t.Errorf("expected console output, got %q", cfg.Output)
	}
	if cfg.Severity != SeverityLow {
		t.Errorf("expected severity low, got %v", cfg.Severity)
	}
	if cfg.Timeout != 120 {
		t.Errorf("expected timeout 120, got %d", cfg.Timeout)
	}
}
