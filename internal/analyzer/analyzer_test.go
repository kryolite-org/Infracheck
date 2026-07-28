package analyzer

import (
	"testing"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/internal/scoring"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestCalculateScore(t *testing.T) {
	tests := []struct {
		name          string
		findings      []types.Finding
		expectedScore int
	}{
		{
			name:          "no findings",
			findings:      []types.Finding{},
			expectedScore: 100,
		},
		{
			name: "only info findings",
			findings: []types.Finding{
				{Severity: types.SeverityInfo},
				{Severity: types.SeverityInfo},
			},
			expectedScore: 100,
		},
		{
			name: "one critical",
			findings: []types.Finding{
				{Severity: types.SeverityCritical},
			},
			expectedScore: 75,
		},
		{
			name: "mixed findings",
			findings: []types.Finding{
				{Severity: types.SeverityCritical},
				{Severity: types.SeverityHigh},
				{Severity: types.SeverityMedium},
				{Severity: types.SeverityLow},
			},
			expectedScore: 100 - 25 - 15 - 10 - 5,
		},
		{
			name: "score floor at zero",
			findings: []types.Finding{
				{Severity: types.SeverityCritical},
				{Severity: types.SeverityCritical},
				{Severity: types.SeverityCritical},
				{Severity: types.SeverityCritical},
				{Severity: types.SeverityCritical},
			},
			expectedScore: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scoring.Calculate(tt.findings, nil)
			if result.Score != tt.expectedScore {
				t.Errorf("Calculate() = %d, want %d", result.Score, tt.expectedScore)
			}

			expectedCritical := 0
			expectedHigh := 0
			for _, f := range tt.findings {
				switch f.Severity {
				case types.SeverityCritical:
					expectedCritical++
				case types.SeverityHigh:
					expectedHigh++
				}
			}
			if result.Explanation.CriticalCount != expectedCritical {
				t.Errorf("expected %d critical, got %d", expectedCritical, result.Explanation.CriticalCount)
			}
		})
	}
}

func TestNewAnalyzer(t *testing.T) {
	log := logger.New(logger.WithNoColor(true))
	a := New("1.0.0", log)
	if a.Version != "1.0.0" {
		t.Errorf("expected version 1.0.0, got %s", a.Version)
	}
	if a.log == nil {
		t.Error("logger should not be nil")
	}
}

func TestAnalyzerRunOnNonExistentPath(t *testing.T) {
	log := logger.New(logger.WithNoColor(true), logger.WithLevel(logger.LevelError))
	a := New("test", log)
	_, err := a.Run("/nonexistent/path/12345")
	if err == nil {
		t.Error("expected error for non-existent path")
	}
}
