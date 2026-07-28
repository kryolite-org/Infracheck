package scoring

import (
	"testing"

	"github.com/infracheck/infracheck/internal/rules"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestCalculate(t *testing.T) {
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
			result := Calculate(tt.findings, nil)
			if result.Score != tt.expectedScore {
				t.Errorf("Calculate() score = %d, want %d", result.Score, tt.expectedScore)
			}
		})
	}
}

func TestCalculateExplanation(t *testing.T) {
	findings := []types.Finding{
		{Severity: types.SeverityCritical},
		{Severity: types.SeverityHigh},
		{Severity: types.SeverityMedium},
		{Severity: types.SeverityLow},
		{Severity: types.SeverityInfo},
	}

	result := Calculate(findings, nil)

	if result.Explanation.CriticalCount != 1 {
		t.Errorf("expected 1 critical, got %d", result.Explanation.CriticalCount)
	}
	if result.Explanation.HighCount != 1 {
		t.Errorf("expected 1 high, got %d", result.Explanation.HighCount)
	}
	if result.Explanation.MediumCount != 1 {
		t.Errorf("expected 1 medium, got %d", result.Explanation.MediumCount)
	}
	if result.Explanation.LowCount != 1 {
		t.Errorf("expected 1 low, got %d", result.Explanation.LowCount)
	}
	if result.Explanation.InfoCount != 1 {
		t.Errorf("expected 1 info, got %d", result.Explanation.InfoCount)
	}
	if result.Explanation.TotalWeight != 100 {
		t.Errorf("expected total weight 100, got %d", result.Explanation.TotalWeight)
	}
	if result.Explanation.Deductions != 55 {
		t.Errorf("expected deductions 55, got %d", result.Explanation.Deductions)
	}
	if result.Explanation.FinalScore != 45 {
		t.Errorf("expected final score 45, got %d", result.Explanation.FinalScore)
	}
}

func TestBuildSummary(t *testing.T) {
	findings := []types.Finding{
		{
			ID:               "TLS-001",
			Category:         types.CategoryTLS,
			Severity:         types.SeverityCritical,
			Title:            "Cert expired",
			Solution:         "Renew certificate",
			EstimatedFixTime: "15 min",
			Priority:         types.PriorityP0,
			Difficulty:       types.DifficultyEasy,
		},
		{
			ID:               "SSH-001",
			Category:         types.CategorySSH,
			Severity:         types.SeverityCritical,
			Title:            "Root login",
			Solution:         "Disable root login",
			EstimatedFixTime: "5 min",
			Priority:         types.PriorityP0,
			Difficulty:       types.DifficultyEasy,
		},
		{
			ID:               "LINUX-003",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityLow,
			Title:            "Open port",
			Solution:         "Close unused ports",
			EstimatedFixTime: "30 min",
			Priority:         types.PriorityP2,
			Difficulty:       types.DifficultyMedium,
		},
	}

	result := Calculate(findings, nil)
	summary := result.Summary

	if summary.TotalFindings != 3 {
		t.Errorf("expected 3 total findings, got %d", summary.TotalFindings)
	}
	if summary.ChecksFailed != 3 {
		t.Errorf("expected 3 failed checks, got %d", summary.ChecksFailed)
	}
	if summary.TotalFixTime == "" {
		t.Error("expected non-empty total fix time")
	}
	if len(summary.CategoryScores) < 3 {
		t.Errorf("expected at least 3 categories with scores, got %d", len(summary.CategoryScores))
	}
	if summary.CategoryScores[types.CategoryTLS] != 75 {
		t.Errorf("expected TLS score 75, got %d", summary.CategoryScores[types.CategoryTLS])
	}
	if summary.CategoryScores[types.CategorySSH] != 75 {
		t.Errorf("expected SSH score 75, got %d", summary.CategoryScores[types.CategorySSH])
	}
	if summary.CategoryScores[types.CategoryLinux] != 95 {
		t.Errorf("expected Linux score 95, got %d", summary.CategoryScores[types.CategoryLinux])
	}
	if summary.ChecksTotal < summary.ChecksFailed {
		t.Errorf("checks total %d should be >= failed %d", summary.ChecksTotal, summary.ChecksFailed)
	}
	if len(summary.TopFindings) == 0 {
		t.Error("expected at least 1 top finding")
	}
	if len(summary.TopActions) == 0 {
		t.Error("expected at least 1 top action")
	}
}

func TestBuildSummaryEmpty(t *testing.T) {
	result := Calculate([]types.Finding{}, nil)
	summary := result.Summary

	if summary.TotalFindings != 0 {
		t.Errorf("expected 0 total findings, got %d", summary.TotalFindings)
	}
	if summary.TopFindings != nil {
		t.Error("expected nil top findings for empty input")
	}
	if summary.TopActions != nil {
		t.Error("expected nil top actions for empty input")
	}
	if summary.ChecksTotal == 0 {
		t.Error("expected checks total > 0 even with no findings")
	}
	if summary.ChecksPassed != summary.ChecksTotal {
		t.Errorf("expected all checks passed (%d), got passed=%d total=%d", summary.ChecksTotal, summary.ChecksPassed, summary.ChecksTotal)
	}
	if len(summary.CategoryScores) == 0 {
		t.Error("expected category scores even with no findings")
	}
	for cat, score := range summary.CategoryScores {
		if score != 100 {
			t.Errorf("expected category %s to have score 100 with no findings, got %d", cat, score)
		}
	}
}

func TestParseFixTime(t *testing.T) {
	tests := []struct {
		input    string
		expected int
	}{
		{"5 min", 5},
		{"30 min", 30},
		{"1 hour", 60},
		{"2 hours", 120},
		{"invalid", 0},
		{"", 0},
	}

	for _, tt := range tests {
		if got := parseFixTime(tt.input); got != tt.expected {
			t.Errorf("parseFixTime(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}

func TestFormatTotalFixTime(t *testing.T) {
	tests := []struct {
		minutes  int
		expected string
	}{
		{0, "N/A"},
		{5, "5min"},
		{60, "1h"},
		{90, "1h 30min"},
		{150, "2h 30min"},
	}

	for _, tt := range tests {
		if got := formatTotalFixTime(tt.minutes); got != tt.expected {
			t.Errorf("formatTotalFixTime(%d) = %q, want %q", tt.minutes, got, tt.expected)
		}
	}
}

func TestGetTopFindings(t *testing.T) {
	findings := []types.Finding{
		{ID: "C-001", Severity: types.SeverityCritical, Priority: types.PriorityP0},
		{ID: "C-002", Severity: types.SeverityCritical, Priority: types.PriorityP0},
		{ID: "C-003", Severity: types.SeverityCritical, Priority: types.PriorityP0},
		{ID: "H-001", Severity: types.SeverityHigh, Priority: types.PriorityP1},
		{ID: "H-002", Severity: types.SeverityHigh, Priority: types.PriorityP1},
		{ID: "M-001", Severity: types.SeverityMedium, Priority: types.PriorityP2},
	}

	result := Calculate(findings, nil)
	top := result.Summary.TopFindings

	if len(top) != 5 {
		t.Errorf("expected 5 top findings, got %d", len(top))
	}
	if top[0].ID != "C-001" {
		t.Errorf("expected C-001 as first, got %s", top[0].ID)
	}
}

func TestTotalRulesPositive(t *testing.T) {
	total := totalRules()
	if total <= 0 {
		t.Errorf("expected positive total rules, got %d", total)
	}
}

func TestTotalRulesMatchesRuleCountByCategory(t *testing.T) {
	total := totalRules()
	expected := 0
	for _, count := range rules.RuleCountByCategory {
		expected += count
	}
	if total != expected {
		t.Errorf("totalRules() = %d, expected %d from RuleCountByCategory", total, expected)
	}
}

func TestCalculateUsesAllCategories(t *testing.T) {
	for cat := range rules.RuleCountByCategory {
		_ = cat
	}
	result := Calculate(nil, nil)
	if len(result.Summary.CategoryScores) < len(rules.RuleCountByCategory) {
		t.Errorf("expected all %d categories to have scores, got %d", len(rules.RuleCountByCategory), len(result.Summary.CategoryScores))
	}
}

func TestCategoryScoresIncludeAllWithNoFindings(t *testing.T) {
	result := Calculate([]types.Finding{}, nil)
	for cat := range rules.RuleCountByCategory {
		score, ok := result.Summary.CategoryScores[cat]
		if !ok {
			t.Errorf("missing category %s in CategoryScores", cat)
		}
		if score != 100 {
			t.Errorf("expected category %s score 100, got %d", cat, score)
		}
	}
}

func TestChecksTotalAlwaysComplete(t *testing.T) {
	result1 := Calculate([]types.Finding{
		{ID: "T1", Category: types.CategoryTLS, Severity: types.SeverityHigh},
	}, nil)
	result2 := Calculate([]types.Finding{}, nil)

	if result1.Summary.ChecksTotal != result2.Summary.ChecksTotal {
		t.Errorf("ChecksTotal should be same with (%d) or without (%d) findings",
			result1.Summary.ChecksTotal, result2.Summary.ChecksTotal)
	}

	if result1.Summary.ChecksTotal <= 0 {
		t.Error("ChecksTotal should be > 0")
	}
}

func TestCalculateScoreNoFindings(t *testing.T) {
	result := Calculate([]types.Finding{}, nil)
	if result.Score != 100 {
		t.Errorf("expected score 100 for no findings, got %d", result.Score)
	}
	if result.Summary.ChecksFailed != 0 {
		t.Errorf("expected 0 failed, got %d", result.Summary.ChecksFailed)
	}
	if result.Summary.ChecksPassed != result.Summary.ChecksTotal {
		t.Errorf("expected all checks passed (%d), got %d", result.Summary.ChecksTotal, result.Summary.ChecksPassed)
	}
}
