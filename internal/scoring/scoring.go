package scoring

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/infracheck/infracheck/internal/rules"
	"github.com/infracheck/infracheck/pkg/types"
)

type Result struct {
	Score       int
	Explanation types.ScoreExplanation
	Summary     types.ReportSummary
	Assessment  types.OverallAssessment
}

func scoreGain(severity types.Severity) int {
	switch severity {
	case types.SeverityCritical:
		return 25
	case types.SeverityHigh:
		return 15
	case types.SeverityMedium:
		return 10
	case types.SeverityLow:
		return 5
	default:
		return 0
	}
}

func Calculate(findings []types.Finding, naCategories map[types.Category]bool) Result {
	var totalDeduction int
	var criticalCount, highCount, mediumCount, lowCount, infoCount int

	for i := range findings {
		gain := scoreGain(findings[i].Severity)
		findings[i].ScoreGain = gain
		totalDeduction += gain

		switch findings[i].Severity {
		case types.SeverityCritical:
			criticalCount++
		case types.SeverityHigh:
			highCount++
		case types.SeverityMedium:
			mediumCount++
		case types.SeverityLow:
			lowCount++
		case types.SeverityInfo:
			infoCount++
		}
	}

	finalScore := 100 - totalDeduction
	if finalScore < 0 {
		finalScore = 0
	}

	explanation := types.ScoreExplanation{
		TotalWeight:   100,
		Deductions:    totalDeduction,
		FinalScore:    finalScore,
		CriticalCount: criticalCount,
		HighCount:     highCount,
		MediumCount:   mediumCount,
		LowCount:      lowCount,
		InfoCount:     infoCount,
	}

	summary := buildSummary(findings, naCategories)
	assessment := buildAssessment(findings, finalScore)

	return Result{
		Score:       finalScore,
		Explanation: explanation,
		Summary:     summary,
		Assessment:  assessment,
	}
}

func buildSummary(findings []types.Finding, naCategories map[types.Category]bool) types.ReportSummary {
	categoryFindings := make(map[types.Category][]types.Finding)
	failedRules := make(map[string]bool)
	totalFixMinutes := 0

	for _, f := range findings {
		categoryFindings[f.Category] = append(categoryFindings[f.Category], f)
		failedRules[f.ID] = true

		if f.EstimatedFixTime != "" && !strings.HasPrefix(strings.ToLower(f.Solution), "no action needed") {
			totalFixMinutes += parseFixTime(f.EstimatedFixTime)
		}
	}

	categoryScores := make(map[types.Category]int)
	for cat := range rules.RuleCountByCategory {
		if naCategories[cat] {
			categoryScores[cat] = types.ScoreNA
		} else {
			categoryScores[cat] = 100
		}
	}
	for catName, catFindings := range categoryFindings {
		if naCategories[catName] {
			continue
		}
		catScore := categoryScores[catName]
		for _, f := range catFindings {
			switch f.Severity {
			case types.SeverityCritical:
				catScore -= 25
			case types.SeverityHigh:
				catScore -= 15
			case types.SeverityMedium:
				catScore -= 10
			case types.SeverityLow:
				catScore -= 5
			}
		}
		if catScore < 0 {
			catScore = 0
		}
		categoryScores[catName] = catScore
	}

	topFindings := getTopFindings(findings)
	topActions := getTopActions(findings)

	checksTotal := 0
	for cat, count := range rules.RuleCountByCategory {
		if naCategories[cat] {
			continue
		}
		checksTotal += count
	}
	checksFailed := 0
	for _, f := range findings {
		if !naCategories[f.Category] {
			checksFailed++
		}
	}
	checksPassed := checksTotal - checksFailed
	if checksPassed < 0 {
		checksPassed = 0
	}

	auditedCount := 0
	naCount := 0
	passedCount := 0
	failedCount := 0
	for _, score := range categoryScores {
		if score == types.ScoreNA {
			naCount++
			continue
		}
		auditedCount++
		if score == 100 {
			passedCount++
		} else {
			failedCount++
		}
	}

	return types.ReportSummary{
		TotalFindings:  len(findings),
		ChecksTotal:    checksTotal,
		ChecksPassed:   checksPassed,
		ChecksFailed:   checksFailed,
		TotalFixTime:   formatTotalFixTime(totalFixMinutes),
		CategoryScores: categoryScores,
		TopFindings:    topFindings,
		TopActions:     topActions,
		AuditedCount:   auditedCount,
		NACount:        naCount,
		PassedCount:    passedCount,
		FailedCount:    failedCount,
	}
}

func getTopFindings(findings []types.Finding) []types.Finding {
	if len(findings) == 0 {
		return nil
	}

	sorted := make([]types.Finding, len(findings))
	copy(sorted, findings)

	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Severity != sorted[j].Severity {
			return sorted[i].Severity < sorted[j].Severity
		}
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	if len(sorted) > 5 {
		sorted = sorted[:5]
	}
	return sorted
}

func getTopActions(findings []types.Finding) []types.ActionItem {
	if len(findings) == 0 {
		return nil
	}

	sorted := make([]types.Finding, len(findings))
	copy(sorted, findings)

	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Severity != sorted[j].Severity {
			return sorted[i].Severity < sorted[j].Severity
		}
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	seen := make(map[string]bool)
	var actions []types.ActionItem
	for _, f := range sorted {
		if strings.HasPrefix(strings.ToLower(f.Solution), "no action needed") {
			continue
		}
		key := f.Category.String() + ":" + f.Solution
		if seen[key] {
			continue
		}
		seen[key] = true
		actions = append(actions, types.ActionItem{
			FindingID: f.ID,
			Action:    f.Solution,
			Category:  f.Category,
			Severity:  f.Severity,
			Priority:  f.Priority,
		})
		if len(actions) >= 5 {
			break
		}
	}
	return actions
}

func totalRules() int {
	total := 0
	for _, count := range rules.RuleCountByCategory {
		total += count
	}
	return total
}

func parseFixTime(s string) int {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, " ", 2)
	if len(parts) != 2 {
		return 0
	}

	val, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0
	}

	unit := strings.ToLower(parts[1])
	switch {
	case strings.HasPrefix(unit, "min"):
		return val
	case strings.HasPrefix(unit, "hour"):
		return val * 60
	case strings.HasPrefix(unit, "sec"):
		return val / 60
	default:
		return val
	}
}

func formatTotalFixTime(minutes int) string {
	if minutes <= 0 {
		return "N/A"
	}
	hours := minutes / 60
	mins := minutes % 60

	switch {
	case hours > 0 && mins > 0:
		return strconv.Itoa(hours) + "h " + strconv.Itoa(mins) + "min"
	case hours > 0:
		return strconv.Itoa(hours) + "h"
	default:
		return strconv.Itoa(mins) + "min"
	}
}

func maxSeverity(findings []types.Finding) types.Severity {
	sev := types.SeverityInfo
	for _, f := range findings {
		if f.Severity < sev {
			sev = f.Severity
		}
	}
	return sev
}

func buildAssessment(findings []types.Finding, score int) types.OverallAssessment {
	health := "Excellent"
	switch {
	case score >= 90:
		health = "Excellent"
	case score >= 70:
		health = "Good"
	case score >= 50:
		health = "Fair"
	case score >= 25:
		health = "Poor"
	default:
		health = "Critical"
	}

	riskLevel := "None"
	if len(findings) > 0 {
		topSev := maxSeverity(findings)
		switch topSev {
	case types.SeverityCritical:
		riskLevel = "Critical"
	case types.SeverityHigh:
		riskLevel = "High"
	case types.SeverityMedium:
		riskLevel = "Medium"
	case types.SeverityLow:
		riskLevel = "Low"
	case types.SeverityInfo:
		riskLevel = "Informational"
		}
	}

	var workPriority string
	hasCritical := false
	hasHigh := false
	hasMedium := false
	hasNonInfo := false
	for _, f := range findings {
		switch f.Severity {
		case types.SeverityCritical:
			hasCritical = true
			hasNonInfo = true
		case types.SeverityHigh:
			hasHigh = true
			hasNonInfo = true
		case types.SeverityMedium:
			hasMedium = true
			hasNonInfo = true
		case types.SeverityLow:
			hasNonInfo = true
		}
	}
	switch {
	case hasCritical:
		workPriority = "Immediate"
	case hasHigh:
		workPriority = "Short-term"
	case hasMedium:
		workPriority = "Short-term"
	case hasNonInfo:
		workPriority = "Long-term"
	case len(findings) > 0:
		workPriority = "Not required"
	default:
		workPriority = "Maintenance"
	}

	n := len(findings)
	pendingGain := 0
	hasActionableInfo := false
	for _, f := range findings {
		pendingGain += f.ScoreGain
		if f.Severity == types.SeverityInfo && !strings.HasPrefix(strings.ToLower(f.Solution), "no action") {
			hasActionableInfo = true
		}
	}

	summary := fmt.Sprintf("Overall health: %s (%d/100).", health, score)
	if n == 0 {
		summary += " No issues detected."
	} else if !hasNonInfo {
		if hasActionableInfo {
			summary += " No security issues found. Some checks need elevated privileges."
		} else {
			summary += " All findings are informational only. No action required."
		}
	} else {
		actionable := 0
		for _, f := range findings {
			if f.ScoreGain > 0 {
				actionable++
			}
		}
		sevLabel := riskLevel
		if actionable == 1 {
			summary += fmt.Sprintf(" One %s severity finding requires attention.", sevLabel)
		} else if actionable > 1 {
			summary += fmt.Sprintf(" %d %s severity findings require attention.", actionable, sevLabel)
		}
		if pendingGain > 0 {
			summary += fmt.Sprintf(" Resolving all actionable findings would recover %d points.", pendingGain)
		}
	}

	return types.OverallAssessment{
		Health:       health,
		RiskLevel:    riskLevel,
		WorkPriority: workPriority,
		Summary:      summary,
	}
}
