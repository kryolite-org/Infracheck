package reporter

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

type MarkdownReporter struct {
	Log *logger.Logger
}

func (r *MarkdownReporter) Write(report *types.Report) error {
	md, err := r.generate(report)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stdout, md)
	return nil
}

func (r *MarkdownReporter) WriteToFile(report *types.Report, path string) error {
	md, err := r.generate(report)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(md), 0644); err != nil {
		return fmt.Errorf("write markdown file: %w", err)
	}
	if r.Log != nil {
		r.Log.Info("Markdown report written to: %s", path)
	}
	return nil
}

func (r *MarkdownReporter) generate(report *types.Report) (string, error) {
	var b strings.Builder

	write := func(s string) { b.WriteString(s) }
	writeln := func(s string) { b.WriteString(s); b.WriteString("\n") }

	writeln("# InfraCheck Security Report")
	writeln("")
	writeln(fmt.Sprintf("**Target:** %s  ", report.Target))
	writeln(fmt.Sprintf("**Date:** %s  ", report.Timestamp.Format("2006-01-02 15:04 UTC")))
	writeln(fmt.Sprintf("**Duration:** %s  ", report.Duration))
	writeln(fmt.Sprintf("**Version:** %s", report.Version))
	writeln("")

	writeln("## Overall Assessment")
	writeln("")
	writeln(fmt.Sprintf("| Metric | Value |"))
	writeln(fmt.Sprintf("|--------|-------|"))
	writeln(fmt.Sprintf("| Infrastructure Health | **%s** |", report.Assessment.Health))
	writeln(fmt.Sprintf("| Highest Risk | **%s** |", report.Assessment.RiskLevel))
	writeln(fmt.Sprintf("| Action Required | **%s** |", report.Assessment.WorkPriority))
	writeln("")
	writeln(report.Assessment.Summary)
	writeln("")
	writeln(fmt.Sprintf("| Measure | Value |"))
	writeln(fmt.Sprintf("|---------|-------|"))
	failedLabel := "failed"
	if isAllInformational(report) {
		failedLabel = "informational"
	}
	writeln(fmt.Sprintf("| Checks | %d total · %d passed · %d %s |", report.Summary.ChecksTotal, report.Summary.ChecksPassed, report.Summary.ChecksFailed, failedLabel))
	writeln(fmt.Sprintf("| Issues | %d |", report.Summary.TotalFindings))
	writeln(fmt.Sprintf("| Fix Time | %s |", report.Summary.TotalFixTime))
	writeln("")

	writeln(fmt.Sprintf("## Security Score: **%d/100**", report.Score))
	writeln("")

	writeln("### Findings by Severity")
	writeln("")
	summary := report.SummaryBySeverity()
	write("| Severity | Count |")
	writeln("")
	write("|----------|-------|")
	writeln("")
	sevOrder := []types.Severity{types.SeverityCritical, types.SeverityHigh, types.SeverityMedium, types.SeverityLow, types.SeverityInfo}
	sevNames := map[types.Severity]string{
		types.SeverityCritical: "Critical",
		types.SeverityHigh:     "High",
		types.SeverityMedium:   "Medium",
		types.SeverityLow:      "Low",
		types.SeverityInfo:     "Info",
	}
	for _, s := range sevOrder {
		writeln(fmt.Sprintf("| %s | %d |", sevNames[s], summary[s]))
	}
	writeln("")

	if len(report.Summary.CategoryScores) > 0 {
		writeln("### Score by Category")
		writeln("")
		writeln("| Category | Score |")
		writeln("|----------|-------|")
		cats := make([]string, 0, len(report.Summary.CategoryScores))
		for cat := range report.Summary.CategoryScores {
			cats = append(cats, string(cat))
		}
		sort.Strings(cats)
		for _, name := range cats {
			writeln(fmt.Sprintf("| %s | %d/100 |", name, report.Summary.CategoryScores[types.Category(name)]))
		}
		writeln("")
	}

	if len(report.Findings) > 0 {
		writeln("## Detailed Findings")
		writeln("")

		for _, f := range report.Findings {
			writeln(fmt.Sprintf("### %s — %s", f.ID, f.Title))
			writeln("")
			writeln(fmt.Sprintf("- **Severity:** %s", f.Severity.String()))
			writeln(fmt.Sprintf("- **Category:** %s", f.Category.String()))
			writeln(fmt.Sprintf("- **Description:** %s", f.Description))
			writeln(fmt.Sprintf("- **Risk:** %s", f.Risk))
			writeln(fmt.Sprintf("- **Solution:** %s", f.Solution))
			writeln(fmt.Sprintf("- **Priority:** %s | **Difficulty:** %s | **Fix Time:** %s | **Score Gain:** +%d pts",
				f.Priority.String(), f.Difficulty.String(), f.EstimatedFixTime, f.ScoreGain))
			if f.File != "" {
				loc := f.File
				if f.Line > 0 {
					loc += fmt.Sprintf(":%d", f.Line)
				}
				writeln(fmt.Sprintf("- **File:** `%s`", loc))
			}
			if f.Reference != "" {
				writeln(fmt.Sprintf("- **Reference:** [%s](%s)", f.Reference, f.Reference))
			}
			writeln("")
		}
	}

	if len(report.Summary.TopActions) > 0 {
		writeln("## Recommended Actions")
		writeln("")
		for i, a := range report.Summary.TopActions {
			writeln(fmt.Sprintf("%d. **%s**", i+1, a.Action))
			writeln(fmt.Sprintf("   - Finding: `%s` · Priority: %s · Severity: %s", a.FindingID, a.Priority.String(), a.Severity.String()))
			writeln("")
		}
	}

	writeln("## Score Breakdown")
	writeln("")
	writeln("| Factor | Value |")
	writeln("|--------|-------|")
	writeln("| Base Score | 100 |")
	e := report.ScoreExplanation
	if e.CriticalCount > 0 {
		writeln(fmt.Sprintf("| Critical (%d × -25) | -%d |", e.CriticalCount, e.CriticalCount*25))
	}
	if e.HighCount > 0 {
		writeln(fmt.Sprintf("| High (%d × -15) | -%d |", e.HighCount, e.HighCount*15))
	}
	if e.MediumCount > 0 {
		writeln(fmt.Sprintf("| Medium (%d × -10) | -%d |", e.MediumCount, e.MediumCount*10))
	}
	if e.LowCount > 0 {
		writeln(fmt.Sprintf("| Low (%d × -5) | -%d |", e.LowCount, e.LowCount*5))
	}
	writeln(fmt.Sprintf("| **Final Score** | **%d/100** |", report.Score))
	writeln("")

	writeln("---")
	writeln(fmt.Sprintf("_Generated by InfraCheck v%s — Report generated in %s_", report.Version, report.Duration))

	return b.String(), nil
}
