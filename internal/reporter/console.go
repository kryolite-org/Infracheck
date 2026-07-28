package reporter

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

const resetColor = "\033[0m"

type ConsoleReporter struct {
	log     *logger.Logger
	noColor bool
	writer  io.Writer
}

func NewConsoleReporter(log *logger.Logger, noColor bool) *ConsoleReporter {
	return &ConsoleReporter{
		log:     log,
		noColor: noColor,
		writer:  os.Stdout,
	}
}

func (r *ConsoleReporter) colorize(color, text string) string {
	if r.noColor {
		return text
	}
	return color + text + resetColor
}

const (
	iconCritical = "■"
	iconHigh     = "▲"
	iconMedium   = "◆"
	iconLow      = "▼"
	iconInfo     = "○"
	separator    = "──"
)

func severityIcon(sev types.Severity) string {
	switch sev {
	case types.SeverityCritical:
		return iconCritical
	case types.SeverityHigh:
		return iconHigh
	case types.SeverityMedium:
		return iconMedium
	case types.SeverityLow:
		return iconLow
	default:
		return iconInfo
	}
}

func (r *ConsoleReporter) Write(report *types.Report) error {
	w := r.writer
	if w == nil {
		w = os.Stdout
	}
	r.writeHeader(w, report)
	r.writeQuickSummary(w, report)
	r.writeAssessment(w, report)
	r.writeScoreBar(w, report)
	r.writeCategoryScores(w, report)
	r.writeFindings(w, report)
	r.writeTopActions(w, report)
	r.writeScoreBreakdown(w, report)
	r.writeFooter(w, report)
	return nil
}

func (r *ConsoleReporter) writeQuickSummary(w io.Writer, report *types.Report) {
	if !isAllInformational(report) {
		return
	}

	fmt.Fprintf(w, "    \033[1;32m✔ No critical issues found.\033[0m\n")
	fmt.Fprintf(w, "    \033[32m✔ No high-risk findings detected.\033[0m\n")
	fmt.Fprintf(w, "    \033[32m✔ Your infrastructure appears healthy.\033[0m\n")

	hasAnyAction := false
	for _, f := range report.Findings {
		if !strings.HasPrefix(strings.ToLower(f.Solution), "no action") {
			hasAnyAction = true
			if f.ID == "LINUX-020" {
				fmt.Fprintf(w, "    \033[33m◷ One security check needs root privileges.\033[0m\n")
				fmt.Fprintf(w, "    \033[90m  Run: sudo infracheck audit\033[0m\n")
			} else {
				fmt.Fprintf(w, "    \033[33m◷ One finding needs manual attention.\033[0m\n")
			}
		}
	}
	if !hasAnyAction {
		fmt.Fprintf(w, "    \033[32m✔ No action required.\033[0m\n")
	}
	fmt.Fprintf(w, "\n")
}

func scoreColor(score int) string {
	switch {
	case score >= 80:
		return "\033[32m"
	case score >= 50:
		return "\033[33m"
	default:
		return "\033[31m"
	}
}

func scoreBar(score int) string {
	filled := score / 10
	empty := 10 - filled
	bar := "\033[32m"
	if score < 80 {
		bar = "\033[33m"
	}
	if score < 50 {
		bar = "\033[31m"
	}
	out := bar
	for i := 0; i < filled; i++ {
		out += "█"
	}
	out += "\033[90m"
	for i := 0; i < empty; i++ {
		out += "░"
	}
	out += "\033[0m"
	return out
}

func (r *ConsoleReporter) writeHeader(w io.Writer, report *types.Report) {
	fmt.Fprintf(w, "\n")
	r.writeLine(w, "  ╔══════════════════════════════════════════════════════════╗")
	r.writeLine(w, "  ║        InfraCheck  Infrastructure Security Audit        ║")
	r.writeLine(w, "  ╚══════════════════════════════════════════════════════════╝")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "    Target       %s\n", report.Target)
	fmt.Fprintf(w, "    Timestamp    %s\n", report.Timestamp.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "    Duration     %s\n", report.Duration)
	fmt.Fprintf(w, "    Version      %s\n", report.Version)
	fmt.Fprintf(w, "\n")
}

func (r *ConsoleReporter) writeScoreBar(w io.Writer, report *types.Report) {
	r.writeLine(w, "  ── Security Score ───────────────────────────────────────")
	fmt.Fprintf(w, "\n")
	sc := scoreColor(report.Score)
	fmt.Fprintf(w, "    %s  %s%d/100%s\n", scoreBar(report.Score), sc, report.Score, resetColor)
	fmt.Fprintf(w, "\n")

	s := report.SummaryBySeverity()
	r.writeLine(w, "    Findings by severity:")
	fmt.Fprintf(w, "    %s%s %d%s   %s%s %d%s   %s%s %d%s   %s%s %d%s   %s%s %d%s\n",
		types.SeverityCritical.Color(), iconCritical, s[types.SeverityCritical], resetColor,
		types.SeverityHigh.Color(), iconHigh, s[types.SeverityHigh], resetColor,
		types.SeverityMedium.Color(), iconMedium, s[types.SeverityMedium], resetColor,
		types.SeverityLow.Color(), iconLow, s[types.SeverityLow], resetColor,
		types.SeverityInfo.Color(), iconInfo, s[types.SeverityInfo], resetColor)
	fmt.Fprintf(w, "\n")
}

func (r *ConsoleReporter) writeAssessment(w io.Writer, report *types.Report) {
	a := report.Assessment

	r.writeLine(w, "  ── Overall Assessment ─────────────────────────────────────")
	fmt.Fprintf(w, "\n")

	overallStatus := a.Health
	statusColor := "\033[32m"
	statusBadge := "OK"
	if strings.ToLower(a.Health) == "critical" || strings.ToLower(a.Health) == "poor" {
		statusColor = "\033[31m"
		statusBadge = "!!"
	} else if strings.ToLower(a.Health) == "fair" {
		statusColor = "\033[33m"
		statusBadge = "~~"
	}
	fmt.Fprintf(w, "    %-22s [%s%s%s] %s%s%s\n", "Overall status:", statusColor, statusBadge, resetColor, statusColor, overallStatus, resetColor)
	fmt.Fprintf(w, "    %-22s %d/100\n", "Security score:", report.Score)

	hasAction := hasActionableFindings(report)
	if isAllInformational(report) && hasAction {
		fmt.Fprintf(w, "    %-22s \033[33mOptional\033[0m\n", "Action required:")
	} else if hasAction {
		fmt.Fprintf(w, "    %-22s \033[33mYes\033[0m\n", "Action required:")
	} else {
		fmt.Fprintf(w, "    %-22s \033[32mNo\033[0m\n", "Action required:")
	}

	riskLabel := severityDisplayName(a.RiskLevel)
	fmt.Fprintf(w, "    %-22s %s\n", "Highest finding:", value(riskLabel))

	fmt.Fprintf(w, "\n")
	for _, line := range wrapText(a.Summary, 70) {
		fmt.Fprintf(w, "    %s\n", line)
	}
	fmt.Fprintf(w, "\n")

	checksFailed := report.Summary.ChecksFailed
	failedLabel := "failed"
	failedColor := "\033[31m"
	if isAllInformational(report) {
		failedLabel = "informational"
		failedColor = "\033[36m"
	}
	fmt.Fprintf(w, "    %-22s %d total  │  %s%d passed%s  │  %s%d %s%s\n",
		"Checks:",
		report.Summary.ChecksTotal,
		"\033[32m", report.Summary.ChecksPassed, resetColor,
		failedColor, checksFailed, failedLabel, resetColor)
	findingLabel := "Findings:"
	if isAllInformational(report) {
		findingLabel = "Informational:"
	}
	fixTime := report.Summary.TotalFixTime
	if fixTime == "N/A" {
		fmt.Fprintf(w, "    %-22s %d\n", findingLabel, report.Summary.TotalFindings)
	} else {
		fmt.Fprintf(w, "    %-22s %d  │  Fix Time:  %s\n", findingLabel, report.Summary.TotalFindings, fixTime)
	}
	fmt.Fprintf(w, "\n")
}

func hasActionableFindings(report *types.Report) bool {
	for _, f := range report.Findings {
		if f.ScoreGain > 0 {
			return true
		}
		if f.Severity == types.SeverityInfo && !strings.HasPrefix(strings.ToLower(f.Solution), "no action") {
			return true
		}
	}
	return false
}

func isAllInformational(report *types.Report) bool {
	for _, f := range report.Findings {
		if f.Severity != types.SeverityInfo {
			return false
		}
	}
	return true
}

func severityDisplayName(riskLevel string) string {
	switch strings.ToLower(riskLevel) {
	case "info":
		return "Informational"
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	default:
		return riskLevel
	}
}

func workPriorityDisplay(priority string, report *types.Report) string {
	switch strings.ToLower(priority) {
	case "maintenance":
		return "\033[32mNone\033[0m"
	case "long-term":
		if isAllInformational(report) {
			return "\033[32mNot required\033[0m"
		}
		return "\033[34mLong-term\033[0m"
	default:
		return value(priority)
	}
}

func sortCategoryGroups(scores map[types.Category]int) []types.Category {
	var withFindings, passed, na []types.Category
	for cat, score := range scores {
		if score == types.ScoreNA {
			na = append(na, cat)
		} else if score < 100 {
			withFindings = append(withFindings, cat)
		} else {
			passed = append(passed, cat)
		}
	}
	sort.Slice(withFindings, func(i, j int) bool { return string(withFindings[i]) < string(withFindings[j]) })
	sort.Slice(passed, func(i, j int) bool { return string(passed[i]) < string(passed[j]) })
	sort.Slice(na, func(i, j int) bool { return string(na[i]) < string(na[j]) })

	ordered := make([]types.Category, 0, len(scores))
	ordered = append(ordered, withFindings...)
	ordered = append(ordered, passed...)
	ordered = append(ordered, na...)
	return ordered
}

func (r *ConsoleReporter) writeCategoryScores(w io.Writer, report *types.Report) {
	if len(report.Summary.CategoryScores) == 0 {
		return
	}

	r.writeLine(w, "  ── Score by Category ────────────────────────────────────")
	fmt.Fprintf(w, "\n")

	for _, cat := range sortCategoryGroups(report.Summary.CategoryScores) {
		score := report.Summary.CategoryScores[cat]
		if score == types.ScoreNA {
			fmt.Fprintf(w, "    %-16s \033[90mN/A\033[0m\n", string(cat)+":")
		} else {
			catColor := scoreColor(score)
			bar := scoreBar(score)
			fmt.Fprintf(w, "    %-16s %s%3d/100%s  %s\n", string(cat)+":", catColor, score, resetColor, bar)
		}
	}
	fmt.Fprintf(w, "\n")

	r.writeCoverage(w, report)
}

func (r *ConsoleReporter) writeCoverage(w io.Writer, report *types.Report) {
	r.writeLine(w, "  ── Coverage ──────────────────────────────────────────────")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "    %-22s %d\n", "Audited:", report.Summary.AuditedCount)
	fmt.Fprintf(w, "    %-22s %s%d%s\n", "Passed:", "\033[32m", report.Summary.PassedCount, resetColor)
	fmt.Fprintf(w, "    %-22s %s%d%s\n", "With Issues:", "\033[33m", report.Summary.FailedCount, resetColor)
	fmt.Fprintf(w, "    %-22s \033[90m%d\033[0m\n", "Not Applicable:", report.Summary.NACount)
	fmt.Fprintf(w, "\n")
}

func (r *ConsoleReporter) writeTopActions(w io.Writer, report *types.Report) {
	r.writeLine(w, "  ── Recommended Actions ─────────────────────────────────")
	fmt.Fprintf(w, "\n")

	for i, action := range report.Summary.TopActions {
		sc := action.Severity.Color()
		icon := severityIcon(action.Severity)

		actionText := action.Action
		var cmdLine string
		if strings.HasPrefix(actionText, "Run with: ") {
			cmdLine = strings.TrimPrefix(actionText, "Run with: ")
			actionText = "Re-run the audit with root privileges"
		}

		fmt.Fprintf(w, "    %d.  %s\n", i+1, actionText)
		if cmdLine != "" {
			fmt.Fprintf(w, "\n")
			fmt.Fprintf(w, "        \033[33m%s\033[0m\n", cmdLine)
			fmt.Fprintf(w, "\n")
		}
		fmt.Fprintf(w, "        %s%s %s%s \u00b7  %s\n", sc, icon, resetColor, action.FindingID, action.Priority.String())
		fmt.Fprintf(w, "\n")
	}
}

type findingGroup struct {
	ID         string
	Title      string
	Severity   types.Severity
	Risk       string
	Solution   string
	Reference  string
	Items      []types.Finding
}

func groupFindings(findings []types.Finding) []findingGroup {
	var groups []findingGroup
	for _, f := range findings {
		key := f.ID + "|" + f.Severity.String() + "|" + f.Risk + "|" + f.Solution
		found := false
		for i, g := range groups {
			gkey := g.ID + "|" + g.Severity.String() + "|" + g.Risk + "|" + g.Solution
			if gkey == key {
				groups[i].Items = append(groups[i].Items, f)
				found = true
				break
			}
		}
		if !found {
			groups = append(groups, findingGroup{
				ID:        f.ID,
				Title:     f.Title,
				Severity:  f.Severity,
				Risk:      f.Risk,
				Solution:  f.Solution,
				Reference: f.Reference,
				Items:     []types.Finding{f},
			})
		}
	}
	return groups
}

func (r *ConsoleReporter) writeFindings(w io.Writer, report *types.Report) {
	if len(report.Findings) == 0 {
		r.writeLine(w, "  ── Findings ────────────────────────────────────────────")
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "    %sNo issues found. Great job!%s\n", "\033[32m", resetColor)
		fmt.Fprintf(w, "\n")
		return
	}

	r.writeLine(w, "  ── Findings ────────────────────────────────────────────")
	fmt.Fprintf(w, "\n")

	groups := groupFindings(report.Findings)
	for _, g := range groups {
		r.writeFindingGroup(w, g)
	}
}

func (r *ConsoleReporter) writeFindingGroup(w io.Writer, g findingGroup) {
	sc := g.Severity.Color()
	icon := severityIcon(g.Severity)

	needsNoAction := strings.HasPrefix(strings.ToLower(g.Solution), "no action")
	needsAction := !needsNoAction && g.Severity == types.SeverityInfo

	riskLabel := "Risk"
	if g.Severity == types.SeverityInfo {
		riskLabel = "Explanation"
	}

	if len(g.Items) == 1 {
		f := g.Items[0]
		fmt.Fprintf(w, "    %s%s%s  %s  %s\n", sc, icon, resetColor, f.ID, f.Title)
		desc := wrapText(f.Description, 68)
		for _, line := range desc {
			fmt.Fprintf(w, "      %s\n", line)
		}
		writeLabelledLines(w, riskLabel, g.Risk, 68)
		writeLabelledLines(w, "Fix", g.Solution, 68)
		switch {
		case needsAction:
			fmt.Fprintf(w, "      %s\n", "\033[33mManual action required\033[0m")
		case f.Severity == types.SeverityInfo || needsNoAction:
			fmt.Fprintf(w, "      %s\n", "\033[36mInformational only \u00b7 No remediation required\033[0m")
		default:
			fmt.Fprintf(w, "      %s%s \u00b7  %s \u00b7  %s \u00b7  +%d pts%s\n",
				sc, f.Priority.String(), f.Difficulty.String(), f.EstimatedFixTime, f.ScoreGain, resetColor)
		}
		if f.File != "" {
			loc := f.File
			if f.Line > 0 {
				loc += fmt.Sprintf(":%d", f.Line)
			}
			fmt.Fprintf(w, "      File  %s\n", loc)
		}
		if f.Reference != "" {
			fmt.Fprintf(w, "      Ref   %s\n", f.Reference)
		}
	} else {
		fmt.Fprintf(w, "    %s%s%s  %s  %s\n", sc, icon, resetColor, g.ID, g.Title)
		fmt.Fprintf(w, "      \033[90mLocal services (accessible only from this machine):\033[0m\n")
		for _, f := range g.Items {
			addr := extractAddress(f.Description)
			fmt.Fprintf(w, "      \033[36m\u2022 %s\033[0m\n", addr)
		}
		writeLabelledLines(w, riskLabel, g.Risk, 68)
		writeLabelledLines(w, "Fix", g.Solution, 68)
		switch {
		case needsAction:
			fmt.Fprintf(w, "      %s\n", "\033[33mManual action required\033[0m")
		case g.Severity == types.SeverityInfo || needsNoAction:
			fmt.Fprintf(w, "      %s\n", "\033[36mInformational only \u00b7 No remediation required\033[0m")
		default:
			fmt.Fprintf(w, "      %s%s \u00b7  %s \u00b7  %s \u00b7  +%d pts%s\n",
				sc, g.Items[0].Priority.String(), g.Items[0].Difficulty.String(),
				g.Items[0].EstimatedFixTime, g.Items[0].ScoreGain, resetColor)
		}
		if g.Reference != "" {
			fmt.Fprintf(w, "      Ref   %s\n", g.Reference)
		}
	}
	fmt.Fprintf(w, "\n")
}

func (r *ConsoleReporter) writeScoreBreakdown(w io.Writer, report *types.Report) {
	r.writeLine(w, "  ── Score Breakdown ──────────────────────────────────────")
	fmt.Fprintf(w, "\n")
	e := report.ScoreExplanation
	fmt.Fprintf(w, "    %-30s %3d\n", "Base score", 100)
	if e.CriticalCount > 0 {
		fmt.Fprintf(w, "    %-30s %3d  (×%d critical, −25 each)\n", "Critical findings", e.CriticalCount*25, e.CriticalCount)
	}
	if e.HighCount > 0 {
		fmt.Fprintf(w, "    %-30s %3d  (×%d high, −15 each)\n", "High findings", e.HighCount*15, e.HighCount)
	}
	if e.MediumCount > 0 {
		fmt.Fprintf(w, "    %-30s %3d  (×%d medium, −10 each)\n", "Medium findings", e.MediumCount*10, e.MediumCount)
	}
	if e.LowCount > 0 {
		fmt.Fprintf(w, "    %-30s %3d  (×%d low, −5 each)\n", "Low findings", e.LowCount*5, e.LowCount)
	}
	fmt.Fprintf(w, "    %s\n", strings.Repeat("─", 40))
	sc := scoreColor(report.Score)
	fmt.Fprintf(w, "    %-30s %s%3d/100%s\n", "Final score", sc, report.Score, resetColor)
	fmt.Fprintf(w, "\n")
}

func writeLabelledLines(w io.Writer, label, text string, width int) {
	lines := wrapText(text, width-3)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(w, "      %-13s%s\n", label+":", lines[0])
	for _, line := range lines[1:] {
		fmt.Fprintf(w, "      %-13s%s\n", "", line)
	}
}

func (r *ConsoleReporter) writeFooter(w io.Writer, report *types.Report) {
	r.writeLine(w, "  ─────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "    InfraCheck v%s  ·  Report generated in %s\n", report.Version, report.Duration)
	fmt.Fprintf(w, "\n")
}

func (r *ConsoleReporter) writeLine(w io.Writer, line string) {
	fmt.Fprintf(w, "%s\n", line)
}

func wrapText(text string, width int) []string {
	var lines []string
	runes := []rune(text)

	for len(runes) > 0 {
		if len(runes) <= width {
			lines = append(lines, string(runes))
			break
		}
		idx := width
		for idx > width/2 && runes[idx] != ' ' {
			idx--
		}
		if idx <= width/2 {
			idx = width
		}
		lines = append(lines, string(runes[:idx]))
		runes = runes[idx:]
		runes = trimLeftSpaces(runes)
	}

	return lines
}

func trimLeftSpaces(runes []rune) []rune {
	for len(runes) > 0 && runes[0] == ' ' {
		runes = runes[1:]
	}
	return runes
}

func wrapSummary(text string, width int) string {
	lines := wrapText(text, width)
	return strings.Join(lines, "\n    ")
}

func extractAddress(desc string) string {
	for _, prefix := range []string{"listening on ", "is open on "} {
		parts := strings.SplitN(desc, prefix, 2)
		if len(parts) == 2 {
			tokens := strings.Fields(parts[1])
			if len(tokens) > 0 {
				return strings.TrimRight(tokens[0], ".,")
			}
		}
	}
	if len(desc) > 60 {
		return desc[:60] + "..."
	}
	return desc
}

func label(s string) string {
	return "\033[90m" + s + "\033[0m"
}

func value(s string) string {
	sc := "\033[32m"
	switch strings.ToLower(s) {
	case "critical", "immediate":
		sc = "\033[1;31m"
	case "high", "poor", "short-term":
		sc = "\033[31m"
	case "medium", "fair":
		sc = "\033[33m"
	case "low", "good":
		sc = "\033[34m"
	case "excellent", "maintenance":
		sc = "\033[32m"
	}
	return sc + s + "\033[0m"
}
