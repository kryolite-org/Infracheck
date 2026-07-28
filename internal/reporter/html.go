package reporter

import (
	"bytes"
	"fmt"
	"html/template"
	"os"
	"sort"
	"strings"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

type HTMLReporter struct {
	Log *logger.Logger
}

var htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>InfraCheck Report - {{.Report.Target}}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; background: #0b0f16; color: #e6edf3; line-height: 1.6; }
  .container { max-width: 1100px; margin: 0 auto; padding: 32px 24px; }

  h1 { font-size: 20px; font-weight: 700; color: #f0f6fc; letter-spacing: -0.3px; }
  h2 { font-size: 14px; font-weight: 600; color: #8b949e; text-transform: uppercase; letter-spacing: 0.5px; margin: 28px 0 12px; }
  a { color: #58a6ff; text-decoration: none; }
  a:hover { text-decoration: underline; }

  .header { display: flex; align-items: center; justify-content: space-between; padding-bottom: 16px; border-bottom: 1px solid #21262d; margin-bottom: 24px; }
  .header-left { display: flex; align-items: center; gap: 12px; }
  .header-logo { font-weight: 800; font-size: 18px; color: #f0f6fc; }
  .header-logo span { color: #58a6ff; }
  .header-meta { display: flex; gap: 20px; font-size: 12px; color: #8b949e; }
  .header-meta-item { display: flex; align-items: center; gap: 4px; }
  .header-meta-item .label { color: #484f58; }

  .assessment-grid { display: grid; grid-template-columns: 280px 1fr; gap: 20px; margin-bottom: 24px; }

  .score-card { background: linear-gradient(135deg, #161b22 0%, #1c2333 100%); border: 1px solid #30363d; border-radius: 12px; padding: 24px; text-align: center; }
  .score-number { font-size: 56px; font-weight: 800; line-height: 1; }
  .score-number small { font-size: 20px; font-weight: 400; color: #8b949e; }
  .score-label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #8b949e; margin-top: 4px; }
  .score-bar-wrap { margin-top: 12px; height: 6px; background: #21262d; border-radius: 3px; overflow: hidden; }
  .score-bar-fill { height: 100%; border-radius: 3px; transition: width 0.6s ease; }

  .assessment-details { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 24px; display: flex; flex-direction: column; justify-content: center; }
  .assessment-row { display: flex; gap: 4px; margin-bottom: 10px; }
  .assessment-row:last-child { margin-bottom: 0; }
  .assessment-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.3px; color: #484f58; min-width: 110px; }
  .assessment-value { font-size: 14px; font-weight: 600; }
  .assessment-summary { font-size: 13px; color: #8b949e; margin-top: 8px; line-height: 1.5; }

  .exec-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }
  .exec-item { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; text-align: center; }
  .exec-item .num { font-size: 24px; font-weight: 700; }
  .exec-item .lbl { font-size: 10px; text-transform: uppercase; letter-spacing: 0.5px; color: #8b949e; margin-top: 2px; }

  .severity-row { display: flex; gap: 16px; margin-bottom: 24px; }
  .severity-item { display: flex; align-items: center; gap: 6px; font-size: 13px; }
  .severity-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }

  .cat-score { display: flex; align-items: center; gap: 12px; padding: 8px 0; border-bottom: 1px solid #21262d; }
  .cat-score:last-child { border-bottom: none; }
  .cat-name { min-width: 120px; font-size: 13px; font-weight: 500; color: #e6edf3; }
  .cat-bar { flex: 1; height: 6px; background: #21262d; border-radius: 3px; overflow: hidden; }
  .cat-bar-fill { height: 100%; border-radius: 3px; }
  .cat-score-value { min-width: 50px; text-align: right; font-size: 13px; font-weight: 600; }

  .finding { border: 1px solid #30363d; border-radius: 8px; margin-bottom: 12px; overflow: hidden; }
  .finding-head { display: flex; align-items: center; gap: 10px; padding: 12px 14px; background: #161b22; border-bottom: 1px solid #21262d; }
  .finding-icon { font-size: 14px; }
  .finding-id { font-size: 11px; font-weight: 700; font-family: 'SF Mono', 'Fira Code', monospace; color: #58a6ff; min-width: 80px; }
  .finding-title { font-size: 13px; font-weight: 600; color: #f0f6fc; }
  .finding-severity-badge { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.3px; padding: 2px 8px; border-radius: 10px; margin-left: auto; }
  .finding-body { padding: 12px 14px; }
  .finding-body p { font-size: 13px; color: #c9d1d9; margin-bottom: 8px; line-height: 1.5; }
  .finding-body p:last-child { margin-bottom: 0; }
  .finding-meta { font-size: 12px; color: #8b949e; display: flex; flex-wrap: wrap; gap: 4px 16px; padding: 8px 14px; background: #0d1117; border-top: 1px solid #21262d; }
  .finding-meta strong { color: #8b949e; font-weight: 600; }
  .finding-ref { padding: 8px 14px; background: #0d1117; border-top: 1px solid #21262d; font-size: 12px; }
  .finding-ref a { color: #58a6ff; word-break: break-all; }
  .finding-gain { font-weight: 700; }

  .action-list { list-style: none; padding: 0; }
  .action-list li { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; margin-bottom: 8px; }
  .action-list li:last-child { margin-bottom: 0; }
  .action-num { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; border-radius: 50%; background: #21262d; font-size: 12px; font-weight: 700; color: #8b949e; margin-right: 10px; }
  .action-text { font-size: 13px; color: #f0f6fc; }
  .action-meta { font-size: 11px; color: #8b949e; margin-top: 6px; margin-left: 34px; }

  .breakdown { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
  .breakdown-row { display: flex; justify-content: space-between; align-items: center; padding: 6px 0; border-bottom: 1px solid #21262d; font-size: 13px; }
  .breakdown-row:last-child { border-bottom: none; }
  .breakdown-final { font-weight: 700; font-size: 15px; padding-top: 8px; margin-top: 4px; border-top: 2px solid #30363d; }

  .footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #21262d; text-align: center; font-size: 11px; color: #484f58; }

  .text-critical { color: #ff7b72; }
  .text-high { color: #ffa657; }
  .text-medium { color: #d29922; }
  .text-low { color: #58a6ff; }
  .text-info { color: #3fb950; }
  .bg-critical { background: #ff7b72; }
  .bg-high { background: #ffa657; }
  .bg-medium { background: #d29922; }
  .bg-low { background: #58a6ff; }
  .bg-info { background: #3fb950; }
  .good, .excellent, .maintenance { color: #3fb950; }
  .fair, .long-term { color: #d29922; }
  .poor { color: #ffa657; }
  .short-term { color: #ffa657; }
  .immediate { color: #ff7b72; }
  .badge-critical { background: #490202; color: #ff7b72; }
  .badge-high { background: #4a1c0a; color: #ffa657; }
  .badge-medium { background: #3d2e00; color: #d29922; }
  .badge-low { background: #0c2d6b; color: #58a6ff; }
  .badge-info { background: #0a3d1a; color: #3fb950; }

  @media (max-width: 700px) {
    .assessment-grid { grid-template-columns: 1fr; }
    .exec-grid { grid-template-columns: repeat(3, 1fr); }
    .header-meta { flex-wrap: wrap; gap: 8px; }
  }
</style>
</head>
<body>
<div class="container">

  <div class="header">
    <div class="header-left">
      <div class="header-logo"><span>■</span> InfraCheck</div>
    </div>
    <div class="header-meta">
      <span class="header-meta-item"><span class="label">target</span> {{.Report.Target}}</span>
      <span class="header-meta-item"><span class="label">date</span> {{.Report.Timestamp.Format "2006-01-02 15:04 UTC"}}</span>
      <span class="header-meta-item"><span class="label">duration</span> {{.Report.Duration}}</span>
      <span class="header-meta-item"><span class="label">version</span> {{.Report.Version}}</span>
    </div>
  </div>

  <div class="assessment-grid">
    <div class="score-card">
      <div class="score-number {{.ScoreClass}}">{{.Report.Score}}<small>/100</small></div>
      <div class="score-label">Security Score</div>
      <div class="score-bar-wrap"><div class="score-bar-fill" style="width:{{.Report.Score}}%;background:{{.ScoreColor}};"></div></div>
    </div>
    <div class="assessment-details">
      <div class="assessment-row"><span class="assessment-label">Health</span><span class="assessment-value {{.Report.Assessment.Health | toLower}}">{{.Report.Assessment.Health}}</span></div>
      <div class="assessment-row"><span class="assessment-label">Highest Risk</span><span class="assessment-value {{.Report.Assessment.RiskLevel | toLower}}">{{.Report.Assessment.RiskLevel}}</span></div>
      <div class="assessment-row"><span class="assessment-label">Action Required</span><span class="assessment-value {{.Report.Assessment.WorkPriority | toLower}}">{{.Report.Assessment.WorkPriority}}</span></div>
      <div class="assessment-summary">{{.Report.Assessment.Summary}}</div>
    </div>
  </div>

  <h2>Executive Summary</h2>
  <div class="exec-grid">
    <div class="exec-item"><div class="num">{{.Report.Summary.ChecksTotal}}</div><div class="lbl">Checks</div></div>
    <div class="exec-item"><div class="num" style="color:#3fb950">{{.Report.Summary.ChecksPassed}}</div><div class="lbl">Passed</div></div>
    <div class="exec-item"><div class="num" style="color:#3fb950">{{.Report.Summary.ChecksFailed}}</div><div class="lbl">Findings</div></div>
    <div class="exec-item"><div class="num" style="color:#d29922">{{.Report.Summary.TotalFindings}}</div><div class="lbl">Issues</div></div>
    <div class="exec-item"><div class="num" style="color:#58a6ff">{{.Report.Summary.TotalFixTime}}</div><div class="lbl">Fix Time</div></div>
  </div>

  <h2>Findings by Severity</h2>
  <div class="severity-row">
    <div class="severity-item"><span class="severity-dot bg-critical"></span> Critical <strong class="text-critical">{{.CriticalCount}}</strong></div>
    <div class="severity-item"><span class="severity-dot bg-high"></span> High <strong class="text-high">{{.HighCount}}</strong></div>
    <div class="severity-item"><span class="severity-dot bg-medium"></span> Medium <strong class="text-medium">{{.MediumCount}}</strong></div>
    <div class="severity-item"><span class="severity-dot bg-low"></span> Low <strong class="text-low">{{.LowCount}}</strong></div>
    <div class="severity-item"><span class="severity-dot bg-info"></span> Info <strong class="text-info">{{.InfoCount}}</strong></div>
  </div>

  <h2>Score by Category</h2>
  <div class="cat-scores">
  {{range .SortedCats}}
    <div class="cat-score">
      <span class="cat-name">{{.Name}}</span>
      {{if .IsNA}}
      <div class="cat-bar" style="opacity:0.4"><div class="cat-bar-fill" style="width:0%;background:#8b949e;"></div></div>
      <span class="cat-score-value" style="color:#8b949e">N/A</span>
      {{else}}
      <div class="cat-bar"><div class="cat-bar-fill" style="width:{{.Score}}%;background:{{catColor .Score}};"></div></div>
      <span class="cat-score-value" style="color:{{catColor .Score}}">{{.Score}}/100</span>
      {{end}}
    </div>
  {{end}}
  </div>

  <h2>Coverage</h2>
  <div class="severity-row">
    <div class="severity-item">Audited <strong>{{.Report.Summary.AuditedCount}}</strong></div>
    <div class="severity-item"><span style="color:#3fb950">Passed</span> <strong>{{.Report.Summary.PassedCount}}</strong></div>
    <div class="severity-item"><span style="color:#d29922">With Findings</span> <strong>{{.Report.Summary.FailedCount}}</strong></div>
    <div class="severity-item"><span style="color:#8b949e">Not Applicable</span> <strong>{{.Report.Summary.NACount}}</strong></div>
  </div>

  <h2>Detailed Findings ({{len .Report.Findings}} total)</h2>
  {{range .Report.Findings}}
  <div class="finding">
    <div class="finding-head">
      <span class="finding-icon text-{{.Severity.String}}">{{severityIconHTML .Severity.String}}</span>
      <span class="finding-id">{{.ID}}</span>
      <span class="finding-title">{{.Title}}</span>
      <span class="finding-severity-badge badge-{{.Severity.String}}">{{.Severity.String}}</span>
    </div>
    <div class="finding-body">
      <p>{{.Description}}</p>
      <p><strong>Risk:</strong> {{.Risk}}</p>
      <p><strong>Solution:</strong> {{.Solution}}</p>
    </div>
    <div class="finding-meta">
      <span><strong>Priority:</strong> {{.Priority.String}}</span>
      <span><strong>Difficulty:</strong> {{.Difficulty.String}}</span>
      <span><strong>Fix Time:</strong> {{.EstimatedFixTime}}</span>
      <span class="finding-gain text-{{.Severity.String}}"><strong>Score Gain:</strong> +{{.ScoreGain}} pts</span>
    </div>
    {{if .File}}<div class="finding-ref"><strong>File:</strong> {{.File}}{{if .Line}}:{{.Line}}{{end}}</div>{{end}}
    {{if .Reference}}<div class="finding-ref"><strong>Reference:</strong> <a href="{{.Reference}}">{{.Reference}}</a></div>{{end}}
  </div>
  {{end}}

  {{if .Report.Summary.TopActions}}
  <h2>Recommended Actions</h2>
  <ol class="action-list">
  {{range $i, $a := .Report.Summary.TopActions}}
    <li>
      <span class="action-num">{{add $i 1}}</span>
      <span class="action-text">{{$a.Action}}</span>
      <div class="action-meta">{{$a.FindingID}} &middot; {{$a.Priority.String}} &middot; <span class="text-{{$a.Severity.String}}">{{$a.Severity.String}}</span></div>
    </li>
  {{end}}
  </ol>
  {{end}}

  <h2>Score Breakdown</h2>
  <div class="breakdown">
    {{$base := 100}}{{$s := .Report.Score}}
    <div class="breakdown-row"><span>Base score</span><span>100</span></div>
    {{if .CriticalCount}}<div class="breakdown-row"><span>Critical findings (x{{.CriticalCount}}, -25 each)</span><span class="text-critical">-{{.CriticalWeight}}</span></div>{{end}}
    {{if .HighCount}}<div class="breakdown-row"><span>High findings (x{{.HighCount}}, -15 each)</span><span class="text-high">-{{.HighWeight}}</span></div>{{end}}
    {{if .MediumCount}}<div class="breakdown-row"><span>Medium findings (x{{.MediumCount}}, -10 each)</span><span class="text-medium">-{{.MediumWeight}}</span></div>{{end}}
    {{if .LowCount}}<div class="breakdown-row"><span>Low findings (x{{.LowCount}}, -5 each)</span><span class="text-low">-{{.LowWeight}}</span></div>{{end}}
    <div class="breakdown-row breakdown-final"><span>Final score</span><span class="{{.ScoreClass}}">{{.Report.Score}}/100</span></div>
  </div>

  <div class="footer">InfraCheck v{{.Report.Version}} &middot; Report generated in {{.Report.Duration}}</div>
</div>
</body>
</html>`

type catScore struct {
	Name    string
	Score   int
	Display string
	IsNA    bool
}

type htmlData struct {
	Report         *types.Report
	ScoreClass     string
	ScoreColor     string
	CriticalCount  int
	HighCount      int
	MediumCount    int
	LowCount       int
	InfoCount      int
	CriticalWeight int
	HighWeight     int
	MediumWeight   int
	LowWeight      int
	SortedCats     []catScore
}

func (r *HTMLReporter) Write(report *types.Report) error {
	html, err := r.generateHTML(report)
	if err != nil {
		return err
	}

	fmt.Fprint(os.Stdout, html)
	return nil
}

func (r *HTMLReporter) WriteToFile(report *types.Report, path string) error {
	html, err := r.generateHTML(report)
	if err != nil {
		return err
	}

	if err := os.WriteFile(path, []byte(html), 0644); err != nil {
		return fmt.Errorf("write HTML file: %w", err)
	}

	r.Log.Info("HTML report written to: %s", path)
	return nil
}

func catColor(score int) string {
	if score < 0 {
		return "#8b949e"
	}
	switch {
	case score >= 80:
		return "#3fb950"
	case score >= 50:
		return "#d29922"
	default:
		return "#ff7b72"
	}
}

func severityIconHTML(severity string) string {
	switch severity {
	case "critical":
		return "&#9632;"
	case "high":
		return "&#9650;"
	case "medium":
		return "&#9670;"
	case "low":
		return "&#9660;"
	default:
		return "&#9675;"
	}
}

func add(a, b int) int { return a + b }

func toLower(s string) string {
	return strings.ToLower(s)
}

func (r *HTMLReporter) generateHTML(report *types.Report) (string, error) {
	summary := report.SummaryBySeverity()

	var scoreClass, scoreColor string
	switch {
	case report.Score < 50:
		scoreClass = "text-critical"
		scoreColor = "#ff7b72"
	case report.Score < 70:
		scoreClass = "text-high"
		scoreColor = "#ffa657"
	case report.Score < 90:
		scoreClass = "text-medium"
		scoreColor = "#d29922"
	default:
		scoreClass = "text-info"
		scoreColor = "#3fb950"
	}

	sortedCats := make([]catScore, 0, len(report.Summary.CategoryScores))
	for cat, score := range report.Summary.CategoryScores {
		isNA := score < 0
		display := fmt.Sprintf("%d/100", score)
		if isNA {
			display = "N/A"
		}
		sortedCats = append(sortedCats, catScore{
			Name:    string(cat),
			Score:   score,
			Display: display,
			IsNA:    isNA,
		})
	}
	sort.Slice(sortedCats, func(i, j int) bool {
		if sortedCats[i].IsNA != sortedCats[j].IsNA {
			return !sortedCats[i].IsNA
		}
		return sortedCats[i].Name < sortedCats[j].Name
	})

	data := htmlData{
		Report:         report,
		ScoreClass:     scoreClass,
		ScoreColor:     scoreColor,
		CriticalCount:  summary[types.SeverityCritical],
		HighCount:      summary[types.SeverityHigh],
		MediumCount:    summary[types.SeverityMedium],
		LowCount:       summary[types.SeverityLow],
		InfoCount:      summary[types.SeverityInfo],
		CriticalWeight: summary[types.SeverityCritical] * 25,
		HighWeight:     summary[types.SeverityHigh] * 15,
		MediumWeight:   summary[types.SeverityMedium] * 10,
		LowWeight:      summary[types.SeverityLow] * 5,
		SortedCats:     sortedCats,
	}

	sortedFindings := make([]types.Finding, len(report.Findings))
	copy(sortedFindings, report.Findings)
	sort.Slice(sortedFindings, func(i, j int) bool {
		return sortedFindings[i].Severity < sortedFindings[j].Severity
	})
	sortedReport := *report
	sortedReport.Findings = sortedFindings
	data.Report = &sortedReport

	funcMap := template.FuncMap{
		"catColor":         catColor,
		"severityIconHTML": severityIconHTML,
		"add":              add,
		"toLower":          toLower,
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(htmlTemplate)
	if err != nil {
		return "", fmt.Errorf("parse HTML template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("execute HTML template: %w", err)
	}

	return buf.String(), nil
}
