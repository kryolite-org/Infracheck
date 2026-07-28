package analyzer

import (
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/internal/parser"
	"github.com/infracheck/infracheck/internal/rules"
	"github.com/infracheck/infracheck/internal/scoring"
	"github.com/infracheck/infracheck/pkg/types"
)

type Analyzer struct {
	Version string
	log     *logger.Logger
}

func New(version string, log *logger.Logger) *Analyzer {
	return &Analyzer{
		Version: version,
		log:     log,
	}
}

func (a *Analyzer) Run(target string) (*types.Report, error) {
	start := time.Now()

	abs, err := filepath.Abs(target)
	if err == nil {
		target = abs
	}

	a.log.Info("Starting analysis of: %s", target)

	a.log.Debug("Parsing target: %s", target)
	parsed, err := parser.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("parse target: %w", err)
	}
	a.log.Debug("Parsing completed")

	a.log.Info("Running security checks...")
	findings := a.evaluate(parsed)
	a.log.Debug("Found %d findings", len(findings))

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity < findings[j].Severity
		}
		return findings[i].ID < findings[j].ID
	})

	naCategories := determineNACategories(parsed)
	result := scoring.Calculate(findings, naCategories)

	duration := time.Since(start)
	a.log.Info("Analysis completed in %s", duration.Round(time.Millisecond))

	report := &types.Report{
		Target:           target,
		Timestamp:        time.Now().UTC(),
		Findings:         findings,
		Score:            result.Score,
		ScoreExplanation: result.Explanation,
		Version:          a.Version,
		Duration:         duration.Round(time.Millisecond).String(),
		Summary:          result.Summary,
		Assessment:       result.Assessment,
	}

	return report, nil
}

func determineNACategories(parsed *parser.Result) map[types.Category]bool {
	na := make(map[types.Category]bool)

	na[types.CategoryCaddy] = true

	if parsed.DockerData == nil || (parsed.DockerData.Compose == nil && len(parsed.DockerData.Containers) == 0 && len(parsed.DockerData.Images) == 0) {
		na[types.CategoryDocker] = true
	}

	if parsed.Dockerfile == nil {
		na[types.CategoryDockerfile] = true
	}

	if parsed.SSHData == nil {
		na[types.CategorySSH] = true
	}

	if parsed.NginxData == nil {
		na[types.CategoryNginx] = true
	}

	if parsed.PostgresData == nil {
		na[types.CategoryPostgreSQL] = true
	}

	if parsed.RedisData == nil {
		na[types.CategoryRedis] = true
	}

	if len(parsed.TLSData) == 0 {
		na[types.CategoryTLS] = true
	}

	if parsed.EnvData == nil || len(parsed.EnvData.EnvFiles) == 0 {
		na[types.CategoryEnv] = true
	}

	return na
}

func (a *Analyzer) evaluate(parsed *parser.Result) []types.Finding {
	var findings []types.Finding

	before := len(findings)
	findings = append(findings, rules.RunDockerRules(parsed.DockerData)...)
	a.log.Debug("  Docker rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryDocker]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunDockerfileRules(parsed.Dockerfile)...)
	a.log.Debug("  Dockerfile rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryDockerfile]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunLinuxRules(parsed.LinuxData)...)
	a.log.Debug("  Linux rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryLinux]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunSSHRules(parsed.SSHData)...)
	a.log.Debug("  SSH rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategorySSH]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunNginxRules(parsed.NginxData)...)
	a.log.Debug("  Nginx rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryNginx]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunPostgresRules(parsed.PostgresData)...)
	a.log.Debug("  PostgreSQL rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryPostgreSQL]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunRedisRules(parsed.RedisData)...)
	a.log.Debug("  Redis rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryRedis]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunTLSRules(parsed.TLSData)...)
	a.log.Debug("  TLS rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryTLS]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	findings = append(findings, rules.RunEnvRules(parsed.EnvData)...)
	a.log.Debug("  Environment rules: %d passed, %d failed", rules.RuleCountByCategory[types.CategoryEnv]-(len(findings)-before), len(findings)-before)

	before = len(findings)
	for _, sd := range parsed.Secrets {
		findings = append(findings, rules.RunSecretsRules(&sd)...)
	}
	a.log.Debug("  Secrets rules: passed, %d failed", len(findings)-before)

	return findings
}

func (a *Analyzer) PrintSummary(report *types.Report) {
	summary := report.SummaryBySeverity()

	a.log.Info("")
	a.log.Info("═══════════════════════════════════════")
	a.log.Info("  InfraCheck Security Report")
	a.log.Info("═══════════════════════════════════════")
	a.log.Info("  Target:  %s", report.Target)
	a.log.Info("  Score:   %d/100", report.Score)
	a.log.Info("  Time:    %s", report.Duration)
	a.log.Info("───────────────────────────────────────")
	a.log.Info("  Critical: %d", summary[types.SeverityCritical])
	a.log.Info("  High:     %d", summary[types.SeverityHigh])
	a.log.Info("  Medium:   %d", summary[types.SeverityMedium])
	a.log.Info("  Low:      %d", summary[types.SeverityLow])
	a.log.Info("  Info:     %d", summary[types.SeverityInfo])
	a.log.Info("═══════════════════════════════════════")
}
