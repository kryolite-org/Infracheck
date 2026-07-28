package types

import (
	"fmt"
	"strings"
	"time"
)

type Severity int

const (
	SeverityCritical Severity = iota
	SeverityHigh
	SeverityMedium
	SeverityLow
	SeverityInfo
)

var severityNames = map[Severity]string{
	SeverityCritical: "critical",
	SeverityHigh:     "high",
	SeverityMedium:   "medium",
	SeverityLow:      "low",
	SeverityInfo:     "info",
}

func (s Severity) String() string {
	if name, ok := severityNames[s]; ok {
		return name
	}
	return "unknown"
}

func (s Severity) Color() string {
	switch s {
	case SeverityCritical:
		return "\033[1;31m"
	case SeverityHigh:
		return "\033[31m"
	case SeverityMedium:
		return "\033[33m"
	case SeverityLow:
		return "\033[34m"
	case SeverityInfo:
		return "\033[36m"
	default:
		return "\033[0m"
	}
}

func (s Severity) Weight() int {
	switch s {
	case SeverityCritical:
		return 10
	case SeverityHigh:
		return 5
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	default:
		return 0
	}
}

func ParseSeverity(s string) (Severity, bool) {
	for sev, name := range severityNames {
		if strings.EqualFold(s, name) {
			return sev, true
		}
	}
	return SeverityInfo, false
}

type Difficulty int

const (
	DifficultyEasy Difficulty = iota
	DifficultyMedium
	DifficultyHard
)

var difficultyNames = map[Difficulty]string{
	DifficultyEasy:   "easy",
	DifficultyMedium: "medium",
	DifficultyHard:   "hard",
}

func (d Difficulty) String() string {
	if name, ok := difficultyNames[d]; ok {
		return name
	}
	return "unknown"
}

type Priority int

const (
	PriorityP3 Priority = iota
	PriorityP2
	PriorityP1
	PriorityP0
)

var priorityNames = map[Priority]string{
	PriorityP3: "P3",
	PriorityP2: "P2",
	PriorityP1: "P1",
	PriorityP0: "P0",
}

func (p Priority) String() string {
	if name, ok := priorityNames[p]; ok {
		return name
	}
	return "P3"
}

type Category string

const (
	CategoryDocker      Category = "docker"
	CategoryDockerfile  Category = "dockerfile"
	CategoryLinux       Category = "linux"
	CategorySSH         Category = "ssh"
	CategoryNginx       Category = "nginx"
	CategoryCaddy       Category = "caddy"
	CategoryPostgreSQL  Category = "postgresql"
	CategoryRedis       Category = "redis"
	CategoryEnv         Category = "environment"
	CategorySecrets     Category = "secrets"
	CategoryTLS         Category = "tls"
	CategoryPermissions Category = "permissions"
)

var AllCategoriesSorted = []Category{
	CategoryDocker,
	CategoryDockerfile,
	CategoryEnv,
	CategoryLinux,
	CategoryNginx,
	CategoryPermissions,
	CategoryPostgreSQL,
	CategoryRedis,
	CategorySSH,
	CategorySecrets,
	CategoryTLS,
}

func (c Category) String() string {
	return string(c)
}

type Finding struct {
	ID               string     `json:"id" yaml:"id"`
	Category         Category   `json:"category" yaml:"category"`
	Severity         Severity   `json:"severity" yaml:"severity"`
	Title            string     `json:"title" yaml:"title"`
	Description      string     `json:"description" yaml:"description"`
	Risk             string     `json:"risk" yaml:"risk"`
	Solution         string     `json:"solution" yaml:"solution"`
	Reference        string     `json:"reference" yaml:"reference"`
	File             string     `json:"file,omitempty" yaml:"file,omitempty"`
	Line             int        `json:"line,omitempty" yaml:"line,omitempty"`
	EstimatedFixTime string     `json:"estimated_fix_time,omitempty" yaml:"estimated_fix_time,omitempty"`
	Difficulty       Difficulty `json:"difficulty,omitempty" yaml:"difficulty,omitempty"`
	Priority         Priority   `json:"priority,omitempty" yaml:"priority,omitempty"`
	ScoreGain        int        `json:"score_gain" yaml:"score_gain"`
}

func (f Finding) String() string {
	return fmt.Sprintf("[%s] %s: %s (Priority: %s, Fix: %s, Difficulty: %s)",
		f.Severity.String(), f.ID, f.Title, f.Priority.String(), f.EstimatedFixTime, f.Difficulty.String())
}

type ScoreExplanation struct {
	TotalWeight   int `json:"total_weight"`
	Deductions    int `json:"deductions"`
	FinalScore    int `json:"final_score"`
	CriticalCount int `json:"critical_count"`
	HighCount     int `json:"high_count"`
	MediumCount   int `json:"medium_count"`
	LowCount      int `json:"low_count"`
	InfoCount     int `json:"info_count"`
}

type CategoryScore struct {
	Score    int `json:"score"`
	Findings int `json:"findings"`
	Total    int `json:"total_checks"`
}

type CategoryStatus int

const (
	StatusFailed        CategoryStatus = -1
	StatusNotApplicable CategoryStatus = 0
	StatusPassed        CategoryStatus = 1
)

const ScoreNA = -1

type ReportSummary struct {
	TotalFindings  int              `json:"total_findings"`
	ChecksTotal    int              `json:"checks_total"`
	ChecksPassed   int              `json:"checks_passed"`
	ChecksFailed   int              `json:"checks_failed"`
	TotalFixTime   string           `json:"total_fix_time"`
	CategoryScores map[Category]int `json:"category_scores"`
	TopFindings    []Finding        `json:"top_findings"`
	TopActions     []ActionItem     `json:"top_actions"`
	AuditedCount   int              `json:"audited_count"`
	NACount        int              `json:"na_count"`
	PassedCount    int              `json:"passed_count"`
	FailedCount    int              `json:"failed_count"`
}

type ActionItem struct {
	FindingID string   `json:"finding_id"`
	Action    string   `json:"action"`
	Category  Category `json:"category"`
	Severity  Severity `json:"severity"`
	Priority  Priority `json:"priority"`
}

type OverallAssessment struct {
	Health       string `json:"health"`        // Excellent, Good, Fair, Poor, Critical
	RiskLevel    string `json:"risk_level"`    // Low, Medium, High, Critical
	WorkPriority string `json:"work_priority"` // Immediate, Short-term, Long-term, Maintenance
	Summary      string `json:"summary"`       // Natural language assessment
}

type Report struct {
	Target           string            `json:"target"`
	Timestamp        time.Time         `json:"timestamp"`
	Findings         []Finding         `json:"findings"`
	Score            int               `json:"score"`
	ScoreExplanation ScoreExplanation  `json:"score_explanation"`
	Version          string            `json:"version"`
	Duration         string            `json:"duration"`
	Summary          ReportSummary     `json:"summary"`
	Assessment       OverallAssessment `json:"assessment"`
}

func (r *Report) SummaryBySeverity() map[Severity]int {
	result := make(map[Severity]int)
	for _, f := range r.Findings {
		result[f.Severity]++
	}
	return result
}

type Config struct {
	Target            string   `yaml:"target" json:"target"`
	Output            string   `yaml:"output" json:"output"`
	Format            string   `yaml:"format" json:"format"`
	OutputFile        string   `yaml:"-" json:"-"`
	Verbose           bool     `yaml:"verbose" json:"verbose"`
	Debug             bool     `yaml:"debug" json:"debug"`
	Quiet             bool     `yaml:"quiet" json:"quiet"`
	Config            string   `yaml:"-" json:"-"`
	LogFile           string   `yaml:"log_file" json:"log_file"`
	Severity          Severity `yaml:"-" json:"-"`
	SkipDirs          []string `yaml:"skip_dirs" json:"skip_dirs"`
	Timeout           int      `yaml:"timeout" json:"timeout"`
	NoColor           bool     `yaml:"no_color" json:"no_color"`
	ExcludePaths      []string `yaml:"exclude_paths" json:"exclude_paths"`
	ExcludeExtensions []string `yaml:"exclude_extensions" json:"exclude_extensions"`
	MaxFileSize       int64    `yaml:"max_file_size" json:"max_file_size"`
	FollowSymlinks    bool     `yaml:"follow_symlinks" json:"follow_symlinks"`
}

const DefaultMaxFileSize int64 = 5 * 1024 * 1024

func DefaultConfig() Config {
	return Config{
		Output:            "console",
		Format:            "text",
		Severity:          SeverityLow,
		SkipDirs:          []string{".git", "node_modules", "vendor", ".venv"},
		Timeout:           120,
		ExcludeExtensions: []string{".exe", ".dll", ".so", ".a", ".o", ".bin", ".class", ".jar", ".zip", ".tar", ".gz", ".xz", ".7z", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".pdf"},
		MaxFileSize:       DefaultMaxFileSize,
	}
}
