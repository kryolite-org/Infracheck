package output

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/internal/reporter"
	"github.com/infracheck/infracheck/pkg/types"
)

type Manager struct {
	log        *logger.Logger
	reporter   reporter.Reporter
	format     string
	outputFile string
}

func New(log *logger.Logger, format, outputFile string) *Manager {
	rep := reporter.NewReporter(format, log)
	return &Manager{
		log:        log,
		reporter:   rep,
		format:     format,
		outputFile: outputFile,
	}
}

func (m *Manager) Write(report *types.Report) error {
	if m.outputFile != "" {
		return m.writeToFile(report, m.outputFile, m.format)
	}

	switch m.format {
	case "json":
		return m.reporter.Write(report)
	case "html":
		return (&reporter.HTMLReporter{Log: m.log}).Write(report)
	case "markdown", "md":
		return (&reporter.MarkdownReporter{Log: m.log}).Write(report)
	default:
		return m.reporter.Write(report)
	}
}

func (m *Manager) writeToFile(report *types.Report, path, format string) error {
	switch format {
	case "json":
		return (&reporter.JSONReporter{Log: m.log}).WriteToFile(report, path)
	case "html":
		return (&reporter.HTMLReporter{Log: m.log}).WriteToFile(report, path)
	case "markdown", "md":
		return (&reporter.MarkdownReporter{Log: m.log}).WriteToFile(report, path)
	default:
		return fmt.Errorf("unsupported output format: %s", format)
	}
}

func (m *Manager) WriteToFile(report *types.Report, path string) error {
	ext := ""
	if idx := strings.LastIndex(path, "."); idx >= 0 {
		ext = strings.ToLower(path[idx+1:])
	}

	switch ext {
	case "json":
		return (&reporter.JSONReporter{Log: m.log}).WriteToFile(report, path)
	case "html":
		return (&reporter.HTMLReporter{Log: m.log}).WriteToFile(report, path)
	case "md", "markdown":
		return (&reporter.MarkdownReporter{Log: m.log}).WriteToFile(report, path)
	default:
		return fmt.Errorf("unsupported output format: %s", ext)
	}
}
