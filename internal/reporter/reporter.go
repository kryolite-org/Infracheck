package reporter

import (
	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

type Reporter interface {
	Write(report *types.Report) error
}

func NewReporter(format string, log *logger.Logger) Reporter {
	switch format {
	case "json":
		return &JSONReporter{Log: log}
	case "html":
		return &HTMLReporter{Log: log}
	case "markdown", "md":
		return &MarkdownReporter{Log: log}
	default:
		return NewConsoleReporter(log, false)
	}
}
