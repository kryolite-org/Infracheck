package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/infracheck/infracheck/internal/analyzer"
	"github.com/infracheck/infracheck/internal/config"
	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/internal/output"
	"github.com/infracheck/infracheck/internal/parser"
	"github.com/infracheck/infracheck/pkg/types"
)

type CLI struct {
	Version   string
	BuildDate string
}

func New(version, buildDate string) *CLI {
	return &CLI{
		Version:   version,
		BuildDate: buildDate,
	}
}

func (c *CLI) Run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			return c.handleVersion()
		case "help":
			return c.handleHelp()
		case "audit":
			return c.handleAudit(args[1:])
		case "report":
			return c.handleReport(args[1:])
		}
	}

	cfg, err := config.Load(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	return c.runAudit(cfg)
}

func (c *CLI) handleVersion() int {
	fmt.Printf("InfraCheck v%s\n", c.Version)
	fmt.Printf("Build Date: %s\n", c.BuildDate)
	fmt.Printf("Go Version: %s\n", runtime.Version())
	return 0
}

func (c *CLI) handleHelp() int {
	fmt.Print(`InfraCheck - Infrastructure Security Audit Tool

USAGE:
  infracheck [flags] <command> [target]

COMMANDS:
  audit    Analyze infrastructure for security issues
  report   Display or convert an existing report
  version  Print version information
  help     Print this help message

EXAMPLES:
  infracheck audit .
  infracheck audit /srv/app
  infracheck audit --json .
  infracheck audit --output report.html .
  infracheck audit --output report.md .
  infracheck version
  infracheck help

FLAGS:
  --config       Path to configuration file
  --output       Output format or file: console, json, html, md, report.html
  --json         Shorthand for --output json
  --verbose      Enable verbose output
  --debug        Enable debug logging
  --quiet        Suppress all output except results
  --no-color     Disable colored output
  --timeout      Analysis timeout in seconds (default: 120)
  --log-file     Write logs to file

CONFIGURATION:
  Config file searched in: .infracheck.yaml, infracheck.yml

For more information, visit: https://infracheck.dev
`)
	return 0
}

func (c *CLI) handleAudit(args []string) int {
	target := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target = args[len(args)-1]
	}

	cfg, err := config.Load(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	cfg.Config.Target = target

	return c.runAudit(cfg)
}

func (c *CLI) runAudit(cfg *config.Config) int {
	log := setupLogger(&cfg.Config)
	logger.SetDefault(log)

	log.Debug("Starting InfraCheck v%s", c.Version)
	log.Debug("Target: %s", cfg.Config.Target)
	log.Debug("Output: %s", cfg.Config.Output)
	log.Debug("Format: %s", cfg.Config.Format)

	parser.SetScanConfig(&cfg.Config)

	a := analyzer.New(c.Version, log)
	report, err := a.Run(cfg.Config.Target)
	if err != nil {
		log.Error("Analysis failed: %v", err)
		return 1
	}

	outputMgr := output.New(log, cfg.Config.Output, cfg.Config.OutputFile)
	if err := outputMgr.Write(report); err != nil {
		log.Error("Failed to write report: %v", err)
		return 1
	}

	if report.Score < 50 {
		return 2
	}
	if report.Score < 70 {
		return 1
	}
	return 0
}

func (c *CLI) handleReport(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: infracheck report <report-file>\n")
		return 1
	}

	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading report: %v\n", err)
		return 1
	}

	report := &types.Report{}
	if err := json.Unmarshal(data, report); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing report: %v\n", err)
		return 1
	}

	targetFormat := "console"
	if len(args) > 1 {
		targetFormat = args[1]
	}

	outputMgr := output.New(logger.New(), targetFormat, "")
	if err := outputMgr.Write(report); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing report: %v\n", err)
		return 1
	}

	return 0
}

func setupLogger(cfg *types.Config) *logger.Logger {
	opts := []logger.Option{
		logger.WithDebug(cfg.Debug),
		logger.WithVerbose(cfg.Verbose),
		logger.WithNoColor(cfg.NoColor),
	}

	if cfg.Quiet {
		opts = append(opts, logger.WithLevel(logger.LevelError))
	} else if cfg.Debug {
		opts = append(opts, logger.WithLevel(logger.LevelDebug))
	} else if cfg.Verbose {
		opts = append(opts, logger.WithLevel(logger.LevelInfo))
	}

	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			opts = append(opts, logger.WithWriter(f))
		}
	}

	log := logger.New(opts...)
	return log
}
