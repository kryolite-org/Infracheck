package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
	"gopkg.in/yaml.v3"
)

type Config struct {
	types.Config `yaml:",inline"`
}

func Load(args []string) (*Config, error) {
	cfg := &Config{Config: types.DefaultConfig()}
	jsonFlag := false

	cfgFile := ""
	flagSet := flag.NewFlagSet("infracheck", flag.ContinueOnError)
	flagSet.StringVar(&cfgFile, "config", "", "Path to config file")
	flagSet.StringVar(&cfg.Output, "output", cfg.Output, "Output format or file: console, json, html, md, report.html")
	flagSet.BoolVar(&jsonFlag, "json", false, "Output as JSON (shorthand for --output json)")
	flagSet.BoolVar(&cfg.Verbose, "verbose", cfg.Verbose, "Verbose output")
	flagSet.BoolVar(&cfg.Debug, "debug", cfg.Debug, "Debug mode")
	flagSet.BoolVar(&cfg.Quiet, "quiet", cfg.Quiet, "Quiet mode")
	flagSet.BoolVar(&cfg.NoColor, "no-color", cfg.NoColor, "Disable colored output")
	flagSet.StringVar(&cfg.LogFile, "log-file", "", "Log file path")
	flagSet.IntVar(&cfg.Timeout, "timeout", cfg.Timeout, "Analysis timeout in seconds")

	flagSet.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: infracheck [flags] <command> [target]\n\n")
		fmt.Fprintf(os.Stderr, "Commands:\n")
		fmt.Fprintf(os.Stderr, "  audit    Analyze infrastructure\n")
		fmt.Fprintf(os.Stderr, "  version  Print version\n")
		fmt.Fprintf(os.Stderr, "  help     Print help\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flagSet.PrintDefaults()
	}

	if err := flagSet.Parse(args); err != nil {
		return nil, err
	}

	if jsonFlag {
		cfg.Output = "json"
	}

	if strings.Contains(cfg.Output, ".") {
		ext := strings.ToLower(cfg.Output[strings.LastIndex(cfg.Output, ".")+1:])
		switch ext {
		case "json", "html", "md", "markdown":
			cfg.OutputFile = cfg.Output
			cfg.Output = ext
		}
	}

	if cfgFile != "" {
		fileCfg, err := loadFromFile(cfgFile)
		if err != nil {
			logger.Warn("Failed to load config file: %v", err)
		} else {
			cfg = mergeConfig(cfg, fileCfg)
		}
	}

	envCfg := loadFromEnv()
	cfg = mergeConfig(cfg, envCfg)

	remaining := flagSet.Args()
	if len(remaining) > 0 {
		cmd := remaining[0]
		switch cmd {
		case "audit":
			if len(remaining) > 1 {
				cfg.Target = remaining[1]
			}
		case "version", "help":
		default:
			cfg.Target = cmd
		}
	}

	if cfg.Target == "" {
		cfg.Target = "."
	}

	return cfg, nil
}

func loadFromFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config file: %w", err)
	}

	return &cfg, nil
}

func loadFromEnv() *Config {
	cfg := &Config{}

	if v := os.Getenv("INFRACHECK_OUTPUT"); v != "" {
		cfg.Output = v
	}
	if v := os.Getenv("INFRACHECK_FORMAT"); v != "" {
		cfg.Format = v
	}
	if v := os.Getenv("INFRACHECK_VERBOSE"); v != "" {
		cfg.Verbose = parseBool(v)
	}
	if v := os.Getenv("INFRACHECK_DEBUG"); v != "" {
		cfg.Debug = parseBool(v)
	}
	if v := os.Getenv("INFRACHECK_QUIET"); v != "" {
		cfg.Quiet = parseBool(v)
	}
	if v := os.Getenv("INFRACHECK_NO_COLOR"); v != "" {
		cfg.NoColor = parseBool(v)
	}
	if v := os.Getenv("INFRACHECK_TIMEOUT"); v != "" {
		if t, err := strconv.Atoi(v); err == nil {
			cfg.Timeout = t
		}
	}

	return cfg
}

func mergeConfig(base, override *Config) *Config {
	if override.Output != "" {
		base.Output = override.Output
	}
	if override.Format != "" {
		base.Format = override.Format
	}
	if override.Verbose {
		base.Verbose = override.Verbose
	}
	if override.Debug {
		base.Debug = override.Debug
	}
	if override.Quiet {
		base.Quiet = override.Quiet
	}
	if override.NoColor {
		base.NoColor = override.NoColor
	}
	if override.Timeout != 0 {
		base.Timeout = override.Timeout
	}
	if override.Target != "" {
		base.Target = override.Target
	}
	if len(override.SkipDirs) > 0 {
		base.SkipDirs = override.SkipDirs
	}
	if len(override.ExcludePaths) > 0 {
		base.ExcludePaths = override.ExcludePaths
	}
	if len(override.ExcludeExtensions) > 0 {
		base.ExcludeExtensions = override.ExcludeExtensions
	}
	if override.MaxFileSize != 0 {
		base.MaxFileSize = override.MaxFileSize
	}
	if override.FollowSymlinks {
		base.FollowSymlinks = override.FollowSymlinks
	}
	return base
}

func parseBool(v string) bool {
	v = strings.ToLower(v)
	return v == "true" || v == "1" || v == "yes"
}

func FindConfigFile(path string) string {
	if path != "" {
		return path
	}

	names := []string{".infracheck.yaml", ".infracheck.yml", "infracheck.yaml", "infracheck.yml"}
	dir, _ := os.Getwd()

	for _, name := range names {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}

	return ""
}

func (c *Config) Validate() error {
	if c.Timeout < 0 {
		return errors.New("timeout must be non-negative")
	}
	switch c.Output {
	case "console", "json", "html", "md", "markdown":
	default:
		return fmt.Errorf("invalid output format: %s", c.Output)
	}
	return nil
}
