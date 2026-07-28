package config

import (
	"os"
	"testing"

	"github.com/infracheck/infracheck/pkg/types"
)

func TestDefaultConfig(t *testing.T) {
	cfg := types.DefaultConfig()
	if cfg.Output != "console" {
		t.Errorf("expected console output, got %q", cfg.Output)
	}
	if cfg.Timeout != 120 {
		t.Errorf("expected timeout 120, got %d", cfg.Timeout)
	}
}

func TestLoadFromEnv(t *testing.T) {
	os.Setenv("INFRACHECK_OUTPUT", "json")
	os.Setenv("INFRACHECK_VERBOSE", "true")
	os.Setenv("INFRACHECK_TIMEOUT", "300")
	defer func() {
		os.Unsetenv("INFRACHECK_OUTPUT")
		os.Unsetenv("INFRACHECK_VERBOSE")
		os.Unsetenv("INFRACHECK_TIMEOUT")
	}()

	cfg := loadFromEnv()
	if cfg.Output != "json" {
		t.Errorf("expected json output, got %q", cfg.Output)
	}
	if !cfg.Verbose {
		t.Error("expected verbose to be true")
	}
	if cfg.Timeout != 300 {
		t.Errorf("expected timeout 300, got %d", cfg.Timeout)
	}
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		{"true", true},
		{"1", true},
		{"yes", true},
		{"TRUE", true},
		{"false", false},
		{"0", false},
		{"no", false},
		{"random", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := parseBool(tt.input); got != tt.expected {
			t.Errorf("parseBool(%q) = %v, want %v", tt.input, got, tt.expected)
		}
	}
}

func TestFindConfigFile(t *testing.T) {
	path := FindConfigFile("")
	if path != "" {
		t.Logf("Found config file: %s", path)
	}

	custom := FindConfigFile("/custom/path/config.yaml")
	if custom != "/custom/path/config.yaml" {
		t.Errorf("expected custom path, got %q", custom)
	}
}

func TestValidateConfig(t *testing.T) {
	cfg := &Config{}
	cfg.Timeout = -1
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for negative timeout")
	}

	cfg.Timeout = 30
	cfg.Output = "invalid"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid output format")
	}

	cfg.Output = "json"
	if err := cfg.Validate(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadWithFlags(t *testing.T) {
	args := []string{"--output", "json", "--no-color", "--timeout", "60", "audit", "."}
	cfg, err := Load(args)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Output != "json" {
		t.Errorf("expected json output, got %q", cfg.Output)
	}
	if !cfg.NoColor {
		t.Error("expected no-color to be true")
	}
	if cfg.Timeout != 60 {
		t.Errorf("expected timeout 60, got %d", cfg.Timeout)
	}
	if cfg.Target != "." {
		t.Errorf("expected target '.', got %q", cfg.Target)
	}
}

func TestMergeConfig(t *testing.T) {
	base := &Config{Config: types.DefaultConfig()}
	override := &Config{Config: types.DefaultConfig()}
	override.Output = "html"
	override.Verbose = true

	merged := mergeConfig(base, override)
	if merged.Output != "html" {
		t.Errorf("expected html output, got %q", merged.Output)
	}
	if !merged.Verbose {
		t.Error("expected verbose to be true")
	}
}
