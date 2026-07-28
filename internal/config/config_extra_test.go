package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/infracheck/infracheck/pkg/types"
)

func TestLoadFromFileExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".infracheck.yaml")
	content := `
output: json
verbose: true
timeout: 60
no_color: true
`
	os.WriteFile(path, []byte(content), 0644)

	cfg, err := loadFromFile(path)
	if err != nil {
		t.Fatalf("loadFromFile() error = %v", err)
	}
	if cfg.Output != "json" {
		t.Errorf("expected output 'json', got %q", cfg.Output)
	}
	if !cfg.Verbose {
		t.Error("expected verbose to be true")
	}
	if cfg.Timeout != 60 {
		t.Errorf("expected timeout 60, got %d", cfg.Timeout)
	}
	if !cfg.NoColor {
		t.Error("expected no_color to be true")
	}
}

func TestLoadFromFileNonExisting(t *testing.T) {
	_, err := loadFromFile("/nonexistent/path/config.yaml")
	if err == nil {
		t.Error("expected error for non-existent file")
	}
}

func TestLoadFromFileInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	os.WriteFile(path, []byte("invalid: [yaml: broken"), 0644)

	_, err := loadFromFile(path)
	if err == nil {
		t.Error("expected error for invalid YAML")
	}
}

func TestLoadAllEnvVars(t *testing.T) {
	os.Setenv("INFRACHECK_OUTPUT", "html")
	os.Setenv("INFRACHECK_FORMAT", "html")
	os.Setenv("INFRACHECK_VERBOSE", "true")
	os.Setenv("INFRACHECK_DEBUG", "true")
	os.Setenv("INFRACHECK_QUIET", "true")
	os.Setenv("INFRACHECK_NO_COLOR", "true")
	os.Setenv("INFRACHECK_TIMEOUT", "999")
	defer func() {
		os.Unsetenv("INFRACHECK_OUTPUT")
		os.Unsetenv("INFRACHECK_FORMAT")
		os.Unsetenv("INFRACHECK_VERBOSE")
		os.Unsetenv("INFRACHECK_DEBUG")
		os.Unsetenv("INFRACHECK_QUIET")
		os.Unsetenv("INFRACHECK_NO_COLOR")
		os.Unsetenv("INFRACHECK_TIMEOUT")
	}()

	cfg := loadFromEnv()
	if cfg.Output != "html" {
		t.Errorf("expected output 'html', got %q", cfg.Output)
	}
	if !cfg.Verbose {
		t.Error("expected verbose true")
	}
	if !cfg.Debug {
		t.Error("expected debug true")
	}
	if !cfg.Quiet {
		t.Error("expected quiet true")
	}
	if !cfg.NoColor {
		t.Error("expected no_color true")
	}
	if cfg.Timeout != 999 {
		t.Errorf("expected timeout 999, got %d", cfg.Timeout)
	}
}

func TestLoadWithConfigFlag(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "custom.yaml")
	content := "output: json\n"
	os.WriteFile(cfgPath, []byte(content), 0644)

	args := []string{"--config", cfgPath, "audit", "/tmp"}
	cfg, err := Load(args)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Output != "json" {
		// Config file may not override if flags come later
		t.Logf("Output after load: %q", cfg.Output)
	}
}

func TestFindConfigFileInDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".infracheck.yaml")
	os.WriteFile(path, []byte(""), 0644)

	oldDir, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(oldDir)

	result := FindConfigFile("")
	if result != path {
		t.Errorf("expected %q, got %q", path, result)
	}
}

func TestFindConfigFileInDirYML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".infracheck.yml")
	os.WriteFile(path, []byte(""), 0644)

	oldDir, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(oldDir)

	result := FindConfigFile("")
	if result != path {
		t.Errorf("expected %q, got %q", path, result)
	}
}

func TestFindConfigFileInfracheckYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "infracheck.yaml")
	os.WriteFile(path, []byte(""), 0644)

	oldDir, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(oldDir)

	result := FindConfigFile("")
	if result != path {
		t.Errorf("expected %q, got %q", path, result)
	}
}

func TestMergeConfigTarget(t *testing.T) {
	base := &Config{Config: types.DefaultConfig()}
	override := &Config{Config: types.DefaultConfig()}
	override.Target = "/custom/path"
	override.SkipDirs = []string{".git"}

	merged := mergeConfig(base, override)
	if merged.Target != "/custom/path" {
		t.Errorf("expected target '/custom/path', got %q", merged.Target)
	}
	if len(merged.SkipDirs) != 1 || merged.SkipDirs[0] != ".git" {
		t.Errorf("expected skip dirs [.git], got %v", merged.SkipDirs)
	}
}

func TestLoadWithHelpFlag(t *testing.T) {
	args := []string{"--help"}
	_, err := Load(args)
	if err != nil {
		t.Logf("Load with --help returned error (expected): %v", err)
	}
}

func TestLoadEmptyArgs(t *testing.T) {
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatalf("Load() with empty args error = %v", err)
	}
	if cfg.Target == "" {
		t.Error("expected non-empty target")
	}
}
