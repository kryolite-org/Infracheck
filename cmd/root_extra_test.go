package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/infracheck/infracheck/internal/config"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestHandleReportInvalidFile(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.handleReport([]string{"/nonexistent/report.json"})
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
}

func TestHandleReportInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	os.WriteFile(path, []byte("invalid json"), 0644)

	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.handleReport([]string{path})
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
}

func TestHandleReportNoArgs(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.handleReport([]string{})
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
}

func TestHandleReportValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	content := `{"target":"/test","timestamp":"2026-07-27T00:00:00Z","findings":[],"score":100,"version":"1.0.0","duration":"100ms"}`
	os.WriteFile(path, []byte(content), 0644)

	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.handleReport([]string{path})
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
}

func TestHandleAuditWithTarget(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	// Test with a relative path
	exitCode := cli.handleAudit([]string{"."})
	if exitCode > 1 {
		t.Errorf("expected exit code 0 or 1, got %d", exitCode)
	}
}

func TestRunWithVersionFlag(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.Run([]string{"--version"})
	// --version is not a defined flag, should treat as target and run audit
	if exitCode > 1 {
		t.Errorf("expected exit code 0 or 1, got %d", exitCode)
	}
}

func TestRunWithUnknownCommand(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.Run([]string{"invalid-command"})
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
}

func TestSetupLoggerQuiet(t *testing.T) {
	cfg := &config.Config{}
	cfg.Quiet = true
	cfg.Debug = false
	cfg.Verbose = false

	log := setupLogger(&cfg.Config)
	if log == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestSetupLoggerDebug(t *testing.T) {
	cfg := &config.Config{}
	cfg.Debug = true

	log := setupLogger(&cfg.Config)
	if log == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestRunAudit(t *testing.T) {
	cfg := &config.Config{Config: types.DefaultConfig()}
	cfg.Target = "."

	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.runAudit(cfg)
	if exitCode > 1 {
		t.Errorf("expected exit code 0 or 1, got %d", exitCode)
	}
}
