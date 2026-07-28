package cmd

import (
	"runtime"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.Run([]string{"version"})
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
}

func TestHelpCommand(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.Run([]string{"help"})
	if exitCode != 0 {
		t.Errorf("expected exit code 0, got %d", exitCode)
	}
}

func TestUnknownCommand(t *testing.T) {
	cli := New("1.0.0", "2026-07-27")
	exitCode := cli.Run([]string{"unknown"})
	if exitCode != 1 {
		t.Errorf("expected exit code 1, got %d", exitCode)
	}
}

func TestHandleVersion(t *testing.T) {
	cli := New("1.2.3", "2026-07-27")
	result := cli.handleVersion()
	if result != 0 {
		t.Errorf("expected exit code 0, got %d", result)
	}
}

func TestGoVersion(t *testing.T) {
	ver := runtime.Version()
	if ver == "" {
		t.Error("expected non-empty Go version")
	}
	if !strings.Contains(ver, "go") {
		t.Errorf("expected version to contain 'go', got %q", ver)
	}
}
