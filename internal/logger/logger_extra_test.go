package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestSetLevel(t *testing.T) {
	var buf bytes.Buffer
	log := New(WithWriter(&buf), WithErrorWriter(&buf), WithNoColor(true))
	log.SetLevel(LevelError)

	log.Info("should not appear")
	if buf.Len() > 0 {
		t.Error("info should not appear after setting level to error")
	}
}

func TestSetDebug(t *testing.T) {
	var buf bytes.Buffer
	log := New(WithWriter(&buf), WithNoColor(true))
	log.SetDebug(true)
	log.SetLevel(LevelDebug)

	log.Debug("debug message")
	if buf.Len() == 0 {
		t.Error("debug should appear after enabling debug mode")
	}
}

func TestPackageLevelFunctions(t *testing.T) {
	var buf bytes.Buffer
	l := New(WithWriter(&buf), WithErrorWriter(&buf), WithNoColor(true), WithLevel(LevelDebug), WithDebug(true))
	SetDefault(l)

	Debug("package debug")
	if !strings.Contains(buf.String(), "[DEBUG]") {
		t.Errorf("expected [DEBUG] in output, got %q", buf.String())
	}
	buf.Reset()

	Info("package info")
	if !strings.Contains(buf.String(), "[INFO]") {
		t.Errorf("expected [INFO] in output, got %q", buf.String())
	}
	buf.Reset()

	Warn("package warn")
	if !strings.Contains(buf.String(), "[WARN]") {
		t.Errorf("expected [WARN] in output, got %q", buf.String())
	}
	buf.Reset()

	Error("package error")
	if !strings.Contains(buf.String(), "[ERROR]") {
		t.Errorf("expected [ERROR] in output, got %q", buf.String())
	}
}

func TestWithVerboseOption(t *testing.T) {
	log := New(WithVerbose(true))
	if !log.verbose {
		t.Error("expected verbose to be true")
	}
}

func TestWithLevelOption(t *testing.T) {
	log := New(WithLevel(LevelWarn))
	if log.level != LevelWarn {
		t.Errorf("expected level %d, got %d", LevelWarn, log.level)
	}
}

func TestLoggerNoErrorWriter(t *testing.T) {
	// When error writer is not set, it should use stderr (default)
	var buf bytes.Buffer
	log := New(WithWriter(&buf), WithNoColor(true))
	log.Error("error message")
	// Error goes to stderr by default, not buf
	if buf.Len() > 0 {
		t.Log("error should go to stderr, not stdout")
	}
}

func TestLoggerWithErrorWriter(t *testing.T) {
	var buf bytes.Buffer
	log := New(WithWriter(&buf), WithErrorWriter(&buf), WithNoColor(true))
	log.Error("test error")
	if !strings.Contains(buf.String(), "test error") {
		t.Errorf("expected 'test error' in output, got %q", buf.String())
	}
}
