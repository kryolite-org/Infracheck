package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoggerLevels(t *testing.T) {
	var buf bytes.Buffer
	log := New(
		WithWriter(&buf),
		WithErrorWriter(&buf),
		WithLevel(LevelDebug),
		WithDebug(true),
		WithNoColor(true),
	)

	tests := []struct {
		name     string
		logFunc  func(string, ...interface{})
		expected string
	}{
		{"debug", func(f string, a ...interface{}) { log.Debug(f, a...) }, "[DEBUG]"},
		{"info", func(f string, a ...interface{}) { log.Info(f, a...) }, "[INFO]"},
		{"warn", func(f string, a ...interface{}) { log.Warn(f, a...) }, "[WARN]"},
		{"error", func(f string, a ...interface{}) { log.Error(f, a...) }, "[ERROR]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			tt.logFunc("test message")
			if !strings.Contains(buf.String(), tt.expected) {
				t.Errorf("expected %q in output, got %q", tt.expected, buf.String())
			}
		})
	}
}

func TestLoggerLevelFilter(t *testing.T) {
	var buf bytes.Buffer
	log := New(
		WithWriter(&buf),
		WithLevel(LevelWarn),
		WithDebug(true),
		WithNoColor(true),
	)

	log.Debug("debug message")
	if buf.Len() > 0 {
		t.Error("debug message should not appear when level is Warn")
	}

	buf.Reset()
	log.Info("info message")
	if buf.Len() > 0 {
		t.Error("info message should not appear when level is Warn")
	}

	buf.Reset()
	log.Warn("warn message")
	if buf.Len() == 0 {
		t.Error("warn message should appear when level is Warn")
	}
}

func TestLoggerDebugOff(t *testing.T) {
	var buf bytes.Buffer
	log := New(
		WithWriter(&buf),
		WithLevel(LevelDebug),
		WithDebug(false),
		WithNoColor(true),
	)

	log.Debug("debug message")
	if buf.Len() > 0 {
		t.Error("debug message should not appear when debug is false")
	}
}

func TestLoggerDefault(t *testing.T) {
	SetDefault(New(WithNoColor(true)))
	if defaultLogger == nil {
		t.Error("default logger should not be nil")
	}
}

func TestLoggerColor(t *testing.T) {
	var buf bytes.Buffer
	log := New(
		WithWriter(&buf),
		WithLevel(LevelDebug),
		WithDebug(true),
		WithNoColor(false),
	)

	log.Info("test")
	if !strings.Contains(buf.String(), "\033[") {
		t.Error("expected color codes in output when noColor is false")
	}
}
