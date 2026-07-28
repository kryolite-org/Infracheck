package logger

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var levelNames = map[Level]string{
	LevelDebug: "DEBUG",
	LevelInfo:  "INFO",
	LevelWarn:  "WARN",
	LevelError: "ERROR",
}

var levelColors = map[Level]string{
	LevelDebug: "\033[36m",
	LevelInfo:  "\033[32m",
	LevelWarn:  "\033[33m",
	LevelError: "\033[31m",
}

type Logger struct {
	mu      sync.Mutex
	level   Level
	writer  io.Writer
	errWrit io.Writer
	debug   bool
	verbose bool
	noColor bool
}

type Option func(*Logger)

func WithLevel(level Level) Option {
	return func(l *Logger) {
		l.level = level
	}
}

func WithWriter(w io.Writer) Option {
	return func(l *Logger) {
		l.writer = w
	}
}

func WithErrorWriter(w io.Writer) Option {
	return func(l *Logger) {
		l.errWrit = w
	}
}

func WithDebug(debug bool) Option {
	return func(l *Logger) {
		l.debug = debug
	}
}

func WithVerbose(verbose bool) Option {
	return func(l *Logger) {
		l.verbose = verbose
	}
}

func WithNoColor(noColor bool) Option {
	return func(l *Logger) {
		l.noColor = noColor
	}
}

func New(opts ...Option) *Logger {
	l := &Logger{
		level:   LevelInfo,
		writer:  os.Stdout,
		errWrit: os.Stderr,
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

func (l *Logger) log(level Level, format string, args ...interface{}) {
	if level < l.level {
		return
	}
	if level == LevelDebug && !l.debug {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	msg := fmt.Sprintf(format, args...)
	timestamp := time.Now().Format("2006-01-02T15:04:05.000Z07:00")

	var output string
	if l.noColor {
		output = fmt.Sprintf("%s [%s] %s\n", timestamp, levelNames[level], msg)
	} else {
		color := levelColors[level]
		reset := "\033[0m"
		output = fmt.Sprintf("%s %s[%s]%s %s\n", timestamp, color, levelNames[level], reset, msg)
	}

	w := l.writer
	if level >= LevelError {
		w = l.errWrit
	}
	fmt.Fprint(w, output)
}

func (l *Logger) Debug(format string, args ...interface{}) {
	l.log(LevelDebug, format, args...)
}

func (l *Logger) Info(format string, args ...interface{}) {
	l.log(LevelInfo, format, args...)
}

func (l *Logger) Warn(format string, args ...interface{}) {
	l.log(LevelWarn, format, args...)
}

func (l *Logger) Error(format string, args ...interface{}) {
	l.log(LevelError, format, args...)
}

func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

func (l *Logger) SetDebug(debug bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.debug = debug
}

var defaultLogger = New()

func Debug(format string, args ...interface{}) {
	defaultLogger.Debug(format, args...)
}

func Info(format string, args ...interface{}) {
	defaultLogger.Info(format, args...)
}

func Warn(format string, args ...interface{}) {
	defaultLogger.Warn(format, args...)
}

func Error(format string, args ...interface{}) {
	defaultLogger.Error(format, args...)
}

func (l *Logger) IsDebug() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.debug
}

func IsDebug() bool {
	return defaultLogger.IsDebug()
}

func SetDefault(l *Logger) {
	defaultLogger = l
}
