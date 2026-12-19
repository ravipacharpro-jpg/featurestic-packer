package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Level represents log severity.
type Level string

const (
	LevelInfo    Level = "INFO"
	LevelSuccess Level = "SUCCESS"
	LevelWarn    Level = "WARN"
	LevelError   Level = "ERROR"
)

type jsonEntry struct {
	Timestamp string         `json:"timestamp"`
	Level     Level          `json:"level"`
	Stage     string         `json:"stage"`
	Message   string         `json:"message"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// Logger writes structured logs to console and an optional build log file.
type Logger struct {
	mu       sync.Mutex
	console  io.Writer
	file     *os.File
	jsonMode bool
}

// New creates a Logger writing to console (stderr) and optionally to a log file.
func New(logFilePath string, jsonMode bool) (*Logger, error) {
	l := &Logger{
		console:  os.Stderr,
		jsonMode: jsonMode,
	}
	if logFilePath != "" {
		f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log file %s: %w", logFilePath, err)
		}
		l.file = f
	}
	return l, nil
}

// Close closes the underlying log file if open.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

func (l *Logger) log(level Level, stage, msg string, fields map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if l.jsonMode {
		b, _ := json.Marshal(jsonEntry{
			Timestamp: now,
			Level:     level,
			Stage:     stage,
			Message:   msg,
			Fields:    fields,
		})
		line := append(b, '\n')
		_, _ = l.console.Write(line)
		if l.file != nil {
			_, _ = l.file.Write(line)
		}
		return
	}

	line := fmt.Sprintf("%s [%-7s] [%s] %s", now, level, stage, msg)
	if len(fields) > 0 {
		b, _ := json.Marshal(fields)
		line += " " + string(b)
	}
	line += "\n"
	_, _ = io.WriteString(l.console, line)
	if l.file != nil {
		_, _ = io.WriteString(l.file, line)
	}
}

func (l *Logger) Info(stage, msg string, fields ...map[string]any) {
	l.log(LevelInfo, stage, msg, mergeFields(fields...))
}

func (l *Logger) Success(stage, msg string, fields ...map[string]any) {
	l.log(LevelSuccess, stage, msg, mergeFields(fields...))
}

func (l *Logger) Warn(stage, msg string, fields ...map[string]any) {
	l.log(LevelWarn, stage, msg, mergeFields(fields...))
}

func (l *Logger) Error(stage, msg string, fields ...map[string]any) {
	l.log(LevelError, stage, msg, mergeFields(fields...))
}

func mergeFields(fields ...map[string]any) map[string]any {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]any)
	for _, f := range fields {
		for k, v := range f {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
