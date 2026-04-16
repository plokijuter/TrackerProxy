package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

var (
	domainLoggers sync.Map // domain -> *slog.Logger
	logFiles      []*os.File
	logFilesMu    sync.Mutex
)

// SetupLogger creates the main logger writing to both stdout and log file
func SetupLogger(logDir string) *slog.Logger {
	if err := os.MkdirAll(logDir, 0755); err != nil {
		slog.Error("failed to create log dir", "err", err)
	}

	logPath := filepath.Join(logDir, "proxy.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		slog.Error("failed to open log file", "err", err)
		return slog.Default()
	}
	trackLogFile(f)

	w := io.MultiWriter(os.Stdout, f)
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}

// GetDomainLogger returns a logger for a specific domain, creating if needed
func GetDomainLogger(domain, logDir string) *slog.Logger {
	if v, ok := domainLoggers.Load(domain); ok {
		return v.(*slog.Logger)
	}
	logPath := filepath.Join(logDir, domain+".log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return slog.Default()
	}
	trackLogFile(f)

	handler := slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(handler)
	domainLoggers.Store(domain, logger)
	return logger
}

func trackLogFile(f *os.File) {
	logFilesMu.Lock()
	logFiles = append(logFiles, f)
	logFilesMu.Unlock()
}

// CloseLogFiles closes all open log files
func CloseLogFiles() {
	logFilesMu.Lock()
	defer logFilesMu.Unlock()
	for _, f := range logFiles {
		f.Close()
	}
	logFiles = nil
}
