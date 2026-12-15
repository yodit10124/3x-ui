package logger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/op/go-logging"
)

// TestLogFileRotation (L-19): the log file rotates to "<name>.1" at
// maxLogFileSize instead of growing without bound, and logging
// continues into the fresh file afterwards.
func TestLogFileRotation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XUI_LOG_FOLDER", dir)

	origMax := maxLogFileSize
	maxLogFileSize = 1024
	t.Cleanup(func() { maxLogFileSize = origMax })

	InitLogger(logging.INFO)
	t.Cleanup(CloseLogger)

	line := strings.Repeat("x", 100)
	for i := 0; i < 50; i++ {
		Infof("rotation test line %d %s", i, line)
	}

	rotated, err := os.ReadFile(filepath.Join(dir, logFileName+".1"))
	if err != nil {
		t.Fatalf("rotated log file missing: %v", err)
	}
	if len(rotated) == 0 {
		t.Fatal("rotated log file is empty")
	}
	current, err := os.ReadFile(filepath.Join(dir, logFileName))
	if err != nil {
		t.Fatalf("current log file missing: %v", err)
	}
	if int64(len(current)) > maxLogFileSize {
		t.Fatalf("current log file %d bytes, want <= %d after rotation", len(current), maxLogFileSize)
	}
	if !strings.Contains(string(current), "rotation test line 49") {
		t.Fatal("latest log line not in current file after rotation")
	}
}

// TestLogFileLevelFollowsConfig (L-19): the file backend uses the
// level passed to InitLogger instead of always writing DEBUG.
func TestLogFileLevelFollowsConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XUI_LOG_FOLDER", dir)

	InitLogger(logging.ERROR)
	t.Cleanup(CloseLogger)

	Info("info line that must not reach the file")
	Debug("debug line that must not reach the file")
	Error("error line that must reach the file")

	content, err := os.ReadFile(filepath.Join(dir, logFileName))
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if strings.Contains(string(content), "info line") || strings.Contains(string(content), "debug line") {
		t.Fatalf("log file contains below-level lines:\n%s", content)
	}
	if !strings.Contains(string(content), "error line") {
		t.Fatalf("log file missing error line:\n%s", content)
	}
}
