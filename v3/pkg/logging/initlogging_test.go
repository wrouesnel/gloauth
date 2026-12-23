//go:build !windows

package logging

import (
	"bufio"
	"encoding/json"
	"log"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// restoreGlobals puts back what InitLogging changes for the whole process.
func restoreGlobals(t *testing.T) {
	t.Helper()
	timeFormat, stdlog, stderr := zerolog.TimeFieldFormat, log.Writer(), os.Stderr
	t.Cleanup(func() {
		zerolog.TimeFieldFormat = timeFormat
		log.SetOutput(stdlog)
		os.Stderr = stderr
		newSyslog = syslog.New
	})
}

// captureStderr sends what InitLogging's logger writes to stderr to a pipe,
// returning its first line.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	os.Stderr = w
	lines := bufio.NewReader(r)
	return func() string {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
}

func TestInitLoggingToStderr(t *testing.T) {
	for _, tc := range []struct {
		name       string
		debug      bool
		structured bool
		level      zerolog.Level
	}{
		{"structured", false, true, zerolog.InfoLevel},
		{"console with debug", true, false, zerolog.DebugLevel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restoreGlobals(t)
			next := captureStderr(t)
			logr := InitLogging(tc.debug, false, tc.structured)
			if logr.GetLevel() != tc.level {
				t.Fatalf("level %s, want %s", logr.GetLevel(), tc.level)
			}

			// Libraries' unstructured log output goes through the logger too.
			log.Print("from a library")
			line := next()
			var record map[string]any
			isJSON := json.Unmarshal([]byte(line), &record) == nil
			if isJSON != tc.structured {
				t.Fatalf("structured %v, but wrote %q", tc.structured, line)
			}
			if !strings.Contains(line, "from a library") {
				t.Fatalf("wrote %q", line)
			}
		})
	}
}

// With syslog on, records go to the system log, tagged glauth.
func TestInitLoggingToSyslog(t *testing.T) {
	restoreGlobals(t)
	path := filepath.Join(t.TempDir(), "log")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	newSyslog = func(p syslog.Priority, tag string) (*syslog.Writer, error) {
		return syslog.Dial("unixgram", path, p, tag)
	}

	logr := InitLogging(false, true, true)
	logr.Warn().Msg("to syslog")

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	if !strings.Contains(got, "glauth") || !strings.Contains(got, "to syslog") {
		t.Fatalf("syslog got %q", got)
	}
}
