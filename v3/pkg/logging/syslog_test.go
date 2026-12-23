//go:build !windows

package logging

import (
	"errors"
	"log/syslog"
	"testing"
)

// Messages sent to syslog keep the tag they had before the rename, so that log
// filters and fail2ban rules matching "glauth" keep working.
func TestSyslogTag(t *testing.T) {
	var tag string
	newSyslog = func(_ syslog.Priority, t string) (*syslog.Writer, error) {
		tag = t
		return nil, errors.New("no syslog in tests")
	}
	t.Cleanup(func() { newSyslog = syslog.New })
	InitLogging(false, true, true)
	if tag != "glauth" {
		t.Fatalf("syslog tag %q, want glauth", tag)
	}
}
