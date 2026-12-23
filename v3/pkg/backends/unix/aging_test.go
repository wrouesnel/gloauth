package unix

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// newFilesHandler serves the given account files, on the given day.
func newFilesHandler(t *testing.T, passwd, shadow, group string, day int64) unixHandler {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, passwd, shadow, group)
	log := zerolog.Nop()
	h := NewUnixHandler(
		handler.Backend(config.Backend{BaseDN: "dc=example,dc=com", UnixFilesDir: dir,
			NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}),
		handler.Logger(&log),
		handler.Config(&config.Config{}),
	).(unixHandler)
	h.now = func() time.Time { return time.Unix(day*86400+3600, 0) }
	return h
}

// Shadow's password aging refuses accounts as pam_unix does: one whose password
// must be changed (last change 0, as passwd -e leaves it), or has expired, can't
// bind, since a bind can't change it.
func TestPasswordAging(t *testing.T) {
	const today = 20000
	names := []string{"fresh", "mustchange", "expired", "inactive", "noaging", "nomax"}
	var passwd, group strings.Builder
	for i, name := range names {
		passwd.WriteString(name + ":x:" + strconv.Itoa(2000+i) + ":2000::/home/" + name + ":/bin/sh\n")
	}
	group.WriteString("users:x:2000:\n")
	shadow := "" +
		"fresh:" + hashSHA512 + ":19990:0:90:7:::\n" + // changed 10 days ago, lasts 90
		"mustchange:" + hashSHA512 + ":0:0:99999:7:::\n" + // passwd -e
		"expired:" + hashSHA512 + ":19800:0:90:7:::\n" + // ran out 110 days after 90
		"inactive:" + hashSHA512 + ":19800:0:90:7:14::\n" + // and past its inactive days
		"noaging:" + hashSHA512 + "::::::\n" + // aging turned off
		"nomax:" + hashSHA512 + ":19000:0::7:::\n" // no maximum age
	h := newFilesHandler(t, passwd.String(), shadow, group.String(), today)
	for name, disabled := range map[string]bool{"fresh": false, "mustchange": true, "expired": true,
		"inactive": true, "noaging": false, "nomax": false} {
		found, u, err := h.FindUser(context.Background(), name, false)
		if err != nil || !found {
			t.Fatalf("%s not found: %v", name, err)
		}
		if u.Disabled != disabled {
			t.Errorf("%s: disabled = %v, want %v", name, u.Disabled, disabled)
		}
	}
}

// Bind DNs are lowercased before they reach the backend, so a user whose name has
// capitals is found whatever its case.
func TestCapitalisedNames(t *testing.T) {
	passwd := testPasswd + "Dave:x:1003:1003::/home/dave:/bin/sh\nEve:x:1004:1004::/home/eve:/bin/sh\neve:x:1005:1005::/home/eve2:/bin/sh\n"
	shadow := testShadow + "Dave:" + hashSHA512 + ":19990:0:99999:7:::\nEve:" + hashSHA512 + ":19990:0:99999:7:::\neve:" + hashSHA512 + ":19990:0:99999:7:::\n"
	h := newFilesHandler(t, passwd, shadow, testGroup, 20000)
	found, u, err := h.FindUser(context.Background(), "dave", false)
	if err != nil || !found || u.Name != "Dave" {
		t.Fatalf("dave: found=%v %+v %v, want Dave", found, u.Name, err)
	}
	// An exact match wins over another case.
	if _, u, _ := h.FindUser(context.Background(), "eve", false); u.UIDNumber != 1005 {
		t.Errorf("eve: got uid %d, want 1005", u.UIDNumber)
	}
	// Two accounts matching in another case are ambiguous, so neither is found.
	if found, _, _ := h.FindUser(context.Background(), "EVE", false); found {
		t.Error("EVE, matching both Eve and eve, was found")
	}
}
