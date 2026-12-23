package unix

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// A very long password is refused before hashing: SHA-crypt's cost grows with the
// square of the password's length, so one bind could otherwise take minutes.
func TestLongPasswordRefusedQuickly(t *testing.T) {
	long := strings.Repeat("x", 48<<10)
	for name, hash := range map[string]string{"sha512": hashSHA512, "sha256": hashSHA256, "md5": hashMD5} {
		start := time.Now()
		err := verifyPassword(hash, long)
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Errorf("%s: a %d-byte password took %v to check", name, len(long), took.Round(time.Millisecond))
		}
		if err == nil {
			t.Errorf("%s: a long password was accepted", name)
		}
	}
	// Passwords up to the limit still work.
	if err := verifyPassword(hashSHA512, strings.Repeat("y", maxPasswordLength)); err == nil {
		t.Error("a wrong password at the limit was accepted")
	}
}

// Without minUIDNumber, root and the other system accounts aren't served, so they
// can't be bound as or guessed at.
func TestSystemAccountsHiddenByDefault(t *testing.T) {
	h, _ := newTestHandler(t, config.Backend{})
	for name, want := range map[string]bool{"root": false, "daemon": false, "alice": true} {
		if found, _, _ := h.FindUser(context.Background(), name, false); found != want {
			t.Errorf("FindUser(%s) found = %v, want %v", name, found, want)
		}
	}
	// minUIDNumber = -1 serves every account.
	h, _ = newTestHandler(t, config.Backend{MinUIDNumber: -1})
	if found, _, _ := h.FindUser(context.Background(), "root", false); !found {
		t.Error("root isn't served with minUIDNumber = -1")
	}
}

// Lines longer than bufio.Scanner's default 64 KB, as a group with thousands of
// members has, are read.
func TestLongLines(t *testing.T) {
	members := make([]string, 8000)
	for i := range members {
		members[i] = "member" + strconv.Itoa(i)
	}
	group := testGroup + "big:x:3000:alice," + strings.Join(members, ",") + "\n"
	h := newFilesHandler(t, testPasswd, testShadow, group, 20000)
	found, u, err := h.FindUser(context.Background(), "alice", false)
	if err != nil || !found {
		t.Fatalf("alice with a %d-byte group line: found=%v %v", len(group), found, err)
	}
	if !slices.Contains(u.OtherGroups, 3000) {
		t.Errorf("alice's groups %v don't include the big group", u.OtherGroups)
	}
}

// When the account files change but can't be read, the last copy isn't served if
// shadow has changed, since it may have locked an account.
func TestChangedShadowNotServedStale(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h := newFilesHandler(t, testPasswd, testShadow, testGroup, 20000)
	h.files = newAccountFiles(dir)
	if _, u, _ := h.FindUser(context.Background(), "alice", false); u.Disabled {
		t.Fatal("alice disabled to start with")
	}
	// Lock alice, and leave passwd unreadable.
	writeFiles(t, dir, testPasswd, strings.Replace(testShadow, "alice:", "alice:!", 1), testGroup)
	if err := os.Chmod(filepath.Join(dir, "passwd"), 0); err != nil {
		t.Fatal(err)
	}
	if found, u, _ := h.FindUser(context.Background(), "alice", false); found && !u.Disabled {
		t.Fatal("alice, locked in a shadow that couldn't be read with passwd, is still served unlocked")
	}
}
