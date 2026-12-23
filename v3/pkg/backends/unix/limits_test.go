package unix

import (
	"context"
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
