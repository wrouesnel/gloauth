package unix

import (
	"strings"
	"testing"
	"time"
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
