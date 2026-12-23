package idp

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// slowAuth is an Authenticator that takes a while, counting the passwords it checks.
type slowAuth struct {
	fakeAuth
	checked atomic.Int32
}

func (s *slowAuth) Authenticate(ctx context.Context, username, password string) (*Identity, error) {
	s.checked.Add(1)
	time.Sleep(100 * time.Millisecond)
	return s.fakeAuth.Authenticate(ctx, username, password)
}

// Guesses sent at the same time count towards the limit as they start, not only as
// they fail, so they can't all be let through together.
func TestThrottleConcurrentGuesses(t *testing.T) {
	auth := &slowAuth{fakeAuth: users}
	h := newHarnessWith(t, config.OIDC{}, auth)
	login := h.mustStartLogin()
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.submitLogin(login, "alice", "wrong")
		}()
	}
	wg.Wait()
	if n := auth.checked.Load(); n > throttleFailures {
		t.Fatalf("%d concurrent guesses had their passwords checked, want at most %d", n, throttleFailures)
	}
}

// Failures count against a user name whatever its case.
func TestThrottleUsernameCase(t *testing.T) {
	auth := &slowAuth{fakeAuth: users}
	h := newHarnessWith(t, config.OIDC{}, auth)
	login := h.mustStartLogin()
	for _, name := range []string{"alice", "Alice", "ALICE", "aLice", "alIce", "aliCe", "alicE", "ALice"} {
		h.submitLogin(login, name, "wrong")
	}
	if n := auth.checked.Load(); n > throttleFailures {
		t.Fatalf("%d guesses in different cases had their passwords checked, want at most %d", n, throttleFailures)
	}
}
