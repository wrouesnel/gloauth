package idp

import (
	"strings"
	"sync"
	"time"
)

const (
	throttleFailures = 5
	throttleWindow   = 5 * time.Minute
)

// throttle slows password guessing: after throttleFailures failed sign-ins for a
// user name within throttleWindow, further attempts for it are refused until the
// window has passed. Attempts count from when they start, so that guesses sent
// together can't all be let through. It is keyed by user name because, behind a
// reverse proxy, the client's address isn't known.
type throttle struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	checking map[string]int // attempts started and not yet finished
}

func newThrottle() *throttle {
	return &throttle{failures: map[string][]time.Time{}, checking: map[string]int{}}
}

func (t *throttle) recent(user string, now time.Time) []time.Time {
	var kept []time.Time
	for _, at := range t.failures[user] {
		if now.Sub(at) < throttleWindow {
			kept = append(kept, at)
		}
	}
	return kept
}

// start begins a sign-in attempt for user, or reports that it may not be tried
// now. Every attempt started must be finished.
func (t *throttle) start(user string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	user = strings.ToLower(user)
	if len(t.recent(user, now))+t.checking[user] >= throttleFailures {
		return false
	}
	t.checking[user]++
	return true
}

// finish ends an attempt start allowed, recording whether the password was wrong.
func (t *throttle) finish(user string, wrong bool, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	user = strings.ToLower(user)
	if t.checking[user]--; t.checking[user] <= 0 {
		delete(t.checking, user)
	}
	if wrong {
		t.failures[user] = append(t.recent(user, now), now)
	}
}

// succeeded forgets a user's failures once they sign in.
func (t *throttle) succeeded(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, strings.ToLower(user))
}

func (t *throttle) expire(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for user := range t.failures {
		if kept := t.recent(user, now); len(kept) > 0 {
			t.failures[user] = kept
		} else {
			delete(t.failures, user)
		}
	}
}
