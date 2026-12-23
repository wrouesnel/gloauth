package idp

import (
	"net/url"
	"sync"
	"testing"
)

// The admin page reads the signed-in session while the same user signing in again
// renews it. Run with -race, this shows whether the session is read without the
// storage lock.
func TestSessionReadWhileRenewed(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.adminSignIn("alice")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cookie, _ := h.cookie(sessionCookie)
		user := users["alice"]
		for i := 0; i < 50; i++ {
			h.p.store.renewSession(cookie, &user, timeNow())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			h.get("/admin")
		}
	}()
	wg.Wait()
}

// cookie returns the browser's cookie with this name.
func (h *harness) cookie(name string) (string, bool) {
	u, _ := url.Parse(h.srv.URL + "/")
	for _, c := range h.c.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value, true
		}
	}
	return "", false
}
