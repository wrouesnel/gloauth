package idp

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// cookies returns the browser's cookies for the provider by name.
func (h *harness) cookies() map[string]string {
	u, _ := url.Parse(h.srv.URL + "/")
	found := map[string]string{}
	for _, c := range h.c.Jar.Cookies(u) {
		found[c.Name] = c.Value
	}
	return found
}

// A browser signed in before gloauth was renamed keeps its session.
func TestLegacySessionCookie(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	h.signInTo(testApp, "alice")
	value := h.cookies()[sessionCookie]
	if value == "" {
		t.Fatal("no session cookie after signing in")
	}

	old := h.browser()
	u, _ := url.Parse(h.srv.URL + "/")
	old.c.Jar.SetCookies(u, []*http.Cookie{{Name: legacySessionCookie, Value: value, Path: "/"}})
	login, _ := old.startLogin(testApp, testRedirect)
	if resp, body := old.get(login); resp.StatusCode != http.StatusFound {
		t.Fatalf("signing in with the old cookie: got %d %s, want straight through", resp.StatusCode, body)
	}

	// Signing in again moves the session to the new name.
	resp, _ := old.get(authorizeURL(testApp, testRedirect, url.Values{"prompt": {"login"}}))
	old.followToApp(old.submitLogin(resp.Header.Get("Location"), "alice", "correct horse"))
	cookies := old.cookies()
	if _, ok := cookies[legacySessionCookie]; ok || cookies[sessionCookie] != value {
		t.Fatalf("cookies after signing in again: %v, want the same session under %s only", cookies, sessionCookie)
	}

	// Signing out ends a session held under the old name.
	other := h.browser()
	other.c.Jar.SetCookies(u, []*http.Cookie{{Name: legacySessionCookie, Value: value, Path: "/"}})
	other.get("/logout")
	if _, ok := other.cookies()[legacySessionCookie]; ok {
		t.Fatal("old session cookie kept after signing out")
	}
	if s := h.p.store.session(value, timeNow()); s != nil {
		t.Fatal("session survived signing out with the old cookie")
	}
}
