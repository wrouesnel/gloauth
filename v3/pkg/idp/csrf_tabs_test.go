package idp

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// A sign-in form left open in one tab still works after the user signs in from
// another.
func TestSignInFormOpenInTwoTabs(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	first, _ := h.startLogin(testApp, testRedirect)
	second, _ := h.startLogin("other.example.test", "https://other.example.test/cb")
	_, page := h.get(second)
	m := csrfPattern.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no CSRF token in %s", page)
	}
	if resp := h.submitLogin(first, "alice", "correct horse"); resp.StatusCode != http.StatusFound {
		t.Fatalf("signing in from the first tab: %d", resp.StatusCode)
	}
	id, _ := url.Parse(second)
	resp, body := h.formPost("/login", url.Values{
		"id": {id.Query().Get("id")}, "csrf": {m[1]}, "username": {"alice"}, "password": {"correct horse"},
	})
	if resp.StatusCode != http.StatusFound {
		t.Errorf("the second tab's form: got %d, want a redirect to the application: %s", resp.StatusCode, body)
	}
}

// Browsers send SameSite=Strict cookies on no navigation from another site, so a
// Strict CSRF cookie would be missing when an application on another trusted
// domain sends the browser to sign in. The sign-in page would then set a new one,
// and every other sign-in form open in the browser would expire.
func TestCSRFCookieSentFromOtherSites(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	login, _ := h.startLogin(testApp, testRedirect)
	resp, _ := h.get(login)
	for _, c := range resp.Cookies() {
		if c.Name == csrfCookie && c.SameSite != http.SameSiteLaxMode {
			t.Errorf("the CSRF cookie is SameSite=%v, want Lax", c.SameSite)
		}
	}
}
