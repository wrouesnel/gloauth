package idp

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// Client IDs differing only in case name the same application, so an admin's
// limits on one can't be got round with another.
func TestClientIDCase(t *testing.T) {
	h := newHarness(t, config.OIDC{Clients: []config.OIDCClient{
		{ID: testApp, Groups: []string{"admins"}, Secret: "s3cret"},
		{ID: "Wiki.Example.Test", Groups: []string{"admins"}},
	}})
	for _, tc := range []struct{ clientID, redirect string }{
		{"APP.example.test", testRedirect},
		{"App.Example.Test", testRedirect},
		{"wiki.example.test", "https://wiki.example.test/cb"},
	} {
		h.c.Jar = h.browser().c.Jar
		resp, _ := h.get(authorizeURL(tc.clientID, tc.redirect, nil))
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login?") {
			continue // refused outright
		}
		resp = h.submitLogin(resp.Header.Get("Location"), "bob", "correct horse")
		if resp.StatusCode == http.StatusFound {
			t.Errorf("client %q: bob, not an admin, was signed in", tc.clientID)
		}
	}
}

func TestBlockedClientIDCase(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	s := *h.p.settings.Load()
	s.blocks = map[string]block{testApp: {Client: testApp, At: time.Now()}}
	h.p.settings.Store(&s)
	resp, _ := h.get(authorizeURL("APP.example.test", testRedirect, nil))
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), "/login?") {
		if resp, _ := h.get(resp.Header.Get("Location")); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("a blocked application's ID in capitals: sign-in page %d, want 403", resp.StatusCode)
		}
	}
}
