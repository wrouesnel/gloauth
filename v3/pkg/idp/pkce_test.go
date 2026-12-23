package idp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// authorizeWithoutPKCE is an authorize request without a code challenge.
func authorizeWithoutPKCE(clientID, redirect string) string {
	q := url.Values{"client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"the-state"}}
	return "/authorize?" + q.Encode()
}

// An application without a secret can't keep a code to itself, so it must use
// PKCE: then a code that leaks, through logs or the app's own pages, can't be
// redeemed by whoever finds it.
func TestPKCERequiredWithoutSecret(t *testing.T) {
	h := newHarness(t, config.OIDC{Clients: []config.OIDCClient{{ID: "fixed.example.test", Secret: "s3cret"}}})

	resp, _ := h.get(authorizeWithoutPKCE(testApp, testRedirect))
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if strings.HasPrefix(loc.Path, "/login") || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("a secretless app without PKCE: %d to %q, want an invalid_request error", resp.StatusCode, loc)
	}

	// An application with a secret may still leave PKCE out.
	resp, _ = h.get(authorizeWithoutPKCE("fixed.example.test", "https://fixed.example.test/cb"))
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login?") {
		t.Fatalf("an app with a secret without PKCE: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	app := h.followToApp(h.submitLogin(resp.Header.Get("Location"), "alice", "correct horse"))
	status, _ := h.token(url.Values{"grant_type": {"authorization_code"}, "code": {app.Query().Get("code")},
		"redirect_uri": {"https://fixed.example.test/cb"}, "client_id": {"fixed.example.test"}, "client_secret": {"s3cret"}})
	if status != http.StatusOK {
		t.Fatalf("an app with a secret exchanging a code without PKCE: %d", status)
	}
}

// With derived secrets, every application has a secret, so PKCE stays optional.
func TestPKCEOptionalWithDerivedSecrets(t *testing.T) {
	h := newHarness(t, config.OIDC{ClientSecrets: secretsDerived, StateDir: t.TempDir()})
	resp, _ := h.get(authorizeWithoutPKCE(testApp, testRedirect))
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/login?") {
		t.Fatalf("derived secrets, no PKCE: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
