package idp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// A configured application may receive codes at an http redirect URI it lists,
// as for one on an internal network; an implicit one may not.
func TestHTTPRedirectForConfiguredApp(t *testing.T) {
	const legacy = "http://legacy.example.test/cb"
	h := newHarness(t, config.OIDC{Clients: []config.OIDCClient{{ID: "legacy", RedirectURIs: []string{legacy}}}})
	resp, _ := h.get(authorizeURL("legacy", legacy, nil))
	login := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(login, "/login?id=") {
		t.Fatalf("authorize with a listed http redirect: %d to %q", resp.StatusCode, login)
	}
	if app := h.followToApp(h.submitLogin(login, "alice", "correct horse")); app.String() == "" || app.Query().Get("code") == "" || app.Scheme != "http" {
		t.Fatalf("sent to %s", app)
	}

	resp, _ = h.get(authorizeURL(testApp, "http://app.example.test/cb", nil))
	if strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatal("an implicit client may use an http redirect")
	}
}
