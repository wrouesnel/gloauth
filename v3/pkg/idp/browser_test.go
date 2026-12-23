package idp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// callbackCode fetches an auth request's callback and returns the code it sends to
// the application, if any.
func (h *harness) callbackCode(loginPath string) string {
	h.t.Helper()
	id, _ := url.Parse(loginPath)
	resp, _ := h.get("/authorize/callback?id=" + url.QueryEscape(id.Query().Get("id")))
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Host != testApp {
		return ""
	}
	return loc.Query().Get("code")
}

func TestAuthRequestBoundToBrowser(t *testing.T) {
	attacker := newHarness(t, config.OIDC{})
	victim := attacker.browser()

	// The attacker starts a sign-in and sends the victim its link. Signing in there
	// mustn't complete the attacker's request...
	login, _ := attacker.startLogin(testApp, testRedirect)
	resp, body := victim.get(login)
	if resp.StatusCode == http.StatusOK && strings.Contains(body, `name="password"`) {
		victim.submitLogin(login, "alice", "correct horse")
	}
	// ...so the attacker can't collect a code for it.
	if code := attacker.callbackCode(login); code != "" {
		if status, tr := attacker.exchange(testApp, "", code); status == http.StatusOK {
			t.Fatalf("attacker got the victim's tokens: sub=%v", attacker.claims(tr.IDToken)["sub"])
		}
		t.Fatal("attacker collected a code for a sign-in in another browser")
	}

	// Nor when the victim is already signed in, so the link would finish at once.
	app := victim.followToApp(victim.submitLogin(victim.mustStartLogin(), "alice", "correct horse"))
	if app.Query().Get("code") == "" {
		t.Fatalf("victim's own sign-in: %s", app)
	}
	login, _ = attacker.startLogin(testApp, testRedirect)
	if resp, _ := victim.get(login); resp.StatusCode == http.StatusFound {
		t.Fatalf("a signed-in victim's browser completed the attacker's sign-in, redirecting to %q", resp.Header.Get("Location"))
	}
	if attacker.callbackCode(login) != "" {
		t.Fatal("attacker collected a code for a signed-in victim")
	}
}

func TestAuthCallbackSingleUse(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	login := h.mustStartLogin()
	if app := h.followToApp(h.submitLogin(login, "alice", "correct horse")); app.Query().Get("code") == "" {
		t.Fatalf("sign-in: %s", app)
	}
	if h.callbackCode(login) != "" {
		t.Fatal("the callback issued a second code for one sign-in")
	}
}

func (h *harness) mustStartLogin() string {
	h.t.Helper()
	login, _ := h.startLogin(testApp, testRedirect)
	return login
}
