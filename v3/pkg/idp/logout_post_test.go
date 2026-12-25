package idp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// An application on another site signing the user out by POST, as OpenID Connect
// RP-Initiated Logout allows: browsers leave SameSite=Lax cookies off cross-site
// POSTs, so the provider can't see the browser's session. It sends the browser back
// to itself by GET, a top-level navigation that carries them, to end the session.
func TestEndSessionPostFromAnotherSite(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	tokens := h.signInTo(testApp, "alice")
	form := url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {"https://app.example.test/"}, "state": {"s"}}

	// The cross-site POST, without the browser's cookies.
	req, _ := http.NewRequest(http.MethodPost, h.url("/end_session"), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	noCookies := *h.c
	noCookies.Jar = nil
	resp, err := noCookies.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/end_session" || loc.Query().Encode() != form.Encode() {
		t.Fatalf("cross-site POST to end_session: got %d to %q, want a 303 to end_session by GET with the same parameters", resp.StatusCode, loc)
	}

	// The browser follows it, with its cookies.
	if resp, _ := h.get(loc.String()); resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "https://app.example.test/") {
		t.Fatalf("end_session by GET: got %d to %q, want the post-logout redirect", resp.StatusCode, resp.Header.Get("Location"))
	}
	login, _ := h.startLogin(testApp, testRedirect)
	if resp, _ := h.get(login); resp.StatusCode != http.StatusOK {
		t.Errorf("after signing out, the next sign-in got %d, want the sign-in form: the browser's session outlasted it", resp.StatusCode)
	}
}

func TestEndSessionPostUnparseable(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	req, _ := http.NewRequest(http.MethodPost, h.url("/end_session"), strings.NewReader("id_token_hint=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, body := h.do(req); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "bad form") {
		t.Errorf("unparseable end_session POST: %d %s", resp.StatusCode, body)
	}
}
