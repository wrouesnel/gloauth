package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// brokenAuth can't check passwords, as when the directory is down.
type brokenAuth struct{}

func (brokenAuth) Authenticate(context.Context, string, string) (*Identity, error) {
	return nil, errors.New("connection refused")
}

func TestLoginDirectoryDown(t *testing.T) {
	h := newHarnessWith(t, config.OIDC{}, brokenAuth{})
	login, _ := h.startLogin(testApp, testRedirect)
	resp := h.submitLogin(login, "alice", "correct horse")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("signing in with the directory down: %d", resp.StatusCode)
	}
	// It isn't counted as a wrong password.
	if len(h.p.throttle.failures) != 0 {
		t.Fatalf("failures recorded: %v", h.p.throttle.failures)
	}
}

// Sign-in forms that can't be for anything are refused.
func TestLoginBadRequests(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	csrf := func() string {
		_, body := h.get("/login?next=%2Fadmin")
		return csrfPattern.FindStringSubmatch(body)[1]
	}
	if resp, body := h.get("/login?id=no-such-request"); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Sign-in expired") {
		t.Errorf("sign-in page for no request: %d", resp.StatusCode)
	}
	for name, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"no such request": {url.Values{"id": {"no-such-request"}, "username": {"alice"}, "password": {"correct horse"}}, "Sign-in expired"},
		"another site":    {url.Values{"next": {"https://evil.example.org/"}, "username": {"alice"}, "password": {"correct horse"}}, "Nothing to sign in to"},
	} {
		tc.form.Set("csrf", csrf())
		if resp, body := h.post("/login", tc.form); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d, want a page saying %q", name, resp.StatusCode, tc.want)
		}
	}
	if len(h.p.store.listSessions(timeNow())) != 0 {
		t.Fatal("a refused form signed someone in")
	}
}

// Forms are only taken from the provider's own pages, and must parse.
func TestLoginFormRefused(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	form := url.Values{"next": {"/admin"}, "username": {"alice"}, "password": {"correct horse"}}
	for name, header := range map[string]http.Header{
		"other origin":    {"Origin": {"https://evil.example.org"}},
		"same site":       {"Sec-Fetch-Site": {"same-site"}},
		"cross site":      {"Sec-Fetch-Site": {"cross-site"}},
		"our origin, but": {"Origin": {testIssuer}, "Sec-Fetch-Site": {"same-site"}},
	} {
		if resp := h.postWith("/login", form, header); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}

	req, _ := http.NewRequest(http.MethodPost, h.url("/login"), strings.NewReader("next=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, body := h.do(req); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "bad form") {
		t.Errorf("unparseable form: %d %s", resp.StatusCode, body)
	}
	// The OIDC endpoints read redirect URIs from forms too.
	req, _ = http.NewRequest(http.MethodPost, h.url("/oauth/token"), strings.NewReader("redirect_uri=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, body := h.do(req); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "bad form") {
		t.Errorf("unparseable token request: %d %s", resp.StatusCode, body)
	}
}

// An application that stops being trusted while a user signs in to it can't
// complete the sign-in.
func TestLoginAppNoLongerTrusted(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	h.adminSignIn("alice")
	h.adminPost("/admin/settings", url.Values{"trustedDomains": {"lab.example.org"}})
	user := h.browser()
	login, _ := user.startLogin("wiki.lab.example.org", "https://wiki.lab.example.org/cb")
	h.adminPost("/admin/settings", url.Values{"trustedDomains": {""}})
	if resp, body := user.get(login); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Unknown application") {
		t.Fatalf("signing in to an app no longer trusted: %d", resp.StatusCode)
	}
}

func TestLoginRequestExpires(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	login, _ := h.startLogin(testApp, testRedirect)
	h.p.store.mu.Lock()
	for _, r := range h.p.store.authRequests {
		r.created = r.created.Add(-authRequestLifetime - time.Second)
	}
	h.p.store.mu.Unlock()
	if resp, body := h.get(login); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Sign-in expired") {
		t.Fatalf("an old sign-in link: %d", resp.StatusCode)
	}
}

// A session that ends while it's being used to sign in to an application, as when
// an admin ends it, doesn't complete the sign-in.
func TestFinishWithEndedSession(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	login, _ := h.startLogin(testApp, testRedirect)
	id, _ := url.Parse(login)
	req, err := h.p.store.authRequest(id.Query().Get("id"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := h.p.lookupClient(testApp)
	if err != nil {
		t.Fatal(err)
	}
	user := users["alice"]
	sess, _ := h.p.store.newSession(&user, time.Now(), "", "")
	h.p.store.endSessions(func(*session) bool { return true })

	w := httptest.NewRecorder()
	h.p.finish(w, httptest.NewRequest(http.MethodGet, login, nil), req, c, sess)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Sign-in expired") {
		t.Fatalf("finishing with an ended session: %d", w.Code)
	}
	if err := h.p.store.completeAuthRequest("no-such-request", sess, time.Now()); !errors.Is(err, errNotFound) {
		t.Fatalf("completing no request: %v", err)
	}
	h.p.store.mu.Lock()
	defer h.p.store.mu.Unlock()
	if req.user != nil {
		t.Fatal("the request was completed")
	}
}

func TestClientAddress(t *testing.T) {
	for _, tc := range []struct {
		remote, forwarded, want string
	}{
		{"192.0.2.1:5555", "", "192.0.2.1"},
		{"192.0.2.1:5555", "203.0.113.5, 10.0.0.1", "203.0.113.5"},
		{"192.0.2.1:5555", " 203.0.113.6 ", "203.0.113.6"},
		{"@", "", "@"}, // a Unix socket, with no port
	} {
		r := httptest.NewRequest(http.MethodGet, "/login", nil)
		r.RemoteAddr = tc.remote
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if got := clientAddress(r); got != tc.want {
			t.Errorf("%q forwarded for %q: got %q, want %q", tc.remote, tc.forwarded, got, tc.want)
		}
	}
}

// Which forms the provider takes, by the headers the browser sent with them.
func TestSameOrigin(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	for name, tc := range map[string]struct {
		origin, site string
		want         bool
	}{
		"no headers":              {"", "", true},
		"our origin":              {testIssuer, "same-origin", true},
		"hidden origin":           {"null", "same-origin", true},
		"hidden origin, old":      {"null", "", true},
		"hidden origin, typed":    {"null", "none", true},
		"hidden origin, sibling":  {"null", "same-site", false},
		"hidden origin, cross":    {"null", "cross-site", false},
		"other origin":            {"https://evil.example.org", "", false},
		"other origin, says same": {"https://evil.example.org", "same-origin", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.site != "" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
		}
		if got := h.p.sameOrigin(r); got != tc.want {
			t.Errorf("%s: sameOrigin = %v, want %v", name, got, tc.want)
		}
	}
}

// Browsers serialize the Origin in lower case and without the scheme's default
// port, however the issuer is written in the config.
func TestSameOriginIssuerSpelling(t *testing.T) {
	for _, issuer := range []string{"https://Auth.Example.test", "https://auth.example.test:443", "HTTPS://AUTH.EXAMPLE.TEST/"} {
		p, err := New(config.OIDC{Domain: "example.test", Issuer: issuer, StateDir: t.TempDir()}, users, zerolog.Nop())
		if err != nil {
			t.Fatalf("%s: %v", issuer, err)
		}
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		r.Header.Set("Origin", "https://auth.example.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if !p.sameOrigin(r) {
			t.Errorf("issuer %s: the browser's Origin was refused", issuer)
		}
		p.Close()
	}
	p, err := New(config.OIDC{Domain: "example.test", Issuer: "http://auth.example.test:80", StateDir: t.TempDir()}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r := httptest.NewRequest(http.MethodPost, "/login", nil)
	r.Header.Set("Origin", "http://auth.example.test")
	if !p.sameOrigin(r) {
		t.Error("issuer http://auth.example.test:80: the browser's Origin was refused")
	}
}

func TestBrowserOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Auth.Example.test/":     "https://auth.example.test",
		"https://auth.example.test:443":  "https://auth.example.test",
		"https://auth.example.test:8443": "https://auth.example.test:8443",
		"http://auth.example.test:80":    "http://auth.example.test",
		"http://auth.example.test:443":   "http://auth.example.test:443",
		"http://[::1]:8080/sso":          "http://[::1]:8080",
	} {
		u, _ := url.Parse(in)
		if got := browserOrigin(u); got != want {
			t.Errorf("browserOrigin(%s) = %s, want %s", in, got, want)
		}
	}
}
