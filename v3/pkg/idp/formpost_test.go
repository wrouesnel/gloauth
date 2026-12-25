package idp

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

var onloadPattern = regexp.MustCompile(`onload="([^"]*)"`)

// An application that asks for response_mode=form_post gets the code by a page
// that posts it on load, from an inline handler the page's Content-Security-Policy
// must allow: browsers block it otherwise, and the user is left on a blank page.
func TestFormPostAllowedByCSP(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	resp, _ := h.get(authorizeURL(testApp, testRedirect, url.Values{"response_mode": {"form_post"}}))
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	resp = h.submitLogin(resp.Header.Get("Location"), "alice", "correct horse")
	var body string
	for i := 0; resp.StatusCode == http.StatusFound && i < 5; i++ {
		resp, body = h.get(resp.Header.Get("Location"))
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `action="`+testRedirect+`"`) {
		t.Fatalf("want the page posting to the application, got %d %s", resp.StatusCode, body)
	}
	m := onloadPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no onload handler in %s", body)
	}
	sum := sha256.Sum256([]byte(m[1]))
	hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	csp := resp.Header.Get("Content-Security-Policy")
	var scripts string
	for _, d := range strings.Split(csp, ";") {
		if f := strings.Fields(d); len(f) > 0 && f[0] == "script-src" {
			scripts = d
		}
	}
	if !strings.Contains(scripts, "'unsafe-hashes'") || !strings.Contains(scripts, hash) {
		t.Errorf("Content-Security-Policy %q blocks the page's onload=%q (needs script-src 'unsafe-hashes' %s)", csp, m[1], hash)
	}
}
