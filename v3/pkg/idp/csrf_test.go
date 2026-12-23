package idp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// postWith posts a form with extra headers and cookies, as another site might
// make a browser send it.
func (h *harness) postWith(path string, form url.Values, header http.Header, cookies ...*http.Cookie) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.url(path), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range header {
		req.Header[k] = v
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, _ := h.do(req)
	return resp
}

// csrfPair visits the admin sign-in page in a browser of the attacker's own, and
// returns the CSRF cookie and token it was given.
func (h *harness) csrfPair() (cookie, token string) {
	h.t.Helper()
	attacker := h.browser()
	_, body := attacker.get("/login?next=%2Fadmin")
	m := csrfPattern.FindStringSubmatch(body)
	if m == nil {
		h.t.Fatalf("no CSRF token in %s", body)
	}
	u, _ := url.Parse(h.srv.URL + "/")
	for _, c := range attacker.c.Jar.Cookies(u) {
		if c.Name == csrfCookie {
			cookie = c.Value
		}
	}
	return cookie, m[1]
}

// Another host under the domain is the same site, so the browser sends it the
// admin's cookies, and it can set cookies for the provider too. Admin forms posted
// from it must be refused.
func TestAdminCSRFFromSiblingHost(t *testing.T) {
	block := url.Values{"client": {testApp}, "for": {"1h"}}
	blocked := func(h *harness) bool {
		_, ok := h.p.settings.Load().blocked(testApp, timeNow())
		return ok
	}

	t.Run("cross-origin post", func(t *testing.T) {
		h := newHarness(t, adminConfig(t))
		h.adminSignIn("alice")
		u, _ := url.Parse(h.srv.URL + "/")
		form := url.Values{"client": block["client"], "for": block["for"]}
		for _, c := range h.c.Jar.Cookies(u) {
			if c.Name == csrfCookie {
				form.Set("csrf", c.Value)
			}
		}
		h.postWith("/admin/apps/block", form, http.Header{"Origin": {"https://evil.example.test"}, "Sec-Fetch-Site": {"same-site"}})
		if blocked(h) {
			t.Fatal("an admin form posted from another host was accepted")
		}
	})
	t.Run("planted CSRF cookie", func(t *testing.T) {
		h := newHarness(t, adminConfig(t))
		h.adminSignIn("alice")
		cookie, token := h.csrfPair()
		form := url.Values{"client": block["client"], "for": block["for"], "csrf": {token}}
		// A cookie set with Domain= by the other host is sent before the provider's own.
		h.postWith("/admin/apps/block", form, nil, &http.Cookie{Name: csrfCookie, Value: cookie})
		if blocked(h) {
			t.Fatal("an admin form with a planted CSRF cookie was accepted")
		}
	})
	t.Run("empty CSRF token", func(t *testing.T) {
		h := newHarness(t, adminConfig(t))
		h.adminSignIn("alice")
		form := url.Values{"client": block["client"], "for": block["for"], "csrf": {""}}
		h.postWith("/admin/apps/block", form, nil, &http.Cookie{Name: csrfCookie, Value: ""})
		if blocked(h) {
			t.Fatal("an admin form with an empty CSRF token was accepted")
		}
	})
}
