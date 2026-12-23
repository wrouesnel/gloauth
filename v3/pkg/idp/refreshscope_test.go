package idp

import (
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// Asking for fewer scopes on one refresh narrows only the tokens it issues: the
// sign-in keeps what the user agreed to.
func TestRefreshNarrowedScopes(t *testing.T) {
	h := newHarnessWith(t, config.OIDC{}, newDirectory())
	tokens := h.signInTo(testApp, "alice")
	status, narrow := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
		"client_id": {testApp}, "scope": {"openid"}})
	if status != http.StatusOK {
		t.Fatalf("narrowed refresh: %d %+v", status, narrow)
	}
	status, full := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {narrow.RefreshToken},
		"client_id": {testApp}, "scope": {"openid profile email groups offline_access"}})
	if status != http.StatusOK {
		t.Fatalf("refreshing with the original scopes after a narrowed refresh: %d %+v", status, full)
	}
}

// Two refreshes of one token at the same time, as a retry for a lost reply can be,
// leave one live token. Run with -race, it
// also shows the stored token isn't changed while zitadel reads it.
func TestConcurrentRefresh(t *testing.T) {
	h := newHarnessWith(t, config.OIDC{}, newDirectory())
	tokens := h.signInTo(testApp, "alice")
	var wg sync.WaitGroup
	for _, scope := range []string{"", "openid"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {testApp}}
			if scope != "" {
				form.Set("scope", scope)
			}
			h.token(form)
		}()
	}
	wg.Wait()
	h.p.store.mu.Lock()
	defer h.p.store.mu.Unlock()
	if n := len(h.p.store.refreshTokens); n != 1 {
		t.Fatalf("%d live refresh tokens after concurrent refreshes, want 1", n)
	}
}
