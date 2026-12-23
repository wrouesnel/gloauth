package idp

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// revoke revokes a token issued to testApp, as RFC 7009 describes.
func (h *harness) revoke(token, hint string) {
	h.t.Helper()
	form := url.Values{"token": {token}, "client_id": {testApp}, "client_secret": {"anything"}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	if resp, body := h.post("/revoke", form); resp.StatusCode != http.StatusOK {
		h.t.Fatalf("revoke: %d %s", resp.StatusCode, body)
	}
}

func TestRevokeRefreshToken(t *testing.T) {
	for _, hint := range []string{"", "refresh_token"} {
		t.Run("hint="+hint, func(t *testing.T) {
			h := newHarness(t, config.OIDC{})
			tokens := h.signInTo(testApp, "alice")
			h.revoke(tokens.RefreshToken, hint)
			if status, _ := h.refreshError(tokens.RefreshToken); status == http.StatusOK {
				t.Fatal("a revoked refresh token still refreshes")
			}
		})
	}
}

// Revoking a refresh token that was just replaced, while it still works for lost
// replies, ends the sign-in, rather than leaving its replacement working.
func TestRevokeRetiredRefreshToken(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	old := h.signInTo(testApp, "alice").RefreshToken
	current := h.refresh(old).RefreshToken
	h.revoke(old, "refresh_token")
	if status, _ := h.refreshError(current); status == http.StatusOK {
		t.Fatal("revoking the replaced refresh token left its replacement working")
	}
}
