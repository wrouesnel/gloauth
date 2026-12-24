package idp

import (
	"context"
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

// zitadel asks GetRefreshTokenInfo before revoking. For a replaced token it must
// name the current one: otherwise zitadel tries the token as an encrypted access
// token, and once in a while decrypting it "works" and gives a junk ID, so the
// revocation silently misses.
func TestRefreshTokenInfoForReplacedToken(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	old := h.signInTo(testApp, "alice").RefreshToken
	current := h.refresh(old).RefreshToken
	user, id, err := h.p.store.GetRefreshTokenInfo(context.Background(), testApp, old)
	if err != nil {
		t.Fatalf("GetRefreshTokenInfo for the replaced token: %v", err)
	}
	if user != "alice" || id != secretKey(current) {
		t.Fatalf("GetRefreshTokenInfo for the replaced token: %q %q, want alice and the current token's key", user, id)
	}
}

// When another application tries to revoke a refresh token, GetRefreshTokenInfo
// names it anyway, so that RevokeToken refuses it for the wrong client. Saying the
// token is unknown sends zitadel to try it as an encrypted access token, which now
// and then "decrypts" to a junk ID and answers 200, so TestRevocation was flaky.
func TestRefreshTokenInfoForAnotherClient(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	refresh := h.signInTo(testApp, "alice").RefreshToken
	_, id, err := h.p.store.GetRefreshTokenInfo(context.Background(), "other.example.test", refresh)
	if err != nil || id != secretKey(refresh) {
		t.Fatalf("GetRefreshTokenInfo for another client: %q %v, want the token's key", id, err)
	}
	if err := h.p.store.RevokeToken(context.Background(), id, "alice", "other.example.test"); err == nil {
		t.Fatal("another client revoked the refresh token")
	}
}
