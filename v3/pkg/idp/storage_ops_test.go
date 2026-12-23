package idp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// codeFor signs alice in to testApp with these scopes and returns the code the
// application gets.
func (h *harness) codeFor(scope string) string {
	h.t.Helper()
	resp, _ := h.get(authorizeURL(testApp, testRedirect, url.Values{"scope": {scope}}))
	login := resp.Header.Get("Location")
	if resp, _ := h.get(login); resp.StatusCode == http.StatusOK {
		resp = h.submitLogin(login, "alice", "correct horse")
		return h.followToApp(resp).Query().Get("code")
	}
	return h.followToApp(h.getResp(login)).Query().Get("code")
}

// Without offline_access, an application gets an access token but no refresh
// token, which ends with the session.
func TestSignInWithoutRefreshToken(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	status, tokens := h.exchange(testApp, "", h.codeFor("openid profile"))
	if status != http.StatusOK || tokens.AccessToken == "" || tokens.RefreshToken != "" {
		t.Fatalf("exchange: %d %+v", status, tokens)
	}
	if got := h.userinfoStatus(tokens.AccessToken); got != http.StatusOK {
		t.Fatalf("userinfo: %d", got)
	}
	h.get("/logout")
	if got := h.userinfoStatus(tokens.AccessToken); got == http.StatusOK {
		t.Fatal("access token outlasted the session")
	}
}

// A code whose session has ended since it was issued can't be exchanged.
func TestCodeAfterSessionEnds(t *testing.T) {
	for _, scope := range []string{"openid", "openid offline_access"} {
		t.Run(scope, func(t *testing.T) {
			h := newHarness(t, config.OIDC{})
			code := h.codeFor(scope)
			h.p.store.endSessions(func(*session) bool { return true })
			if status, tokens := h.exchange(testApp, "", code); status != http.StatusBadRequest || tokens.Error != "invalid_grant" {
				t.Fatalf("exchange after the session ended: %d %+v", status, tokens)
			}
		})
	}
}

// lookupHook is a directory that runs a function while it looks a user up.
type lookupHook struct {
	*directory
	during func()
}

func (l *lookupHook) LookUp(ctx context.Context, username string) (*Identity, error) {
	l.during()
	return l.directory.LookUp(ctx, username)
}

// A sign-in ended while its user is looked up for a refresh isn't refreshed.
func TestSignInEndedDuringRefresh(t *testing.T) {
	hook := &lookupHook{directory: newDirectory(), during: func() {}}
	h := newHarnessWith(t, config.OIDC{}, hook)
	tokens := h.signInTo(testApp, "alice")
	hook.during = func() {
		for _, s := range h.p.store.listOffline(time.Now()) {
			h.p.store.endSignIn(s.Handle)
		}
	}
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("refresh of a sign-in ended meanwhile: %d %s", status, e)
	}
}

// Offline sign-ins made while users could be looked up end when lookups are
// turned off, since they can't be kept up any more.
func TestOfflineSignInWithoutLookups(t *testing.T) {
	cfg := adminConfig(t)
	h := newHarnessWith(t, cfg, newDirectory())
	tokens := h.signInTo(testApp, "alice")
	if len(h.p.store.listOffline(time.Now())) != 1 {
		t.Fatal("not an offline sign-in")
	}
	h.auth = users // can't look users up
	h = h.restart()
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("refreshing an offline sign-in without lookups: %d %s", status, e)
	}
	if n := len(h.p.store.listOffline(time.Now())); n != 0 {
		t.Fatalf("%d offline sign-ins left", n)
	}
}

func TestExpiredRefreshToken(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	tokens := h.signInTo(testApp, "alice")
	h.p.store.mu.Lock()
	for _, rt := range h.p.store.refreshTokens {
		rt.expires = time.Now().Add(-time.Second)
	}
	h.p.store.mu.Unlock()
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("refresh with an expired token: %d %s", status, e)
	}
}

// A replaced refresh token whose sign-in has ended doesn't work, even in its
// grace period.
func TestReplacedTokenOfEndedSignIn(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	old := h.signInTo(testApp, "alice").RefreshToken
	h.refresh(old)
	h.p.store.endUser("alice")
	if status, e := h.refreshError(old); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("replaced token of an ended sign-in: %d %s", status, e)
	}
	if h.p.store.endSignIn("no-such-handle") {
		t.Fatal("ended a sign-in that doesn't exist")
	}
}

// expire drops what has run out and keeps the rest.
func TestStorageExpire(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	s := h.p.store
	now := time.Now()
	old := now.Add(-recentAppsLifetime - time.Hour)
	alice := users["alice"]
	s.authRequests["old"] = &authRequest{id: "old", created: old}
	s.authRequests["new"] = &authRequest{id: "new", created: now}
	s.codes["old-code"] = "old"
	s.codes["new-code"] = "new"
	s.accessTokens["old"] = &accessToken{id: "old", user: &alice, expires: old}
	s.refreshTokens["old"] = &refreshToken{key: "old", user: &alice, expires: old}
	s.retired["old"] = retiredToken{until: old}
	s.retired["new"] = retiredToken{until: now.Add(time.Hour)}
	s.apps["old.example.test"] = old
	s.apps["new.example.test"] = now

	s.expire(now)
	for name, gone := range map[string]bool{
		"old request":     s.authRequests["old"] == nil,
		"old code":        s.codes["old-code"] == "",
		"old access":      s.accessTokens["old"] == nil,
		"old refresh":     s.refreshTokens["old"] == nil,
		"old retired":     s.retired["old"] == retiredToken{},
		"old app":         s.apps["old.example.test"].IsZero(),
		"new request":     s.authRequests["new"] != nil,
		"new code":        s.codes["new-code"] != "",
		"new retired":     s.retired["new"] != retiredToken{},
		"new app":         !s.apps["new.example.test"].IsZero(),
		"expired listing": len(s.listSessions(now)) == 0,
	} {
		if !gone {
			t.Errorf("%s: wrong after expiry", name)
		}
	}
}

func TestListSessionsSkipsExpired(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	h.signInTo(testApp, "alice")
	if n := len(h.p.store.listSessions(time.Now())); n != 1 {
		t.Fatalf("%d sessions", n)
	}
	if n := len(h.p.store.listSessions(time.Now().Add(48 * time.Hour))); n != 0 {
		t.Fatalf("%d sessions listed after they expired", n)
	}
}

// bareRequest is a token request zitadel might make that isn't one of the
// provider's own.
type bareRequest struct{ user *Identity }

func (r bareRequest) GetSubject() string    { return "" }
func (r bareRequest) GetAudience() []string { return nil }
func (r bareRequest) GetScopes() []string   { return nil }
func (r bareRequest) identity() *Identity   { return r.user }

type clientRequest struct{ bareRequest }

func (clientRequest) GetClientID() string { return testApp }

// Token requests the provider didn't make, or without a signed-in user, get no
// tokens.
func TestTokensForForeignRequests(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	s, ctx := h.p.store, context.Background()
	alice := users["alice"]
	for name, req := range map[string]interface {
		GetSubject() string
		GetAudience() []string
		GetScopes() []string
	}{
		"no user":           bareRequest{},
		"no client":         bareRequest{&alice},
		"another request":   clientRequest{bareRequest{&alice}},
		"unfinished signin": &authRequest{clientID: testApp},
	} {
		if _, _, err := s.CreateAccessToken(ctx, req); err == nil {
			t.Errorf("%s: CreateAccessToken issued a token", name)
		}
		if _, _, _, err := s.CreateAccessAndRefreshTokens(ctx, req, ""); err == nil {
			t.Errorf("%s: CreateAccessAndRefreshTokens issued tokens", name)
		}
	}
	if _, err := s.GetPrivateClaimsFromRequest(ctx, bareRequest{}, nil); err == nil {
		t.Error("private claims for a request without a user")
	}
	if err := s.SetUserinfoFromRequest(ctx, new(oidc.UserInfo), &authRequest{clientID: testApp}, nil); err == nil {
		t.Error("userinfo for a request without a user")
	}
	if got := (&authRequest{}).GetSubject(); got != "" {
		t.Errorf("subject of an unfinished sign-in: %q", got)
	}
}

// A blocked application gets no tokens, even for a sign-in completed before it
// was blocked.
func TestTokensForBlockedApp(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	user := users["alice"]
	sess, _ := h.p.store.newSession(&user, time.Now(), "", "")
	req := &authRequest{id: "r", clientID: testApp, scopes: []string{"openid"}, user: &user, sessionKey: sess.key}
	if err := h.p.updateAdmin(func(a *adminSettings) error {
		a.Blocks = append(a.Blocks, block{Client: testApp})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := h.p.store.CreateAccessToken(ctx, req); !errors.Is(err, errBlocked) {
		t.Errorf("CreateAccessToken: %v", err)
	}
	if _, _, _, err := h.p.store.CreateAccessAndRefreshTokens(ctx, req, ""); !errors.Is(err, errBlocked) {
		t.Errorf("CreateAccessAndRefreshTokens: %v", err)
	}
}

// The provider takes no JWT profile grants, and adds no claims by scope alone.
func TestUnsupportedStorageCalls(t *testing.T) {
	s, ctx := newHarness(t, config.OIDC{}).p.store, context.Background()
	if _, err := s.GetKeyByIDAndClientID(ctx, "key", testApp); !errors.Is(err, errNoGrant) {
		t.Errorf("GetKeyByIDAndClientID: %v", err)
	}
	if _, err := s.ValidateJWTProfileScopes(ctx, "alice", []string{"openid"}); !errors.Is(err, errNoGrant) {
		t.Errorf("ValidateJWTProfileScopes: %v", err)
	}
	if claims, err := s.GetPrivateClaimsFromScopes(ctx, "alice", testApp, []string{"groups"}); claims != nil || err != nil {
		t.Errorf("GetPrivateClaimsFromScopes: %v %v", claims, err)
	}
	if err := s.Health(ctx); err != nil {
		t.Errorf("Health: %v", err)
	}
	if groups := groupsOf(&Identity{}); groups == nil || len(groups) != 0 {
		t.Errorf("groups of a user in none: %#v", groups)
	}
}

// introspect asks about a token as an application.
func (h *harness) introspect(clientID, token string) (int, map[string]any) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.url("/oauth/introspect"), strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, "x") // introspection takes only basic auth
	resp, body := h.do(req)
	var info map[string]any
	_ = json.Unmarshal([]byte(body), &info)
	return resp.StatusCode, info
}

// An application can ask about tokens issued to it, but not about others'.
func TestIntrospection(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	tokens := h.signInTo(testApp, "alice")
	status, info := h.introspect(testApp, tokens.AccessToken)
	if status != http.StatusOK || info["active"] != true || info["client_id"] != testApp || info["sub"] != "alice" || info["scope"] == nil {
		t.Fatalf("introspecting the app's own token: %d %v", status, info)
	}
	if status, info := h.introspect("other.example.test", tokens.AccessToken); status != http.StatusOK || info["active"] == true {
		t.Fatalf("introspecting another app's token: %d %v", status, info)
	}
	if status, _ := h.introspect("app.example.org", tokens.AccessToken); status == http.StatusOK {
		t.Fatal("an unknown client could introspect")
	}

	// A revoked token is no longer active.
	revoked := h.signInTo(testApp, "alice")
	if status := h.revokeAs(testApp, revoked.AccessToken, "access_token"); status != http.StatusOK {
		t.Fatalf("revoking: %d", status)
	}
	if status, info := h.introspect(testApp, revoked.AccessToken); status != http.StatusOK || info["active"] == true {
		t.Fatalf("introspecting a revoked token: %d %v", status, info)
	}

	// Nor are a blocked application's, even those it was issued before, and
	// which blocking it from the admin page would have revoked.
	if err := h.p.updateAdmin(func(a *adminSettings) error {
		a.Blocks = append(a.Blocks, block{Client: testApp})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if status := h.userinfoStatus(tokens.AccessToken); status == http.StatusOK {
		t.Fatal("a blocked app's token gets userinfo")
	}
	// A blocked application can't authenticate to introspect either.
	if status, _ := h.introspect(testApp, tokens.AccessToken); status == http.StatusOK {
		t.Fatal("a blocked app could introspect")
	}
}

// revokeAs revokes a token as an application, returning the status.
func (h *harness) revokeAs(clientID, token, hint string) int {
	h.t.Helper()
	resp, _ := h.post("/revoke", url.Values{"token": {token}, "token_type_hint": {hint}, "client_id": {clientID}, "client_secret": {"x"}})
	return resp.StatusCode
}

func TestRevocation(t *testing.T) {
	h := newHarness(t, config.OIDC{})
	tokens := h.signInTo(testApp, "alice")

	// Only the application a token was issued to can revoke it.
	if status := h.revokeAs("other.example.test", tokens.AccessToken, "access_token"); status == http.StatusOK {
		t.Error("another app revoked the access token")
	}
	if status := h.revokeAs("other.example.test", tokens.RefreshToken, "refresh_token"); status == http.StatusOK {
		t.Error("another app revoked the refresh token")
	}
	if got := h.userinfoStatus(tokens.AccessToken); got != http.StatusOK {
		t.Fatalf("access token after another app tried revoking it: %d", got)
	}
	h.refresh(tokens.RefreshToken)

	// Revoking an access token ends it alone.
	tokens = h.signInTo(testApp, "alice")
	if status := h.revokeAs(testApp, tokens.AccessToken, "access_token"); status != http.StatusOK {
		t.Fatalf("revoking the access token: %d", status)
	}
	if got := h.userinfoStatus(tokens.AccessToken); got == http.StatusOK {
		t.Fatal("a revoked access token still works")
	}
	h.refresh(tokens.RefreshToken)

	// Revoking a token nobody has is fine, as RFC 7009 says.
	if status := h.revokeAs(testApp, "no-such-token", "refresh_token"); status != http.StatusOK {
		t.Fatalf("revoking an unknown token: %d", status)
	}
}

// An application signing a user out with their ID token ends its sign-ins for
// them, offline ones included.
func TestEndSessionEndsAppSignIns(t *testing.T) {
	h := newHarnessWith(t, config.OIDC{}, newDirectory())
	tokens := h.signInTo(testApp, "alice")
	other := h.signInTo("other.example.test", "alice")
	q := url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {"https://app.example.test/"}}
	if resp, _ := h.get("/end_session?" + q.Encode()); resp.StatusCode != http.StatusFound {
		t.Fatalf("end_session: %d", resp.StatusCode)
	}
	if status, _ := h.refreshError(tokens.RefreshToken); status == http.StatusOK {
		t.Fatal("the app's offline sign-in outlasted signing out")
	}
	status, _ := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {other.RefreshToken}, "client_id": {"other.example.test"}})
	if status != http.StatusOK {
		t.Fatalf("another app's offline sign-in ended: %d", status)
	}
}
