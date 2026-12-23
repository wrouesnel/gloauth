package idp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// directory is an authenticator that can look users up, whose users can be
// changed and which can be made unreachable.
type directory struct {
	mu    sync.Mutex
	users map[string]Identity
	down  bool
}

func newDirectory() *directory {
	d := &directory{users: map[string]Identity{}}
	for name, id := range users {
		d.users[name] = id
	}
	return d
}

func (d *directory) Authenticate(ctx context.Context, username, password string) (*Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return fakeAuth(d.users).Authenticate(ctx, username, password)
}

func (d *directory) CanLookUp() bool { return true }

func (d *directory) LookUp(_ context.Context, username string) (*Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return nil, errors.New("connection refused")
	}
	id, ok := d.users[username]
	if !ok {
		return nil, ErrAccountGone
	}
	return &id, nil
}

func (d *directory) setGroups(username string, groups ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := d.users[username]
	id.Groups = groups
	d.users[username] = id
}

func (d *directory) remove(username string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.users, username)
}

func (d *directory) setDown(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
}

// refresh refreshes tokens for testApp, failing the test unless it works.
func (h *harness) refresh(refreshToken string) tokenResponse {
	h.t.Helper()
	status, tokens := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testApp}})
	if status != http.StatusOK {
		h.t.Fatalf("refresh: %d %+v", status, tokens)
	}
	return tokens
}

// refreshError refreshes tokens for testApp, expecting it to fail.
func (h *harness) refreshError(refreshToken string) (int, string) {
	h.t.Helper()
	status, tokens := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testApp}})
	return status, tokens.Error
}

func (h *harness) userinfoGroups(accessToken string) []string {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.url("/userinfo"), nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("userinfo: %d %s", resp.StatusCode, body)
	}
	var info map[string]any
	if err := json.Unmarshal([]byte(body), &info); err != nil {
		h.t.Fatal(err)
	}
	return groupsClaimOf(info)
}

func TestRefreshLooksUserUp(t *testing.T) {
	dir := newDirectory()
	h := newHarnessWith(t, config.OIDC{}, dir)
	tokens := h.signInTo(testApp, "alice")

	dir.setGroups("alice", "users", "ops")
	refreshed := h.refresh(tokens.RefreshToken)
	want := []string{"users", "ops"}
	if got := groupsClaimOf(h.claims(refreshed.IDToken)); !slices.Equal(got, want) {
		t.Fatalf("ID token groups after a refresh: %v, want %v", got, want)
	}
	if got := groupsClaimOf(h.claims(refreshed.AccessToken)); !slices.Equal(got, want) {
		t.Fatalf("access token groups after a refresh: %v, want %v", got, want)
	}
	if got := h.userinfoGroups(refreshed.AccessToken); !slices.Equal(got, want) {
		t.Fatalf("userinfo groups after a refresh: %v, want %v", got, want)
	}
}

func TestRefreshEndsGoneUsers(t *testing.T) {
	dir := newDirectory()
	h := newHarnessWith(t, config.OIDC{}, dir)
	tokens := h.signInTo(testApp, "bob")
	other := h.browser().signInTo("other.example.test", "bob")

	dir.remove("bob") // or disabled: the directory says the same either way
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("refresh for a removed user: %d %s, want invalid_grant", status, e)
	}
	// Every sign-in of bob's has ended, not just this application's.
	if status := h.refreshStatus("other.example.test", other.RefreshToken); status == http.StatusOK {
		t.Fatal("bob's other sign-in still works")
	}
	if status := h.userinfoStatus(other.AccessToken); status == http.StatusOK {
		t.Fatal("bob's other access token still works")
	}
	for _, sess := range h.p.store.listSessions(timeNow()) {
		if sess.User.Username == "bob" {
			t.Fatal("bob's browser session survived")
		}
	}
}

func TestRefreshChecksAppGroups(t *testing.T) {
	dir := newDirectory()
	h := newHarnessWith(t, config.OIDC{Clients: []config.OIDCClient{{ID: testApp, Groups: []string{"admins"}}}}, dir)
	tokens := h.signInTo(testApp, "alice")
	dir.setGroups("alice", "users")
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("refresh after leaving the app's group: %d %s, want invalid_grant", status, e)
	}
}

func TestRefreshSurvivesOutage(t *testing.T) {
	dir := newDirectory()
	h := newHarnessWith(t, config.OIDC{}, dir)
	tokens := h.signInTo(testApp, "alice")

	dir.setDown(true)
	if status, e := h.refreshError(tokens.RefreshToken); status != http.StatusInternalServerError || e != "server_error" {
		t.Fatalf("refresh while the directory is down: %d %s, want server_error", status, e)
	}
	dir.setDown(false)
	h.refresh(tokens.RefreshToken)
}

func TestOfflineSignIns(t *testing.T) {
	dir := newDirectory()
	cfg := adminConfig(t)
	h := newHarnessWith(t, cfg, dir)
	app := h.browser()
	tokens := app.signInTo(testApp, "bob")

	// Signing out of the browser leaves the offline sign-in.
	app.get("/logout")
	tokens = h.refresh(tokens.RefreshToken)
	if status := h.userinfoStatus(tokens.AccessToken); status != http.StatusOK {
		t.Fatalf("access token after signing out of the browser: %d", status)
	}
	// So does an admin ending that one session.
	app.signInTo("other.example.test", "bob")
	for _, sess := range h.p.store.listSessions(timeNow()) {
		h.p.store.endSessions(func(s *session) bool { return s.handle == sess.Handle })
	}
	tokens = h.refresh(tokens.RefreshToken)

	// And a restart.
	h = h.restart()
	tokens = h.refresh(tokens.RefreshToken)

	// Admins see it, and can end it.
	h.adminSignIn("alice")
	_, page := h.get("/admin")
	offline := h.p.store.listOffline(timeNow())
	if len(offline) != 2 || !strings.Contains(page, offline[0].Handle) || !strings.Contains(page, "Offline sign-ins") {
		t.Fatalf("admin page doesn't list the offline sign-ins %+v", offline)
	}
	var mine offlineInfo
	for _, o := range offline {
		if o.ClientID == testApp {
			mine = o
		}
	}
	if mine.User.Username != "bob" || mine.LastUsed.IsZero() || !mine.Expires.After(timeNow().Add(29*24*time.Hour)) {
		t.Fatalf("offline sign-in: %+v", mine)
	}
	if resp, _ := h.adminPost("/admin/offline/end", url.Values{"signin": {mine.Handle}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ending the offline sign-in: %d", resp.StatusCode)
	}
	if status, _ := h.refreshError(tokens.RefreshToken); status == http.StatusOK {
		t.Fatal("the offline sign-in still works after an admin ended it")
	}
	if len(h.p.store.listOffline(timeNow())) != 1 {
		t.Fatal("ending one offline sign-in ended others")
	}

	// Ending all of a user's sessions ends their offline sign-ins too.
	h.adminPost("/admin/sessions/end-user", url.Values{"username": {"bob"}})
	if n := len(h.p.store.listOffline(timeNow())); n != 0 {
		t.Fatalf("%d offline sign-ins left after ending all of bob's", n)
	}
}

func TestOfflineLimits(t *testing.T) {
	dir := newDirectory()
	h := newHarnessWith(t, config.OIDC{OfflineIdle: time.Hour, OfflineLifetime: 90 * time.Minute}, dir)
	tokens := h.signInTo(testApp, "alice")
	o := h.p.store.listOffline(timeNow())[0]
	if d := o.Expires.Sub(o.LastUsed); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("an unused offline sign-in lasts %v, want an hour", d)
	}
	// Used an hour after signing in, it lasts to its limit, 90 minutes after.
	h.p.store.mu.Lock()
	for _, rt := range h.p.store.refreshTokens {
		rt.authTime = rt.authTime.Add(-time.Hour)
	}
	h.p.store.mu.Unlock()
	h.refresh(tokens.RefreshToken)
	o = h.p.store.listOffline(timeNow())[0]
	if d := o.Expires.Sub(o.AuthTime); d != 90*time.Minute {
		t.Fatalf("offline sign-in lasts %v after signing in, want its 90m limit", d)
	}
}

func TestWithoutLookups(t *testing.T) {
	h := newHarness(t, adminConfig(t))
	app := h.browser()
	tokens := app.signInTo(testApp, "bob")
	if len(h.p.store.listOffline(timeNow())) != 0 {
		t.Fatal("an offline sign-in without lookups")
	}
	app.get("/logout")
	if status := h.refreshStatus(testApp, tokens.RefreshToken); status == http.StatusOK {
		t.Fatal("without lookups, a refresh token outlasted its session")
	}
	h.adminSignIn("alice")
	if _, page := h.get("/admin"); !strings.Contains(page, "no lookup account") {
		t.Fatal("the admin page doesn't say why there are no offline sign-ins")
	}
}

func TestRefreshGrace(t *testing.T) {
	h := newHarnessWith(t, config.OIDC{}, newDirectory())
	first := h.signInTo(testApp, "alice")
	lost := h.refresh(first.RefreshToken) // the application never gets this reply
	retry := h.refresh(first.RefreshToken)
	if retry.RefreshToken == lost.RefreshToken {
		t.Fatal("the retry got the lost token again")
	}
	// The retry replaces the lost token, which the application never had.
	if status, e := h.refreshError(lost.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
		t.Fatalf("the lost token after the retry: %d %s", status, e)
	}
}

// A used refresh token turning up again, other than as one retry for a lost reply,
// means two parties have it, so the sign-in ends.
func TestRefreshReuse(t *testing.T) {
	t.Run("after the grace period", func(t *testing.T) {
		h := newHarnessWith(t, config.OIDC{}, newDirectory())
		first := h.signInTo(testApp, "alice")
		current := h.refresh(first.RefreshToken)
		h.endRefreshGrace()
		if status, e := h.refreshError(first.RefreshToken); status != http.StatusBadRequest || e != "invalid_grant" {
			t.Fatalf("the used token: %d %s", status, e)
		}
		if status, _ := h.refreshError(current.RefreshToken); status == http.StatusOK {
			t.Fatal("the sign-in went on after its used token turned up again")
		}
	})
	t.Run("two parties taking turns", func(t *testing.T) {
		h := newHarnessWith(t, config.OIDC{}, newDirectory())
		first := h.signInTo(testApp, "alice")
		app := h.refresh(first.RefreshToken)
		thief, status := h.tryRefresh(first.RefreshToken)
		if status != http.StatusOK {
			return // refused outright: no second chain
		}
		if _, status := h.tryRefresh(app.RefreshToken); status == http.StatusOK {
			t.Fatal("the application's token still worked after the thief's refresh")
		}
		if _, status := h.tryRefresh(thief.RefreshToken); status == http.StatusOK {
			t.Fatal("the thief's token still works after the reuse was seen")
		}
	})
	t.Run("one retry only", func(t *testing.T) {
		h := newHarnessWith(t, config.OIDC{}, newDirectory())
		first := h.signInTo(testApp, "alice")
		h.refresh(first.RefreshToken)
		h.refresh(first.RefreshToken)
		if _, status := h.tryRefresh(first.RefreshToken); status == http.StatusOK {
			t.Fatal("a used refresh token was retried twice")
		}
	})
}

// tryRefresh refreshes tokens for testApp, returning the status.
func (h *harness) tryRefresh(refreshToken string) (tokenResponse, int) {
	h.t.Helper()
	status, tokens := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testApp}})
	return tokens, status
}

// endRefreshGrace ends the grace period of every used refresh token.
func (h *harness) endRefreshGrace() {
	h.p.store.mu.Lock()
	defer h.p.store.mu.Unlock()
	for key, r := range h.p.store.retired {
		r.graceUntil = timeNow().Add(-time.Second)
		h.p.store.retired[key] = r
	}
}
