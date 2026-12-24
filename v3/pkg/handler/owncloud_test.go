package handler

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/stats"
)

// fakeOwnCloud serves ownCloud's provisioning API and its Graph API for alice,
// whose password is "secret", and bob.
func fakeOwnCloud(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	user := func(id string) map[string]any {
		return map[string]any{"id": id, "displayName": strings.ToUpper(id[:1]) + id[1:], "mail": id + "@example.com"}
	}
	// provisioning API
	mux.HandleFunc("GET /ocs/v2.php/cloud/user", func(w http.ResponseWriter, _ *http.Request) {
		write(w, map[string]any{"ocs": map[string]any{"data": map[string]any{"id": "alice"}}})
	})
	mux.HandleFunc("GET /ocs/v2.php/cloud/users", func(w http.ResponseWriter, _ *http.Request) {
		write(w, map[string]any{"ocs": map[string]any{"data": map[string]any{"users": []string{"alice", "bob"}}}})
	})
	mux.HandleFunc("GET /ocs/v2.php/cloud/groups", func(w http.ResponseWriter, _ *http.Request) {
		write(w, map[string]any{"ocs": map[string]any{"data": map[string]any{"groups": []string{"admin", "staff"}}}})
	})
	// Graph API
	mux.HandleFunc("GET /users", func(w http.ResponseWriter, _ *http.Request) {
		write(w, map[string]any{"value": []any{user("alice"), user("bob")}})
	})
	mux.HandleFunc("GET /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id != "alice" && id != "bob" {
			http.Error(w, `{"error":{"code":"itemNotFound","message":"no such user"}}`, http.StatusNotFound)
			return
		}
		write(w, user(id))
	})
	mux.HandleFunc("GET /groups", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("$expand") != "members" {
			http.Error(w, "members not expanded", http.StatusBadRequest)
			return
		}
		write(w, map[string]any{"value": []any{
			map[string]any{"id": "admin", "members": []any{map[string]any{"id": "alice"}}},
			map[string]any{"id": "staff"},
		}})
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "alice" || p != "secret" {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestOwnCloudHandler(server string, graph bool) ownCloudHandler {
	logger := zerolog.Nop()
	backend := testBackend()
	backend.Datastore = "owncloud"
	backend.Servers = []string{server}
	backend.UseGraphAPI = graph
	return NewOwnCloudHandler(
		Backend(backend),
		Logger(&logger),
		Monitor(disabledBindTestMonitor{}),
		Tracer(testTracer),
	).(ownCloudHandler)
}

func TestOwnCloudBind(t *testing.T) {
	srv := fakeOwnCloud(t)
	for _, graph := range []bool{false, true} {
		h := newTestOwnCloudHandler(srv.URL, graph)
		tests := []struct {
			bindDN, password string
			want             ldap.LDAPResultCode
		}{
			{"cn=alice,dc=glauth,dc=com", "secret", ldap.LDAPResultSuccess},
			{"cn=alice,ou=users,dc=glauth,dc=com", "secret", ldap.LDAPResultSuccess},
			{"cn=alice,dc=glauth,dc=com", "wrong", ldap.LDAPResultInvalidCredentials},
			{"cn=alice,dc=example,dc=com", "secret", ldap.LDAPResultInvalidCredentials},
			{"cn=alice,ou=a,ou=b,dc=glauth,dc=com", "secret", ldap.LDAPResultInvalidCredentials},
		}
		for i, tt := range tests {
			// sessions are kept by the connection's addresses
			conn := addrConn{testConn(t), &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000 + i}}
			got, err := h.Bind(tt.bindDN, tt.password, conn)
			if err != nil || got != tt.want {
				t.Errorf("graph %v: Bind(%s, %s) = %v, %v; want %v", graph, tt.bindDN, tt.password, got, err, tt.want)
			}
			h.lock.Lock()
			_, ok := h.sessions[connID(conn)]
			h.lock.Unlock()
			if ok != (tt.want == ldap.LDAPResultSuccess) {
				t.Errorf("graph %v: Bind(%s, %s) left a session: %v", graph, tt.bindDN, tt.password, ok)
			}
		}
	}
}

func TestOwnCloudSearch(t *testing.T) {
	srv := fakeOwnCloud(t)
	const bound = "cn=alice,dc=glauth,dc=com"
	tests := []struct {
		name   string
		graph  bool
		base   string
		filter string
		want   []string
	}{
		{"provisioning API users", false, "dc=glauth,dc=com", "(objectClass=posixAccount)", []string{"cn=alice,ou=users,dc=glauth,dc=com", "cn=bob,ou=users,dc=glauth,dc=com"}},
		{"provisioning API groups", false, "dc=glauth,dc=com", "(objectClass=posixGroup)", []string{"ou=admin,ou=groups,dc=glauth,dc=com", "ou=staff,ou=groups,dc=glauth,dc=com"}},
		{"Graph API users", true, "dc=glauth,dc=com", "(cn=*)", []string{"cn=alice,ou=users,dc=glauth,dc=com", "cn=bob,ou=users,dc=glauth,dc=com"}},
		{"Graph API user", true, "cn=bob,dc=glauth,dc=com", "(objectClass=posixAccount)", []string{"cn=bob,ou=users,dc=glauth,dc=com"}},
		{"Graph API groups", true, "dc=glauth,dc=com", "(objectClass=posixGroup)", []string{"ou=admin,ou=groups,dc=glauth,dc=com", "ou=staff,ou=groups,dc=glauth,dc=com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestOwnCloudHandler(srv.URL, tt.graph)
			conn := testConn(t)
			if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
				t.Fatalf("Bind: %v", got)
			}
			res, err := h.Search(bound, ldap.SearchRequest{BaseDN: tt.base, Filter: tt.filter}, conn)
			if err != nil || res.ResultCode != ldap.LDAPResultSuccess {
				t.Fatalf("Search: %v, %v", res.ResultCode, err)
			}
			if got := dns(res.Entries); !slices.Equal(got, tt.want) {
				t.Errorf("entries %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOwnCloudSearchAttributes(t *testing.T) {
	srv := fakeOwnCloud(t)
	h := newTestOwnCloudHandler(srv.URL, true)
	conn := testConn(t)
	const bound = "cn=alice,dc=glauth,dc=com"
	if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	res, _ := h.Search(bound, ldap.SearchRequest{BaseDN: "cn=alice,dc=glauth,dc=com", Filter: "(objectClass=posixAccount)"}, conn)
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries", len(res.Entries))
	}
	for name, want := range map[string][]string{
		"cn":          {"alice"},
		"givenName":   {"Alice"},
		"mail":        {"alice@example.com"},
		"objectClass": {"posixAccount"},
		"description": {"alice from ownCloud"},
	} {
		if got := attrs(res.Entries[0])[name]; !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	res, _ = h.Search(bound, ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: "(objectClass=posixGroup)"}, conn)
	admin, staff := attrs(res.Entries[0]), attrs(res.Entries[1])
	if !slices.Equal(admin["memberUid"], []string{"alice"}) || !slices.Equal(admin["description"], []string{"admin from ownCloud"}) {
		t.Errorf("admin = %v", admin)
	}
	if _, ok := staff["memberUid"]; ok {
		t.Errorf("staff, without members, has memberUid %v", staff["memberUid"])
	}
}

func TestOwnCloudSearchRefusals(t *testing.T) {
	srv := fakeOwnCloud(t)
	const bound = "cn=alice,dc=glauth,dc=com"
	tests := []struct {
		name   string
		graph  bool
		bindDN string
		base   string
		filter string
		want   ldap.LDAPResultCode
	}{
		{"anonymous", false, "", "dc=glauth,dc=com", "(cn=*)", ldap.LDAPResultInsufficientAccessRights},
		{"bind DN outside the base", false, "cn=alice,dc=example,dc=com", "dc=glauth,dc=com", "(cn=*)", ldap.LDAPResultInsufficientAccessRights},
		{"search base outside the base", false, bound, "dc=example,dc=com", "(cn=*)", ldap.LDAPResultInsufficientAccessRights},
		{"filter that doesn't parse", false, bound, "dc=glauth,dc=com", "(cn=", ldap.LDAPResultOperationsError},
		{"other classes", false, bound, "dc=glauth,dc=com", "(objectClass=device)", ldap.LDAPResultOperationsError},
		{"unknown Graph API user", true, bound, "cn=nobody,dc=glauth,dc=com", "(objectClass=posixAccount)", ldap.LDAPResultOperationsError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestOwnCloudHandler(srv.URL, tt.graph)
			conn := testConn(t)
			if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
				t.Fatalf("Bind: %v", got)
			}
			res, err := h.Search(tt.bindDN, ldap.SearchRequest{BaseDN: tt.base, Filter: tt.filter}, conn)
			if err == nil || res.ResultCode != tt.want {
				t.Errorf("got %v, %v; want %v", res.ResultCode, err, tt.want)
			}
		})
	}
}

// When ownCloud answers with something other than JSON, searches fail.
func TestOwnCloudBadAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cloud/user") {
			return
		}
		_, _ = w.Write([]byte("<html>not JSON</html>"))
	}))
	t.Cleanup(srv.Close)
	const bound = "cn=alice,dc=glauth,dc=com"
	for _, filter := range []string{"(objectClass=posixAccount)", "(objectClass=posixGroup)"} {
		h := newTestOwnCloudHandler(srv.URL, false)
		conn := testConn(t)
		if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
			t.Fatalf("Bind: %v", got)
		}
		if res, err := h.Search(bound, ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: filter}, conn); err == nil || res.ResultCode != ldap.LDAPResultOperationsError {
			t.Errorf("%s: got %v, %v", filter, res.ResultCode, err)
		}
	}
}

// When ownCloud goes away after a bind, searches fail.
func TestOwnCloudGoneAfterBind(t *testing.T) {
	srv := fakeOwnCloud(t)
	const bound = "cn=alice,dc=glauth,dc=com"
	h := newTestOwnCloudHandler(srv.URL, false)
	conn := testConn(t)
	if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	srv.Close()
	for _, filter := range []string{"(objectClass=posixAccount)", "(objectClass=posixGroup)"} {
		if res, err := h.Search(bound, ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: filter}, conn); err == nil || res.ResultCode != ldap.LDAPResultOperationsError {
			t.Errorf("%s: got %v, %v", filter, res.ResultCode, err)
		}
	}
}

func TestOwnCloudUnsupportedOperationsAndClose(t *testing.T) {
	srv := fakeOwnCloud(t)
	h := newTestOwnCloudHandler(srv.URL, false)
	conn := testConn(t)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	for op, do := range map[string]func() (ldap.LDAPResultCode, error){
		"add":    func() (ldap.LDAPResultCode, error) { return h.Add(aliceDN, ldap.AddRequest{}, conn) },
		"modify": func() (ldap.LDAPResultCode, error) { return h.Modify(aliceDN, ldap.ModifyRequest{}, conn) },
		"delete": func() (ldap.LDAPResultCode, error) { return h.Delete(aliceDN, aliceDN, conn) },
	} {
		if code, err := do(); err != nil || code != ldap.LDAPResultInsufficientAccessRights {
			t.Errorf("%s: %v, %v", op, code, err)
		}
	}
	if found, _, _ := h.FindUser(context.Background(), "alice", false); found {
		t.Error("FindUser found a user")
	}
	if found, _, _ := h.FindGroup(context.Background(), "admin"); found {
		t.Error("FindGroup found a group")
	}
	before := statValue(stats.Backend, "closes")
	if err := h.Close("cn=alice,dc=glauth,dc=com", conn); err != nil {
		t.Fatal(err)
	}
	h.lock.Lock()
	_, ok := h.sessions[connID(conn)]
	h.lock.Unlock()
	if ok {
		t.Error("the session outlived its connection")
	}
	if got := statValue(stats.Backend, "closes"); got != before+1 {
		t.Errorf("backend closes = %d, want %d", got, before+1)
	}
}

// When ownCloud's answer is cut short, searches fail.
func TestOwnCloudTruncatedAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cloud/user") {
			return
		}
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte(`{"ocs":`))
	}))
	t.Cleanup(srv.Close)
	const bound = "cn=alice,dc=glauth,dc=com"
	for _, filter := range []string{"(objectClass=posixAccount)", "(objectClass=posixGroup)"} {
		h := newTestOwnCloudHandler(srv.URL, false)
		conn := testConn(t)
		if got, _ := h.Bind(bound, "secret", conn); got != ldap.LDAPResultSuccess {
			t.Fatalf("Bind: %v", got)
		}
		if res, err := h.Search(bound, ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: filter}, conn); err == nil || res.ResultCode != ldap.LDAPResultOperationsError {
			t.Errorf("%s: got %v, %v", filter, res.ResultCode, err)
		}
	}
}

// ownCloud's redirects aren't followed, so the user's password isn't sent on
// elsewhere.
func TestOwnCloudRedirectsNotFollowed(t *testing.T) {
	elsewhere := fakeOwnCloud(t)
	srv := httptest.NewServer(http.RedirectHandler(elsewhere.URL+"/ocs/v2.php/cloud/user?format=json", http.StatusFound))
	t.Cleanup(srv.Close)
	h := newTestOwnCloudHandler(srv.URL, false)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); got != ldap.LDAPResultInvalidCredentials {
		t.Errorf("Bind through a redirect: %v, want %v", got, ldap.LDAPResultInvalidCredentials)
	}
}
