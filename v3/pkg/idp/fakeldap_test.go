package idp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glauth/ldap"
)

// fakeLDAP is an LDAP server whose answers a test decides, for what a real
// directory does that gloauth's own server doesn't.
type fakeLDAP struct {
	// bind answers a bind; nil takes every bind.
	bind func(dn, password string) ldap.LDAPResultCode
	// search answers a search. A result code other than success is sent as the
	// search's error.
	search func(req ldap.SearchRequest) ldap.ServerSearchResult
}

func (f *fakeLDAP) Bind(dn, password string, _ net.Conn) (ldap.LDAPResultCode, error) {
	if f.bind == nil {
		return ldap.LDAPResultSuccess, nil
	}
	return f.bind(dn, password), nil
}

func (f *fakeLDAP) Search(_ string, req ldap.SearchRequest, _ net.Conn) (ldap.ServerSearchResult, error) {
	res := f.search(req)
	if res.ResultCode != ldap.LDAPResultSuccess {
		return res, errors.New(ldap.LDAPResultCodeMap[res.ResultCode])
	}
	return res, nil
}

// start serves f on l, returning l's address.
func (f *fakeLDAP) start(t *testing.T, l net.Listener) string {
	t.Helper()
	s := ldap.NewServer()
	s.BindFunc("", f)
	s.SearchFunc("", f)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Close)
	return l.Addr().String()
}

// url serves f over plain LDAP.
func (f *fakeLDAP) url(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return "ldap://" + f.start(t, l)
}

// tlsURL serves f over LDAPS, returning a client config that trusts it.
func (f *fakeLDAP) tlsURL(t *testing.T) (string, *tls.Config) {
	t.Helper()
	// Borrow httptest's certificate for 127.0.0.1, and its client's trust in it.
	web := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(web.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	return "ldaps://" + f.start(t, l), web.Client().Transport.(*http.Transport).TLSClientConfig
}

func entry(dn string, attrs map[string][]string) *ldap.Entry {
	e := &ldap.Entry{DN: dn}
	for name, values := range attrs {
		e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: name, Values: values})
	}
	return e
}

var (
	aliceEntry = entry("cn=alice,dc=example,dc=com", map[string][]string{"cn": {"alice"}, "mail": {"alice@example.com"}})
	bobEntry   = entry("cn=bob,dc=example,dc=com", map[string][]string{"cn": {"bob"}})
)

// answer is a search result of these entries.
func answer(entries ...*ldap.Entry) ldap.ServerSearchResult {
	return ldap.ServerSearchResult{Entries: entries, ResultCode: ldap.LDAPResultSuccess}
}

func failure(code ldap.LDAPResultCode) ldap.ServerSearchResult {
	return ldap.ServerSearchResult{ResultCode: code}
}

// Signing in fails, with an error that isn't the user's fault, when the directory
// fails in ways gloauth's own server doesn't.
func TestAuthenticateDirectoryFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		bind   ldap.LDAPResultCode
		search ldap.ServerSearchResult
		want   string // in the error; empty for ErrInvalidCredentials
	}{
		{"busy", ldap.LDAPResultBusy, answer(aliceEntry), "binding to"},
		{"unwilling", ldap.LDAPResultUnwillingToPerform, answer(aliceEntry), ""},
		{"search fails", ldap.LDAPResultSuccess, failure(ldap.LDAPResultOperationsError), "reading alice's entry"},
		{"no entry", ldap.LDAPResultSuccess, answer(), "found 0 entries"},
		{"two entries", ldap.LDAPResultSuccess, answer(aliceEntry, aliceEntry), "found 2 entries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLDAP{
				bind:   func(string, string) ldap.LDAPResultCode { return tc.bind },
				search: func(ldap.SearchRequest) ldap.ServerSearchResult { return tc.search },
			}
			a := &LDAPAuthenticator{URL: f.url(t), BaseDN: "dc=example,dc=com", NameAttribute: "cn", Timeout: 5 * time.Second}
			_, err := a.Authenticate(context.Background(), "alice", "correct horse")
			if tc.want == "" {
				if !errors.Is(err, ErrInvalidCredentials) {
					t.Fatalf("got %v, want invalid credentials", err)
				}
				return
			}
			if err == nil || errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// Looking a user up tells a user who is gone from one the lookup account can't
// see, by whether it can see anyone else.
func TestLookUpDirectoryAnswers(t *testing.T) {
	const lookupDN = "cn=searcher,ou=svc,dc=example,dc=com"
	searcherEntry := entry("cn=searcher,dc=example,dc=com", map[string][]string{"cn": {"searcher"}})
	for _, tc := range []struct {
		name  string
		user  ldap.ServerSearchResult // the search for the user
		users ldap.ServerSearchResult // the search for anyone
		gone  bool
		want  string // in the error, if not gone
	}{
		{"two entries", answer(aliceEntry, aliceEntry), answer(), false, "found 2 entries"},
		{"sees many users", answer(), failure(ldap.LDAPResultSizeLimitExceeded), true, ""},
		{"sees another user", answer(), answer(searcherEntry, bobEntry), true, ""},
		{"sees only itself", answer(), answer(searcherEntry), false, "can't see any users"},
		{"can't search", answer(), failure(ldap.LDAPResultOperationsError), false, "checking the lookup account can see users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLDAP{search: func(req ldap.SearchRequest) ldap.ServerSearchResult {
				if strings.Contains(req.Filter, "cn=*") {
					return tc.users
				}
				return tc.user
			}}
			a := &LDAPAuthenticator{URL: f.url(t), BaseDN: "dc=example,dc=com", NameAttribute: "cn",
				LookupBindDN: lookupDN, LookupPassword: "secret", Timeout: 5 * time.Second}
			_, err := a.LookUp(context.Background(), "alice")
			if tc.gone {
				if !errors.Is(err, ErrAccountGone) {
					t.Fatalf("got %v, want ErrAccountGone", err)
				}
				return
			}
			if err == nil || errors.Is(err, ErrAccountGone) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// An entry with none of the names the user typed, no display name or cn, and a
// memberOf value that isn't a DN still makes an identity.
func TestIdentityFromSparseEntry(t *testing.T) {
	f := &fakeLDAP{search: func(ldap.SearchRequest) ldap.ServerSearchResult {
		return answer(entry("uid=a.example,dc=example,dc=com", map[string][]string{
			"mail":     {"Alice@example.com"},
			"memberOf": {"not a DN", "cn=staff,ou=groups,dc=example,dc=com"},
		}))
	}}
	url, cfg := f.tlsURL(t)
	a := &LDAPAuthenticator{URL: url, TLSConfig: cfg, BaseDN: "dc=example,dc=com", NameAttribute: "cn",
		BindFormat: "{username}@example.com", UserFilter: "(mail={username}@example.com)"}
	id, err := a.Authenticate(context.Background(), "Alice", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "alice" || id.Name != "" || len(id.Groups) != 1 || id.Groups[0] != "staff" {
		t.Fatalf("identity %+v", id)
	}
}

func TestDialBadURLs(t *testing.T) {
	for _, url := range []string{"ldap://%zz", "http://127.0.0.1:389"} {
		a := &LDAPAuthenticator{URL: url, BaseDN: "dc=example,dc=com", NameAttribute: "cn"}
		if _, err := a.Authenticate(context.Background(), "alice", "correct horse"); err == nil ||
			errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), "LDAP URL") {
			t.Errorf("%s: got %v", url, err)
		}
	}
}
