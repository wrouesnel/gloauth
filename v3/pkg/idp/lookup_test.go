package idp

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/glauth/ldap"
)

func TestLDAPLookUp(t *testing.T) {
	url := startLDAP(t)
	a := &LDAPAuthenticator{URL: url, BaseDN: "dc=example,dc=com", NameAttribute: "cn"}
	if a.CanLookUp() {
		t.Fatal("lookups without a lookup account")
	}
	a.LookupBindDN, a.LookupPassword = "cn=searcher,dc=example,dc=com", "correct horse"
	if !a.CanLookUp() {
		t.Fatal("no lookups with a lookup account")
	}
	ctx := context.Background()
	id, err := a.LookUp(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(id.Groups)
	if id.Username != "alice" || id.Email != "alice@example.com" || !slices.Equal(id.Groups, []string{"admins", "users"}) {
		t.Fatalf("alice: %+v", id)
	}
	for _, name := range []string{"carol", "nobody", "bad name"} {
		if _, err := a.LookUp(ctx, name); !errors.Is(err, ErrAccountGone) {
			t.Fatalf("%s: got %v, want ErrAccountGone", name, err)
		}
	}

	// A wrong lookup password, or an unreachable server, isn't the account's fault.
	a.LookupPassword = "wrong"
	if _, err := a.LookUp(ctx, "alice"); err == nil || errors.Is(err, ErrAccountGone) {
		t.Fatalf("wrong lookup password: got %v", err)
	}
	a.LookupPassword, a.URL = "correct horse", "ldap://127.0.0.1:1"
	if _, err := a.LookUp(ctx, "alice"); err == nil || errors.Is(err, ErrAccountGone) {
		t.Fatalf("unreachable server: got %v", err)
	}
}

func TestDisabledEntries(t *testing.T) {
	entry := func(attrs map[string]string) *ldap.Entry {
		e := &ldap.Entry{}
		for k, v := range attrs {
			e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: k, Values: []string{v}})
		}
		return e
	}
	for _, c := range []struct {
		attrs    map[string]string
		disabled bool
	}{
		{map[string]string{"accountStatus": "active"}, false},
		{map[string]string{"accountStatus": "inactive"}, true},
		{map[string]string{"userAccountControl": "512"}, false}, // a normal account
		{map[string]string{"userAccountControl": "514"}, true},  // disabled
		{map[string]string{"userAccountControl": "66050"}, true},
		{map[string]string{}, false},
	} {
		if got := disabled(entry(c.attrs)); got != c.disabled {
			t.Errorf("%v: disabled = %v", c.attrs, got)
		}
	}
}

// A user is the same user whatever case their name is typed in: the name comes from
// their entry.
func TestUsernameCase(t *testing.T) {
	a := &LDAPAuthenticator{URL: startLDAP(t), BaseDN: "dc=example,dc=com", NameAttribute: "cn",
		LookupBindDN: "cn=searcher,dc=example,dc=com", LookupPassword: "correct horse"}
	ctx := context.Background()
	for _, typed := range []string{"ALICE", "Alice"} {
		id, err := a.Authenticate(ctx, typed, "correct horse")
		if err != nil {
			t.Fatalf("%s: %v", typed, err)
		}
		if id.Username != "alice" {
			t.Errorf("signing in as %q gave user name %q, want alice", typed, id.Username)
		}
		id, err = a.LookUp(ctx, typed)
		if err != nil {
			t.Fatalf("looking %s up: %v", typed, err)
		}
		if id.Username != "alice" {
			t.Errorf("looking %q up gave user name %q, want alice", typed, id.Username)
		}
	}
}

// A lookup account that can't see the users, by a wrong base DN or missing search
// rights, mustn't make them look deleted, which would sign them all out.
func TestLookupMisconfigured(t *testing.T) {
	url := startLDAP(t)
	ctx := context.Background()
	for name, a := range map[string]*LDAPAuthenticator{
		"wrong base DN": {URL: url, BaseDN: "dc=wrong,dc=com", NameAttribute: "cn",
			LookupBindDN: "cn=searcher,dc=example,dc=com", LookupPassword: "correct horse"},
		"no search rights": {URL: url, BaseDN: "dc=example,dc=com", NameAttribute: "cn",
			LookupBindDN: "cn=alice,dc=example,dc=com", LookupPassword: "correct horse"},
	} {
		if _, err := a.LookUp(ctx, "searcher"); err == nil || errors.Is(err, ErrAccountGone) {
			t.Errorf("%s: got %v, want an error other than ErrAccountGone", name, err)
		}
	}
}
