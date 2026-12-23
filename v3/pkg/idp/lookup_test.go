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
