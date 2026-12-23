package handler

import (
	"context"
	"slices"
	"testing"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// DNs aren't case sensitive, and search bases reach the helper lowercased: a search
// must find entries whatever the case of the configured base DN, or of the names
// in their DNs.
func TestSearchIgnoresTheCaseOfDNs(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{{Name: "Alice", UIDNumber: 5001, PrimaryGroup: 5000, PassSHA256: sha256Password("secret"),
			Capabilities: []config.Capability{{Action: "search", Object: "*"}}}},
		Groups: []config.Group{{Name: "People", GIDNumber: 5000}},
	}
	capitalBase := testBackend()
	capitalBase.BaseDN = "DC=Glauth,DC=com"

	tests := []struct {
		name    string
		backend config.Backend
		base    string
		scope   int
		filter  string
		want    string
	}{
		{"whole tree under a base DN in capitals", capitalBase, "dc=glauth,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", "cn=Alice,ou=People,ou=users,DC=Glauth,DC=com"},
		{"account under a base DN in capitals", capitalBase, "cn=alice,ou=people,dc=glauth,dc=com", ldap.ScopeBaseObject, "(objectClass=posixAccount)", "cn=Alice,ou=People,DC=Glauth,DC=com"},
		{"account with capitals", testBackend(), "cn=alice,ou=people,dc=glauth,dc=com", ldap.ScopeBaseObject, "(objectClass=posixAccount)", "cn=Alice,ou=People,dc=glauth,dc=com"},
		{"group with capitals", testBackend(), "ou=people,ou=users,dc=glauth,dc=com", ldap.ScopeSingleLevel, "(objectClass=*)", "cn=Alice,ou=People,ou=users,dc=glauth,dc=com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestConfigHandler(tt.backend, cfg, nil)
			res, err := NewLDAPOpsHelper(testTracer).Search(context.Background(), h, "cn=alice,ou=people,dc=glauth,dc=com",
				ldap.SearchRequest{BaseDN: tt.base, Scope: tt.scope, Filter: tt.filter}, testConn(t))
			if err != nil || res.ResultCode != ldap.LDAPResultSuccess {
				t.Fatalf("got %v, %v", res.ResultCode, err)
			}
			if got := dns(res.Entries); !slices.Contains(got, tt.want) {
				t.Errorf("entries %v don't include %s", got, tt.want)
			}
		})
	}
}
