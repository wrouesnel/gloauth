package handler

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// treeConfig is a small directory: alice in people, bob in admins. Alice may search.
func treeConfig() *config.Config {
	return &config.Config{
		Users: []config.User{
			{Name: "alice", UIDNumber: 5001, PrimaryGroup: 5000, Mail: "alice@example.com", PassSHA256: sha256Password("secret"),
				Capabilities: []config.Capability{{Action: "search", Object: "*"}}},
			{Name: "bob", UIDNumber: 5002, PrimaryGroup: 5001, PassSHA256: sha256Password("secret")},
		},
		Groups: []config.Group{
			{Name: "people", GIDNumber: 5000},
			{Name: "admins", GIDNumber: 5001},
		},
	}
}

const aliceDN = "cn=alice,ou=people,dc=glauth,dc=com"

func TestSearchTree(t *testing.T) {
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	helper := NewLDAPOpsHelper(testTracer)

	const (
		base        = "dc=glauth,dc=com"
		groupsNode  = "ou=groups,dc=glauth,dc=com"
		usersNode   = "ou=users,dc=glauth,dc=com"
		peopleUsers = "ou=people,ou=users,dc=glauth,dc=com"
		adminsUsers = "ou=admins,ou=users,dc=glauth,dc=com"
		peopleGrps  = "ou=people,ou=groups,dc=glauth,dc=com"
		adminsGrps  = "ou=admins,ou=groups,dc=glauth,dc=com"
		aliceUsers  = "cn=alice,ou=people,ou=users,dc=glauth,dc=com"
		bobUsers    = "cn=bob,ou=admins,ou=users,dc=glauth,dc=com"
	)
	tests := []struct {
		name   string
		base   string
		scope  int
		filter string
		want   []string
	}{
		{"base object", base, ldap.ScopeBaseObject, "", []string{base, groupsNode, usersNode}},
		{"base's children", base, ldap.ScopeSingleLevel, "", []string{groupsNode, usersNode}},
		{"whole tree", base, ldap.ScopeWholeSubtree, "", []string{base, groupsNode, usersNode, peopleUsers, adminsUsers, aliceUsers, bobUsers}},
		{"groups node", groupsNode, ldap.ScopeBaseObject, "", []string{groupsNode}},
		{"groups", groupsNode, ldap.ScopeSingleLevel, "", []string{peopleGrps, adminsGrps}},
		{"groups subtree", groupsNode, ldap.ScopeWholeSubtree, "", []string{groupsNode, peopleGrps, adminsGrps}},
		{"users node", usersNode, ldap.ScopeBaseObject, "", []string{usersNode}},
		{"users node's children", usersNode, ldap.ScopeSingleLevel, "", []string{peopleUsers, adminsUsers}},
		{"users subtree", usersNode, ldap.ScopeWholeSubtree, "", []string{usersNode, peopleUsers, adminsUsers, aliceUsers, bobUsers}},
		{"group under users", peopleUsers, ldap.ScopeBaseObject, "", []string{peopleUsers}},
		{"group's users", peopleUsers, ldap.ScopeSingleLevel, "", []string{aliceUsers}},
		{"group subtree under users", peopleUsers, ldap.ScopeWholeSubtree, "", []string{peopleUsers, aliceUsers}},
		{"group under groups", peopleGrps, ldap.ScopeBaseObject, "", []string{peopleGrps}},
		{"no users under groups", peopleGrps, ldap.ScopeSingleLevel, "", []string{}},
		{"posix groups by class", peopleGrps, ldap.ScopeWholeSubtree, "(objectClass=posixGroup)", []string{peopleGrps}},
		{"account by class", aliceDN, ldap.ScopeBaseObject, "(objectClass=posixAccount)", []string{aliceDN}},
		{"account under users", aliceUsers, ldap.ScopeBaseObject, "", []string{aliceUsers}},
		{"other classes find nothing", aliceDN, ldap.ScopeBaseObject, "(objectClass=device)", []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter := tt.filter
			if filter == "" {
				filter = "(objectClass=*)"
			}
			res, err := helper.Search(context.Background(), h, aliceDN, ldap.SearchRequest{BaseDN: tt.base, Scope: tt.scope, Filter: filter}, testConn(t))
			if err != nil {
				t.Fatalf("Search returned error: %v", err)
			}
			if res.ResultCode != ldap.LDAPResultSuccess {
				t.Fatalf("result %v, want success", res.ResultCode)
			}
			if got := dns(res.Entries); !slices.Equal(got, tt.want) {
				t.Errorf("entries\n got %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestSearchRefusals(t *testing.T) {
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	helper := NewLDAPOpsHelper(testTracer)

	tests := []struct {
		name   string
		bindDN string
		base   string
		scope  int
		filter string
		want   ldap.LDAPResultCode
	}{
		{"unknown bind DN", "cn=nobody,dc=glauth,dc=com", "dc=glauth,dc=com", ldap.ScopeBaseObject, "(objectClass=*)", ldap.LDAPResultInvalidCredentials},
		{"root DSE below the base object", aliceDN, "", ldap.ScopeWholeSubtree, "(objectClass=*)", ldap.LDAPResultUnwillingToPerform},
		{"search base outside ours", aliceDN, "dc=example,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", ldap.LDAPResultInsufficientAccessRights},
		{"filter that doesn't parse", aliceDN, aliceDN, ldap.ScopeBaseObject, "(objectClass=", ldap.LDAPResultOperationsError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := helper.Search(context.Background(), h, tt.bindDN, ldap.SearchRequest{BaseDN: tt.base, Scope: tt.scope, Filter: tt.filter}, testConn(t))
			if err == nil {
				t.Error("Search returned no error")
			}
			if res.ResultCode != tt.want {
				t.Errorf("result %v, want %v", res.ResultCode, tt.want)
			}
		})
	}
}

// A user bound by their user principal name searches as their DN.
func TestSearchBoundByUPN(t *testing.T) {
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	res, err := NewLDAPOpsHelper(testTracer).Search(context.Background(), h, "alice@example.com",
		ldap.SearchRequest{BaseDN: aliceDN, Scope: ldap.ScopeBaseObject, Filter: "(objectClass=posixAccount)"}, testConn(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := dns(res.Entries); !slices.Equal(got, []string{aliceDN}) {
		t.Errorf("entries %v, want %v", got, []string{aliceDN})
	}
}

func TestSearchRootDSE(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		cfg := treeConfig()
		cfg.LDAP.TLS = tlsOn
		h := newTestConfigHandler(testBackend(), cfg, nil)
		helper := NewLDAPOpsHelper(testTracer)

		res, err := helper.Search(context.Background(), h, aliceDN, ldap.SearchRequest{Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)"}, testConn(t))
		if err != nil || len(res.Entries) != 1 {
			t.Fatalf("TLS %v: got %v, %v", tlsOn, res, err)
		}
		e := res.Entries[0]
		if got := e.GetAttributeValues("namingContexts"); !slices.Equal(got, []string{"dc=glauth,dc=com"}) {
			t.Errorf("namingContexts = %v", got)
		}
		if got := slices.Contains(e.GetAttributeValues("supportedExtension"), ldap.OIDStartTLS); got != tlsOn {
			t.Errorf("TLS %v: StartTLS offered: %v", tlsOn, got)
		}
		// The filter's attribute is put in for the library's filtering to find.
		if got := e.GetAttributeValues("objectClass"); !slices.Equal(got, []string{"*"}) {
			t.Errorf("objectClass = %v, want the filter's [*]", got)
		}
	}

	// An attribute the entry already has isn't added again.
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	res, err := NewLDAPOpsHelper(testTracer).Search(context.Background(), h, aliceDN, ldap.SearchRequest{Scope: ldap.ScopeBaseObject, Filter: "(supportedLDAPVersion=2)"}, testConn(t))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range res.Entries[0].Attributes {
		if strings.EqualFold(a.Name, "supportedLDAPVersion") {
			n++
			if !slices.Equal(a.Values, []string{"3"}) {
				t.Errorf("supportedLDAPVersion = %v, want [3]", a.Values)
			}
		}
	}
	if n != 1 {
		t.Errorf("supportedLDAPVersion appears %d times", n)
	}
}

func TestSearchSchema(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "schema"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "schema", "attributeTypes"), []byte("( 1.1 NAME 'a' )\n( 1.2 NAME 'b' )\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	helper := NewLDAPOpsHelper(testTracer)
	req := ldap.SearchRequest{BaseDN: "cn=schema", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=subschema)"}

	res, err := helper.Search(context.Background(), h, aliceDN, req, testConn(t))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("got %v, %v", res, err)
	}
	if got := res.Entries[0].GetAttributeValues("attributeTypes"); !slices.Equal(got, []string{"( 1.1 NAME 'a' )", "( 1.2 NAME 'b' )"}) {
		t.Errorf("attributeTypes = %q", got)
	}

	// A schema file that can't be read fails the search.
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "schema", "objectClasses")); err != nil {
		t.Fatal(err)
	}
	res, err = helper.Search(context.Background(), h, aliceDN, req, testConn(t))
	if err == nil || !strings.Contains(err.Error(), "objectClasses") || res.ResultCode != ldap.LDAPResultOperationsError {
		t.Errorf("got %v, %v; want an operations error naming objectClasses", res.ResultCode, err)
	}
}
