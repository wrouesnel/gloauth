package handler

import (
	"testing"

	"github.com/glauth/ldap"
)

// Filters with items other than equality, such as ordering and extensible matches,
// are forwarded too.
func TestLdapHandlerSearchesWithAnyFilter(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	conn := testConn(t)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	for _, filter := range []string{
		"(&(cn=alice)(uidNumber>=1000))",
		"(uidNumber<=1000)",
		"(cn~=alise)",
		"(cn:caseExactMatch:=alice)",
	} {
		t.Run(filter, func(t *testing.T) {
			res, err := h.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Scope: ldap.ScopeWholeSubtree, Filter: filter}, conn)
			if err != nil || res.ResultCode != ldap.LDAPResultSuccess || len(res.Entries) != 1 {
				t.Errorf("got %v with %d entries, %v", res.ResultCode, len(res.Entries), err)
			}
		})
	}
}
