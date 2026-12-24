package handler

import (
	"errors"
	"testing"

	"github.com/glauth/ldap"
)

// A search the directory can't answer fails, rather than the handler: here the
// directory hangs up, and the client library can't encode a filter.
func TestLdapHandlerSearchFailures(t *testing.T) {
	dir := startDirectory(t, nil)
	tests := []struct {
		name, base, filter string
		want               ldap.LDAPResultCode
	}{
		{"directory hangs up", "cn=hangup,dc=glauth,dc=com", "(cn=alice)", ldap.ErrorNetwork},
		{"filter the client can't encode", "dc=glauth,dc=com", "(cn=alice", ldap.ErrorFilterCompile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestLdapHandler(proxyBackend(dir.url))
			conn := testConn(t)
			if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
				t.Fatalf("Bind: %v", got)
			}
			res, err := h.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{BaseDN: tt.base, Filter: tt.filter}, conn)
			if err == nil || res.ResultCode != tt.want {
				t.Errorf("got %v, %v; want %v", res.ResultCode, err, tt.want)
			}
		})
	}
}

func TestSearchErrorCode(t *testing.T) {
	if got := searchErrorCode(ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("gone"))); got != ldap.LDAPResultNoSuchObject {
		t.Errorf("an LDAP error's code: %v", got)
	}
	if got := searchErrorCode(errors.New("something else")); got != ldap.LDAPResultOperationsError {
		t.Errorf("another error's code: %v", got)
	}
}
