package handler

import (
	"context"
	"errors"
	"testing"

	"github.com/glauth/ldap"
)

// errOpsHandler is a config backend whose directory listings can fail.
type errOpsHandler struct {
	configHandler
	accountsErr error
	groupsErr   error
}

func (h errOpsHandler) FindPosixAccounts(ctx context.Context, hierarchy string) ([]*ldap.Entry, error) {
	if h.accountsErr != nil {
		return nil, h.accountsErr
	}
	return h.configHandler.FindPosixAccounts(ctx, hierarchy)
}

func (h errOpsHandler) FindPosixGroups(ctx context.Context, hierarchy string) ([]*ldap.Entry, error) {
	if h.groupsErr != nil {
		return nil, h.groupsErr
	}
	return h.configHandler.FindPosixGroups(ctx, hierarchy)
}

// When the backend can't list its users or groups, a search must fail rather than
// answer with what it could find, or nothing: a client told a user doesn't exist
// may act on it.
func TestSearchFailsWhenTheBackendDoes(t *testing.T) {
	backendErr := errors.New("backend unavailable")
	tests := []struct {
		name     string
		base     string
		scope    int
		filter   string
		accounts bool // the account listing fails, not the group listing
	}{
		{"whole tree, groups", "dc=glauth,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", false},
		{"whole tree, accounts", "dc=glauth,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", true},
		{"groups node", "ou=groups,dc=glauth,dc=com", ldap.ScopeSingleLevel, "(objectClass=*)", false},
		{"users node, groups", "ou=users,dc=glauth,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", false},
		{"users node, accounts", "ou=users,dc=glauth,dc=com", ldap.ScopeWholeSubtree, "(objectClass=*)", true},
		{"group, groups", "ou=people,ou=users,dc=glauth,dc=com", ldap.ScopeBaseObject, "(objectClass=*)", false},
		{"group, accounts", "ou=people,ou=users,dc=glauth,dc=com", ldap.ScopeSingleLevel, "(objectClass=*)", true},
		{"account", aliceDN, ldap.ScopeBaseObject, "(objectClass=posixAccount)", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := errOpsHandler{configHandler: newTestConfigHandler(testBackend(), treeConfig(), nil)}
			if tt.accounts {
				h.accountsErr = backendErr
			} else {
				h.groupsErr = backendErr
			}
			res, err := NewLDAPOpsHelper(testTracer).Search(context.Background(), h, aliceDN,
				ldap.SearchRequest{BaseDN: tt.base, Scope: tt.scope, Filter: tt.filter}, testConn(t))
			if err == nil || res.ResultCode != ldap.LDAPResultOperationsError {
				t.Fatalf("got %v with %d entries, error %v; want an operations error", res.ResultCode, len(res.Entries), err)
			}
		})
	}
}
