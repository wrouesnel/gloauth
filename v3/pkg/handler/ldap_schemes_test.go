package handler

import "testing"

// Each directory server is checked with its own scheme.
func TestLdapHandlerMixedSchemes(t *testing.T) {
	ldaps := startDirectory(t, selfSigned(t))
	plain := startDirectory(t, nil)
	backend := proxyBackend(ldaps.url, plain.url)
	backend.Insecure = true
	h := newTestLdapHandler(backend)
	h.lock.Lock()
	statuses := []ldapBackendStatus{h.servers[0].Status, h.servers[1].Status}
	h.lock.Unlock()
	if statuses[0] != Up || statuses[1] != Up {
		t.Errorf("statuses of an ldaps and an ldap server %v, want [Up Up]", statuses)
	}
}
