package handler

import (
	"testing"

	"github.com/glauth/ldap"
)

// A directory server that's down doesn't stop the backend using the others.
func TestLdapHandlerWithAServerDown(t *testing.T) {
	up := startDirectory(t, nil)
	down := startDirectory(t, nil)
	down.stop()

	var h ldapHandler
	if code := exitCode(t, func() { h = newTestLdapHandler(proxyBackend(down.url, up.url)) }); code != -1 {
		t.Fatalf("exited with %d", code)
	}
	h.lock.Lock()
	statuses := []ldapBackendStatus{h.servers[0].Status, h.servers[1].Status}
	h.lock.Unlock()
	if statuses[0] != Down || statuses[1] != Up {
		t.Errorf("statuses %v, want [Down Up]", statuses)
	}
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); got != ldap.LDAPResultSuccess {
		t.Errorf("Bind: %v, %v", got, err)
	}
}
