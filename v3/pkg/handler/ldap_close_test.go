package handler

import (
	"testing"
	"time"

	"github.com/glauth/ldap"
)

// When a client's connection closes, so does the backend's connection to the
// directory for it.
func TestLdapHandlerCloseClosesTheDirectoryConnection(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	conn := testConn(t)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	before := dir.closes.Load()
	if err := h.Close("cn=alice,dc=glauth,dc=com", conn); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); dir.closes.Load() == before; {
		if time.Now().After(deadline) {
			t.Fatal("the directory connection was still open 5s after the client's closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
