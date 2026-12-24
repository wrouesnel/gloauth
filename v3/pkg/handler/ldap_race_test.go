package handler

import (
	"net"
	"testing"
	"time"
)

// New sessions pick a server while the monitor updates the servers' health, so
// picking one must be safe to do meanwhile. Run with -race.
func TestLdapHandlerPicksServersWhileMonitoring(t *testing.T) {
	old := ldapPingEvery
	ldapPingEvery = time.Millisecond
	t.Cleanup(func() { ldapPingEvery = old })
	fakeExit(t) // the monitor outlives the directory
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))

	for end := time.Now().Add(100 * time.Millisecond); time.Now().Before(end); {
		conn, peer := net.Pipe()
		_, _ = h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn)
		_ = h.Close("cn=alice,dc=glauth,dc=com", conn)
		_ = peer.Close()
	}
}
