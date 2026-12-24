package handler

import (
	"strings"
	"testing"
	"time"

	"github.com/glauth/ldap"
)

// fastMonitoring makes the handlers made until the test ends check their servers
// every 10ms.
func fastMonitoring(t *testing.T) {
	t.Helper()
	old := ldapPingEvery
	ldapPingEvery = 10 * time.Millisecond
	t.Cleanup(func() { ldapPingEvery = old })
}

// bindsAgain waits for binds through h to work.
func bindsAgain(t *testing.T, h ldapHandler) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); got == ldap.LDAPResultSuccess {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("binds didn't work again within 10s of the directory coming back")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// While the directory is down, the backend's requests fail, but gloauth keeps
// running, and serves them again once it's back.
func TestLdapHandlerSurvivesOutages(t *testing.T) {
	fastMonitoring(t)
	codes := fakeExit(t)
	dir := startDirectory(t, nil)
	addr := strings.TrimPrefix(dir.url, "ldap://")
	h := newTestLdapHandler(proxyBackend(dir.url))

	dir.stop()
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); err == nil || got != ldap.LDAPResultOperationsError {
		t.Errorf("Bind while the directory is down: %v, %v", got, err)
	}
	// Give the monitor time to check the servers several times.
	time.Sleep(100 * time.Millisecond)
	select {
	case code := <-codes:
		t.Fatalf("the backend exited with %d when the directory went down", code)
	default:
	}
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); err == nil || got != ldap.LDAPResultOperationsError {
		t.Errorf("Bind with no healthy server: %v, %v", got, err)
	}

	startDirectoryAt(t, addr, nil)
	bindsAgain(t, h)
}

// gloauth starts while the directory is down, and serves its requests once it's
// up.
func TestLdapHandlerStartsDuringAnOutage(t *testing.T) {
	fastMonitoring(t)
	dir := startDirectory(t, nil)
	addr := strings.TrimPrefix(dir.url, "ldap://")
	dir.stop()

	var h ldapHandler
	if code := exitCode(t, func() { h = newTestLdapHandler(proxyBackend(dir.url)) }); code != -1 {
		t.Fatalf("the backend exited with %d when the directory was down", code)
	}
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); err == nil || got != ldap.LDAPResultOperationsError {
		t.Errorf("Bind while the directory is down: %v, %v", got, err)
	}

	startDirectoryAt(t, addr, nil)
	bindsAgain(t, h)
}
