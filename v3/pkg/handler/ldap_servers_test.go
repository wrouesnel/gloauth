package handler

import (
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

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

// The monitor checks the servers when asked.
func TestLdapHandlerChecksServersWhenAsked(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	before := dir.closes.Load()
	h.doPing <- true
	for deadline := time.Now().Add(5 * time.Second); dir.closes.Load() == before; {
		if time.Now().After(deadline) {
			t.Fatal("the directory wasn't checked within 5s of asking")
		}
		time.Sleep(time.Millisecond)
	}
}

// A directory server whose certificate isn't trusted isn't used.
func TestLdapHandlerUntrustedCertificate(t *testing.T) {
	dir := startDirectory(t, selfSigned(t))
	h := newTestLdapHandler(proxyBackend(dir.url))
	h.lock.Lock()
	status := h.servers[0].Status
	h.lock.Unlock()
	if status != Down {
		t.Errorf("status %v, want Down", status)
	}
}

// A session that can't be opened asks the monitor to check the servers, without
// waiting for it if it's busy.
func TestLdapHandlerDoesNotWaitForABusyMonitor(t *testing.T) {
	dir := startDirectory(t, nil)
	dir.stop()
	server, err := parseURL(dir.url)
	if err != nil {
		t.Fatal(err)
	}
	server.Status = Up
	logger := zerolog.Nop()
	h := ldapHandler{
		backend: proxyBackend(dir.url), log: &logger, lock: &sync.Mutex{},
		sessions: map[string]ldapSession{}, servers: []ldapBackend{server},
		doPing: make(chan bool), // with no monitor to take the request
	}
	if _, err := h.getSession(testConn(t)); err == nil {
		t.Error("a session was opened to a directory that's down")
	}

	// A monitor ready for it gets the request.
	h.doPing = make(chan bool, 1)
	if _, err := h.getSession(testConn(t)); err == nil {
		t.Error("a session was opened to a directory that's down")
	}
	if len(h.doPing) != 1 {
		t.Error("the monitor wasn't asked to check the servers")
	}
}
