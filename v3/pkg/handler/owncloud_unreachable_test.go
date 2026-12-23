package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
)

// A bind while ownCloud can't be reached is refused, rather than failing the
// handler.
func TestOwnCloudBindWhileUnreachable(t *testing.T) {
	srv := httptest.NewServer(nil)
	srv.Close()
	logger := zerolog.Nop()
	backend := testBackend()
	backend.Servers = []string{srv.URL}
	h := NewOwnCloudHandler(Backend(backend), Logger(&logger), Monitor(disabledBindTestMonitor{}), Tracer(testTracer))
	got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t))
	if err != nil || got != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("got %v, %v; want %v", got, err, ldap.LDAPResultInvalidCredentials)
	}
}
