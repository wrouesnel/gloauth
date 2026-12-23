package handler

import (
	"encoding/hex"
	"net"
	"testing"

	"github.com/GeertJohan/yubigo"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/crypto/bcrypt"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

var testTracer = noop.NewTracerProvider().Tracer("handler-test")

// testBackend is the backend most tests serve: dc=glauth,dc=com, with users and
// groups named by cn and ou.
func testBackend() config.Backend {
	return config.Backend{
		BaseDN:             "dc=glauth,dc=com",
		NameFormatAsArray:  []string{"cn"},
		GroupFormatAsArray: []string{"ou"},
		SSHKeyAttr:         "sshPublicKey",
	}
}

// newTestConfigHandler makes a config backend serving cfg's users and groups.
func newTestConfigHandler(backend config.Backend, cfg *config.Config, yubi *yubigo.YubiAuth) configHandler {
	logger := zerolog.Nop()
	return NewConfigHandler(
		Backend(backend),
		Logger(&logger),
		Config(cfg),
		YubiAuth(yubi),
		LDAPHelper(NewLDAPOpsHelper(testTracer)),
		Monitor(disabledBindTestMonitor{}),
		Tracer(testTracer),
	).(configHandler)
}

// testConn is one end of an in-memory connection, closed when the test ends.
func testConn(t *testing.T) net.Conn {
	t.Helper()
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
	})
	return conn
}

// bcryptHex hashes a password as configured in PassBcrypt.
func bcryptHex(t *testing.T, password string) string {
	t.Helper()
	raw, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// dns lists the entries' DNs.
func dns(entries []*ldap.Entry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.DN)
	}
	return out
}
