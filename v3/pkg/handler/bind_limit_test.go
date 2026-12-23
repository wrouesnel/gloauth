package handler

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// limitedBindHandler is a backend that checks passwords itself, as the unix and pam
// backends do, with failed binds limited to 3 in 10 seconds.
func limitedBindHandler() *bindTestHandler {
	cfg := config.Config{}
	cfg.Behaviors.LimitFailedBinds = true
	cfg.Behaviors.NumberOfFailedBinds = 3
	cfg.Behaviors.PeriodOfFailedBinds = 10
	cfg.Behaviors.BlockFailedBindsFor = 60
	cfg.Behaviors.PruneSourceTableEvery = 600
	cfg.Behaviors.PruneSourcesOlderThan = 600
	return &bindTestHandler{
		backend: config.Backend{
			BaseDN:             "dc=glauth,dc=com",
			NameFormatAsArray:  []string{"cn"},
			GroupFormatAsArray: []string{"ou"},
		},
		cfg: cfg,
		log: zerolog.Nop(),
		user: config.User{
			Name: "custom",
			PassAppCustom: func(_ *config.User, password string) error {
				if password != "correct" {
					return errors.New("wrong password")
				}
				return nil
			},
		},
	}
}

func TestFailedBindsCountTowardsLimit(t *testing.T) {
	for _, tc := range []struct{ name, failDN string }{
		{"custom password check", "cn=custom,dc=glauth,dc=com"},
		{"unknown user", "cn=nobody,dc=glauth,dc=com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := limitedBindHandler()
			helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("bind-test"))
			conn, peer := net.Pipe()
			defer conn.Close()
			defer peer.Close()
			for i := 0; i < 5; i++ {
				_, _ = helper.Bind(context.Background(), h, tc.failDN, "wrong", conn)
			}
			got, err := helper.Bind(context.Background(), h, "cn=custom,dc=glauth,dc=com", "correct", conn)
			if err != nil {
				t.Fatal(err)
			}
			if got != ldap.LDAPResultUnwillingToPerform {
				t.Fatalf("after 5 failed binds, the right password got %v, want %v", got, ldap.LDAPResultUnwillingToPerform)
			}
		})
	}
}

// addrConn is a connection from a given address.
type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

// Connections are served concurrently, so the failed bind table must be safe to use
// from many at once.
func TestConcurrentBinds(t *testing.T) {
	h := limitedBindHandler()
	helper := NewLDAPOpsHelper(noop.NewTracerProvider().Tracer("bind-test"))
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				c := addrConn{conn, &net.TCPAddr{IP: net.IPv4(10, byte(g), byte(i), 1), Port: 1000 + i}}
				_, _ = helper.Bind(context.Background(), h, "cn=custom,dc=glauth,dc=com", "wrong", c)
			}
		}()
	}
	wg.Wait()
}
