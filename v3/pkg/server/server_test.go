package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"plugin"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/wrouesnel/gloauth/v3/internal/monitoring"
	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// syncBuffer is a log destination that can be read while the server writes to it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var nopLogger = zerolog.Nop()

func newServer(t *testing.T, cfg *config.Config, opts ...Option) (*LdapSvc, error) {
	t.Helper()
	return NewServer(append([]Option{
		Logger(nopLogger),
		Config(cfg),
		Monitor(monitoring.NewMonitor(&nopLogger)),
		Tracer(noop.NewTracerProvider().Tracer("test")),
		Context(context.Background()),
	}, opts...)...)
}

func configBackend() config.Backend {
	return config.Backend{Datastore: "config", BaseDN: "dc=glauth,dc=com",
		NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
}

// bindResult binds to the server with a wrong password, and returns the result code.
func bindResult(t *testing.T, dial func() (*ldap.Conn, error)) ldap.LDAPResultCode {
	t.Helper()
	var conn *ldap.Conn
	var err error
	for deadline := time.Now().Add(5 * time.Second); ; {
		if conn, err = dial(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer conn.Close()
	err = conn.Bind("cn=nobody,dc=glauth,dc=com", "wrong")
	var lerr *ldap.Error
	if !errors.As(err, &lerr) {
		t.Fatalf("bind: %v", err)
	}
	return lerr.ResultCode
}

// serve runs listen, returning a channel that gets its result.
func serve(listen func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- listen() }()
	return done
}

func waitStopped(t *testing.T, done chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("%s stopped with %v", what, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s didn't stop on Shutdown", what)
	}
}

func dialLDAP(addr string) func() (*ldap.Conn, error) {
	return func() (*ldap.Conn, error) { return ldap.Dial("tcp", addr) }
}

func dialLDAPS(addr string) func() (*ldap.Conn, error) {
	return func() (*ldap.Conn, error) {
		return ldap.DialTLS("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a test certificate
	}
}

func TestServesLDAP(t *testing.T) {
	cfg := &config.Config{
		Backends: []config.Backend{configBackend()},
		LDAP:     config.LDAP{Enabled: true, Listen: freeAddr(t)},
	}
	var logs syncBuffer
	s, err := newServer(t, cfg, Logger(zerolog.New(&logs)), StartTLSConfig(selfSigned(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enabling LDAP over TLS", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %q: %s", want, logs.String())
		}
	}
	done := serve(s.ListenAndServe)
	if got := bindResult(t, dialLDAP(cfg.LDAP.Listen)); got != ldap.LDAPResultInvalidCredentials {
		t.Errorf("LDAP bind result = %d, want invalid credentials", got)
	}
	s.Shutdown()
	waitStopped(t, done, "LDAP")
}

func TestServesLDAPS(t *testing.T) {
	cfg := &config.Config{
		Backends: []config.Backend{configBackend()},
		LDAPS:    config.LDAPS{Enabled: true, Listen: freeAddr(t)},
	}
	var logs syncBuffer
	s, err := newServer(t, cfg, Logger(zerolog.New(&logs)), LDAPSTLSConfig(selfSigned(t)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "enabling LDAPS") {
		t.Errorf("logs lack LDAPS: %s", logs.String())
	}
	done := serve(s.ListenAndServeTLS)
	if got := bindResult(t, dialLDAPS(cfg.LDAPS.Listen)); got != ldap.LDAPResultInvalidCredentials {
		t.Errorf("LDAPS bind result = %d, want invalid credentials", got)
	}
	s.Shutdown()
	waitStopped(t, done, "LDAPS")
}

// The binary serves LDAP and LDAPS from one server, and calls Shutdown once, on
// SIGTERM: both listeners stop, and nothing panics.
func TestShutdownStopsLDAPAndLDAPS(t *testing.T) {
	cfg := &config.Config{
		Backends: []config.Backend{configBackend()},
		LDAP:     config.LDAP{Enabled: true, Listen: freeAddr(t)},
		LDAPS:    config.LDAPS{Enabled: true, Listen: freeAddr(t)},
	}
	s, err := newServer(t, cfg, LDAPSTLSConfig(selfSigned(t)))
	if err != nil {
		t.Fatal(err)
	}
	ldapDone := serve(s.ListenAndServe)
	ldapsDone := serve(s.ListenAndServeTLS)
	if got := bindResult(t, dialLDAP(cfg.LDAP.Listen)); got != ldap.LDAPResultInvalidCredentials {
		t.Errorf("LDAP bind result = %d, want invalid credentials", got)
	}
	if got := bindResult(t, dialLDAPS(cfg.LDAPS.Listen)); got != ldap.LDAPResultInvalidCredentials {
		t.Errorf("LDAPS bind result = %d, want invalid credentials", got)
	}

	s.Shutdown()
	waitStopped(t, ldapDone, "LDAP")
	waitStopped(t, ldapsDone, "LDAPS")
}

func TestListenErrors(t *testing.T) {
	cfg := &config.Config{
		Backends: []config.Backend{configBackend()},
		LDAP:     config.LDAP{Listen: "127.0.0.1:-1"},
		LDAPS:    config.LDAPS{Listen: "127.0.0.1:-1"},
	}
	s, err := newServer(t, cfg, LDAPSTLSConfig(selfSigned(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ListenAndServe(); err == nil {
		t.Error("ListenAndServe on a bad address succeeded")
	}
	if err := s.ListenAndServeTLS(); err == nil {
		t.Error("ListenAndServeTLS on a bad address succeeded")
	}
}

// fakePlugin is a loaded plugin with the given symbols.
type fakePlugin map[string]plugin.Symbol

func (p fakePlugin) Lookup(name string) (plugin.Symbol, error) {
	if sym, ok := p[name]; ok {
		return sym, nil
	}
	return nil, errors.New("no symbol " + name)
}

func withPlugins(t *testing.T, plugins map[string]fakePlugin) {
	t.Helper()
	saved := openPlugin
	openPlugin = func(path string) (pluginSymbols, error) {
		if p, ok := plugins[path]; ok {
			return p, nil
		}
		return nil, errors.New("no plugin " + path)
	}
	t.Cleanup(func() { openPlugin = saved })
}

func TestPlugins(t *testing.T) {
	var made []string
	newHandler := func(opts ...handler.Option) handler.Handler {
		made = append(made, "plugin")
		return handler.NewConfigHandler(opts...)
	}
	withPlugins(t, map[string]fakePlugin{
		"good.so":    {"NewPluginHandler": newHandler},
		"badtype.so": {"NewPluginHandler": func() {}},
		"nosym.so":   {},
	})

	plugged := func(path string) config.Backend {
		return config.Backend{Datastore: "plugin", Plugin: path, PluginHandler: "NewPluginHandler", BaseDN: "dc=glauth,dc=com"}
	}
	cfg := &config.Config{
		Helper:   config.Helper{Enabled: true, Datastore: "plugin", Plugin: "good.so", PluginHandler: "NewPluginHandler"},
		Backends: []config.Backend{plugged("good.so")},
	}
	if _, err := newServer(t, cfg); err != nil {
		t.Fatal(err)
	}
	if len(made) != 2 {
		t.Errorf("handlers made by the plugin = %d, want the helper and the backend", len(made))
	}

	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "missing.so", want: "Unable to load specified helper plugin: no plugin missing.so"},
		{path: "nosym.so", want: "unable to find 'NewPluginHandler' in loaded helper plugin"},
		{path: "badtype.so", want: "loaded helper plugin lacks a proper NewPluginHandler function"},
	} {
		cfg := &config.Config{Helper: config.Helper{Enabled: true, Datastore: "plugin", Plugin: tc.path, PluginHandler: "NewPluginHandler"}}
		if _, err := newServer(t, cfg); err == nil || err.Error() != tc.want {
			t.Errorf("helper %s: error %v, want %q", tc.path, err, tc.want)
		}
	}
	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "missing.so", want: "unable to load specified backend plugin: no plugin missing.so"},
		{path: "nosym.so", want: "unable to find 'NewPluginHandler' in loaded backend plugin"},
		{path: "badtype.so", want: "loaded backend plugin lacks a proper NewPluginHandler function"},
	} {
		cfg := &config.Config{Backends: []config.Backend{plugged(tc.path)}}
		if _, err := newServer(t, cfg); err == nil || err.Error() != tc.want {
			t.Errorf("backend %s: error %v, want %q", tc.path, err, tc.want)
		}
	}
}

// Without cgo, or without the file, plugins can't be loaded.
func TestRealPluginLoadFails(t *testing.T) {
	cfg := &config.Config{Backends: []config.Backend{{Datastore: "plugin", Plugin: "/nonexistent/plugin.so"}}}
	if _, err := newServer(t, cfg); err == nil || !strings.Contains(err.Error(), "unable to load specified backend plugin") {
		t.Errorf("error = %v", err)
	}
}

// The servertest backend is registered once per process, and calls registeredMade
// as it's made.
var (
	registerOnce   sync.Once
	registeredMade func(...handler.Option)
)

func TestBackendsAndHelpers(t *testing.T) {
	// The ldap backend stops the process unless its servers answer.
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()

	registered := 0
	registerOnce.Do(func() {
		backends.Register("servertest", func(opts ...handler.Option) handler.Handler {
			registeredMade(opts...)
			return handler.NewConfigHandler(opts...)
		})
	})
	registeredMade = func(...handler.Option) { registered++ }
	var logs syncBuffer
	cfg := &config.Config{
		YubikeyClientID: "1",
		YubikeySecret:   "c2VjcmV0",
		Helper:          config.Helper{Enabled: true, Datastore: "config"},
		Backends: []config.Backend{
			configBackend(),
			{Datastore: "ldap", Servers: []string{"ldap://" + upstream.Addr().String()}, BaseDN: "dc=glauth,dc=com"},
			{Datastore: "owncloud", Servers: []string{"https://127.0.0.1:1"}, BaseDN: "dc=glauth,dc=com"},
			{Datastore: "servertest", BaseDN: "dc=glauth,dc=com"},
		},
	}
	s, err := newServer(t, cfg, Logger(zerolog.New(&logs)))
	if err != nil {
		t.Fatal(err)
	}
	if s.yubiAuth == nil {
		t.Error("the Yubikey client wasn't made")
	}
	if registered != 1 {
		t.Errorf("the registered backend was made %d times", registered)
	}
	for _, want := range []string{`"datastore":"config","message":"Using helper"`, `"datastore":"ldap","position":1`,
		`"datastore":"owncloud","position":2`, `"datastore":"servertest","position":3`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %s: %s", want, logs.String())
		}
	}
}

func TestConfigurationErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want string
	}{
		{name: "bad yubikey secret", cfg: config.Config{YubikeyClientID: "1", YubikeySecret: "!!!"}, want: "Yubikey Auth failed"},
		{name: "unknown helper", cfg: config.Config{Helper: config.Helper{Enabled: true, Datastore: "nonesuch"}},
			want: "unsupported helper nonesuch"},
		{name: "unknown backend", cfg: config.Config{Backends: []config.Backend{{Datastore: "nonesuch"}}},
			want: "unsupported backend nonesuch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newServer(t, &tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
