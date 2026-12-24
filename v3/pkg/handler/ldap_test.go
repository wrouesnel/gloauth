package handler

import (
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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/rs/zerolog"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/augment"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/stats"
)

// fakeDirectory is an LDAP server standing in for the directory the ldap backend
// proxies. alice binds with "secret", and every search finds her.
type fakeDirectory struct {
	url    string
	srv    *ldap.Server
	once   sync.Once
	closes atomic.Int32
}

func (d *fakeDirectory) Bind(bindDN, pw string, _ net.Conn) (ldap.LDAPResultCode, error) {
	if strings.EqualFold(bindDN, "cn=alice,dc=glauth,dc=com") && pw == "secret" {
		return ldap.LDAPResultSuccess, nil
	}
	return ldap.LDAPResultInvalidCredentials, nil
}

func (d *fakeDirectory) Search(_ string, req ldap.SearchRequest, conn net.Conn) (ldap.ServerSearchResult, error) {
	switch req.BaseDN {
	case "cn=missing,dc=glauth,dc=com":
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultNoSuchObject}, errors.New("no such object")
	case "cn=hangup,dc=glauth,dc=com":
		_ = conn.Close()
		return ldap.ServerSearchResult{ResultCode: ldap.LDAPResultOther}, errors.New("hung up")
	}
	return ldap.ServerSearchResult{
		Entries: []*ldap.Entry{{DN: "cn=alice,dc=glauth,dc=com", Attributes: []*ldap.EntryAttribute{
			{Name: "cn", Values: []string{"alice"}},
			{Name: "mail", Values: []string{"alice@example.com"}},
		}}},
		ResultCode: ldap.LDAPResultSuccess,
	}, nil
}

func (d *fakeDirectory) Close(string, net.Conn) error {
	d.closes.Add(1)
	return nil
}

// stop stops the directory accepting connections.
func (d *fakeDirectory) stop() {
	d.once.Do(d.srv.Close)
}

// startDirectory serves a fake directory on a local port, over TLS if tlsConfig is
// set, until it is stopped or the test ends.
func startDirectory(t *testing.T, tlsConfig *tls.Config) *fakeDirectory {
	t.Helper()
	return startDirectoryAt(t, "127.0.0.1:0", tlsConfig)
}

// startDirectoryAt is startDirectory on a given address.
func startDirectoryAt(t *testing.T, addr string, tlsConfig *tls.Config) *fakeDirectory {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDirectory{url: "ldap://" + ln.Addr().String(), srv: ldap.NewServer()}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
		d.url = "ldaps://" + ln.Addr().String()
	}
	d.srv.BindFunc("", d)
	d.srv.SearchFunc("", d)
	d.srv.CloseFunc("", d)
	go func() { _ = d.srv.Serve(ln) }()
	t.Cleanup(d.stop)
	return d
}

// selfSigned is a TLS configuration with a certificate for 127.0.0.1 nobody trusts.
func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// proxyBackend is an ldap backend for the given directories.
func proxyBackend(urls ...string) config.Backend {
	b := testBackend()
	b.Datastore = "ldap"
	b.Servers = urls
	return b
}

// newTestLdapHandler makes an ldap backend, which looks users up in handlers for
// their OTP secrets.
func newTestLdapHandler(backend config.Backend, handlers ...Handler) ldapHandler {
	logger := zerolog.Nop()
	count := len(handlers) - 1
	return NewLdapHandler(
		Backend(backend),
		Handlers(HandlerWrapper{Handlers: handlers, Count: &count}),
		Logger(&logger),
		Monitor(disabledBindTestMonitor{}),
		Tracer(testTracer),
	).(ldapHandler)
}

// fakeExit replaces the ldap backend's exit, for the handlers made until the test
// ends, with one that sends the exit code on the channel it returns and ends the
// calling goroutine.
func fakeExit(t *testing.T) <-chan int {
	t.Helper()
	codes := make(chan int, 16)
	old := ldapExit
	ldapExit = func(code int) {
		select {
		case codes <- code:
		default:
		}
		runtime.Goexit()
	}
	t.Cleanup(func() { ldapExit = old })
	return codes
}

// exitCode runs f, reporting the code it exits the process with, or -1 if it
// returns.
func exitCode(t *testing.T, f func()) int {
	t.Helper()
	codes := fakeExit(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
	select {
	case code := <-codes:
		return code
	default:
		return -1
	}
}

func init() {
	augment.Register("handler-test", func(config.Backend) (augment.Augmenter, error) { return testAugmenter{}, nil })
	augment.Register("handler-test-fails", func(config.Backend) (augment.Augmenter, error) { return testAugmenter{fail: true}, nil })
	augment.Register("handler-test-broken", func(config.Backend) (augment.Augmenter, error) { return nil, errors.New("broken") })
}

// testAugmenter adds employeeType=staff to every entry, or fails.
type testAugmenter struct{ fail bool }

func (a testAugmenter) Augment(_ context.Context, req *augment.Request) error {
	if a.fail {
		return errors.New("augmenter failed")
	}
	for _, e := range req.Entries {
		e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "employeeType", Values: []string{"staff"}})
	}
	return nil
}

func TestParseURL(t *testing.T) {
	tests := []struct {
		url     string
		want    ldapBackend
		wantErr bool
	}{
		{"ldap://dir.example.com", ldapBackend{Scheme: "ldap", Hostname: "dir.example.com", Port: 389}, false},
		{"ldaps://dir.example.com", ldapBackend{Scheme: "ldaps", Hostname: "dir.example.com", Port: 636}, false},
		{"ldap://dir.example.com:1389", ldapBackend{Scheme: "ldap", Hostname: "dir.example.com", Port: 1389}, false},
		{"http://dir.example.com", ldapBackend{}, true},
		{"ldap://dir.example.com:99999999999999999999", ldapBackend{}, true},
		{"ldap://%zz", ldapBackend{}, true},
	}
	for _, tt := range tests {
		got, err := parseURL(tt.url)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parseURL(%q) = %+v, %v; want %+v, error %v", tt.url, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestLdapHandlerRefusesBadConfiguration(t *testing.T) {
	withAugment := func(name string) config.Backend {
		b := proxyBackend("ldap://127.0.0.1:1")
		b.Augment = []string{name}
		return b
	}
	for name, backend := range map[string]config.Backend{
		"unknown augmenter": withAugment("nonexistent"),
		"broken augmenter":  withAugment("handler-test-broken"),
		"bad URL":           proxyBackend("http://127.0.0.1:1"),
	} {
		t.Run(name, func(t *testing.T) {
			if code := exitCode(t, func() { newTestLdapHandler(backend) }); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
		})
	}
}

func TestLdapHandlerBind(t *testing.T) {
	dir := startDirectory(t, nil)
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "111111"
	}
	cfg := &config.Config{Users: []config.User{
		{Name: "alice", PrimaryGroup: 5000, OTPSecret: totpSecret},
	}}
	empty := newTestConfigHandler(testBackend(), &config.Config{}, nil)
	noOTP := newTestConfigHandler(testBackend(), &config.Config{Users: []config.User{{Name: "alice", PrimaryGroup: 5000}}}, nil)
	otps := newTestConfigHandler(testBackend(), cfg, nil)

	tests := []struct {
		name     string
		handlers []Handler
		password string
		want     ldap.LDAPResultCode
	}{
		{"no local record", []Handler{empty}, "secret", ldap.LDAPResultSuccess},
		{"wrong password", []Handler{empty}, "wrong", ldap.LDAPResultInvalidCredentials},
		{"local record without an OTP", []Handler{noOTP}, "secret", ldap.LDAPResultSuccess},
		{"OTP removed before forwarding", []Handler{empty, otps}, "secret" + code, ldap.LDAPResultSuccess},
		{"wrong OTP", []Handler{otps}, "secret" + wrongCode, ldap.LDAPResultInvalidCredentials},
		{"missing OTP", []Handler{otps}, "secret", ldap.LDAPResultInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestLdapHandler(proxyBackend(dir.url), tt.handlers...)
			got, err := h.Bind("cn=alice,dc=glauth,dc=com", tt.password, testConn(t))
			if err != nil || got != tt.want {
				t.Fatalf("Bind: %v, %v; want %v", got, err, tt.want)
			}
		})
	}

	// Handlers past the count aren't asked.
	h := newTestLdapHandler(proxyBackend(dir.url), empty, otps)
	*h.handlers.Count = 0
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); got != ldap.LDAPResultSuccess {
		t.Errorf("with the OTP handler past the count: %v", got)
	}
}

func TestLdapHandlerSearch(t *testing.T) {
	dir := startDirectory(t, nil)
	backend := proxyBackend(dir.url)
	backend.Augment = []string{"handler-test"}
	h := newTestLdapHandler(backend)
	conn := testConn(t)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}

	search := func(req ldap.SearchRequest) map[string][]string {
		t.Helper()
		res, err := h.Search("cn=alice,dc=glauth,dc=com", req, conn)
		if err != nil || res.ResultCode != ldap.LDAPResultSuccess || len(res.Entries) != 1 {
			t.Fatalf("Search(%+v): %+v, %v", req, res, err)
		}
		return attrs(res.Entries[0])
	}

	// The filter's attributes are put in for the library's filtering to find.
	got := search(ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Scope: ldap.ScopeWholeSubtree, Filter: "(&(cn=alice)(|(objectClass=person)(mail=)))"})
	for name, want := range map[string][]string{
		"cn":           {"alice"},
		"mail":         {""},
		"objectClass":  {"person"},
		"employeeType": {"staff"},
	} {
		if !slices.Equal(got[name], want) {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}

	// "1.1" asks for no attributes, but the filter's are kept for the filtering.
	got = search(ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: "(cn=alice)", Attributes: []string{"1.1"}})
	if !slices.Equal(got["cn"], []string{"alice"}) || got["mail"] != nil {
		t.Errorf("1.1 search: %v", got)
	}

	// Types only: the attributes, without their values.
	got = search(ldap.SearchRequest{BaseDN: "", Filter: "(cn=alice)", TypesOnly: true})
	for _, name := range []string{"cn", "mail"} {
		if v, ok := got[name]; !ok || len(v) != 0 {
			t.Errorf("types only %s: %q, %v", name, v, ok)
		}
	}

	// The directory's errors are passed on.
	res, err := h.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{BaseDN: "cn=missing,dc=glauth,dc=com", Filter: "(cn=alice)"}, conn)
	if err == nil || res.ResultCode != ldap.LDAPResultNoSuchObject {
		t.Errorf("missing base: %v, %v", res.ResultCode, err)
	}
}

func TestLdapHandlerAugmenterFails(t *testing.T) {
	dir := startDirectory(t, nil)
	backend := proxyBackend(dir.url)
	backend.Augment = []string{"handler-test-fails"}
	h := newTestLdapHandler(backend)
	res, err := h.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: "(cn=alice)"}, testConn(t))
	if err == nil || res.ResultCode != ldap.LDAPResultOperationsError {
		t.Errorf("got %v, %v; want an operations error", res.ResultCode, err)
	}
}

func TestLdapHandlerOverTLS(t *testing.T) {
	dir := startDirectory(t, selfSigned(t))
	backend := proxyBackend(dir.url)
	backend.Insecure = true
	h := newTestLdapHandler(backend)
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind over TLS: %v, %v", got, err)
	}
}

func TestLdapHandlerWithoutHealthyServers(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	h.lock.Lock()
	for i := range h.servers {
		h.servers[i].Status = Down
	}
	h.lock.Unlock()
	if got, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", testConn(t)); err == nil || got != ldap.LDAPResultOperationsError {
		t.Errorf("Bind: %v, %v", got, err)
	}
	if res, _ := h.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: "(cn=alice)"}, testConn(t)); res.ResultCode != ldap.LDAPResultOperationsError {
		t.Errorf("Search: %v", res.ResultCode)
	}
}

func TestLdapHandlerPicksTheFastestServer(t *testing.T) {
	logger := zerolog.Nop()
	h := ldapHandler{log: &logger, lock: &sync.Mutex{}, servers: []ldapBackend{
		{Hostname: "down", Status: Down},
		{Hostname: "slow", Status: Up, Ping: time.Second},
		{Hostname: "fast", Status: Up, Ping: time.Millisecond},
	}}
	if got, err := h.getBestServer(); err != nil || got.Hostname != "fast" {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestLdapHandlerUnsupportedOperations(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	conn := testConn(t)
	for op, do := range map[string]func() (ldap.LDAPResultCode, error){
		"add":    func() (ldap.LDAPResultCode, error) { return h.Add(aliceDN, ldap.AddRequest{}, conn) },
		"modify": func() (ldap.LDAPResultCode, error) { return h.Modify(aliceDN, ldap.ModifyRequest{}, conn) },
		"delete": func() (ldap.LDAPResultCode, error) { return h.Delete(aliceDN, aliceDN, conn) },
	} {
		if code, err := do(); err != nil || code != ldap.LDAPResultInsufficientAccessRights {
			t.Errorf("%s: %v, %v", op, code, err)
		}
	}
	if found, _, _ := h.FindUser(context.Background(), "alice", false); found {
		t.Error("FindUser found a user")
	}
	if found, _, _ := h.FindGroup(context.Background(), "people"); found {
		t.Error("FindGroup found a group")
	}
}

func TestLdapHandlerClose(t *testing.T) {
	dir := startDirectory(t, nil)
	h := newTestLdapHandler(proxyBackend(dir.url))
	conn := testConn(t)
	if got, _ := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); got != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v", got)
	}
	before := statValue(stats.Backend, "closes")
	if err := h.Close("cn=alice,dc=glauth,dc=com", conn); err != nil {
		t.Fatal(err)
	}
	h.lock.Lock()
	_, ok := h.sessions[connID(conn)]
	h.lock.Unlock()
	if ok {
		t.Error("the session outlived its connection")
	}
	if got := statValue(stats.Backend, "closes"); got != before+1 {
		t.Errorf("backend closes = %d, want %d", got, before+1)
	}
}
