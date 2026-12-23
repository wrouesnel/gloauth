package idp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// Configs that can't work stop the provider starting, saying what's wrong.
func TestNewRefusesBadConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	badKeyDir := t.TempDir()
	writeFiles(t, badKeyDir, map[string]string{signingKeyFile: "not a key"})
	adminFile := func(content string) string {
		path := filepath.Join(t.TempDir(), adminFileName)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		cfg  config.OIDC
		want string
	}{
		{"no domain or issuer", config.OIDC{}, "set domain or issuer"},
		{"issuer not http(s)", config.OIDC{Issuer: "ftp://auth.example.test"}, "not an http(s) URL"},
		{"issuer with a query", config.OIDC{Issuer: "https://auth.example.test/?tenant=1"}, "oidc:"},
		{"client secrets", config.OIDC{Domain: "example.test", ClientSecrets: "sometimes"}, "clientSecrets must be"},
		{"admin reauth not a duration", config.OIDC{Domain: "example.test", AdminReauthAfter: "soon"}, "adminReauthAfter"},
		{"admin reauth negative", config.OIDC{Domain: "example.test", AdminReauthAfter: "-5m"}, "adminReauthAfter"},
		{"offline idle negative", config.OIDC{Domain: "example.test", OfflineIdle: -time.Hour}, "can't be negative"},
		{"offline lifetime negative", config.OIDC{Domain: "example.test", OfflineLifetime: -time.Hour}, "can't be negative"},
		{"admin groups without state", config.OIDC{Domain: "example.test", AdminGroups: []string{"admins"}}, "needs stateDir or adminFile"},
		{"admin file unreadable", config.OIDC{Domain: "example.test", AdminFile: filepath.Join(file, adminFileName)}, "oidc:"},
		{"admin file not TOML", config.OIDC{Domain: "example.test", AdminFile: adminFile("clients = 3\n")}, adminFileName},
		{"admin file session lifetime", config.OIDC{Domain: "example.test", AdminFile: adminFile("sessionLifetime = \"a while\"\n")}, "not a duration"},
		{"admin file zero session lifetime", config.OIDC{Domain: "example.test", AdminFile: adminFile("sessionLifetime = \"0s\"\n")}, "not a duration"},
		{"app in both files", config.OIDC{Domain: "example.test", Clients: []config.OIDCClient{{ID: testApp}},
			AdminFile: adminFile("[[clients]]\nid = \"" + testApp + "\"\n")}, "in both"},
		{"app without id", config.OIDC{Domain: "example.test", Clients: []config.OIDCClient{{RedirectURIs: []string{testRedirect}}}}, "has no id"},
		{"app needs redirect URIs", config.OIDC{Domain: "example.test", Clients: []config.OIDCClient{{ID: "app.example.org"}}}, "needs redirectURIs"},
		{"app redirect not fixed", config.OIDC{Domain: "example.test", Clients: []config.OIDCClient{{ID: "app", RedirectURIs: []string{"https://*.example.org/"}}}}, "fixed host"},
		{"state dir under a file", config.OIDC{Domain: "example.test", StateDir: filepath.Join(file, "state")}, "not a directory"},
		{"bad signing key", config.OIDC{Domain: "example.test", StateDir: badKeyDir}, "loading keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg, users, zerolog.Nop())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// An issuer with a path serves everything under it.
func TestIssuerWithPath(t *testing.T) {
	cfg := config.OIDC{Issuer: "https://example.test/auth/", Domain: "example.test"}
	if issuer, err := Issuer(cfg); err != nil || issuer != "https://example.test/auth" {
		t.Fatalf("issuer %q, %v", issuer, err)
	}
	h := newHarness(t, cfg)
	resp, body := h.get("/auth/.well-known/openid-configuration")
	var discovery map[string]any
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &discovery) != nil {
		t.Fatalf("discovery under the path: %d %s", resp.StatusCode, body)
	}
	if discovery["issuer"] != "https://example.test/auth" || discovery["authorization_endpoint"] != "https://example.test/auth/authorize" {
		t.Fatalf("discovery: %v", discovery)
	}
	if resp, _ := h.get("/auth/logout"); resp.Header.Get("Location") != "/auth/logged-out" {
		t.Fatalf("signing out goes to %q", resp.Header.Get("Location"))
	}
	if resp, _ := h.get("/.well-known/openid-configuration"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("discovery outside the path: %d", resp.StatusCode)
	}
}

// An http issuer, for testing behind a proxy that doesn't do TLS, is allowed, and
// its cookies aren't marked secure, or browsers wouldn't send them back.
func TestHTTPIssuer(t *testing.T) {
	h := newHarness(t, config.OIDC{Issuer: "http://auth.example.test"})
	_, body := h.get("/.well-known/openid-configuration")
	if !strings.Contains(body, `"issuer":"http://auth.example.test"`) {
		t.Fatalf("discovery: %s", body)
	}
	login, _ := h.startLogin(testApp, testRedirect)
	resp := h.submitLogin(login, "alice", "correct horse")
	var found bool
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			found = true
			if c.Secure {
				t.Error("session cookie marked secure for an http issuer")
			}
		}
	}
	if !found {
		t.Fatal("no session cookie")
	}
	if app := h.followToApp(resp); app.Query().Get("code") == "" {
		t.Fatalf("no code: %s", app)
	}
}

// freeAddr is an address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// writeCert writes a self-signed certificate for 127.0.0.1, returning a pool that
// trusts it.
func writeCert(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeFiles(t, dir, map[string]string{
		"cert.pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"key.pem":  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	})
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	return certPath, keyPath, pool
}

// run starts p.Run, returning a function that stops it and returns what Run did.
func run(t *testing.T, p *Provider) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	t.Cleanup(cancel)
	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("Run didn't stop")
			return nil
		}
	}
}

// waitFor fetches url until it answers, returning the body.
func waitFor(t *testing.T, c *http.Client, url string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := c.Get(url)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return string(body)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never answered: %v", url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunServesHTTP(t *testing.T) {
	addr := freeAddr(t)
	defer func(l string) { defaultListen = l }(defaultListen)
	defaultListen = addr // Listen isn't set, so Run uses the default
	p, err := New(config.OIDC{Domain: "example.test"}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	stop := run(t, p)
	if body := waitFor(t, http.DefaultClient, "http://"+addr+"/.well-known/openid-configuration"); !strings.Contains(body, "https://auth.example.test") {
		t.Fatalf("discovery: %s", body)
	}
	if err := stop(); err != nil {
		t.Fatalf("Run returned %v after being stopped", err)
	}
	if _, err := http.Get("http://" + addr + "/"); err == nil {
		t.Fatal("still serving after being stopped")
	}
}

func TestRunServesHTTPS(t *testing.T) {
	addr := freeAddr(t)
	certPath, keyPath, pool := writeCert(t, t.TempDir())
	p, err := New(config.OIDC{Domain: "example.test", Listen: addr, TLSCertPath: certPath, TLSKeyPath: keyPath}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	stop := run(t, p)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	if body := waitFor(t, c, "https://"+addr+"/.well-known/openid-configuration"); !strings.Contains(body, "https://auth.example.test") {
		t.Fatalf("discovery: %s", body)
	}
	if err := stop(); err != nil {
		t.Fatalf("Run returned %v after being stopped", err)
	}
}

func TestRunFails(t *testing.T) {
	dir := t.TempDir()
	p, err := New(config.OIDC{Domain: "example.test", Listen: freeAddr(t),
		TLSCertPath: filepath.Join(dir, "missing.pem"), TLSKeyPath: filepath.Join(dir, "missing.key")}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "TLS certificate") {
		t.Fatalf("missing certificate: %v", err)
	}

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	p, err = New(config.OIDC{Domain: "example.test", Listen: busy.Addr().String()}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Run(context.Background()); err == nil {
		t.Fatal("served on an address in use")
	}
}

// While it runs, the provider expires old state and picks up changes to the admin
// file.
func TestRunMaintains(t *testing.T) {
	defer func(d time.Duration) { maintenanceInterval = d }(maintenanceInterval)
	maintenanceInterval = 10 * time.Millisecond
	adminPath := filepath.Join(t.TempDir(), adminFileName)
	p, err := New(config.OIDC{Domain: "example.test", Listen: freeAddr(t), AdminFile: adminPath}, users, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	p.store.sessions["old"] = &session{key: "old", user: &Identity{Username: "alice"}, expires: past}
	p.throttle.failures["alice"] = []time.Time{past}
	stop := run(t, p)
	if err := os.WriteFile(adminPath, []byte("brandName = \"Renamed\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		p.store.mu.Lock()
		_, sessionKept := p.store.sessions["old"]
		p.store.mu.Unlock()
		p.throttle.mu.Lock()
		_, failuresKept := p.throttle.failures["alice"]
		p.throttle.mu.Unlock()
		if !sessionKept && !failuresKept && p.settings.Load().brand == "Renamed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session kept %v, failures kept %v, brand %q", sessionKept, failuresKept, p.settings.Load().brand)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}
