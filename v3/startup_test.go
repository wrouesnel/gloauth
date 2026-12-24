package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glauth/ldap"
)

// These tests drive the gloauth binary through its startup paths: its flags,
// configuration errors, each kind of server, config reloading and signals.

// syncBuffer collects a process's output, readable while it runs.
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

// gloauthProcess is a running gloauth.
type gloauthProcess struct {
	cmd  *exec.Cmd
	out  *syncBuffer
	done chan struct{}
}

// launch starts gloauth with args. It's stopped when the test ends, if it hasn't
// stopped by then.
func launch(t *testing.T, args ...string) *gloauthProcess {
	t.Helper()
	p := &gloauthProcess{cmd: exec.Command(gloauthBinary(), args...), out: &syncBuffer{}, done: make(chan struct{})}
	p.cmd.Env = binaryEnv()
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		stopProcess(p.cmd, p.done)
		if t.Failed() {
			t.Logf("gloauth %s:\n%s", strings.Join(args, " "), p.out.String())
		}
	})
	return p
}

// wait waits for gloauth to exit, and returns its exit status.
func (p *gloauthProcess) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(30 * time.Second):
		t.Fatalf("gloauth didn't exit:\n%s", p.out.String())
		return 0
	}
}

// stop sends gloauth sig, and returns its exit status.
func (p *gloauthProcess) stop(t *testing.T, sig os.Signal) int {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	return p.wait(t)
}

// runGloauth runs gloauth to completion, returning its output and exit status.
func runGloauth(t *testing.T, args ...string) (string, int) {
	t.Helper()
	p := launch(t, args...)
	code := p.wait(t)
	return p.out.String(), code
}

// expectFailure runs gloauth, which should fail saying want.
func expectFailure(t *testing.T, want string, args ...string) {
	t.Helper()
	out, code := runGloauth(t, args...)
	if code != 1 || !strings.Contains(out, want) {
		t.Errorf("gloauth %s: status %d, output:\n%s\nwant status 1 and %q", strings.Join(args, " "), code, out, want)
	}
}

// eventually polls cond until it's true, failing the test after a while.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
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

// busyAddr is an address something else is listening on until the test ends.
func busyAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

func writeTestFile(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// keypair makes a self-signed certificate for 127.0.0.1, in PEM.
func keypair(t *testing.T) (string, string) {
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
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func passSHA256(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

// usersConfig is a config backend with alice in the staff group.
func usersConfig(password string) string {
	return fmt.Sprintf(`
[[backends]]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[groups]]
  name = "staff"
  gidnumber = 5501
[[users]]
  name = "alice"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = %q
`, passSHA256(password))
}

const aliceDN = "cn=alice,ou=staff,dc=glauth,dc=com"

// bind binds to the LDAP server at addr, or with LDAPS if tlsConfig is set.
func bind(addr, dn, password string, tlsConfig *tls.Config) error {
	var conn *ldap.Conn
	var err error
	if tlsConfig != nil {
		conn, err = ldap.DialTLS("tcp", addr, tlsConfig)
	} else {
		conn, err = ldap.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Bind(dn, password)
}

// httpGet fetches url, as from host, returning the status, or 0 if it can't.
func httpGet(client *http.Client, host, url string) (int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err.Error()
	}
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	return resp.StatusCode, body.String()
}

func TestVersionFlag(t *testing.T) {
	out, code := runGloauth(t, "--version")
	if code != 0 || !strings.Contains(out, "gloauth") || !strings.Contains(out, "Build time: ") {
		t.Errorf("--version: status %d, output %q", code, out)
	}
}

func TestCheckConfigFlag(t *testing.T) {
	out, code := runGloauth(t, "--check-config", "-c", ldapOnlyConfig(t, "sample-simple.cfg"))
	if code != 0 || !strings.Contains(out, "Config file seems ok") {
		t.Errorf("--check-config: status %d, output %q", code, out)
	}
}

func TestConfigFileErrors(t *testing.T) {
	expectFailure(t, "Configuration file error", "-c", filepath.Join(t.TempDir(), "missing.cfg"))
	expectFailure(t, "no server configuration found",
		"-c", writeTestFile(t, t.TempDir(), "empty.cfg", "[ldaps]\nenabled = false\n"))
}

func TestOIDCSecretFlag(t *testing.T) {
	dir := t.TempDir()
	config := func(stateDir string) string {
		return writeTestFile(t, dir, "oidc.cfg", fmt.Sprintf(`
[ldap]
  enabled = true
  listen = "127.0.0.1:3893"
[ldaps]
  enabled = false
[oidc]
  enabled = true
  domain = "example.com"
  clientSecrets = "derived"
  stateDir = %q
`, stateDir)+usersConfig("pw"))
	}

	cfg := config(filepath.Join(dir, "state"))
	first, code := runGloauth(t, "--oidc-secret", "app.example.com", "-c", cfg)
	if code != 0 || strings.TrimSpace(first) == "" {
		t.Fatalf("--oidc-secret: status %d, output %q", code, first)
	}
	// The secret is derived from the kept key, so it's the same every time.
	if again, _ := runGloauth(t, "--oidc-secret", "app.example.com", "-c", cfg); again != first {
		t.Errorf("--oidc-secret printed %q, then %q", first, again)
	}
	if other, _ := runGloauth(t, "--oidc-secret", "other.example.com", "-c", cfg); other == first {
		t.Error("two applications were given the same secret")
	}

	expectFailure(t, "derived secrets need a stateDir", "--oidc-secret", "app.example.com", "-c", config(""))
}

// oidcOnlyConfig serves only OIDC on listen, checking passwords against another
// LDAP server.
func oidcOnlyConfig(t *testing.T, listen, extra string) string {
	t.Helper()
	return writeTestFile(t, t.TempDir(), "oidc.cfg", fmt.Sprintf(`
[ldaps]
  enabled = false
[oidc]
  enabled = true
  domain = "example.com"
  listen = %q
  ldap = "ldap://127.0.0.1:1"
%s
`, listen, extra))
}

func TestOIDCOnly(t *testing.T) {
	addr := freeAddr(t)
	p := launch(t, "-c", oidcOnlyConfig(t, addr, `  baseDN = "dc=glauth,dc=com"`))
	eventually(t, "the OIDC provider", func() bool {
		code, body := httpGet(http.DefaultClient, "auth.example.com", "http://"+addr+"/.well-known/openid-configuration")
		return code == http.StatusOK && strings.Contains(body, `"issuer":"https://auth.example.com"`)
	})
	if code := p.stop(t, syscall.SIGTERM); code != 0 {
		t.Errorf("exit status after SIGTERM = %d, want 0", code)
	}
}

func TestOIDCOnlyFailures(t *testing.T) {
	expectFailure(t, "could not configure OIDC", "-c", oidcOnlyConfig(t, freeAddr(t), ""))
	expectFailure(t, "could not create OIDC provider",
		"-c", oidcOnlyConfig(t, freeAddr(t), "  baseDN = \"dc=glauth,dc=com\"\n  clientSecrets = \"bogus\""))
	expectFailure(t, "could not start OIDC provider",
		"-c", oidcOnlyConfig(t, busyAddr(t), "  baseDN = \"dc=glauth,dc=com\""))
}

// Everything at once: LDAP with StartTLS, LDAPS, the web API with internals,
// tracing, debug and syslog logging, and OIDC.
func TestFullStartup(t *testing.T) {
	dir := t.TempDir()
	cert, key := keypair(t)
	certFile := writeTestFile(t, dir, "ldaps.crt", cert)
	keyFile := writeTestFile(t, dir, "ldaps.key", key)
	ldapAddr, ldapsAddr, apiAddr, oidcAddr := freeAddr(t), freeAddr(t), freeAddr(t), freeAddr(t)
	cfg := writeTestFile(t, dir, "full.cfg", fmt.Sprintf(`
debug = true
syslog = true
[ldap]
  enabled = true
  listen = %q
  tls = true
  tlsCert = """%s"""
  tlsKey = """%s"""
[ldaps]
  enabled = true
  listen = %q
  cert = %q
  key = %q
[api]
  enabled = true
  internals = true
  listen = %q
[tracing]
  enabled = true
[oidc]
  enabled = true
  domain = "example.com"
  listen = %q
`, ldapAddr, cert, key, ldapsAddr, certFile, keyFile, apiAddr, oidcAddr)+usersConfig("dogood"))

	p := launch(t, "-c", cfg)
	if err := waitForPort(ldapAddr, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := bind(ldapAddr, aliceDN, "dogood", nil); err != nil {
		t.Errorf("LDAP bind: %v", err)
	}
	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // a test certificate
	eventually(t, "LDAPS", func() bool { return bind(ldapsAddr, aliceDN, "dogood", insecure) == nil })
	eventually(t, "the web API", func() bool {
		code, body := httpGet(http.DefaultClient, apiAddr, "http://"+apiAddr+"/metrics")
		return code == http.StatusOK && strings.Contains(body, "ldap_metric")
	})
	if code, _ := httpGet(http.DefaultClient, apiAddr, "http://"+apiAddr+"/internals/"); code != http.StatusOK {
		t.Errorf("/internals/ = %d", code)
	}
	eventually(t, "the OIDC provider", func() bool {
		code, _ := httpGet(http.DefaultClient, "auth.example.com", "http://"+oidcAddr+"/.well-known/openid-configuration")
		return code == http.StatusOK
	})
	// With a system log to write to, as on CI's runners, gloauth logs there and
	// not to its output, so its messages can only be checked without one.
	toOutput := strings.Contains(p.out.String(), "Unable to write to syslog")
	if toOutput {
		for _, want := range []string{"Debugging enabled", "Syslog enabled", "Web API enabled"} {
			if !strings.Contains(p.out.String(), want) {
				t.Errorf("output lacks %q", want)
			}
		}
	}

	if code := p.stop(t, os.Interrupt); code != 0 {
		t.Errorf("exit status after SIGINT = %d, want 0", code)
	}
	if toOutput && !strings.Contains(p.out.String(), "AP exit") {
		t.Error("gloauth didn't say it was exiting")
	}
}

func TestStartupFailures(t *testing.T) {
	dir := t.TempDir()
	cert, key := keypair(t)
	certFile := writeTestFile(t, dir, "good.crt", cert)
	keyFile := writeTestFile(t, dir, "good.key", key)
	badFile := writeTestFile(t, dir, "bad.pem", "not PEM\n")
	ldaps := func(listen, cert, key string) string {
		return fmt.Sprintf("[ldaps]\n  enabled = true\n  listen = %q\n  cert = %q\n  key = %q\n", listen, cert, key)
	}
	ldap := func(listen string) string {
		return fmt.Sprintf("[ldap]\n  enabled = true\n  listen = %q\n[ldaps]\n  enabled = false\n", listen)
	}

	for _, tc := range []struct {
		name   string
		config string
		want   string
	}{
		{name: "LDAPS certificate", config: ldaps(freeAddr(t), badFile, badFile), want: "unable to configure TLS for LDAPS"},
		{name: "unknown helper", config: ldap(freeAddr(t)) + "[helper]\n  enabled = true\n  datastore = \"bogus\"\n",
			want: "could not create server"},
		{name: "LDAP address in use", config: ldap(busyAddr(t)), want: "could not start LDAP server"},
		{name: "LDAPS address in use", config: ldaps(busyAddr(t), certFile, keyFile), want: "could not start LDAPS server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectFailure(t, tc.want, "-c", writeTestFile(t, t.TempDir(), "gloauth.cfg", tc.config+usersConfig("pw")))
		})
	}
}

func TestConfigReload(t *testing.T) {
	addr := freeAddr(t)
	path := filepath.Join(t.TempDir(), "watched.cfg")
	config := func(password string) string {
		return fmt.Sprintf("watchConfig = true\n[ldap]\n  enabled = true\n  listen = %q\n[ldaps]\n  enabled = false\n", addr) +
			usersConfig(password)
	}
	write := func(contents string) {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binds := func(password string) func() bool {
		return func() bool { return bind(addr, aliceDN, password, nil) == nil }
	}

	write(config("first"))
	p := launch(t, "-c", path)
	if err := waitForPort(addr, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if !binds("first")() {
		t.Fatal("alice can't bind with her first password")
	}

	// Changed in place.
	write(config("second"))
	eventually(t, "the changed password", binds("second"))
	if binds("first")() {
		t.Error("alice's old password still works")
	}

	// A broken config is ignored.
	write("this isn't toml")
	eventually(t, "the broken config to be refused", func() bool {
		return strings.Contains(p.out.String(), "Could not reload config")
	})
	if !binds("second")() {
		t.Error("a broken config replaced the working one")
	}

	// Removed and written again, as some editors save.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the removal to be seen", func() bool {
		return strings.Contains(p.out.String(), `"e":"REMOVE"`) || strings.Contains(p.out.String(), "REMOVE")
	})
	write(config("third"))
	eventually(t, "the rewritten config", binds("third"))
	if !strings.Contains(p.out.String(), "rewatching config") {
		t.Error("gloauth didn't watch the rewritten config")
	}

	if code := p.stop(t, syscall.SIGTERM); code != 0 {
		t.Errorf("exit status after SIGTERM = %d, want 0", code)
	}
}

// A config directory is watched for new files.
func TestConfigDirectoryReload(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	writeTestFile(t, dir, "1-main.cfg",
		fmt.Sprintf("watchConfig = true\n[ldap]\n  enabled = true\n  listen = %q\n[ldaps]\n  enabled = false\n", addr)+usersConfig("pw"))
	p := launch(t, "-c", dir)
	if err := waitForPort(addr, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	const bobDN = "cn=bob,ou=staff,dc=glauth,dc=com"
	if bind(addr, bobDN, "bobpw", nil) == nil {
		t.Fatal("bob could bind before he was added")
	}

	writeTestFile(t, dir, "2-bob.cfg", fmt.Sprintf(`
[[users]]
  name = "bob"
  uidnumber = 5002
  primarygroup = 5501
  passsha256 = %q
`, passSHA256("bobpw")))
	eventually(t, "bob to be added", func() bool { return bind(addr, bobDN, "bobpw", nil) == nil })
	if err := bind(addr, aliceDN, "pw", nil); err != nil {
		t.Errorf("alice can't bind after the reload: %v", err)
	}
	if code := p.stop(t, syscall.SIGTERM); code != 0 {
		t.Errorf("exit status after SIGTERM = %d, want 0", code)
	}
}
