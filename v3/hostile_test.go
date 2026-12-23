package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// One deeply nested BER message, sent before binding, mustn't crash the server: Go
// can't recover from the stack overflow decoding it recursively would cause.
func TestDeeplyNestedMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	configPath := filepath.Join(t.TempDir(), "hostile.cfg")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`[ldap]
  enabled = true
  listen = %q
[ldaps]
  enabled = false
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[groups]]
  name = "users"
  gidnumber = 5501
`, addr)), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := startSvc(t, addr, gloauthBinary(), "-c", configPath)
	exited := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		exited <- svc.Wait()
		close(done)
	}()
	defer stopProcess(svc, done)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// SEQUENCE, indefinite length, five million deep.
	_, _ = conn.Write(bytes.Repeat([]byte{0x30, 0x80}, 5_000_000))
	conn.Close()

	select {
	case err := <-exited:
		t.Fatalf("the server exited after a deeply nested message: %v", err)
	case <-time.After(3 * time.Second):
	}
	if c, err := net.Dial("tcp", addr); err != nil {
		t.Fatalf("the server stopped accepting connections: %v", err)
	} else {
		c.Close()
	}
}

// An LDAP server asked for StartTLS that can't load its certificate stops, as one
// asked for LDAPS does, rather than serving passwords in the clear while
// advertising StartTLS it can't do.
func TestStartTLSWithoutCertificate(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	dir := t.TempDir()
	// Files that exist, but don't hold a certificate and key.
	for _, name := range []string{"bad.crt", "bad.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not PEM\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(dir, "starttls.cfg")
	if err := os.WriteFile(configPath, []byte(fmt.Sprintf(`[ldap]
  enabled = true
  listen = %q
  tls = true
  tlsCertPath = %q
  tlsKeyPath = %q
[ldaps]
  enabled = false
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
`, addr, filepath.Join(dir, "bad.crt"), filepath.Join(dir, "bad.key"))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gloauthBinary(), "-c", configPath)
	cmd.Env = binaryEnv()
	cmd.Stderr, cmd.Stdout = t.Output(), t.Output()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("the server exited successfully without its StartTLS certificate")
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		if err := <-exited; err == nil {
			t.Log("the server exited cleanly when killed")
		}
		t.Fatal("the server kept running without its StartTLS certificate")
	}
}
