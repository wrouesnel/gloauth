package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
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
	defer stopSvc(svc)
	exited := make(chan error, 1)
	go func() { exited <- svc.Wait() }()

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
