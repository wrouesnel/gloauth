package idp

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// A deeply nested reply from the LDAP server, malicious or broken, mustn't crash
// the provider. The client runs in a child process, since a stack overflow can't
// be recovered from and would end this one.
func TestMalformedLDAPReply(t *testing.T) {
	if url := os.Getenv("GLOAUTH_MALFORMED_LDAP_URL"); url != "" {
		a := &LDAPAuthenticator{URL: url, BaseDN: "dc=example,dc=com", NameAttribute: "cn", Timeout: 5 * time.Second}
		_, err := a.Authenticate(context.Background(), "alice", "correct horse")
		if err == nil {
			t.Fatal("a malformed reply was taken as a successful bind")

		}
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf) // the bind request
				_, _ = conn.Write(nestedSequences(3_000_000))
				time.Sleep(2 * time.Second)
			}()
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMalformedLDAPReply$")
	cmd.Env = append(os.Environ(), "GLOAUTH_MALFORMED_LDAP_URL=ldap://"+l.Addr().String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		tail := out
		if len(tail) > 300 {
			tail = tail[:300]
		}
		t.Fatalf("signing in against an LDAP server sending a deeply nested reply: %v\n%s", err, tail)
	}
}

// nestedSequences is that many SEQUENCEs, each holding the next, with definite
// four-byte lengths.
func nestedSequences(depth int) []byte {
	const header = 6
	var b bytes.Buffer
	for i := 0; i < depth; i++ {
		n := (depth - 1 - i) * header
		b.Write([]byte{0x30, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	}
	return b.Bytes()
}
