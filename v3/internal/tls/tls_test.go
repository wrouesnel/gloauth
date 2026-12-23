package tls

import (
	"encoding/pem"
	"os"
	"testing"
	"time"
)

// A configured certificate chain whose leaf is good but whose intermediate isn't
// valid DER is refused with an error, not a panic.
func TestMakeTLSBadChainCertificate(t *testing.T) {
	certPath, keyPath := writeKeypair(t, t.TempDir(), "chain.example.test", time.Now())
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cert = append(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})...)

	if _, err := MakeTLS(cert, key, false); err == nil {
		t.Fatal("accepted a chain with an unparseable certificate")
	}
}
