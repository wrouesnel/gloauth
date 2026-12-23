package tls

import (
	tls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func readKeypair(t *testing.T, name string) (cert, key []byte) {
	t.Helper()
	certPath, keyPath := writeKeypair(t, t.TempDir(), name, time.Now())
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err = os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// A configured certificate chain whose leaf is good but whose intermediate isn't
// valid DER is refused with an error, not a panic.
func TestMakeTLSBadChainCertificate(t *testing.T) {
	cert, key := readKeypair(t, "chain.example.test")
	cert = append(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})...)

	if _, err := MakeTLS(cert, key, false); err == nil {
		t.Fatal("accepted a chain with an unparseable certificate")
	}
}

func emptyPool() (*x509.CertPool, error) { return x509.NewCertPool(), nil }

func TestMakeTLS(t *testing.T) {
	cert, key := readKeypair(t, "leaf.example.test")
	chain, _ := readKeypair(t, "intermediate.example.test")
	cert = append(cert, chain...)

	for _, tc := range []struct {
		name       string
		legacy     bool
		systemPool func() (*x509.CertPool, error)
		minVersion uint16
		suites     []uint16
	}{
		{"modern", false, emptyPool, tls.VersionTLS12, secureCipherSuites},
		{"legacy", true, emptyPool, tls.VersionTLS10, nil},
		{"no system pool", false, func() (*x509.CertPool, error) { return nil, errors.New("no roots") }, tls.VersionTLS12, secureCipherSuites},
	} {
		t.Run(tc.name, func(t *testing.T) {
			systemCertPool = tc.systemPool
			t.Cleanup(func() { systemCertPool = x509.SystemCertPool })

			cfg, err := MakeTLS(cert, key, tc.legacy)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.MinVersion != tc.minVersion || cfg.MaxVersion != tls.VersionTLS13 {
				t.Errorf("versions %x-%x", cfg.MinVersion, cfg.MaxVersion)
			}
			if !slices.Equal(cfg.CipherSuites, tc.suites) {
				t.Errorf("cipher suites %v", CipherSuiteNames(cfg.CipherSuites))
			}
			if len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) != 2 {
				t.Fatalf("serving %d certificates", len(cfg.Certificates))
			}
			// Both certificates of the chain are trusted as roots.
			for _, der := range cfg.Certificates[0].Certificate {
				c, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Verify(x509.VerifyOptions{Roots: cfg.RootCAs}); err != nil {
					t.Errorf("%s isn't trusted: %v", c.Subject.CommonName, err)
				}
			}
		})
	}
}

func TestMakeTLSWithoutCertificate(t *testing.T) {
	cfg, err := MakeTLS(nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificates) != 0 || cfg.GetCertificate != nil {
		t.Fatal("made up a certificate")
	}

	cert, _ := readKeypair(t, "one.example.test")
	_, otherKey := readKeypair(t, "two.example.test")
	if _, err := MakeTLS(cert, otherKey, false); err == nil {
		t.Fatal("accepted a key that doesn't match the certificate")
	}
}

func TestMakeTLSFromFiles(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeKeypair(t, dir, "files.example.test", time.Now())
	cfg, err := MakeTLSFromFiles(certPath, keyPath, true, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS10 {
		t.Errorf("legacy config has minimum version %x", cfg.MinVersion)
	}
	got, err := cfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(got.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "files.example.test" {
		t.Fatalf("serving %s", leaf.Subject.CommonName)
	}

	if _, err := MakeTLSFromFiles(filepath.Join(dir, "missing.pem"), keyPath, false, zerolog.Nop()); err == nil {
		t.Fatal("made a config from a missing certificate")
	}
}

func TestDecodePEM(t *testing.T) {
	cert, key := readKeypair(t, "decode.example.test")
	// The key's block isn't a certificate, and is skipped.
	got := DecodePEM(slices.Concat(key, cert, cert))
	if len(got.Certificate) != 2 {
		t.Fatalf("decoded %d certificates, want 2", len(got.Certificate))
	}
	if got := DecodePEM([]byte("no PEM here")); len(got.Certificate) != 0 {
		t.Fatalf("decoded %d certificates from no PEM", len(got.Certificate))
	}
}

func TestCipherSuiteNames(t *testing.T) {
	got := CipherSuiteNames([]uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256})
	want := []string{"TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
	if !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	if got := CipherSuiteNames(nil); got != nil {
		t.Fatalf("names of no suites: %v", got)
	}
}
