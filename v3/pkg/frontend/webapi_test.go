package frontend

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// withMux gives the test a mux of its own to register the API on.
func withMux(t *testing.T) {
	t.Helper()
	saved := serveMux
	mux := http.NewServeMux()
	serveMux = func() *http.ServeMux { return mux }
	t.Cleanup(func() { serveMux = saved })
}

// syncBuffer is a log destination the test can read while RunAPI writes to it.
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

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// writeKeypair writes a self-signed certificate for 127.0.0.1 and its key.
func writeKeypair(t *testing.T) (string, string) {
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
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// get fetches url until the server answers, or the test's patience runs out.
func get(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := client.Do(req)
		if err == nil {
			var body bytes.Buffer
			_, _ = body.ReadFrom(resp.Body)
			resp.Body.Close()
			cancel()
			return resp.StatusCode, body.String()
		}
		cancel()
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServesTheDefaultMux(t *testing.T) {
	if serveMux() != http.DefaultServeMux {
		t.Error("the API isn't served from the default mux, where the binary registers statsviz")
	}
}

func TestOptions(t *testing.T) {
	cfg := &config.API{Listen: "x"}
	ctx := context.Background()
	o := newOptions(Logger(zerolog.Nop()), Config(cfg), Context(ctx))
	if o.Config != cfg || o.Context != ctx {
		t.Errorf("options = %+v", o)
	}
}

func TestRunAPIServesHTTP(t *testing.T) {
	withMux(t)
	addr := freeAddr(t)
	go RunAPI(Logger(zerolog.Nop()), Config(&config.API{Listen: addr}))

	code, body := get(t, http.DefaultClient, "http://"+addr+"/metrics")
	if code != http.StatusOK || !strings.Contains(body, "go_goroutines") {
		t.Errorf("/metrics = %d %s", code, body)
	}
	if code, _ := get(t, http.DefaultClient, "http://"+addr+"/"); code != http.StatusOK {
		t.Errorf("/ = %d", code)
	}
}

func TestRunAPIServesHTTPS(t *testing.T) {
	withMux(t)
	addr := freeAddr(t)
	cert, key := writeKeypair(t)
	go RunAPI(Logger(zerolog.Nop()), Config(&config.API{Listen: addr, TLS: true, Cert: cert, Key: key}))

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // a test certificate
	code, body := get(t, client, "https://"+addr+"/metrics")
	if code != http.StatusOK || !strings.Contains(body, "go_goroutines") {
		t.Errorf("/metrics = %d %s", code, body)
	}
}

func TestRunAPIFailures(t *testing.T) {
	cert, key := writeKeypair(t)
	for _, tc := range []struct {
		name string
		cfg  config.API
		want string
	}{
		{name: "bad HTTP address", cfg: config.API{Listen: "127.0.0.1:-1"}, want: "error starting HTTP server"},
		{name: "bad HTTPS address", cfg: config.API{Listen: "127.0.0.1:-1", TLS: true, Cert: cert, Key: key},
			want: "error starting HTTPS server"},
		{name: "no certificate", cfg: config.API{Listen: "127.0.0.1:0", TLS: true, Cert: cert + ".missing", Key: key},
			want: "error loading the HTTPS server's certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withMux(t)
			var logs syncBuffer
			// RunAPI returns when it can't serve.
			RunAPI(Logger(zerolog.New(&logs)), Config(&tc.cfg))
			if !strings.Contains(logs.String(), tc.want) {
				t.Errorf("logs = %s, want %q", logs.String(), tc.want)
			}
		})
	}
}
