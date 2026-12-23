package idp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// Keys that can't be read or aren't what they should be stop the provider
// starting, rather than being replaced, which would sign everyone out and change
// every derived client secret.
func TestLoadKeysRefusesBadFiles(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pemOf := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	goodSecret := base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"

	for _, tc := range []struct {
		name  string
		files map[string]string // file name: content; a name ending in / is a directory
		want  string
	}{
		{"signing key unreadable", map[string]string{signingKeyFile + "/": ""}, signingKeyFile},
		{"signing key not PEM", map[string]string{signingKeyFile: "not a key"}, "no PEM data"},
		{"signing key not PKCS8", map[string]string{signingKeyFile: pemOf([]byte("not DER"))}, signingKeyFile},
		{"signing key not RSA", map[string]string{signingKeyFile: pemOf(ecDER)}, "not an RSA key"},
		{"secret key unreadable", map[string]string{secretKeyFile + "/": ""}, secretKeyFile},
		{"secret key too short", map[string]string{secretKeyFile: base64.StdEncoding.EncodeToString([]byte("short"))}, "want 32"},
		{"secret key not base64", map[string]string{secretKeyFile: "!!!\r\n"}, "want 32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, ok := tc.files[secretKeyFile]; !ok {
				tc.files[secretKeyFile] = goodSecret
			}
			for name, content := range tc.files {
				path := filepath.Join(dir, name)
				if strings.HasSuffix(name, "/") {
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if _, isDir := tc.files[name+"/"]; isDir {
					continue
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := loadKeys(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if _, err := DerivedSecret(config.OIDC{StateDir: dir}, testApp); err == nil {
				t.Fatal("derived a secret from bad keys")
			}
		})
	}
}

func TestLoadKeysUnwritableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeys(filepath.Join(file, "state")); err == nil {
		t.Fatal("made keys in a directory under a file")
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := loadKeys(dir); err == nil {
		t.Fatal("made keys that couldn't be saved")
	}
}

// Keys made once are read back the same, so tokens and derived secrets outlast a
// restart.
func TestKeysReadBack(t *testing.T) {
	dir := t.TempDir()
	first, err := loadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.signingID != second.signingID || first.derivedSecret(testApp) != second.derivedSecret(testApp) {
		t.Fatal("keys changed when read back")
	}
	secret, err := DerivedSecret(config.OIDC{StateDir: dir}, testApp)
	if err != nil || secret != first.derivedSecret(testApp) {
		t.Fatalf("DerivedSecret: %q, %v", secret, err)
	}
	if _, err := DerivedSecret(config.OIDC{}, testApp); err == nil {
		t.Fatal("derived a secret without a stateDir")
	}
}
