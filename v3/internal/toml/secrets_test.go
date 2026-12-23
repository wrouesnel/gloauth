package toml

import (
	"io"
	"os"
	"strings"
	"testing"
)

// Loading a config directory mustn't print the merged config, which holds password
// hashes and secrets, to stdout, where it ends up in logs.
func TestConfigDirectoryNotPrinted(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "1.cfg", ldapOnly+`
[[backends]]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[users]]
  name = "alice"
  passsha256 = "the-password-hash"
`)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	_, err = NewConfig(false, dir, noArgs())
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "the-password-hash") {
		t.Fatalf("loading a config directory printed it, password hash included:\n%s", out)
	}
}
