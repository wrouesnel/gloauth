package toml

import (
	"os"
	"path/filepath"
	"testing"
)

// The deprecated unixid still sets a user's uidnumber and a group's gidnumber, as
// the warning logged for it says it does.
func TestDeprecatedUnixIDSetsIDNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unixid.cfg")
	if err := os.WriteFile(path, []byte(`
[ldap]
  enabled = true
  listen = "127.0.0.1:3893"
[ldaps]
  enabled = false
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[users]]
  name = "old"
  unixid = 5001
  primarygroup = 5501
[[groups]]
  name = "oldgroup"
  unixid = 5501
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewConfig(false, path, map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Users[0].UIDNumber; got != 5001 {
		t.Errorf("user uidnumber = %d, want 5001 from unixid", got)
	}
	if got := cfg.Groups[0].GIDNumber; got != 5501 {
		t.Errorf("group gidnumber = %d, want 5501 from unixid", got)
	}
}
