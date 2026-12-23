package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

func TestLoopback(t *testing.T) {
	for listen, want := range map[string]string{
		"0.0.0.0:389":    "127.0.0.1:389",
		":389":           "127.0.0.1:389",
		"[::]:389":       "127.0.0.1:389",
		"10.0.0.1:389":   "10.0.0.1:389",
		"ldap.host:389":  "ldap.host:389",
		"no port at all": "no port at all",
	} {
		if got := loopback(listen); got != want {
			t.Errorf("loopback(%q) = %q, want %q", listen, got, want)
		}
	}
}

func TestOIDCAuthenticatorDefaults(t *testing.T) {
	// From the first backend and this process's LDAP listener.
	a, err := oidcAuthenticator(&config.Config{
		LDAP:     config.LDAP{Enabled: true, Listen: "0.0.0.0:3893"},
		Backends: []config.Backend{{BaseDN: "dc=glauth,dc=com", NameFormatAsArray: []string{"uid", "cn"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.URL != "ldap://127.0.0.1:3893" || a.BaseDN != "dc=glauth,dc=com" || a.NameAttribute != "uid" ||
		a.TLSConfig.InsecureSkipVerify {
		t.Errorf("authenticator = %+v", a)
	}

	// From the LDAPS listener, whose certificate needn't name the loopback address.
	a, err = oidcAuthenticator(&config.Config{
		LDAPS:    config.LDAPS{Enabled: true, Listen: ":3894"},
		Backends: []config.Backend{{BaseDN: "dc=glauth,dc=com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.URL != "ldaps://127.0.0.1:3894" || a.NameAttribute != "cn" || !a.TLSConfig.InsecureSkipVerify {
		t.Errorf("authenticator = %+v", a)
	}
}

func TestOIDCAuthenticatorSettings(t *testing.T) {
	passwordFile := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(passwordFile, []byte("s3cret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := oidcAuthenticator(&config.Config{
		LDAP: config.LDAP{Enabled: true, Listen: "0.0.0.0:3893"},
		OIDC: config.OIDC{LDAP: "ldaps://ldap.example.com", LDAPInsecure: true, BaseDN: "dc=example,dc=com",
			NameAttribute: "sAMAccountName", BindFormat: "{username}@example.com", UserFilter: "(uid={username})",
			LookupBindDN: "cn=lookup,dc=example,dc=com", LookupPasswordFile: passwordFile},
		Backends: []config.Backend{{BaseDN: "dc=glauth,dc=com", NameFormatAsArray: []string{"uid"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.URL != "ldaps://ldap.example.com" || a.BaseDN != "dc=example,dc=com" || a.NameAttribute != "sAMAccountName" ||
		a.BindFormat != "{username}@example.com" || a.UserFilter != "(uid={username})" ||
		a.LookupBindDN != "cn=lookup,dc=example,dc=com" || a.LookupPassword != "s3cret" || !a.TLSConfig.InsecureSkipVerify {
		t.Errorf("authenticator = %+v", a)
	}
}

func TestOIDCAuthenticatorErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want string
	}{
		{name: "no base DN", cfg: config.Config{OIDC: config.OIDC{LDAP: "ldap://x"}}, want: "set baseDN"},
		{name: "unreadable password file", cfg: config.Config{OIDC: config.OIDC{LDAP: "ldap://x", BaseDN: "dc=x",
			LookupBindDN: "cn=lookup", LookupPasswordFile: filepath.Join(t.TempDir(), "missing")}}, want: "lookupPasswordFile"},
		{name: "lookup account without password", cfg: config.Config{OIDC: config.OIDC{LDAP: "ldap://x", BaseDN: "dc=x",
			LookupBindDN: "cn=lookup"}}, want: "lookupBindDN needs lookupPassword"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := oidcAuthenticator(&tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
