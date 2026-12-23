package toml

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/backends"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

const ldapOnly = `
[ldap]
  enabled = true
  listen = "127.0.0.1:3893"
[ldaps]
  enabled = false
`

func writeFile(t *testing.T, dir, name, contents string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	return writeFile(t, t.TempDir(), "gloauth.cfg", contents)
}

func noArgs() map[string]interface{} { return map[string]interface{}{} }

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q, want one containing %q", err, want)
	}
}

func TestNewConfigReadsAFile(t *testing.T) {
	path := writeConfig(t, ldapOnly+`
[backend]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[users]]
  name = "plain"
[[users]]
  name = "hackers"
    [[users.customattributes]]
    employeetype = ["Intern", "Temp"]
[[users]]
  name = "other"
`)
	cfg, err := NewConfig(false, path, noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Backends) != 1 {
		t.Fatalf("backends = %+v, want the [backend] section as the only one", cfg.Backends)
	}
	b := cfg.Backends[0]
	if b.Datastore != "config" || b.BaseDN != "dc=glauth,dc=com" {
		t.Errorf("backend = %+v, want the config datastore at dc=glauth,dc=com", b)
	}
	if !reflect.DeepEqual(b.NameFormatAsArray, []string{"cn", "uid"}) ||
		!reflect.DeepEqual(b.GroupFormatAsArray, []string{"ou", "cn"}) || b.SSHKeyAttr != "sshPublicKey" {
		t.Errorf("backend defaults = %v %v %q", b.NameFormatAsArray, b.GroupFormatAsArray, b.SSHKeyAttr)
	}
	if got := cfg.Users[1].CustomAttrs["employeetype"]; !reflect.DeepEqual(got, []interface{}{"Intern", "Temp"}) {
		t.Errorf("custom attribute employeetype = %#v", got)
	}
	if cfg.Users[0].CustomAttrs != nil || cfg.Users[2].CustomAttrs != nil {
		t.Errorf("users without custom attributes got some: %+v", cfg.Users)
	}
}

func TestNewConfigKeepsBackendFormats(t *testing.T) {
	path := writeConfig(t, ldapOnly+`
[[backends]]
  datastore = "config"
  nameFormat = "uid"
  groupFormat = "cn"
  sshKeyAttr = "keys"
`)
	cfg, err := NewConfig(false, path, noArgs())
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Backends[0]
	if !reflect.DeepEqual(b.NameFormatAsArray, []string{"uid"}) ||
		!reflect.DeepEqual(b.GroupFormatAsArray, []string{"cn"}) || b.SSHKeyAttr != "keys" {
		t.Errorf("backend formats = %v %v %q", b.NameFormatAsArray, b.GroupFormatAsArray, b.SSHKeyAttr)
	}
}

func TestNewConfigFileErrors(t *testing.T) {
	_, err := NewConfig(false, filepath.Join(t.TempDir(), "missing.cfg"), noArgs())
	wantError(t, err, "non-existent config path")

	_, err = NewConfig(false, writeConfig(t, "this is not toml"), noArgs())
	wantError(t, err, "expected")

	_, err = NewConfig(false, writeConfig(t, ldapOnly+`
[backend]
  datastore = "config"
[[backends]]
  datastore = "config"
`), noArgs())
	wantError(t, err, "cannot specify both [Backend] and [[Backends]]")
}

func TestNewConfigMergesADirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "1-servers.cfg", `
debug = true
[ldap]
  enabled = true
[ldaps]
  enabled = false
[[backends]]
  datastore = "config"
  baseDN = "dc=glauth,dc=com"
[[users]]
  name = "first"
`)
	writeFile(t, dir, "2-users.cfg", `
# Values where 1-servers.cfg has tables are ignored.
ldaps = "ignored"
backends = 1.5
[ldap]
  listen = "127.0.0.1:3893"
[[users]]
  name = "second"
`)
	writeFile(t, dir, "3-more.cfg", `
ldap = true
backends = 7
`)
	// A directory in the config directory reads as an empty file.
	if err := os.Mkdir(filepath.Join(dir, "4-empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewConfig(false, dir, noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Debug || !cfg.LDAP.Enabled || cfg.LDAP.Listen != "127.0.0.1:3893" || cfg.LDAPS.Enabled {
		t.Errorf("merged settings = debug %v, ldap %+v, ldaps %+v", cfg.Debug, cfg.LDAP, cfg.LDAPS)
	}
	var names []string
	for _, u := range cfg.Users {
		names = append(names, u.Name)
	}
	if !reflect.DeepEqual(names, []string{"first", "second"}) {
		t.Errorf("merged users = %v, want both files' users", names)
	}
	if len(cfg.Backends) != 1 || cfg.Backends[0].BaseDN != "dc=glauth,dc=com" {
		t.Errorf("merged backends = %+v", cfg.Backends)
	}
}

func TestNewConfigDirectoryErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  string
		second string
		want   string
	}{
		{name: "not toml", first: ldapOnly, second: "not toml", want: "expected"},
		{name: "value in both", first: "debug = true", second: "debug = false",
			want: "TOP does not make a valid map/array ptr"},
		{name: "table then array of tables", first: "[users]\nname = \"a\"", second: "[[users]]\nname = \"b\"",
			want: "config dest: users is not a map array"},
		{name: "array of tables then table", first: "[[users]]\nname = \"a\"", second: "[users]\nname = \"b\"",
			want: "config dest: users is not a map"},
		{name: "wrong type", first: ldapOnly, second: `debug = "yes"`, want: "debug"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "1.cfg", tc.first)
			writeFile(t, dir, "2.cfg", tc.second)
			_, err := NewConfig(false, dir, noArgs())
			wantError(t, err, tc.want)
		})
	}
}

// fakeS3 serves objects from a map, as S3 would at /<bucket>/<key>.
func fakeS3(t *testing.T, objects map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := objects[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func s3Args(endpoint string) map[string]interface{} {
	return map[string]interface{}{"-r": "us-east-1", "--aws_endpoint_url": endpoint, "-K": "key", "-S": "secret"}
}

func clearAWSEnv(t *testing.T) {
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "EC2_ACCESS_KEY",
		"EC2_SECRET_KEY", "AWS_ACCESS_KEY", "AWS_SECRET_KEY"} {
		t.Setenv(name, "")
	}
}

func TestNewConfigFromS3(t *testing.T) {
	clearAWSEnv(t)
	endpoint := fakeS3(t, map[string]string{
		"/bucket/gloauth.cfg": ldapOnly,
		"/bucket/bad.cfg":     "not toml",
	})

	cfg, err := NewConfig(false, "s3://bucket/gloauth.cfg", s3Args(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LDAP.Enabled || cfg.LDAP.Listen != "127.0.0.1:3893" {
		t.Errorf("LDAP = %+v, want the S3 object's", cfg.LDAP)
	}

	// Credentials from the environment, rather than -K and -S.
	t.Setenv("AWS_ACCESS_KEY_ID", "key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	if _, err := NewConfig(false, "s3://bucket/gloauth.cfg",
		map[string]interface{}{"-r": "us-east-1", "--aws_endpoint_url": endpoint}); err != nil {
		t.Fatal(err)
	}
	clearAWSEnv(t)

	_, err = NewConfig(false, "s3://bucket/missing.cfg", s3Args(endpoint))
	wantError(t, err, "does not exist")

	_, err = NewConfig(false, "s3://bucket/bad.cfg", s3Args(endpoint))
	wantError(t, err, "expected")

	_, err = NewConfig(false, "s3://bucket", s3Args(endpoint))
	wantError(t, err, "invalid S3 URL: bucket")

	_, err = NewConfig(false, "s3://bu:cket/gloauth.cfg", s3Args(endpoint))
	wantError(t, err, "bad S3 bucket")

	_, err = NewConfig(false, "s3://bucket/gloauth.cfg", map[string]interface{}{"-r": "us-east-1"})
	wantError(t, err, "AWS credentials not found")

	_, err = NewConfig(false, "s3://bucket/gloauth.cfg", map[string]interface{}{"-r": "nowhere"})
	wantError(t, err, "invalid AWS region: nowhere")
}

func TestNewConfigTakesListenersFromArgs(t *testing.T) {
	dir := t.TempDir()
	cert := writeFile(t, dir, "cert.pem", "-----BEGIN CERTIFICATE-----\n")
	key := writeFile(t, dir, "key.pem", "-----BEGIN PRIVATE KEY-----\n")
	path := writeConfig(t, "")
	cfg, err := NewConfig(false, path, map[string]interface{}{
		"--ldap": "127.0.0.1:389", "--ldaps": "127.0.0.1:636", "--ldaps-cert": cert, "--ldaps-key": key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LDAP.Enabled || cfg.LDAP.Listen != "127.0.0.1:389" {
		t.Errorf("LDAP = %+v", cfg.LDAP)
	}
	if !cfg.LDAPS.Enabled || cfg.LDAPS.Listen != "127.0.0.1:636" || cfg.LDAPS.CertPath != cert ||
		cfg.LDAPS.KeyPath != key || cfg.LDAPS.Cert != "-----BEGIN CERTIFICATE-----\n" {
		t.Errorf("LDAPS = %+v", cfg.LDAPS)
	}
}

func TestNewConfigLegacyFrontend(t *testing.T) {
	cfg, err := NewConfig(false, writeConfig(t, `
[ldaps]
  enabled = false
[frontend]
  listen = "127.0.0.1:389"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LDAP.Enabled || cfg.LDAP.Listen != "127.0.0.1:389" || cfg.LDAPS.Enabled {
		t.Errorf("[frontend] without TLS: ldap %+v, ldaps %+v", cfg.LDAP, cfg.LDAPS)
	}

	cfg, err = NewConfig(false, writeConfig(t, `
[frontend]
  listen = "127.0.0.1:636"
  tls = true
  cert = "-----BEGIN CERTIFICATE-----"
  key = "-----BEGIN PRIVATE KEY-----"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAP.Enabled || !cfg.LDAPS.Enabled || cfg.LDAPS.Listen != "127.0.0.1:636" ||
		cfg.LDAPS.Cert != "-----BEGIN CERTIFICATE-----" || cfg.LDAPS.Key != "-----BEGIN PRIVATE KEY-----" {
		t.Errorf("[frontend] with TLS: ldap %+v, ldaps %+v", cfg.LDAP, cfg.LDAPS)
	}

	_, err = NewConfig(false, writeConfig(t, ldapOnly+`
[frontend]
  listen = "127.0.0.1:389"
`), noArgs())
	wantError(t, err, "both old and new server-config in use")
}

func TestNewConfigValidatesServers(t *testing.T) {
	dir := t.TempDir()
	cert := writeFile(t, dir, "cert.pem", "-----BEGIN CERTIFICATE-----\n")
	key := writeFile(t, dir, "key.pem", "-----BEGIN PRIVATE KEY-----\n")
	empty := writeFile(t, dir, "empty.pem", "")
	missing := filepath.Join(dir, "missing.pem")

	for _, tc := range []struct {
		name   string
		config string
		want   string
	}{
		{name: "no server", config: "[ldaps]\nenabled = false", want: "no server configuration found"},
		{name: "OIDC without domain", config: "[ldaps]\nenabled = false\n[oidc]\nenabled = true",
			want: "neither its domain nor its issuer"},
		{name: "OIDC without LDAP", config: "[ldaps]\nenabled = false\n[oidc]\nenabled = true\ndomain = \"example.com\"",
			want: "needs the 'ldap' option"},
		{name: "LDAPS without listen", config: "[ldaps]\nenabled = true", want: "no LDAPS bind address"},
		{name: "LDAPS cert path missing", config: "[ldaps]\nlisten = \"x\"\ncertPath = \"" + missing + "\"",
			want: "unable to read TLS certificate file"},
		{name: "LDAPS key path missing", config: "[ldaps]\nlisten = \"x\"\ncertPath = \"" + cert + "\"\nkeyPath = \"" + missing + "\"",
			want: "unable to read TLS key file"},
		{name: "LDAPS cert file missing", config: "[ldaps]\nlisten = \"x\"\ncert = \"" + missing + "\"",
			want: "unable to read TLS certificate file"},
		{name: "LDAPS key file missing", config: "[ldaps]\nlisten = \"x\"\ncert = \"" + cert + "\"\nkey = \"" + missing + "\"",
			want: "unable to read TLS key file"},
		{name: "LDAPS cert empty", config: "[ldaps]\nlisten = \"x\"\ncert = \"" + empty + "\"\nkey = \"" + key + "\"",
			want: "no certificate or key were specified"},
		{name: "LDAP without listen", config: "[ldaps]\nenabled = false\n[ldap]\nenabled = true",
			want: "no LDAP bind address"},
		{name: "StartTLS cert path missing", config: "[ldaps]\nenabled = false\n[ldap]\nenabled = true\nlisten = \"x\"\ntls = true\ntlsCertPath = \"" + missing + "\"",
			want: "unable to read TLS certificate file"},
		{name: "StartTLS key path missing", config: "[ldaps]\nenabled = false\n[ldap]\nenabled = true\nlisten = \"x\"\ntls = true\ntlsCertPath = \"" + cert + "\"\ntlsKeyPath = \"" + missing + "\"",
			want: "unable to read TLS key file"},
		{name: "StartTLS without cert", config: "[ldaps]\nenabled = false\n[ldap]\nenabled = true\nlisten = \"x\"\ntls = true",
			want: "StartTLS was enabled but no certificate or key"},
		{name: "unknown backend", config: ldapOnly + "[[backends]]\ndatastore = \"nonesuch\"",
			want: "invalid backend nonesuch"},
		{name: "bad yubikey secret", config: "yubikeyclientid = \"1\"\nyubikeysecret = \"!!!\"\n" + ldapOnly,
			want: "base64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConfig(false, writeConfig(t, tc.config), noArgs())
			wantError(t, err, tc.want)
		})
	}
}

func TestNewConfigReadsCertificates(t *testing.T) {
	dir := t.TempDir()
	cert := writeFile(t, dir, "cert.pem", "-----BEGIN CERTIFICATE-----\n")
	key := writeFile(t, dir, "key.pem", "-----BEGIN PRIVATE KEY-----\n")

	// Inline LDAPS certificate and key: the paths are cleared.
	cfg, err := NewConfig(false, writeConfig(t, `
[ldaps]
  listen = "x"
  cert = "-----BEGIN CERTIFICATE-----"
  key = "-----BEGIN PRIVATE KEY-----"
  certPath = "`+cert+`"
  keyPath = "`+key+`"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAPS.CertPath != "" || cfg.LDAPS.KeyPath != "" {
		t.Errorf("inline LDAPS certificate kept paths: %+v", cfg.LDAPS)
	}

	// Paths: the files are read, and the paths kept to reload them.
	cfg, err = NewConfig(false, writeConfig(t, `
[ldaps]
  listen = "x"
  certPath = "`+cert+`"
  keyPath = "`+key+`"
[ldap]
  enabled = true
  listen = "y"
  tls = true
  tlsCertPath = "`+cert+`"
  tlsKeyPath = "`+key+`"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAPS.Cert != "-----BEGIN CERTIFICATE-----\n" || cfg.LDAPS.Key != "-----BEGIN PRIVATE KEY-----\n" ||
		cfg.LDAPS.CertPath != cert || cfg.LDAPS.KeyPath != key {
		t.Errorf("LDAPS from paths = %+v", cfg.LDAPS)
	}
	if cfg.LDAP.TLSCert != "-----BEGIN CERTIFICATE-----\n" || cfg.LDAP.TLSKey != "-----BEGIN PRIVATE KEY-----\n" ||
		cfg.LDAP.TLSCertPath != cert || cfg.LDAP.TLSKeyPath != key {
		t.Errorf("StartTLS from paths = %+v", cfg.LDAP)
	}

	// Inline StartTLS certificate and key: the paths are cleared.
	cfg, err = NewConfig(false, writeConfig(t, `
[ldaps]
  enabled = false
[ldap]
  enabled = true
  listen = "y"
  tls = true
  tlsCert = "-----BEGIN CERTIFICATE-----"
  tlsKey = "-----BEGIN PRIVATE KEY-----"
  tlsCertPath = "`+cert+`"
  tlsKeyPath = "`+key+`"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAP.TLSCertPath != "" || cfg.LDAP.TLSKeyPath != "" || cfg.LDAP.TLSCert != "-----BEGIN CERTIFICATE-----" {
		t.Errorf("inline StartTLS certificate: %+v", cfg.LDAP)
	}
}

func TestNewConfigOIDCOnly(t *testing.T) {
	cfg, err := NewConfig(false, writeConfig(t, `
[ldaps]
  enabled = false
[oidc]
  enabled = true
  issuer = "https://auth.example.com"
  ldap = "ldap://ldap.example.com"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDC.Enabled || cfg.LDAP.Enabled || cfg.LDAPS.Enabled {
		t.Errorf("OIDC-only config = oidc %v, ldap %v, ldaps %v", cfg.OIDC.Enabled, cfg.LDAP.Enabled, cfg.LDAPS.Enabled)
	}
}

// registerOnce registers the tomltest backend once per process.
var registerOnce sync.Once

func TestNewConfigNormalisesDatastores(t *testing.T) {
	registerOnce.Do(func() {
		backends.Register("tomltest", func(...handler.Option) handler.Handler { return nil })
	})
	cfg, err := NewConfig(false, writeConfig(t, `
yubikeyclientid = "1"
yubikeysecret = "c2VjcmV0"
`+ldapOnly+`
[[backends]]
[[backends]]
  datastore = "config"
[[backends]]
  datastore = "ldap"
[[backends]]
  datastore = "owncloud"
[[backends]]
  datastore = "plugin"
[[backends]]
  datastore = "embed"
[[backends]]
  datastore = "tomltest"
`), noArgs())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range cfg.Backends {
		got = append(got, b.Datastore)
	}
	want := []string{"config", "config", "ldap", "owncloud", "plugin", "sqlite", "tomltest"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("datastores = %v, want %v", got, want)
	}
}

// usersCustomAttributes leaves the config alone when it can't read the file again.
func TestUsersCustomAttributesUnreadable(t *testing.T) {
	cfg := &config.Config{Users: []config.User{{Name: "a"}}}
	usersCustomAttributes(t.TempDir(), cfg)
	if cfg.Users[0].CustomAttrs != nil {
		t.Errorf("custom attributes = %v", cfg.Users[0].CustomAttrs)
	}
}
