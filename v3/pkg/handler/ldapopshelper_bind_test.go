package handler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/GeertJohan/yubigo"
	"github.com/pquerna/otp/totp"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

const (
	yubikeyID    = "cccccccccccc"
	goodYubiOTP  = yubikeyID + "dddddddddddddddddddddddddddddddd"
	badYubiOTP   = yubikeyID + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	otherYubiOTP = "cccccccccccb" + "dddddddddddddddddddddddddddddddd"
	totpSecret   = "JBSWY3DPEHPK3PXP"
)

// fakeYubico is a YubiCloud validation server which accepts goodYubiOTP only.
func fakeYubico(t *testing.T) *yubigo.YubiAuth {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		status := "BAD_OTP"
		if q.Get("otp") == goodYubiOTP {
			status = "OK"
		}
		fmt.Fprintf(w, "otp=%s\nnonce=%s\nstatus=%s\n", q.Get("otp"), q.Get("nonce"), status)
	}))
	t.Cleanup(srv.Close)
	ya, err := yubigo.NewYubiAuth("1", "")
	if err != nil {
		t.Fatal(err)
	}
	ya.UseHttps(false)
	ya.SetApiServerList(strings.TrimPrefix(srv.URL, "http://") + "/verify")
	return ya
}

func TestBindPasswordsAndOTPs(t *testing.T) {
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "111111"
	}
	secretBcrypt := bcryptHex(t, "secret")
	appBcrypt := bcryptHex(t, "app-secret")

	cfg := &config.Config{
		Users: []config.User{
			{Name: "sha", PrimaryGroup: 5000, PassSHA256: sha256Password("secret")},
			{Name: "bcrypt", PrimaryGroup: 5000, PassBcrypt: secretBcrypt},
			{Name: "badhash", PrimaryGroup: 5000, PassBcrypt: "not hex"},
			{Name: "both", PrimaryGroup: 5000, PassBcrypt: secretBcrypt, PassSHA256: sha256Password("other")},
			{Name: "yubi", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), Yubikey: yubikeyID},
			{Name: "totp", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), OTPSecret: totpSecret},
			{Name: "appbcrypt", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), PassAppBcrypt: []string{"not hex", appBcrypt}},
			{Name: "appsha", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), PassAppSHA256: []string{sha256Password("app-secret")}},
			{Name: "apptotp", PrimaryGroup: 5000, OTPSecret: totpSecret, PassAppSHA256: []string{sha256Password("app-secret")}},
			{Name: "custom", PrimaryGroup: 5000, PassAppCustom: func(_ *config.User, pw string) error {
				if pw != "custom-secret" {
					return errors.New("wrong")
				}
				return nil
			}},
		},
	}
	h := newTestConfigHandler(testBackend(), cfg, fakeYubico(t))
	helper := NewLDAPOpsHelper(testTracer)

	tests := []struct {
		name     string
		user     string
		password string
		want     ldap.LDAPResultCode
	}{
		{"sha256 password", "sha", "secret", ldap.LDAPResultSuccess},
		{"wrong sha256 password", "sha", "wrong", ldap.LDAPResultInvalidCredentials},
		{"bcrypt password", "bcrypt", "secret", ldap.LDAPResultSuccess},
		{"wrong bcrypt password", "bcrypt", "wrong", ldap.LDAPResultInvalidCredentials},
		{"stored bcrypt hash that isn't hex", "badhash", "secret", ldap.LDAPResultInvalidCredentials},
		{"both hashes must match", "both", "secret", ldap.LDAPResultInvalidCredentials},
		{"yubikey OTP after the password", "yubi", "secret" + goodYubiOTP, ldap.LDAPResultSuccess},
		{"yubikey OTP the server refuses", "yubi", "secret" + badYubiOTP, ldap.LDAPResultInvalidCredentials},
		{"another yubikey's OTP", "yubi", "secret" + otherYubiOTP, ldap.LDAPResultInvalidCredentials},
		{"yubikey user without an OTP", "yubi", "secret", ldap.LDAPResultInvalidCredentials},
		{"TOTP after the password", "totp", "secret" + code, ldap.LDAPResultSuccess},
		{"wrong TOTP", "totp", "secret" + wrongCode, ldap.LDAPResultInvalidCredentials},
		{"TOTP user without a code", "totp", "secret", ldap.LDAPResultInvalidCredentials},
		{"right TOTP, wrong password", "totp", "wrong" + code, ldap.LDAPResultInvalidCredentials},
		{"bcrypt app password", "appbcrypt", "app-secret", ldap.LDAPResultSuccess},
		{"main password beside app passwords", "appbcrypt", "secret", ldap.LDAPResultSuccess},
		{"wrong app password", "appbcrypt", "wrong", ldap.LDAPResultInvalidCredentials},
		{"sha256 app password", "appsha", "app-secret", ldap.LDAPResultSuccess},
		{"app password needs no TOTP", "apptotp", "app-secret", ldap.LDAPResultSuccess},
		{"custom authentication", "custom", "custom-secret", ldap.LDAPResultSuccess},
		{"failed custom authentication", "custom", "wrong", ldap.LDAPResultInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := helper.Bind(context.Background(), h, "cn="+tt.user+",dc=glauth,dc=com", tt.password, testConn(t))
			if err != nil {
				t.Fatalf("Bind returned error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("Bind as %s: got %v, want %v", tt.user, got, tt.want)
			}
		})
	}
}

// A yubikey user can't bind when no YubiCloud validation is configured.
func TestBindYubikeyWithoutValidation(t *testing.T) {
	cfg := &config.Config{Users: []config.User{
		{Name: "yubi", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), Yubikey: yubikeyID},
	}}
	h := newTestConfigHandler(testBackend(), cfg, nil)
	got, _ := NewLDAPOpsHelper(testTracer).Bind(context.Background(), h, "cn=yubi,dc=glauth,dc=com", "secret"+goodYubiOTP, testConn(t))
	if got != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("got %v, want %v", got, ldap.LDAPResultInvalidCredentials)
	}
}

func TestBindDNForms(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{Name: "alice", PrimaryGroup: 5000, Mail: "alice@example.com", PassSHA256: sha256Password("secret")},
		},
		Groups: []config.Group{
			{Name: "people", GIDNumber: 5000},
			{Name: "admins", GIDNumber: 5001},
		},
	}
	h := newTestConfigHandler(testBackend(), cfg, nil)
	helper := NewLDAPOpsHelper(testTracer)

	tests := []struct {
		name   string
		bindDN string
		want   ldap.LDAPResultCode
	}{
		{"user under the base", "cn=alice,dc=glauth,dc=com", ldap.LDAPResultSuccess},
		{"user in their primary group", "cn=alice,ou=people,dc=glauth,dc=com", ldap.LDAPResultSuccess},
		{"user in their primary group under ou=users", "cn=alice,ou=people,ou=users,dc=glauth,dc=com", ldap.LDAPResultSuccess},
		{"capitals in the DN", "CN=Alice,OU=People,DC=glauth,DC=com", ldap.LDAPResultSuccess},
		{"user principal name", "alice@example.com", ldap.LDAPResultSuccess},
		{"unknown user principal name", "bob@example.com", ldap.LDAPResultInvalidCredentials},
		{"unknown user", "cn=bob,dc=glauth,dc=com", ldap.LDAPResultInvalidCredentials},
		{"another group", "cn=alice,ou=admins,dc=glauth,dc=com", ldap.LDAPResultInvalidCredentials},
		{"unknown group", "cn=alice,ou=nobody,dc=glauth,dc=com", ldap.LDAPResultInvalidCredentials},
		{"too deep", "cn=alice,ou=people,ou=more,dc=glauth,dc=com", ldap.LDAPResultInvalidCredentials},
		{"another base", "cn=alice,dc=example,dc=com", ldap.LDAPResultInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := helper.Bind(context.Background(), h, tt.bindDN, "secret", testConn(t))
			if err != nil {
				t.Fatalf("Bind returned error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("Bind as %s: got %v, want %v", tt.bindDN, got, tt.want)
			}
		})
	}
}

// failingConn is a connection from addr, for the failed bind limits.
func failingConn(t *testing.T, addr string) net.Conn {
	t.Helper()
	tcp, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return addrConn{testConn(t), tcp}
}

func TestFailedBindLimits(t *testing.T) {
	limited := func() *config.Config {
		cfg := &config.Config{Users: []config.User{
			{Name: "alice", PrimaryGroup: 5000, PassSHA256: sha256Password("secret")},
		}}
		cfg.Behaviors.LimitFailedBinds = true
		cfg.Behaviors.NumberOfFailedBinds = 3
		cfg.Behaviors.PeriodOfFailedBinds = 10
		cfg.Behaviors.BlockFailedBindsFor = 60
		cfg.Behaviors.PruneSourceTableEvery = 600
		cfg.Behaviors.PruneSourcesOlderThan = 600
		return cfg
	}
	const dn = "cn=alice,dc=glauth,dc=com"

	t.Run("blocked source can't bind or search", func(t *testing.T) {
		h := newTestConfigHandler(testBackend(), limited(), nil)
		helper := NewLDAPOpsHelper(testTracer)
		conn := failingConn(t, "192.0.2.1:1000")
		for i := 0; i < 3; i++ {
			if got, _ := helper.Bind(context.Background(), h, dn, "wrong", conn); got != ldap.LDAPResultInvalidCredentials {
				t.Fatalf("failed bind %d: got %v", i, got)
			}
		}
		if got, _ := helper.Bind(context.Background(), h, dn, "secret", conn); got != ldap.LDAPResultUnwillingToPerform {
			t.Fatalf("bind from a blocked source: got %v, want %v", got, ldap.LDAPResultUnwillingToPerform)
		}
		res, err := helper.Search(context.Background(), h, dn, ldap.SearchRequest{BaseDN: "dc=glauth,dc=com", Filter: "(objectClass=*)"}, conn)
		if err == nil || res.ResultCode != ldap.LDAPResultUnwillingToPerform {
			t.Fatalf("search from a blocked source: got %v, %v", res.ResultCode, err)
		}
		// Another address isn't blocked.
		if got, _ := helper.Bind(context.Background(), h, dn, "secret", failingConn(t, "192.0.2.2:1000")); got != ldap.LDAPResultSuccess {
			t.Fatalf("bind from another source: got %v", got)
		}
	})

	t.Run("slow failures aren't blocked", func(t *testing.T) {
		cfg := limited()
		cfg.Behaviors.PeriodOfFailedBinds = 0
		h := newTestConfigHandler(testBackend(), cfg, nil)
		helper := NewLDAPOpsHelper(testTracer)
		conn := failingConn(t, "192.0.2.1:1000")
		for i := 0; i < 5; i++ {
			_, _ = helper.Bind(context.Background(), h, dn, "wrong", conn)
		}
		if got, _ := helper.Bind(context.Background(), h, dn, "secret", conn); got != ldap.LDAPResultSuccess {
			t.Fatalf("got %v, want success", got)
		}
	})

	t.Run("old sources are pruned", func(t *testing.T) {
		cfg := limited()
		cfg.Behaviors.PruneSourceTableEvery = 0
		cfg.Behaviors.PruneSourcesOlderThan = 0
		h := newTestConfigHandler(testBackend(), cfg, nil)
		helper := NewLDAPOpsHelper(testTracer)
		_, _ = helper.Bind(context.Background(), h, dn, "secret", failingConn(t, "192.0.2.1:1000"))
		_, _ = helper.Bind(context.Background(), h, dn, "wrong", failingConn(t, "192.0.2.2:1000"))
		helper.limits.mu.Lock()
		defer helper.limits.mu.Unlock()
		if _, ok := helper.limits.sources["192.0.2.1"]; ok {
			t.Error("a source not seen since before the last pruning is still in the table")
		}
	})

	t.Run("addresses without ports", func(t *testing.T) {
		h := newTestConfigHandler(testBackend(), limited(), nil)
		helper := NewLDAPOpsHelper(testTracer)
		conn := addrConn{testConn(t), &net.UnixAddr{Name: "/run/ldap.sock", Net: "unix"}}
		for i := 0; i < 3; i++ {
			_, _ = helper.Bind(context.Background(), h, dn, "wrong", conn)
		}
		helper.limits.mu.Lock()
		defer helper.limits.mu.Unlock()
		if _, ok := helper.limits.sources["/run/ldap.sock"]; !ok {
			t.Errorf("sources = %v, want the socket's whole address", helper.limits.sources)
		}
	})
}
