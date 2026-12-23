package handler

import (
	"context"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// Wrong OTPs count towards LimitFailedBinds, or an attacker who knows a password
// could try every OTP.
func TestFailedOTPsCountTowardsLimit(t *testing.T) {
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "111111"
	}
	cfg := &config.Config{Users: []config.User{
		{Name: "totp", PrimaryGroup: 5000, PassSHA256: sha256Password("secret"), OTPSecret: totpSecret},
	}}
	cfg.Behaviors.LimitFailedBinds = true
	cfg.Behaviors.NumberOfFailedBinds = 3
	cfg.Behaviors.PeriodOfFailedBinds = 10
	cfg.Behaviors.BlockFailedBindsFor = 60
	cfg.Behaviors.PruneSourceTableEvery = 600
	cfg.Behaviors.PruneSourcesOlderThan = 600
	h := newTestConfigHandler(testBackend(), cfg, nil)
	helper := NewLDAPOpsHelper(testTracer)
	conn := testConn(t)
	const dn = "cn=totp,dc=glauth,dc=com"

	for i := 0; i < 5; i++ {
		_, _ = helper.Bind(context.Background(), h, dn, "secret"+wrongCode, conn)
	}
	got, err := helper.Bind(context.Background(), h, dn, "secret"+code, conn)
	if err != nil {
		t.Fatal(err)
	}
	if got != ldap.LDAPResultUnwillingToPerform {
		t.Fatalf("after 5 wrong OTPs, the right one got %v, want %v", got, ldap.LDAPResultUnwillingToPerform)
	}
}
