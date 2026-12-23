package handler

import (
	"context"
	"expvar"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/GeertJohan/yubigo"
	"github.com/rs/zerolog"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/stats"
)

// recordingMonitor remembers the response time metrics' labels.
type recordingMonitor struct {
	mu     sync.Mutex
	labels []map[string]string
}

func (m *recordingMonitor) SetResponseTimeMetric(labels map[string]string, _ float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.labels = append(m.labels, labels)
	return nil
}

func (m *recordingMonitor) SetLDAPMetric(map[string]string, float64) error { return nil }

// last is the labels of the last metric set.
func (m *recordingMonitor) last() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.labels) == 0 {
		return nil
	}
	return m.labels[len(m.labels)-1]
}

// statValue reads a counter from one of the stats maps.
func statValue(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func TestNewOptionsAppliesEveryOption(t *testing.T) {
	logger := zerolog.Nop()
	cfg := &config.Config{}
	ctx := context.Background()
	yubi := &yubigo.YubiAuth{}
	helper := NewLDAPOpsHelper(testTracer)
	monitor := &recordingMonitor{}
	count := 1
	wrapper := HandlerWrapper{Count: &count}
	other := newTestConfigHandler(testBackend(), cfg, nil)

	o := NewOptions(
		Backend(testBackend()), Handlers(wrapper), Logger(&logger), Config(cfg), Context(&ctx),
		YubiAuth(yubi), Helper(other), LDAPHelper(helper), Monitor(monitor), Tracer(testTracer),
	)
	if o.Backend.BaseDN != "dc=glauth,dc=com" || o.Handlers.Count != &count || o.Logger != &logger || o.Config != cfg ||
		o.Context != &ctx || o.YubiAuth != yubi || o.Helper == nil || o.LDAPHelper.limits != helper.limits ||
		o.Monitor != monitor || o.Tracer != testTracer {
		t.Errorf("options not all applied: %+v", o)
	}
}

func TestConfigHandlerAccessors(t *testing.T) {
	cfg := treeConfig()
	yubi := &yubigo.YubiAuth{}
	h := newTestConfigHandler(testBackend(), cfg, yubi)
	if h.GetBackend().BaseDN != "dc=glauth,dc=com" || h.GetCfg() != cfg || h.GetYubikeyAuth() != yubi || h.GetLog() == nil {
		t.Error("accessors don't return what the handler was made with")
	}
}

func TestConfigHandlerOperations(t *testing.T) {
	monitor := &recordingMonitor{}
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	h.monitor = monitor
	conn := testConn(t)

	if code, err := h.Bind("cn=alice,dc=glauth,dc=com", "secret", conn); err != nil || code != ldap.LDAPResultSuccess {
		t.Fatalf("Bind: %v, %v", code, err)
	}
	if got := monitor.last(); got["operation"] != "bind" || got["status"] != fmt.Sprint(ldap.LDAPResultSuccess) {
		t.Errorf("bind metric labels %v", got)
	}

	res, err := h.Search(aliceDN, ldap.SearchRequest{BaseDN: aliceDN, Scope: ldap.ScopeBaseObject, Filter: "(objectClass=posixAccount)"}, conn)
	if err != nil || !slices.Equal(dns(res.Entries), []string{aliceDN}) {
		t.Fatalf("Search: %v, %v", dns(res.Entries), err)
	}
	if got := monitor.last(); got["operation"] != "search" {
		t.Errorf("search metric labels %v", got)
	}

	// The config file can't be written to.
	writes := []struct {
		op string
		do func() (ldap.LDAPResultCode, error)
	}{
		{"add", func() (ldap.LDAPResultCode, error) { return h.Add(aliceDN, ldap.AddRequest{}, conn) }},
		{"modify", func() (ldap.LDAPResultCode, error) { return h.Modify(aliceDN, ldap.ModifyRequest{}, conn) }},
		{"delete", func() (ldap.LDAPResultCode, error) { return h.Delete(aliceDN, aliceDN, conn) }},
	}
	for _, w := range writes {
		if code, err := w.do(); err != nil || code != ldap.LDAPResultInsufficientAccessRights {
			t.Errorf("%s: %v, %v", w.op, code, err)
		}
		if got := monitor.last(); got["operation"] != w.op || got["status"] != fmt.Sprint(ldap.LDAPResultInsufficientAccessRights) {
			t.Errorf("%s metric labels %v", w.op, got)
		}
	}

	before := statValue(stats.Frontend, "closes")
	if err := h.Close(aliceDN, conn); err != nil {
		t.Fatal(err)
	}
	if got := statValue(stats.Frontend, "closes"); got != before+1 {
		t.Errorf("closes = %d, want %d", got, before+1)
	}
}

func TestConfigHandlerFindUserAndGroup(t *testing.T) {
	h := newTestConfigHandler(testBackend(), treeConfig(), nil)
	ctx := context.Background()

	if found, u, _ := h.FindUser(ctx, "ALICE", false); !found || u.UIDNumber != 5001 {
		t.Errorf("by name: %v, %+v", found, u)
	}
	if found, u, _ := h.FindUser(ctx, "Alice@Example.com", true); !found || u.Name != "alice" {
		t.Errorf("by UPN: %v, %+v", found, u)
	}
	if found, _, _ := h.FindUser(ctx, "alice", true); found {
		t.Error("a name was found as a UPN")
	}
	if found, g, _ := h.FindGroup(ctx, "Admins"); !found || g.GIDNumber != 5001 {
		t.Errorf("group: %v, %+v", found, g)
	}
	if found, _, _ := h.FindGroup(ctx, "nobody"); found {
		t.Error("an unknown group was found")
	}
}

// attrs maps an entry's attributes' names to their values.
func attrs(e *ldap.Entry) map[string][]string {
	m := map[string][]string{}
	for _, a := range e.Attributes {
		m[a.Name] = a.Values
	}
	return m
}

func TestConfigHandlerFindPosixAccounts(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{
				Name: "alice", UIDNumber: 5001, PrimaryGroup: 5000, OtherGroups: []int{5001},
				GivenName: "Alice", SN: "Liddell", Mail: "alice@example.com", LoginShell: "/bin/zsh", Homedir: "/srv/alice",
				SSHKeys: []string{"ssh-ed25519 AAAA"},
				CustomAttrs: map[string]interface{}{
					"employeeNumber": []interface{}{"base64: NDI=", 7, "base64: !!!"},
					"ignored":        "not a list",
				},
			},
			{Name: "bob", UIDNumber: 5002, PrimaryGroup: 5001, Disabled: true},
		},
		Groups: []config.Group{
			{Name: "people", GIDNumber: 5000},
			{Name: "admins", GIDNumber: 5001},
			{Name: "everyone", GIDNumber: 5002, IncludeGroups: []int{5000}},
		},
	}
	backend := testBackend()
	backend.NameFormatAsArray = []string{"cn", "uid"}
	h := newTestConfigHandler(backend, cfg, nil)

	entries, err := h.FindPosixAccounts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := dns(entries); !slices.Equal(got, []string{"cn=alice,ou=people,dc=glauth,dc=com", "cn=bob,ou=admins,dc=glauth,dc=com"}) {
		t.Fatalf("DNs %v", got)
	}
	alice, bob := attrs(entries[0]), attrs(entries[1])
	want := map[string][]string{
		"cn":                {"alice"},
		"uid":               {"alice"},
		"givenName":         {"Alice"},
		"sn":                {"Liddell"},
		"ou":                {"people"},
		"uidNumber":         {"5001"},
		"gidNumber":         {"5000"},
		"accountStatus":     {"active"},
		"mail":              {"alice@example.com"},
		"userPrincipalName": {"alice@example.com"},
		"objectClass":       {"posixAccount", "shadowAccount"},
		"loginShell":        {"/bin/zsh"},
		"homeDirectory":     {"/srv/alice"},
		"description":       {"alice"},
		"gecos":             {"alice"},
		"memberOf":          {"ou=admins,ou=groups,dc=glauth,dc=com", "ou=everyone,ou=groups,dc=glauth,dc=com", "ou=people,ou=groups,dc=glauth,dc=com"},
		"sshPublicKey":      {"ssh-ed25519 AAAA"},
		"employeeNumber":    {"42", "7", "* invalid value *"},
	}
	for name, values := range want {
		if !slices.Equal(alice[name], values) {
			t.Errorf("alice's %s = %q, want %q", name, alice[name], values)
		}
	}
	if _, ok := alice["ignored"]; ok {
		t.Error("a custom attribute that isn't a list was served")
	}
	for name, values := range map[string][]string{
		"accountStatus": {"inactive"},
		"loginShell":    {"/bin/bash"},
		"homeDirectory": {"/home/bob"},
		"memberOf":      {"ou=admins,ou=groups,dc=glauth,dc=com"},
	} {
		if !slices.Equal(bob[name], values) {
			t.Errorf("bob's %s = %q, want %q", name, bob[name], values)
		}
	}
	for _, name := range []string{"givenName", "sn", "mail", "sshPublicKey"} {
		if _, ok := bob[name]; ok {
			t.Errorf("bob has a %s, but none is configured", name)
		}
	}

	entries, _ = h.FindPosixAccounts(context.Background(), "ou=users")
	if got := entries[0].DN; got != "cn=alice,ou=people,ou=users,dc=glauth,dc=com" {
		t.Errorf("DN under ou=users: %s", got)
	}
}

func TestConfigHandlerFindPosixGroups(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{Name: "alice", PrimaryGroup: 5000},
			{Name: "bob", PrimaryGroup: 5001, OtherGroups: []int{5000}},
			{Name: "carol", PrimaryGroup: 5001},
		},
		Groups: []config.Group{
			{Name: "people", GIDNumber: 5000, IncludeGroups: []int{5000}},
			{Name: "admins", GIDNumber: 5001},
			{Name: "everyone", GIDNumber: 5002, IncludeGroups: []int{5000, 5001}},
		},
	}
	h := newTestConfigHandler(testBackend(), cfg, nil)

	posix, err := h.FindPosixGroups(context.Background(), "ou=users")
	if err != nil {
		t.Fatal(err)
	}
	if got := dns(posix); !slices.Equal(got, []string{"ou=people,ou=users,dc=glauth,dc=com", "ou=admins,ou=users,dc=glauth,dc=com", "ou=everyone,ou=users,dc=glauth,dc=com"}) {
		t.Fatalf("DNs %v", got)
	}
	people, everyone := attrs(posix[0]), attrs(posix[2])
	if got := people["memberUid"]; !slices.Equal(got, []string{"alice", "bob"}) {
		t.Errorf("people's memberUid = %v", got)
	}
	if got := people["uniqueMember"]; !slices.Equal(got, []string{"cn=alice,ou=people,ou=users,dc=glauth,dc=com", "cn=bob,ou=admins,ou=users,dc=glauth,dc=com"}) {
		t.Errorf("people's uniqueMember = %v", got)
	}
	if got := everyone["memberUid"]; !slices.Equal(got, []string{"alice", "bob", "carol"}) {
		t.Errorf("everyone's memberUid = %v, want the included groups' members", got)
	}
	if got := everyone["objectClass"]; !slices.Equal(got, []string{"posixGroup", "top"}) {
		t.Errorf("objectClass = %v", got)
	}
	if got := everyone["gidNumber"]; !slices.Equal(got, []string{"5002"}) {
		t.Errorf("gidNumber = %v", got)
	}

	// Under ou=groups, groups are groupOfUniqueNames, without memberUid.
	unique, _ := h.FindPosixGroups(context.Background(), "ou=groups")
	a := attrs(unique[2])
	if got := a["objectClass"]; !slices.Equal(got, []string{"groupOfUniqueNames", "top"}) {
		t.Errorf("objectClass = %v", got)
	}
	if _, ok := a["memberUid"]; ok {
		t.Error("a groupOfUniqueNames has memberUid")
	}
	if got := a["uniqueMember"]; len(got) != 3 {
		t.Errorf("everyone's uniqueMember = %v, want all three users", got)
	}

	// Before 2.1.0, member DNs had no ou=users.
	cfg.Behaviors.LegacyVersion = 20100
	legacy, _ := h.FindPosixGroups(context.Background(), "ou=groups")
	if got := attrs(legacy[0])["uniqueMember"]; !slices.Equal(got, []string{"cn=alice,ou=people,dc=glauth,dc=com", "cn=bob,ou=admins,dc=glauth,dc=com"}) {
		t.Errorf("legacy uniqueMember = %v", got)
	}
}

func TestConfigHandlerUnknownPrimaryGroup(t *testing.T) {
	cfg := &config.Config{Users: []config.User{{Name: "orphan", PrimaryGroup: 9999}}}
	h := newTestConfigHandler(testBackend(), cfg, nil)
	entries, _ := h.FindPosixAccounts(context.Background(), "")
	if got := attrs(entries[0])["ou"]; !slices.Equal(got, []string{""}) {
		t.Errorf("ou = %q, want empty for a group that doesn't exist", got)
	}
}

func TestMaybeDecode(t *testing.T) {
	for in, want := range map[string]string{
		"plain":            "plain",
		"base64: aGVsbG8=": "hello",
		"base64: ???":      "* invalid value *",
		"base64:aGVsbG8=":  "base64:aGVsbG8=",
	} {
		if got := MaybeDecode(in); got != want {
			t.Errorf("MaybeDecode(%q) = %q, want %q", in, got, want)
		}
	}
}
