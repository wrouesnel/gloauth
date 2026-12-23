package plugins_test

import (
	"database/sql"
	"errors"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/ldap"
	"github.com/wrouesnel/gloauth/v3/pkg/backends/sqlite"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
	"github.com/wrouesnel/gloauth/v3/pkg/plugins"
)

// sqlHandler is what the shared SQL handler offers beyond handler.Handler.
type sqlHandler interface {
	handler.Handler
	handler.LDAPOpsHandler
}

// fixture is a database handler on a fresh SQLite database, with a second
// connection to the database to set up rows and break things.
type fixture struct {
	h       sqlHandler
	db      *sql.DB
	backend config.Backend
	cfg     *config.Config
}

func newFixture(t *testing.T, behaviors config.Behaviors, stmts ...string) *fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gloauth.db")
	backend := config.Backend{Datastore: "sqlite", BaseDN: "dc=example,dc=com", Database: path,
		NameFormat: "cn", NameFormatAsArray: []string{"cn"}, GroupFormat: "ou", GroupFormatAsArray: []string{"ou"}}
	cfg := &config.Config{Backends: []config.Backend{backend}, Behaviors: behaviors}
	log := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("plugins-test")
	h := plugins.NewDatabaseHandler(sqlite.SqliteBackend{}, handler.Backend(backend), handler.Config(cfg),
		handler.Logger(&log), handler.LDAPHelper(handler.NewLDAPOpsHelper(tracer)), handler.Tracer(tracer))

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &fixture{h: h.(sqlHandler), db: db, backend: backend, cfg: cfg}
	f.exec(t, stmts...)
	return f
}

func (f *fixture) exec(t *testing.T, stmts ...string) {
	t.Helper()
	for _, stmt := range stmts {
		if _, err := f.db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

// A user is still found when their capabilities can't be read, without them.
func TestFindUserWithoutCapabilitiesTable(t *testing.T) {
	f := newFixture(t, config.Behaviors{},
		`INSERT INTO users (name, uidnumber, primarygroup) VALUES ('alice', 5001, 5501)`,
		`DROP TABLE capabilities`)

	found, user, err := f.h.FindUser(t.Context(), "alice", false)
	if err != nil || !found || user.Name != "alice" || len(user.Capabilities) != 0 {
		t.Fatalf("FindUser: %v %+v %v", found, user, err)
	}
}

// A malformed entry in a user's other groups doesn't make them a member of the
// group with GID 0, or of no group, and doesn't hide the entries after it.
func TestMalformedOtherGroups(t *testing.T) {
	f := newFixture(t, config.Behaviors{},
		`INSERT INTO ldapgroups (name, gidnumber) VALUES ('people', 5501), ('wheel', 0), ('admins', 5503)`,
		`INSERT INTO users (name, uidnumber, primarygroup, othergroups) VALUES ('alice', 5001, 5501, 'oops,5503')`)

	groups, err := f.h.FindPosixGroups(t.Context(), "ou=groups")
	if err != nil {
		t.Fatal(err)
	}
	members := map[string][]string{}
	for _, g := range groups {
		members[g.GetAttributeValue("ou")] = g.GetAttributeValues("uniqueMember")
	}
	if len(members["wheel"]) != 0 {
		t.Errorf("wheel has members %v", members["wheel"])
	}
	if want := []string{"cn=alice,ou=people,ou=users,dc=example,dc=com"}; !slices.Equal(members["admins"], want) {
		t.Errorf("admins has members %v, want %v", members["admins"], want)
	}
}

// directory is a small directory of users and nested groups:
//
//   - admins includes people, and staff includes admins and itself.
//   - alice is in people, with every optional attribute set, and the password
//     "dogood".
//   - bob is disabled, has a primary group that doesn't exist, and is in admins.
var directory = []string{
	`INSERT INTO ldapgroups (name, gidnumber) VALUES ('people', 5501), ('admins', 5503), ('staff', 5504)`,
	`INSERT INTO includegroups (parentgroupid, includegroupid) VALUES (5503, 5501), (5504, 5504), (5504, 5503)`,
	`INSERT INTO users (name, uidnumber, primarygroup, givenname, sn, mail, loginshell, homedirectory, sshkeys, custattr, passsha256)
		VALUES ('alice', 5001, 5501, 'Alice', 'Liddell', 'alice@example.com', '/bin/zsh', '/srv/alice', 'ssh-ed25519 A,ssh-rsa B',
		'{"employeeNumber":[12345,"base64: eDE="],"title":["Ms"],"scalar":"ignored"}',
		'6478579e37aff45f013e14eeb30b3cc56c72ccdc310123bcdf53e0333e3f416a')`,
	`INSERT INTO users (name, uidnumber, primarygroup, othergroups, disabled) VALUES ('bob', 5002, 5502, '5503', 1)`,
	`INSERT INTO capabilities (userid, action, object) VALUES (5001, 'search', 'ou=people,dc=example,dc=com')`,
}

const (
	aliceDN = "cn=alice,ou=people,ou=users,dc=example,dc=com"
	bobDN   = "cn=bob,ou=,ou=users,dc=example,dc=com"
)

func TestAccessors(t *testing.T) {
	f := newFixture(t, config.Behaviors{})
	if got := f.h.GetBackend(); got.Database != f.backend.Database || got.BaseDN != f.backend.BaseDN {
		t.Errorf("GetBackend: %+v", got)
	}
	if f.h.GetCfg() != f.cfg {
		t.Error("GetCfg isn't the configuration given")
	}
	if f.h.GetLog() == nil {
		t.Error("GetLog is nil")
	}
	if f.h.GetYubikeyAuth() != nil {
		t.Error("GetYubikeyAuth isn't nil")
	}
}

// The SQL backends are read-only over LDAP.
func TestWritesRefused(t *testing.T) {
	f := newFixture(t, config.Behaviors{})
	dn := "cn=alice,ou=people,dc=example,dc=com"
	if code, err := f.h.Add(dn, ldap.AddRequest{}, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Add: %v %v", code, err)
	}
	if code, err := f.h.Modify(dn, ldap.ModifyRequest{}, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Modify: %v %v", code, err)
	}
	if code, err := f.h.Delete(dn, dn, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Delete: %v %v", code, err)
	}
	if err := f.h.Close(dn, nil); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestBindAndSearch(t *testing.T) {
	f := newFixture(t, config.Behaviors{}, directory...)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	bindDN := "cn=alice,ou=people,dc=example,dc=com"
	if code, _ := f.h.Bind(bindDN, "wrong", server); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("bind with the wrong password: %v", code)
	}
	if code, err := f.h.Bind(bindDN, "dogood", server); code != ldap.LDAPResultSuccess {
		t.Fatalf("bind: %v %v", code, err)
	}
	res, err := f.h.Search(bindDN, ldap.SearchRequest{BaseDN: "dc=example,dc=com", Scope: ldap.ScopeWholeSubtree,
		Filter: "(&(objectClass=posixAccount)(cn=alice))"}, server)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("cn") != "alice" {
		t.Errorf("search found %+v", res.Entries)
	}
}

func TestFindUser(t *testing.T) {
	aliceCaps := []config.Capability{{Action: "search", Object: "ou=people,dc=example,dc=com"}}
	for name, tc := range map[string]struct {
		behaviors config.Behaviors
		userName  string
		byUPN     bool
		found     bool
		err       error
		caps      []config.Capability
	}{
		"by name":             {userName: "alice", found: true, caps: aliceCaps},
		"by mail":             {userName: "alice@example.com", byUPN: true, found: true, caps: aliceCaps},
		"ignoring capability": {behaviors: config.Behaviors{IgnoreCapabilities: true}, userName: "alice", found: true},
		"disabled":            {userName: "bob"},
		"missing":             {userName: "carol", err: sql.ErrNoRows},
		"name isn't mail":     {userName: "alice", byUPN: true, err: sql.ErrNoRows},
		"mail isn't name":     {userName: "alice@example.com", err: sql.ErrNoRows},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, tc.behaviors, directory...)
			found, user, err := f.h.FindUser(t.Context(), tc.userName, tc.byUPN)
			if found != tc.found || !errors.Is(err, tc.err) {
				t.Fatalf("got %v %v, want %v %v", found, err, tc.found, tc.err)
			}
			if !slices.Equal(user.Capabilities, tc.caps) {
				t.Errorf("capabilities %+v, want %+v", user.Capabilities, tc.caps)
			}
			if found && (user.Name != "alice" || user.UIDNumber != 5001 || user.PrimaryGroup != 5501 || user.PassSHA256 == "") {
				t.Errorf("user %+v", user)
			}
		})
	}
}

// Capabilities that can't be read are skipped, leaving the rest.
func TestFindUserSkipsUnreadableCapabilities(t *testing.T) {
	f := newFixture(t, config.Behaviors{}, directory...)
	f.exec(t,
		`DROP TABLE capabilities`,
		`CREATE TABLE capabilities (id INTEGER PRIMARY KEY, userid INTEGER, action TEXT, object TEXT)`,
		`INSERT INTO capabilities (userid, action, object) VALUES (5001, 'search', NULL), (5001, 'search', '*')`)
	found, user, err := f.h.FindUser(t.Context(), "alice", false)
	if !found || err != nil {
		t.Fatalf("FindUser: %v %v", found, err)
	}
	if want := []config.Capability{{Action: "search", Object: "*"}}; !slices.Equal(user.Capabilities, want) {
		t.Errorf("capabilities %+v, want %+v", user.Capabilities, want)
	}
}

func TestFindGroup(t *testing.T) {
	f := newFixture(t, config.Behaviors{}, directory...)
	found, group, err := f.h.FindGroup(t.Context(), "admins")
	if !found || err != nil || group.GIDNumber != 5503 {
		t.Errorf("admins: %v %+v %v", found, group, err)
	}
	if found, _, err := f.h.FindGroup(t.Context(), "nobody"); found || !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("nobody: %v %v", found, err)
	}
}

// attrs flattens an entry's attributes, for comparing.
func attrs(e *ldap.Entry) map[string][]string {
	m := map[string][]string{}
	for _, a := range e.Attributes {
		m[a.Name] = append(m[a.Name], a.Values...)
	}
	return m
}

func TestFindPosixAccounts(t *testing.T) {
	f := newFixture(t, config.Behaviors{}, directory...)
	entries, err := f.h.FindPosixAccounts(t.Context(), "ou=users")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries", len(entries))
	}

	alice, bob := entries[0], entries[1]
	if alice.DN != aliceDN {
		t.Errorf("alice DN %s", alice.DN)
	}
	wantAlice := map[string][]string{
		"cn":                {"alice"},
		"givenName":         {"Alice"},
		"sn":                {"Liddell"},
		"ou":                {"people"},
		"uidNumber":         {"5001"},
		"accountStatus":     {"active"},
		"mail":              {"alice@example.com"},
		"userPrincipalName": {"alice@example.com"},
		"objectClass":       {"posixAccount"},
		"loginShell":        {"/bin/zsh"},
		"homeDirectory":     {"/srv/alice"},
		"description":       {"alice via LDAP"},
		"gecos":             {"alice via LDAP"},
		"gidNumber":         {"5501"},
		"memberOf": {"ou=admins,ou=groups,dc=example,dc=com", "ou=people,ou=groups,dc=example,dc=com",
			"ou=staff,ou=groups,dc=example,dc=com"},
		"sshPublicKey":   {"ssh-ed25519 A", "ssh-rsa B"},
		"employeeNumber": {"12345", "x1"},
		"title":          {"Ms"},
	}
	if got := attrs(alice); !maps.EqualFunc(got, wantAlice, slices.Equal) {
		t.Errorf("alice:\n got %v\nwant %v", got, wantAlice)
	}

	if bob.DN != bobDN {
		t.Errorf("bob DN %s", bob.DN)
	}
	wantBob := map[string][]string{
		"cn":            {"bob"},
		"ou":            {""},
		"uidNumber":     {"5002"},
		"accountStatus": {"inactive"},
		"objectClass":   {"posixAccount"},
		"loginShell":    {"/bin/bash"},
		"homeDirectory": {"/home/bob"},
		"description":   {"bob via LDAP"},
		"gecos":         {"bob via LDAP"},
		"gidNumber":     {"5502"},
		"memberOf":      {"ou=admins,ou=groups,dc=example,dc=com", "ou=staff,ou=groups,dc=example,dc=com"},
	}
	if got := attrs(bob); !maps.EqualFunc(got, wantBob, slices.Equal) {
		t.Errorf("bob:\n got %v\nwant %v", got, wantBob)
	}

	// Without a hierarchy, accounts sit directly under their group.
	entries, err = f.h.FindPosixAccounts(t.Context(), "")
	if err != nil || len(entries) == 0 || entries[0].DN != "cn=alice,ou=people,dc=example,dc=com" {
		t.Errorf("without a hierarchy: %v %v", entries, err)
	}
}

func TestFindPosixGroups(t *testing.T) {
	for name, tc := range map[string]struct {
		behaviors   config.Behaviors
		hierarchy   string
		dn          string
		objectClass string
		members     []string
		memberUids  []string
	}{
		"groupOfUniqueNames": {hierarchy: "ou=groups", dn: "ou=staff,ou=groups,dc=example,dc=com",
			objectClass: "groupOfUniqueNames", members: []string{aliceDN, bobDN}},
		"posixGroup": {hierarchy: "ou=users", dn: "ou=staff,ou=users,dc=example,dc=com",
			objectClass: "posixGroup", members: []string{aliceDN, bobDN}, memberUids: []string{"alice", "bob"}},
		"groups hierarchy": {hierarchy: "groups", dn: "ou=staff,ou=groups,dc=example,dc=com",
			objectClass: "posixGroup", members: []string{aliceDN, bobDN}, memberUids: []string{"alice", "bob"}},
		"legacy member DNs": {behaviors: config.Behaviors{LegacyVersion: 20100}, hierarchy: "ou=groups",
			dn: "ou=staff,ou=groups,dc=example,dc=com", objectClass: "groupOfUniqueNames",
			members: []string{"cn=alice,ou=people,dc=example,dc=com", "cn=bob,ou=,dc=example,dc=com"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, tc.behaviors, directory...)
			entries, err := f.h.FindPosixGroups(t.Context(), tc.hierarchy)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 3 {
				t.Fatalf("got %d entries", len(entries))
			}
			staff := entries[2]
			if staff.DN != tc.dn {
				t.Errorf("DN %s, want %s", staff.DN, tc.dn)
			}
			got := attrs(staff)
			if !slices.Equal(got["ou"], []string{"staff"}) || !slices.Equal(got["gidNumber"], []string{"5504"}) ||
				!slices.Equal(got["description"], []string{"staff via LDAP"}) ||
				!slices.Equal(got["objectClass"], []string{tc.objectClass, "top"}) {
				t.Errorf("staff: %v", got)
			}
			if !slices.Equal(got["uniqueMember"], tc.members) {
				t.Errorf("uniqueMember %v, want %v", got["uniqueMember"], tc.members)
			}
			if !slices.Equal(got["memberUid"], tc.memberUids) {
				t.Errorf("memberUid %v, want %v", got["memberUid"], tc.memberUids)
			}
			if people := attrs(entries[0]); !slices.Equal(people["uniqueMember"], tc.members[:1]) {
				t.Errorf("people: %v", people)
			}
		})
	}
}

// Database errors fail account and group listings, except that groups whose
// members can't be read are listed without them.
func TestListingErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		breakage    string
		accountsErr bool
		groupsErr   bool
		noMembers   bool
	}{
		"groups unreadable":         {breakage: `DROP TABLE ldapgroups`, accountsErr: true, groupsErr: true},
		"group GID isn't a number":  {breakage: `INSERT INTO ldapgroups (name, gidnumber) VALUES ('bad', 'x')`, accountsErr: true, groupsErr: true},
		"users unreadable":          {breakage: `DROP TABLE users`, accountsErr: true, noMembers: true},
		"user row unreadable":       {breakage: `UPDATE users SET othergroups = NULL`, accountsErr: true, noMembers: true},
		"custom attributes invalid": {breakage: `UPDATE users SET custattr = '{oops' WHERE name = 'alice'`, accountsErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, config.Behaviors{}, directory...)
			f.exec(t, tc.breakage)

			if _, err := f.h.FindPosixAccounts(t.Context(), "ou=users"); (err != nil) != tc.accountsErr {
				t.Errorf("FindPosixAccounts: %v", err)
			}
			groups, err := f.h.FindPosixGroups(t.Context(), "ou=users")
			if (err != nil) != tc.groupsErr {
				t.Errorf("FindPosixGroups: %v", err)
			}
			if !tc.groupsErr && len(groups) != 3 {
				t.Errorf("got %d groups", len(groups))
			}
			for _, g := range groups {
				a := attrs(g)
				if hasMembers := len(a["uniqueMember"]) != 0 && len(a["memberUid"]) != 0; hasMembers == tc.noMembers {
					t.Errorf("%s lists members %v", g.DN, a)
				}
			}
		})
	}
}
