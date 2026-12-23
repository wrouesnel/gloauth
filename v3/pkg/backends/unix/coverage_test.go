package unix

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// newLoggedHandler serves the account files in dir, with an LDAP helper so it
// can bind and search, and returns what it logs.
func newLoggedHandler(t *testing.T, dir string, backend config.Backend) (unixHandler, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	log := zerolog.New(logs)
	tracer := noop.NewTracerProvider().Tracer("unix-test")
	backend.BaseDN = "dc=example,dc=com"
	backend.UnixFilesDir = dir
	if backend.NameFormatAsArray == nil {
		backend.NameFormatAsArray = []string{"cn"}
	}
	backend.GroupFormatAsArray = []string{"ou"}
	h := NewUnixHandler(handler.Backend(backend), handler.Logger(&log), handler.Config(&config.Config{}),
		handler.LDAPHelper(handler.NewLDAPOpsHelper(tracer)), handler.Tracer(tracer)).(unixHandler)
	return h, logs
}

func TestAccessorsAndWrites(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h, _ := newLoggedHandler(t, dir, config.Backend{})

	if got := h.GetBackend(); got.UnixFilesDir != dir || got.MinUIDNumber != defaultMinUIDNumber {
		t.Errorf("GetBackend: %+v", got)
	}
	if h.GetLog() == nil || h.GetCfg() == nil || h.GetYubikeyAuth() != nil {
		t.Error("unexpected log, configuration or Yubikey authenticator")
	}
	dn := "cn=alice,ou=alice,dc=example,dc=com"
	if code, err := h.Add(dn, ldap.AddRequest{}, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Add: %v %v", code, err)
	}
	if code, err := h.Modify(dn, ldap.ModifyRequest{}, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Modify: %v %v", code, err)
	}
	if code, err := h.Delete(dn, dn, nil); code != ldap.LDAPResultInsufficientAccessRights || err != nil {
		t.Errorf("Delete: %v %v", code, err)
	}
	if err := h.Close(dn, nil); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestBindAndSearch(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h, _ := newLoggedHandler(t, dir, config.Backend{})
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	dn := "cn=alice,ou=alice,dc=example,dc=com"
	if code, _ := h.Bind(dn, "wrong", server); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("bind with the wrong password: %v", code)
	}
	if code, err := h.Bind(dn, "correct horse", server); code != ldap.LDAPResultSuccess {
		t.Fatalf("bind: %v %v", code, err)
	}
	res, err := h.Search(dn, ldap.SearchRequest{BaseDN: "dc=example,dc=com", Scope: ldap.ScopeWholeSubtree,
		Filter: "(&(objectClass=posixAccount)(cn=alice))"}, server)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("uidNumber") != "1000" {
		t.Errorf("search found %+v", res.Entries)
	}
}

func TestNewAccountFilesDefault(t *testing.T) {
	if got := newAccountFiles("").dir; got != DefaultFilesDir {
		t.Errorf("dir %q, want %q", got, DefaultFilesDir)
	}
}

// Users are only found by name, and groups are found when they're visible.
func TestFindByUPNAndFindGroup(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h, _ := newLoggedHandler(t, dir, config.Backend{MailTemplate: "{uid}@example.com"})
	ctx := context.Background()

	if found, _, err := h.FindUser(ctx, "alice@example.com", true); found || err != nil {
		t.Errorf("found by UPN: %v %v", found, err)
	}
	for name, want := range map[string]int{"alice": 1000, "sudo": 27, "daemon": -1, "nobody": -1} {
		found, g, err := h.FindGroup(ctx, name)
		if err != nil || found != (want >= 0) || (found && (g.GIDNumber != want || g.UnixID != want || g.Name != name)) {
			t.Errorf("FindGroup(%s): %v %+v %v", name, found, g, err)
		}
	}
}

// Unreadable account files fail lookups and listings, and are logged.
func TestUnreadableFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	h, logs := newLoggedHandler(t, dir, config.Backend{})
	ctx := context.Background()
	if !strings.Contains(logs.String(), "unable to read account files") {
		t.Errorf("not logged: %s", logs)
	}
	if _, _, err := h.FindUser(ctx, "alice", false); err == nil {
		t.Error("FindUser succeeded")
	}
	if _, _, err := h.FindGroup(ctx, "alice"); err == nil {
		t.Error("FindGroup succeeded")
	}
	if _, err := h.FindPosixAccounts(ctx, "ou=users"); err == nil {
		t.Error("FindPosixAccounts succeeded")
	}
	if _, err := h.FindPosixGroups(ctx, "ou=groups"); err == nil {
		t.Error("FindPosixGroups succeeded")
	}
}

// A group with search capability that doesn't exist is logged, and gives none.
func TestMissingSearchCapabilityGroup(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h, logs := newLoggedHandler(t, dir, config.Backend{GroupWithSearchCapability: "no-such-group"})
	if !strings.Contains(logs.String(), "groupWithSearchCapability names a group that doesn't exist") {
		t.Errorf("not logged: %s", logs)
	}
	if _, u, _ := h.FindUser(context.Background(), "alice", false); len(u.Capabilities) != 0 {
		t.Errorf("alice has capabilities %v", u.Capabilities)
	}
}

// When passwd changes but can't be read, and shadow hasn't changed, the last copy
// is still served, and that is logged.
func TestUnreadablePasswdServesLastCopy(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	h, logs := newLoggedHandler(t, dir, config.Backend{})
	ctx := context.Background()
	if found, _, _ := h.FindUser(ctx, "alice", false); !found {
		t.Fatal("alice isn't found to start with")
	}

	tmp := filepath.Join(dir, "passwd+")
	if err := os.WriteFile(tmp, []byte(testPasswd+"dave:x:1003:1003::/home/dave:/bin/bash\n"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "passwd")); err != nil {
		t.Fatal(err)
	}
	found, _, err := h.FindUser(ctx, "alice", false)
	if !found || err != nil {
		t.Errorf("alice: %v %v", found, err)
	}
	if !strings.Contains(logs.String(), "serving the previous copy") {
		t.Errorf("not logged: %s", logs)
	}
}

// Without shadow, the files are read once and not again until they change.
func TestNoShadowNotReread(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, testPasswd, testShadow, testGroup)
	if err := os.Remove(filepath.Join(dir, "shadow")); err != nil {
		t.Fatal(err)
	}
	files := newAccountFiles(dir)
	if _, reloaded, err := files.load(); !reloaded || err != nil {
		t.Fatalf("first load: %v %v", reloaded, err)
	}
	snap, reloaded, err := files.load()
	if reloaded || err != nil {
		t.Errorf("second load: %v %v", reloaded, err)
	}
	if a := snap.accountByName["alice"]; a == nil || a.HasShadow || a.Hash != "" {
		t.Errorf("alice: %+v", a)
	}
}

func TestParseAccountFiles(t *testing.T) {
	passwd := `# a comment

+nis-user
-nis-user
alice:x:1000:1000:Alice:/home/alice:/bin/bash
alice:x:1999:1999:Another Alice:/home/alice2:/bin/bash
bad-uid:x:one:1000::/:/bin/sh
bad-gid:x:1001:one::/:/bin/sh
olduser:$6$inpasswd:1002:1000::/home/olduser:/bin/sh
nogroup:x:1003:4242::/home/nogroup:/bin/sh
`
	shadow := `alice:!:19000:x:99999:7:::
short:hash:1
ghost:hash:19000:0:99999:7:::
`
	group := `alice:x:1000:
alice:x:1999:
bad-gid:x:one:
short:x
`
	dir := t.TempDir()
	writeFiles(t, dir, passwd, shadow, group)
	snap, err := parseAccountFiles(filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow"), filepath.Join(dir, "group"))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.warnings) != 5 {
		t.Errorf("warnings %v, want bad-uid, bad-gid, short shadow, bad group gid and short group", snap.warnings)
	}
	names := []string{}
	for _, a := range snap.accounts {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"alice", "olduser", "nogroup"}) {
		t.Errorf("accounts %v", names)
	}
	alice := snap.accountByName["alice"]
	if alice.UID != 1000 || alice.Hash != "!" || !alice.HasShadow || alice.Min != -1 || alice.Max != 99999 {
		t.Errorf("alice: %+v", alice)
	}
	if old := snap.accountByName["olduser"]; old.Hash != "$6$inpasswd" || old.HasShadow {
		t.Errorf("olduser: %+v", old)
	}
	if len(snap.groups) != 1 || snap.groupByName["alice"].GID != 1000 {
		t.Errorf("groups %+v", snap.groups)
	}
}

func TestParseAccountFilesErrors(t *testing.T) {
	for name, breakage := range map[string]func(t *testing.T, dir string){
		"no group file": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "group")); err != nil {
				t.Fatal(err)
			}
		},
		"shadow unreadable for another reason": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "shadow")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "shadow"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, testPasswd, testShadow, testGroup)
			breakage(t, dir)
			if _, err := parseAccountFiles(filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow"),
				filepath.Join(dir, "group")); err == nil {
				t.Error("parsed")
			}
		})
	}
}

// Entry details that depend on the backend settings and the account files.
func TestEntryVariants(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir,
		testPasswd+"nogroup:x:1003:4242::/home/nogroup:/bin/sh\n",
		testShadow,
		testGroup+"mixed:x:2000:root,alice\n")
	h, _ := newLoggedHandler(t, dir, config.Backend{NameFormatAsArray: []string{"uid", "cn"}})
	ctx := context.Background()

	accounts, err := h.FindPosixAccounts(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var nogroup *ldap.Entry
	for _, e := range accounts {
		if e.GetAttributeValue("uid") == "nogroup" {
			nogroup = e
		}
	}
	if nogroup == nil {
		t.Fatal("nogroup isn't listed")
	}
	// Without a hierarchy, and with a primary group that doesn't exist.
	if nogroup.DN != "uid=nogroup,ou=4242,dc=example,dc=com" {
		t.Errorf("DN %s", nogroup.DN)
	}
	// uid is a name attribute, so it isn't added again.
	if got := attr(nogroup, "uid"); !slices.Equal(got, []string{"nogroup"}) {
		t.Errorf("uid %v", got)
	}

	for hierarchy, want := range map[string]struct{ dn, objectClass string }{
		"":         {"ou=mixed,dc=example,dc=com", "posixGroup"},
		"ou=users": {"ou=mixed,ou=users,dc=example,dc=com", "posixGroup"},
	} {
		groups, err := h.FindPosixGroups(ctx, hierarchy)
		if err != nil {
			t.Fatal(err)
		}
		mixed := groups[len(groups)-1]
		if mixed.DN != want.dn || mixed.GetAttributeValues("objectClass")[0] != want.objectClass {
			t.Errorf("%q: %s %v", hierarchy, mixed.DN, mixed.GetAttributeValues("objectClass"))
		}
		// root is hidden, so only alice is a member.
		if got := attr(mixed, "memberUid"); !slices.Equal(got, []string{"alice"}) {
			t.Errorf("%q: memberUid %v", hierarchy, got)
		}
		if got := attr(mixed, "uniqueMember"); !slices.Equal(got, []string{"uid=alice,ou=alice,ou=users,dc=example,dc=com"}) {
			t.Errorf("%q: uniqueMember %v", hierarchy, got)
		}
	}
}

func TestMalformedYescrypt(t *testing.T) {
	if err := verifyPassword("$y$malformed", "correct horse"); err == nil {
		t.Error("password accepted")
	}
}
