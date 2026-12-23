package plugins_test

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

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
