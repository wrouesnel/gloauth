package postgres

import (
	"database/sql"
	"encoding/hex"
	"net"
	"os"
	"slices"
	"testing"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/crypto/bcrypt"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// These tests need a PostgreSQL server: GLOAUTH_TEST_POSTGRES_DSN names a
// database on it, such as "host=127.0.0.1 user=gloauth password=gloauth
// dbname=gloauth sslmode=disable", whose tables they drop and create. Without it
// they're skipped.
const dsnVariable = "GLOAUTH_TEST_POSTGRES_DSN"

type ldapHandler interface {
	handler.Handler
	handler.LDAPOpsHandler
}

// openTestDB connects to the test database and empties it.
func openTestDB(t *testing.T) (string, *sql.DB) {
	t.Helper()
	dsn := os.Getenv(dsnVariable)
	if dsn == "" {
		t.Skip(dsnVariable + " isn't set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec(t, db, "DROP TABLE IF EXISTS users, ldapgroups, groups, includegroups, capabilities")
	return dsn, db
}

func exec(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}

func newHandler(dsn string) ldapHandler {
	backend := config.Backend{Datastore: "postgres", BaseDN: "dc=example,dc=com", Database: dsn,
		NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}
	log := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("postgres-test")
	return NewPostgresHandler(handler.Backend(backend), handler.Config(&config.Config{}), handler.Logger(&log),
		handler.LDAPHelper(handler.NewLDAPOpsHelper(tracer)), handler.Tracer(tracer)).(ldapHandler)
}

// The backend creates its schema in an empty database, keeps it when started
// again, and serves what's stored in it.
func TestSchema(t *testing.T) {
	dsn, db := openTestDB(t)
	newHandler(dsn)
	h := newHandler(dsn)

	hash, err := bcrypt.GenerateFromPassword([]byte("dogood"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	// bob leaves every optional column to its default.
	exec(t, db,
		`INSERT INTO ldapgroups (name, gidnumber) VALUES ('people', 5501), ('staff', 5504)`,
		`INSERT INTO includegroups (parentgroupid, includegroupid) VALUES (5504, 5501)`,
		`INSERT INTO users (name, uidnumber, primarygroup, mail, passbcrypt, sshkeys, custattr)
			VALUES ('alice', 5001, 5501, 'alice@example.com', '`+hex.EncodeToString(hash)+`', 'ssh-ed25519 A', '{"title":["Ms"]}')`,
		`INSERT INTO users (name, uidnumber, primarygroup) VALUES ('bob', 5002, 5501)`,
		`INSERT INTO capabilities (userid, action, object) VALUES (5001, 'search', '*')`)

	found, user, err := h.FindUser(t.Context(), "alice@example.com", true)
	if !found || err != nil || user.Name != "alice" ||
		!slices.Equal(user.Capabilities, []config.Capability{{Action: "search", Object: "*"}}) {
		t.Fatalf("FindUser: %v %+v %v", found, user, err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if code, err := h.Bind("cn=alice,ou=people,dc=example,dc=com", "dogood", server); code != ldap.LDAPResultSuccess {
		t.Errorf("bind: %v %v", code, err)
	}

	accounts, err := h.FindPosixAccounts(t.Context(), "ou=users")
	if err != nil || len(accounts) != 2 {
		t.Fatalf("accounts: %+v %v", accounts, err)
	}
	if got := accounts[0].GetAttributeValues("sshPublicKey"); !slices.Equal(got, []string{"ssh-ed25519 A"}) {
		t.Errorf("sshPublicKey %v", got)
	}
	if got := accounts[0].GetAttributeValues("title"); !slices.Equal(got, []string{"Ms"}) {
		t.Errorf("title %v", got)
	}
	if got := accounts[1].GetAttributeValues("sshPublicKey"); len(got) != 0 {
		t.Errorf("bob's sshPublicKey %v", got)
	}
	groups, err := h.FindPosixGroups(t.Context(), "ou=users")
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups: %+v %v", groups, err)
	}
	if got := groups[1].GetAttributeValues("memberUid"); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Errorf("staff memberUid %v", got)
	}
}

// A database made before users had SSH keys and before groups was renamed
// ldapgroups is migrated when the backend starts, keeping its rows.
func TestMigrateSchema(t *testing.T) {
	dsn, db := openTestDB(t)
	exec(t, db,
		`CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT NOT NULL, uidnumber INTEGER NOT NULL,
			primarygroup INTEGER NOT NULL, othergroups TEXT DEFAULT '', givenname TEXT DEFAULT '', sn TEXT DEFAULT '',
			mail TEXT DEFAULT '', loginshell TEXT DEFAULT '', homedirectory TEXT DEFAULT '', disabled SMALLINT DEFAULT 0,
			passsha256 TEXT DEFAULT '', passbcrypt TEXT DEFAULT '', otpsecret TEXT DEFAULT '', yubikey TEXT DEFAULT '',
			custattr TEXT DEFAULT '{}')`,
		`CREATE TABLE groups (id SERIAL PRIMARY KEY, name TEXT NOT NULL, gidnumber INTEGER NOT NULL)`,
		`INSERT INTO groups (name, gidnumber) VALUES ('people', 5501)`,
		`INSERT INTO users (name, uidnumber, primarygroup) VALUES ('alice', 5001, 5501)`)

	h := newHandler(dsn)
	if found, g, err := h.FindGroup(t.Context(), "people"); !found || err != nil || g.GIDNumber != 5501 {
		t.Errorf("people: %v %+v %v", found, g, err)
	}
	accounts, err := h.FindPosixAccounts(t.Context(), "ou=users")
	if err != nil || len(accounts) != 1 || accounts[0].DN != "cn=alice,ou=people,ou=users,dc=example,dc=com" {
		t.Errorf("accounts: %+v %v", accounts, err)
	}
}
