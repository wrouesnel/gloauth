package mysql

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

// These tests need a MySQL server: GLOAUTH_TEST_MYSQL_DSN names a database on
// it, such as "gloauth:gloauth@tcp(127.0.0.1:3306)/gloauth", whose tables they
// drop and create. Without it they're skipped.
const dsnVariable = "GLOAUTH_TEST_MYSQL_DSN"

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
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec(t, db, "DROP TABLE IF EXISTS users, ldapgroups, `groups`, includegroups, capabilities")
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
	backend := config.Backend{Datastore: "mysql", BaseDN: "dc=example,dc=com", Database: dsn,
		NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}
	log := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("mysql-test")
	return NewMySQLHandler(handler.Backend(backend), handler.Config(&config.Config{}), handler.Logger(&log),
		handler.LDAPHelper(handler.NewLDAPOpsHelper(tracer)), handler.Tracer(tracer)).(ldapHandler)
}

// The backend creates its schema in an empty database, keeps it when started
// again, and serves what's stored in it.
func TestSchema(t *testing.T) {
	dsn, db := openTestDB(t)
	newHandler(dsn)
	h := newHandler(dsn)

	// alice's password is "dogood". bob leaves every optional column to its default.
	exec(t, db,
		`INSERT INTO ldapgroups (name, gidnumber) VALUES ('people', 5501), ('staff', 5504)`,
		`INSERT INTO includegroups (parentgroupid, includegroupid) VALUES (5504, 5501)`,
		`INSERT INTO users (name, uidnumber, primarygroup, mail, passsha256, sshkeys, custattr)
			VALUES ('alice', 5001, 5501, 'alice@example.com',
			'6478579e37aff45f013e14eeb30b3cc56c72ccdc310123bcdf53e0333e3f416a', 'ssh-ed25519 A', '{"title":["Ms"]}')`,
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

// Users can sign in with bcrypt passwords, stored hex-encoded as gloauth's
// tools make them, both in a new database and in one made with the narrower
// passbcrypt column of earlier versions.
func TestBcryptPassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("dogood"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for name, setup := range map[string][]string{
		"new database": nil,
		"earlier database": {`CREATE TABLE users (id INTEGER AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL,
			uidnumber INTEGER NOT NULL, primarygroup INTEGER NOT NULL, othergroups VARCHAR(1024) DEFAULT '',
			givenname VARCHAR(64) DEFAULT '', sn VARCHAR(64) DEFAULT '', mail VARCHAR(254) DEFAULT '',
			loginshell VARCHAR(64) DEFAULT '', homedirectory VARCHAR(64) DEFAULT '', disabled SMALLINT DEFAULT 0,
			passsha256 VARCHAR(64) DEFAULT '', passbcrypt VARCHAR(64) DEFAULT '', otpsecret VARCHAR(64) DEFAULT '',
			yubikey VARCHAR(128) DEFAULT '', sshkeys TEXT DEFAULT (''), custattr TEXT DEFAULT ('{}'))`},
	} {
		t.Run(name, func(t *testing.T) {
			dsn, db := openTestDB(t)
			exec(t, db, setup...)
			h := newHandler(dsn)
			exec(t, db,
				`INSERT INTO ldapgroups (name, gidnumber) VALUES ('people', 5501)`,
				`INSERT INTO users (name, uidnumber, primarygroup, passbcrypt)
					VALUES ('alice', 5001, 5501, '`+hex.EncodeToString(hash)+`')`)
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			if code, err := h.Bind("cn=alice,ou=people,dc=example,dc=com", "dogood", server); code != ldap.LDAPResultSuccess {
				t.Errorf("bind: %v %v", code, err)
			}
		})
	}
}

// A database made before users had SSH keys and before groups was renamed
// ldapgroups is migrated when the backend starts, keeping its rows.
func TestMigrateSchema(t *testing.T) {
	dsn, db := openTestDB(t)
	exec(t, db,
		`CREATE TABLE users (id INTEGER AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL,
			uidnumber INTEGER NOT NULL, primarygroup INTEGER NOT NULL, othergroups VARCHAR(1024) DEFAULT '',
			givenname VARCHAR(64) DEFAULT '', sn VARCHAR(64) DEFAULT '', mail VARCHAR(254) DEFAULT '',
			loginshell VARCHAR(64) DEFAULT '', homedirectory VARCHAR(64) DEFAULT '', disabled SMALLINT DEFAULT 0,
			passsha256 VARCHAR(64) DEFAULT '', passbcrypt VARCHAR(64) DEFAULT '', otpsecret VARCHAR(64) DEFAULT '',
			yubikey VARCHAR(128) DEFAULT '', custattr VARCHAR(1024) DEFAULT '{}')`,
		"CREATE TABLE `groups` (id INTEGER AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL, gidnumber INTEGER NOT NULL)",
		"INSERT INTO `groups` (name, gidnumber) VALUES ('people', 5501)",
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
