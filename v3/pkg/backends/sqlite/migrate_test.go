package sqlite

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/wrouesnel/gloauth/v3/pkg/config"
	"github.com/wrouesnel/gloauth/v3/pkg/handler"
)

// A database made before users had SSH keys and before groups was renamed
// ldapgroups is migrated when the backend starts, keeping its rows.
func TestMigrateSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, uidnumber INTEGER NOT NULL,
			primarygroup INTEGER NOT NULL, othergroups TEXT DEFAULT '', givenname TEXT DEFAULT '', sn TEXT DEFAULT '',
			mail TEXT DEFAULT '', loginshell TEXT DEFAULT '', homedirectory TEXT DEFAULT '', disabled SMALLINT DEFAULT 0,
			passsha256 TEXT DEFAULT '', passbcrypt TEXT DEFAULT '', otpsecret TEXT DEFAULT '', yubikey TEXT DEFAULT '',
			custattr TEXT DEFAULT '{}')`,
		`CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL, gidnumber INTEGER NOT NULL)`,
		`INSERT INTO groups (name, gidnumber) VALUES ('people', 5501)`,
		`INSERT INTO users (name, uidnumber, primarygroup) VALUES ('alice', 5001, 5501)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	backend := config.Backend{Datastore: "sqlite", BaseDN: "dc=example,dc=com", Database: path,
		NameFormatAsArray: []string{"cn"}, GroupFormatAsArray: []string{"ou"}}
	log := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("sqlite-test")
	h := NewSQLiteHandler(handler.Backend(backend), handler.Config(&config.Config{}), handler.Logger(&log),
		handler.Tracer(tracer)).(handler.LDAPOpsHandler)

	if found, g, err := h.FindGroup(t.Context(), "people"); !found || err != nil || g.GIDNumber != 5501 {
		t.Errorf("people: %v %+v %v", found, g, err)
	}
	entries, err := h.FindPosixAccounts(t.Context(), "ou=users")
	if err != nil || len(entries) != 1 || entries[0].DN != "cn=alice,ou=people,ou=users,dc=example,dc=com" {
		t.Fatalf("accounts: %+v %v", entries, err)
	}
	if keys := entries[0].GetAttributeValues("sshPublicKey"); len(keys) != 0 {
		t.Errorf("alice has keys %v", keys)
	}
	var tables int
	err = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'groups'`).Scan(&tables)
	if err != nil || tables != 0 {
		t.Errorf("groups is left behind: %d %v", tables, err)
	}
}
